package client_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/hooktap/hooktap/cli/hooktap/internal/client"
)

// TestCLIWriteErrorDeadPeerClosesImmediatelyWithout5sStall reproduces H5:
// When writeLoop hits a WriteTimeout/write error against a stalled/dead peer,
// CLI must call CloseNow() instead of conn.Close(1001) (which blocks 5s waiting for close-ack).
func TestCLIWriteErrorDeadPeerClosesImmediatelyWithout5sStall(t *testing.T) {
	runtime.GC()
	time.Sleep(40 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	serverHold := make(chan struct{})
	defer close(serverHold)

	var connCount atomic.Int32
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		n := connCount.Add(1)
		if n > 1 {
			<-r.Context().Done()
			return
		}

		// Send 20 request frames so CLI workers try to write large 256 KiB responses back.
		// Then DO NOT read from conn (simulating a dead/half-open peer so TCP buffers fill & Write times out).
		for i := 0; i < 20; i++ {
			payload, _ := json.Marshal(client.RequestFrame{
				Type:      client.FrameTypeHTTPRequest,
				RequestID: fmt.Sprintf("req-dead-%d", i),
				Method:    http.MethodPost,
				Subpath:   "/dead",
			})
			_ = conn.Write(r.Context(), websocket.MessageText, payload)
		}
		<-serverHold
	}))
	defer wsSrv.Close()

	disconnectedCh := make(chan time.Time, 1)
	bigRespB64 := base64.StdEncoding.EncodeToString(make([]byte, 512*1024))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tc := client.NewTunnelClient(client.TunnelOptions{
		ServerURL:     wsSrv.URL,
		Token:         "ht_live_dead",
		EndpointSlug:  "dead",
		Workers:       8,
		QueueSize:     32,
		WriteTimeout:  150 * time.Millisecond,
		BaseBackoff:   50 * time.Millisecond,
		MaxBackoff:    100 * time.Millisecond,
		ShutdownGrace: 500 * time.Millisecond,
		ForwardFunc: func(_ context.Context, req client.RequestFrame) client.ResponseFrame {
			return client.ResponseFrame{
				Type:       client.FrameTypeHTTPResponse,
				RequestID:  req.RequestID,
				StatusCode: 200,
				BodyB64:    bigRespB64,
			}
		},
		OnDisconnected: func(_ error, _ time.Duration) {
			select {
			case disconnectedCh <- time.Now():
			default:
			}
		},
	})

	start := time.Now()
	runDone := make(chan error, 1)
	go func() {
		runDone <- tc.Run(ctx)
	}()

	// WriteTimeout is 150ms. If writeLoop erroneously calls conn.Close(1001), teardown blocks ~5s.
	// With CloseNow(), OnDisconnected MUST fire well under 2.5s!
	select {
	case ts := <-disconnectedCh:
		if elapsed := ts.Sub(start); elapsed > 2500*time.Millisecond {
			t.Fatalf("H5 dead-peer write stall: disconnect took %v (expected < 2.5s via CloseNow)", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("H5 dead-peer write stall: TunnelClient failed to tear down stalled write within 3s")
	}

	cancel()
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("TunnelClient.Run did not exit on cancel")
	}
	wsSrv.Close()

	var finalG int
	for i := 0; i < 40; i++ {
		runtime.GC()
		time.Sleep(25 * time.Millisecond)
		finalG = runtime.NumGoroutine()
		if finalG <= baseGoroutines+4 {
			break
		}
	}
	if finalG > baseGoroutines+4 {
		t.Fatalf("CLI goroutine leak after dead-peer teardown: baseline=%d final=%d", baseGoroutines, finalG)
	}
}

// TestCLISlowStalledLocalhostBackpressureAndPingAlive floods 64 requests into a stalled localhost
// target and verifies server WS Ping/Pong remains responsive and Ctrl-C exits within ShutdownGrace.
func TestCLISlowStalledLocalhostBackpressureAndPingAlive(t *testing.T) {
	pingOK := make(chan struct{}, 1)
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		// Drain responses in background so sendCh doesn't stall on server side.
		go func() {
			for {
				if _, _, err := conn.Read(r.Context()); err != nil {
					return
				}
			}
		}()

		for i := 0; i < 64; i++ {
			payload, _ := json.Marshal(client.RequestFrame{
				Type:      client.FrameTypeHTTPRequest,
				RequestID: fmt.Sprintf("slow-%d", i),
				Method:    http.MethodPost,
				Subpath:   "/hang",
			})
			_ = conn.Write(r.Context(), websocket.MessageText, payload)
		}

		// Ping MUST succeed promptly even while all 16 CLI workers + queue are saturated with stalled forwards.
		pCtx, pCancel := context.WithTimeout(r.Context(), 1*time.Second)
		defer pCancel()
		if err := conn.Ping(pCtx); err == nil {
			pingOK <- struct{}{}
		}
		<-r.Context().Done()
	}))
	defer wsSrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	tc := client.NewTunnelClient(client.TunnelOptions{
		ServerURL:     wsSrv.URL,
		Token:         "ht_live_slow",
		EndpointSlug:  "slow",
		Workers:       16,
		QueueSize:     32,
		ShutdownGrace: 200 * time.Millisecond,
		ForwardFunc: func(wCtx context.Context, req client.RequestFrame) client.ResponseFrame {
			<-wCtx.Done()
			return client.ResponseFrame{RequestID: req.RequestID, Error: "canceled"}
		},
	})

	done := make(chan error, 1)
	go func() { done <- tc.Run(ctx) }()

	select {
	case <-pingOK:
	case <-time.After(2 * time.Second):
		t.Fatalf("WS Ping failed while CLI workers were stalled on slow localhost target")
	}

	sdStart := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil on graceful cancel, got %v", err)
		}
		if elapsed := time.Since(sdStart); elapsed > 1500*time.Millisecond {
			t.Fatalf("graceful shutdown took too long: %v", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("CLI did not exit within ShutdownGrace on cancel")
	}
}
