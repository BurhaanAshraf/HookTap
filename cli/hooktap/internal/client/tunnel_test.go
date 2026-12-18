package client_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/hooktap/hooktap/cli/hooktap/internal/client"
)

func TestTunnelClientMultiplexingAndGracefulShutdown(t *testing.T) {
	const totalReqs = 20

	var serverErr error
	results := make(map[string]client.ResponseFrame)
	durations := make(map[string]time.Duration)
	var mu sync.Mutex
	allDone := make(chan struct{})
	closedCleanly := make(chan websocket.StatusCode, 1)

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ht_live_test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		ctx := r.Context()
		startTimes := make(map[string]time.Time, totalReqs)

		// Reader goroutine collects all 20 responses.
		readDone := make(chan error, 1)
		go func() {
			for {
				_, raw, err := conn.Read(ctx)
				if err != nil {
					closedCleanly <- websocket.CloseStatus(err)
					readDone <- err
					return
				}
				var resp client.ResponseFrame
				if err := json.Unmarshal(raw, &resp); err != nil {
					continue
				}
				mu.Lock()
				results[resp.RequestID] = resp
				durations[resp.RequestID] = time.Since(startTimes[resp.RequestID])
				n := len(results)
				mu.Unlock()
				if n == totalReqs {
					close(allDone)
				}
			}
		}()

		// Send 20 requests concurrently (req-0 slow 400ms, req-1..19 fast 5ms).
		for i := 0; i < totalReqs; i++ {
			reqID := fmt.Sprintf("req-%d", i)
			subpath := "/fast"
			if i == 0 {
				subpath = "/slow"
			}
			mu.Lock()
			startTimes[reqID] = time.Now()
			mu.Unlock()
			payload, _ := json.Marshal(client.RequestFrame{
				Type:      client.FrameTypeHTTPRequest,
				RequestID: reqID,
				Method:    http.MethodPost,
				Subpath:   subpath,
				BodyB64:   base64.StdEncoding.EncodeToString([]byte(reqID)),
			})
			if err := conn.Write(ctx, websocket.MessageText, payload); err != nil {
				serverErr = err
				return
			}
		}

		<-readDone
	}))
	defer wsSrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	tc := client.NewTunnelClient(client.TunnelOptions{
		ServerURL:    wsSrv.URL,
		Token:        "ht_live_test",
		EndpointSlug: "demo",
		Workers:      client.MaxConcurrentForwards,
		ForwardFunc: func(workCtx context.Context, req client.RequestFrame) client.ResponseFrame {
			if req.Subpath == "/slow" {
				select {
				case <-time.After(400 * time.Millisecond):
				case <-workCtx.Done():
					return client.ResponseFrame{Error: "canceled"}
				}
			} else {
				time.Sleep(5 * time.Millisecond)
			}
			return client.ResponseFrame{
				StatusCode: http.StatusOK,
				BodyB64:    req.BodyB64,
				DurationMS: 5,
			}
		},
	})

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- tc.Run(ctx)
	}()

	select {
	case <-allDone:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for 20 multiplexed responses")
	}

	if serverErr != nil {
		t.Fatalf("server write error: %v", serverErr)
	}

	mu.Lock()
	for i := 1; i < totalReqs; i++ {
		id := fmt.Sprintf("req-%d", i)
		if d := durations[id]; d >= 200*time.Millisecond {
			mu.Unlock()
			t.Fatalf("fast request %s took %v (>= 200ms)", id, d)
		}
		if results[id].StatusCode != http.StatusOK {
			mu.Unlock()
			t.Fatalf("unexpected status for %s: %+v", id, results[id])
		}
	}
	mu.Unlock()

	// Cancel context and verify clean 1000 close and nil Run return.
	cancel()
	select {
	case err := <-runErrCh:
		if err != nil {
			t.Fatalf("expected nil on clean cancel, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("TunnelClient.Run did not exit cleanly after cancel")
	}

	select {
	case code := <-closedCleanly:
		if code != websocket.StatusNormalClosure {
			t.Fatalf("expected StatusNormalClosure (1000) from CLI, got %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("server did not observe CLI close")
	}
}

func TestTunnelClientStopsOnFatalCloseCodes(t *testing.T) {
	cases := []struct {
		name string
		code websocket.StatusCode
	}{
		{"superseded_4001", client.CloseCodeSuperseded},
		{"invalid_token_4002", client.CloseCodeInvalidToken},
		{"not_owned_4003", client.CloseCodeEndpointNotOwned},
	}

	for _, tcCase := range cases {
		t.Run(tcCase.name, func(t *testing.T) {
			var dials atomic.Int32
			wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				dials.Add(1)
				conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
				if err != nil {
					return
				}
				_ = conn.Close(tcCase.code, "fatal test close")
			}))
			defer wsSrv.Close()

			cli := client.NewTunnelClient(client.TunnelOptions{
				ServerURL:    wsSrv.URL,
				Token:        "ht_live_x",
				EndpointSlug: "ep",
				BaseBackoff:  10 * time.Millisecond,
				MaxBackoff:   50 * time.Millisecond,
				ForwardFunc: func(_ context.Context, _ client.RequestFrame) client.ResponseFrame {
					return client.ResponseFrame{StatusCode: 200}
				},
			})

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			err := cli.Run(ctx)

			var fatalErr *client.FatalTunnelError
			if !errors.As(err, &fatalErr) || fatalErr.Code != tcCase.code {
				t.Fatalf("expected FatalTunnelError code=%d, got %v", tcCase.code, err)
			}
			if got := dials.Load(); got != 1 {
				t.Fatalf("expected exactly 1 dial (no retry on fatal close), got %d", got)
			}
		})
	}
}

func TestTunnelClientReconnectsOnTransientDrop(t *testing.T) {
	var dials atomic.Int32
	secondConnected := make(chan struct{})

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := dials.Add(1)
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		if n == 1 {
			_ = conn.Close(websocket.StatusGoingAway, "transient restart")
			return
		}
		close(secondConnected)
		_, _, _ = conn.Read(r.Context())
	}))
	defer wsSrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cli := client.NewTunnelClient(client.TunnelOptions{
		ServerURL:    wsSrv.URL,
		Token:        "ht_live_x",
		EndpointSlug: "ep",
		BaseBackoff:  20 * time.Millisecond,
		MaxBackoff:   100 * time.Millisecond,
		ForwardFunc: func(_ context.Context, _ client.RequestFrame) client.ResponseFrame {
			return client.ResponseFrame{StatusCode: 200}
		},
	})

	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()

	select {
	case <-secondConnected:
	case <-time.After(3 * time.Second):
		t.Fatalf("CLI did not reconnect after transient drop")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("expected nil on cancel, got %v", err)
	}
}

func TestTunnelClientQueueSaturationKeepsPingAlive(t *testing.T) {
	releaseWorker := make(chan struct{})
	saturatedCh := make(chan client.ResponseFrame, 1)
	pingOK := make(chan error, 1)

	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer conn.CloseNow()

		ctx := r.Context()
		go func() {
			for {
				_, raw, err := conn.Read(ctx)
				if err != nil {
					return
				}
				var resp client.ResponseFrame
				if json.Unmarshal(raw, &resp) == nil && resp.Error != "" {
					select {
					case saturatedCh <- resp:
					default:
					}
				}
			}
		}()

		// Workers=1, QueueSize=1: send 3 requests -> #1 active, #2 queued, #3 saturated!
		for i := 1; i <= 3; i++ {
			payload, _ := json.Marshal(client.RequestFrame{
				Type:      client.FrameTypeHTTPRequest,
				RequestID: fmt.Sprintf("sat-%d", i),
				Method:    http.MethodPost,
			})
			_ = conn.Write(ctx, websocket.MessageText, payload)
		}

		// Ping must STILL succeed immediately even while worker & queue are completely full!
		pCtx, pCancel := context.WithTimeout(ctx, 1*time.Second)
		pingOK <- conn.Ping(pCtx)
		pCancel()
		<-ctx.Done()
	}))
	defer wsSrv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cli := client.NewTunnelClient(client.TunnelOptions{
		ServerURL:     wsSrv.URL,
		Token:         "ht_live_x",
		EndpointSlug:  "ep",
		Workers:       1,
		QueueSize:     1,
		ShutdownGrace: 100 * time.Millisecond,
		ForwardFunc: func(workCtx context.Context, _ client.RequestFrame) client.ResponseFrame {
			select {
			case <-releaseWorker:
			case <-workCtx.Done():
			}
			return client.ResponseFrame{StatusCode: 200}
		},
	})

	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()

	select {
	case resp := <-saturatedCh:
		if resp.Error == "" {
			t.Fatalf("expected saturation error frame")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("did not receive queue saturation error frame")
	}

	select {
	case err := <-pingOK:
		if err != nil {
			t.Fatalf("Ping failed while CLI worker queue was saturated: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for Ping check")
	}

	close(releaseWorker)
	cancel()
	<-done
}

func TestNextBackoffBounds(t *testing.T) {
	base := 1 * time.Second
	maxDelay := 30 * time.Second
	for attempt := 0; attempt < 10; attempt++ {
		d := client.NextBackoff(attempt, base, maxDelay)
		if d < 750*time.Millisecond || d > maxDelay {
			t.Fatalf("attempt %d backoff %v out of expected bounds [750ms, %v]", attempt, d, maxDelay)
		}
	}
}
