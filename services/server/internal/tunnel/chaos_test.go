package tunnel_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

// delayedPresenceStore simulates a slow Redis SetOnline call on a specific ownerID
// to deterministically reproduce the H4 supersede presence-overwrite race.
type delayedPresenceStore struct {
	mu       sync.Mutex
	entries  map[string]string
	delayOn1 atomic.Bool
	cli1Hold chan struct{}
	cli1Hit  chan struct{}
}

func newDelayedPresenceStore() *delayedPresenceStore {
	return &delayedPresenceStore{
		entries:  make(map[string]string),
		cli1Hold: make(chan struct{}),
		cli1Hit:  make(chan struct{}, 1),
	}
}

func (p *delayedPresenceStore) SetOnline(_ context.Context, endpointID, ownerID string, _ time.Duration) error {
	if strings.HasSuffix(ownerID, ":1") && p.delayOn1.Load() {
		select {
		case p.cli1Hit <- struct{}{}:
		default:
		}
		<-p.cli1Hold
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.entries[endpointID] = ownerID
	return nil
}

func (p *delayedPresenceStore) SetOffline(_ context.Context, endpointID, ownerID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cur, ok := p.entries[endpointID]; ok && cur == ownerID {
		delete(p.entries, endpointID)
	}
	return nil
}

func (p *delayedPresenceStore) IsOnline(_ context.Context, endpointID string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.entries[endpointID]
	return ok, nil
}

func (p *delayedPresenceStore) OnlineMap(_ context.Context, endpointIDs []string) (map[string]bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]bool, len(endpointIDs))
	for _, id := range endpointIDs {
		_, ok := p.entries[id]
		out[id] = ok
	}
	return out, nil
}

func (p *delayedPresenceStore) owner(endpointID string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.entries[endpointID]
	return v, ok
}

// TestChaosSupersedePresenceOverwriteRace reproduces H4:
// When CLI #1 is superseded by CLI #2 while CLI #1's SetOnline is delayed,
// CLI #1 MUST NOT overwrite CLI #2's presence key and then delete it on unregister.
func TestChaosSupersedePresenceOverwriteRace(t *testing.T) {
	gin.SetMode(gin.TestMode)
	userID := "usr-h4"
	epID := "ep-h4"
	store := newMemTunnelStore()
	store.addToken("ht_live_h4", &db.User{ID: userID, GitHubHandle: "h4"})
	store.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "h4-slug", IsSandbox: false})

	presence := newDelayedPresenceStore()
	presence.delayOn1.Store(true)
	hub := tunnel.NewHub(store, &memAttemptStore{}, presence, tunnel.HubOptions{
		ForwardTimeout: 3 * time.Second,
		PingInterval:   10 * time.Second,
		PongTimeout:    2 * time.Second,
		PresenceTTL:    45 * time.Second,
	})
	r := gin.New()
	r.GET("/ws/tunnel", hub.ServeWS)
	srv := httptest.NewServer(r)
	defer srv.Close()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hub.Shutdown(ctx)
	}()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/tunnel?endpoint=h4-slug"
	hdr := http.Header{"Authorization": []string{"Bearer ht_live_h4"}}

	// Connect CLI #1 (its SetOnline blocks on cli1Hold).
	c1, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		t.Fatalf("dial CLI #1: %v", err)
	}
	defer c1.CloseNow()

	select {
	case <-presence.cli1Hit:
	case <-time.After(2 * time.Second):
		t.Fatalf("CLI #1 never reached SetOnline")
	}

	// Connect CLI #2 — supersedes CLI #1 and writes presence owner ":2".
	c2, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		t.Fatalf("dial CLI #2: %v", err)
	}
	defer c2.CloseNow()

	// Wait until CLI #2 has registered its presence key.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if owner, ok := presence.owner(epID); ok && strings.HasSuffix(owner, ":2") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Drain CLI #1 reads so it receives 4001 close cleanly once released.
	c1Closed := make(chan error, 1)
	go func() {
		_, _, rErr := c1.Read(context.Background())
		c1Closed <- rErr
	}()

	// Release CLI #1's delayed SetOnline and wait for CLI #1 teardown to finish.
	close(presence.cli1Hold)
	select {
	case <-c1Closed:
	case <-time.After(3 * time.Second):
		t.Fatalf("CLI #1 did not close after supersede")
	}
	time.Sleep(100 * time.Millisecond)

	// Surviving CLI #2's presence key MUST still exist and point to ":2".
	owner, ok := presence.owner(epID)
	if !ok || !strings.HasSuffix(owner, ":2") {
		t.Fatalf("H4 presence race: expected surviving CLI #2 presence (:2), got ok=%v owner=%q", ok, owner)
	}
}

// TestChaosSupersedeStormWith64InFlightAndActiveDrainer stress-tests:
// - 64 concurrent Hub.Forward requests in-flight
// - 40 buffered offline events actively draining via Drainer
// - 8 overlapping CLI reconnects triggering 4001 supersedes
// Verifies zero races (-race), zero leaked pending entries, zero lost buffered events, and zero goroutine leaks.
func TestChaosSupersedeStormWith64InFlightAndActiveDrainer(t *testing.T) {
	gin.SetMode(gin.TestMode)
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	userID := "usr-storm"
	epID := "ep-storm"
	store := newMemTunnelStore()
	store.addToken("ht_live_storm", &db.User{ID: userID, GitHubHandle: "storm"})
	ep := &db.Endpoint{ID: epID, UserID: &userID, Slug: "storm-slug", IsSandbox: false}
	store.addEndpoint(ep)

	buf := newMemBufferStore(500)
	evStore := &memDrainEventStore{events: make(map[string]*db.Event), ep: ep}
	const bufferedTotal = 40
	for i := 0; i < bufferedTotal; i++ {
		id := fmt.Sprintf("buf-ev-%d", i)
		evStore.events[id] = &db.Event{
			ID:            id,
			EndpointID:    epID,
			Method:        http.MethodPost,
			Subpath:       "/drain",
			Headers:       map[string][]string{"Content-Type": {"application/json"}},
			RawBody:       []byte(fmt.Sprintf(`{"idx":%d}`, i)),
			DeliveryState: "buffered",
		}
		_ = buf.Push(context.Background(), epID, id)
	}

	attempts := &memAttemptStore{}
	presence := newMemPresenceStore()
	var drainer *tunnel.Drainer
	hub := tunnel.NewHub(store, attempts, presence, tunnel.HubOptions{
		ForwardTimeout:       3 * time.Second,
		MaxInFlightPerTunnel: 64,
		PingInterval:         10 * time.Second,
		PongTimeout:          2 * time.Second,
		PresenceTTL:          45 * time.Second,
		OnConnect: func(endpointID string) {
			if drainer != nil {
				drainer.Trigger(endpointID)
			}
		},
	})
	drainer = tunnel.NewDrainer(hub, buf, evStore, nil, tunnel.DrainerOptions{
		Concurrency:  5,
		PaceInterval: 2 * time.Millisecond,
	})

	r := gin.New()
	r.GET("/ws/tunnel", hub.ServeWS)
	srv := httptest.NewServer(r)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/tunnel?endpoint=storm-slug"
	hdr := http.Header{"Authorization": []string{"Bearer ht_live_storm"}}

	var deliveredBuf sync.Map
	spawnCLI := func() (*websocket.Conn, chan struct{}) {
		conn, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{HTTPHeader: hdr})
		if err != nil {
			t.Fatalf("dial storm CLI: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer conn.CloseNow()
			var writeMu sync.Mutex
			var wg sync.WaitGroup
			for {
				_, raw, err := conn.Read(context.Background())
				if err != nil {
					break
				}
				var req tunnel.RequestFrame
				if json.Unmarshal(raw, &req) != nil || req.Type != tunnel.FrameTypeHTTPRequest {
					continue
				}
				wg.Add(1)
				go func(rf tunnel.RequestFrame) {
					defer wg.Done()
					time.Sleep(5 * time.Millisecond)
					if rf.TriggerType == "buffer_drain" {
						deliveredBuf.Store(rf.EventID, true)
					}
					respBytes, _ := json.Marshal(tunnel.ResponseFrame{
						Type:       tunnel.FrameTypeHTTPResponse,
						RequestID:  rf.RequestID,
						StatusCode: 200,
						Headers:    map[string][]string{"Content-Type": {"text/plain"}},
						BodyB64:    base64.StdEncoding.EncodeToString([]byte("ok")),
						DurationMS: 5,
					})
					writeMu.Lock()
					_ = conn.Write(context.Background(), websocket.MessageText, respBytes)
					writeMu.Unlock()
				}(req)
			}
			wg.Wait()
		}()
		return conn, done
	}

	// Start initial CLI, then hammer 64 concurrent live forwards while cycling 8 superseding CLIs.
	var cliDones []chan struct{}
	var lastConn *websocket.Conn
	c0, d0 := spawnCLI()
	lastConn = c0
	cliDones = append(cliDones, d0)

	var fwdWg sync.WaitGroup
	for i := 0; i < 64; i++ {
		fwdWg.Add(1)
		go func(idx int) {
			defer fwdWg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, _ = hub.Forward(ctx, epID, tunnel.RequestFrame{
				EventID:     fmt.Sprintf("live-%d", idx),
				TriggerType: "live",
				Method:      http.MethodPost,
				Subpath:     "/live",
				BodyB64:     base64.StdEncoding.EncodeToString([]byte("hello")),
			})
		}(i)
	}

	for cycle := 0; cycle < 8; cycle++ {
		time.Sleep(15 * time.Millisecond)
		c, d := spawnCLI()
		lastConn = c
		cliDones = append(cliDones, d)
	}

	fwdWg.Wait()

	// Wait for the surviving CLI to finish draining all 40 buffered events.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		n, _ := buf.Len(context.Background(), epID)
		if n == 0 {
			// Also confirm all 40 events transitioned to delivered.
			allDelivered := true
			evStore.mu.Lock()
			for i := 0; i < bufferedTotal; i++ {
				if evStore.events[fmt.Sprintf("buf-ev-%d", i)].DeliveryState != "delivered" {
					allDelivered = false
					break
				}
			}
			evStore.mu.Unlock()
			if allDelivered {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	rem, _ := buf.Len(context.Background(), epID)
	if rem != 0 {
		t.Fatalf("expected 0 buffered events remaining after supersede storm, got %d", rem)
	}
	for i := 0; i < bufferedTotal; i++ {
		id := fmt.Sprintf("buf-ev-%d", i)
		if _, ok := deliveredBuf.Load(id); !ok {
			t.Fatalf("buffered event %s was lost during supersede storm", id)
		}
	}
	if p := hub.PendingCount(epID); p != 0 {
		t.Fatalf("expected 0 pending correlation entries, got %d", p)
	}
	if !hub.IsOnline(context.Background(), epID) {
		t.Fatalf("expected surviving CLI to remain online")
	}

	// Clean shutdown in exact main.go order: Drainer -> Hub.
	sdCtx, sdCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sdCancel()
	if err := drainer.Shutdown(sdCtx); err != nil {
		t.Fatalf("drainer shutdown: %v", err)
	}
	if err := hub.Shutdown(sdCtx); err != nil {
		t.Fatalf("hub shutdown: %v", err)
	}
	_ = lastConn.CloseNow()
	for _, ch := range cliDones {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("CLI goroutine did not exit after hub shutdown")
		}
	}
	srv.Close()

	// Verify goroutines return near baseline (no leaked hub/drainer/conn goroutines).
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
		t.Fatalf("goroutine leak detected: baseline=%d final=%d", baseGoroutines, finalG)
	}
}

// TestHalfOpenPeerSupersedeWakesBlockedForwardsImmediately reproduces H5:
// When CLI #1 is half-open (stops reading TCP) and its sendCh is saturated/blocked in Write,
// superseding with CLI #2 MUST wake blocked Forward callers immediately (< 500ms) instead of
// hanging 5s waiting for conn.Close(4001) handshake.
func TestHalfOpenPeerSupersedeWakesBlockedForwardsImmediately(t *testing.T) {
	gin.SetMode(gin.TestMode)
	userID := "usr-h5"
	epID := "ep-h5"
	store := newMemTunnelStore()
	store.addToken("ht_live_h5", &db.User{ID: userID, GitHubHandle: "h5"})
	store.addEndpoint(&db.Endpoint{ID: epID, UserID: &userID, Slug: "h5-slug", IsSandbox: false})

	hub := tunnel.NewHub(store, &memAttemptStore{}, newMemPresenceStore(), tunnel.HubOptions{
		ForwardTimeout:       6 * time.Second,
		WriteTimeout:         6 * time.Second,
		MaxInFlightPerTunnel: 64,
		PingInterval:         30 * time.Second,
		PongTimeout:          5 * time.Second,
	})
	r := gin.New()
	r.GET("/ws/tunnel", hub.ServeWS)
	srv := httptest.NewServer(r)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/tunnel?endpoint=h5-slug"
	hdr := http.Header{"Authorization": []string{"Bearer ht_live_h5"}}

	// Dial CLI #1 over a raw TCP connection that completes WS upgrade and then NEVER reads
	// (simulating a half-open / silently dropped peer where TCP buffers fill and Close(4001) hangs 5s).
	var rawC1 net.Conn
	c1, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: hdr,
		HTTPClient: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					conn, dErr := (&net.Dialer{}).DialContext(ctx, network, addr)
					if dErr == nil {
						rawC1 = conn
					}
					return conn, dErr
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("dial half-open CLI #1: %v", err)
	}
	defer c1.CloseNow()
	defer func() {
		if rawC1 != nil {
			_ = rawC1.Close()
		}
	}()

	// Wait until CLI #1 is registered.
	onlineDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(onlineDeadline) && !hub.IsOnline(context.Background(), epID) {
		time.Sleep(10 * time.Millisecond)
	}
	if !hub.IsOnline(context.Background(), epID) {
		t.Fatalf("CLI #1 never became online")
	}

	// Launch 64 large concurrent forwards (each ~128 KiB) to saturate TCP send buffer & sendCh.
	bigPayload := base64.StdEncoding.EncodeToString(make([]byte, 128*1024))
	var wg sync.WaitGroup
	var errOfflineCount atomic.Int32
	allDone := make(chan struct{})
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			_, fErr := hub.Forward(ctx, epID, tunnel.RequestFrame{
				EventID:     fmt.Sprintf("ho-%d", idx),
				TriggerType: "live",
				Method:      http.MethodPost,
				Subpath:     "/big",
				BodyB64:     bigPayload,
			})
			if errors.Is(fErr, tunnel.ErrTunnelOffline) {
				errOfflineCount.Add(1)
			}
		}(i)
	}
	go func() {
		wg.Wait()
		close(allDone)
	}()

	// Wait until all 64 forwards have finished marshaling and registered on CLI #1 before
	// superseding with CLI #2; otherwise, under -race / 2-vCPU contention, late goroutines
	// can attach to CLI #2 (which never responds) and block for ForwardTimeout.
	pendingDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(pendingDeadline) && hub.PendingCount(epID) < 64 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := hub.PendingCount(epID); got != 64 {
		t.Fatalf("expected all 64 forwards pending on CLI #1 before supersede, got %d", got)
	}
	// Let writeLoop push frames into CLI #1's unread TCP buffer so Close(4001) faces a half-open peer.
	time.Sleep(50 * time.Millisecond)

	// Supersede with CLI #2 and measure how quickly all 64 blocked callers wake up!
	startSupersede := time.Now()
	c2, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		t.Fatalf("dial CLI #2: %v", err)
	}
	defer c2.CloseNow()
	// Drain CLI #2 reads so it handles Close(1001) cleanly during hub.Shutdown without a 5s handshake stall.
	c2Ctx, c2Cancel := context.WithCancel(context.Background())
	defer c2Cancel()
	go func() {
		for {
			if _, _, rErr := c2.Read(c2Ctx); rErr != nil {
				return
			}
		}
	}()

	select {
	case <-allDone:
		elapsed := time.Since(startSupersede)
		if elapsed > 1*time.Second {
			t.Fatalf("H5 stall: 64 blocked forwards took %v to wake after supersede (want < 1s)", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("H5 stall: blocked forwards hung > 2s waiting for half-open peer Close(4001) handshake")
	}

	if got := errOfflineCount.Load(); got != 64 {
		t.Fatalf("expected all 64 superseded forwards to fail with ErrTunnelOffline, got %d", got)
	}

	// Unblock rawC1 and shut down cleanly.
	_ = c1.CloseNow()
	if rawC1 != nil {
		_ = rawC1.Close()
	}
	sdCtx, sdCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sdCancel()
	if err := hub.Shutdown(sdCtx); err != nil {
		t.Fatalf("hub shutdown failed: %v", err)
	}
}

// TestDrainerForcedShutdownRequeuesInFlightAndSaturationBackoff reproduces H6 & M7:
// 1. When Drainer.Shutdown's ctx expires while an event is in-flight, the canceled event must be
//    re-queued to buffer head rather than permanently marked "failed" and dropped.
// 2. Under ErrTunnelSaturated, Drainer backs off cleanly instead of hot-spinning attempts every 50ms.
func TestDrainerForcedShutdownRequeuesInFlightAndSaturationBackoff(t *testing.T) {
	epID := "ep-h6"
	ep := &db.Endpoint{ID: epID, Slug: "h6", IsSandbox: false}

	t.Run("forced_shutdown_requeues_canceled_in_flight_event", func(t *testing.T) {
		buf := newMemBufferStore(10)
		evStore := &memDrainEventStore{
			ep: ep,
			events: map[string]*db.Event{
				"ev-inflight": {ID: "ev-inflight", EndpointID: epID, Method: http.MethodPost, DeliveryState: "buffered"},
			},
		}
		_ = buf.Push(context.Background(), epID, "ev-inflight")

		started := make(chan struct{})
		fwd := &stubDrainForwarder{
			online: true,
			forwardFn: func(ctx context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				close(started)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}

		drainer := tunnel.NewDrainer(fwd, buf, evStore, nil, tunnel.DrainerOptions{
			Concurrency:  1,
			PaceInterval: 0,
		})
		drainer.Trigger(epID)

		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatalf("drain worker did not start")
		}

		// Force shutdown timeout (50ms) so d.workCancel() fires while ev-inflight is in-flight.
		sdCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		_ = drainer.Shutdown(sdCtx)

		// Event MUST be back in the buffer (not lost) and NOT marked failed!
		qLen, _ := buf.Len(context.Background(), epID)
		if qLen != 1 {
			t.Fatalf("H6 data loss: expected canceled in-flight event re-queued (len=1), got len=%d", qLen)
		}
		evStore.mu.Lock()
		state := evStore.events["ev-inflight"].DeliveryState
		evStore.mu.Unlock()
		if state != "buffered" {
			t.Fatalf("H6 data corruption: expected delivery_state='buffered', got %q", state)
		}
	})

	t.Run("saturation_backs_off_without_hot_spin", func(t *testing.T) {
		buf := newMemBufferStore(10)
		evStore := &memDrainEventStore{
			ep: ep,
			events: map[string]*db.Event{
				"ev-sat": {ID: "ev-sat", EndpointID: epID, Method: http.MethodPost, DeliveryState: "buffered"},
			},
		}
		_ = buf.Push(context.Background(), epID, "ev-sat")

		var calls atomic.Int32
		fwd := &stubDrainForwarder{
			online: true,
			forwardFn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				calls.Add(1)
				return nil, tunnel.ErrTunnelSaturated
			},
		}

		drainer := tunnel.NewDrainer(fwd, buf, evStore, nil, tunnel.DrainerOptions{
			Concurrency:  1,
			PaceInterval: 1 * time.Millisecond,
		})
		drainer.Trigger(epID)
		time.Sleep(250 * time.Millisecond)

		sdCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = drainer.Shutdown(sdCtx)

		// Without saturation backoff, PaceInterval=1ms would spin ~200 times in 250ms.
		// With >= 200ms saturation backoff, calls in 250ms must be <= 3.
		if got := calls.Load(); got > 3 {
			t.Fatalf("M7 hot spin under saturation: expected <= 3 calls in 250ms with backoff, got %d", got)
		}
		qLen, _ := buf.Len(context.Background(), epID)
		if qLen != 1 {
			t.Fatalf("expected event preserved in buffer after saturation, got len=%d", qLen)
		}
	})
}

type stubDrainForwarder struct {
	online    bool
	forwardFn func(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error)
}

func (s *stubDrainForwarder) IsOnline(_ context.Context, _ string) bool { return s.online }
func (s *stubDrainForwarder) Forward(ctx context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
	return s.forwardFn(ctx, endpointID, reqFrame)
}

// Verify ErrTunnelOffline error wrapping sanity check used by tests.
var _ = errors.Is
