package tunnel_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

type memBufferStore struct {
	mu        sync.Mutex
	maxEvents int
	queues    map[string][]string
}

func newMemBufferStore(maxEvents int) *memBufferStore {
	if maxEvents <= 0 {
		maxEvents = tunnel.DefaultBufferMaxEvents
	}
	return &memBufferStore{
		maxEvents: maxEvents,
		queues:    make(map[string][]string),
	}
}

func (b *memBufferStore) Push(_ context.Context, endpointID, eventID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	q := append(b.queues[endpointID], eventID)
	if len(q) > b.maxEvents {
		q = q[len(q)-b.maxEvents:]
	}
	b.queues[endpointID] = q
	return nil
}

func (b *memBufferStore) Pop(_ context.Context, endpointID string) (string, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	q := b.queues[endpointID]
	if len(q) == 0 {
		return "", false, nil
	}
	val := q[0]
	b.queues[endpointID] = q[1:]
	return val, true, nil
}

func (b *memBufferStore) RequeueFront(_ context.Context, endpointID, eventID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	q := append([]string{eventID}, b.queues[endpointID]...)
	if len(q) > b.maxEvents {
		q = q[:b.maxEvents]
	}
	b.queues[endpointID] = q
	return nil
}

func (b *memBufferStore) Len(_ context.Context, endpointID string) (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return int64(len(b.queues[endpointID])), nil
}

func (b *memBufferStore) LenMap(_ context.Context, endpointIDs []string) (map[string]int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]int64, len(endpointIDs))
	for _, id := range endpointIDs {
		out[id] = int64(len(b.queues[id]))
	}
	return out, nil
}

type memDrainEventStore struct {
	mu     sync.Mutex
	events map[string]*db.Event
	ep     *db.Endpoint
}

func (s *memDrainEventStore) GetEventByID(_ context.Context, id string) (*db.Event, *db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.events[id]
	if !ok {
		return nil, nil, db.ErrNotFound
	}
	cp := *ev
	cp.RawBody = append([]byte(nil), ev.RawBody...)
	return &cp, s.ep, nil
}

func (s *memDrainEventStore) UpdateEventDeliveryState(_ context.Context, eventID, state string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev, ok := s.events[eventID]; ok {
		ev.DeliveryState = state
	}
	return nil
}

func (s *memDrainEventStore) stateOf(eventID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev, ok := s.events[eventID]; ok {
		return ev.DeliveryState
	}
	return ""
}

func TestBufferCapAndOldestEviction(t *testing.T) {
	buf := newMemBufferStore(3)
	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		_ = buf.Push(ctx, "ep-1", fmt.Sprintf("evt-%d", i))
	}
	n, _ := buf.Len(ctx, "ep-1")
	if n != 3 {
		t.Fatalf("expected buffer len 3 after cap eviction, got %d", n)
	}
	var got []string
	for {
		id, ok, _ := buf.Pop(ctx, "ep-1")
		if !ok {
			break
		}
		got = append(got, id)
	}
	want := []string{"evt-3", "evt-4", "evt-5"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("expected newest 3 events %v, got %v", want, got)
	}
}

func TestOfflineBufferAndReconnectAutoDrain(t *testing.T) {
	gin.SetMode(gin.TestMode)

	userID := "usr-drain"
	ep := &db.Endpoint{ID: "ep-drain", UserID: &userID, Slug: "drain-ep", Name: "Drain"}

	tStore := newMemTunnelStore()
	tStore.addToken("ht_live_drain", &db.User{ID: userID, GitHubHandle: "drainer"})
	tStore.addEndpoint(ep)

	attempts := &memAttemptStore{}
	presence := newMemPresenceStore()
	buf := newMemBufferStore(500)
	evStore := &memDrainEventStore{events: make(map[string]*db.Event), ep: ep}

	// Queue 5 real events + 1 missing (deleted/expired) event ID to verify clean skip without stalling.
	ctx := context.Background()
	_ = buf.Push(ctx, ep.ID, "evt-missing-deleted")
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("evt-%d", i)
		evStore.events[id] = &db.Event{
			ID:            id,
			EndpointID:    ep.ID,
			Method:        http.MethodPost,
			Subpath:       fmt.Sprintf("/hook/%d", i),
			Headers:       map[string][]string{"Content-Type": {"application/json"}},
			RawBody:       []byte(fmt.Sprintf(`{"n":%d}`, i)),
			DeliveryState: "buffered",
		}
		_ = buf.Push(ctx, ep.ID, id)
	}

	var drainer *tunnel.Drainer
	hub := tunnel.NewHub(tStore, attempts, presence, tunnel.HubOptions{
		ForwardTimeout: 5 * time.Second,
		OnConnect: func(endpointID string) {
			if drainer != nil {
				drainer.Trigger(endpointID)
			}
		},
	})
	drainer = tunnel.NewDrainer(hub, buf, evStore, nil, tunnel.DrainerOptions{
		Concurrency:  5,
		PaceInterval: 10 * time.Millisecond,
	})

	r := gin.New()
	r.GET("/ws/tunnel", hub.ServeWS)
	srv := httptest.NewServer(r)
	defer func() {
		sdCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = drainer.Shutdown(sdCtx)
		_ = hub.Shutdown(sdCtx)
		srv.Close()
	}()

	var inFlight, maxObserved atomic.Int32
	var deliveredCount atomic.Int32

	conn, _, err := dialTunnel(t, srv, ep.Slug, "ht_live_drain")
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	cliCtx, cliCancel := context.WithCancel(context.Background())
	cliDone := runMockCLI(cliCtx, conn, func(_ context.Context, req tunnel.RequestFrame) tunnel.ResponseFrame {
		cur := inFlight.Add(1)
		for {
			prev := maxObserved.Load()
			if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		inFlight.Add(-1)
		deliveredCount.Add(1)
		return tunnel.ResponseFrame{
			StatusCode: http.StatusOK,
			BodyB64:    base64.StdEncoding.EncodeToString([]byte("drained")),
			DurationMS: 15,
		}
	})
	defer func() {
		cliCancel()
		_ = conn.CloseNow()
		<-cliDone
	}()

	// Wait until all 5 events are delivered and buffer is empty.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		n, _ := buf.Len(ctx, ep.ID)
		if deliveredCount.Load() == 5 && n == 0 && len(attempts.snapshot()) == 5 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if got := deliveredCount.Load(); got != 5 {
		t.Fatalf("expected 5 drained events, got %d", got)
	}
	if n, _ := buf.Len(ctx, ep.ID); n != 0 {
		t.Fatalf("expected empty buffer after drain, got len=%d", n)
	}
	if maxC := maxObserved.Load(); maxC > 5 {
		t.Fatalf("drain concurrency exceeded cap 5: observed %d", maxC)
	}
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("evt-%d", i)
		if st := evStore.stateOf(id); st != "delivered" {
			t.Fatalf("expected event %s delivery_state=delivered, got %q", id, st)
		}
	}
	recs := attempts.snapshot()
	if len(recs) != 5 {
		t.Fatalf("expected 5 buffer_drain attempts, got %d", len(recs))
	}
	for _, a := range recs {
		if a.TriggerType != "buffer_drain" || a.Status != "success" {
			t.Fatalf("unexpected attempt: %+v", a)
		}
	}
}

type scriptForwarder struct {
	mu      sync.Mutex
	online  bool
	fn      func(ctx context.Context, epID string, req tunnel.RequestFrame) (*tunnel.ForwardResult, error)
}

func (f *scriptForwarder) IsOnline(_ context.Context, _ string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.online
}

func (f *scriptForwarder) setOnline(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.online = v
}

func (f *scriptForwarder) Forward(ctx context.Context, epID string, req tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
	return f.fn(ctx, epID, req)
}

func TestDrainerMidDrainDisconnectRequeuesAndRetriggersOnSupersede(t *testing.T) {
	ep := &db.Endpoint{ID: "ep-requeue", Slug: "rq"}
	buf := newMemBufferStore(500)
	evStore := &memDrainEventStore{events: make(map[string]*db.Event), ep: ep}

	ctx := context.Background()
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("evt-%d", i)
		evStore.events[id] = &db.Event{
			ID:            id,
			EndpointID:    ep.ID,
			Method:        http.MethodPost,
			RawBody:       []byte("x"),
			DeliveryState: "buffered",
		}
		_ = buf.Push(ctx, ep.ID, id)
	}

	var callNum atomic.Int32
	delivered := make(map[string]int)
	var delivMu sync.Mutex

	var drainer *tunnel.Drainer
	fwd := &scriptForwarder{online: true}
	fwd.fn = func(_ context.Context, _ string, req tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
		n := callNum.Add(1)
		// Call 1 returns ErrTunnelSaturated -> must re-queue!
		if n == 1 {
			return nil, tunnel.ErrTunnelSaturated
		}
		// Call 2 simulates mid-drain disconnect while CLI #2 simultaneously connects & retriggers!
		if n == 2 {
			drainer.Trigger(ep.ID) // sets retrigger[ep.ID] BEFORE drainOnce exits with disconnected=true!
			return nil, tunnel.ErrTunnelOffline
		}
		delivMu.Lock()
		delivered[req.EventID]++
		delivMu.Unlock()
		return &tunnel.ForwardResult{StatusCode: 200, AttemptStatus: "success"}, nil
	}

	drainer = tunnel.NewDrainer(fwd, buf, evStore, nil, tunnel.DrainerOptions{
		Concurrency:  1,
		PaceInterval: 0,
	})
	defer func() {
		sdCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = drainer.Shutdown(sdCtx)
	}()

	drainer.Trigger(ep.ID)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		delivMu.Lock()
		got := len(delivered)
		delivMu.Unlock()
		n, _ := buf.Len(ctx, ep.ID)
		if got == 4 && n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	delivMu.Lock()
	defer delivMu.Unlock()
	if len(delivered) != 4 {
		t.Fatalf("expected all 4 events delivered after saturation + supersede retrigger, got %v", delivered)
	}
	for id, count := range delivered {
		if count != 1 {
			t.Fatalf("expected event %s delivered exactly once, got %d", id, count)
		}
	}
	if n, _ := buf.Len(ctx, ep.ID); n != 0 {
		t.Fatalf("expected buffer empty, got %d", n)
	}
}

func TestDrainerShutdownStopsPopAndCompletesInFlight(t *testing.T) {
	ep := &db.Endpoint{ID: "ep-sd-drain", Slug: "sd"}
	buf := newMemBufferStore(500)
	evStore := &memDrainEventStore{events: make(map[string]*db.Event), ep: ep}

	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("evt-%d", i)
		evStore.events[id] = &db.Event{ID: id, EndpointID: ep.ID, Method: http.MethodPost, DeliveryState: "buffered"}
		_ = buf.Push(ctx, ep.ID, id)
	}

	startedFirst := make(chan struct{})
	releaseFirst := make(chan struct{})
	var completed atomic.Int32

	fwd := &scriptForwarder{online: true}
	fwd.fn = func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
		select {
		case startedFirst <- struct{}{}:
		default:
		}
		<-releaseFirst
		completed.Add(1)
		return &tunnel.ForwardResult{StatusCode: 200, AttemptStatus: "success"}, nil
	}

	drainer := tunnel.NewDrainer(fwd, buf, evStore, nil, tunnel.DrainerOptions{
		Concurrency:  1,
		PaceInterval: 0,
	})
	drainer.Trigger(ep.ID)
	<-startedFirst

	shutdownDone := make(chan error, 1)
	go func() {
		sdCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		shutdownDone <- drainer.Shutdown(sdCtx)
	}()

	time.Sleep(30 * time.Millisecond)
	close(releaseFirst)

	if err := <-shutdownDone; err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shutdown returned unexpected error: %v", err)
	}
	if got := completed.Load(); got != 1 {
		t.Fatalf("expected only 1 in-flight event completed during shutdown, got %d", got)
	}
	if rem, _ := buf.Len(ctx, ep.ID); rem != 4 {
		t.Fatalf("expected remaining 4 events untouched in buffer, got %d", rem)
	}
}
