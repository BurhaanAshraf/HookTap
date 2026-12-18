package tunnel_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

type memTunnelStore struct {
	mu        sync.Mutex
	tokens    map[string]*db.User
	endpoints map[string]*db.Endpoint
}

func newMemTunnelStore() *memTunnelStore {
	return &memTunnelStore{
		tokens:    make(map[string]*db.User),
		endpoints: make(map[string]*db.Endpoint),
	}
}

func (s *memTunnelStore) addToken(rawToken string, u *db.User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[string(crypto.HashToken(rawToken))] = u
}

func (s *memTunnelStore) addEndpoint(ep *db.Endpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endpoints[ep.Slug] = ep
}

func (s *memTunnelStore) GetUserByCLITokenHash(_ context.Context, tokenHash []byte) (*db.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.tokens[string(tokenHash)]
	if !ok {
		return nil, db.ErrNotFound
	}
	return u, nil
}

func (s *memTunnelStore) GetEndpointBySlug(_ context.Context, slug string) (*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.endpoints[slug]
	if !ok {
		return nil, db.ErrNotFound
	}
	return ep, nil
}

type memAttemptStore struct {
	mu       sync.Mutex
	attempts []*db.DeliveryAttempt
}

func (s *memAttemptStore) InsertDeliveryAttempt(_ context.Context, a *db.DeliveryAttempt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *a
	cp.ID = fmt.Sprintf("att-%d", len(s.attempts)+1)
	cp.AttemptedAt = time.Now().UTC()
	if a.ResponseBody != nil {
		cp.ResponseBody = append([]byte(nil), a.ResponseBody...)
	}
	s.attempts = append(s.attempts, &cp)
	return nil
}

func (s *memAttemptStore) snapshot() []*db.DeliveryAttempt {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*db.DeliveryAttempt, len(s.attempts))
	copy(out, s.attempts)
	return out
}

type memPresenceEntry struct {
	ownerID string
	sets    int
}

type memPresenceStore struct {
	mu      sync.Mutex
	entries map[string]memPresenceEntry
}

func newMemPresenceStore() *memPresenceStore {
	return &memPresenceStore{entries: make(map[string]memPresenceEntry)}
}

func (p *memPresenceStore) SetOnline(_ context.Context, endpointID, ownerID string, _ time.Duration) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	cur := p.entries[endpointID]
	cur.ownerID = ownerID
	cur.sets++
	p.entries[endpointID] = cur
	return nil
}

// SetOffline mirrors the Redis Lua compare-and-delete: only deletes if ownerID matches.
func (p *memPresenceStore) SetOffline(_ context.Context, endpointID, ownerID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	cur, ok := p.entries[endpointID]
	if ok && cur.ownerID == ownerID {
		delete(p.entries, endpointID)
	}
	return nil
}

func (p *memPresenceStore) IsOnline(_ context.Context, endpointID string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.entries[endpointID]
	return ok, nil
}

func (p *memPresenceStore) OnlineMap(_ context.Context, endpointIDs []string) (map[string]bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]bool, len(endpointIDs))
	for _, id := range endpointIDs {
		_, ok := p.entries[id]
		out[id] = ok
	}
	return out, nil
}

func (p *memPresenceStore) setCount(endpointID string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.entries[endpointID].sets
}

func setupHubServer(t *testing.T, opts tunnel.HubOptions) (*tunnel.Hub, *memTunnelStore, *memAttemptStore, *memPresenceStore, *httptest.Server) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	store := newMemTunnelStore()
	attempts := &memAttemptStore{}
	presence := newMemPresenceStore()
	hub := tunnel.NewHub(store, attempts, presence, opts)

	r := gin.New()
	r.GET("/ws/tunnel", hub.ServeWS)
	srv := httptest.NewServer(r)

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hub.Shutdown(ctx)
		srv.Close()
	})

	return hub, store, attempts, presence, srv
}

func dialTunnel(t *testing.T, srv *httptest.Server, slug, token string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/tunnel?endpoint=" + slug
	headers := http.Header{}
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: headers})
	if err == nil {
		conn.SetReadLimit(tunnel.MaxWireFrameBytes(tunnel.DefaultMaxBodyBytes))
	}
	return conn, resp, err
}

// runMockCLI spawns a lightweight multiplexed WS client forwarding to handlerFn with serialized writes.
func runMockCLI(ctx context.Context, conn *websocket.Conn, handlerFn func(context.Context, tunnel.RequestFrame) tunnel.ResponseFrame) <-chan error {
	done := make(chan error, 1)
	sessCtx, sessCancel := context.WithCancel(ctx)
	sendCh := make(chan []byte, 64)

	var writeWg sync.WaitGroup
	writeWg.Add(1)
	go func() {
		defer writeWg.Done()
		for {
			select {
			case <-sessCtx.Done():
				return
			case data, ok := <-sendCh:
				if !ok {
					return
				}
				wCtx, cancel := context.WithTimeout(sessCtx, 5*time.Second)
				err := conn.Write(wCtx, websocket.MessageText, data)
				cancel()
				if err != nil {
					return
				}
			}
		}
	}()

	go func() {
		defer sessCancel()
		var workWg sync.WaitGroup
		var readErr error
		for {
			_, raw, err := conn.Read(sessCtx)
			if err != nil {
				readErr = err
				break
			}
			var req tunnel.RequestFrame
			if err := json.Unmarshal(raw, &req); err != nil {
				continue
			}
			workWg.Add(1)
			go func(r tunnel.RequestFrame) {
				defer workWg.Done()
				resp := handlerFn(sessCtx, r)
				resp.Type = tunnel.FrameTypeHTTPResponse
				resp.RequestID = r.RequestID
				b, err := json.Marshal(resp)
				if err != nil {
					return
				}
				select {
				case sendCh <- b:
				case <-sessCtx.Done():
				}
			}(req)
		}
		sessCancel()
		workWg.Wait()
		close(sendCh)
		writeWg.Wait()
		done <- readErr
	}()

	return done
}

func waitForOnline(t *testing.T, hub *tunnel.Hub, endpointID string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hub.IsOnline(context.Background(), endpointID) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for endpoint %s to become online", endpointID)
}

func TestTunnelMultiplexingNoHeadOfLineBlocking(t *testing.T) {
	hub, store, attempts, _, srv := setupHubServer(t, tunnel.HubOptions{
		ForwardTimeout: 5 * time.Second,
	})

	userID := "usr-1"
	ep := &db.Endpoint{ID: "ep-1", UserID: &userID, Slug: "mux-ep", Name: "Mux"}
	store.addToken("ht_live_valid", &db.User{ID: userID, GitHubHandle: "alice"})
	store.addEndpoint(ep)

	// Mock local HTTP server: /slow sleeps 2s, /fast returns in 10ms.
	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/slow" {
			time.Sleep(2 * time.Second)
		} else {
			time.Sleep(10 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Connection", "keep-alive, X-Local-Hop")
		w.Header().Set("X-Local-Hop", "must-be-stripped")
		w.Header().Set("X-Echo-Path", r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer localSrv.Close()

	conn, _, err := dialTunnel(t, srv, ep.Slug, "ht_live_valid")
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	cliCtx, cliCancel := context.WithCancel(context.Background())
	defer cliCancel()

	localClient := &http.Client{Timeout: 5 * time.Second}
	cliDone := runMockCLI(cliCtx, conn, func(ctx context.Context, req tunnel.RequestFrame) tunnel.ResponseFrame {
		rawBody, _ := base64.StdEncoding.DecodeString(req.BodyB64)
		httpReq, _ := http.NewRequestWithContext(ctx, req.Method, localSrv.URL+req.Subpath, bytes.NewReader(rawBody))
		resp, err := localClient.Do(httpReq)
		if err != nil {
			return tunnel.ResponseFrame{Error: err.Error()}
		}
		defer resp.Body.Close()
		respBody, _ := io.ReadAll(resp.Body)
		return tunnel.ResponseFrame{
			StatusCode: resp.StatusCode,
			Headers:    resp.Header,
			BodyB64:    base64.StdEncoding.EncodeToString(respBody),
			DurationMS: 10,
		}
	})
	defer func() {
		cliCancel()
		_ = conn.CloseNow()
		<-cliDone
	}()

	waitForOnline(t, hub, ep.ID)

	const totalReqs = 20
	var wg sync.WaitGroup
	fastDurations := make([]time.Duration, totalReqs-1)
	errs := make([]error, totalReqs)

	for i := 0; i < totalReqs; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			subpath := "/fast"
			if idx == 0 {
				subpath = "/slow"
			}
			payload := []byte(fmt.Sprintf(`{"seq":%d,"raw":  true}`, idx))
			start := time.Now()
			res, err := hub.Forward(context.Background(), ep.ID, tunnel.RequestFrame{
				EventID:     fmt.Sprintf("evt-%d", idx),
				TriggerType: "live",
				Method:      http.MethodPost,
				Subpath:     subpath,
				BodyB64:     base64.StdEncoding.EncodeToString(payload),
			})
			elapsed := time.Since(start)
			if err != nil {
				errs[idx] = err
				return
			}
			if res.StatusCode != http.StatusOK || !bytes.Equal(res.Body, payload) {
				errs[idx] = fmt.Errorf("req %d mismatch: status=%d body=%q", idx, res.StatusCode, res.Body)
				return
			}
			if _, hasHop := res.Headers["X-Local-Hop"]; hasHop {
				errs[idx] = fmt.Errorf("req %d leaked Connection-nominated hop-by-hop header", idx)
				return
			}
			if idx > 0 {
				fastDurations[idx-1] = elapsed
			}
		}(i)
	}

	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("request #%d failed: %v", i+1, err)
		}
	}

	for i, d := range fastDurations {
		if d >= 200*time.Millisecond {
			t.Fatalf("fast request #%d took %v (>= 200ms), indicating head-of-line blocking", i+2, d)
		}
	}

	if got := hub.PendingCount(ep.ID); got != 0 {
		t.Fatalf("expected 0 pending requests after completion, got %d", got)
	}
	recorded := attempts.snapshot()
	if len(recorded) != totalReqs {
		t.Fatalf("expected %d recorded delivery_attempts, got %d", totalReqs, len(recorded))
	}
	for _, a := range recorded {
		if a.TriggerType != "live" || a.Status != "success" {
			t.Fatalf("unexpected attempt record: %+v", a)
		}
	}
}

func TestTunnelForwardTimeoutCleansPendingMap(t *testing.T) {
	hub, store, attempts, _, srv := setupHubServer(t, tunnel.HubOptions{
		ForwardTimeout: 150 * time.Millisecond,
	})

	userID := "usr-to"
	ep := &db.Endpoint{ID: "ep-to", UserID: &userID, Slug: "timeout-ep", Name: "Timeout"}
	store.addToken("ht_live_to", &db.User{ID: userID, GitHubHandle: "bob"})
	store.addEndpoint(ep)

	conn, _, err := dialTunnel(t, srv, ep.Slug, "ht_live_to")
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	cliCtx, cliCancel := context.WithCancel(context.Background())
	defer cliCancel()

	// CLI deliberately hangs longer than ForwardTimeout before replying.
	cliDone := runMockCLI(cliCtx, conn, func(ctx context.Context, _ tunnel.RequestFrame) tunnel.ResponseFrame {
		select {
		case <-time.After(600 * time.Millisecond):
			return tunnel.ResponseFrame{StatusCode: 200}
		case <-ctx.Done():
			return tunnel.ResponseFrame{Error: "canceled"}
		}
	})
	defer func() {
		cliCancel()
		_ = conn.CloseNow()
		<-cliDone
	}()

	waitForOnline(t, hub, ep.ID)

	_, err = hub.Forward(context.Background(), ep.ID, tunnel.RequestFrame{
		EventID:     "evt-timeout-1",
		TriggerType: "live",
		Method:      http.MethodPost,
	})
	if !errors.Is(err, tunnel.ErrForwardTimeout) {
		t.Fatalf("expected ErrForwardTimeout, got %v", err)
	}

	if got := hub.PendingCount(ep.ID); got != 0 {
		t.Fatalf("expected 0 leaked entries in pending map after timeout, got %d", got)
	}

	recorded := attempts.snapshot()
	if len(recorded) != 1 || recorded[0].Status != "timeout" || recorded[0].TriggerType != "live" {
		t.Fatalf("expected 1 timeout delivery_attempt, got %+v", recorded)
	}
}

func TestTunnelDuplicateCLISupersedesWith4001(t *testing.T) {
	hub, store, _, presence, srv := setupHubServer(t, tunnel.HubOptions{
		ForwardTimeout: 5 * time.Second,
	})

	userID := "usr-dup"
	ep := &db.Endpoint{ID: "ep-dup", UserID: &userID, Slug: "dup-ep", Name: "Dup"}
	store.addToken("ht_live_dup", &db.User{ID: userID, GitHubHandle: "carol"})
	store.addEndpoint(ep)

	conn1, _, err := dialTunnel(t, srv, ep.Slug, "ht_live_dup")
	if err != nil {
		t.Fatalf("dial cli1: %v", err)
	}
	cli1Ctx, cli1Cancel := context.WithCancel(context.Background())
	defer cli1Cancel()

	inFlightStarted := make(chan struct{})
	cli1Done := runMockCLI(cli1Ctx, conn1, func(ctx context.Context, _ tunnel.RequestFrame) tunnel.ResponseFrame {
		select {
		case inFlightStarted <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return tunnel.ResponseFrame{Error: "canceled"}
	})
	waitForOnline(t, hub, ep.ID)

	// Start an in-flight request on CLI #1 that will be interrupted when CLI #2 connects.
	inFlightErrCh := make(chan error, 1)
	go func() {
		_, fErr := hub.Forward(context.Background(), ep.ID, tunnel.RequestFrame{
			EventID:     "evt-inflight-1",
			TriggerType: "live",
			Method:      http.MethodPost,
		})
		inFlightErrCh <- fErr
	}()
	<-inFlightStarted

	// Connect CLI #2 for the same endpoint.
	conn2, _, err := dialTunnel(t, srv, ep.Slug, "ht_live_dup")
	if err != nil {
		t.Fatalf("dial cli2: %v", err)
	}
	cli2Ctx, cli2Cancel := context.WithCancel(context.Background())
	defer cli2Cancel()
	cli2Done := runMockCLI(cli2Ctx, conn2, func(_ context.Context, _ tunnel.RequestFrame) tunnel.ResponseFrame {
		return tunnel.ResponseFrame{
			StatusCode: http.StatusOK,
			BodyB64:    base64.StdEncoding.EncodeToString([]byte("from-cli-2")),
		}
	})
	defer func() {
		cli2Cancel()
		_ = conn2.CloseNow()
		<-cli2Done
	}()

	// CLI #1 must receive close code 4001.
	select {
	case readErr := <-cli1Done:
		if code := websocket.CloseStatus(readErr); code != tunnel.CloseCodeSuperseded {
			t.Fatalf("expected CLI #1 close status 4001, got %d (err=%v)", code, readErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for CLI #1 to close with 4001")
	}
	cli1Cancel()

	// CLI #1's in-flight Forward must wake immediately (not wait 5s timeout).
	select {
	case fErr := <-inFlightErrCh:
		if !errors.Is(fErr, tunnel.ErrTunnelOffline) {
			t.Fatalf("expected in-flight Forward to wake with ErrTunnelOffline, got %v", fErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("in-flight Forward on evicted CLI #1 did not wake immediately")
	}

	// Give CLI #1's unregister goroutine a moment, then confirm presence key is STILL online (compare-and-delete worked).
	time.Sleep(50 * time.Millisecond)
	if ok, _ := presence.IsOnline(context.Background(), ep.ID); !ok {
		t.Fatalf("evicted CLI #1 teardown deleted superseding CLI #2 presence key")
	}

	// Forward via CLI #2 must succeed cleanly.
	res, err := hub.Forward(context.Background(), ep.ID, tunnel.RequestFrame{
		EventID:     "evt-cli2-1",
		TriggerType: "live",
		Method:      http.MethodPost,
	})
	if err != nil {
		t.Fatalf("forward via CLI #2 failed: %v", err)
	}
	if string(res.Body) != "from-cli-2" {
		t.Fatalf("expected response from CLI #2, got %q", res.Body)
	}
}

func TestTunnelAuthAndOwnershipCloseCodes(t *testing.T) {
	_, store, _, _, srv := setupHubServer(t, tunnel.HubOptions{})

	userA := "usr-a"
	userB := "usr-b"
	store.addToken("ht_live_a", &db.User{ID: userA, GitHubHandle: "alice"})
	store.addToken("ht_live_b", &db.User{ID: userB, GitHubHandle: "bob"})
	store.addEndpoint(&db.Endpoint{ID: "ep-a", UserID: &userA, Slug: "alice-ep", Name: "Alice EP"})
	store.addEndpoint(&db.Endpoint{ID: "ep-sb", IsSandbox: true, Slug: "sb-ep", Name: "Sandbox EP"})

	t.Run("missing_endpoint_query_http_400", func(t *testing.T) {
		resp, err := http.Get(srv.URL + "/ws/tunnel")
		if err != nil {
			t.Fatalf("http get: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", resp.StatusCode)
		}
	})

	t.Run("invalid_token_ws_close_4002", func(t *testing.T) {
		conn, _, err := dialTunnel(t, srv, "alice-ep", "ht_live_revoked")
		if err != nil {
			t.Fatalf("dial failed unexpectedly: %v", err)
		}
		defer conn.CloseNow()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, readErr := conn.Read(ctx)
		if code := websocket.CloseStatus(readErr); code != tunnel.CloseCodeInvalidToken {
			t.Fatalf("expected close code 4002, got %d (err=%v)", code, readErr)
		}
	})

	t.Run("unowned_endpoint_ws_close_4003", func(t *testing.T) {
		conn, _, err := dialTunnel(t, srv, "alice-ep", "ht_live_b")
		if err != nil {
			t.Fatalf("dial failed unexpectedly: %v", err)
		}
		defer conn.CloseNow()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, readErr := conn.Read(ctx)
		if code := websocket.CloseStatus(readErr); code != tunnel.CloseCodeEndpointNotOwned {
			t.Fatalf("expected close code 4003, got %d (err=%v)", code, readErr)
		}
	})

	t.Run("sandbox_endpoint_ws_close_4003", func(t *testing.T) {
		conn, _, err := dialTunnel(t, srv, "sb-ep", "ht_live_a")
		if err != nil {
			t.Fatalf("dial failed unexpectedly: %v", err)
		}
		defer conn.CloseNow()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _, readErr := conn.Read(ctx)
		if code := websocket.CloseStatus(readErr); code != tunnel.CloseCodeEndpointNotOwned {
			t.Fatalf("expected close code 4003 for sandbox endpoint, got %d (err=%v)", code, readErr)
		}
	})
}

func TestTunnelConcurrencyCapAndBodySizeCap(t *testing.T) {
	const maxBody = 300 * 1024 // 300 KiB (well above coder/websocket's 32 KiB default)
	hub, store, attempts, _, srv := setupHubServer(t, tunnel.HubOptions{
		ForwardTimeout:       3 * time.Second,
		MaxBodyBytes:         maxBody,
		MaxInFlightPerTunnel: 2,
	})

	userID := "usr-cap"
	ep := &db.Endpoint{ID: "ep-cap", UserID: &userID, Slug: "cap-ep", Name: "Cap"}
	store.addToken("ht_live_cap", &db.User{ID: userID, GitHubHandle: "dave"})
	store.addEndpoint(ep)

	conn, _, err := dialTunnel(t, srv, ep.Slug, "ht_live_cap")
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	cliCtx, cliCancel := context.WithCancel(context.Background())
	defer cliCancel()

	releaseSlow := make(chan struct{})
	var activeCount atomic.Int32
	twoActive := make(chan struct{}, 1)

	cliDone := runMockCLI(cliCtx, conn, func(ctx context.Context, req tunnel.RequestFrame) tunnel.ResponseFrame {
		switch req.Subpath {
		case "/hold":
			if activeCount.Add(1) == 2 {
				select {
				case twoActive <- struct{}{}:
				default:
				}
			}
			select {
			case <-releaseSlow:
			case <-ctx.Done():
			}
			return tunnel.ResponseFrame{StatusCode: 200}
		case "/oversized-resp":
			big := bytes.Repeat([]byte("Z"), maxBody+1024)
			return tunnel.ResponseFrame{
				StatusCode: 200,
				BodyB64:    base64.StdEncoding.EncodeToString(big),
			}
		default:
			return tunnel.ResponseFrame{
				StatusCode: 200,
				BodyB64:    req.BodyB64,
			}
		}
	})
	defer func() {
		cliCancel()
		_ = conn.CloseNow()
		<-cliDone
	}()
	waitForOnline(t, hub, ep.ID)

	// Hold 2 in-flight requests to hit MaxInFlightPerTunnel = 2.
	var holdWg sync.WaitGroup
	for i := 0; i < 2; i++ {
		holdWg.Add(1)
		go func(idx int) {
			defer holdWg.Done()
			_, _ = hub.Forward(context.Background(), ep.ID, tunnel.RequestFrame{
				EventID: fmt.Sprintf("evt-hold-%d", idx),
				Method:  http.MethodPost,
				Subpath: "/hold",
			})
		}(i)
	}
	<-twoActive

	// 3rd concurrent request must fail fast with ErrTunnelSaturated.
	_, satErr := hub.Forward(context.Background(), ep.ID, tunnel.RequestFrame{
		EventID: "evt-sat",
		Method:  http.MethodPost,
		Subpath: "/echo",
	})
	if !errors.Is(satErr, tunnel.ErrTunnelSaturated) {
		t.Fatalf("expected ErrTunnelSaturated on 3rd concurrent request, got %v", satErr)
	}

	close(releaseSlow)
	holdWg.Wait()

	// Verify 256 KiB binary payload (> 32 KiB default WS read limit) round-trips intact.
	largeBinary := bytes.Repeat([]byte{0x00, 0xff, 0xde, 0xad, 0xbe, 0xef, 0x7f, 0x80}, 32*1024) // 256 KiB
	res, err := hub.Forward(context.Background(), ep.ID, tunnel.RequestFrame{
		EventID: "evt-large",
		Method:  http.MethodPost,
		Subpath: "/echo",
		BodyB64: base64.StdEncoding.EncodeToString(largeBinary),
	})
	if err != nil {
		t.Fatalf("256 KiB binary forward failed: %v", err)
	}
	if !bytes.Equal(res.Body, largeBinary) {
		t.Fatalf("256 KiB binary body corrupted: got len=%d want len=%d", len(res.Body), len(largeBinary))
	}

	// Verify oversized decoded response is rejected safely.
	_, bigErr := hub.Forward(context.Background(), ep.ID, tunnel.RequestFrame{
		EventID: "evt-big-resp",
		Method:  http.MethodPost,
		Subpath: "/oversized-resp",
	})
	if !errors.Is(bigErr, tunnel.ErrResponseTooLarge) {
		t.Fatalf("expected ErrResponseTooLarge, got %v", bigErr)
	}

	if hub.PendingCount(ep.ID) != 0 {
		t.Fatalf("expected 0 pending requests, got %d", hub.PendingCount(ep.ID))
	}
	// Verify saturation recorded a network_error delivery attempt.
	foundSat := false
	for _, a := range attempts.snapshot() {
		if a.EventID == "evt-sat" && a.Status == "network_error" {
			foundSat = true
		}
	}
	if !foundSat {
		t.Fatalf("expected saturation attempt recorded as network_error")
	}
}

func TestTunnelHeartbeatPingPongAndTimeout(t *testing.T) {
	hub, store, _, presence, srv := setupHubServer(t, tunnel.HubOptions{
		PingInterval: 40 * time.Millisecond,
		PongTimeout:  50 * time.Millisecond,
		PresenceTTL:  2 * time.Second,
	})

	userID := "usr-hb"
	ep := &db.Endpoint{ID: "ep-hb", UserID: &userID, Slug: "hb-ep", Name: "Heartbeat"}
	store.addToken("ht_live_hb", &db.User{ID: userID, GitHubHandle: "erin"})
	store.addEndpoint(ep)

	// 1. Healthy client actively reading (auto-pongs) refreshes presence TTL multiple times.
	conn, _, err := dialTunnel(t, srv, ep.Slug, "ht_live_hb")
	if err != nil {
		t.Fatalf("dial healthy: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := runMockCLI(ctx, conn, func(_ context.Context, _ tunnel.RequestFrame) tunnel.ResponseFrame {
		return tunnel.ResponseFrame{StatusCode: 200}
	})
	waitForOnline(t, hub, ep.ID)

	time.Sleep(150 * time.Millisecond)
	if sets := presence.setCount(ep.ID); sets < 2 {
		t.Fatalf("expected presence TTL to refresh on pong (>= 2 sets), got %d", sets)
	}
	cancel()
	_ = conn.Close(websocket.StatusNormalClosure, "done")
	<-done

	// Wait for offline cleanup.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && hub.IsOnline(context.Background(), ep.ID) {
		time.Sleep(10 * time.Millisecond)
	}

	// 2. Stalled client (never calls conn.Read, so cannot answer Ping) must be evicted on pong timeout.
	stalledConn, _, err := dialTunnel(t, srv, ep.Slug, "ht_live_hb")
	if err != nil {
		t.Fatalf("dial stalled: %v", err)
	}
	defer stalledConn.CloseNow()
	waitForOnline(t, hub, ep.ID)

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && hub.IsOnline(context.Background(), ep.ID) {
		time.Sleep(15 * time.Millisecond)
	}
	if hub.IsOnline(context.Background(), ep.ID) {
		t.Fatalf("expected stalled client to be disconnected by ping/pong timeout")
	}
}

func TestTunnelGracefulShutdownNoGoroutineLeaks(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := newMemTunnelStore()
	attempts := &memAttemptStore{}
	presence := newMemPresenceStore()
	hub := tunnel.NewHub(store, attempts, presence, tunnel.HubOptions{
		ForwardTimeout: 5 * time.Second,
		PingInterval:   500 * time.Millisecond,
		PongTimeout:    500 * time.Millisecond,
	})

	userID := "usr-sd"
	ep := &db.Endpoint{ID: "ep-sd", UserID: &userID, Slug: "sd-ep", Name: "Shutdown"}
	store.addToken("ht_live_sd", &db.User{ID: userID, GitHubHandle: "frank"})
	store.addEndpoint(ep)

	r := gin.New()
	r.GET("/ws/tunnel", hub.ServeWS)
	srv := httptest.NewServer(r)
	defer srv.Close()

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	conn, _, err := dialTunnel(t, srv, ep.Slug, "ht_live_sd")
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	cliCtx, cliCancel := context.WithCancel(context.Background())
	defer cliCancel()

	inFlightStarted := make(chan struct{})
	cliDone := runMockCLI(cliCtx, conn, func(ctx context.Context, _ tunnel.RequestFrame) tunnel.ResponseFrame {
		select {
		case inFlightStarted <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return tunnel.ResponseFrame{Error: "canceled"}
	})
	waitForOnline(t, hub, ep.ID)

	fwdErrCh := make(chan error, 1)
	go func() {
		_, fErr := hub.Forward(context.Background(), ep.ID, tunnel.RequestFrame{
			EventID: "evt-sd-1",
			Method:  http.MethodPost,
		})
		fwdErrCh <- fErr
	}()
	<-inFlightStarted

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := hub.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("hub shutdown failed: %v", err)
	}

	select {
	case readErr := <-cliDone:
		if code := websocket.CloseStatus(readErr); code != websocket.StatusGoingAway {
			t.Fatalf("expected StatusGoingAway (1001) on shutdown, got %d (err=%v)", code, readErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("CLI did not receive shutdown close")
	}
	cliCancel()

	select {
	case fErr := <-fwdErrCh:
		if !errors.Is(fErr, tunnel.ErrTunnelOffline) {
			t.Fatalf("expected in-flight Forward to fail with ErrTunnelOffline on shutdown, got %v", fErr)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("in-flight Forward did not unblock on shutdown")
	}

	if hub.IsOnline(context.Background(), ep.ID) {
		t.Fatalf("expected endpoint offline after shutdown")
	}
	if hub.PendingCount(ep.ID) != 0 {
		t.Fatalf("expected 0 pending entries after shutdown")
	}

	// Verify goroutines settle back to baseline (allow small slack for httptest server conn cleanup).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("possible goroutine leak: baseline=%d after_shutdown=%d", baseGoroutines, runtime.NumGoroutine())
}
