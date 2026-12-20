package tunnel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
)

const (
	defaultForwardTimeout       = 25 * time.Second
	defaultMaxInFlightPerTunnel = 64
	defaultPingInterval         = 20 * time.Second
	defaultPongTimeout          = 10 * time.Second
	defaultPresenceTTL          = 45 * time.Second
	defaultWriteTimeout         = 10 * time.Second
	defaultSendQueueSize        = 64
)

var (
	ErrTunnelOffline      = errors.New("tunnel: offline")
	ErrTunnelSaturated    = errors.New("tunnel: max in-flight requests reached")
	ErrForwardTimeout     = errors.New("tunnel: forward timed out")
	ErrLocalForwardFailed = errors.New("tunnel: local forward failed")
	ErrTunnelSuperseded   = errors.New("tunnel: superseded by newer connection")
	ErrHubShuttingDown    = errors.New("tunnel: hub shutting down")
	ErrResponseTooLarge   = errors.New("tunnel: response body exceeds max limit")
)

// Store defines the auth and endpoint lookups needed to authenticate a WebSocket tunnel.
type Store interface {
	GetUserByCLITokenHash(ctx context.Context, tokenHash []byte) (*db.User, error)
	GetEndpointBySlug(ctx context.Context, slug string) (*db.Endpoint, error)
}

// AttemptStore persists webhook delivery attempt records.
type AttemptStore interface {
	InsertDeliveryAttempt(ctx context.Context, a *db.DeliveryAttempt) error
}

// HubOptions configures Tunnel Hub timings, limits, and hooks.
type HubOptions struct {
	ForwardTimeout       time.Duration
	MaxBodyBytes         int64
	MaxInFlightPerTunnel int
	PingInterval         time.Duration
	PongTimeout          time.Duration
	PresenceTTL          time.Duration
	WriteTimeout         time.Duration
	OriginPatterns       []string                // Allowed browser WebSocket Origin patterns (e.g. derived from WEB_ORIGIN)
	OnConnect            func(endpointID string) // Optional hook (wired to buffer drain in Chunk 4)
}

// ForwardResult contains the sanitized HTTP response and recorded attempt from a CLI tunnel forward.
type ForwardResult struct {
	StatusCode    int
	Headers       map[string][]string
	Body          []byte
	DurationMS    int
	AttemptStatus string // "success" or "http_error"
	Attempt       *db.DeliveryAttempt
}

type outboundFrame struct {
	data  []byte
	errCh chan error // buffered (size 1) so writeLoop never blocks on a timed-out caller
}

type tunnelConn struct {
	id         uint64
	ownerID    string
	endpointID string
	slug       string
	conn       *websocket.Conn

	ctx    context.Context
	cancel context.CancelFunc

	sendCh       chan outboundFrame
	writeTimeout time.Duration

	mu       sync.Mutex
	closed   bool
	closeErr error
	closedCh chan struct{}
	pending  map[string]chan ResponseFrame

	closeOnce sync.Once
	wg        sync.WaitGroup
}

// Hub manages active multiplexed WebSocket tunnels, presence, heartbeats, and request forwarding.
type Hub struct {
	store      Store
	attempts   AttemptStore
	presence   PresenceStore
	opts       HubOptions
	instanceID string

	nextConnID atomic.Uint64

	mu           sync.RWMutex
	shuttingDown bool
	tunnels      map[string]*tunnelConn

	wg sync.WaitGroup
}

// NewHub constructs a Tunnel Hub with safe defaults for any unset options.
func NewHub(store Store, attempts AttemptStore, presence PresenceStore, opts HubOptions) *Hub {
	if opts.ForwardTimeout <= 0 {
		opts.ForwardTimeout = defaultForwardTimeout
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if opts.MaxInFlightPerTunnel <= 0 {
		opts.MaxInFlightPerTunnel = defaultMaxInFlightPerTunnel
	}
	if opts.PingInterval <= 0 {
		opts.PingInterval = defaultPingInterval
	}
	if opts.PongTimeout <= 0 {
		opts.PongTimeout = defaultPongTimeout
	}
	if opts.PresenceTTL <= 0 {
		opts.PresenceTTL = defaultPresenceTTL
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = defaultWriteTimeout
	}

	instID, err := crypto.RandomTokenHex(8)
	if err != nil {
		instID = fmt.Sprintf("inst-%d", time.Now().UnixNano())
	}

	return &Hub{
		store:      store,
		attempts:   attempts,
		presence:   presence,
		opts:       opts,
		instanceID: instID,
		tunnels:    make(map[string]*tunnelConn),
	}
}

// OriginPatternsFromURLs converts configured HTTP origin URLs (such as WEB_ORIGIN)
// into coder/websocket OriginPatterns preserving scheme + host[:port].
func OriginPatternsFromURLs(rawOrigins ...string) []string {
	seen := make(map[string]struct{}, len(rawOrigins))
	patterns := make([]string, 0, len(rawOrigins))
	for _, raw := range rawOrigins {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		var pattern string
		if strings.Contains(trimmed, "://") {
			u, err := url.Parse(trimmed)
			if err != nil || u.Scheme == "" || u.Host == "" {
				continue
			}
			pattern = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
		} else {
			host := strings.ToLower(strings.TrimRight(trimmed, "/"))
			if host == "" {
				continue
			}
			pattern = host
		}
		if _, dup := seen[pattern]; dup {
			continue
		}
		seen[pattern] = struct{}{}
		patterns = append(patterns, pattern)
	}
	return patterns
}

func (h *Hub) wsAcceptOptions() *websocket.AcceptOptions {
	return &websocket.AcceptOptions{
		InsecureSkipVerify: false,
		OriginPatterns:     h.opts.OriginPatterns,
	}
}

// ServeWS handles GET /ws/tunnel?endpoint=<slug> with Authorization: Bearer <cli_token>.
func (h *Hub) ServeWS(c *gin.Context) {
	slug := strings.TrimSpace(c.Query("endpoint"))
	if slug == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "endpoint query parameter is required"})
		return
	}

	if h.isShuttingDown() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "server shutting down"})
		return
	}

	wsUpgrade := isWebSocketUpgrade(c.Request)
	reqCtx := c.Request.Context()

	token := extractBearerToken(c.GetHeader("Authorization"))
	if token == "" {
		h.rejectAuth(c, wsUpgrade, CloseCodeInvalidToken, http.StatusUnauthorized, "invalid or missing token")
		return
	}

	user, err := h.store.GetUserByCLITokenHash(reqCtx, crypto.HashToken(token))
	if err != nil || user == nil {
		h.rejectAuth(c, wsUpgrade, CloseCodeInvalidToken, http.StatusUnauthorized, "invalid or revoked token")
		return
	}

	ep, err := h.store.GetEndpointBySlug(reqCtx, slug)
	if err != nil || ep == nil || ep.IsSandbox || ep.UserID == nil || *ep.UserID != user.ID {
		h.rejectAuth(c, wsUpgrade, CloseCodeEndpointNotOwned, http.StatusForbidden, "endpoint not owned by user")
		return
	}

	conn, err := websocket.Accept(c.Writer, c.Request, h.wsAcceptOptions())
	if err != nil {
		return
	}
	conn.SetReadLimit(MaxWireFrameBytes(h.opts.MaxBodyBytes))

	connID := h.nextConnID.Add(1)
	ownerID := fmt.Sprintf("%s:%d", h.instanceID, connID)
	tcCtx, tcCancel := context.WithCancel(context.Background())

	tc := &tunnelConn{
		id:           connID,
		ownerID:      ownerID,
		endpointID:   ep.ID,
		slug:         ep.Slug,
		conn:         conn,
		ctx:          tcCtx,
		cancel:       tcCancel,
		sendCh:       make(chan outboundFrame, defaultSendQueueSize),
		writeTimeout: h.opts.WriteTimeout,
		closedCh:     make(chan struct{}),
		pending:      make(map[string]chan ResponseFrame),
	}

	old, registered := h.register(ep.ID, tc)
	if !registered {
		tcCancel()
		_ = conn.Close(websocket.StatusGoingAway, "server shutting down")
		return
	}
	defer h.wg.Done()

	if old != nil {
		// Fail old pending callers synchronously so they wake immediately without waiting on TCP close.
		old.failPending(ErrTunnelSuperseded)
		h.wg.Add(1)
		go func(evicted *tunnelConn) {
			defer h.wg.Done()
			evicted.close(CloseCodeSuperseded, "superseded by newer CLI connection", ErrTunnelSuperseded)
		}(old)
	}

	// Start I/O loops immediately after registration so slow/unavailable Redis presence calls
	// never stall live forwards or WebSocket control frames.
	tc.wg.Add(3)
	go tc.writeLoop()
	go tc.readLoop()
	go tc.pingLoop(h)

	if h.presence != nil && h.isActiveConn(ep.ID, tc) {
		pCtx, pCancel := context.WithTimeout(tc.ctx, 3*time.Second)
		_ = h.presence.SetOnline(pCtx, ep.ID, tc.ownerID, h.opts.PresenceTTL)
		pCancel()
		// Defense-in-depth for non-monotonic PresenceStores: if a newer connection superseded tc
		// while our SetOnline was in flight, re-assert the active connection's presence.
		if active := h.getTunnel(ep.ID); active != nil && active != tc {
			rCtx, rCancel := context.WithTimeout(active.ctx, 2*time.Second)
			_ = h.presence.SetOnline(rCtx, ep.ID, active.ownerID, h.opts.PresenceTTL)
			rCancel()
		}
	}

	if h.opts.OnConnect != nil && h.isActiveConn(ep.ID, tc) {
		h.opts.OnConnect(ep.ID)
	}

	tc.wg.Wait()

	h.unregister(ep.ID, tc)
	tcCancel()
}

func (h *Hub) rejectAuth(c *gin.Context, wsUpgrade bool, closeCode websocket.StatusCode, httpStatus int, msg string) {
	if !wsUpgrade {
		c.JSON(httpStatus, gin.H{"error": msg})
		return
	}
	conn, err := websocket.Accept(c.Writer, c.Request, h.wsAcceptOptions())
	if err != nil {
		return
	}
	_ = conn.Close(closeCode, msg)
}

func (h *Hub) register(endpointID string, tc *tunnelConn) (*tunnelConn, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.shuttingDown {
		return nil, false
	}
	old := h.tunnels[endpointID]
	h.tunnels[endpointID] = tc
	h.wg.Add(1)
	return old, true
}

func (h *Hub) unregister(endpointID string, tc *tunnelConn) {
	h.mu.Lock()
	if h.tunnels[endpointID] == tc {
		delete(h.tunnels, endpointID)
	}
	h.mu.Unlock()

	if h.presence != nil {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = h.presence.SetOffline(cleanCtx, endpointID, tc.ownerID)
		cancel()
	}
}

func (h *Hub) isShuttingDown() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.shuttingDown
}

func (h *Hub) getTunnel(endpointID string) *tunnelConn {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.tunnels[endpointID]
}

func (h *Hub) isActiveConn(endpointID string, tc *tunnelConn) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.tunnels[endpointID] == tc
}

// IsOnline reports whether endpointID currently has an active tunnel.
func (h *Hub) IsOnline(ctx context.Context, endpointID string) bool {
	if h.getTunnel(endpointID) != nil {
		return true
	}
	if h.presence != nil {
		ok, err := h.presence.IsOnline(ctx, endpointID)
		if err == nil {
			return ok
		}
	}
	return false
}

// OnlineMap returns online status for each endpoint ID in endpointIDs.
func (h *Hub) OnlineMap(ctx context.Context, endpointIDs []string) map[string]bool {
	out := make(map[string]bool, len(endpointIDs))
	if len(endpointIDs) == 0 {
		return out
	}

	if h.presence != nil {
		if m, err := h.presence.OnlineMap(ctx, endpointIDs); err == nil {
			out = m
		}
	}

	h.mu.RLock()
	for _, id := range endpointIDs {
		if _, ok := h.tunnels[id]; ok {
			out[id] = true
		} else if _, exists := out[id]; !exists {
			out[id] = false
		}
	}
	h.mu.RUnlock()

	return out
}

// PendingCount returns the number of currently in-flight correlated requests for endpointID.
func (h *Hub) PendingCount(endpointID string) int {
	tc := h.getTunnel(endpointID)
	if tc == nil {
		return 0
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return len(tc.pending)
}

// Forward sends reqFrame to the active CLI tunnel for endpointID, awaits the correlated response
// (bounded by ForwardTimeout), strips RFC 9110 hop-by-hop response headers, and records a single
// delivery_attempts row for every outcome (success, http_error, timeout, network_error, tunnel_offline).
func (h *Hub) Forward(ctx context.Context, endpointID string, reqFrame RequestFrame) (*ForwardResult, error) {
	start := time.Now()
	triggerType := reqFrame.TriggerType
	if triggerType == "" {
		triggerType = "live"
	}
	reqFrame.TriggerType = triggerType
	reqFrame.Type = FrameTypeHTTPRequest

	tc := h.getTunnel(endpointID)
	if tc == nil {
		// Pre-dispatch offline: let caller handle offline buffering (ingress) or 409 TUNNEL_OFFLINE (replay)
		// without inserting a spurious tunnel_offline attempt row.
		return nil, ErrTunnelOffline
	}

	if reqFrame.RequestID == "" {
		randHex, err := crypto.RandomTokenHex(16)
		if err != nil {
			att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "network_error", nil, nil, nil, elapsedMS(start), "failed to generate request id")
			return &ForwardResult{Attempt: att}, fmt.Errorf("tunnel: generate request id: %w", err)
		}
		reqFrame.RequestID = "req_" + randHex
	}

	payload, err := json.Marshal(reqFrame)
	if err != nil {
		att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "network_error", nil, nil, nil, elapsedMS(start), "failed to marshal request frame")
		return &ForwardResult{Attempt: att}, fmt.Errorf("tunnel: marshal request frame: %w", err)
	}

	respCh, addErr := tc.registerPending(reqFrame.RequestID, h.opts.MaxInFlightPerTunnel)
	if addErr != nil {
		if errors.Is(addErr, ErrTunnelSaturated) {
			// Skip recording noisy delivery_attempts rows for transient buffer_drain saturation
			// since Drainer backs off and re-queues the event cleanly.
			if triggerType == "buffer_drain" {
				return nil, addErr
			}
			att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "network_error", nil, nil, nil, elapsedMS(start), "tunnel saturated: max in-flight requests reached")
			return &ForwardResult{Attempt: att}, addErr
		}
		return nil, addErr
	}
	defer tc.removePending(reqFrame.RequestID)

	forwardCtx, cancel := context.WithTimeout(ctx, h.opts.ForwardTimeout)
	defer cancel()

	frame := outboundFrame{
		data:  payload,
		errCh: make(chan error, 1),
	}

	// Fast-path reject if tunnel was already closed/superseded so we don't win a random
	// select coin flip and enqueue a dead frame onto sendCh.
	select {
	case <-tc.closedCh:
		att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "tunnel_offline", nil, nil, nil, elapsedMS(start), "tunnel disconnected before send")
		return &ForwardResult{Attempt: att}, ErrTunnelOffline
	default:
	}

	select {
	case tc.sendCh <- frame:
	case <-tc.closedCh:
		att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "tunnel_offline", nil, nil, nil, elapsedMS(start), "tunnel disconnected before send")
		return &ForwardResult{Attempt: att}, ErrTunnelOffline
	case <-tc.ctx.Done():
		att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "tunnel_offline", nil, nil, nil, elapsedMS(start), "tunnel disconnected before send")
		return &ForwardResult{Attempt: att}, ErrTunnelOffline
	case <-forwardCtx.Done():
		return h.handleForwardCtxDone(ctx, forwardCtx, endpointID, reqFrame.EventID, triggerType, start)
	}

	select {
	case writeErr := <-frame.errCh:
		if writeErr != nil {
			att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "tunnel_offline", nil, nil, nil, elapsedMS(start), "failed to write request frame to tunnel")
			return &ForwardResult{Attempt: att}, ErrTunnelOffline
		}
	case <-tc.closedCh:
		att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "tunnel_offline", nil, nil, nil, elapsedMS(start), "tunnel disconnected during send")
		return &ForwardResult{Attempt: att}, ErrTunnelOffline
	case <-tc.ctx.Done():
		att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "tunnel_offline", nil, nil, nil, elapsedMS(start), "tunnel disconnected during send")
		return &ForwardResult{Attempt: att}, ErrTunnelOffline
	case <-forwardCtx.Done():
		return h.handleForwardCtxDone(ctx, forwardCtx, endpointID, reqFrame.EventID, triggerType, start)
	}

	select {
	case resp, ok := <-respCh:
		if !ok {
			att := h.recordAttempt(ctx, endpointID, reqFrame.EventID, triggerType, "tunnel_offline", nil, nil, nil, elapsedMS(start), "tunnel disconnected while awaiting response")
			return &ForwardResult{Attempt: att}, ErrTunnelOffline
		}
		return h.processResponse(ctx, endpointID, reqFrame.EventID, triggerType, &resp, start)
	case <-forwardCtx.Done():
		return h.handleForwardCtxDone(ctx, forwardCtx, endpointID, reqFrame.EventID, triggerType, start)
	}
}

func (h *Hub) handleForwardCtxDone(
	callerCtx context.Context,
	forwardCtx context.Context,
	endpointID, eventID, triggerType string,
	start time.Time,
) (*ForwardResult, error) {
	if errors.Is(forwardCtx.Err(), context.DeadlineExceeded) && callerCtx.Err() == nil {
		att := h.recordAttempt(callerCtx, endpointID, eventID, triggerType, "timeout", nil, nil, nil, elapsedMS(start), "forward timed out waiting for localhost response")
		return &ForwardResult{Attempt: att}, ErrForwardTimeout
	}
	att := h.recordAttempt(callerCtx, endpointID, eventID, triggerType, "network_error", nil, nil, nil, elapsedMS(start), "caller canceled request")
	return &ForwardResult{Attempt: att}, forwardCtx.Err()
}

func (h *Hub) processResponse(
	ctx context.Context,
	endpointID, eventID, triggerType string,
	resp *ResponseFrame,
	start time.Time,
) (*ForwardResult, error) {
	dur := resp.DurationMS
	if dur <= 0 {
		dur = elapsedMS(start)
	}

	if resp.Error != "" {
		att := h.recordAttempt(ctx, endpointID, eventID, triggerType, "network_error", nil, nil, nil, dur, resp.Error)
		return &ForwardResult{Attempt: att}, fmt.Errorf("%w: %s", ErrLocalForwardFailed, resp.Error)
	}

	var rawBody []byte
	if resp.BodyB64 != "" {
		var err error
		rawBody, err = base64.StdEncoding.DecodeString(resp.BodyB64)
		if err != nil {
			att := h.recordAttempt(ctx, endpointID, eventID, triggerType, "network_error", nil, nil, nil, dur, "invalid base64 response body from CLI")
			return &ForwardResult{Attempt: att}, fmt.Errorf("%w: invalid base64 response body", ErrLocalForwardFailed)
		}
		if int64(len(rawBody)) > h.opts.MaxBodyBytes {
			att := h.recordAttempt(ctx, endpointID, eventID, triggerType, "network_error", nil, nil, nil, dur, "response body exceeds max limit")
			return &ForwardResult{Attempt: att}, ErrResponseTooLarge
		}
	}

	cleanHeaders := StripHopByHopHeaders(resp.Headers)
	statusCode := resp.StatusCode
	attemptStatus := "success"
	if statusCode < 100 || statusCode >= 400 {
		attemptStatus = "http_error"
	}

	att := h.recordAttempt(ctx, endpointID, eventID, triggerType, attemptStatus, &statusCode, cleanHeaders, rawBody, dur, "")

	return &ForwardResult{
		StatusCode:    statusCode,
		Headers:       cleanHeaders,
		Body:          rawBody,
		DurationMS:    dur,
		AttemptStatus: attemptStatus,
		Attempt:       att,
	}, nil
}

func (h *Hub) recordAttempt(
	ctx context.Context,
	endpointID, eventID, triggerType, status string,
	respCode *int,
	respHeaders map[string][]string,
	respBody []byte,
	durationMS int,
	errMsg string,
) *db.DeliveryAttempt {
	if h.attempts == nil || eventID == "" {
		return nil
	}
	var errPtr *string
	if errMsg != "" {
		errPtr = &errMsg
	}
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()

	att := &db.DeliveryAttempt{
		EventID:            eventID,
		EndpointID:         endpointID,
		TriggerType:        triggerType,
		Status:             status,
		ResponseStatusCode: respCode,
		ResponseHeaders:    respHeaders,
		ResponseBody:       respBody,
		DurationMS:         durationMS,
		ErrorMessage:       errPtr,
	}
	_ = h.attempts.InsertDeliveryAttempt(saveCtx, att)
	return att
}

// DisconnectEndpoint evicts and closes any active tunnel for endpointID (e.g. on endpoint deletion).
func (h *Hub) DisconnectEndpoint(endpointID string) {
	h.mu.Lock()
	tc := h.tunnels[endpointID]
	if tc != nil {
		delete(h.tunnels, endpointID)
		h.wg.Add(1)
	}
	h.mu.Unlock()

	if tc == nil {
		return
	}
	tc.failPending(ErrTunnelOffline)
	go func(evicted *tunnelConn) {
		defer h.wg.Done()
		evicted.close(CloseCodeEndpointNotOwned, "endpoint deleted", ErrTunnelOffline)
	}(tc)
}

// Shutdown stops accepting new tunnels, closes all active tunnels with StatusGoingAway (1001),
// fails all in-flight pending requests immediately, clears Redis presence, and waits for all
// hub goroutines to exit (bounded by ctx).
func (h *Hub) Shutdown(ctx context.Context) error {
	h.mu.Lock()
	h.shuttingDown = true
	active := make([]*tunnelConn, 0, len(h.tunnels))
	for _, tc := range h.tunnels {
		active = append(active, tc)
	}
	h.mu.Unlock()

	for _, tc := range active {
		tc.failPending(ErrHubShuttingDown)
		h.wg.Add(1)
		go func(c *tunnelConn) {
			defer h.wg.Done()
			c.close(websocket.StatusGoingAway, "server shutting down", ErrHubShuttingDown)
		}(tc)
	}

	done := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (tc *tunnelConn) registerPending(requestID string, maxInFlight int) (chan ResponseFrame, error) {
	tc.mu.Lock()
	defer tc.mu.Unlock()

	if tc.closed {
		return nil, ErrTunnelOffline
	}
	if len(tc.pending) >= maxInFlight {
		return nil, ErrTunnelSaturated
	}

	ch := make(chan ResponseFrame, 1)
	tc.pending[requestID] = ch
	return ch, nil
}

func (tc *tunnelConn) removePending(requestID string) {
	tc.mu.Lock()
	delete(tc.pending, requestID)
	tc.mu.Unlock()
}

func (tc *tunnelConn) deliverResponse(resp ResponseFrame) {
	tc.mu.Lock()
	ch, ok := tc.pending[resp.RequestID]
	if ok {
		delete(tc.pending, resp.RequestID)
	}
	tc.mu.Unlock()

	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

func (tc *tunnelConn) failPending(cause error) {
	tc.mu.Lock()
	if !tc.closed {
		tc.closed = true
		tc.closeErr = cause
		close(tc.closedCh)
	}
	for reqID, ch := range tc.pending {
		delete(tc.pending, reqID)
		close(ch)
	}
	tc.mu.Unlock()
}

// close fails all pending callers, sends the exact WebSocket Close frame (if code != 0)
// BEFORE canceling tc.ctx (preserving exact close codes like 4001 in coder/websocket),
// and then cancels tc.ctx to terminate read/write/ping loops.
func (tc *tunnelConn) close(code websocket.StatusCode, reason string, cause error) {
	tc.closeOnce.Do(func() {
		tc.failPending(cause)
		if code != 0 {
			_ = tc.conn.Close(code, reason)
		} else {
			_ = tc.conn.CloseNow()
		}
		tc.cancel()
	})
}

// writeLoop is the sole goroutine permitted to call tc.conn.Write, strictly serializing all
// outbound WebSocket data frames and preventing concurrent-write panics.
func (tc *tunnelConn) writeLoop() {
	defer tc.wg.Done()

	for {
		// Stop pumping queued frames immediately once failPending closes closedCh
		// so evicted/superseded connections do not keep writing ahead of Close(4001).
		select {
		case <-tc.closedCh:
			return
		case <-tc.ctx.Done():
			return
		default:
		}

		select {
		case <-tc.closedCh:
			return
		case <-tc.ctx.Done():
			return
		case frame := <-tc.sendCh:
			writeCtx, cancel := context.WithTimeout(tc.ctx, tc.writeTimeout)
			err := tc.conn.Write(writeCtx, websocket.MessageText, frame.data)
			cancel()

			frame.errCh <- err
			if err != nil {
				tc.close(0, "", ErrTunnelOffline)
				return
			}
		}
	}
}

func (tc *tunnelConn) readLoop() {
	defer tc.wg.Done()
	defer tc.close(0, "", ErrTunnelOffline)

	for {
		msgType, data, err := tc.conn.Read(tc.ctx)
		if err != nil {
			return
		}
		if msgType != websocket.MessageText && msgType != websocket.MessageBinary {
			continue
		}

		var resp ResponseFrame
		if err := json.Unmarshal(data, &resp); err != nil {
			continue
		}
		if resp.Type != FrameTypeHTTPResponse || resp.RequestID == "" {
			continue
		}
		tc.deliverResponse(resp)
	}
}

func (tc *tunnelConn) pingLoop(h *Hub) {
	defer tc.wg.Done()

	ticker := time.NewTicker(h.opts.PingInterval)
	defer ticker.Stop()

	for {
		select {
		case <-tc.ctx.Done():
			return
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(tc.ctx, h.opts.PongTimeout)
			err := tc.conn.Ping(pingCtx)
			cancel()
			if err != nil {
				// Peer is unresponsive (zombie/half-open); tear down immediately without blocking on a 5s close handshake.
				tc.close(0, "", ErrTunnelOffline)
				return
			}
			if h.presence != nil && h.isActiveConn(tc.endpointID, tc) {
				pCtx, pCancel := context.WithTimeout(tc.ctx, 3*time.Second)
				_ = h.presence.SetOnline(pCtx, tc.endpointID, tc.ownerID, h.opts.PresenceTTL)
				pCancel()
			}
		}
	}
}

func extractBearerToken(headerVal string) string {
	parts := strings.SplitN(strings.TrimSpace(headerVal), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

func elapsedMS(start time.Time) int {
	ms := int(time.Since(start).Milliseconds())
	if ms < 0 {
		return 0
	}
	return ms
}
