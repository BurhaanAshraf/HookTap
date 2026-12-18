package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	MaxConcurrentForwards = 16
	DefaultJobQueueSize   = 64
	defaultSendQueueSize  = 64
	defaultWriteTimeout   = 10 * time.Second
	defaultDialTimeout    = 15 * time.Second
	defaultBaseBackoff    = 1 * time.Second
	defaultMaxBackoff     = 30 * time.Second
	defaultShutdownGrace  = 3 * time.Second
)

// FatalTunnelError indicates a non-retryable disconnect reason (e.g., 4001/4002/4003 or HTTP 401/403/404).
type FatalTunnelError struct {
	Code   websocket.StatusCode
	Reason string
}

func (e *FatalTunnelError) Error() string {
	return e.Reason
}

// TunnelOptions configures the multiplexed WebSocket CLI tunnel client.
type TunnelOptions struct {
	ServerURL     string
	Token         string
	EndpointSlug  string
	Workers       int
	QueueSize     int
	MaxBodyBytes  int64
	WriteTimeout  time.Duration
	DialTimeout   time.Duration
	BaseBackoff   time.Duration
	MaxBackoff    time.Duration
	ShutdownGrace time.Duration

	ForwardFunc    func(ctx context.Context, req RequestFrame) ResponseFrame
	OnConnected    func()
	OnDisconnected func(err error, retryIn time.Duration)
	OnForward      func(req RequestFrame, resp ResponseFrame)
}

type outboundFrame struct {
	data  []byte
	errCh chan error // buffered (size 1) so writeLoop never blocks on an exiting caller
}

// TunnelClient maintains a resilient multiplexed WebSocket connection to /ws/tunnel.
type TunnelClient struct {
	opts TunnelOptions
}

// NewTunnelClient constructs a TunnelClient with safe defaults.
func NewTunnelClient(opts TunnelOptions) *TunnelClient {
	if opts.Workers <= 0 {
		opts.Workers = MaxConcurrentForwards
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = DefaultJobQueueSize
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = defaultWriteTimeout
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultDialTimeout
	}
	if opts.BaseBackoff <= 0 {
		opts.BaseBackoff = defaultBaseBackoff
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = defaultMaxBackoff
	}
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = defaultShutdownGrace
	}
	return &TunnelClient{opts: opts}
}

// BuildTunnelWSURL converts an HTTP(S) server base URL into its /ws/tunnel?endpoint=<slug> WebSocket URL.
func BuildTunnelWSURL(serverURL, endpointSlug string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(serverURL))
	if err != nil {
		return "", fmt.Errorf("invalid server URL %q: %w", serverURL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		u.Scheme = "ws"
	case "https", "wss":
		u.Scheme = "wss"
	default:
		return "", fmt.Errorf("unsupported server URL scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("server URL %q is missing host", serverURL)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/ws/tunnel"
	q := u.Query()
	q.Set("endpoint", endpointSlug)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// NextBackoff computes jittered exponential backoff (±25%) capped at maxDelay.
func NextBackoff(attempt int, base, maxDelay time.Duration) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	delay := base
	for i := 0; i < attempt && delay < maxDelay; i++ {
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
			break
		}
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	// Apply ±25% jitter (factor in [0.75, 1.25]).
	jitterFactor := 0.75 + rand.Float64()*0.5
	jittered := time.Duration(float64(delay) * jitterFactor)
	if jittered <= 0 {
		return base
	}
	if jittered > maxDelay {
		return maxDelay
	}
	return jittered
}

// Run connects to the HookTap server and reconnects with jittered exponential backoff until
// ctx is canceled or a fatal close/auth error is received.
func (c *TunnelClient) Run(ctx context.Context) error {
	if c.opts.ForwardFunc == nil {
		return errors.New("tunnel client requires ForwardFunc")
	}
	wsURL, err := BuildTunnelWSURL(c.opts.ServerURL, c.opts.EndpointSlug)
	if err != nil {
		return err
	}

	attempt := 0
	for {
		if ctx.Err() != nil {
			return nil
		}

		connectedAt, sessionErr := c.dialAndServe(ctx, wsURL)
		if ctx.Err() != nil {
			return nil
		}

		var fatalErr *FatalTunnelError
		if errors.As(sessionErr, &fatalErr) {
			return fatalErr
		}

		// Reset backoff if the session stayed healthy for at least 2s.
		if !connectedAt.IsZero() && time.Since(connectedAt) >= 2*time.Second {
			attempt = 0
		}

		delay := NextBackoff(attempt, c.opts.BaseBackoff, c.opts.MaxBackoff)
		attempt++

		if c.opts.OnDisconnected != nil {
			c.opts.OnDisconnected(sessionErr, delay)
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func (c *TunnelClient) dialAndServe(ctx context.Context, wsURL string) (time.Time, error) {
	dialCtx, dialCancel := context.WithTimeout(ctx, c.opts.DialTimeout)
	defer dialCancel()

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+c.opts.Token)

	conn, httpResp, err := websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: headers,
	})
	if err != nil {
		if httpResp != nil {
			switch httpResp.StatusCode {
			case http.StatusUnauthorized:
				return time.Time{}, &FatalTunnelError{
					Code:   CloseCodeInvalidToken,
					Reason: "authentication failed (HTTP 401): invalid or revoked CLI token — run 'hooktap login'",
				}
			case http.StatusForbidden, http.StatusNotFound:
				return time.Time{}, &FatalTunnelError{
					Code:   CloseCodeEndpointNotOwned,
					Reason: fmt.Sprintf("endpoint %q not found or not owned by your account (HTTP %d)", c.opts.EndpointSlug, httpResp.StatusCode),
				}
			}
		}
		return time.Time{}, err
	}

	conn.SetReadLimit(MaxWireFrameBytes(c.opts.MaxBodyBytes))
	connectedAt := time.Now()
	if c.opts.OnConnected != nil {
		c.opts.OnConnected()
	}

	err = c.runSession(ctx, conn)
	return connectedAt, err
}

func (c *TunnelClient) runSession(parentCtx context.Context, conn *websocket.Conn) error {
	sessCtx, sessCancel := context.WithCancel(context.Background())
	defer sessCancel()

	sendCh := make(chan outboundFrame, defaultSendQueueSize)
	jobCh := make(chan RequestFrame, c.opts.QueueSize)
	sessDone := make(chan struct{})

	var closeOnce sync.Once
	closeConn := func(code websocket.StatusCode, reason string) {
		closeOnce.Do(func() {
			if code != 0 {
				_ = conn.Close(code, reason)
			} else {
				_ = conn.CloseNow()
			}
		})
	}

	var writeWg sync.WaitGroup
	writeWg.Add(1)
	go func() {
		defer writeWg.Done()
		for {
			select {
			case <-sessCtx.Done():
				return
			case frame := <-sendCh:
				wCtx, cancel := context.WithTimeout(sessCtx, c.opts.WriteTimeout)
				err := conn.Write(wCtx, websocket.MessageText, frame.data)
				cancel()

				frame.errCh <- err
				if err != nil {
					// Peer write failed (possibly half-open/dead): tear down immediately with CloseNow()
					// instead of blocking up to 5s on a close-ack handshake.
					closeConn(0, "")
					sessCancel()
					return
				}
			}
		}
	}()

	enqueueResp := func(workCtx context.Context, resp ResponseFrame) {
		resp.Type = FrameTypeHTTPResponse
		data, err := json.Marshal(resp)
		if err != nil {
			return
		}
		frame := outboundFrame{
			data:  data,
			errCh: make(chan error, 1),
		}
		select {
		case sendCh <- frame:
		case <-sessCtx.Done():
			return
		case <-workCtx.Done():
			return
		}
		select {
		case <-frame.errCh:
		case <-sessCtx.Done():
		case <-workCtx.Done():
		}
	}

	var workersWg sync.WaitGroup
	workersWg.Add(c.opts.Workers)
	for i := 0; i < c.opts.Workers; i++ {
		go func() {
			defer workersWg.Done()
			for req := range jobCh {
				resp := c.opts.ForwardFunc(sessCtx, req)
				resp.Type = FrameTypeHTTPResponse
				resp.RequestID = req.RequestID
				if c.opts.OnForward != nil {
					c.opts.OnForward(req, resp)
				}
				enqueueResp(sessCtx, resp)
			}
		}()
	}

	// Watch parentCtx for graceful Ctrl-C shutdown: close WS with 1000 before canceling sessCtx.
	var watchWg sync.WaitGroup
	watchWg.Add(1)
	go func() {
		defer watchWg.Done()
		select {
		case <-parentCtx.Done():
			closeConn(websocket.StatusNormalClosure, "client disconnecting")
		case <-sessDone:
		}
	}()

	// readLoop runs on the current goroutine; keeps conn.Read active so coder/websocket answers Ping with Pong.
	var readErr error
	for {
		msgType, data, err := conn.Read(sessCtx)
		if err != nil {
			readErr = err
			break
		}
		if msgType != websocket.MessageText && msgType != websocket.MessageBinary {
			continue
		}

		var req RequestFrame
		if err := json.Unmarshal(data, &req); err != nil {
			continue
		}
		if req.Type != FrameTypeHTTPRequest || req.RequestID == "" {
			continue
		}

		select {
		case jobCh <- req:
		default:
			// Never block readLoop (must stay responsive to WS Ping frames).
			// Reply immediately with saturation error on sendCh without blocking readLoop.
			resp := ResponseFrame{
				Type:      FrameTypeHTTPResponse,
				RequestID: req.RequestID,
				Error:     "cli local worker queue saturated",
			}
			if raw, mErr := json.Marshal(resp); mErr == nil {
				select {
				case sendCh <- outboundFrame{data: raw, errCh: make(chan error, 1)}:
				default:
				}
			}
		}
	}

	close(jobCh)

	if parentCtx.Err() != nil {
		// Graceful shutdown: wait briefly for active workers to finish, then cancel sessCtx.
		workersDone := make(chan struct{})
		go func() {
			workersWg.Wait()
			close(workersDone)
		}()
		select {
		case <-workersDone:
		case <-time.After(c.opts.ShutdownGrace):
			sessCancel()
			<-workersDone
		}
		sessCancel()
	} else {
		// Tunnel already dropped: cancel sessCtx immediately so workers and writeLoop exit promptly.
		sessCancel()
		closeConn(0, "")
		workersWg.Wait()
	}

	writeWg.Wait()
	close(sessDone)
	watchWg.Wait()

	if parentCtx.Err() != nil {
		return nil
	}

	if fatal := classifyFatalClose(readErr, c.opts.EndpointSlug); fatal != nil {
		return fatal
	}
	return readErr
}

func classifyFatalClose(err error, slug string) *FatalTunnelError {
	code := websocket.CloseStatus(err)
	switch code {
	case CloseCodeSuperseded:
		return &FatalTunnelError{
			Code:   CloseCodeSuperseded,
			Reason: "disconnected (4001): superseded by another CLI connection for this endpoint",
		}
	case CloseCodeInvalidToken:
		return &FatalTunnelError{
			Code:   CloseCodeInvalidToken,
			Reason: "authentication failed (4002): invalid or revoked CLI token — run 'hooktap login'",
		}
	case CloseCodeEndpointNotOwned:
		return &FatalTunnelError{
			Code:   CloseCodeEndpointNotOwned,
			Reason: fmt.Sprintf("endpoint %q not found or not owned by your account (4003)", slug),
		}
	default:
		return nil
	}
}
