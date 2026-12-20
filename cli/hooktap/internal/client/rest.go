package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var (
	ErrUnauthorized   = errors.New("unauthorized: invalid or revoked CLI token")
	ErrAuthPending    = errors.New("authorization_pending")
	ErrTokenExpired   = errors.New("expired_token")
	ErrAccessDenied   = errors.New("access_denied")
	ErrSlowDown       = errors.New("slow_down")
	ErrDeviceConsumed = errors.New("device code already consumed")
	ErrTunnelOffline  = errors.New("TUNNEL_OFFLINE")
)

// RESTClient communicates with the HookTap server REST API.
type RESTClient struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewRESTClient creates a RESTClient for baseURL with an optional Bearer CLI token.
func NewRESTClient(baseURL, token string) *RESTClient {
	return &RESTClient{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:   strings.TrimSpace(token),
		http:    &http.Client{Timeout: 15 * time.Second},
	}
}

// DeviceStartResponse is returned by POST /api/v1/auth/device/start.
type DeviceStartResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURL string `json:"verification_url"`
	IntervalSec     int    `json:"interval_sec"`
	ExpiresIn       int    `json:"expires_in"`
}

// DevicePollResponse is returned by POST /api/v1/auth/device/poll on approval.
type DevicePollResponse struct {
	Token        string `json:"token"`
	GitHubHandle string `json:"github_handle"`
}

// AuthUser represents the authenticated HookTap user returned by GET /api/v1/auth/me.
type AuthUser struct {
	ID           string `json:"id"`
	GitHubID     int64  `json:"github_id"`
	GitHubHandle string `json:"github_handle"`
	AvatarURL    string `json:"avatar_url"`
}

// Endpoint represents a user-owned webhook endpoint returned by GET /api/v1/endpoints.
type Endpoint struct {
	ID                string `json:"id"`
	Slug              string `json:"slug"`
	Name              string `json:"name"`
	IngressURL        string `json:"ingress_url"`
	TunnelOnline      bool   `json:"tunnel_online"`
	BufferedCount     int64  `json:"buffered_count"`
	OfflineStatusCode int16  `json:"offline_status_code"`
	HMACProvider      string `json:"hmac_provider"`
	HasHMACSecret     bool   `json:"has_hmac_secret"`
}

// ReplayRequest specifies optional edits/re-signing for POST /api/v1/events/:id/replay.
type ReplayRequest struct {
	EditedBody       *string             `json:"edited_body,omitempty"`
	EditedHeaders    map[string][]string `json:"edited_headers,omitempty"`
	ResignWithSecret bool                `json:"resign_with_secret,omitempty"`
}

// DeliveryAttempt represents a recorded delivery attempt returned by the server.
type DeliveryAttempt struct {
	ID                 string              `json:"id"`
	EventID            string              `json:"event_id"`
	EndpointID         string              `json:"endpoint_id"`
	TriggerType        string              `json:"trigger_type"`
	Status             string              `json:"status"`
	ResponseStatusCode *int                `json:"response_status_code,omitempty"`
	ResponseHeaders    map[string][]string `json:"response_headers,omitempty"`
	ResponseBody       string              `json:"response_body"`
	ResponseBodyB64    string              `json:"response_body_b64"`
	IsBinary           bool                `json:"is_binary"`
	DurationMS         int                 `json:"duration_ms"`
	ErrorMessage       *string             `json:"error_message,omitempty"`
	AttemptedAt        time.Time           `json:"attempted_at"`
}

// DeviceStart initiates the CLI Device Code OAuth login flow.
func (c *RESTClient) DeviceStart(ctx context.Context) (*DeviceStartResponse, error) {
	var out DeviceStartResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/auth/device/start", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DevicePoll checks whether the user has approved deviceCode in the browser.
func (c *RESTClient) DevicePoll(ctx context.Context, deviceCode string) (*DevicePollResponse, error) {
	payload, err := json.Marshal(map[string]string{"device_code": deviceCode})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/auth/device/poll", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("poll device code: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read poll response: %w", err)
	}

	if resp.StatusCode == http.StatusOK {
		var out DevicePollResponse
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("decode poll response: %w", err)
		}
		return &out, nil
	}

	var errResp struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &errResp)

	switch errResp.Error {
	case "authorization_pending":
		return nil, ErrAuthPending
	case "expired_token":
		return nil, ErrTokenExpired
	case "access_denied":
		return nil, ErrAccessDenied
	case "slow_down":
		return nil, ErrSlowDown
	case "consumed":
		return nil, ErrDeviceConsumed
	default:
		if errResp.Error != "" {
			return nil, fmt.Errorf("device poll failed (HTTP %d): %s", resp.StatusCode, errResp.Error)
		}
		return nil, fmt.Errorf("device poll failed (HTTP %d)", resp.StatusCode)
	}
}

// Logout revokes the active CLI Bearer token on the server.
func (c *RESTClient) Logout(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/auth/logout", nil, nil)
}

// Me retrieves the currently authenticated user.
func (c *RESTClient) Me(ctx context.Context) (*AuthUser, error) {
	var resp struct {
		User *AuthUser `json:"user"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/auth/me", nil, &resp); err != nil {
		return nil, err
	}
	if resp.User == nil {
		return nil, ErrUnauthorized
	}
	return resp.User, nil
}

// ListEndpoints retrieves all user-owned endpoints and their live tunnel_online state.
func (c *RESTClient) ListEndpoints(ctx context.Context) ([]Endpoint, error) {
	var resp struct {
		Endpoints []Endpoint `json:"endpoints"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/endpoints", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Endpoints, nil
}

// ReplayEvent invokes POST /api/v1/events/:id/replay to replay a captured event through the active tunnel.
func (c *RESTClient) ReplayEvent(ctx context.Context, eventID string, opts *ReplayRequest) (*DeliveryAttempt, error) {
	var bodyReader io.Reader
	if opts != nil {
		raw, err := json.Marshal(opts)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/events/"+eventID+"/replay", bodyReader)
	if err != nil {
		return nil, err
	}
	if opts != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	// Use a client timeout exceeding server FORWARD_TIMEOUT_MS (25s) so 504 propagates cleanly.
	replayHTTP := &http.Client{Timeout: 35 * time.Second}
	resp, err := replayHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("replay request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read replay response: %w", err)
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, ErrUnauthorized
	}

	var parsed struct {
		Attempt *DeliveryAttempt `json:"attempt"`
		Error   string           `json:"error"`
		Message string           `json:"message"`
	}
	_ = json.Unmarshal(body, &parsed)

	if resp.StatusCode == http.StatusConflict && parsed.Error == "TUNNEL_OFFLINE" {
		return nil, ErrTunnelOffline
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := parsed.Error
		if parsed.Message != "" {
			msg = parsed.Message
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return parsed.Attempt, fmt.Errorf("replay failed (HTTP %d): %s", resp.StatusCode, msg)
	}
	if parsed.Attempt == nil {
		return nil, errors.New("replay succeeded without attempt details")
	}
	return parsed.Attempt, nil
}

func (c *RESTClient) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var reader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("read response %s %s: %w", method, path, err)
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return ErrUnauthorized
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &errResp)
		if errResp.Error != "" {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, errResp.Error)
		}
		return fmt.Errorf("HTTP %d from %s %s", resp.StatusCode, method, path)
	}

	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("decode %s %s: %w", method, path, err)
		}
	}
	return nil
}
