package dispatcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	defaultSchedulerHTTPTimeout = 10 * time.Second
	defaultSchedulerMaxAttempts = 3
	defaultSchedulerBaseBackoff = 200 * time.Millisecond
)

// SchedulerOptions configures the external Distributed Job Scheduler REST client.
type SchedulerOptions struct {
	APIURL          string
	APIKey          string
	ServerPublicURL string
	HTTPClient      *http.Client
	MaxAttempts     int
	BaseBackoff     time.Duration
	Now             func() time.Time
}

type schedulerSubmitPayload struct {
	JobID          string          `json:"job_id"`
	Type           JobType         `json:"type"`
	IdempotencyKey string          `json:"idempotency_key"`
	RunAt          time.Time       `json:"run_at"`
	CallbackURL    string          `json:"callback_url"`
	Method         string          `json:"method"`
	Payload        json.RawMessage `json:"payload"`
	MaxRetries     int             `json:"max_retries"`
}

type schedulerSubmitResponse struct {
	ID    string `json:"id"`
	JobID string `json:"job_id"`
}

// SchedulerDispatcher submits jobs to an external Distributed Job Scheduler via REST.
type SchedulerDispatcher struct {
	apiURL          string
	apiKey          string
	serverPublicURL string
	client          *http.Client
	maxAttempts     int
	baseBackoff     time.Duration
	now             func() time.Time
}

// NewSchedulerDispatcher creates a SchedulerDispatcher with explicit transport timeouts and retry policy.
func NewSchedulerDispatcher(opts SchedulerOptions) (*SchedulerDispatcher, error) {
	apiURL := strings.TrimRight(strings.TrimSpace(opts.APIURL), "/")
	apiKey := strings.TrimSpace(opts.APIKey)
	pubURL := strings.TrimRight(strings.TrimSpace(opts.ServerPublicURL), "/")
	if apiURL == "" || apiKey == "" || pubURL == "" {
		return nil, errors.New("dispatcher: SCHEDULER_API_URL, SCHEDULER_API_KEY, and SERVER_PUBLIC_URL are required")
	}

	client := opts.HTTPClient
	if client == nil {
		transport := &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 8 * time.Second,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
		}
		client = &http.Client{
			Timeout:   defaultSchedulerHTTPTimeout,
			Transport: transport,
		}
	}

	maxAttempts := opts.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultSchedulerMaxAttempts
	}
	baseBackoff := opts.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = defaultSchedulerBaseBackoff
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &SchedulerDispatcher{
		apiURL:          apiURL,
		apiKey:          apiKey,
		serverPublicURL: pubURL,
		client:          client,
		maxAttempts:     maxAttempts,
		baseBackoff:     baseBackoff,
		now:             nowFn,
	}, nil
}

// Mode returns "scheduler".
func (d *SchedulerDispatcher) Mode() string {
	return ModeScheduler
}

// Dispatch submits a job to POST ${SCHEDULER_API_URL}/v1/jobs with Bearer auth and Idempotency-Key.
// Retries up to MaxAttempts on transport errors, 429, or 5xx responses; never retries other 4xx errors.
func (d *SchedulerDispatcher) Dispatch(ctx context.Context, req JobRequest) (*DispatchResult, error) {
	now := d.now().UTC()
	env, err := normalizeRequest(req, now)
	if err != nil {
		return nil, err
	}

	body := schedulerSubmitPayload{
		JobID:          env.JobID,
		Type:           env.Type,
		IdempotencyKey: env.IdempotencyKey,
		RunAt:          env.RunAt,
		CallbackURL:    fmt.Sprintf("%s/internal/jobs/%s", d.serverPublicURL, env.Type),
		Method:         http.MethodPost,
		Payload:        env.Payload,
		MaxRetries:     3,
	}
	rawBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("dispatcher: marshal scheduler payload: %w", err)
	}

	endpoint := d.apiURL + "/v1/jobs"
	var lastErr error

	for attempt := 1; attempt <= d.maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %v", ErrSchedulerUnavailable, ctx.Err())
		}

		httpReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(rawBody))
		if reqErr != nil {
			return nil, fmt.Errorf("dispatcher: build request: %w", reqErr)
		}
		httpReq.Header.Set("Authorization", "Bearer "+d.apiKey)
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Idempotency-Key", env.IdempotencyKey)

		resp, doErr := d.client.Do(httpReq)
		if doErr != nil {
			lastErr = fmt.Errorf("%w: %v", ErrSchedulerUnavailable, doErr)
			if attempt < d.maxAttempts && ctx.Err() == nil {
				if !sleepBackoff(ctx, d.backoffForAttempt(attempt)) {
					return nil, fmt.Errorf("%w: %v", ErrSchedulerUnavailable, ctx.Err())
				}
				continue
			}
			return nil, lastErr
		}

		respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			var parsed schedulerSubmitResponse
			_ = json.Unmarshal(respBytes, &parsed)
			extID := parsed.ID
			if extID == "" {
				extID = parsed.JobID
			}
			return &DispatchResult{
				JobID:          env.JobID,
				IdempotencyKey: env.IdempotencyKey,
				Mode:           ModeScheduler,
				ScheduledAt:    env.RunAt,
				ExternalJobID:  extID,
			}, nil
		}

		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		if !retryable {
			return nil, fmt.Errorf("%w: status %d: %s", ErrSchedulerRejected, resp.StatusCode, strings.TrimSpace(string(respBytes)))
		}

		lastErr = fmt.Errorf("%w: status %d", ErrSchedulerUnavailable, resp.StatusCode)
		if attempt < d.maxAttempts {
			if !sleepBackoff(ctx, d.backoffForAttempt(attempt)) {
				return nil, fmt.Errorf("%w: %v", ErrSchedulerUnavailable, ctx.Err())
			}
		}
	}

	return nil, lastErr
}

func (d *SchedulerDispatcher) backoffForAttempt(attempt int) time.Duration {
	delay := d.baseBackoff
	for i := 1; i < attempt; i++ {
		delay *= 3
	}
	// Apply ±20% jitter to avoid synchronized retry bursts.
	jitterSpan := int64(delay / 5)
	if jitterSpan > 0 {
		delta := rand.Int64N(jitterSpan*2) - jitterSpan
		delay += time.Duration(delta)
	}
	if delay < 10*time.Millisecond {
		delay = 10 * time.Millisecond
	}
	return delay
}

func sleepBackoff(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
