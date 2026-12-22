package dispatcher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hooktap/hooktap/services/server/internal/config"
)

// strictCreateJobRequest mirrors Job-Scheduler's CreateJobRequest schema exactly.
// Decoding with DisallowUnknownFields guarantees HookTap never emits extra top-level keys.
type strictCreateJobRequest struct {
	Type           string          `json:"type"`
	Payload        json.RawMessage `json:"payload"`
	RunAt          time.Time       `json:"run_at"`
	MaxAttempts    int             `json:"max_attempts"`
	IdempotencyKey string          `json:"idempotency_key"`
	CallbackURL    *string         `json:"callback_url"`
}

func decodeStrictCreateJobRequest(t *testing.T, raw []byte) (strictCreateJobRequest, map[string]json.RawMessage) {
	t.Helper()

	var req strictCreateJobRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		t.Fatalf("strict decode CreateJobRequest failed: %v (body=%s)", err, string(raw))
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		t.Fatalf("unexpected trailing JSON data in CreateJobRequest: %v", err)
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatalf("unmarshal top-level keys: %v", err)
	}
	for _, forbidden := range []string{"job_id", "method", "max_retries"} {
		if _, exists := top[forbidden]; exists {
			t.Fatalf("forbidden top-level field %q present in payload: %s", forbidden, string(raw))
		}
	}
	if len(top) != 6 {
		t.Fatalf("expected exactly 6 top-level fields, got %d (%s)", len(top), string(raw))
	}
	return req, top
}

func TestSchedulerDispatcherSubmitRetriesAndRejects(t *testing.T) {
	t.Run("success_with_headers_and_strict_delayed_replay_payload", func(t *testing.T) {
		var (
			gotMethod      string
			gotAuth        string
			gotContentType string
			gotIdem        string
			gotPath        string
			gotRawBody     []byte
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotAuth = r.Header.Get("Authorization")
			gotContentType = r.Header.Get("Content-Type")
			gotIdem = r.Header.Get("Idempotency-Key")
			gotPath = r.URL.Path
			bodyBytes, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read submit body: %v", err)
			}
			gotRawBody = bodyBytes
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"ext_job_123"}`))
		}))
		defer srv.Close()

		fixedNow := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
		sd, err := NewSchedulerDispatcher(SchedulerOptions{
			APIURL:          srv.URL,
			APIKey:          "sched_secret_key",
			ServerPublicURL: "https://hooktap.example.com/",
			BaseBackoff:     5 * time.Millisecond,
			Now:             func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("new scheduler dispatcher: %v", err)
		}

		runAt := fixedNow.Add(30 * time.Second)
		res, err := sd.Dispatch(context.Background(), JobRequest{
			JobID:          "job_abc",
			Type:           JobTypeReplay,
			IdempotencyKey: "replay:job_abc:evt_1",
			RunAt:          runAt,
			Payload:        json.RawMessage(`{"job_id":"job_abc","event_ids":["evt_1"],"trigger_type":"scheduled_replay"}`),
		})
		if err != nil {
			t.Fatalf("dispatch: %v", err)
		}

		if gotMethod != http.MethodPost {
			t.Fatalf("expected POST method, got %q", gotMethod)
		}
		if gotPath != "/v1/jobs" {
			t.Fatalf("expected path /v1/jobs, got %q", gotPath)
		}
		if gotAuth != "Bearer sched_secret_key" {
			t.Fatalf("expected Bearer auth header, got %q", gotAuth)
		}
		if gotContentType != "application/json" {
			t.Fatalf("expected Content-Type application/json, got %q", gotContentType)
		}
		if gotIdem != "replay:job_abc:evt_1" {
			t.Fatalf("expected Idempotency-Key header, got %q", gotIdem)
		}

		gotSubmit, _ := decodeStrictCreateJobRequest(t, gotRawBody)
		if gotSubmit.Type != string(JobTypeReplay) {
			t.Fatalf("expected type %q, got %q", JobTypeReplay, gotSubmit.Type)
		}
		if gotSubmit.MaxAttempts != 4 {
			t.Fatalf("expected max_attempts=4, got %d", gotSubmit.MaxAttempts)
		}
		if gotSubmit.IdempotencyKey != "replay:job_abc:evt_1" {
			t.Fatalf("unexpected idempotency_key: %q", gotSubmit.IdempotencyKey)
		}
		if gotSubmit.CallbackURL == nil || *gotSubmit.CallbackURL != "https://hooktap.example.com/internal/jobs/replay" {
			t.Fatalf("unexpected callback_url: %v", gotSubmit.CallbackURL)
		}
		if !gotSubmit.RunAt.Equal(runAt) || !gotSubmit.RunAt.After(fixedNow) {
			t.Fatalf("expected delayed run_at=%v (> %v), got %v", runAt, fixedNow, gotSubmit.RunAt)
		}

		var nested struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(gotSubmit.Payload, &nested); err != nil {
			t.Fatalf("unmarshal nested payload: %v", err)
		}
		if nested.JobID != "job_abc" {
			t.Fatalf("expected nested payload job_id %q, got %q", "job_abc", nested.JobID)
		}

		if res.Mode != ModeScheduler || res.ExternalJobID != "ext_job_123" || res.JobID != "job_abc" || !res.ScheduledAt.Equal(runAt) {
			t.Fatalf("unexpected dispatch result: %+v", res)
		}
	})

	t.Run("immediate_burst_submission_strict_schema_and_nested_job_id", func(t *testing.T) {
		var gotRawBody []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			bodyBytes, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read submit body: %v", err)
			}
			gotRawBody = bodyBytes
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK) // idempotent replay response
			_, _ = w.Write([]byte(`{"id":"ext_burst_456"}`))
		}))
		defer srv.Close()

		fixedNow := time.Date(2026, 12, 22, 9, 30, 0, 0, time.UTC)
		sd, err := NewSchedulerDispatcher(SchedulerOptions{
			APIURL:          srv.URL,
			APIKey:          "sched_secret_key",
			ServerPublicURL: "https://hooktap.example.com",
			BaseBackoff:     5 * time.Millisecond,
			Now:             func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("new scheduler dispatcher: %v", err)
		}

		// Zero RunAt normalizes to fixedNow (immediate execution on Job-Scheduler).
		res, err := sd.Dispatch(context.Background(), JobRequest{
			JobID:          "job_burst_1",
			Type:           JobTypeBurst,
			IdempotencyKey: "burst:job_burst_1",
			Payload:        json.RawMessage(`{"job_id":"job_burst_1","endpoint_id":"ep_1","event_id":"evt_1","count":20,"concurrency":5}`),
		})
		if err != nil {
			t.Fatalf("dispatch burst: %v", err)
		}

		gotSubmit, _ := decodeStrictCreateJobRequest(t, gotRawBody)
		if gotSubmit.Type != string(JobTypeBurst) {
			t.Fatalf("expected type %q, got %q", JobTypeBurst, gotSubmit.Type)
		}
		if gotSubmit.MaxAttempts != 4 {
			t.Fatalf("expected max_attempts=4, got %d", gotSubmit.MaxAttempts)
		}
		if gotSubmit.IdempotencyKey != "burst:job_burst_1" {
			t.Fatalf("unexpected idempotency_key: %q", gotSubmit.IdempotencyKey)
		}
		if gotSubmit.CallbackURL == nil || *gotSubmit.CallbackURL != "https://hooktap.example.com/internal/jobs/burst" {
			t.Fatalf("unexpected callback_url: %v", gotSubmit.CallbackURL)
		}
		if !gotSubmit.RunAt.Equal(fixedNow) {
			t.Fatalf("expected immediate run_at=%v, got %v", fixedNow, gotSubmit.RunAt)
		}

		var nested struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(gotSubmit.Payload, &nested); err != nil {
			t.Fatalf("unmarshal nested burst payload: %v", err)
		}
		if nested.JobID != "job_burst_1" {
			t.Fatalf("expected nested burst payload job_id %q, got %q", "job_burst_1", nested.JobID)
		}

		if res.Mode != ModeScheduler || res.ExternalJobID != "ext_burst_456" || res.JobID != "job_burst_1" || !res.ScheduledAt.Equal(fixedNow) {
			t.Fatalf("unexpected dispatch result: %+v", res)
		}
	})

	t.Run("retries_on_503_and_429_then_succeeds", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := attempts.Add(1)
			switch n {
			case 1:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 2:
				w.WriteHeader(http.StatusTooManyRequests)
			default:
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"job_id":"ext_retry_ok"}`))
			}
		}))
		defer srv.Close()

		sd, err := NewSchedulerDispatcher(SchedulerOptions{
			APIURL:          srv.URL,
			APIKey:          "key",
			ServerPublicURL: "http://server:8080",
			MaxAttempts:     3,
			BaseBackoff:     5 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("new scheduler: %v", err)
		}

		res, err := sd.Dispatch(context.Background(), JobRequest{
			Type:    JobTypeBurst,
			Payload: json.RawMessage(`{"count":10}`),
		})
		if err != nil {
			t.Fatalf("expected retry to succeed on 3rd attempt, got %v", err)
		}
		if attempts.Load() != 3 || res.ExternalJobID != "ext_retry_ok" {
			t.Fatalf("expected 3 attempts + ext_retry_ok, got attempts=%d res=%+v", attempts.Load(), res)
		}
	})

	t.Run("does_not_retry_400_bad_request", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad payload"}`))
		}))
		defer srv.Close()

		sd, err := NewSchedulerDispatcher(SchedulerOptions{
			APIURL:          srv.URL,
			APIKey:          "key",
			ServerPublicURL: "http://server:8080",
			MaxAttempts:     3,
			BaseBackoff:     5 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("new scheduler: %v", err)
		}

		_, err = sd.Dispatch(context.Background(), JobRequest{
			Type:    JobTypeReplay,
			Payload: json.RawMessage(`{}`),
		})
		if !errors.Is(err, ErrSchedulerRejected) {
			t.Fatalf("expected ErrSchedulerRejected, got %v", err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("expected 1 attempt (no retry on 400), got %d", attempts.Load())
		}
	})
}

func TestNewFromConfigFallbackAndProdFailFast(t *testing.T) {
	dummyRedis := redis.NewClient(&redis.Options{Addr: "127.0.0.1:0"})
	defer dummyRedis.Close()

	// Production with missing SCHEDULER_* config must fail fast.
	_, _, err := NewFromConfig(&config.Config{
		AppEnv:     "production",
		Dispatcher: ModeScheduler,
	}, dummyRedis)
	if err == nil {
		t.Fatalf("expected error in production when DISPATCHER=scheduler lacks credentials")
	}

	// Development with missing SCHEDULER_* config falls back to RedisDispatcher + QueueConsumer.
	disp, consumer, err := NewFromConfig(&config.Config{
		AppEnv:     "development",
		Dispatcher: ModeScheduler,
	}, dummyRedis)
	if err != nil {
		t.Fatalf("expected dev fallback to redis, got error: %v", err)
	}
	if disp.Mode() != ModeRedis || consumer == nil {
		t.Fatalf("expected redis fallback mode & non-nil consumer, got mode=%q consumer=%v", disp.Mode(), consumer)
	}

	// Explicit scheduler config returns SchedulerDispatcher with nil local consumer.
	disp2, consumer2, err := NewFromConfig(&config.Config{
		AppEnv:          "production",
		Dispatcher:      ModeScheduler,
		SchedulerAPIURL: "https://scheduler.internal",
		SchedulerAPIKey: "secret",
		ServerPublicURL: "https://hooktap.internal",
	}, dummyRedis)
	if err != nil {
		t.Fatalf("expected scheduler dispatcher, got error: %v", err)
	}
	if disp2.Mode() != ModeScheduler || consumer2 != nil {
		t.Fatalf("expected scheduler mode & nil consumer, got mode=%q consumer=%v", disp2.Mode(), consumer2)
	}
}

func TestMemoryDispatcherDelayedPromotion(t *testing.T) {
	now := time.Unix(1730000000, 0).UTC()
	clock := func() time.Time { return now }
	md := NewMemoryDispatcher().WithClock(clock)

	res, err := md.Dispatch(context.Background(), JobRequest{
		JobID:   "job_delay",
		Type:    JobTypeReplay,
		RunAt:   now.Add(3 * time.Second),
		Payload: json.RawMessage(`{"ok":true}`),
	})
	if err != nil {
		t.Fatalf("dispatch delayed: %v", err)
	}
	if res.Mode != ModeRedis {
		t.Fatalf("expected redis mode, got %q", res.Mode)
	}

	// Not due yet at +2s.
	promoted, err := md.PromoteDue(context.Background(), now.Add(2*time.Second), 100)
	if err != nil || promoted != 0 {
		t.Fatalf("expected 0 promoted at +2s, got %d err=%v", promoted, err)
	}

	// Due at +3s.
	promoted, err = md.PromoteDue(context.Background(), now.Add(3*time.Second), 100)
	if err != nil || promoted != 1 {
		t.Fatalf("expected 1 promoted at +3s, got %d err=%v", promoted, err)
	}

	env, ok, err := md.PopReady(context.Background(), 50*time.Millisecond)
	if err != nil || !ok || env.JobID != "job_delay" {
		t.Fatalf("expected job_delay popped, got ok=%v env=%+v err=%v", ok, env, err)
	}
}
