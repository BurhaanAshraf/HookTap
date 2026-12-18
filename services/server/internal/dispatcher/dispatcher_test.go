package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hooktap/hooktap/services/server/internal/config"
)

func TestSchedulerDispatcherSubmitRetriesAndRejects(t *testing.T) {
	t.Run("success_with_headers_and_callback_payload", func(t *testing.T) {
		var (
			gotAuth   string
			gotIdem   string
			gotPath   string
			gotSubmit schedulerSubmitPayload
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotIdem = r.Header.Get("Idempotency-Key")
			gotPath = r.URL.Path
			if err := json.NewDecoder(r.Body).Decode(&gotSubmit); err != nil {
				t.Errorf("decode submit payload: %v", err)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"ext_job_123"}`))
		}))
		defer srv.Close()

		sd, err := NewSchedulerDispatcher(SchedulerOptions{
			APIURL:          srv.URL,
			APIKey:          "sched_secret_key",
			ServerPublicURL: "https://hooktap.example.com/",
			BaseBackoff:     5 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("new scheduler dispatcher: %v", err)
		}

		runAt := time.Now().UTC().Add(30 * time.Second).Truncate(time.Second)
		res, err := sd.Dispatch(context.Background(), JobRequest{
			JobID:          "job_abc",
			Type:           JobTypeReplay,
			IdempotencyKey: "replay:job_abc:evt_1",
			RunAt:          runAt,
			Payload:        json.RawMessage(`{"event_ids":["evt_1"]}`),
		})
		if err != nil {
			t.Fatalf("dispatch: %v", err)
		}

		if gotPath != "/v1/jobs" {
			t.Fatalf("expected path /v1/jobs, got %q", gotPath)
		}
		if gotAuth != "Bearer sched_secret_key" {
			t.Fatalf("expected Bearer auth header, got %q", gotAuth)
		}
		if gotIdem != "replay:job_abc:evt_1" {
			t.Fatalf("expected Idempotency-Key header, got %q", gotIdem)
		}
		if gotSubmit.CallbackURL != "https://hooktap.example.com/internal/jobs/replay" {
			t.Fatalf("unexpected callback_url: %q", gotSubmit.CallbackURL)
		}
		if res.Mode != ModeScheduler || res.ExternalJobID != "ext_job_123" || res.JobID != "job_abc" {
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
