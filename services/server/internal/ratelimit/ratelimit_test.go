package ratelimit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubLimiter struct {
	fn func(ctx context.Context, key string, limit int, window time.Duration) (bool, int, error)
}

func (s *stubLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	return s.fn(ctx, key, limit, window)
}

func TestAllowOrDeny(t *testing.T) {
	ctx := context.Background()

	t.Run("nil_limiter_or_non_positive_limit_allows", func(t *testing.T) {
		allowed, retry, err := AllowOrDeny(ctx, nil, "rl:test", 10, time.Minute, true)
		if !allowed || retry != 0 || err != nil {
			t.Fatalf("nil limiter: got allowed=%v retry=%d err=%v, want true/0/nil", allowed, retry, err)
		}

		called := false
		lim := &stubLimiter{fn: func(context.Context, string, int, time.Duration) (bool, int, error) {
			called = true
			return false, 60, nil
		}}
		allowed, retry, err = AllowOrDeny(ctx, lim, "rl:test", 0, time.Minute, true)
		if !allowed || retry != 0 || err != nil || called {
			t.Fatalf("limit=0: got allowed=%v retry=%d err=%v called=%v", allowed, retry, err, called)
		}
	})

	t.Run("passes_through_allowed_and_clamps_denied_retry_after", func(t *testing.T) {
		lim := &stubLimiter{fn: func(_ context.Context, _ string, _ int, _ time.Duration) (bool, int, error) {
			return true, 0, nil
		}}
		allowed, retry, err := AllowOrDeny(ctx, lim, "rl:ok", 5, time.Minute, true)
		if !allowed || retry != 0 || err != nil {
			t.Fatalf("allowed case: got allowed=%v retry=%d err=%v", allowed, retry, err)
		}

		limDeny := &stubLimiter{fn: func(_ context.Context, _ string, _ int, _ time.Duration) (bool, int, error) {
			return false, 0, nil
		}}
		allowed, retry, err = AllowOrDeny(ctx, limDeny, "rl:deny", 5, time.Minute, false)
		if allowed || retry != 1 || err != nil {
			t.Fatalf("denied case: got allowed=%v retry=%d err=%v, want false/1/nil", allowed, retry, err)
		}
	})

	t.Run("fail_closed_denies_and_logs_on_backend_error", func(t *testing.T) {
		origOut := log.Writer()
		t.Cleanup(func() {
			log.SetOutput(origOut)
			ResetErrorLogThrottle()
		})
		ResetErrorLogThrottle()
		var buf bytes.Buffer
		log.SetOutput(&buf)

		backendErr := errors.New("redis connection refused")
		lim := &stubLimiter{fn: func(context.Context, string, int, time.Duration) (bool, int, error) {
			return false, 0, backendErr
		}}

		allowed, retry, err := AllowOrDeny(ctx, lim, "rl:auth:login:1.2.3.4", 10, time.Minute, true)
		if allowed {
			t.Fatalf("expected failClosed=true to deny on backend error")
		}
		if retry < 1 || retry > maxFailClosedRetryAfterS {
			t.Fatalf("expected retryAfter in [1,%d], got %d", maxFailClosedRetryAfterS, retry)
		}
		if !errors.Is(err, backendErr) {
			t.Fatalf("expected wrapped/matching backend error, got %v", err)
		}
		if !strings.Contains(buf.String(), "fail-closed") || !strings.Contains(buf.String(), "redis connection refused") {
			t.Fatalf("expected fail-closed error log, got %q", buf.String())
		}
	})

	t.Run("fail_open_allows_and_logs_on_backend_error", func(t *testing.T) {
		origOut := log.Writer()
		t.Cleanup(func() {
			log.SetOutput(origOut)
			ResetErrorLogThrottle()
		})
		ResetErrorLogThrottle()
		var buf bytes.Buffer
		log.SetOutput(&buf)

		backendErr := errors.New("redis timeout")
		lim := &stubLimiter{fn: func(context.Context, string, int, time.Duration) (bool, int, error) {
			return false, 0, backendErr
		}}

		allowed, retry, err := AllowOrDeny(ctx, lim, "rl:ingress:ep:ep-1", 600, time.Minute, false)
		if !allowed || retry != 0 {
			t.Fatalf("expected failClosed=false to allow with retry=0, got allowed=%v retry=%d", allowed, retry)
		}
		if !errors.Is(err, backendErr) {
			t.Fatalf("expected backend error returned for observability, got %v", err)
		}
		if !strings.Contains(buf.String(), "fail-open") || !strings.Contains(buf.String(), "redis timeout") {
			t.Fatalf("expected fail-open error log, got %q", buf.String())
		}
	})

	t.Run("throttles_error_logs_and_reports_suppressed_count", func(t *testing.T) {
		now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		var mu sync.Mutex
		var logs []string
		throttle := &errorLogThrottle{
			interval: 10 * time.Second,
			now:      func() time.Time { return now },
			logf: func(format string, args ...any) {
				mu.Lock()
				logs = append(logs, fmt.Sprintf(format, args...))
				mu.Unlock()
			},
		}
		lim := &stubLimiter{fn: func(context.Context, string, int, time.Duration) (bool, int, error) {
			return false, 0, errors.New("redis down")
		}}

		// 5 immediate errors -> only 1 log emitted, 4 suppressed.
		for i := 0; i < 5; i++ {
			allowed, _, err := allowOrDenyWithThrottle(ctx, lim, "rl:ingress:ep:1", 10, time.Minute, false, throttle)
			if !allowed || err == nil {
				t.Fatalf("call %d: expected fail-open allowed=true err!=nil", i)
			}
		}
		if len(logs) != 1 {
			t.Fatalf("expected 1 throttled log line, got %d: %v", len(logs), logs)
		}

		// Advance clock past interval -> next error logs with suppressed=4.
		now = now.Add(11 * time.Second)
		_, _, _ = allowOrDenyWithThrottle(ctx, lim, "rl:ingress:ep:1", 10, time.Minute, false, throttle)
		if len(logs) != 2 {
			t.Fatalf("expected 2 log lines after interval, got %d: %v", len(logs), logs)
		}
		if !strings.Contains(logs[1], "suppressed=4") {
			t.Fatalf("expected second log to include suppressed=4, got %q", logs[1])
		}
	})

	t.Run("concurrent_fail_open_is_race_free", func(t *testing.T) {
		throttle := &errorLogThrottle{
			interval: time.Hour,
			logf:     func(string, ...any) {},
		}
		lim := &stubLimiter{fn: func(context.Context, string, int, time.Duration) (bool, int, error) {
			return false, 0, errors.New("boom")
		}}

		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 20; j++ {
					allowed, _, _ := allowOrDenyWithThrottle(ctx, lim, "rl:concurrent", 10, time.Minute, false, throttle)
					if !allowed {
						t.Errorf("expected fail-open allowed=true")
					}
				}
			}()
		}
		wg.Wait()
	})
}

type stubPeekableLimiter struct {
	allowFn func(ctx context.Context, key string, limit int, window time.Duration) (bool, int, error)
	checkFn func(ctx context.Context, key string, limit int) (bool, int, error)
}

func (s *stubPeekableLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	return s.allowFn(ctx, key, limit, window)
}

func (s *stubPeekableLimiter) Check(ctx context.Context, key string, limit int) (bool, int, error) {
	return s.checkFn(ctx, key, limit)
}

func TestCheckOrDeny(t *testing.T) {
	ctx := context.Background()

	// Non-peekable limiter allows gracefully.
	plain := &stubLimiter{fn: func(context.Context, string, int, time.Duration) (bool, int, error) {
		return false, 60, nil
	}}
	if allowed, retry, err := CheckOrDeny(ctx, plain, "rl:lock", 5, 5*time.Minute, true); !allowed || retry != 0 || err != nil {
		t.Fatalf("non-peekable limiter: got allowed=%v retry=%d err=%v, want true/0/nil", allowed, retry, err)
	}

	// Peekable limiter under limit vs locked out.
	locked := &stubPeekableLimiter{
		checkFn: func(_ context.Context, _ string, _ int) (bool, int, error) {
			return false, 120, nil
		},
	}
	if allowed, retry, err := CheckOrDeny(ctx, locked, "rl:lock", 5, 5*time.Minute, true); allowed || retry != 120 || err != nil {
		t.Fatalf("locked out: got allowed=%v retry=%d err=%v, want false/120/nil", allowed, retry, err)
	}

	// Peekable limiter backend error -> fail-closed denies with bounded Retry-After.
	origOut := log.Writer()
	t.Cleanup(func() {
		log.SetOutput(origOut)
		ResetErrorLogThrottle()
	})
	ResetErrorLogThrottle()
	var buf bytes.Buffer
	log.SetOutput(&buf)

	errLim := &stubPeekableLimiter{
		checkFn: func(_ context.Context, _ string, _ int) (bool, int, error) {
			return false, 0, errors.New("redis down")
		},
	}
	allowed, retry, err := CheckOrDeny(ctx, errLim, "rl:lock", 5, 5*time.Minute, true)
	if allowed || err == nil || retry < 1 || retry > maxFailClosedRetryAfterS {
		t.Fatalf("fail-closed check error: got allowed=%v retry=%d err=%v", allowed, retry, err)
	}
}
