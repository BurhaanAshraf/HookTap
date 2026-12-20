package ratelimit

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	defaultErrorLogInterval  = 10 * time.Second
	maxFailClosedRetryAfterS = 5
)

// RateLimiter checks fixed-window rate limits.
type RateLimiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfterSec int, err error)
}

// PeekableLimiter is an optional extension of RateLimiter that checks whether a key
// has already reached or exceeded limit without incrementing it (used for failure lockouts).
type PeekableLimiter interface {
	RateLimiter
	Check(ctx context.Context, key string, limit int) (allowed bool, retryAfterSec int, err error)
}

// checkScript reads the current counter and remaining TTL without mutating the key.
var checkScript = redis.NewScript(`
local raw = redis.call("GET", KEYS[1])
if not raw then
	return {0, 0}
end
local count = tonumber(raw) or 0
local ttl = redis.call("TTL", KEYS[1])
return {count, ttl}
`)

// allowScript atomically increments the rate-limit key and ensures/repairs its TTL
// so a crash or Redis restart between INCR and EXPIRE can never leave a permanent
// no-TTL counter or permanently lock out a client.
var allowScript = redis.NewScript(`
local count = redis.call("INCR", KEYS[1])
local ttl = redis.call("TTL", KEYS[1])
if count == 1 or ttl < 0 then
	redis.call("EXPIRE", KEYS[1], tonumber(ARGV[1]))
	ttl = tonumber(ARGV[1])
end
return {count, ttl}
`)

// RedisRateLimiter implements RateLimiter using an atomic Redis Lua INCR + EXPIRE script.
type RedisRateLimiter struct {
	rdb *redis.Client
}

// NewRedisRateLimiter creates a RedisRateLimiter.
func NewRedisRateLimiter(rdb *redis.Client) *RedisRateLimiter {
	return &RedisRateLimiter{rdb: rdb}
}

// Allow increments the counter for key and returns whether it is within limit.
func (r *RedisRateLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, int, error) {
	windowSec := int64(window.Seconds())
	if windowSec < 1 {
		windowSec = 1
	}

	vals, err := allowScript.Run(ctx, r.rdb, []string{key}, windowSec).Int64Slice()
	if err != nil {
		return false, 0, fmt.Errorf("ratelimit: allow %s: %w", key, err)
	}
	if len(vals) < 2 {
		return false, 0, fmt.Errorf("ratelimit: unexpected lua result for %s", key)
	}
	count := vals[0]
	ttl := vals[1]

	if int(count) <= limit {
		return true, 0, nil
	}

	retryAfter := int(ttl)
	if retryAfter < 1 {
		retryAfter = 1
	}
	return false, retryAfter, nil
}

// Check reports whether key's current counter is strictly below limit without mutating it.
func (r *RedisRateLimiter) Check(ctx context.Context, key string, limit int) (bool, int, error) {
	vals, err := checkScript.Run(ctx, r.rdb, []string{key}).Int64Slice()
	if err != nil {
		return false, 0, fmt.Errorf("ratelimit: check %s: %w", key, err)
	}
	if len(vals) < 2 {
		return false, 0, fmt.Errorf("ratelimit: unexpected lua check result for %s", key)
	}
	count := vals[0]
	ttl := vals[1]

	if int(count) < limit {
		return true, 0, nil
	}
	retryAfter := int(ttl)
	if retryAfter < 1 {
		retryAfter = 1
	}
	return false, retryAfter, nil
}

type errorLogThrottle struct {
	mu         sync.Mutex
	interval   time.Duration
	lastLogged time.Time
	suppressed int64
	now        func() time.Time
	logf       func(format string, args ...any)
}

func (t *errorLogThrottle) log(mode, key string, err error) {
	t.mu.Lock()
	nowFn := t.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	if !t.lastLogged.IsZero() && now.Sub(t.lastLogged) < t.interval {
		t.suppressed++
		t.mu.Unlock()
		return
	}
	suppressed := t.suppressed
	t.suppressed = 0
	t.lastLogged = now
	logFn := t.logf
	t.mu.Unlock()

	if logFn == nil {
		logFn = log.Printf
	}
	if suppressed > 0 {
		logFn("ratelimit: backend error (%s, key=%s, suppressed=%d): %v", mode, key, suppressed, err)
	} else {
		logFn("ratelimit: backend error (%s, key=%s): %v", mode, key, err)
	}
}

func (t *errorLogThrottle) reset() {
	t.mu.Lock()
	t.lastLogged = time.Time{}
	t.suppressed = 0
	t.mu.Unlock()
}

var defaultErrLogThrottle = &errorLogThrottle{
	interval: defaultErrorLogInterval,
}

// ResetErrorLogThrottle resets the package-level error log throttle state (intended for tests).
func ResetErrorLogThrottle() {
	defaultErrLogThrottle.reset()
}

// AllowOrDeny evaluates key against limit/window using limiter and enforces the caller's
// failure policy when limiter returns an error:
//   - If limiter is nil or limit <= 0, the request is allowed.
//   - If limiter errors and failClosed is true, returns allowed=false with a bounded Retry-After
//     and logs the error (rate-limited).
//   - If limiter errors and failClosed is false, returns allowed=true (fail-open) and logs
//     the error with rate-limiting so outages remain observable without log spam.
func AllowOrDeny(
	ctx context.Context,
	limiter RateLimiter,
	key string,
	limit int,
	window time.Duration,
	failClosed bool,
) (allowed bool, retryAfterSec int, err error) {
	return allowOrDenyWithThrottle(ctx, limiter, key, limit, window, failClosed, defaultErrLogThrottle)
}

// CheckOrDeny checks whether key is below limit without incrementing it (when limiter implements
// PeekableLimiter), enforcing failClosed vs. failOpen on backend errors identically to AllowOrDeny.
func CheckOrDeny(
	ctx context.Context,
	limiter RateLimiter,
	key string,
	limit int,
	window time.Duration,
	failClosed bool,
) (allowed bool, retryAfterSec int, err error) {
	return checkOrDenyWithThrottle(ctx, limiter, key, limit, window, failClosed, defaultErrLogThrottle)
}

func checkOrDenyWithThrottle(
	ctx context.Context,
	limiter RateLimiter,
	key string,
	limit int,
	window time.Duration,
	failClosed bool,
	throttle *errorLogThrottle,
) (bool, int, error) {
	if limiter == nil || limit <= 0 {
		return true, 0, nil
	}
	peek, ok := limiter.(PeekableLimiter)
	if !ok {
		return true, 0, nil
	}
	allowed, retryAfter, err := peek.Check(ctx, key, limit)
	if err != nil {
		if failClosed {
			throttle.log("fail-closed", key, err)
			return false, failClosedRetryAfter(window), err
		}
		throttle.log("fail-open", key, err)
		return true, 0, err
	}
	if !allowed && retryAfter < 1 {
		retryAfter = 1
	}
	return allowed, retryAfter, nil
}

func allowOrDenyWithThrottle(
	ctx context.Context,
	limiter RateLimiter,
	key string,
	limit int,
	window time.Duration,
	failClosed bool,
	throttle *errorLogThrottle,
) (bool, int, error) {
	if limiter == nil || limit <= 0 {
		return true, 0, nil
	}
	allowed, retryAfter, err := limiter.Allow(ctx, key, limit, window)
	if err != nil {
		if failClosed {
			throttle.log("fail-closed", key, err)
			return false, failClosedRetryAfter(window), err
		}
		throttle.log("fail-open", key, err)
		return true, 0, err
	}
	if !allowed && retryAfter < 1 {
		retryAfter = 1
	}
	return allowed, retryAfter, nil
}

func failClosedRetryAfter(window time.Duration) int {
	sec := int(window.Seconds())
	if sec < 1 {
		return 1
	}
	if sec > maxFailClosedRetryAfterS {
		return maxFailClosedRetryAfterS
	}
	return sec
}
