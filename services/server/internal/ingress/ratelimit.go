package ingress

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// RateLimiter checks fixed-window rate limits.
type RateLimiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfterSec int, err error)
}

// allowScript atomically increments the rate-limit key and ensures/repairs its TTL
// so a crash or network blip between INCR and EXPIRE can never permanently lock out a client.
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
