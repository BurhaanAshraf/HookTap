package ingress

import (
	"github.com/redis/go-redis/v9"

	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
)

// RateLimiter aliases ratelimit.RateLimiter so existing callers and tests keep compiling cleanly.
type RateLimiter = ratelimit.RateLimiter

// RedisRateLimiter aliases ratelimit.RedisRateLimiter.
type RedisRateLimiter = ratelimit.RedisRateLimiter

// NewRedisRateLimiter creates a RedisRateLimiter backed by rdb.
func NewRedisRateLimiter(rdb *redis.Client) *RedisRateLimiter {
	return ratelimit.NewRedisRateLimiter(rdb)
}
