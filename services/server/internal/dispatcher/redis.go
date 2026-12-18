package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	ReadyQueueKey   = "queue:jobs:ready"
	DelayedQueueKey = "queue:jobs:delayed"
)

// promoteDueScript atomically moves due jobs from the delayed ZSET into the ready list
// so concurrent pollers or replicas never double-promote the same delayed job.
var promoteDueScript = redis.NewScript(`
local due = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, tonumber(ARGV[2]))
for i = 1, #due do
	redis.call('ZREM', KEYS[1], due[i])
	redis.call('RPUSH', KEYS[2], due[i])
end
return #due
`)

// RedisDispatcher implements JobDispatcher and QueueConsumer using Redis lists and a delayed ZSET.
type RedisDispatcher struct {
	rdb *redis.Client
	now func() time.Time
}

// NewRedisDispatcher creates a Redis-backed local JobDispatcher.
func NewRedisDispatcher(rdb *redis.Client) *RedisDispatcher {
	return &RedisDispatcher{
		rdb: rdb,
		now: time.Now,
	}
}

// WithClock overrides the clock (used for deterministic tests).
func (d *RedisDispatcher) WithClock(fn func() time.Time) *RedisDispatcher {
	if fn != nil {
		d.now = fn
	}
	return d
}

// Mode returns "redis".
func (d *RedisDispatcher) Mode() string {
	return ModeRedis
}

// Dispatch enqueues immediate jobs onto queue:jobs:ready and delayed jobs onto queue:jobs:delayed.
func (d *RedisDispatcher) Dispatch(ctx context.Context, req JobRequest) (*DispatchResult, error) {
	now := d.now().UTC()
	env, err := normalizeRequest(req, now)
	if err != nil {
		return nil, err
	}

	raw, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("dispatcher: marshal job envelope: %w", err)
	}

	if env.RunAt.After(now) {
		if err := d.rdb.ZAdd(ctx, DelayedQueueKey, redis.Z{
			Score:  float64(env.RunAt.UnixMilli()),
			Member: string(raw),
		}).Err(); err != nil {
			return nil, fmt.Errorf("dispatcher: zadd delayed job: %w", err)
		}
	} else {
		if err := d.rdb.RPush(ctx, ReadyQueueKey, string(raw)).Err(); err != nil {
			return nil, fmt.Errorf("dispatcher: rpush ready job: %w", err)
		}
	}

	return &DispatchResult{
		JobID:          env.JobID,
		IdempotencyKey: env.IdempotencyKey,
		Mode:           ModeRedis,
		ScheduledAt:    env.RunAt,
	}, nil
}

// PromoteDue atomically moves up to limit delayed jobs with score <= nowMs to queue:jobs:ready.
func (d *RedisDispatcher) PromoteDue(ctx context.Context, now time.Time, limit int64) (int, error) {
	if limit <= 0 {
		limit = 100
	}
	n, err := promoteDueScript.Run(
		ctx,
		d.rdb,
		[]string{DelayedQueueKey, ReadyQueueKey},
		now.UTC().UnixMilli(),
		limit,
	).Int()
	if err != nil {
		return 0, fmt.Errorf("dispatcher: promote due jobs: %w", err)
	}
	return n, nil
}

// PopReady blocks up to timeout waiting for the next ready job from queue:jobs:ready.
func (d *RedisDispatcher) PopReady(ctx context.Context, timeout time.Duration) (*JobEnvelope, bool, error) {
	if timeout <= 0 {
		timeout = time.Second
	}
	res, err := d.rdb.BLPop(ctx, timeout, ReadyQueueKey).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("dispatcher: blpop ready job: %w", err)
	}
	if len(res) < 2 {
		return nil, false, nil
	}
	var env JobEnvelope
	if err := json.Unmarshal([]byte(res[1]), &env); err != nil {
		return nil, false, fmt.Errorf("dispatcher: unmarshal job envelope: %w", err)
	}
	return &env, true, nil
}
