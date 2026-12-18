package tunnel

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	DefaultBufferMaxEvents = 500
	DefaultBufferTTL       = 7 * 24 * time.Hour
)

// BufferStore manages per-endpoint FIFO offline webhook buffer queues.
type BufferStore interface {
	Push(ctx context.Context, endpointID, eventID string) error
	Pop(ctx context.Context, endpointID string) (string, bool, error)
	RequeueFront(ctx context.Context, endpointID, eventID string) error
	Len(ctx context.Context, endpointID string) (int64, error)
	LenMap(ctx context.Context, endpointIDs []string) (map[string]int64, error)
}

// BufferKey returns the Redis list key for an endpoint's offline buffer.
func BufferKey(endpointID string) string {
	return "buffer:" + endpointID
}

// pushAndTrimScript atomically appends eventID to the tail, evicts oldest items beyond maxEvents,
// and refreshes the safety TTL so abandoned offline queues never leak Redis memory.
var pushAndTrimScript = redis.NewScript(`
redis.call("RPUSH", KEYS[1], ARGV[1])
redis.call("LTRIM", KEYS[1], -tonumber(ARGV[2]), -1)
redis.call("EXPIRE", KEYS[1], tonumber(ARGV[3]))
return redis.call("LLEN", KEYS[1])
`)

// requeueFrontScript atomically pushes an undelivered eventID back to the head of the queue,
// caps length to maxEvents, and refreshes the safety TTL.
var requeueFrontScript = redis.NewScript(`
redis.call("LPUSH", KEYS[1], ARGV[1])
redis.call("LTRIM", KEYS[1], 0, tonumber(ARGV[2]) - 1)
redis.call("EXPIRE", KEYS[1], tonumber(ARGV[3]))
return redis.call("LLEN", KEYS[1])
`)

// RedisBufferStore implements BufferStore backed by Redis Lists.
type RedisBufferStore struct {
	rdb       *redis.Client
	maxEvents int
	ttlSec    int64
}

// NewRedisBufferStore creates a RedisBufferStore capped at maxEvents with a safety TTL.
func NewRedisBufferStore(rdb *redis.Client, maxEvents int, ttl time.Duration) *RedisBufferStore {
	if maxEvents <= 0 {
		maxEvents = DefaultBufferMaxEvents
	}
	if ttl <= 0 {
		ttl = DefaultBufferTTL
	}
	ttlSec := int64(ttl.Seconds())
	if ttlSec < 60 {
		ttlSec = 60
	}
	return &RedisBufferStore{
		rdb:       rdb,
		maxEvents: maxEvents,
		ttlSec:    ttlSec,
	}
}

// Push appends eventID to buffer:{endpoint_id}, trimming oldest items beyond maxEvents.
func (s *RedisBufferStore) Push(ctx context.Context, endpointID, eventID string) error {
	if err := pushAndTrimScript.Run(ctx, s.rdb, []string{BufferKey(endpointID)}, eventID, s.maxEvents, s.ttlSec).Err(); err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("tunnel buffer push: %w", err)
	}
	return nil
}

// Pop removes and returns the oldest buffered eventID from buffer:{endpoint_id}.
func (s *RedisBufferStore) Pop(ctx context.Context, endpointID string) (string, bool, error) {
	val, err := s.rdb.LPop(ctx, BufferKey(endpointID)).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("tunnel buffer pop: %w", err)
	}
	return val, true, nil
}

// RequeueFront restores eventID to the head of buffer:{endpoint_id} after a mid-drain disconnect or saturation.
func (s *RedisBufferStore) RequeueFront(ctx context.Context, endpointID, eventID string) error {
	if err := requeueFrontScript.Run(ctx, s.rdb, []string{BufferKey(endpointID)}, eventID, s.maxEvents, s.ttlSec).Err(); err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("tunnel buffer requeue front: %w", err)
	}
	return nil
}

// Len returns the current number of buffered events for endpointID.
func (s *RedisBufferStore) Len(ctx context.Context, endpointID string) (int64, error) {
	n, err := s.rdb.LLen(ctx, BufferKey(endpointID)).Result()
	if err != nil {
		return 0, fmt.Errorf("tunnel buffer len: %w", err)
	}
	return n, nil
}

// LenMap returns buffered queue lengths for multiple endpoint IDs in a single pipeline round-trip.
func (s *RedisBufferStore) LenMap(ctx context.Context, endpointIDs []string) (map[string]int64, error) {
	out := make(map[string]int64, len(endpointIDs))
	if len(endpointIDs) == 0 {
		return out, nil
	}

	pipe := s.rdb.Pipeline()
	cmds := make([]*redis.IntCmd, len(endpointIDs))
	for i, id := range endpointIDs {
		cmds[i] = pipe.LLen(ctx, BufferKey(id))
	}
	if _, err := pipe.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("tunnel buffer len map: %w", err)
	}
	for i, id := range endpointIDs {
		n, err := cmds[i].Result()
		if err == nil {
			out[id] = n
		}
	}
	return out, nil
}

// Clear removes the offline buffer key for endpointID (e.g. when an endpoint is deleted).
func (s *RedisBufferStore) Clear(ctx context.Context, endpointID string) error {
	if err := s.rdb.Del(ctx, BufferKey(endpointID)).Err(); err != nil {
		return fmt.Errorf("tunnel buffer clear: %w", err)
	}
	return nil
}
