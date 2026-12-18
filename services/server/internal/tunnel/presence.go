package tunnel

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// PresenceStore tracks live online tunnel presence across endpoints.
type PresenceStore interface {
	SetOnline(ctx context.Context, endpointID, ownerID string, ttl time.Duration) error
	SetOffline(ctx context.Context, endpointID, ownerID string) error
	IsOnline(ctx context.Context, endpointID string) (bool, error)
	OnlineMap(ctx context.Context, endpointIDs []string) (map[string]bool, error)
}

// OnlineKey returns the Redis key used to track whether an endpoint has an active tunnel.
func OnlineKey(endpointID string) string {
	return "tunnel:online:" + endpointID
}

// setOnlineScript writes tunnel:online:{endpoint_id} = ARGV[1] (<instanceID>:<connID>) with PX TTL,
// rejecting stale delayed writes from an older connID on the SAME instanceID (parsed with tonumber)
// while always allowing overwrites when the stored instanceID differs (restart/failover safety).
var setOnlineScript = redis.NewScript(`
local cur = redis.call("GET", KEYS[1])
if cur then
	local curInst, curSeq = string.match(cur, "^([^:]+):(%d+)$")
	local newInst, newSeq = string.match(ARGV[1], "^([^:]+):(%d+)$")
	if curInst and newInst and curInst == newInst and tonumber(newSeq) < tonumber(curSeq) then
		return 0
	end
end
redis.call("SET", KEYS[1], ARGV[1], "PX", tonumber(ARGV[2]))
return 1
`)

// compareAndDeleteScript deletes KEYS[1] only if its current value matches ARGV[1] (ownerID).
// This prevents an evicted/superseded connection's teardown from deleting a newer CLI's presence key.
var compareAndDeleteScript = redis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

// RedisPresenceStore implements PresenceStore backed by Redis.
type RedisPresenceStore struct {
	rdb *redis.Client
}

// NewRedisPresenceStore creates a Redis-backed PresenceStore.
func NewRedisPresenceStore(rdb *redis.Client) *RedisPresenceStore {
	return &RedisPresenceStore{rdb: rdb}
}

// SetOnline writes tunnel:online:{endpoint_id} = ownerID with ttl using monotonic connID protection.
func (s *RedisPresenceStore) SetOnline(ctx context.Context, endpointID, ownerID string, ttl time.Duration) error {
	ttlMS := ttl.Milliseconds()
	if ttlMS < 1000 {
		ttlMS = 1000
	}
	err := setOnlineScript.Run(ctx, s.rdb, []string{OnlineKey(endpointID)}, ownerID, ttlMS).Err()
	if err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("tunnel presence set online: %w", err)
	}
	return nil
}

// SetOffline atomically deletes tunnel:online:{endpoint_id} only if owned by ownerID.
func (s *RedisPresenceStore) SetOffline(ctx context.Context, endpointID, ownerID string) error {
	err := compareAndDeleteScript.Run(ctx, s.rdb, []string{OnlineKey(endpointID)}, ownerID).Err()
	if err != nil && !errors.Is(err, redis.Nil) {
		return fmt.Errorf("tunnel presence set offline: %w", err)
	}
	return nil
}

// IsOnline reports whether tunnel:online:{endpoint_id} exists in Redis.
func (s *RedisPresenceStore) IsOnline(ctx context.Context, endpointID string) (bool, error) {
	n, err := s.rdb.Exists(ctx, OnlineKey(endpointID)).Result()
	if err != nil {
		return false, fmt.Errorf("tunnel presence is online: %w", err)
	}
	return n > 0, nil
}

// OnlineMap checks online presence for multiple endpoint IDs in a single MGET round-trip.
func (s *RedisPresenceStore) OnlineMap(ctx context.Context, endpointIDs []string) (map[string]bool, error) {
	result := make(map[string]bool, len(endpointIDs))
	if len(endpointIDs) == 0 {
		return result, nil
	}

	keys := make([]string, len(endpointIDs))
	for i, id := range endpointIDs {
		keys[i] = OnlineKey(id)
	}

	vals, err := s.rdb.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, fmt.Errorf("tunnel presence online map: %w", err)
	}
	for i, id := range endpointIDs {
		result[id] = i < len(vals) && vals[i] != nil
	}
	return result, nil
}
