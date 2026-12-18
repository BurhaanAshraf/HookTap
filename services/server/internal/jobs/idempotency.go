package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	ReplayIdemTTL       = 24 * time.Hour
	BurstIdemTTL        = time.Hour
	DefaultJobResultTTL = time.Hour
	BurstLockTTL        = 120 * time.Second

	StatusQueued    = "queued"
	StatusScheduled = "scheduled"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
)

var (
	ErrJobNotFound         = errors.New("jobs: job not found")
	ErrBurstAlreadyRunning = errors.New("jobs: burst already running for endpoint")
)

// ClaimState reports the atomic outcome of claiming a burst job idempotency key.
type ClaimState string

const (
	ClaimAcquired ClaimState = "acquired"
	ClaimRunning  ClaimState = "processing"
	ClaimDone     ClaimState = "done"
)

// JobRecord tracks status and final aggregate summary for a dispatched Chunk 6 job.
type JobRecord struct {
	JobID       string          `json:"job_id"`
	UserID      string          `json:"user_id"`
	EndpointID  string          `json:"endpoint_id,omitempty"`
	EventID     string          `json:"event_id,omitempty"`
	Type        string          `json:"type"`
	Mode        string          `json:"mode,omitempty"`
	Status      string          `json:"status"`
	ScheduledAt time.Time       `json:"scheduled_at"`
	StartedAt   *time.Time      `json:"started_at,omitempty"`
	CompletedAt *time.Time      `json:"completed_at,omitempty"`
	Summary     json.RawMessage `json:"summary,omitempty"`
	Error       string          `json:"error,omitempty"`
}

// StateStore persists job idempotency keys, per-endpoint burst locks, and job status/summaries.
type StateStore interface {
	ClaimReplayEvent(ctx context.Context, jobID, eventID string, ttl time.Duration) (bool, error)
	CompleteReplayEvent(ctx context.Context, jobID, eventID string, ttl time.Duration) error
	ClaimBurstJob(ctx context.Context, jobID string, ttl time.Duration) (ClaimState, error)
	CompleteBurstJob(ctx context.Context, jobID string, ttl time.Duration) error
	ReleaseBurstClaim(ctx context.Context, jobID string) error
	AcquireBurstLock(ctx context.Context, endpointID, jobID string, ttl time.Duration) (bool, error)
	ReleaseBurstLock(ctx context.Context, endpointID, jobID string) error
	SaveJobRecord(ctx context.Context, rec *JobRecord, ttl time.Duration) error
	GetJobRecord(ctx context.Context, jobID string) (*JobRecord, error)
}

func replayIdemKey(jobID, eventID string) string {
	return fmt.Sprintf("idem:replay:%s:%s", jobID, eventID)
}

func burstIdemKey(jobID string) string {
	return fmt.Sprintf("idem:burst:%s", jobID)
}

func burstLockKey(endpointID string) string {
	return fmt.Sprintf("lock:burst:%s", endpointID)
}

func jobResultKey(jobID string) string {
	return fmt.Sprintf("job:result:%s", jobID)
}

var claimBurstScript = redis.NewScript(`
local cur = redis.call('GET', KEYS[1])
if not cur then
	redis.call('SET', KEYS[1], 'processing', 'EX', tonumber(ARGV[1]))
	return 'acquired'
end
return cur
`)

// acquireBurstLockScript allows acquiring an unlocked endpoint OR re-entering a lock
// already pre-acquired by the same job_id (refreshing its TTL).
var acquireBurstLockScript = redis.NewScript(`
local cur = redis.call('GET', KEYS[1])
if not cur or cur == ARGV[1] then
	redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
	return 1
end
return 0
`)

// releaseBurstLockScript performs compare-and-delete so a finishing burst never clears
// another job's lock.
var releaseBurstLockScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
	return redis.call('DEL', KEYS[1])
end
return 0
`)

// RedisStateStore implements StateStore using Redis keys and atomic Lua scripts.
type RedisStateStore struct {
	rdb *redis.Client
}

// NewRedisStateStore creates a Redis-backed StateStore.
func NewRedisStateStore(rdb *redis.Client) *RedisStateStore {
	return &RedisStateStore{rdb: rdb}
}

func (s *RedisStateStore) ClaimReplayEvent(ctx context.Context, jobID, eventID string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = ReplayIdemTTL
	}
	ok, err := s.rdb.SetNX(ctx, replayIdemKey(jobID, eventID), "processing", ttl).Result()
	if err != nil {
		return false, fmt.Errorf("jobs: claim replay idempotency: %w", err)
	}
	return ok, nil
}

func (s *RedisStateStore) CompleteReplayEvent(ctx context.Context, jobID, eventID string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = ReplayIdemTTL
	}
	if err := s.rdb.Set(ctx, replayIdemKey(jobID, eventID), "done", ttl).Err(); err != nil {
		return fmt.Errorf("jobs: complete replay idempotency: %w", err)
	}
	return nil
}

func (s *RedisStateStore) ClaimBurstJob(ctx context.Context, jobID string, ttl time.Duration) (ClaimState, error) {
	if ttl <= 0 {
		ttl = BurstIdemTTL
	}
	ttlSec := int64(ttl.Seconds())
	if ttlSec <= 0 {
		ttlSec = 3600
	}
	res, err := claimBurstScript.Run(ctx, s.rdb, []string{burstIdemKey(jobID)}, ttlSec).Text()
	if err != nil {
		return "", fmt.Errorf("jobs: claim burst idempotency: %w", err)
	}
	switch res {
	case string(ClaimAcquired):
		return ClaimAcquired, nil
	case string(ClaimDone):
		return ClaimDone, nil
	default:
		return ClaimRunning, nil
	}
}

func (s *RedisStateStore) CompleteBurstJob(ctx context.Context, jobID string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = BurstIdemTTL
	}
	if err := s.rdb.Set(ctx, burstIdemKey(jobID), "done", ttl).Err(); err != nil {
		return fmt.Errorf("jobs: complete burst idempotency: %w", err)
	}
	return nil
}

func (s *RedisStateStore) ReleaseBurstClaim(ctx context.Context, jobID string) error {
	if err := s.rdb.Del(ctx, burstIdemKey(jobID)).Err(); err != nil {
		return fmt.Errorf("jobs: release burst idempotency claim: %w", err)
	}
	return nil
}

func (s *RedisStateStore) AcquireBurstLock(ctx context.Context, endpointID, jobID string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = BurstLockTTL
	}
	ttlSec := int64(ttl.Seconds())
	if ttlSec <= 0 {
		ttlSec = 120
	}
	ok, err := acquireBurstLockScript.Run(ctx, s.rdb, []string{burstLockKey(endpointID)}, jobID, ttlSec).Int()
	if err != nil {
		return false, fmt.Errorf("jobs: acquire burst lock: %w", err)
	}
	return ok == 1, nil
}

func (s *RedisStateStore) ReleaseBurstLock(ctx context.Context, endpointID, jobID string) error {
	if err := releaseBurstLockScript.Run(ctx, s.rdb, []string{burstLockKey(endpointID)}, jobID).Err(); err != nil {
		return fmt.Errorf("jobs: release burst lock: %w", err)
	}
	return nil
}

func (s *RedisStateStore) SaveJobRecord(ctx context.Context, rec *JobRecord, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = DefaultJobResultTTL
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("jobs: marshal job record: %w", err)
	}
	if err := s.rdb.Set(ctx, jobResultKey(rec.JobID), raw, ttl).Err(); err != nil {
		return fmt.Errorf("jobs: save job record: %w", err)
	}
	return nil
}

func (s *RedisStateStore) GetJobRecord(ctx context.Context, jobID string) (*JobRecord, error) {
	raw, err := s.rdb.Get(ctx, jobResultKey(jobID)).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, ErrJobNotFound
		}
		return nil, fmt.Errorf("jobs: get job record: %w", err)
	}
	var rec JobRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("jobs: unmarshal job record: %w", err)
	}
	return &rec, nil
}

// MemoryStateStore is a thread-safe in-memory StateStore for unit tests without Redis.
type MemoryStateStore struct {
	mu           sync.Mutex
	replayIdem   map[string]string
	burstIdem    map[string]string
	burstLocks   map[string]string
	records      map[string]*JobRecord
	recordTTLs   map[string]time.Duration
}

// NewMemoryStateStore creates an in-memory StateStore.
func NewMemoryStateStore() *MemoryStateStore {
	return &MemoryStateStore{
		replayIdem: make(map[string]string),
		burstIdem:  make(map[string]string),
		burstLocks: make(map[string]string),
		records:    make(map[string]*JobRecord),
		recordTTLs: make(map[string]time.Duration),
	}
}

func (m *MemoryStateStore) ClaimReplayEvent(_ context.Context, jobID, eventID string, _ time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := replayIdemKey(jobID, eventID)
	if _, exists := m.replayIdem[k]; exists {
		return false, nil
	}
	m.replayIdem[k] = "processing"
	return true, nil
}

func (m *MemoryStateStore) CompleteReplayEvent(_ context.Context, jobID, eventID string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.replayIdem[replayIdemKey(jobID, eventID)] = "done"
	return nil
}

func (m *MemoryStateStore) ClaimBurstJob(_ context.Context, jobID string, _ time.Duration) (ClaimState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := burstIdemKey(jobID)
	cur, exists := m.burstIdem[k]
	if !exists {
		m.burstIdem[k] = "processing"
		return ClaimAcquired, nil
	}
	if cur == "done" {
		return ClaimDone, nil
	}
	return ClaimRunning, nil
}

func (m *MemoryStateStore) CompleteBurstJob(_ context.Context, jobID string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.burstIdem[burstIdemKey(jobID)] = "done"
	return nil
}

func (m *MemoryStateStore) ReleaseBurstClaim(_ context.Context, jobID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.burstIdem, burstIdemKey(jobID))
	return nil
}

func (m *MemoryStateStore) AcquireBurstLock(_ context.Context, endpointID, jobID string, _ time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := burstLockKey(endpointID)
	cur, exists := m.burstLocks[k]
	if !exists || cur == jobID {
		m.burstLocks[k] = jobID
		return true, nil
	}
	return false, nil
}

func (m *MemoryStateStore) ReleaseBurstLock(_ context.Context, endpointID, jobID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := burstLockKey(endpointID)
	if m.burstLocks[k] == jobID {
		delete(m.burstLocks, k)
	}
	return nil
}

func (m *MemoryStateStore) SaveJobRecord(_ context.Context, rec *JobRecord, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = DefaultJobResultTTL
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *rec
	if rec.Summary != nil {
		cp.Summary = append(json.RawMessage(nil), rec.Summary...)
	}
	m.records[rec.JobID] = &cp
	m.recordTTLs[rec.JobID] = ttl
	return nil
}

func (m *MemoryStateStore) GetJobRecord(_ context.Context, jobID string) (*JobRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[jobID]
	if !ok {
		return nil, ErrJobNotFound
	}
	cp := *rec
	if rec.Summary != nil {
		cp.Summary = append(json.RawMessage(nil), rec.Summary...)
	}
	return &cp, nil
}

// LastRecordTTL returns the most recent TTL stored for jobID (helper for unit tests).
func (m *MemoryStateStore) LastRecordTTL(jobID string) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.recordTTLs[jobID]
}

// HasBurstLock reports whether endpointID is currently locked (helper for unit tests).
func (m *MemoryStateStore) HasBurstLock(endpointID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.burstLocks[burstLockKey(endpointID)]
	return ok
}
