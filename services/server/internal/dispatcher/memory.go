package dispatcher

import (
	"context"
	"sync"
	"time"
)

// MemoryDispatcher is a thread-safe in-memory JobDispatcher + QueueConsumer for unit tests.
type MemoryDispatcher struct {
	mu      sync.Mutex
	ready   []JobEnvelope
	delayed []JobEnvelope
	notify  chan struct{}
	now     func() time.Time
}

// NewMemoryDispatcher creates an in-memory dispatcher for tests without Redis.
func NewMemoryDispatcher() *MemoryDispatcher {
	return &MemoryDispatcher{
		notify: make(chan struct{}, 1),
		now:    time.Now,
	}
}

// WithClock overrides the clock used by MemoryDispatcher.
func (m *MemoryDispatcher) WithClock(fn func() time.Time) *MemoryDispatcher {
	if fn != nil {
		m.now = fn
	}
	return m
}

func (m *MemoryDispatcher) Mode() string {
	return ModeRedis
}

func (m *MemoryDispatcher) Dispatch(_ context.Context, req JobRequest) (*DispatchResult, error) {
	now := m.now().UTC()
	env, err := normalizeRequest(req, now)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if env.RunAt.After(now) {
		m.delayed = append(m.delayed, env)
	} else {
		m.ready = append(m.ready, env)
		m.signalLocked()
	}
	m.mu.Unlock()

	return &DispatchResult{
		JobID:          env.JobID,
		IdempotencyKey: env.IdempotencyKey,
		Mode:           ModeRedis,
		ScheduledAt:    env.RunAt,
	}, nil
}

func (m *MemoryDispatcher) PromoteDue(_ context.Context, now time.Time, limit int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var remaining []JobEnvelope
	promoted := 0
	for _, env := range m.delayed {
		if (limit <= 0 || int64(promoted) < limit) && !env.RunAt.After(now.UTC()) {
			m.ready = append(m.ready, env)
			promoted++
		} else {
			remaining = append(remaining, env)
		}
	}
	m.delayed = remaining
	if promoted > 0 {
		m.signalLocked()
	}
	return promoted, nil
}

func (m *MemoryDispatcher) PopReady(ctx context.Context, timeout time.Duration) (*JobEnvelope, bool, error) {
	if env, ok := m.tryPop(); ok {
		return env, true, nil
	}
	if timeout <= 0 {
		timeout = 50 * time.Millisecond
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, false, ctx.Err()
		case <-timer.C:
			return nil, false, nil
		case <-m.notify:
			if env, ok := m.tryPop(); ok {
				return env, true, nil
			}
		}
	}
}

func (m *MemoryDispatcher) tryPop() (*JobEnvelope, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ready) == 0 {
		return nil, false
	}
	env := m.ready[0]
	m.ready = m.ready[1:]
	return &env, true
}

func (m *MemoryDispatcher) signalLocked() {
	select {
	case m.notify <- struct{}{}:
	default:
	}
}
