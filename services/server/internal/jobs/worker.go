package jobs

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/hooktap/hooktap/services/server/internal/dispatcher"
)

const (
	DefaultMaxConcurrentJobs = 8
	DefaultPromoteInterval   = time.Second
	DefaultPopTimeout        = time.Second
	DefaultRetentionInterval = 15 * time.Minute
)

// WorkerOptions configures the local Redis queue consumer.
type WorkerOptions struct {
	MaxConcurrentJobs int
	PromoteInterval   time.Duration
	PopTimeout        time.Duration
	RetentionInterval time.Duration // <= 0 disables periodic background retention ticker
}

// Worker promotes due delayed jobs and executes ready jobs from QueueConsumer in DISPATCHER=redis mode.
type Worker struct {
	consumer dispatcher.QueueConsumer
	executor *Executor
	opts     WorkerOptions

	stopCtx    context.Context
	stopCancel context.CancelFunc
	workCtx    context.Context
	workCancel context.CancelFunc

	mu      sync.Mutex
	started bool
	stopped bool

	wg sync.WaitGroup
}

// NewWorker creates a local job Worker.
func NewWorker(consumer dispatcher.QueueConsumer, executor *Executor, opts WorkerOptions) *Worker {
	if opts.MaxConcurrentJobs <= 0 {
		opts.MaxConcurrentJobs = DefaultMaxConcurrentJobs
	}
	if opts.PromoteInterval <= 0 {
		opts.PromoteInterval = DefaultPromoteInterval
	}
	if opts.PopTimeout <= 0 {
		opts.PopTimeout = DefaultPopTimeout
	}

	stopCtx, stopCancel := context.WithCancel(context.Background())
	workCtx, workCancel := context.WithCancel(context.Background())

	return &Worker{
		consumer:   consumer,
		executor:   executor,
		opts:       opts,
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
		workCtx:    workCtx,
		workCancel: workCancel,
	}
}

// Start launches the delayed-job promoter, bounded job consumer, and optional retention ticker.
func (w *Worker) Start() {
	if w == nil || w.consumer == nil || w.executor == nil {
		return
	}
	w.mu.Lock()
	if w.started || w.stopped {
		w.mu.Unlock()
		return
	}
	w.started = true
	w.mu.Unlock()

	w.wg.Add(2)
	go w.promoteLoop()
	go w.consumeLoop()

	if w.opts.RetentionInterval > 0 {
		w.wg.Add(1)
		go w.retentionLoop()
	}
}

func (w *Worker) promoteLoop() {
	defer w.wg.Done()
	ticker := time.NewTicker(w.opts.PromoteInterval)
	defer ticker.Stop()

	for {
		select {
		case <-w.stopCtx.Done():
			return
		case <-ticker.C:
			pCtx, cancel := context.WithTimeout(w.stopCtx, 2*time.Second)
			_, _ = w.consumer.PromoteDue(pCtx, time.Now().UTC(), 100)
			cancel()
		}
	}
}

func (w *Worker) consumeLoop() {
	defer w.wg.Done()
	sem := make(chan struct{}, w.opts.MaxConcurrentJobs)

	for {
		select {
		case <-w.stopCtx.Done():
			return
		case sem <- struct{}{}:
		}

		if w.stopCtx.Err() != nil {
			<-sem
			return
		}

		env, ok, err := w.consumer.PopReady(w.stopCtx, w.opts.PopTimeout)
		if err != nil {
			<-sem
			if w.stopCtx.Err() != nil {
				return
			}
			// Brief backoff on transient Redis error so we don't spin hot.
			timer := time.NewTimer(200 * time.Millisecond)
			select {
			case <-w.stopCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		if !ok || env == nil {
			<-sem
			continue
		}

		w.wg.Add(1)
		go func(job *dispatcher.JobEnvelope) {
			defer w.wg.Done()
			defer func() { <-sem }()
			w.runEnvelope(job)
		}(env)
	}
}

func (w *Worker) retentionLoop() {
	defer w.wg.Done()
	ticker := time.NewTicker(w.opts.RetentionInterval)
	defer ticker.Stop()

	for {
		select {
		case <-w.stopCtx.Done():
			return
		case <-ticker.C:
			rCtx, cancel := context.WithTimeout(w.workCtx, 15*time.Second)
			summary, err := w.executor.ExecuteRetention(rCtx)
			cancel()
			if err == nil && (summary.DeletedEvents > 0 || summary.DeletedSandboxEndpoints > 0) {
				log.Printf("retention sweep deleted %d expired events and %d expired sandbox endpoints",
					summary.DeletedEvents, summary.DeletedSandboxEndpoints)
			}
		}
	}
}

func (w *Worker) runEnvelope(env *dispatcher.JobEnvelope) {
	switch env.Type {
	case dispatcher.JobTypeReplay:
		var payload ReplayJobPayload
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			return
		}
		if payload.JobID == "" {
			payload.JobID = env.JobID
		}
		_, _ = w.executor.ExecuteReplay(w.workCtx, payload)

	case dispatcher.JobTypeBurst:
		var payload BurstJobPayload
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			return
		}
		if payload.JobID == "" {
			payload.JobID = env.JobID
		}
		_, _ = w.executor.ExecuteBurst(w.workCtx, payload)

	case dispatcher.JobTypeRetention:
		_, _ = w.executor.ExecuteRetention(w.workCtx)
	}
}

// Shutdown stops popping/promoting new jobs immediately, allows in-flight jobs to finish
// cleanly within ctx, and cancels remaining workCtx if ctx expires — leaving zero leaked goroutines.
func (w *Worker) Shutdown(ctx context.Context) error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return nil
	}
	w.stopped = true
	w.mu.Unlock()

	w.stopCancel()

	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		w.workCancel()
		return nil
	case <-ctx.Done():
		w.workCancel()
		<-done
		return ctx.Err()
	}
}
