package tunnel

import (
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hooktap/hooktap/services/server/internal/db"
)

const (
	DefaultDrainConcurrency    = 5
	DefaultDrainPaceInterval   = 50 * time.Millisecond
	defaultSaturationBackoff   = 200 * time.Millisecond
	maxSaturationBackoff       = 1 * time.Second
)

// DrainForwarder is the subset of Hub required by Drainer.
type DrainForwarder interface {
	IsOnline(ctx context.Context, endpointID string) bool
	Forward(ctx context.Context, endpointID string, reqFrame RequestFrame) (*ForwardResult, error)
}

// DrainEventStore loads captured events and updates delivery_state during auto-drain.
type DrainEventStore interface {
	GetEventByID(ctx context.Context, id string) (*db.Event, *db.Endpoint, error)
	UpdateEventDeliveryState(ctx context.Context, eventID, state string) error
}

// DrainEventPublisher broadcasts updated event summaries over SSE after drain delivery.
type DrainEventPublisher interface {
	PublishEvent(ctx context.Context, endpointID string, summary db.EventSummary) error
}

// DrainerOptions configures reconnect auto-drain concurrency and pacing.
type DrainerOptions struct {
	Concurrency  int
	PaceInterval time.Duration
}

// Drainer drains offline-buffered events from Redis whenever a CLI reconnects,
// enforcing single-flight per endpoint, bounded concurrency (5), pacing (50ms),
// and safe head re-queueing if the tunnel drops or saturates mid-drain.
type Drainer struct {
	hub       DrainForwarder
	buffer    BufferStore
	events    DrainEventStore
	publisher DrainEventPublisher
	opts      DrainerOptions

	stopPopCtx    context.Context
	stopPopCancel context.CancelFunc
	workCtx       context.Context
	workCancel    context.CancelFunc

	mu           sync.Mutex
	shuttingDown bool
	active       map[string]struct{}
	retrigger    map[string]struct{}

	wg sync.WaitGroup
}

// NewDrainer creates a reconnect Drainer with SPEC defaults (5 concurrent, 50ms pacing).
func NewDrainer(
	hub DrainForwarder,
	buffer BufferStore,
	events DrainEventStore,
	publisher DrainEventPublisher,
	opts DrainerOptions,
) *Drainer {
	if opts.Concurrency <= 0 {
		opts.Concurrency = DefaultDrainConcurrency
	}
	if opts.PaceInterval < 0 {
		opts.PaceInterval = DefaultDrainPaceInterval
	}

	stopPopCtx, stopPopCancel := context.WithCancel(context.Background())
	workCtx, workCancel := context.WithCancel(context.Background())

	return &Drainer{
		hub:           hub,
		buffer:        buffer,
		events:        events,
		publisher:     publisher,
		opts:          opts,
		stopPopCtx:    stopPopCtx,
		stopPopCancel: stopPopCancel,
		workCtx:       workCtx,
		workCancel:    workCancel,
		active:        make(map[string]struct{}),
		retrigger:     make(map[string]struct{}),
	}
}

// Trigger schedules a non-blocking auto-drain for endpointID.
// If a drain is already running for endpointID, marks a single-flight retrigger
// so re-queued items are drained without spawning duplicate loops.
func (d *Drainer) Trigger(endpointID string) {
	if d == nil || d.buffer == nil || endpointID == "" {
		return
	}

	d.mu.Lock()
	if d.shuttingDown {
		d.mu.Unlock()
		return
	}
	if _, running := d.active[endpointID]; running {
		d.retrigger[endpointID] = struct{}{}
		d.mu.Unlock()
		return
	}
	d.active[endpointID] = struct{}{}
	d.wg.Add(1)
	d.mu.Unlock()

	go d.runEndpointDrain(endpointID)
}

func (d *Drainer) runEndpointDrain(endpointID string) {
	defer d.wg.Done()

	for {
		d.drainOnce(endpointID)

		// Always check retrigger before releasing active[endpointID] on EVERY exit path
		// (including mid-drain disconnect when a superseding CLI triggered a fresh drain).
		d.mu.Lock()
		_, shouldRetrigger := d.retrigger[endpointID]
		delete(d.retrigger, endpointID)
		shuttingDown := d.shuttingDown
		if !shouldRetrigger || shuttingDown {
			delete(d.active, endpointID)
			d.mu.Unlock()
			return
		}
		d.mu.Unlock()
	}
}

func (d *Drainer) drainOnce(endpointID string) {
	sem := make(chan struct{}, d.opts.Concurrency)
	var workersWg sync.WaitGroup
	var disconnected atomic.Bool
	var saturated atomic.Bool
	var satStreak atomic.Int32
	first := true

	sleepCtx := func(ctx context.Context, dur time.Duration) bool {
		timer := time.NewTimer(dur)
		defer timer.Stop()
		select {
		case <-timer.C:
			return true
		case <-ctx.Done():
			return false
		}
	}

	backoffOnSaturation := func() bool {
		streak := int(satStreak.Add(1))
		backoff := defaultSaturationBackoff * time.Duration(streak)
		if backoff > maxSaturationBackoff {
			backoff = maxSaturationBackoff
		}
		return sleepCtx(d.stopPopCtx, backoff)
	}

	for {
	popLoop:
		for {
			if disconnected.Load() || d.stopPopCtx.Err() != nil {
				break
			}
			if !d.hub.IsOnline(d.stopPopCtx, endpointID) {
				break
			}

			// Acquire a concurrency slot BEFORE inspecting saturation/popping so when workers are full
			// we observe the completed worker's saturated/disconnected signal rather than double-popping.
			select {
			case sem <- struct{}{}:
			case <-d.stopPopCtx.Done():
				break popLoop
			}

			if disconnected.Load() || d.stopPopCtx.Err() != nil || !d.hub.IsOnline(d.stopPopCtx, endpointID) {
				<-sem
				break
			}

			if saturated.Swap(false) {
				<-sem
				if !backoffOnSaturation() {
					break popLoop
				}
				continue
			}

			if !first && d.opts.PaceInterval > 0 {
				<-sem
				if !sleepCtx(d.stopPopCtx, d.opts.PaceInterval) {
					break popLoop
				}
				first = true // pace delay already satisfied for the upcoming pop
				continue
			}

			eventID, ok, err := d.buffer.Pop(d.stopPopCtx, endpointID)
			if err != nil || !ok {
				<-sem
				break
			}
			first = false

			workersWg.Add(1)
			go func(evID string) {
				defer workersWg.Done()
				defer func() { <-sem }()
				d.deliverOne(endpointID, evID, &disconnected, &saturated, &satStreak)
			}(eventID)
		}

		workersWg.Wait()

		// If in-flight workers hit ErrTunnelSaturated and re-queued items after Pop saw an empty queue,
		// back off cleanly and resume draining instead of exiting with stranded events.
		if !disconnected.Load() && d.stopPopCtx.Err() == nil && d.hub.IsOnline(d.stopPopCtx, endpointID) && saturated.Swap(false) {
			if backoffOnSaturation() {
				first = true
				continue
			}
		}
		return
	}
}

func (d *Drainer) deliverOne(endpointID, eventID string, disconnected, saturated *atomic.Bool, satStreak *atomic.Int32) {
	ev, _, err := d.events.GetEventByID(d.workCtx, eventID)
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			// Event was expired or deleted; skip cleanly without stalling the drain.
			return
		}
		// Transient DB error or shutdown cancellation: restore event to queue head so it is not lost.
		d.requeueFront(endpointID, eventID)
		return
	}

	reqFrame := RequestFrame{
		Type:        FrameTypeHTTPRequest,
		EventID:     ev.ID,
		TriggerType: "buffer_drain",
		Method:      ev.Method,
		Subpath:     ev.Subpath,
		QueryString: ev.QueryString,
		Headers:     ev.Headers,
		BodyB64:     base64.StdEncoding.EncodeToString(ev.RawBody),
	}

	res, fwdErr := d.hub.Forward(d.workCtx, endpointID, reqFrame)
	if fwdErr != nil {
		if errors.Is(fwdErr, ErrTunnelOffline) || errors.Is(fwdErr, ErrTunnelSaturated) || (errors.Is(fwdErr, context.Canceled) && d.workCtx.Err() != nil) {
			d.requeueFront(endpointID, eventID)
			if errors.Is(fwdErr, ErrTunnelOffline) {
				disconnected.Store(true)
			} else if errors.Is(fwdErr, ErrTunnelSaturated) {
				saturated.Store(true)
			}
			return
		}
		// Timeout or localhost network error: Hub.Forward recorded the buffer_drain attempt.
		satStreak.Store(0)
		d.updateStateAndPublish(ev, "failed")
		return
	}

	satStreak.Store(0)
	state := "delivered"
	if res.AttemptStatus != "success" {
		state = "failed"
	}
	d.updateStateAndPublish(ev, state)
}

func (d *Drainer) requeueFront(endpointID, eventID string) {
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(d.workCtx), 2*time.Second)
	defer cancel()
	_ = d.buffer.RequeueFront(saveCtx, endpointID, eventID)
}

func (d *Drainer) updateStateAndPublish(ev *db.Event, state string) {
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(d.workCtx), 2*time.Second)
	defer cancel()

	ev.DeliveryState = state
	_ = d.events.UpdateEventDeliveryState(saveCtx, ev.ID, state)

	if d.publisher != nil {
		_ = d.publisher.PublishEvent(saveCtx, ev.EndpointID, db.EventSummary{
			ID:            ev.ID,
			EndpointID:    ev.EndpointID,
			Method:        ev.Method,
			Subpath:       ev.Subpath,
			QueryString:   ev.QueryString,
			BodySizeBytes: ev.BodySizeBytes,
			ContentType:   ev.ContentType,
			SourceIP:      ev.SourceIP,
			HMACVerified:  ev.HMACVerified,
			IsRedacted:    ev.IsRedacted,
			DeliveryState: ev.DeliveryState,
			ReceivedAt:    ev.ReceivedAt,
		})
	}
}

// Shutdown stops popping new events immediately, allows in-flight drain workers to finish
// or re-queue cleanly, and waits on all goroutines (bounded by ctx).
func (d *Drainer) Shutdown(ctx context.Context) error {
	if d == nil {
		return nil
	}

	d.mu.Lock()
	d.shuttingDown = true
	d.mu.Unlock()

	d.stopPopCancel()

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		d.workCancel()
		return nil
	case <-ctx.Done():
		d.workCancel()
		<-done
		return ctx.Err()
	}
}
