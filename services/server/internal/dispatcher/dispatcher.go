package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hooktap/hooktap/services/server/internal/config"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
)

const (
	ModeRedis     = "redis"
	ModeScheduler = "scheduler"
)

// JobType identifies the internal job webhook route and executor behavior.
type JobType string

const (
	JobTypeReplay    JobType = "replay"
	JobTypeBurst     JobType = "burst"
	JobTypeRetention JobType = "retention"
)

var (
	ErrInvalidJobRequest    = errors.New("dispatcher: invalid job request")
	ErrSchedulerUnavailable = errors.New("dispatcher: external scheduler unavailable")
	ErrSchedulerRejected    = errors.New("dispatcher: external scheduler rejected job")
)

// JobRequest describes an asynchronous job submitted through JobDispatcher.
type JobRequest struct {
	JobID          string          `json:"job_id"`
	Type           JobType         `json:"type"`
	IdempotencyKey string          `json:"idempotency_key"`
	RunAt          time.Time       `json:"run_at"` // zero or <= now => immediate
	Payload        json.RawMessage `json:"payload"`
}

// JobEnvelope is the serialized job stored in local Redis queues.
type JobEnvelope struct {
	JobID          string          `json:"job_id"`
	Type           JobType         `json:"type"`
	IdempotencyKey string          `json:"idempotency_key"`
	RunAt          time.Time       `json:"run_at"`
	Payload        json.RawMessage `json:"payload"`
}

// DispatchResult is returned by JobDispatcher.Dispatch upon successful enqueue/submission.
type DispatchResult struct {
	JobID          string    `json:"job_id"`
	IdempotencyKey string    `json:"idempotency_key"`
	Mode           string    `json:"mode"` // "redis" | "scheduler"
	ScheduledAt    time.Time `json:"scheduled_at"`
	ExternalJobID  string    `json:"external_job_id,omitempty"`
}

// JobDispatcher abstracts job scheduling between local Redis and the external Distributed Job Scheduler.
type JobDispatcher interface {
	Dispatch(ctx context.Context, req JobRequest) (*DispatchResult, error)
	Mode() string
}

// QueueConsumer is implemented by local queue-backed dispatchers so jobs.Worker can promote and pop jobs.
type QueueConsumer interface {
	PromoteDue(ctx context.Context, now time.Time, limit int64) (int, error)
	PopReady(ctx context.Context, timeout time.Duration) (*JobEnvelope, bool, error)
}

// NewFromConfig builds the configured JobDispatcher (and optional QueueConsumer when running in Redis mode).
// When DISPATCHER=scheduler and external credentials are missing:
//   - APP_ENV=production fails fast with an error.
//   - Non-production logs a warning and falls back to RedisDispatcher.
func NewFromConfig(cfg *config.Config, rdb *redis.Client) (JobDispatcher, QueueConsumer, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Dispatcher))
	if mode == "" {
		mode = ModeRedis
	}

	switch mode {
	case ModeRedis:
		if rdb == nil {
			return nil, nil, errors.New("dispatcher: redis client is required for DISPATCHER=redis")
		}
		rd := NewRedisDispatcher(rdb)
		return rd, rd, nil

	case ModeScheduler:
		missing := missingSchedulerConfig(cfg)
		if len(missing) > 0 {
			if strings.EqualFold(cfg.AppEnv, "production") {
				return nil, nil, fmt.Errorf("dispatcher: DISPATCHER=scheduler requires %s in production", strings.Join(missing, ", "))
			}
			log.Printf("WARNING: DISPATCHER=scheduler missing %s in %s mode; falling back to local redis dispatcher", strings.Join(missing, ", "), cfg.AppEnv)
			if rdb == nil {
				return nil, nil, errors.New("dispatcher: redis client is required for local fallback")
			}
			rd := NewRedisDispatcher(rdb)
			return rd, rd, nil
		}
		sd, err := NewSchedulerDispatcher(SchedulerOptions{
			APIURL:          cfg.SchedulerAPIURL,
			APIKey:          cfg.SchedulerAPIKey,
			ServerPublicURL: cfg.ServerPublicURL,
		})
		if err != nil {
			return nil, nil, err
		}
		return sd, nil, nil

	default:
		return nil, nil, fmt.Errorf("dispatcher: unsupported DISPATCHER=%q (must be 'redis' or 'scheduler')", cfg.Dispatcher)
	}
}

func missingSchedulerConfig(cfg *config.Config) []string {
	var missing []string
	if strings.TrimSpace(cfg.SchedulerAPIURL) == "" {
		missing = append(missing, "SCHEDULER_API_URL")
	}
	if strings.TrimSpace(cfg.SchedulerAPIKey) == "" {
		missing = append(missing, "SCHEDULER_API_KEY")
	}
	if strings.TrimSpace(cfg.ServerPublicURL) == "" {
		missing = append(missing, "SERVER_PUBLIC_URL")
	}
	return missing
}

func normalizeRequest(req JobRequest, now time.Time) (JobEnvelope, error) {
	if req.Type != JobTypeReplay && req.Type != JobTypeBurst && req.Type != JobTypeRetention {
		return JobEnvelope{}, fmt.Errorf("%w: unsupported job type %q", ErrInvalidJobRequest, req.Type)
	}
	jobID := strings.TrimSpace(req.JobID)
	if jobID == "" {
		randHex, err := crypto.RandomTokenHex(16)
		if err != nil {
			return JobEnvelope{}, fmt.Errorf("dispatcher: generate job id: %w", err)
		}
		jobID = "job_" + randHex
	}
	idemKey := strings.TrimSpace(req.IdempotencyKey)
	if idemKey == "" {
		idemKey = fmt.Sprintf("%s:%s", req.Type, jobID)
	}
	runAt := req.RunAt.UTC()
	if runAt.IsZero() {
		runAt = now.UTC()
	}
	payload := req.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	return JobEnvelope{
		JobID:          jobID,
		Type:           req.Type,
		IdempotencyKey: idemKey,
		RunAt:          runAt,
		Payload:        payload,
	}, nil
}
