package config

import (
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	defaultDevEncryptionKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	defaultDevSessionSecret = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	defaultDevWebhookSecret = "dev-webhook-secret"
)

// Config holds all runtime configuration loaded from environment variables.
type Config struct {
	AppEnv                string
	ServerPort            string
	WebOrigin             string
	IngressBaseURL        string
	WildcardIngressDomain string
	TrustedProxies        []string

	DatabaseURL   string
	RedisURL      string
	MigrationsDir string

	EncryptionKey []byte
	SessionSecret string

	GitHubClientID     string
	GitHubClientSecret string
	GitHubCallbackURL  string
	DevLoginBypass     bool

	MaxBodyBytes       int64
	ForwardTimeoutMS   int
	BufferMaxEvents    int
	EventRetentionDays int

	Dispatcher             string
	SchedulerAPIURL        string
	SchedulerAPIKey        string
	SchedulerWebhookSecret string
	ServerPublicURL        string
}

// Load reads configuration from environment variables with development defaults.
func Load() (*Config, error) {
	appEnv := getEnv("APP_ENV", "development")

	encKeyHex := os.Getenv("ENCRYPTION_KEY")
	if encKeyHex == "" {
		if appEnv == "production" {
			return nil, fmt.Errorf("ENCRYPTION_KEY is required in production")
		}
		encKeyHex = defaultDevEncryptionKey
	}
	encKey, err := hex.DecodeString(encKeyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid ENCRYPTION_KEY hex: %w", err)
	}
	if len(encKey) != 32 {
		return nil, fmt.Errorf("ENCRYPTION_KEY must be 32 bytes (64 hex chars), got %d bytes", len(encKey))
	}

	cfg := &Config{
		AppEnv:                 appEnv,
		ServerPort:             getEnv("SERVER_PORT", "8080"),
		WebOrigin:              getEnv("WEB_ORIGIN", "http://localhost:3000"),
		IngressBaseURL:         getEnv("INGRESS_BASE_URL", "http://localhost:8080"),
		WildcardIngressDomain:  os.Getenv("WILDCARD_INGRESS_DOMAIN"),
		TrustedProxies:         parseCSVEnv("TRUSTED_PROXIES"),
		DatabaseURL:            getEnv("DATABASE_URL", "postgres://postgres:postgres@postgres:5432/hooktap?sslmode=disable"),
		RedisURL:               getEnv("REDIS_URL", "redis://redis:6379/0"),
		MigrationsDir:          getEnv("MIGRATIONS_DIR", "migrations"),
		EncryptionKey:          encKey,
		SessionSecret:          getEnv("SESSION_SECRET", defaultDevSessionSecret),
		GitHubClientID:         os.Getenv("GITHUB_CLIENT_ID"),
		GitHubClientSecret:     os.Getenv("GITHUB_CLIENT_SECRET"),
		GitHubCallbackURL:      getEnv("GITHUB_CALLBACK_URL", getEnv("INGRESS_BASE_URL", "http://localhost:8080")+"/api/v1/auth/github/callback"),
		DevLoginBypass:         appEnv == "test" && os.Getenv("DEV_LOGIN_BYPASS") == "true",
		MaxBodyBytes:           getEnvInt64("MAX_BODY_BYTES", 2097152),
		ForwardTimeoutMS:       getEnvInt("FORWARD_TIMEOUT_MS", 25000),
		BufferMaxEvents:        getEnvInt("BUFFER_MAX_EVENTS", 500),
		EventRetentionDays:     getEnvInt("EVENT_RETENTION_DAYS", 7),
		Dispatcher:             strings.ToLower(strings.TrimSpace(getEnv("DISPATCHER", "redis"))),
		SchedulerAPIURL:        os.Getenv("SCHEDULER_API_URL"),
		SchedulerAPIKey:        os.Getenv("SCHEDULER_API_KEY"),
		SchedulerWebhookSecret: getEnv("SCHEDULER_WEBHOOK_SECRET", defaultDevWebhookSecret),
		ServerPublicURL:        getEnv("SERVER_PUBLIC_URL", "http://server:8080"),
	}

	if cfg.Dispatcher != "redis" && cfg.Dispatcher != "scheduler" {
		return nil, fmt.Errorf("invalid DISPATCHER %q: must be 'redis' or 'scheduler'", cfg.Dispatcher)
	}
	if appEnv == "production" {
		if cfg.SessionSecret == "" || cfg.SessionSecret == defaultDevSessionSecret || len(cfg.SessionSecret) < 32 {
			return nil, fmt.Errorf("SESSION_SECRET must be set to a non-default secret (>= 32 bytes) in production")
		}
		if cfg.SchedulerWebhookSecret == "" || cfg.SchedulerWebhookSecret == defaultDevWebhookSecret {
			return nil, fmt.Errorf("SCHEDULER_WEBHOOK_SECRET must be set to a non-default secret in production")
		}
	}

	return cfg, nil
}

func parseCSVEnv(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getEnvInt64(key string, fallback int64) int64 {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fallback
	}
	return n
}
