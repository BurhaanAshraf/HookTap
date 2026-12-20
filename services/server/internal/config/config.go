package config

import (
	"encoding/hex"
	"fmt"
	"log"
	"net/url"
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
	IngressPublicDomain   string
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

	MaxBodyBytes                      int64
	ForwardTimeoutMS                  int
	BufferMaxEvents                   int
	EventRetentionDays                int
	IngressRateLimitPerEndpointPerMin int
	IngressRateLimitPerIPPerMin       int
	MaxEventsPerEndpointPerDay        int
	StripeTimestampToleranceSec       int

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

	webOriginRaw := strings.TrimSpace(os.Getenv("WEB_ORIGIN"))
	webOrigin := webOriginRaw
	if webOrigin == "" {
		webOrigin = "http://localhost:3000"
	}

	ingressPublicDomain, err := normalizeIngressDomain(os.Getenv("INGRESS_PUBLIC_DOMAIN"))
	if err != nil {
		return nil, err
	}

	ingressBaseURL := strings.TrimSpace(os.Getenv("INGRESS_BASE_URL"))
	if ingressBaseURL == "" {
		if ingressPublicDomain != "" {
			scheme := deriveIngressScheme(webOriginRaw, appEnv)
			ingressBaseURL = scheme + "://" + ingressPublicDomain
		} else {
			ingressBaseURL = "http://localhost:8080"
		}
	}

	githubCallbackURL := strings.TrimSpace(os.Getenv("GITHUB_CALLBACK_URL"))
	if githubCallbackURL == "" {
		if ingressPublicDomain != "" {
			githubCallbackURL = strings.TrimRight(webOrigin, "/") + "/api/v1/auth/github/callback"
		} else {
			githubCallbackURL = strings.TrimRight(ingressBaseURL, "/") + "/api/v1/auth/github/callback"
		}
	}

	cfg := &Config{
		AppEnv:                            appEnv,
		ServerPort:                        getEnv("SERVER_PORT", "8080"),
		WebOrigin:                         webOrigin,
		IngressBaseURL:                    ingressBaseURL,
		IngressPublicDomain:               ingressPublicDomain,
		WildcardIngressDomain:             os.Getenv("WILDCARD_INGRESS_DOMAIN"),
		TrustedProxies:                    parseCSVEnv("TRUSTED_PROXIES"),
		DatabaseURL:                       getEnv("DATABASE_URL", "postgres://postgres:postgres@postgres:5432/hooktap?sslmode=disable"),
		RedisURL:                          getEnv("REDIS_URL", "redis://redis:6379/0"),
		MigrationsDir:                     getEnv("MIGRATIONS_DIR", "migrations"),
		EncryptionKey:                     encKey,
		SessionSecret:                     getEnv("SESSION_SECRET", defaultDevSessionSecret),
		GitHubClientID:                    os.Getenv("GITHUB_CLIENT_ID"),
		GitHubClientSecret:                os.Getenv("GITHUB_CLIENT_SECRET"),
		GitHubCallbackURL:                 githubCallbackURL,
		DevLoginBypass:                    appEnv == "test" && os.Getenv("DEV_LOGIN_BYPASS") == "true",
		MaxBodyBytes:                      getEnvInt64("MAX_BODY_BYTES", 2097152),
		ForwardTimeoutMS:                  getEnvInt("FORWARD_TIMEOUT_MS", 25000),
		BufferMaxEvents:                   getEnvInt("BUFFER_MAX_EVENTS", 500),
		EventRetentionDays:                getEnvInt("EVENT_RETENTION_DAYS", 7),
		IngressRateLimitPerEndpointPerMin: getEnvPositiveInt("INGRESS_RATE_LIMIT_PER_ENDPOINT_PER_MIN", 600),
		IngressRateLimitPerIPPerMin:       getEnvPositiveInt("INGRESS_RATE_LIMIT_PER_IP_PER_MIN", 120),
		MaxEventsPerEndpointPerDay:        getEnvPositiveInt("MAX_EVENTS_PER_ENDPOINT_PER_DAY", 10000),
		StripeTimestampToleranceSec:       getEnvNonNegativeInt("STRIPE_TIMESTAMP_TOLERANCE_SEC", 300),
		Dispatcher:                        strings.ToLower(strings.TrimSpace(getEnv("DISPATCHER", "redis"))),
		SchedulerAPIURL:                   os.Getenv("SCHEDULER_API_URL"),
		SchedulerAPIKey:                   os.Getenv("SCHEDULER_API_KEY"),
		SchedulerWebhookSecret:            getEnv("SCHEDULER_WEBHOOK_SECRET", defaultDevWebhookSecret),
		ServerPublicURL:                   getEnv("SERVER_PUBLIC_URL", "http://server:8080"),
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
		if cfg.IngressPublicDomain == "" {
			log.Printf("WARNING: INGRESS_PUBLIC_DOMAIN is not set in production; /in/* webhook ingress shares an origin with the app UI (%s). Set INGRESS_PUBLIC_DOMAIN and use deploy/Caddyfile.split-origin for full origin isolation.", cfg.WebOrigin)
		}
	}

	return cfg, nil
}

func normalizeIngressDomain(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", fmt.Errorf("invalid INGRESS_PUBLIC_DOMAIN %q: contains whitespace", raw)
	}
	parseTarget := trimmed
	if !strings.Contains(parseTarget, "://") {
		parseTarget = "http://" + parseTarget
	}
	u, err := url.Parse(parseTarget)
	if err != nil {
		return "", fmt.Errorf("invalid INGRESS_PUBLIC_DOMAIN %q: %w", raw, err)
	}
	host := strings.ToLower(strings.TrimRight(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return "", fmt.Errorf("invalid INGRESS_PUBLIC_DOMAIN %q: missing hostname", raw)
	}
	return host, nil
}

func deriveIngressScheme(webOriginRaw, appEnv string) string {
	if webOriginRaw != "" {
		if u, err := url.Parse(webOriginRaw); err == nil {
			scheme := strings.ToLower(u.Scheme)
			if scheme == "http" || scheme == "https" {
				return scheme
			}
		}
	}
	if appEnv == "production" {
		return "https"
	}
	return "http"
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

func getEnvPositiveInt(key string, fallback int) int {
	n := getEnvInt(key, fallback)
	if n <= 0 {
		return fallback
	}
	return n
}

func getEnvNonNegativeInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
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
