package config

import (
	"testing"
)

// TestProductionConfigRejectsDefaultSecrets reproduces H2:
// APP_ENV=production must fail fast on missing/default ENCRYPTION_KEY, SESSION_SECRET,
// and SCHEDULER_WEBHOOK_SECRET, and parse TRUSTED_PROXIES cleanly (nil by default for H3).
func TestProductionConfigRejectsDefaultSecrets(t *testing.T) {
	validEncKey := "1111111111111111111111111111111111111111111111111111111111111111"
	validSess := "prod-session-secret-that-is-at-least-32-chars-long"
	validHook := "prod-scheduler-webhook-secret-strong"

	t.Run("rejects_default_session_secret_in_prod", func(t *testing.T) {
		t.Setenv("APP_ENV", "production")
		t.Setenv("ENCRYPTION_KEY", validEncKey)
		t.Setenv("SESSION_SECRET", "")
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", validHook)

		if _, err := Load(); err == nil {
			t.Fatalf("expected Load() to fail in production when SESSION_SECRET is unset/default")
		}
	})

	t.Run("rejects_hardcoded_dev_session_secret_in_prod", func(t *testing.T) {
		t.Setenv("APP_ENV", "production")
		t.Setenv("ENCRYPTION_KEY", validEncKey)
		t.Setenv("SESSION_SECRET", "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", validHook)

		if _, err := Load(); err == nil {
			t.Fatalf("expected Load() to reject dev default SESSION_SECRET in production")
		}
	})

	t.Run("rejects_short_session_secret_in_prod", func(t *testing.T) {
		t.Setenv("APP_ENV", "production")
		t.Setenv("ENCRYPTION_KEY", validEncKey)
		t.Setenv("SESSION_SECRET", "too-short")
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", validHook)

		if _, err := Load(); err == nil {
			t.Fatalf("expected Load() to reject short SESSION_SECRET (< 32 bytes) in production")
		}
	})

	t.Run("rejects_missing_encryption_key_and_default_webhook_secret_in_prod", func(t *testing.T) {
		t.Setenv("APP_ENV", "production")
		t.Setenv("ENCRYPTION_KEY", "")
		t.Setenv("SESSION_SECRET", validSess)
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", validHook)
		if _, err := Load(); err == nil {
			t.Fatalf("expected Load() to reject missing ENCRYPTION_KEY in production")
		}

		t.Setenv("ENCRYPTION_KEY", validEncKey)
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", "dev-webhook-secret")
		if _, err := Load(); err == nil {
			t.Fatalf("expected Load() to reject default SCHEDULER_WEBHOOK_SECRET in production")
		}
	})

	t.Run("accepts_strong_prod_secrets_and_parses_trusted_proxies", func(t *testing.T) {
		t.Setenv("APP_ENV", "production")
		t.Setenv("ENCRYPTION_KEY", validEncKey)
		t.Setenv("SESSION_SECRET", validSess)
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", validHook)
		t.Setenv("TRUSTED_PROXIES", "")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("expected valid prod config to load, got %v", err)
		}
		if len(cfg.TrustedProxies) != 0 {
			t.Fatalf("expected nil/empty TrustedProxies by default, got %v", cfg.TrustedProxies)
		}

		t.Setenv("TRUSTED_PROXIES", "127.0.0.1, 10.0.0.0/8 , ")
		cfg2, err := Load()
		if err != nil {
			t.Fatalf("expected config with TRUSTED_PROXIES to load, got %v", err)
		}
		if len(cfg2.TrustedProxies) != 2 || cfg2.TrustedProxies[0] != "127.0.0.1" || cfg2.TrustedProxies[1] != "10.0.0.0/8" {
			t.Fatalf("unexpected TrustedProxies: %v", cfg2.TrustedProxies)
		}
	})
}
