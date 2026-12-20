package config

import (
	"bytes"
	"log"
	"strings"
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

func TestIngressPublicDomainAndOAuthCallbackDecoupling(t *testing.T) {
	validEncKey := "1111111111111111111111111111111111111111111111111111111111111111"
	validSess := "prod-session-secret-that-is-at-least-32-chars-long"
	validHook := "prod-scheduler-webhook-secret-strong"

	t.Run("normalizes_ingress_public_domain_derives_base_url_and_keeps_oauth_callback_on_web_origin", func(t *testing.T) {
		t.Setenv("APP_ENV", "production")
		t.Setenv("ENCRYPTION_KEY", validEncKey)
		t.Setenv("SESSION_SECRET", validSess)
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", validHook)
		t.Setenv("WEB_ORIGIN", "https://app.example.com/")
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "  HTTPS://In.HookTap.Example.COM:443/in/  ")
		t.Setenv("INGRESS_BASE_URL", "")
		t.Setenv("GITHUB_CALLBACK_URL", "")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if cfg.IngressPublicDomain != "in.hooktap.example.com" {
			t.Fatalf("IngressPublicDomain = %q, want %q", cfg.IngressPublicDomain, "in.hooktap.example.com")
		}
		if cfg.IngressBaseURL != "https://in.hooktap.example.com" {
			t.Fatalf("IngressBaseURL = %q, want %q", cfg.IngressBaseURL, "https://in.hooktap.example.com")
		}
		if cfg.GitHubCallbackURL != "https://app.example.com/api/v1/auth/github/callback" {
			t.Fatalf("GitHubCallbackURL = %q, want %q", cfg.GitHubCallbackURL, "https://app.example.com/api/v1/auth/github/callback")
		}
	})

	t.Run("derives_https_in_production_when_web_origin_unset_and_http_in_dev", func(t *testing.T) {
		t.Setenv("APP_ENV", "production")
		t.Setenv("ENCRYPTION_KEY", validEncKey)
		t.Setenv("SESSION_SECRET", validSess)
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", validHook)
		t.Setenv("WEB_ORIGIN", "")
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "in.prod.example.com/")
		t.Setenv("INGRESS_BASE_URL", "")
		t.Setenv("GITHUB_CALLBACK_URL", "")

		cfgProd, err := Load()
		if err != nil {
			t.Fatalf("prod Load() error: %v", err)
		}
		if cfgProd.IngressBaseURL != "https://in.prod.example.com" {
			t.Fatalf("prod IngressBaseURL = %q, want https://in.prod.example.com", cfgProd.IngressBaseURL)
		}

		t.Setenv("APP_ENV", "development")
		t.Setenv("WEB_ORIGIN", "http://localhost:3000")
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "in.localhost")
		t.Setenv("INGRESS_BASE_URL", "")
		t.Setenv("GITHUB_CALLBACK_URL", "")

		cfgDev, err := Load()
		if err != nil {
			t.Fatalf("dev Load() error: %v", err)
		}
		if cfgDev.IngressBaseURL != "http://in.localhost" {
			t.Fatalf("dev IngressBaseURL = %q, want http://in.localhost", cfgDev.IngressBaseURL)
		}
		if cfgDev.GitHubCallbackURL != "http://localhost:3000/api/v1/auth/github/callback" {
			t.Fatalf("dev GitHubCallbackURL = %q, want http://localhost:3000/api/v1/auth/github/callback", cfgDev.GitHubCallbackURL)
		}
	})

	t.Run("preserves_explicit_ingress_base_url_and_legacy_dev_oauth_default", func(t *testing.T) {
		t.Setenv("APP_ENV", "development")
		t.Setenv("ENCRYPTION_KEY", validEncKey)
		t.Setenv("SESSION_SECRET", validSess)
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", validHook)
		t.Setenv("WEB_ORIGIN", "http://localhost:3000")
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "")
		t.Setenv("INGRESS_BASE_URL", "http://localhost:8080")
		t.Setenv("GITHUB_CALLBACK_URL", "")

		cfgLegacy, err := Load()
		if err != nil {
			t.Fatalf("legacy Load() error: %v", err)
		}
		if cfgLegacy.GitHubCallbackURL != "http://localhost:8080/api/v1/auth/github/callback" {
			t.Fatalf("legacy GitHubCallbackURL = %q, want http://localhost:8080/api/v1/auth/github/callback", cfgLegacy.GitHubCallbackURL)
		}

		t.Setenv("INGRESS_PUBLIC_DOMAIN", "in.example.com")
		t.Setenv("INGRESS_BASE_URL", "https://custom.example.com:8443")
		cfgExplicit, err := Load()
		if err != nil {
			t.Fatalf("explicit Load() error: %v", err)
		}
		if cfgExplicit.IngressBaseURL != "https://custom.example.com:8443" {
			t.Fatalf("explicit IngressBaseURL = %q, want https://custom.example.com:8443", cfgExplicit.IngressBaseURL)
		}
		if cfgExplicit.GitHubCallbackURL != "http://localhost:3000/api/v1/auth/github/callback" {
			t.Fatalf("decoupled GitHubCallbackURL = %q, want http://localhost:3000/api/v1/auth/github/callback", cfgExplicit.GitHubCallbackURL)
		}
	})

	t.Run("rejects_invalid_ingress_public_domain", func(t *testing.T) {
		t.Setenv("APP_ENV", "development")
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "bad host name")
		if _, err := Load(); err == nil {
			t.Fatalf("expected Load() to reject INGRESS_PUBLIC_DOMAIN with whitespace")
		}
	})

	t.Run("logs_production_shared_origin_warning_only_when_unset", func(t *testing.T) {
		origOut := log.Writer()
		t.Cleanup(func() { log.SetOutput(origOut) })

		var buf bytes.Buffer
		log.SetOutput(&buf)

		t.Setenv("APP_ENV", "production")
		t.Setenv("ENCRYPTION_KEY", validEncKey)
		t.Setenv("SESSION_SECRET", validSess)
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", validHook)
		t.Setenv("WEB_ORIGIN", "https://hooktap.example.com")
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "")

		if _, err := Load(); err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if !strings.Contains(buf.String(), "INGRESS_PUBLIC_DOMAIN") || !strings.Contains(buf.String(), "shares an origin") {
			t.Fatalf("expected production shared-origin warning in logs, got %q", buf.String())
		}

		// With INGRESS_PUBLIC_DOMAIN set, no warning should be logged.
		buf.Reset()
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "in.hooktap.example.com")
		if _, err := Load(); err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if buf.Len() != 0 {
			t.Fatalf("expected no warning when INGRESS_PUBLIC_DOMAIN is set, got %q", buf.String())
		}

		// In development without INGRESS_PUBLIC_DOMAIN, no production warning should be logged.
		buf.Reset()
		t.Setenv("APP_ENV", "development")
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "")
		if _, err := Load(); err != nil {
			t.Fatalf("dev Load() unexpected error: %v", err)
		}
		if buf.Len() != 0 {
			t.Fatalf("expected no warning in development, got %q", buf.String())
		}
	})
}

func TestIngressRateLimitAndDailyCapConfig(t *testing.T) {
	t.Run("uses_safe_defaults_when_unset", func(t *testing.T) {
		t.Setenv("APP_ENV", "development")
		t.Setenv("INGRESS_RATE_LIMIT_PER_ENDPOINT_PER_MIN", "")
		t.Setenv("INGRESS_RATE_LIMIT_PER_IP_PER_MIN", "")
		t.Setenv("MAX_EVENTS_PER_ENDPOINT_PER_DAY", "")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if cfg.IngressRateLimitPerEndpointPerMin != 600 {
			t.Fatalf("IngressRateLimitPerEndpointPerMin = %d, want 600", cfg.IngressRateLimitPerEndpointPerMin)
		}
		if cfg.IngressRateLimitPerIPPerMin != 120 {
			t.Fatalf("IngressRateLimitPerIPPerMin = %d, want 120", cfg.IngressRateLimitPerIPPerMin)
		}
		if cfg.MaxEventsPerEndpointPerDay != 10000 {
			t.Fatalf("MaxEventsPerEndpointPerDay = %d, want 10000", cfg.MaxEventsPerEndpointPerDay)
		}
	})

	t.Run("parses_custom_positive_values_and_falls_back_on_non_positive", func(t *testing.T) {
		t.Setenv("APP_ENV", "development")
		t.Setenv("INGRESS_RATE_LIMIT_PER_ENDPOINT_PER_MIN", "300")
		t.Setenv("INGRESS_RATE_LIMIT_PER_IP_PER_MIN", "60")
		t.Setenv("MAX_EVENTS_PER_ENDPOINT_PER_DAY", "5000")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if cfg.IngressRateLimitPerEndpointPerMin != 300 || cfg.IngressRateLimitPerIPPerMin != 60 || cfg.MaxEventsPerEndpointPerDay != 5000 {
			t.Fatalf("unexpected custom limits: ep=%d ip=%d daily=%d",
				cfg.IngressRateLimitPerEndpointPerMin, cfg.IngressRateLimitPerIPPerMin, cfg.MaxEventsPerEndpointPerDay)
		}

		t.Setenv("INGRESS_RATE_LIMIT_PER_ENDPOINT_PER_MIN", "0")
		t.Setenv("INGRESS_RATE_LIMIT_PER_IP_PER_MIN", "-5")
		t.Setenv("MAX_EVENTS_PER_ENDPOINT_PER_DAY", "not-a-number")
		cfgFallback, err := Load()
		if err != nil {
			t.Fatalf("Load() unexpected error: %v", err)
		}
		if cfgFallback.IngressRateLimitPerEndpointPerMin != 600 || cfgFallback.IngressRateLimitPerIPPerMin != 120 || cfgFallback.MaxEventsPerEndpointPerDay != 10000 {
			t.Fatalf("expected fallback defaults on invalid/non-positive values, got ep=%d ip=%d daily=%d",
				cfgFallback.IngressRateLimitPerEndpointPerMin, cfgFallback.IngressRateLimitPerIPPerMin, cfgFallback.MaxEventsPerEndpointPerDay)
		}
	})
}

func TestStripeTimestampToleranceConfig(t *testing.T) {
	t.Run("defaults_to_300_seconds", func(t *testing.T) {
		t.Setenv("APP_ENV", "development")
		t.Setenv("STRIPE_TIMESTAMP_TOLERANCE_SEC", "")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load(): %v", err)
		}
		if cfg.StripeTimestampToleranceSec != 300 {
			t.Fatalf("StripeTimestampToleranceSec = %d, want 300", cfg.StripeTimestampToleranceSec)
		}
	})

	t.Run("explicit_zero_disables_and_positive_overrides", func(t *testing.T) {
		t.Setenv("APP_ENV", "development")
		t.Setenv("STRIPE_TIMESTAMP_TOLERANCE_SEC", "0")
		cfgZero, err := Load()
		if err != nil {
			t.Fatalf("Load(0): %v", err)
		}
		if cfgZero.StripeTimestampToleranceSec != 0 {
			t.Fatalf("StripeTimestampToleranceSec = %d, want 0", cfgZero.StripeTimestampToleranceSec)
		}

		t.Setenv("STRIPE_TIMESTAMP_TOLERANCE_SEC", "600")
		cfg600, err := Load()
		if err != nil {
			t.Fatalf("Load(600): %v", err)
		}
		if cfg600.StripeTimestampToleranceSec != 600 {
			t.Fatalf("StripeTimestampToleranceSec = %d, want 600", cfg600.StripeTimestampToleranceSec)
		}
	})

	t.Run("negative_or_invalid_falls_back_to_300", func(t *testing.T) {
		t.Setenv("APP_ENV", "development")
		for _, bad := range []string{"-1", "-300", "invalid"} {
			t.Setenv("STRIPE_TIMESTAMP_TOLERANCE_SEC", bad)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load(%q): %v", bad, err)
			}
			if cfg.StripeTimestampToleranceSec != 300 {
				t.Fatalf("Load(%q): got %d, want 300", bad, cfg.StripeTimestampToleranceSec)
			}
		}
	})
}

func TestDefaultKeyProtectionOutsideProduction(t *testing.T) {
	customEncKey := "1111111111111111111111111111111111111111111111111111111111111111"
	customSess := "custom-session-secret-that-is-at-least-32-chars-long"
	customHook := "custom-scheduler-webhook-secret-strong"

	setCleanLocalEnv := func(t *testing.T) {
		t.Helper()
		t.Setenv("APP_ENV", "development")
		t.Setenv("ALLOW_INSECURE_DEFAULT_KEYS", "")
		t.Setenv("ENCRYPTION_KEY", "")
		t.Setenv("SESSION_SECRET", "")
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", "")
		t.Setenv("WEB_ORIGIN", "http://localhost:3000")
		t.Setenv("INGRESS_BASE_URL", "http://localhost:8080")
		t.Setenv("GITHUB_CALLBACK_URL", "")
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "")
	}

	assertNoSecretInString := func(t *testing.T, s string) {
		t.Helper()
		for _, sec := range []string{
			defaultDevEncryptionKey,
			defaultDevSessionSecret,
			defaultDevWebhookSecret,
			customEncKey,
			customSess,
			customHook,
		} {
			if strings.Contains(strings.ToLower(s), strings.ToLower(sec)) {
				t.Fatalf("secret value leaked into error/log string: %q", s)
			}
		}
	}

	t.Run("defaults_allowed_on_local_hosts_with_dev_warning", func(t *testing.T) {
		localCases := []struct {
			name        string
			webOrigin   string
			ingressBase string
			callbackURL string
			pubDomain   string
		}{
			{"localhost", "http://localhost:3000", "http://localhost:8080", "http://localhost:8080/api/v1/auth/github/callback", ""},
			{"ipv4_loopback", "http://127.0.0.1:3000", "http://127.0.0.1:8080", "http://127.0.0.1:8080/cb", ""},
			{"ipv6_loopback", "http://[::1]:3000", "http://[::1]:8080", "http://[::1]:8080/cb", ""},
			{"sub_localhost", "http://app.localhost:3000", "http://in.localhost:8080", "", "in.localhost"},
			{"docker_single_label", "http://web:3000", "http://server:8080", "http://hooktap-server:8080/cb", "ingress"},
		}
		for _, tc := range localCases {
			t.Run(tc.name, func(t *testing.T) {
				origOut := log.Writer()
				t.Cleanup(func() { log.SetOutput(origOut) })
				var logBuf bytes.Buffer
				log.SetOutput(&logBuf)

				setCleanLocalEnv(t)
				t.Setenv("WEB_ORIGIN", tc.webOrigin)
				t.Setenv("INGRESS_BASE_URL", tc.ingressBase)
				t.Setenv("GITHUB_CALLBACK_URL", tc.callbackURL)
				t.Setenv("INGRESS_PUBLIC_DOMAIN", tc.pubDomain)

				if _, err := Load(); err != nil {
					t.Fatalf("expected local host %s with defaults to succeed, got: %v", tc.name, err)
				}
				if !strings.Contains(logBuf.String(), "WARNING:") || !strings.Contains(logBuf.String(), "ENCRYPTION_KEY") {
					t.Fatalf("expected concise dev warning when using default secrets on local origins, got: %q", logBuf.String())
				}
				assertNoSecretInString(t, logBuf.String())
			})
		}
	})

	t.Run("defaults_rejected_on_non_local_origins_across_all_4_vars_and_3_secrets", func(t *testing.T) {
		urlCases := []struct {
			envVar string
			value  string
		}{
			{"WEB_ORIGIN", "https://hooktap.example.com"},
			{"INGRESS_BASE_URL", "https://hooktap.example.com"},
			{"GITHUB_CALLBACK_URL", "https://hooktap.example.com/api/v1/auth/github/callback"},
			{"INGRESS_PUBLIC_DOMAIN", "hooktap.example.com"},
		}
		secretCases := []struct {
			secretVar string
			encKey    string
			sessSec   string
			hookSec   string
		}{
			{"ENCRYPTION_KEY", defaultDevEncryptionKey, customSess, customHook},
			{"ENCRYPTION_KEY", strings.ToUpper(defaultDevEncryptionKey), customSess, customHook},
			{"SESSION_SECRET", customEncKey, defaultDevSessionSecret, customHook},
			{"SCHEDULER_WEBHOOK_SECRET", customEncKey, customSess, defaultDevWebhookSecret},
		}

		for _, uc := range urlCases {
			for _, sc := range secretCases {
				name := uc.envVar + "_with_default_" + sc.secretVar
				t.Run(name, func(t *testing.T) {
					setCleanLocalEnv(t)
					t.Setenv("APP_ENV", "development")
					t.Setenv("ENCRYPTION_KEY", sc.encKey)
					t.Setenv("SESSION_SECRET", sc.sessSec)
					t.Setenv("SCHEDULER_WEBHOOK_SECRET", sc.hookSec)
					t.Setenv(uc.envVar, uc.value)

					_, err := Load()
					if err == nil {
						t.Fatalf("expected Load() to fail for %s=%q with default %s", uc.envVar, uc.value, sc.secretVar)
					}
					if !strings.Contains(err.Error(), sc.secretVar) {
						t.Fatalf("expected error to name offending env var %s, got: %v", sc.secretVar, err)
					}
					assertNoSecretInString(t, err.Error())
				})
			}
		}
	})

	t.Run("non_local_ip_literals_are_rejected_with_defaults", func(t *testing.T) {
		for _, hostURL := range []string{
			"http://192.168.1.50:8080",
			"http://[2001:db8::1]:8080",
			"http://203.0.113.10:8080",
		} {
			setCleanLocalEnv(t)
			t.Setenv("INGRESS_BASE_URL", hostURL)
			_, err := Load()
			if err == nil {
				t.Fatalf("expected Load() to reject default keys with non-local IP %s", hostURL)
			}
			assertNoSecretInString(t, err.Error())
		}
	})

	t.Run("non_dev_non_test_env_rejects_default_encryption_key_even_on_localhost", func(t *testing.T) {
		for _, envName := range []string{"staging", "prod", "production"} {
			for _, keyVal := range []string{"", defaultDevEncryptionKey} {
				setCleanLocalEnv(t)
				t.Setenv("APP_ENV", envName)
				t.Setenv("ENCRYPTION_KEY", keyVal)
				t.Setenv("SESSION_SECRET", customSess)
				t.Setenv("SCHEDULER_WEBHOOK_SECRET", customHook)

				_, err := Load()
				if err == nil {
					t.Fatalf("expected Load() to reject APP_ENV=%q with default/missing ENCRYPTION_KEY", envName)
				}
				if !strings.Contains(err.Error(), "ENCRYPTION_KEY") {
					t.Fatalf("expected error naming ENCRYPTION_KEY, got: %v", err)
				}
				assertNoSecretInString(t, err.Error())
			}
		}
	})

	t.Run("non_default_secrets_allowed_on_public_origin", func(t *testing.T) {
		origOut := log.Writer()
		t.Cleanup(func() { log.SetOutput(origOut) })
		var logBuf bytes.Buffer
		log.SetOutput(&logBuf)

		setCleanLocalEnv(t)
		t.Setenv("APP_ENV", "staging")
		t.Setenv("ENCRYPTION_KEY", customEncKey)
		t.Setenv("SESSION_SECRET", customSess)
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", customHook)
		t.Setenv("WEB_ORIGIN", "https://hooktap.example.com")
		t.Setenv("INGRESS_BASE_URL", "https://in.hooktap.example.com")
		t.Setenv("INGRESS_PUBLIC_DOMAIN", "in.hooktap.example.com")

		if _, err := Load(); err != nil {
			t.Fatalf("expected non-default secrets on public origin to succeed, got: %v", err)
		}
		if logBuf.Len() != 0 {
			t.Fatalf("expected no default-key warning with custom secrets, got: %q", logBuf.String())
		}
	})

	t.Run("allow_insecure_default_keys_overrides_non_prod_with_loud_warning", func(t *testing.T) {
		origOut := log.Writer()
		t.Cleanup(func() { log.SetOutput(origOut) })
		var logBuf bytes.Buffer
		log.SetOutput(&logBuf)

		setCleanLocalEnv(t)
		t.Setenv("APP_ENV", "development")
		t.Setenv("WEB_ORIGIN", "https://hooktap.example.com")
		t.Setenv("ALLOW_INSECURE_DEFAULT_KEYS", "true")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("expected ALLOW_INSECURE_DEFAULT_KEYS=true to allow startup, got: %v", err)
		}
		if !cfg.AllowInsecureDefaultKeys {
			t.Fatalf("expected cfg.AllowInsecureDefaultKeys=true")
		}
		logged := logBuf.String()
		if !strings.Contains(logged, "WARNING:") || !strings.Contains(logged, "ALLOW_INSECURE_DEFAULT_KEYS=true") {
			t.Fatalf("expected loud warning log for ALLOW_INSECURE_DEFAULT_KEYS=true, got: %q", logged)
		}
		assertNoSecretInString(t, logged)
	})

	t.Run("production_never_bypassed_by_allow_insecure_default_keys", func(t *testing.T) {
		setCleanLocalEnv(t)
		t.Setenv("APP_ENV", "production")
		t.Setenv("ENCRYPTION_KEY", defaultDevEncryptionKey)
		t.Setenv("SESSION_SECRET", customSess)
		t.Setenv("SCHEDULER_WEBHOOK_SECRET", customHook)
		t.Setenv("ALLOW_INSECURE_DEFAULT_KEYS", "true")

		_, err := Load()
		if err == nil {
			t.Fatalf("expected production to reject default ENCRYPTION_KEY even with ALLOW_INSECURE_DEFAULT_KEYS=true")
		}
		assertNoSecretInString(t, err.Error())
	})
}
