package ingress

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	htmac "github.com/hooktap/hooktap/services/server/internal/hmac"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

func TestIngressHMACEnforcementAllProviders(t *testing.T) {
	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewCipherFromHex: %v", err)
	}
	secret := []byte("whsec_super_secret_must_never_log_12345")
	encSecret, err := cipher.Encrypt(secret)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	userID := "usr-enforce"
	genericHdr := "X-Custom-Signature"

	providers := []struct {
		name       string
		provider   string
		headerName *string
	}{
		{name: "github", provider: htmac.ProviderGitHub},
		{name: "stripe", provider: htmac.ProviderStripe},
		{name: "razorpay", provider: htmac.ProviderRazorpay},
		{name: "generic", provider: htmac.ProviderGeneric, headerName: &genericHdr},
	}

	rawBody := []byte(`{"event":"payment.captured","amount":4200}`)

	for _, p := range providers {
		t.Run(p.name, func(t *testing.T) {
			ep := &db.Endpoint{
				ID:                  "ep-enf-" + p.name,
				UserID:              &userID,
				Slug:                "enforce-" + p.name,
				Name:                "Enforce " + p.name,
				OfflineStatusCode:   202,
				HMACProvider:        p.provider,
				HMACHeaderName:      p.headerName,
				EncryptedHMACSecret: encSecret,
				HMACEnforce:         true,
			}

			var logBuf bytes.Buffer
			origOut := log.Writer()
			log.SetOutput(&logBuf)
			t.Cleanup(func() { log.SetOutput(origOut) })

			store := newMemoryStore(ep)
			pub := &memoryPublisher{}
			var fwdCalls atomic.Int32
			fwd := &stubForwarder{
				fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
					fwdCalls.Add(1)
					return &tunnel.ForwardResult{
						StatusCode:    http.StatusOK,
						Headers:       map[string][]string{"Content-Type": {"application/json"}},
						Body:          []byte(`{"accepted":true}`),
						AttemptStatus: "success",
					}, nil
				},
			}
			h := NewHandler(store, newMemoryLimiter(), pub, 2<<20, 7).
				WithTunnelForwarder(fwd, store).
				WithCipher(cipher)
			router := setupRouter(h, "")

			hdrNameArg := ""
			if p.headerName != nil {
				hdrNameArg = *p.headerName
			}
			_, sigHdr, sigVal, err := htmac.Sign(p.provider, hdrNameArg, secret, nil, rawBody, time.Now().UTC())
			if err != nil {
				t.Fatalf("Sign(%s): %v", p.provider, err)
			}

			// 1. Missing signature -> 401, 0 DB inserts, 0 forwards, 0 SSE publishes.
			reqMissing := httptest.NewRequest(http.MethodPost, "/in/"+ep.Slug, bytes.NewReader(rawBody))
			reqMissing.Header.Set("Content-Type", "application/json")
			recMissing := httptest.NewRecorder()
			router.ServeHTTP(recMissing, reqMissing)

			if recMissing.Code != http.StatusUnauthorized {
				t.Fatalf("missing sig: got %d, want 401 (%s)", recMissing.Code, recMissing.Body.String())
			}
			var errBody map[string]string
			if err := json.Unmarshal(recMissing.Body.Bytes(), &errBody); err != nil || errBody["error"] != "invalid webhook signature" {
				t.Fatalf("unexpected 401 body: %s", recMissing.Body.String())
			}
			if len(store.events) != 0 || fwdCalls.Load() != 0 || len(pub.events) != 0 {
				t.Fatalf("expected 0 DB/forward/SSE on missing sig, got db=%d fwd=%d sse=%d", len(store.events), fwdCalls.Load(), len(pub.events))
			}

			// 2. Bad signature -> 401, 0 DB inserts, 0 forwards, 0 SSE publishes.
			reqBad := httptest.NewRequest(http.MethodPost, "/in/"+ep.Slug, bytes.NewReader(rawBody))
			reqBad.Header.Set("Content-Type", "application/json")
			reqBad.Header.Set(sigHdr, sigVal+"00")
			recBad := httptest.NewRecorder()
			router.ServeHTTP(recBad, reqBad)

			if recBad.Code != http.StatusUnauthorized {
				t.Fatalf("bad sig: got %d, want 401 (%s)", recBad.Code, recBad.Body.String())
			}
			if len(store.events) != 0 || fwdCalls.Load() != 0 || len(pub.events) != 0 {
				t.Fatalf("expected 0 DB/forward/SSE on bad sig, got db=%d fwd=%d sse=%d", len(store.events), fwdCalls.Load(), len(pub.events))
			}

			// Rejection log must mention endpoint ID/slug and NEVER contain the secret.
			logged := logBuf.String()
			if !strings.Contains(logged, ep.ID) || !strings.Contains(logged, ep.Slug) {
				t.Fatalf("expected rejection log to include endpoint id and slug, got: %q", logged)
			}
			if strings.Contains(logged, string(secret)) {
				t.Fatalf("HMAC secret leaked into ingress rejection log!")
			}

			// 3. Valid signature -> 200, stored with hmac_verified=true, forwarded once, SSE published once.
			reqValid := httptest.NewRequest(http.MethodPost, "/in/"+ep.Slug, bytes.NewReader(rawBody))
			reqValid.Header.Set("Content-Type", "application/json")
			reqValid.Header.Set(sigHdr, sigVal)
			recValid := httptest.NewRecorder()
			router.ServeHTTP(recValid, reqValid)

			if recValid.Code != http.StatusOK {
				t.Fatalf("valid sig: got %d, want 200 (%s)", recValid.Code, recValid.Body.String())
			}
			if len(store.events) != 1 || fwdCalls.Load() != 1 || len(pub.events) != 1 {
				t.Fatalf("expected 1 DB/forward/SSE on valid sig, got db=%d fwd=%d sse=%d", len(store.events), fwdCalls.Load(), len(pub.events))
			}
			if store.events[0].HMACVerified == nil || !*store.events[0].HMACVerified {
				t.Fatalf("expected stored event hmac_verified=true, got %v", store.events[0].HMACVerified)
			}
		})
	}
}

func TestIngressHMACEnforceFailClosedOnMisconfigAndDecryptError(t *testing.T) {
	cipherA, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("cipherA: %v", err)
	}
	cipherB, err := crypto.NewCipherFromHex("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
	if err != nil {
		t.Fatalf("cipherB: %v", err)
	}
	wrongKeyCiphertext, _ := cipherB.Encrypt([]byte("whsec_wrong_key"))
	validCiphertext, _ := cipherA.Encrypt([]byte("whsec_good_key"))
	userID := "usr-fc"

	cases := []struct {
		name   string
		ep     *db.Endpoint
		cipher *crypto.Cipher
	}{
		{
			name: "undecryptable_wrong_key",
			ep: &db.Endpoint{
				ID:                  "ep-fc-1",
				UserID:              &userID,
				Slug:                "fc-wrong-key",
				HMACProvider:        htmac.ProviderGitHub,
				EncryptedHMACSecret: wrongKeyCiphertext,
				HMACEnforce:         true,
			},
			cipher: cipherA,
		},
		{
			name: "undecryptable_corrupt_bytes",
			ep: &db.Endpoint{
				ID:                  "ep-fc-2",
				UserID:              &userID,
				Slug:                "fc-corrupt-sec",
				HMACProvider:        htmac.ProviderGitHub,
				EncryptedHMACSecret: []byte("not-a-valid-gcm-ciphertext"),
				HMACEnforce:         true,
			},
			cipher: cipherA,
		},
		{
			name: "provider_none",
			ep: &db.Endpoint{
				ID:                  "ep-fc-3",
				UserID:              &userID,
				Slug:                "fc-provider-none",
				HMACProvider:        htmac.ProviderNone,
				EncryptedHMACSecret: validCiphertext,
				HMACEnforce:         true,
			},
			cipher: cipherA,
		},
		{
			name: "missing_secret",
			ep: &db.Endpoint{
				ID:           "ep-fc-4",
				UserID:       &userID,
				Slug:         "fc-no-secret",
				HMACProvider: htmac.ProviderGitHub,
				HMACEnforce:  true,
			},
			cipher: cipherA,
		},
		{
			name: "nil_cipher",
			ep: &db.Endpoint{
				ID:                  "ep-fc-5",
				UserID:              &userID,
				Slug:                "fc-nil-cipher",
				HMACProvider:        htmac.ProviderGitHub,
				EncryptedHMACSecret: validCiphertext,
				HMACEnforce:         true,
			},
			cipher: nil,
		},
		{
			name: "generic_missing_header_name",
			ep: &db.Endpoint{
				ID:                  "ep-fc-6",
				UserID:              &userID,
				Slug:                "fc-gen-no-hdr",
				HMACProvider:        htmac.ProviderGeneric,
				EncryptedHMACSecret: validCiphertext,
				HMACEnforce:         true,
			},
			cipher: cipherA,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemoryStore(tc.ep)
			pub := &memoryPublisher{}
			var fwdCalls atomic.Int32
			fwd := &stubForwarder{
				fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
					fwdCalls.Add(1)
					return &tunnel.ForwardResult{StatusCode: http.StatusOK, AttemptStatus: "success"}, nil
				},
			}

			h := NewHandler(store, newMemoryLimiter(), pub, 2<<20, 7).
				WithTunnelForwarder(fwd, store).
				WithCipher(tc.cipher)
			router := setupRouter(h, "")

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/in/"+tc.ep.Slug, strings.NewReader(`{"a":1}`)))

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s: got HTTP %d, want 401 (%s)", tc.name, rec.Code, rec.Body.String())
			}
			if len(store.events) != 0 || fwdCalls.Load() != 0 || len(pub.events) != 0 {
				t.Fatalf("%s: expected 0 DB/forward/SSE on fail-closed 401, got db=%d fwd=%d sse=%d",
					tc.name, len(store.events), fwdCalls.Load(), len(pub.events))
			}
		})
	}
}

func TestIngressHMACEnforceFalseStillForwardsInvalidSignature(t *testing.T) {
	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	encSecret, _ := cipher.Encrypt([]byte("whsec_non_enforced"))
	userID := "usr-informational"
	// Also verifies existing short slug (len < 8) already in DB continues routing cleanly.
	ep := &db.Endpoint{
		ID:                  "ep-info",
		UserID:              &userID,
		Slug:                "old",
		Name:                "Legacy Short Informational",
		OfflineStatusCode:   202,
		HMACProvider:        htmac.ProviderGitHub,
		EncryptedHMACSecret: encSecret,
		HMACEnforce:         false,
	}

	store := newMemoryStore(ep)
	pub := &memoryPublisher{}
	var fwdCalls atomic.Int32
	fwd := &stubForwarder{
		fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
			fwdCalls.Add(1)
			return &tunnel.ForwardResult{
				StatusCode:    http.StatusOK,
				Headers:       map[string][]string{"Content-Type": {"application/json"}},
				Body:          []byte(`{"ok":true}`),
				AttemptStatus: "success",
			}, nil
		},
	}

	h := NewHandler(store, newMemoryLimiter(), pub, 2<<20, 7).
		WithTunnelForwarder(fwd, store).
		WithCipher(cipher)
	router := setupRouter(h, "")

	req := httptest.NewRequest(http.MethodPost, "/in/old", strings.NewReader(`{"hello":"world"}`))
	req.Header.Set("X-Hub-Signature-256", "sha256=deadbeef")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when hmac_enforce=false, got %d (%s)", rec.Code, rec.Body.String())
	}
	if len(store.events) != 1 || fwdCalls.Load() != 1 || len(pub.events) != 1 {
		t.Fatalf("expected stored, forwarded, and published when hmac_enforce=false; got db=%d fwd=%d sse=%d",
			len(store.events), fwdCalls.Load(), len(pub.events))
	}
	if store.events[0].HMACVerified == nil || *store.events[0].HMACVerified {
		t.Fatalf("expected hmac_verified=false, got %v", store.events[0].HMACVerified)
	}
}

func TestIngressStripeTimestampTolerance(t *testing.T) {
	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	secret := []byte("whsec_stripe_ingress_tol")
	encSecret, _ := cipher.Encrypt(secret)
	userID := "usr-stripe-tol"
	fixedNow := time.Unix(1750000000, 0).UTC()
	rawBody := []byte(`{"id":"evt_stripe_tol","amount":900}`)

	signAt := func(ts time.Time) (string, string) {
		_, hdrName, hdrVal, err := htmac.Sign(htmac.ProviderStripe, "", secret, nil, rawBody, ts)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return hdrName, hdrVal
	}

	t.Run("stale_timestamp_marks_unverified_when_not_enforced", func(t *testing.T) {
		ep := &db.Endpoint{
			ID:                  "ep-stripe-info",
			UserID:              &userID,
			Slug:                "stripe-info-tol",
			OfflineStatusCode:   202,
			HMACProvider:        htmac.ProviderStripe,
			EncryptedHMACSecret: encSecret,
			HMACEnforce:         false,
		}
		store := newMemoryStore(ep)
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2<<20, 7).
			WithCipher(cipher).
			WithClock(func() time.Time { return fixedNow }).
			WithStripeTimestampTolerance(300 * time.Second)
		router := setupRouter(h, "")

		hdrName, hdrVal := signAt(fixedNow.Add(-301 * time.Second))
		req := httptest.NewRequest(http.MethodPost, "/in/stripe-info-tol", bytes.NewReader(rawBody))
		req.Header.Set(hdrName, hdrVal)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 when enforce=false, got %d (%s)", rec.Code, rec.Body.String())
		}
		if len(store.events) != 1 || store.events[0].HMACVerified == nil || *store.events[0].HMACVerified {
			t.Fatalf("expected stored event with hmac_verified=false for stale Stripe timestamp, got %+v", store.events)
		}
	})

	t.Run("stale_and_future_timestamps_return_401_when_enforced", func(t *testing.T) {
		ep := &db.Endpoint{
			ID:                  "ep-stripe-strict",
			UserID:              &userID,
			Slug:                "stripe-strict-tol",
			OfflineStatusCode:   202,
			HMACProvider:        htmac.ProviderStripe,
			EncryptedHMACSecret: encSecret,
			HMACEnforce:         true,
		}
		store := newMemoryStore(ep)
		pub := &memoryPublisher{}
		var fwdCalls atomic.Int32
		fwd := &stubForwarder{
			fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				fwdCalls.Add(1)
				return &tunnel.ForwardResult{StatusCode: http.StatusOK, AttemptStatus: "success"}, nil
			},
		}
		h := NewHandler(store, newMemoryLimiter(), pub, 2<<20, 7).
			WithTunnelForwarder(fwd, store).
			WithCipher(cipher).
			WithClock(func() time.Time { return fixedNow }).
			WithStripeTimestampTolerance(300 * time.Second)
		router := setupRouter(h, "")

		// Past 301s and future 301s must both return 401 with zero DB/forward/SSE side effects.
		for _, offset := range []time.Duration{-301 * time.Second, 301 * time.Second} {
			hdrName, hdrVal := signAt(fixedNow.Add(offset))
			req := httptest.NewRequest(http.MethodPost, "/in/stripe-strict-tol", bytes.NewReader(rawBody))
			req.Header.Set(hdrName, hdrVal)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("offset %v: got %d, want 401 (%s)", offset, rec.Code, rec.Body.String())
			}
		}
		if len(store.events) != 0 || fwdCalls.Load() != 0 || len(pub.events) != 0 {
			t.Fatalf("expected 0 DB/forward/SSE on stale/future 401s, got db=%d fwd=%d sse=%d",
				len(store.events), fwdCalls.Load(), len(pub.events))
		}

		// Within tolerance (now - 299s) succeeds with 200 and hmac_verified=true.
		hdrName, hdrVal := signAt(fixedNow.Add(-299 * time.Second))
		reqOk := httptest.NewRequest(http.MethodPost, "/in/stripe-strict-tol", bytes.NewReader(rawBody))
		reqOk.Header.Set(hdrName, hdrVal)
		recOk := httptest.NewRecorder()
		router.ServeHTTP(recOk, reqOk)

		if recOk.Code != http.StatusOK {
			t.Fatalf("within tolerance: got %d, want 200 (%s)", recOk.Code, recOk.Body.String())
		}
		if len(store.events) != 1 || store.events[0].HMACVerified == nil || !*store.events[0].HMACVerified {
			t.Fatalf("expected hmac_verified=true within tolerance")
		}
	})

	t.Run("zero_tolerance_disables_age_check_on_ingress", func(t *testing.T) {
		ep := &db.Endpoint{
			ID:                  "ep-stripe-zero",
			UserID:              &userID,
			Slug:                "stripe-zero-tol",
			OfflineStatusCode:   202,
			HMACProvider:        htmac.ProviderStripe,
			EncryptedHMACSecret: encSecret,
			HMACEnforce:         true,
		}
		store := newMemoryStore(ep)
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2<<20, 7).
			WithCipher(cipher).
			WithClock(func() time.Time { return fixedNow }).
			WithStripeTimestampTolerance(0)
		router := setupRouter(h, "")

		hdrName, hdrVal := signAt(time.Unix(1600000000, 0).UTC())
		req := httptest.NewRequest(http.MethodPost, "/in/stripe-zero-tol", bytes.NewReader(rawBody))
		req.Header.Set(hdrName, hdrVal)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("zero tolerance: got %d, want 200 (%s)", rec.Code, rec.Body.String())
		}
		if len(store.events) != 1 || store.events[0].HMACVerified == nil || !*store.events[0].HMACVerified {
			t.Fatalf("expected hmac_verified=true when tolerance=0")
		}
	})
}
