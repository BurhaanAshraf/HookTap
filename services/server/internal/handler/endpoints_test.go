package handler_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/handler"
)

func setupEndpointsTestRouter(t *testing.T) (*gin.Engine, *fullMemStore) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewCipherFromHex: %v", err)
	}

	store := newFullMemStore()
	store.addUser(&db.User{ID: "usr-ep-1", GitHubID: 101, GitHubHandle: "alice"}, "sess_ep_alice", "ht_live_ep_alice")

	authH := auth.NewHandler(store, cipher, nil, auth.Options{
		AppEnv:        "test",
		WebOrigin:     "http://localhost:3000",
		SessionSecret: "test-session-secret-32-bytes-long!!",
	})
	epH := handler.NewEndpointsHandler(store, cipher, "http://localhost:8080")

	r := gin.New()
	epG := r.Group("/api/v1/endpoints", authH.RequireAuth())
	epG.GET("", epH.List)
	epG.POST("", epH.Create)
	epG.GET("/:id", epH.GetByID)
	epG.PATCH("/:id", epH.Patch)
	epG.DELETE("/:id", epH.Delete)
	return r, store
}

func doAuthedJSON(r *gin.Engine, method, path string, payload any) *httptest.ResponseRecorder {
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer ht_live_ep_alice")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestEndpointsHMACEnforceCreateAndPatchValidation(t *testing.T) {
	r, _ := setupEndpointsTestRouter(t)

	// Invalid Create cases must fail with 400.
	invalidCreates := []struct {
		name    string
		payload map[string]any
	}{
		{
			name: "enforce_with_default_none_provider",
			payload: map[string]any{
				"name":         "No Provider",
				"hmac_enforce": true,
			},
		},
		{
			name: "enforce_with_explicit_none_provider_and_secret",
			payload: map[string]any{
				"name":          "None Provider",
				"hmac_provider": "none",
				"hmac_secret":   "whsec_unused",
				"hmac_enforce":  true,
			},
		},
		{
			name: "enforce_with_stripe_missing_secret",
			payload: map[string]any{
				"name":          "Stripe No Secret",
				"hmac_provider": "stripe",
				"hmac_enforce":  true,
			},
		},
		{
			name: "enforce_with_stripe_empty_secret",
			payload: map[string]any{
				"name":          "Stripe Empty Secret",
				"hmac_provider": "stripe",
				"hmac_secret":   "",
				"hmac_enforce":  true,
			},
		},
		{
			name: "enforce_with_generic_missing_header_name",
			payload: map[string]any{
				"name":          "Generic No Header",
				"hmac_provider": "generic",
				"hmac_secret":   "sec_123",
				"hmac_enforce":  true,
			},
		},
	}

	for _, tc := range invalidCreates {
		t.Run("create_"+tc.name, func(t *testing.T) {
			rec := doAuthedJSON(r, http.MethodPost, "/api/v1/endpoints", tc.payload)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("got HTTP %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}

	// Valid Create with enforce=true for stripe.
	createRec := doAuthedJSON(r, http.MethodPost, "/api/v1/endpoints", map[string]any{
		"name":          "Stripe Strict",
		"slug":          "stripe-strict-01",
		"hmac_provider": "stripe",
		"hmac_secret":   "whsec_strict_test_secret",
		"hmac_enforce":  true,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("valid create with hmac_enforce=true: got %d (%s)", createRec.Code, createRec.Body.String())
	}
	if strings.Contains(createRec.Body.String(), "whsec_strict_test_secret") {
		t.Fatalf("create response leaked hmac_secret")
	}
	var created handler.EndpointResponse
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	if !created.HMACEnforce || !created.HasHMACSecret || created.HMACProvider != "stripe" {
		t.Fatalf("unexpected created DTO: %+v", created)
	}

	// Valid Create with generic + header_name + secret + enforce=true.
	genRec := doAuthedJSON(r, http.MethodPost, "/api/v1/endpoints", map[string]any{
		"name":             "Generic Strict",
		"hmac_provider":    "generic",
		"hmac_header_name": "X-Custom-Sig",
		"hmac_secret":      "gen_secret",
		"hmac_enforce":     true,
	})
	if genRec.Code != http.StatusCreated {
		t.Fatalf("valid generic create: got %d (%s)", genRec.Code, genRec.Body.String())
	}

	// Patching name alone must preserve hmac_enforce=true and secret.
	renameRec := doAuthedJSON(r, http.MethodPatch, "/api/v1/endpoints/"+created.ID, map[string]any{
		"name": "Stripe Strict Renamed",
	})
	if renameRec.Code != http.StatusOK {
		t.Fatalf("rename patch: got %d (%s)", renameRec.Code, renameRec.Body.String())
	}
	var renamed handler.EndpointResponse
	_ = json.Unmarshal(renameRec.Body.Bytes(), &renamed)
	if !renamed.HMACEnforce || !renamed.HasHMACSecret {
		t.Fatalf("expected rename patch to preserve hmac_enforce=true and has_hmac_secret=true, got %+v", renamed)
	}

	// Patching hmac_provider="none" while hmac_enforce stays true -> 400.
	badProviderPatch := doAuthedJSON(r, http.MethodPatch, "/api/v1/endpoints/"+created.ID, map[string]any{
		"hmac_provider": "none",
	})
	if badProviderPatch.Code != http.StatusBadRequest {
		t.Fatalf("patch provider=none while enforced: got %d, want 400 (%s)", badProviderPatch.Code, badProviderPatch.Body.String())
	}

	// Clearing hmac_secret="" while hmac_enforce stays true -> 400.
	badClearSecretPatch := doAuthedJSON(r, http.MethodPatch, "/api/v1/endpoints/"+created.ID, map[string]any{
		"hmac_secret": "",
	})
	if badClearSecretPatch.Code != http.StatusBadRequest {
		t.Fatalf("patch clear secret while enforced: got %d, want 400 (%s)", badClearSecretPatch.Code, badClearSecretPatch.Body.String())
	}

	// Switching to generic without header_name while hmac_enforce stays true -> 400.
	badGenericPatch := doAuthedJSON(r, http.MethodPatch, "/api/v1/endpoints/"+created.ID, map[string]any{
		"hmac_provider": "generic",
	})
	if badGenericPatch.Code != http.StatusBadRequest {
		t.Fatalf("patch provider=generic without header while enforced: got %d, want 400 (%s)", badGenericPatch.Code, badGenericPatch.Body.String())
	}

	// Disabling hmac_enforce together with clearing secret -> 200.
	disableRec := doAuthedJSON(r, http.MethodPatch, "/api/v1/endpoints/"+created.ID, map[string]any{
		"hmac_enforce": false,
		"hmac_secret":  "",
	})
	if disableRec.Code != http.StatusOK {
		t.Fatalf("patch disable enforce + clear secret: got %d (%s)", disableRec.Code, disableRec.Body.String())
	}
	var disabled handler.EndpointResponse
	_ = json.Unmarshal(disableRec.Body.Bytes(), &disabled)
	if disabled.HMACEnforce || disabled.HasHMACSecret {
		t.Fatalf("expected hmac_enforce=false and has_hmac_secret=false, got %+v", disabled)
	}

	// Re-enabling hmac_enforce without a secret -> 400.
	reEnableNoSecret := doAuthedJSON(r, http.MethodPatch, "/api/v1/endpoints/"+created.ID, map[string]any{
		"hmac_enforce": true,
	})
	if reEnableNoSecret.Code != http.StatusBadRequest {
		t.Fatalf("patch re-enable without secret: got %d, want 400 (%s)", reEnableNoSecret.Code, reEnableNoSecret.Body.String())
	}

	// Re-enabling hmac_enforce while setting a new secret in the same PATCH -> 200.
	reEnableWithSecret := doAuthedJSON(r, http.MethodPatch, "/api/v1/endpoints/"+created.ID, map[string]any{
		"hmac_enforce": true,
		"hmac_secret":  "whsec_rotated_secret",
	})
	if reEnableWithSecret.Code != http.StatusOK {
		t.Fatalf("patch re-enable with secret: got %d (%s)", reEnableWithSecret.Code, reEnableWithSecret.Body.String())
	}
	var reEnabled handler.EndpointResponse
	_ = json.Unmarshal(reEnableWithSecret.Body.Bytes(), &reEnabled)
	if !reEnabled.HMACEnforce || !reEnabled.HasHMACSecret {
		t.Fatalf("expected hmac_enforce=true and has_hmac_secret=true, got %+v", reEnabled)
	}
}

func TestEndpointsSlugLengthAndReservedValidation(t *testing.T) {
	r, _ := setupEndpointsTestRouter(t)

	// 7-char slugs and malformed slugs must be rejected with 400.
	rejectedSlugs := []struct {
		name    string
		slug    string
		wantSub string
	}{
		{"too_short_3", "abc", "8-63"},
		{"too_short_7", "abc1234", "8-63"},
		{"too_long_64", strings.Repeat("a", 64), "8-63"},
		{"leading_hyphen", "-abc1234", "8-63"},
		{"trailing_hyphen", "abc1234-", "8-63"},
		{"invalid_char_underscore", "abc_1234", "8-63"},
		{"reserved_short_admin", "admin", "reserved"},
		{"reserved_short_api", "api", "reserved"},
		{"reserved_long_dashboard", "dashboard", "reserved"},
	}

	for _, tc := range rejectedSlugs {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			rec := doAuthedJSON(r, http.MethodPost, "/api/v1/endpoints", map[string]any{
				"name": "Slug Test " + tc.name,
				"slug": tc.slug,
			})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("slug %q: got HTTP %d, want 400 (body=%s)", tc.slug, rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.wantSub) {
				t.Fatalf("slug %q: error %q missing %q", tc.slug, rec.Body.String(), tc.wantSub)
			}
		})
	}

	// Exact 8-char and 63-char custom slugs must be accepted.
	for _, validSlug := range []string{"abc12345", "a-1234-z", strings.Repeat("b", 63)} {
		rec := doAuthedJSON(r, http.MethodPost, "/api/v1/endpoints", map[string]any{
			"name": "Valid " + validSlug[:8],
			"slug": validSlug,
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("valid slug %q (len=%d): got HTTP %d, want 201 (%s)", validSlug, len(validSlug), rec.Code, rec.Body.String())
		}
	}

	// Omitted slug auto-generates ep-<12 hex> unchanged.
	autoRec := doAuthedJSON(r, http.MethodPost, "/api/v1/endpoints", map[string]any{
		"name": "Auto Slug",
	})
	if autoRec.Code != http.StatusCreated {
		t.Fatalf("auto slug: got HTTP %d (%s)", autoRec.Code, autoRec.Body.String())
	}
	var autoEP handler.EndpointResponse
	_ = json.Unmarshal(autoRec.Body.Bytes(), &autoEP)
	if !regexp.MustCompile(`^ep-[0-9a-f]{12}$`).MatchString(autoEP.Slug) {
		t.Fatalf("expected auto-generated slug matching ^ep-[0-9a-f]{12}$, got %q", autoEP.Slug)
	}
}
