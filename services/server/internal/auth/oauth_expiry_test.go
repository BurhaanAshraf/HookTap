package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"testing"
	"time"
)

// TestOAuthStateServerSideExpiry verifies H2: expired ht_oauth_state cookies are rejected
// server-side even if the HMAC signature is valid.
func TestOAuthStateServerSideExpiry(t *testing.T) {
	h := NewHandler(nil, nil, nil, Options{
		AppEnv:        "test",
		WebOrigin:     "http://localhost:3000",
		SessionSecret: "test-session-secret-32-bytes-long!!",
	})

	// Fresh state verifies cleanly.
	fresh := h.signOAuthState("nonce123", "/device?code=ABCD-1234")
	nonce, next, ok := h.verifyOAuthState(fresh)
	if !ok || nonce != "nonce123" || next != "/device?code=ABCD-1234" {
		t.Fatalf("expected valid fresh state, got ok=%v nonce=%q next=%q", ok, nonce, next)
	}

	// Properly signed state with past exp timestamp MUST be rejected.
	expiredTS := time.Now().UTC().Add(-1 * time.Minute).Unix()
	payload := fmt.Sprintf("nonce123|%d|%s", expiredTS, base64.RawURLEncoding.EncodeToString([]byte("/dashboard")))
	mac := hmac.New(sha256.New, []byte(h.opts.SessionSecret))
	mac.Write([]byte(payload))
	expiredCookie := payload + "." + hex.EncodeToString(mac.Sum(nil))

	if _, _, ok := h.verifyOAuthState(expiredCookie); ok {
		t.Fatalf("H2: expected expired ht_oauth_state cookie to be rejected server-side")
	}

	// Legacy 2-part payload without exp must also be rejected.
	legacyPayload := "nonce123|" + base64.RawURLEncoding.EncodeToString([]byte("/dashboard"))
	mac2 := hmac.New(sha256.New, []byte(h.opts.SessionSecret))
	mac2.Write([]byte(legacyPayload))
	legacyCookie := legacyPayload + "." + hex.EncodeToString(mac2.Sum(nil))
	if _, _, ok := h.verifyOAuthState(legacyCookie); ok {
		t.Fatalf("H2: expected legacy exp-less ht_oauth_state cookie to be rejected")
	}
}
