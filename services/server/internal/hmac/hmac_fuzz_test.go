package hmac

import (
	"math"
	"strings"
	"testing"
	"time"
)

// TestHMACFirstHeaderValueDeterministic reproduces L5: when a headers map has multiple
// case-variant keys (e.g. from edited_headers), Verify must behave deterministically.
func TestHMACFirstHeaderValueDeterministic(t *testing.T) {
	secret := []byte("whsec_deterministic_test")
	body := []byte(`{"event":"charge.succeeded"}`)

	signedHeaders, _, _, err := Sign(ProviderGitHub, "", secret, nil, body, time.Unix(1735000000, 0))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	validSig := signedHeaders[HeaderGitHub][0]

	// Exact canonical key carries valid sig; lowercase duplicate carries invalid sig.
	// Calling Verify 50 times must consistently choose the exact canonical key (deterministic).
	mixed := map[string][]string{
		HeaderGitHub:          {validSig},
		"x-hub-signature-256": {"sha256=0000000000000000000000000000000000000000000000000000000000000000"},
	}
	first, err := Verify(ProviderGitHub, "", secret, mixed, body)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !first {
		t.Fatalf("expected canonical exact-case header %q to win deterministically", HeaderGitHub)
	}
	for i := 0; i < 50; i++ {
		got, err := Verify(ProviderGitHub, "", secret, mixed, body)
		if err != nil {
			t.Fatalf("Verify iter %d: %v", i, err)
		}
		if got != first {
			t.Fatalf("Verify non-deterministic on iter %d: got %v, want %v", i, got, first)
		}
	}
}

func FuzzHMACVerifyAndSign(f *testing.F) {
	f.Add("github", "", "secret", "X-Hub-Signature-256", "sha256=deadbeef", []byte(`{"a":1}`), int64(1735000000))
	f.Add("stripe", "", "whsec_123", "Stripe-Signature", "t=1735000000,v1=abcd,v1=0000", []byte(`{"a":1}`), int64(1735000000))
	f.Add("stripe", "", "whsec_123", "Stripe-Signature", "t=12000000000,v1=abcd", []byte(`{"a":1}`), int64(1735000000))
	f.Add("stripe", "", "whsec_123", "Stripe-Signature", "t=9223372036854775807,v1=abcd", []byte(`{"a":1}`), int64(1735000000))
	f.Add("stripe", "", "whsec_123", "Stripe-Signature", "t=+123, v1=abcd", []byte{0x00, 0xff}, int64(-1))
	f.Add("razorpay", "", "rzp_sec", "X-Razorpay-Signature", "0123456789abcdef", []byte{}, int64(0))
	f.Add("generic", "X-Custom-Sig", "gen_sec", "x-custom-sig", "sha256=1234", []byte("raw"), int64(9223372036854775807))
	f.Add("none", "", "", "", "", []byte("raw"), int64(0))
	f.Add("unknown", "X-Sig", "sec", "X-Sig", "bad", []byte("raw"), int64(1))

	f.Fuzz(func(t *testing.T, provider, headerName, secret, hdrKey, hdrVal string, rawBody []byte, unixTS int64) {
		if len(rawBody) > 64*1024 {
			return
		}
		headers := map[string][]string{}
		if hdrKey != "" {
			headers[hdrKey] = []string{hdrVal}
		}

		now := time.Unix(unixTS, 0).UTC()

		// Verify and VerifyWithOptions must never panic on malformed headers/secrets/providers/timestamps.
		_, _ = Verify(provider, headerName, []byte(secret), headers, rawBody)
		_, _ = VerifyWithOptions(provider, headerName, []byte(secret), headers, rawBody, VerifyOptions{
			Now:             now,
			StripeTolerance: 5 * time.Minute,
		})

		// Sign must never panic; if Sign succeeds with positive timestamp, Verify and VerifyWithOptions
		// at the signing timestamp must succeed on exact rawBody.
		signed, _, _, err := Sign(provider, headerName, []byte(secret), headers, rawBody, now)
		if err == nil && unixTS > 0 {
			ok, vErr := Verify(provider, headerName, []byte(secret), signed, rawBody)
			if vErr != nil || !ok {
				t.Fatalf("Sign->Verify round-trip failed for provider=%q header=%q unixTS=%d: ok=%v err=%v",
					provider, headerName, unixTS, ok, vErr)
			}
			okOpt, vOptErr := VerifyWithOptions(provider, headerName, []byte(secret), signed, rawBody, VerifyOptions{
				Now:             now,
				StripeTolerance: 5 * time.Minute,
			})
			if vOptErr != nil || !okOpt {
				t.Fatalf("Sign->VerifyWithOptions(now) failed for provider=%q unixTS=%d: ok=%v err=%v",
					provider, unixTS, okOpt, vOptErr)
			}

			if strings.EqualFold(strings.TrimSpace(provider), ProviderStripe) && unixTS >= 302 && unixTS <= math.MaxInt64-302 {
				pastNow := time.Unix(unixTS+301, 0).UTC()
				if okStale, errStale := VerifyWithOptions(provider, headerName, []byte(secret), signed, rawBody, VerifyOptions{
					Now:             pastNow,
					StripeTolerance: 5 * time.Minute,
				}); errStale != nil || okStale {
					t.Fatalf("expected stale Stripe sig (ts=%d, now=%d) to fail, got ok=%v err=%v", unixTS, pastNow.Unix(), okStale, errStale)
				}

				futureNow := time.Unix(unixTS-301, 0).UTC()
				if okFuture, errFuture := VerifyWithOptions(provider, headerName, []byte(secret), signed, rawBody, VerifyOptions{
					Now:             futureNow,
					StripeTolerance: 5 * time.Minute,
				}); errFuture != nil || okFuture {
					t.Fatalf("expected future-skewed Stripe sig (ts=%d, now=%d) to fail, got ok=%v err=%v", unixTS, futureNow.Unix(), okFuture, errFuture)
				}
			}
		}
	})
}
