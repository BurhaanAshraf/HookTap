package hmac_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"testing"
	"time"

	htmac "github.com/hooktap/hooktap/services/server/internal/hmac"
)

func goldenHex(secret, payload string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(payload))
	return hex.EncodeToString(m.Sum(nil))
}

func TestHMACGoldenVectorsAndTampering(t *testing.T) {
	secret := []byte("whsec_test_secret_123")
	// Preserve exact non-canonical JSON whitespace & key order.
	rawBody := []byte("{  \"z\" : 1 ,\n  \"a\": \"hello\" }\n")
	tampered := append([]byte(nil), rawBody...)
	tampered[len(tampered)-2] = '!' // 1-byte tamper

	fixedNow := time.Unix(1700000000, 0).UTC()

	t.Run("github", func(t *testing.T) {
		expected := "sha256=" + goldenHex(string(secret), string(rawBody))
		headers := map[string][]string{"x-hub-signature-256": {expected}}

		ok, err := htmac.Verify(htmac.ProviderGitHub, "", secret, headers, rawBody)
		if err != nil || !ok {
			t.Fatalf("expected github verify true, got ok=%v err=%v", ok, err)
		}
		ok, err = htmac.Verify(htmac.ProviderGitHub, "", secret, headers, tampered)
		if err != nil || ok {
			t.Fatalf("expected 1-byte tampered github verify false, got ok=%v err=%v", ok, err)
		}

		resigned, hdrName, val, err := htmac.Sign(htmac.ProviderGitHub, "", secret, headers, tampered, fixedNow)
		if err != nil || hdrName != htmac.HeaderGitHub {
			t.Fatalf("resign failed: hdr=%q err=%v", hdrName, err)
		}
		if _, dup := resigned["x-hub-signature-256"]; dup {
			t.Fatalf("expected lowercase duplicate header removed on resign")
		}
		if val != "sha256="+goldenHex(string(secret), string(tampered)) {
			t.Fatalf("unexpected resigned github value: %q", val)
		}
		if ok, err := htmac.Verify(htmac.ProviderGitHub, "", secret, resigned, tampered); err != nil || !ok {
			t.Fatalf("expected resigned github payload to verify, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("stripe_multi_v1_whitespace_and_numeric_t", func(t *testing.T) {
		ts := "1700000000"
		goodV1 := goldenHex(string(secret), ts+"."+string(rawBody))
		badV1 := goldenHex("wrong_secret", ts+"."+string(rawBody))

		// Multiple v1 entries with surrounding whitespace around k=v pairs.
		headers := map[string][]string{
			"Stripe-Signature": {" t = " + ts + " , v1 = " + badV1 + " , v1 = " + goodV1 + " "},
		}
		ok, err := htmac.Verify(htmac.ProviderStripe, "", secret, headers, rawBody)
		if err != nil || !ok {
			t.Fatalf("expected stripe multi-v1 verify true, got ok=%v err=%v", ok, err)
		}
		ok, err = htmac.Verify(htmac.ProviderStripe, "", secret, headers, tampered)
		if err != nil || ok {
			t.Fatalf("expected 1-byte tampered stripe verify false, got ok=%v err=%v", ok, err)
		}

		// Non-numeric timestamp must be rejected.
		badTSHeaders := map[string][]string{"Stripe-Signature": {"t=notanumber,v1=" + goodV1}}
		if ok, _ := htmac.Verify(htmac.ProviderStripe, "", secret, badTSHeaders, rawBody); ok {
			t.Fatalf("expected non-numeric stripe timestamp to fail verification")
		}

		// Re-sign generates fresh timestamp from injected clock and verifies cleanly.
		nextNow := time.Unix(1700000123, 0).UTC()
		resigned, hdrName, val, err := htmac.Sign(htmac.ProviderStripe, "", secret, headers, tampered, nextNow)
		if err != nil || hdrName != htmac.HeaderStripe {
			t.Fatalf("stripe resign failed: hdr=%q err=%v", hdrName, err)
		}
		wantVal := "t=1700000123,v1=" + goldenHex(string(secret), "1700000123."+string(tampered))
		if val != wantVal {
			t.Fatalf("stripe resigned value mismatch:\ngot:  %q\nwant: %q", val, wantVal)
		}
		if ok, err := htmac.Verify(htmac.ProviderStripe, "", secret, resigned, tampered); err != nil || !ok {
			t.Fatalf("expected resigned stripe payload to verify, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("razorpay", func(t *testing.T) {
		expected := goldenHex(string(secret), string(rawBody))
		headers := map[string][]string{"X-Razorpay-Signature": {expected}}

		ok, err := htmac.Verify(htmac.ProviderRazorpay, "", secret, headers, rawBody)
		if err != nil || !ok {
			t.Fatalf("expected razorpay verify true, got ok=%v err=%v", ok, err)
		}
		ok, err = htmac.Verify(htmac.ProviderRazorpay, "", secret, headers, tampered)
		if err != nil || ok {
			t.Fatalf("expected 1-byte tampered razorpay verify false, got ok=%v err=%v", ok, err)
		}

		resigned, hdrName, _, err := htmac.Sign(htmac.ProviderRazorpay, "", secret, headers, tampered, fixedNow)
		if err != nil || hdrName != htmac.HeaderRazorpay {
			t.Fatalf("razorpay resign failed: hdr=%q err=%v", hdrName, err)
		}
		if ok, err := htmac.Verify(htmac.ProviderRazorpay, "", secret, resigned, tampered); err != nil || !ok {
			t.Fatalf("expected resigned razorpay payload to verify, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("generic_and_empty_header_guard", func(t *testing.T) {
		if _, err := htmac.Verify(htmac.ProviderGeneric, "  ", secret, nil, rawBody); !errors.Is(err, htmac.ErrMissingHeaderName) {
			t.Fatalf("expected ErrMissingHeaderName on verify with empty header, got %v", err)
		}
		if _, _, _, err := htmac.Sign(htmac.ProviderGeneric, "", secret, nil, rawBody, fixedNow); !errors.Is(err, htmac.ErrMissingHeaderName) {
			t.Fatalf("expected ErrMissingHeaderName on sign with empty header, got %v", err)
		}

		expected := "sha256=" + goldenHex(string(secret), string(rawBody))
		headers := map[string][]string{"X-Custom-Sig": {expected}}
		ok, err := htmac.Verify(htmac.ProviderGeneric, "X-Custom-Sig", secret, headers, rawBody)
		if err != nil || !ok {
			t.Fatalf("expected generic verify true, got ok=%v err=%v", ok, err)
		}
		ok, err = htmac.Verify(htmac.ProviderGeneric, "X-Custom-Sig", secret, headers, tampered)
		if err != nil || ok {
			t.Fatalf("expected 1-byte tampered generic verify false, got ok=%v err=%v", ok, err)
		}

		resigned, hdrName, _, err := htmac.Sign(htmac.ProviderGeneric, "X-Custom-Sig", secret, headers, tampered, fixedNow)
		if err != nil || hdrName != "X-Custom-Sig" {
			t.Fatalf("generic resign failed: hdr=%q err=%v", hdrName, err)
		}
		if ok, err := htmac.Verify(htmac.ProviderGeneric, "X-Custom-Sig", secret, resigned, tampered); err != nil || !ok {
			t.Fatalf("expected resigned generic payload to verify, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("none_or_empty_secret_returns_not_configured", func(t *testing.T) {
		if _, err := htmac.Verify(htmac.ProviderNone, "", secret, nil, rawBody); !errors.Is(err, htmac.ErrNotConfigured) {
			t.Fatalf("expected ErrNotConfigured for provider=none, got %v", err)
		}
		if _, err := htmac.Verify(htmac.ProviderGitHub, "", nil, nil, rawBody); !errors.Is(err, htmac.ErrNotConfigured) {
			t.Fatalf("expected ErrNotConfigured for empty secret, got %v", err)
		}
	})
}

func TestStripeTimestampTolerance(t *testing.T) {
	secret := []byte("whsec_stripe_tolerance_test")
	rawBody := []byte(`{"id":"evt_tol","amount":1000}`)
	now := time.Unix(1750000000, 0).UTC()
	tol := 300 * time.Second

	makeStripeHeader := func(ts int64, extraBadV1 bool) map[string][]string {
		tsStr := strconv.FormatInt(ts, 10)
		good := goldenHex(string(secret), tsStr+"."+string(rawBody))
		if extraBadV1 {
			bad := goldenHex("wrong_secret", tsStr+"."+string(rawBody))
			return map[string][]string{
				htmac.HeaderStripe: {fmt.Sprintf("t=%s,v1=%s,v1=%s", tsStr, bad, good)},
			}
		}
		return map[string][]string{
			htmac.HeaderStripe: {fmt.Sprintf("t=%s,v1=%s", tsStr, good)},
		}
	}

	cases := []struct {
		name string
		ts   int64
		opts htmac.VerifyOptions
		want bool
	}{
		{
			name: "exact_now",
			ts:   now.Unix(),
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: tol},
			want: true,
		},
		{
			name: "past_299s_accepted",
			ts:   now.Unix() - 299,
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: tol},
			want: true,
		},
		{
			name: "past_300s_boundary_accepted",
			ts:   now.Unix() - 300,
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: tol},
			want: true,
		},
		{
			name: "future_299s_accepted",
			ts:   now.Unix() + 299,
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: tol},
			want: true,
		},
		{
			name: "future_300s_boundary_accepted",
			ts:   now.Unix() + 300,
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: tol},
			want: true,
		},
		{
			name: "past_301s_rejected",
			ts:   now.Unix() - 301,
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: tol},
			want: false,
		},
		{
			name: "future_301s_rejected",
			ts:   now.Unix() + 301,
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: tol},
			want: false,
		},
		{
			name: "extreme_far_future_12000000000_rejected",
			ts:   12000000000,
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: tol},
			want: false,
		},
		{
			name: "extreme_max_int64_rejected",
			ts:   math.MaxInt64,
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: tol},
			want: false,
		},
		{
			name: "zero_tolerance_allows_old_timestamp",
			ts:   1600000000,
			opts: htmac.VerifyOptions{Now: now, StripeTolerance: 0},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := makeStripeHeader(tc.ts, false)
			got, err := htmac.VerifyWithOptions(htmac.ProviderStripe, "", secret, headers, rawBody, tc.opts)
			if err != nil {
				t.Fatalf("VerifyWithOptions error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("ts=%d opts=%+v: got %v, want %v", tc.ts, tc.opts, got, tc.want)
			}
		})
	}

	t.Run("multiple_v1_values_respect_tolerance", func(t *testing.T) {
		okHeaders := makeStripeHeader(now.Unix()-100, true)
		if ok, err := htmac.VerifyWithOptions(htmac.ProviderStripe, "", secret, okHeaders, rawBody, htmac.VerifyOptions{Now: now, StripeTolerance: tol}); err != nil || !ok {
			t.Fatalf("expected multi-v1 within tolerance to pass, got ok=%v err=%v", ok, err)
		}
		staleHeaders := makeStripeHeader(now.Unix()-301, true)
		if ok, err := htmac.VerifyWithOptions(htmac.ProviderStripe, "", secret, staleHeaders, rawBody, htmac.VerifyOptions{Now: now, StripeTolerance: tol}); err != nil || ok {
			t.Fatalf("expected multi-v1 outside tolerance to fail, got ok=%v err=%v", ok, err)
		}
	})

	t.Run("invalid_timestamps_rejected_with_tolerance", func(t *testing.T) {
		for _, badHeader := range []string{
			"t=notanumber,v1=deadbeef",
			"t=0,v1=deadbeef",
			"t=-10,v1=deadbeef",
			"v1=deadbeef",
		} {
			hdrs := map[string][]string{htmac.HeaderStripe: {badHeader}}
			if ok, err := htmac.VerifyWithOptions(htmac.ProviderStripe, "", secret, hdrs, rawBody, htmac.VerifyOptions{Now: now, StripeTolerance: tol}); err != nil || ok {
				t.Fatalf("bad header %q: got ok=%v err=%v, want false/nil", badHeader, ok, err)
			}
		}
	})

	t.Run("default_now_uses_current_utc_clock", func(t *testing.T) {
		freshHdrs := makeStripeHeader(time.Now().UTC().Unix(), false)
		if ok, err := htmac.VerifyWithOptions(htmac.ProviderStripe, "", secret, freshHdrs, rawBody, htmac.VerifyOptions{StripeTolerance: tol}); err != nil || !ok {
			t.Fatalf("expected fresh sig with zero opts.Now to verify, got ok=%v err=%v", ok, err)
		}
		oldHdrs := makeStripeHeader(time.Now().UTC().Add(-10*time.Minute).Unix(), false)
		if ok, err := htmac.VerifyWithOptions(htmac.ProviderStripe, "", secret, oldHdrs, rawBody, htmac.VerifyOptions{StripeTolerance: tol}); err != nil || ok {
			t.Fatalf("expected 10m-old sig with zero opts.Now to fail, got ok=%v err=%v", ok, err)
		}
	})
}
