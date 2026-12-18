package jobs

import (
	"math"
	"strconv"
	"testing"
	"time"
)

// TestVerifyWebhookSignatureExtremeTimestampOverflow reproduces C2:
// Extreme future timestamps (e.g., > now + ~292 years, including math.MaxInt64) caused
// now.Sub(time.Unix(unixTS, 0)) to saturate to math.MinInt64; negating math.MinInt64
// overflows back to math.MinInt64 (< 0), bypassing delta > maxSkew!
func TestVerifyWebhookSignatureExtremeTimestampOverflow(t *testing.T) {
	now := time.Unix(1735000000, 0).UTC()
	secret := "super-secret-webhook-key"
	body := []byte(`{"job_id":"job_overflow"}`)

	extremeTimestamps := []int64{
		12000000000,    // ~year 2350 (> 292 years ahead of 2024; triggers time.Sub saturation!)
		99999999999,    // far future
		math.MaxInt64,  // max int64
		math.MaxInt64 - 1,
		now.Unix() + 301, // just past +5m skew
		now.Unix() - 301, // just past -5m skew
	}

	for _, ts := range extremeTimestamps {
		tsHeader, sigHeader := SignWebhook(secret, ts, body)
		err := VerifyWebhookSignature(secret, tsHeader, sigHeader, body, now, DefaultMaxWebhookSkew)
		if err == nil {
			t.Fatalf("C2 overflow bypass: VerifyWebhookSignature ACCEPTED extreme timestamp %d (%s)", ts, tsHeader)
		}
		if err != ErrTimestampSkew {
			t.Fatalf("expected ErrTimestampSkew for timestamp %d, got %v", ts, err)
		}
	}

	// Non-positive and non-numeric timestamps must return ErrInvalidTimestamp.
	for _, bad := range []string{"", "0", "-1", strconv.FormatInt(math.MinInt64, 10), "+1735000000", "abc", "99999999999999999999999"} {
		err := VerifyWebhookSignature(secret, bad, "sha256="+string(make([]byte, 64)), body, now, DefaultMaxWebhookSkew)
		if err != ErrInvalidTimestamp {
			t.Fatalf("expected ErrInvalidTimestamp for ts=%q, got %v", bad, err)
		}
	}
}

func FuzzVerifyWebhookSignature(f *testing.F) {
	now := time.Unix(1735000000, 0).UTC()
	tsValid, sigValid := SignWebhook("sec", now.Unix(), []byte(`{"ok":true}`))

	f.Add("sec", tsValid, sigValid, []byte(`{"ok":true}`))
	f.Add("", tsValid, sigValid, []byte(`{}`))
	f.Add("sec", "9223372036854775807", sigValid, []byte(`{}`))
	f.Add("sec", "12000000000", sigValid, []byte(`{}`))
	f.Add("sec", "-9223372036854775808", "sha256=zzzz", []byte{0x00, 0xff})
	f.Add("sec", "1735000000", "sha256=deadbeef", []byte{})

	f.Fuzz(func(t *testing.T, secret, tsHeader, sigHeader string, rawBody []byte) {
		if len(rawBody) > 64*1024 {
			return
		}
		err := VerifyWebhookSignature(secret, tsHeader, sigHeader, rawBody, now, DefaultMaxWebhookSkew)
		if err == nil {
			// If accepted, invariants MUST hold: non-empty secret, timestamp within ±5m, valid sig.
			if secret == "" {
				t.Fatalf("accepted webhook with empty secret")
			}
			ts, parseErr := strconv.ParseInt(tsHeader, 10, 64)
			if parseErr == nil {
				diff := ts - now.Unix()
				if diff < -300 || diff > 300 {
					t.Fatalf("accepted timestamp %d outside ±300s of %d", ts, now.Unix())
				}
			}
		}
	})
}
