package redaction

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestRedactJSONRecursionBombBounded reproduces C1: chained "$.." recursive-descent rules
// against nested JSON must be rejected by ValidatePaths and bounded in RedactJSON so they
// never hang or exhaust CPU.
func TestRedactJSONRecursionBombBounded(t *testing.T) {
	// 10 chained recursive-descent wildcards on a 40-level nested payload:
	// without a traversal step budget and recursive-segment cap, C(40, 10) ~= 8.48e8 calls.
	bombPath := "$" + strings.Repeat("..*", 10)
	if err := ValidatePaths([]string{bombPath}); err == nil {
		t.Fatalf("expected ValidatePaths to reject recursive-descent bomb %q, got nil", bombPath)
	}

	// Build a 40-level nested JSON payload (~250 bytes).
	var b strings.Builder
	for i := 0; i < 40; i++ {
		b.WriteString(`{"a":`)
	}
	b.WriteString(`1`)
	for i := 0; i < 40; i++ {
		b.WriteString(`}`)
	}
	payload := []byte(b.String())

	// Even if a bomb path somehow reaches RedactJSON directly, it must finish promptly.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = RedactJSON("application/json", payload, []string{bombPath})
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("RedactJSON hung > 500ms on recursive-descent bomb %q", bombPath)
	}

	// Also verify overly long / excessive-segment paths are rejected by ValidatePaths.
	tooManySegs := "$" + strings.Repeat(".a", 40)
	if err := ValidatePaths([]string{tooManySegs}); err == nil {
		t.Fatalf("expected ValidatePaths to reject path with > max segments")
	}
	tooLongPath := "$['" + strings.Repeat("x", 300) + "']"
	if err := ValidatePaths([]string{tooLongPath}); err == nil {
		t.Fatalf("expected ValidatePaths to reject overly long path")
	}

	// Valid bounded recursive path (<= 3 recursive segments) must still work cleanly.
	if err := ValidatePaths([]string{"$..card.number", "$..users[*].ssn"}); err != nil {
		t.Fatalf("expected valid recursive paths to pass, got %v", err)
	}
}

func FuzzValidatePathsAndRedactJSON(f *testing.F) {
	f.Add("$.card.number", []byte(`{"card":{"number":"4111"},"id":9007199254740993,"html":"<b>&</b>"}`))
	f.Add("$..password", []byte(`{"a":{"b":{"password":"secret","n":1234567890123456789}}}`))
	f.Add("$..*..*..*..*..*..*", []byte(`{"a":{"a":{"a":{"a":{"a":{"a":{"a":{"a":1}}}}}}}}`))
	f.Add("$['weird.key'][0].x", []byte(`{"weird.key":[{"x":"\u0000\ufffd🚀"}]}`))
	f.Add("$.items[*].token", []byte(`{"items":[{"token":"t1"},{"token":"t2"}]}`))
	f.Add("invalid[unclosed", []byte(`not json at all \x00\xff`))
	f.Add("$..a..b..c..d", []byte(strings.Repeat(`{"a":`, 70)+`1`+strings.Repeat(`}`, 70)))

	f.Fuzz(func(t *testing.T, path string, body []byte) {
		// Cap fuzz payload size to realistic ingress size so we test logic rather than OOM.
		if len(body) > 64*1024 || len(path) > 1024 {
			return
		}

		// ValidatePaths must never panic on arbitrary input.
		_ = ValidatePaths([]string{path})

		// RedactJSON must never panic or hang on arbitrary input.
		start := time.Now()
		out, redacted := RedactJSON("application/json; charset=utf-8", body, []string{path})
		if time.Since(start) > 2*time.Second {
			t.Fatalf("RedactJSON took too long (%v) for path=%q", time.Since(start), path)
		}

		if !redacted {
			if !bytes.Equal(out, body) {
				t.Fatalf("expected byte-for-byte original body when redacted=false")
			}
			return
		}

		// When redacted=true, output must be valid JSON and contain the redaction marker.
		if !json.Valid(out) {
			t.Fatalf("redacted output is not valid JSON: %q", string(out))
		}
		if !bytes.Contains(out, []byte(RedactedValue)) {
			t.Fatalf("redacted=true but output does not contain %q", RedactedValue)
		}
	})
}
