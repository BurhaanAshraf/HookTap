package redaction

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	htmac "github.com/hooktap/hooktap/services/server/internal/hmac"
)

func TestRedactJSONAndHMACOrder(t *testing.T) {
	secret := []byte("whsec_chunk6_redact_secret")
	raw := []byte(`{"id":9007199254740993,"url":"https://example.com/?a=1&b=<tag>","password":"secret","card":{"number":"4242-4242","cvc":"123"},"items":[{"token":"tok_1","keep":"ok"},{"token":"tok_2","keep":"yes"}]}`)

	// Sign the exact original raw bytes as Stripe would.
	signedHeaders, _, _, err := htmac.Sign(htmac.ProviderStripe, "", secret, map[string][]string{
		"Content-Type": {"application/json; charset=utf-8"},
	}, raw, time.Unix(1730000000, 0))
	if err != nil {
		t.Fatalf("sign stripe: %v", err)
	}

	// 1. Verify HMAC BEFORE redaction -> must be true.
	verified, err := htmac.Verify(htmac.ProviderStripe, "", secret, signedHeaders, raw)
	if err != nil || !verified {
		t.Fatalf("expected HMAC verification to pass before redaction, verified=%v err=%v", verified, err)
	}

	// 2. Apply JSONPath redaction.
	redactedBytes, isRedacted := RedactJSON("application/json; charset=utf-8", raw, []string{
		"$.password",
		"$.card.number",
		"$.items[*].token",
	})
	if !isRedacted {
		t.Fatalf("expected isRedacted=true")
	}

	// 3. Verify &, <, > in unredacted fields are NOT HTML-escaped (SetEscapeHTML(false))
	//    and trailing newline from json.Encoder is stripped.
	if bytes.HasSuffix(redactedBytes, []byte("\n")) {
		t.Fatalf("expected no trailing newline in redacted output")
	}
	if !strings.Contains(string(redactedBytes), `"https://example.com/?a=1&b=<tag>"`) {
		t.Fatalf("expected unescaped URL with & and <>, got %s", string(redactedBytes))
	}
	// Verify large 64-bit integer was not rounded via float64.
	if !strings.Contains(string(redactedBytes), `"id":9007199254740993`) {
		t.Fatalf("expected exact 64-bit integer preserved, got %s", string(redactedBytes))
	}

	// 4. Verify redacted fields equal "[REDACTED]" and untouched fields remain intact.
	var parsed map[string]any
	dec := json.NewDecoder(bytes.NewReader(redactedBytes))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("decode redacted JSON: %v", err)
	}
	if parsed["password"] != RedactedValue {
		t.Fatalf("expected password=%q, got %v", RedactedValue, parsed["password"])
	}
	card := parsed["card"].(map[string]any)
	if card["number"] != RedactedValue || card["cvc"] != "123" {
		t.Fatalf("unexpected card object: %#v", card)
	}
	items := parsed["items"].([]any)
	for i, it := range items {
		m := it.(map[string]any)
		if m["token"] != RedactedValue {
			t.Fatalf("item %d token not redacted: %#v", i, m)
		}
	}

	// 5. Original HMAC no longer matches redacted bytes (confirming why UI warns to re-sign).
	postVerified, err := htmac.Verify(htmac.ProviderStripe, "", secret, signedHeaders, redactedBytes)
	if err != nil || postVerified {
		t.Fatalf("expected original HMAC to fail on redacted body, verified=%v err=%v", postVerified, err)
	}
}

func TestRedactJSONBracketIndexAndRecursiveDescent(t *testing.T) {
	raw := []byte(`{"a.b":{"secret":"s1"},"arr":[{"pin":"1111"},{"pin":"2222"}],"nested":{"deep":{"secret":"s2"}}}`)
	out, redacted := RedactJSON("application/vnd.api+json", raw, []string{
		`$['a.b']['secret']`,
		`$.arr[0].pin`,
		`$..secret`,
	})
	if !redacted {
		t.Fatalf("expected redacted=true")
	}

	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if parsed["a.b"].(map[string]any)["secret"] != RedactedValue {
		t.Fatalf("expected bracket-quoted key redacted: %s", string(out))
	}
	arr := parsed["arr"].([]any)
	if arr[0].(map[string]any)["pin"] != RedactedValue || arr[1].(map[string]any)["pin"] != "2222" {
		t.Fatalf("expected only arr[0].pin redacted: %s", string(out))
	}
	nestedSecret := parsed["nested"].(map[string]any)["deep"].(map[string]any)["secret"]
	if nestedSecret != RedactedValue {
		t.Fatalf("expected recursive $..secret redacted: %s", string(out))
	}
}

func TestRedactJSONNoOpWhenUnmatchedOrNonJSON(t *testing.T) {
	raw := []byte(`{  "unchanged":  123  }`)

	out, redacted := RedactJSON("application/json", raw, []string{"$.does.not.exist"})
	if redacted || !bytes.Equal(out, raw) {
		t.Fatalf("expected exact original bytes when no path matches, redacted=%v out=%q", redacted, string(out))
	}

	out, redacted = RedactJSON("text/plain", raw, []string{"$.unchanged"})
	if redacted || !bytes.Equal(out, raw) {
		t.Fatalf("expected non-JSON content type untouched")
	}

	badJSON := []byte(`{"broken":`)
	out, redacted = RedactJSON("application/json", badJSON, []string{"$.broken"})
	if redacted || !bytes.Equal(out, badJSON) {
		t.Fatalf("expected invalid JSON untouched")
	}
}

func TestRedactJSONDepthGuardForRecursiveDescent(t *testing.T) {
	// Build a JSON object nested deeper than MaxRecursionDepth (80 levels).
	var b strings.Builder
	const depth = 80
	for i := 0; i < depth; i++ {
		b.WriteString(`{"n":`)
	}
	b.WriteString(`{"secret":"deep_val"}`)
	for i := 0; i < depth; i++ {
		b.WriteString(`}`)
	}

	// Must not stack overflow or panic; depth beyond MaxRecursionDepth is safely ignored.
	raw := []byte(b.String())
	out, redacted := RedactJSON("application/json", raw, []string{"$..secret"})
	if redacted {
		t.Fatalf("expected secret deeper than MaxRecursionDepth (%d) not to be traversed", MaxRecursionDepth)
	}
	if !bytes.Equal(out, raw) {
		t.Fatalf("expected original bytes returned when depth guard prevents match")
	}
}

func TestValidatePaths(t *testing.T) {
	valid := []string{
		"$.card.number",
		"$.items[0].secret",
		"$.items[*].token",
		`$['a.b']["c"]`,
		"$..password",
		"$.*",
	}
	if err := ValidatePaths(valid); err != nil {
		t.Fatalf("expected valid paths to pass, got %v", err)
	}

	invalid := []string{
		"",
		"$",
		"card.number",
		"$.card.",
		"$..[0]",
		"$.arr[-1]",
		"$.arr[abc]",
		"$.arr[",
		`$['unclosed]`,
	}
	for _, p := range invalid {
		if err := ValidatePaths([]string{p}); err == nil {
			t.Errorf("expected invalid path %q to fail validation", p)
		}
	}

	tooMany := make([]string, MaxRedactPaths+1)
	for i := range tooMany {
		tooMany[i] = "$.a"
	}
	if err := ValidatePaths(tooMany); err == nil {
		t.Fatalf("expected > %d paths to fail validation", MaxRedactPaths)
	}
}
