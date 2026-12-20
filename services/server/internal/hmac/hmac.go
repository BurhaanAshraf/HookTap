package hmac

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	ProviderNone     = "none"
	ProviderGitHub   = "github"
	ProviderStripe   = "stripe"
	ProviderRazorpay = "razorpay"
	ProviderGeneric  = "generic"

	HeaderGitHub   = "X-Hub-Signature-256"
	HeaderStripe   = "Stripe-Signature"
	HeaderRazorpay = "X-Razorpay-Signature"
)

var (
	ErrUnsupportedProvider = errors.New("hmac: unsupported provider")
	ErrNotConfigured       = errors.New("hmac: provider is none or secret is empty")
	ErrMissingHeaderName   = errors.New("hmac: generic provider requires hmac_header_name")
)

// VerifyOptions configures optional verification checks such as Stripe timestamp tolerance.
type VerifyOptions struct {
	Now             time.Time
	StripeTolerance time.Duration
}

// Verify checks the cryptographic HMAC-SHA256 signature in headers against exact rawBody bytes
// in constant time. Never mutates headers or re-encodes rawBody.
// Uses zero StripeTimestampTolerance so older stored/replayed events continue verifying.
// Returns (false, ErrNotConfigured) if provider == "none" or secret is empty, or
// (false, ErrMissingHeaderName) if provider == "generic" with an empty headerName.
func Verify(provider, headerName string, secret []byte, headers map[string][]string, rawBody []byte) (bool, error) {
	return VerifyWithOptions(provider, headerName, secret, headers, rawBody, VerifyOptions{})
}

// VerifyWithOptions checks the cryptographic HMAC-SHA256 signature in headers against exact rawBody bytes
// in constant time with configurable verification options (e.g., Stripe timestamp tolerance on live ingress).
func VerifyWithOptions(provider, headerName string, secret []byte, headers map[string][]string, rawBody []byte, opts VerifyOptions) (bool, error) {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" || p == ProviderNone || len(secret) == 0 {
		return false, ErrNotConfigured
	}

	switch p {
	case ProviderGitHub:
		sig := firstHeaderValue(headers, HeaderGitHub)
		return verifyPrefixedSHA256(secret, rawBody, sig, "sha256="), nil

	case ProviderStripe:
		sig := firstHeaderValue(headers, HeaderStripe)
		return verifyStripeSignature(secret, rawBody, sig, opts), nil

	case ProviderRazorpay:
		sig := firstHeaderValue(headers, HeaderRazorpay)
		return verifyRawHexSHA256(secret, rawBody, sig), nil

	case ProviderGeneric:
		hdr := strings.TrimSpace(headerName)
		if hdr == "" {
			return false, ErrMissingHeaderName
		}
		sig := firstHeaderValue(headers, hdr)
		return verifyPrefixedSHA256(secret, rawBody, sig, "sha256="), nil

	default:
		return false, fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
	}
}

// Sign computes a fresh HMAC-SHA256 signature over exact rawBody bytes and writes the canonical
// signature header into a cloned copy of headers (removing any prior case-insensitive duplicates).
// For Stripe, now is used as the Unix timestamp (defaults to time.Now().UTC() if zero).
func Sign(provider, headerName string, secret []byte, headers map[string][]string, rawBody []byte, now time.Time) (map[string][]string, string, string, error) {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" || p == ProviderNone || len(secret) == 0 {
		return nil, "", "", ErrNotConfigured
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var targetHeader, value string
	switch p {
	case ProviderGitHub:
		targetHeader = HeaderGitHub
		value = "sha256=" + hex.EncodeToString(computeHMACSHA256(secret, rawBody))

	case ProviderStripe:
		targetHeader = HeaderStripe
		ts := strconv.FormatInt(now.UTC().Unix(), 10)
		mac := computeStripeMAC(secret, ts, rawBody)
		value = fmt.Sprintf("t=%s,v1=%s", ts, hex.EncodeToString(mac))

	case ProviderRazorpay:
		targetHeader = HeaderRazorpay
		value = hex.EncodeToString(computeHMACSHA256(secret, rawBody))

	case ProviderGeneric:
		hdr := strings.TrimSpace(headerName)
		if hdr == "" {
			return nil, "", "", ErrMissingHeaderName
		}
		targetHeader = hdr
		value = "sha256=" + hex.EncodeToString(computeHMACSHA256(secret, rawBody))

	default:
		return nil, "", "", fmt.Errorf("%w: %q", ErrUnsupportedProvider, provider)
	}

	out := cloneHeadersWithout(headers, targetHeader)
	out[targetHeader] = []string{value}
	return out, targetHeader, value, nil
}

func computeHMACSHA256(secret, payload []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

func computeStripeMAC(secret []byte, timestamp string, rawBody []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(rawBody)
	return mac.Sum(nil)
}

func verifyPrefixedSHA256(secret, rawBody []byte, headerVal, prefix string) bool {
	trimmed := strings.TrimSpace(headerVal)
	if len(trimmed) <= len(prefix) || !strings.EqualFold(trimmed[:len(prefix)], prefix) {
		return false
	}
	return verifyRawHexSHA256(secret, rawBody, trimmed[len(prefix):])
}

func verifyRawHexSHA256(secret, rawBody []byte, hexSig string) bool {
	sigBytes, err := hex.DecodeString(strings.TrimSpace(hexSig))
	if err != nil || len(sigBytes) != sha256.Size {
		return false
	}
	expected := computeHMACSHA256(secret, rawBody)
	return hmac.Equal(sigBytes, expected)
}

func verifyStripeSignature(secret, rawBody []byte, headerVal string, opts VerifyOptions) bool {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "" {
		return false
	}

	var timestamp string
	var v1Sigs []string

	for _, part := range strings.Split(trimmed, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			timestamp = v
		case "v1":
			if v != "" {
				v1Sigs = append(v1Sigs, v)
			}
		}
	}

	// Require a valid positive base-10 numeric timestamp and at least one v1 signature.
	if timestamp == "" || len(v1Sigs) == 0 {
		return false
	}
	tsVal, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || tsVal <= 0 {
		return false
	}

	if opts.StripeTolerance > 0 {
		now := opts.Now
		if now.IsZero() {
			now = time.Now().UTC()
		} else {
			now = now.UTC()
		}
		// Overflow-safe Unix-second bounds (avoids time.Sub saturation to math.MinInt64).
		nowSec := now.Unix()
		minAllowed := now.Add(-opts.StripeTolerance).Unix()
		if minAllowed > nowSec {
			minAllowed = math.MinInt64
		}
		maxAllowed := now.Add(opts.StripeTolerance).Unix()
		if maxAllowed < nowSec {
			maxAllowed = math.MaxInt64
		}
		if tsVal < minAllowed || tsVal > maxAllowed {
			return false
		}
	}

	expected := computeStripeMAC(secret, timestamp, rawBody)
	for _, hexSig := range v1Sigs {
		sigBytes, err := hex.DecodeString(hexSig)
		if err != nil || len(sigBytes) != sha256.Size {
			continue
		}
		if hmac.Equal(sigBytes, expected) {
			return true
		}
	}
	return false
}

func firstHeaderValue(headers map[string][]string, name string) string {
	// Check exact-case key first for O(1) deterministic match.
	if vals, ok := headers[name]; ok && len(vals) > 0 {
		return vals[0]
	}
	// Collect case-insensitive matches and sort keys so lookup is always deterministic.
	var matches []string
	for k, vals := range headers {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			matches = append(matches, k)
		}
	}
	if len(matches) == 0 {
		return ""
	}
	slices.Sort(matches)
	return headers[matches[0]][0]
}

func cloneHeadersWithout(headers map[string][]string, dropName string) map[string][]string {
	out := make(map[string][]string, len(headers)+1)
	for k, vals := range headers {
		if strings.EqualFold(k, dropName) {
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}
