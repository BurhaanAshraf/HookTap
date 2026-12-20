package ingress

import (
	"net/http"
	"strings"
)

// hopByHopHeaders lists RFC 9110 hop-by-hop headers that must not be forwarded.
var hopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

// deniedResponseHeaders lists exact response header names (lowercased) that must never
// be passed through from an untrusted tunneled upstream to the public ingress caller.
var deniedResponseHeaders = map[string]struct{}{
	"set-cookie":                          {},
	"set-cookie2":                         {},
	"content-security-policy":             {},
	"content-security-policy-report-only": {},
	"strict-transport-security":           {},
	"clear-site-data":                     {},
	"public-key-pins":                     {},
	"public-key-pins-report-only":         {},
	"refresh":                             {},
	"alt-svc":                             {},
	"x-frame-options":                     {},
	"permissions-policy":                  {},
	"content-length":                      {},
}

// deniedResponseHeaderPrefixes lists response header prefixes (lowercased) dropped
// from tunneled upstream responses to prevent CORS or cross-origin isolation hijacking.
var deniedResponseHeaderPrefixes = []string{
	"access-control-",
	"cross-origin-",
}

// responseHeaderPolicy encapsulates the passthrough header filtering decision so
// switching from a deny-list to an allow-list later requires changing only this type.
type responseHeaderPolicy struct {
	deniedExact    map[string]struct{}
	deniedPrefixes []string
}

var defaultResponseHeaderPolicy = responseHeaderPolicy{
	deniedExact:    deniedResponseHeaders,
	deniedPrefixes: deniedResponseHeaderPrefixes,
}

func (p responseHeaderPolicy) allows(lowerKey string, dynamicHop map[string]struct{}) bool {
	if lowerKey == "" {
		return false
	}
	if _, skip := hopByHopHeaders[lowerKey]; skip {
		return false
	}
	if _, skip := dynamicHop[lowerKey]; skip {
		return false
	}
	if _, skip := p.deniedExact[lowerKey]; skip {
		return false
	}
	for _, prefix := range p.deniedPrefixes {
		if strings.HasPrefix(lowerKey, prefix) {
			return false
		}
	}
	return true
}

func connectionNominatedHeaders(src map[string][]string) map[string]struct{} {
	dynamicHop := make(map[string]struct{})
	for k, vals := range src {
		if !strings.EqualFold(strings.TrimSpace(k), "Connection") {
			continue
		}
		for _, connVal := range vals {
			for _, field := range strings.Split(connVal, ",") {
				if f := strings.ToLower(strings.TrimSpace(field)); f != "" {
					dynamicHop[f] = struct{}{}
				}
			}
		}
	}
	return dynamicHop
}

// StripHopByHopHeaders returns a copy of src without RFC 9110 hop-by-hop headers
// or any additional headers nominated in the Connection header.
func StripHopByHopHeaders(src http.Header) map[string][]string {
	dynamicHop := connectionNominatedHeaders(src)

	out := make(map[string][]string, len(src))
	for k, vals := range src {
		lower := strings.ToLower(k)
		if _, skip := hopByHopHeaders[lower]; skip {
			continue
		}
		if _, skip := dynamicHop[lower]; skip {
			continue
		}
		copied := make([]string, len(vals))
		copy(copied, vals)
		out[k] = copied
	}
	return out
}

// SanitizeResponseHeaders filters tunneled upstream response headers before writing
// them to an external ingress caller. It strips cookie, security-policy, CORS,
// Cross-Origin-*, Content-Length, RFC 9110 hop-by-hop, and Connection-nominated headers,
// while preserving Location, Content-Type, Content-Encoding, and benign custom headers.
func SanitizeResponseHeaders(src map[string][]string) http.Header {
	out := make(http.Header, len(src))
	if len(src) == 0 {
		return out
	}

	dynamicHop := connectionNominatedHeaders(src)
	for k, vals := range src {
		trimmedKey := strings.TrimSpace(k)
		lower := strings.ToLower(trimmedKey)
		if !defaultResponseHeaderPolicy.allows(lower, dynamicHop) {
			continue
		}
		for _, v := range vals {
			out.Add(trimmedKey, v)
		}
	}
	return out
}
