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

// StripHopByHopHeaders returns a copy of src without RFC 9110 hop-by-hop headers
// or any additional headers nominated in the Connection header.
func StripHopByHopHeaders(src http.Header) map[string][]string {
	dynamicHop := make(map[string]struct{})
	for k, vals := range src {
		if !strings.EqualFold(k, "Connection") {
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
