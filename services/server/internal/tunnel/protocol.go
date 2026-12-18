package tunnel

import (
	"encoding/base64"
	"strings"

	"github.com/coder/websocket"
)

const (
	FrameTypeHTTPRequest  = "http_request"
	FrameTypeHTTPResponse = "http_response"

	// SPEC §6 custom WebSocket close codes.
	CloseCodeSuperseded       websocket.StatusCode = 4001
	CloseCodeInvalidToken     websocket.StatusCode = 4002
	CloseCodeEndpointNotOwned websocket.StatusCode = 4003

	DefaultMaxBodyBytes       int64 = 2 * 1024 * 1024 // 2 MiB
	wireEnvelopeOverheadBytes int64 = 128 * 1024      // 128 KiB for JSON envelope + headers
)

// RequestFrame is the JSON envelope sent from Server -> CLI over WebSocket.
type RequestFrame struct {
	Type        string              `json:"type"`
	RequestID   string              `json:"request_id"`
	EventID     string              `json:"event_id"`
	TriggerType string              `json:"trigger_type"`
	Method      string              `json:"method"`
	Subpath     string              `json:"subpath"`
	QueryString string              `json:"query_string"`
	Headers     map[string][]string `json:"headers"`
	BodyB64     string              `json:"body_b64"`
}

// ResponseFrame is the JSON envelope sent from CLI -> Server over WebSocket.
type ResponseFrame struct {
	Type       string              `json:"type"`
	RequestID  string              `json:"request_id"`
	StatusCode int                 `json:"status_code"`
	Headers    map[string][]string `json:"headers"`
	BodyB64    string              `json:"body_b64"`
	DurationMS int                 `json:"duration_ms"`
	Error      string              `json:"error"`
}

// MaxWireFrameBytes returns the maximum allowed WebSocket message size for a given raw body limit,
// accounting for base64 expansion (4/3x) plus JSON envelope and HTTP headers overhead.
func MaxWireFrameBytes(maxBodyBytes int64) int64 {
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}
	return int64(base64.StdEncoding.EncodedLen(int(maxBodyBytes))) + wireEnvelopeOverheadBytes
}

// hopByHopHeaders lists RFC 9110 §7.6.1 hop-by-hop headers that must not be forwarded.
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

// StripHopByHopHeaders returns a copy of src with RFC 9110 hop-by-hop headers
// and any additional headers nominated in the Connection header removed.
func StripHopByHopHeaders(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return map[string][]string{}
	}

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
