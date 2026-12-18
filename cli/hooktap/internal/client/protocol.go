package client

import (
	"encoding/base64"

	"github.com/coder/websocket"
)

const (
	FrameTypeHTTPRequest  = "http_request"
	FrameTypeHTTPResponse = "http_response"

	CloseCodeSuperseded       websocket.StatusCode = 4001
	CloseCodeInvalidToken     websocket.StatusCode = 4002
	CloseCodeEndpointNotOwned websocket.StatusCode = 4003

	DefaultMaxBodyBytes       int64 = 2 * 1024 * 1024 // 2 MiB
	wireEnvelopeOverheadBytes int64 = 128 * 1024
)

// RequestFrame is received from the HookTap server over WebSocket.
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

// ResponseFrame is sent back to the HookTap server over WebSocket.
type ResponseFrame struct {
	Type       string              `json:"type"`
	RequestID  string              `json:"request_id"`
	StatusCode int                 `json:"status_code"`
	Headers    map[string][]string `json:"headers"`
	BodyB64    string              `json:"body_b64"`
	DurationMS int                 `json:"duration_ms"`
	Error      string              `json:"error"`
}

// MaxWireFrameBytes computes the WebSocket read limit for a given raw body cap.
func MaxWireFrameBytes(maxBodyBytes int64) int64 {
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}
	return int64(base64.StdEncoding.EncodedLen(int(maxBodyBytes))) + wireEnvelopeOverheadBytes
}
