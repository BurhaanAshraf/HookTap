package forwarder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultTimeout      = 25 * time.Second
	DefaultMaxBodyBytes = 2 * 1024 * 1024 // 2 MiB
	defaultDialTimeout  = 5 * time.Second
)

// hopByHopHeaders lists RFC 9110 §7.6.1 hop-by-hop headers stripped on both request and response paths.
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

// Request represents an inbound tunneled HTTP request to forward to localhost.
type Request struct {
	Method      string
	Subpath     string
	QueryString string
	Headers     map[string][]string
	RawBody     []byte
}

// Result contains the exact raw HTTP response returned by the local target.
type Result struct {
	StatusCode int
	Headers    map[string][]string
	RawBody    []byte
	DurationMS int
	Error      string
}

// Forwarder delivers raw HTTP webhook requests to a local development server.
type Forwarder struct {
	target       *url.URL
	client       *http.Client
	maxBodyBytes int64
}

// ParseTarget accepts either a TCP port number ("3000") or an explicit http(s) URL ("http://localhost:4000/hook").
func ParseTarget(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("target port or URL is required")
	}

	if isAllDigits(trimmed) {
		port, err := strconv.Atoi(trimmed)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q (must be 1..65535)", trimmed)
		}
		return url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", trimmed, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("target URL scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("target URL %q is missing host", trimmed)
	}
	return u, nil
}

// New creates a Forwarder configured to preserve exact raw request/response bytes and headers.
func New(target *url.URL, timeout time.Duration, maxBodyBytes int64) *Forwarder {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultMaxBodyBytes
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   defaultDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true, // Preserve exact raw response bytes & Content-Encoding/Content-Length headers
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Do not follow redirects; pass exact redirect status & Location back to the webhook sender.
			return http.ErrUseLastResponse
		},
	}

	targetCopy := *target
	return &Forwarder{
		target:       &targetCopy,
		client:       client,
		maxBodyBytes: maxBodyBytes,
	}
}

// TargetURL returns the normalized base URL of the local forward target.
func (f *Forwarder) TargetURL() string {
	return f.target.String()
}

// Close releases idle connections held by the underlying HTTP transport.
func (f *Forwarder) Close() {
	if tr, ok := f.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

// Forward dispatches req to the configured local target and returns the exact raw response.
func (f *Forwarder) Forward(ctx context.Context, req Request) Result {
	start := time.Now()

	destURL := f.buildDestinationURL(req.Subpath, req.QueryString)
	method := req.Method
	if method == "" {
		method = http.MethodPost
	}

	var bodyReader io.Reader
	if len(req.RawBody) > 0 {
		bodyReader = bytes.NewReader(req.RawBody)
	}

	httpReq, err := http.NewRequestWithContext(ctx, method, destURL, bodyReader)
	if err != nil {
		return Result{
			DurationMS: elapsedMS(start),
			Error:      fmt.Sprintf("build local request: %v", err),
		}
	}
	if len(req.RawBody) > 0 {
		httpReq.ContentLength = int64(len(req.RawBody))
	}

	sanitizedReqHeaders := StripHopByHopHeaders(req.Headers, true)
	for k, vals := range sanitizedReqHeaders {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			httpReq.Header.Add(k, v)
		}
	}

	resp, err := f.client.Do(httpReq)
	if err != nil {
		return Result{
			DurationMS: elapsedMS(start),
			Error:      fmt.Sprintf("local target request failed: %v", err),
		}
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, f.maxBodyBytes+1)
	rawRespBody, err := io.ReadAll(limited)
	if err != nil {
		return Result{
			DurationMS: elapsedMS(start),
			Error:      fmt.Sprintf("read local response body: %v", err),
		}
	}
	if int64(len(rawRespBody)) > f.maxBodyBytes {
		return Result{
			DurationMS: elapsedMS(start),
			Error:      fmt.Sprintf("local response body exceeds max limit (%d bytes)", f.maxBodyBytes),
		}
	}

	cleanRespHeaders := StripHopByHopHeaders(resp.Header, false)

	return Result{
		StatusCode: resp.StatusCode,
		Headers:    cleanRespHeaders,
		RawBody:    rawRespBody,
		DurationMS: elapsedMS(start),
	}
}

func (f *Forwarder) buildDestinationURL(subpath, queryString string) string {
	u := *f.target
	basePath := strings.TrimRight(u.Path, "/")
	sub := subpath
	if sub != "" && !strings.HasPrefix(sub, "/") {
		sub = "/" + sub
	}
	combinedPath := basePath + sub
	if combinedPath == "" {
		combinedPath = "/"
	}
	u.Path = combinedPath
	u.RawPath = ""

	switch {
	case u.RawQuery != "" && queryString != "":
		u.RawQuery = u.RawQuery + "&" + queryString
	case queryString != "":
		u.RawQuery = queryString
	}
	return u.String()
}

// StripHopByHopHeaders returns a copy of src without RFC 9110 hop-by-hop headers
// or any additional headers nominated in the Connection header. When stripHost is true,
// Host is also removed so http.Client uses the local target host.
func StripHopByHopHeaders(src map[string][]string, stripHost bool) map[string][]string {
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
		if stripHost && lower == "host" {
			continue
		}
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

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func elapsedMS(start time.Time) int {
	ms := int(time.Since(start).Milliseconds())
	if ms < 0 {
		return 0
	}
	return ms
}
