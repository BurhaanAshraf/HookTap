package ingress

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

func TestSanitizeResponseHeaders(t *testing.T) {
	t.Run("nil_and_empty_input", func(t *testing.T) {
		if got := SanitizeResponseHeaders(nil); got == nil || len(got) != 0 {
			t.Fatalf("expected empty non-nil http.Header for nil input, got %#v", got)
		}
		if got := SanitizeResponseHeaders(map[string][]string{}); got == nil || len(got) != 0 {
			t.Fatalf("expected empty non-nil http.Header for empty input, got %#v", got)
		}
	})

	t.Run("drops_all_denied_headers_prefixes_and_hop_by_hop_case_insensitively", func(t *testing.T) {
		src := map[string][]string{
			// Exact denied headers in mixed case
			"SeT-CoOkIe":                          {"ht_session=evil; Path=/"},
			"set-cookie2":                         {"legacy=evil"},
			"CONTENT-SECURITY-POLICY":             {"default-src * 'unsafe-inline'"},
			"content-security-policy-report-only": {"default-src *"},
			"Strict-Transport-Security":           {"max-age=0"},
			"CLEAR-SITE-DATA":                     {`"cookies"`},
			"Public-Key-Pins":                     {"pin-sha256=\"abc\""},
			"public-key-pins-report-only":         {"pin-sha256=\"def\""},
			"ReFrEsH":                             {"0; url=https://evil.example"},
			"alt-svc":                             {`h3=":443"`},
			"x-frame-options":                     {"ALLOWALL"},
			"Permissions-Policy":                  {"geolocation=*"},
			"Content-Length":                      {"9999"},

			// Access-Control-* and Cross-Origin-* prefixes
			"Access-Control-Allow-Origin":      {"https://app.example.com"},
			"access-control-allow-credentials": {"true"},
			"ACCESS-CONTROL-EXPOSE-HEADERS":    {"X-Secret"},
			"Access-Control-Allow-Methods":     {"GET, POST"},
			"Access-Control-Allow-Headers":     {"Authorization"},
			"Access-Control-Max-Age":           {"86400"},
			"Cross-Origin-Opener-Policy":       {"unsafe-none"},
			"cross-origin-embedder-policy":     {"unsafe-none"},
			"CROSS-ORIGIN-RESOURCE-POLICY":     {"cross-origin"},

			// RFC 9110 hop-by-hop and Connection-nominated headers
			"connection":          {"keep-alive, X-Hop-One , x-hop-two"},
			"CONNECTION":          {"X-Hop-Three"},
			"Keep-Alive":          {"timeout=5"},
			"Proxy-Authenticate":  {"Basic"},
			"Proxy-Authorization": {"Basic secret"},
			"TE":                  {"trailers"},
			"Trailer":             {"X-Checksum"},
			"Transfer-Encoding":   {"chunked"},
			"Upgrade":             {"websocket"},
			"X-Hop-One":           {"drop1"},
			"X-HOP-TWO":           {"drop2"},
			"x-hop-three":         {"drop3"},

			// Preserved benign headers (including multi-value)
			"Location":         {"https://example.com/callback"},
			"Content-Type":     {"application/json; charset=utf-8"},
			"Content-Encoding": {"gzip"},
			"Cache-Control":    {"private, max-age=30"},
			"X-Custom-Multi":   {"v1", "v2"},
			"x-custom-multi":   {"v3"},
			"X-Request-Id":     {"req-123"},
		}

		got := SanitizeResponseHeaders(src)

		mustDrop := []string{
			"Set-Cookie",
			"Set-Cookie2",
			"Content-Security-Policy",
			"Content-Security-Policy-Report-Only",
			"Strict-Transport-Security",
			"Clear-Site-Data",
			"Public-Key-Pins",
			"Public-Key-Pins-Report-Only",
			"Refresh",
			"Alt-Svc",
			"X-Frame-Options",
			"Permissions-Policy",
			"Content-Length",
			"Access-Control-Allow-Origin",
			"Access-Control-Allow-Credentials",
			"Access-Control-Expose-Headers",
			"Access-Control-Allow-Methods",
			"Access-Control-Allow-Headers",
			"Access-Control-Max-Age",
			"Cross-Origin-Opener-Policy",
			"Cross-Origin-Embedder-Policy",
			"Cross-Origin-Resource-Policy",
			"Connection",
			"Keep-Alive",
			"Proxy-Authenticate",
			"Proxy-Authorization",
			"Te",
			"Trailer",
			"Transfer-Encoding",
			"Upgrade",
			"X-Hop-One",
			"X-Hop-Two",
			"X-Hop-Three",
		}
		for _, h := range mustDrop {
			if vals := got.Values(h); len(vals) > 0 {
				t.Errorf("expected header %q to be dropped, got %v", h, vals)
			}
		}

		if got.Get("Location") != "https://example.com/callback" {
			t.Errorf("expected Location preserved, got %q", got.Get("Location"))
		}
		if got.Get("Content-Type") != "application/json; charset=utf-8" {
			t.Errorf("expected Content-Type preserved, got %q", got.Get("Content-Type"))
		}
		if got.Get("Content-Encoding") != "gzip" {
			t.Errorf("expected Content-Encoding preserved, got %q", got.Get("Content-Encoding"))
		}
		if got.Get("Cache-Control") != "private, max-age=30" {
			t.Errorf("expected Cache-Control preserved, got %q", got.Get("Cache-Control"))
		}
		if got.Get("X-Request-Id") != "req-123" {
			t.Errorf("expected X-Request-Id preserved, got %q", got.Get("X-Request-Id"))
		}
		wantMulti := []string{"v1", "v2", "v3"}
		gotMulti := got.Values("X-Custom-Multi")
		if len(gotMulti) != len(wantMulti) {
			t.Fatalf("expected %d X-Custom-Multi values, got %v", len(wantMulti), gotMulti)
		}
		seen := make(map[string]bool, len(gotMulti))
		for _, v := range gotMulti {
			seen[v] = true
		}
		for _, w := range wantMulti {
			if !seen[w] {
				t.Errorf("missing expected X-Custom-Multi value %q in %v", w, gotMulti)
			}
		}
	})
}

func assertForcedSafetyHeaders(t *testing.T, hdr http.Header, wantCacheControl string) {
	t.Helper()
	if got := hdr.Get("Content-Security-Policy"); got != ingressSandboxCSP {
		t.Errorf("Content-Security-Policy = %q, want %q", got, ingressSandboxCSP)
	}
	if got := hdr.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want %q", got, "nosniff")
	}
	if got := hdr.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want %q", got, "no-referrer")
	}
	if got := hdr.Get("Cache-Control"); got != wantCacheControl {
		t.Errorf("Cache-Control = %q, want %q", got, wantCacheControl)
	}
}

func TestIngressResponsePassthroughSanitizationAndActiveContentNeutralization(t *testing.T) {
	userID := "usr-sec-1"
	ep := &db.Endpoint{
		ID:                "ep-sec-1",
		UserID:            &userID,
		Slug:              "sec-target",
		Name:              "Security Target",
		IsSandbox:         false,
		OfflineStatusCode: 202,
	}

	activeCases := []struct {
		name        string
		contentType []string
		body        []byte
	}{
		{
			name:        "text_html",
			contentType: []string{"text/html; charset=iso-8859-1"},
			body:        []byte("<html><body><script>alert(document.cookie)</script></body></html>"),
		},
		{
			name:        "mixed_case_html",
			contentType: []string{"TEXT/HTML"},
			body:        []byte("<script>alert(1)</script>"),
		},
		{
			name:        "image_svg_xml",
			contentType: []string{"image/svg+xml"},
			body:        []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`),
		},
		{
			name:        "application_xhtml_xml",
			contentType: []string{"application/xhtml+xml; charset=utf-8"},
			body:        []byte(`<html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>`),
		},
		{
			name:        "text_xml",
			contentType: []string{"text/xml; charset=utf-8"},
			body:        []byte(`<?xml version="1.0"?><Response><Say>hello</Say></Response>`),
		},
		{
			name:        "application_xml",
			contentType: []string{"application/xml"},
			body:        []byte(`<?xml version="1.0"?><Response><Say>twiml</Say></Response>`),
		},
		{
			name:        "malformed_html_params",
			contentType: []string{"text/html; bad="},
			body:        []byte("<script>alert(2)</script>"),
		},
		{
			name:        "multiple_content_types_including_html",
			contentType: []string{"application/json", "text/html"},
			body:        []byte("<script>alert(3)</script>"),
		},
	}

	for _, tc := range activeCases {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemoryStore(ep)
			fwd := &stubForwarder{
				fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
					return &tunnel.ForwardResult{
						StatusCode: http.StatusOK,
						Headers: map[string][]string{
							"Set-Cookie":                   {"ht_session=evil; Path=/"},
							"set-cookie2":                  {"legacy=evil"},
							"Content-Security-Policy":      {"none"},
							"X-Content-Type-Options":       {"allow"},
							"Referrer-Policy":              {"unsafe-url"},
							"Access-Control-Allow-Origin":  {"https://app.example.com"},
							"Cross-Origin-Resource-Policy": {"cross-origin"},
							"Clear-Site-Data":              {`"cookies"`},
							"Strict-Transport-Security":    {"max-age=0"},
							"Location":                     {"https://example.com/next"},
							"X-Custom-Echo":                {"kept"},
							"Content-Type":                 tc.contentType,
						},
						Body:          tc.body,
						AttemptStatus: "success",
					}, nil
				},
			}
			h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2<<20, 7).WithTunnelForwarder(fwd, store)
			router := setupRouter(h, "")

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/in/sec-target", bytes.NewReader([]byte(`{"x":1}`))))

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", rec.Code)
			}
			if vals := rec.Header().Values("Set-Cookie"); len(vals) != 0 {
				t.Fatalf("Set-Cookie leaked on passthrough response: %v", vals)
			}
			if vals := rec.Header().Values("Set-Cookie2"); len(vals) != 0 {
				t.Fatalf("Set-Cookie2 leaked on passthrough response: %v", vals)
			}
			if rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("Access-Control-Allow-Origin leaked: %q", rec.Header().Get("Access-Control-Allow-Origin"))
			}
			if rec.Header().Get("Cross-Origin-Resource-Policy") != "" {
				t.Fatalf("Cross-Origin-Resource-Policy leaked: %q", rec.Header().Get("Cross-Origin-Resource-Policy"))
			}
			if rec.Header().Get("Clear-Site-Data") != "" {
				t.Fatalf("Clear-Site-Data leaked")
			}
			if rec.Header().Get("Strict-Transport-Security") != "" {
				t.Fatalf("Strict-Transport-Security leaked")
			}

			assertForcedSafetyHeaders(t, rec.Header(), "no-store")

			if !reflect.DeepEqual(rec.Header().Values("Content-Type"), []string{"text/plain; charset=utf-8"}) {
				t.Fatalf("Content-Type = %v, want [text/plain; charset=utf-8]", rec.Header().Values("Content-Type"))
			}
			if !bytes.Equal(rec.Body.Bytes(), tc.body) {
				t.Fatalf("raw response body mutated: got %q, want %q", rec.Body.Bytes(), tc.body)
			}
			if rec.Header().Get("Location") != "https://example.com/next" {
				t.Errorf("expected Location preserved, got %q", rec.Header().Get("Location"))
			}
			if rec.Header().Get("X-Custom-Echo") != "kept" {
				t.Errorf("expected X-Custom-Echo preserved, got %q", rec.Header().Get("X-Custom-Echo"))
			}
		})
	}

	t.Run("application_json_and_upstream_cache_control_pass_through", func(t *testing.T) {
		store := newMemoryStore(ep)
		jsonBody := []byte(`{"ok":true,"raw":"<b>not-html</b>"}`)
		fwd := &stubForwarder{
			fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				return &tunnel.ForwardResult{
					StatusCode: http.StatusOK,
					Headers: map[string][]string{
						"Content-Type":  {"application/json; charset=utf-8"},
						"Cache-Control": {"public, max-age=60"},
					},
					Body:          jsonBody,
					AttemptStatus: "success",
				}, nil
			},
		}
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2<<20, 7).WithTunnelForwarder(fwd, store)
		router := setupRouter(h, "")

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/in/sec-target", bytes.NewReader([]byte(`{}`))))

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Fatalf("expected application/json Content-Type unchanged, got %q", got)
		}
		assertForcedSafetyHeaders(t, rec.Header(), "public, max-age=60")
		if !bytes.Equal(rec.Body.Bytes(), jsonBody) {
			t.Fatalf("JSON body mutated: got %q, want %q", rec.Body.Bytes(), jsonBody)
		}
	})

	t.Run("sandbox_captured_and_offline_buffered_responses_have_forced_safety_headers", func(t *testing.T) {
		exp := time.Now().UTC().Add(24 * time.Hour)
		sb := &db.Endpoint{ID: "ep-sb-safe", Slug: "sb-safe", IsSandbox: true, ExpiresAt: &exp}
		store := newMemoryStore(sb, ep)
		buf := newStubBuffer()
		offlineFwd := &stubForwarder{
			fn: func(_ context.Context, _ string, _ tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
				return nil, tunnel.ErrTunnelOffline
			},
		}
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2<<20, 7).
			WithTunnelForwarder(offlineFwd, store).
			WithOfflineBuffer(buf)
		router := setupRouter(h, "")

		sbRec := httptest.NewRecorder()
		router.ServeHTTP(sbRec, httptest.NewRequest(http.MethodPost, "/in/sb-safe", bytes.NewReader([]byte(`{}`))))
		if sbRec.Code != http.StatusOK {
			t.Fatalf("sandbox expected 200, got %d", sbRec.Code)
		}
		assertForcedSafetyHeaders(t, sbRec.Header(), "no-store")

		bufRec := httptest.NewRecorder()
		router.ServeHTTP(bufRec, httptest.NewRequest(http.MethodPost, "/in/sec-target", bytes.NewReader([]byte(`{}`))))
		if bufRec.Code != http.StatusAccepted || bufRec.Header().Get("X-HookTap-Status") != "buffered" {
			t.Fatalf("buffered expected 202, got %d headers=%v", bufRec.Code, bufRec.Header())
		}
		assertForcedSafetyHeaders(t, bufRec.Header(), "no-store")
	})
}

func TestIngressHostGuard(t *testing.T) {
	exp := time.Now().UTC().Add(24 * time.Hour)
	ep := &db.Endpoint{
		ID:        "ep-host-1",
		Slug:      "host-test",
		Name:      "Host Test",
		IsSandbox: true,
		ExpiresAt: &exp,
	}

	t.Run("rejects_mismatched_host_and_allows_exact_match_case_insensitively", func(t *testing.T) {
		store := newMemoryStore(ep)
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2<<20, 7).
			WithIngressHostGuard("in.hooktap.example.com", "")
		router := setupRouter(h, "")

		deniedHosts := []string{
			"hooktap.example.com",
			"hooktap.example.com:443",
			"hooktap.example.com.",
			"evil.in.hooktap.example.com",
			"in.hooktap.example.com.evil.com",
			".",
			"",
		}
		for _, host := range deniedHosts {
			req := httptest.NewRequest(http.MethodPost, "/in/host-test", bytes.NewReader([]byte(`{}`)))
			req.Host = host
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("host %q: expected 404, got %d (%s)", host, rec.Code, rec.Body.String())
			}
			assertForcedSafetyHeaders(t, rec.Header(), "no-store")
		}
		if len(store.events) != 0 {
			t.Fatalf("expected 0 stored events for rejected hosts, got %d", len(store.events))
		}

		allowedHosts := []string{
			"in.hooktap.example.com",
			"IN.HOOKTAP.EXAMPLE.COM",
			"in.hooktap.example.com:443",
			"IN.HookTap.Example.COM:8080",
			"in.hooktap.example.com.",
			"in.hooktap.example.com.:443",
			"IN.HOOKTAP.EXAMPLE.COM.:443",
		}
		for _, host := range allowedHosts {
			req := httptest.NewRequest(http.MethodPost, "/in/host-test", bytes.NewReader([]byte(`{}`)))
			req.Host = host
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("host %q: expected 200, got %d (%s)", host, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("allows_configured_wildcard_ingress_domain_alongside_public_domain", func(t *testing.T) {
		store := newMemoryStore(ep)
		h := NewHandler(store, newMemoryLimiter(), &memoryPublisher{}, 2<<20, 7).
			WithIngressHostGuard("in.hooktap.example.com", "hooks.example.com")
		router := setupRouter(h, "hooks.example.com")

		// Single-label wildcard subdomain allowed (with port and/or FQDN trailing dot)
		for _, wcHost := range []string{
			"host-test.hooks.example.com:443",
			"host-test.hooks.example.com.",
			"host-test.hooks.example.com.:443",
		} {
			req := httptest.NewRequest(http.MethodPost, "http://host-test.hooks.example.com/cb", bytes.NewReader([]byte(`{}`)))
			req.Host = wcHost
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("wildcard host %q: expected 200, got %d (%s)", wcHost, rec.Code, rec.Body.String())
			}
		}

		// Multi-label subdomain on /in/* rejected
		badReq := httptest.NewRequest(http.MethodPost, "/in/host-test", bytes.NewReader([]byte(`{}`)))
		badReq.Host = "a.b.hooks.example.com"
		badRec := httptest.NewRecorder()
		router.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for multi-label wildcard host, got %d", badRec.Code)
		}

		// App origin host still rejected
		appReq := httptest.NewRequest(http.MethodPost, "/in/host-test", bytes.NewReader([]byte(`{}`)))
		appReq.Host = "app.example.com"
		appRec := httptest.NewRecorder()
		router.ServeHTTP(appRec, appReq)
		if appRec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for app origin host, got %d", appRec.Code)
		}
	})
}
