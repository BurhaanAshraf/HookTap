package forwarder

import (
	"net/url"
	"strings"
	"testing"
)

func FuzzForwarderTargetAndHeaders(f *testing.F) {
	f.Add("3000", "/webhook/stripe", "a=1&b=2", "X-Custom-Hop, Keep-Alive", "X-Custom-Hop", "val")
	f.Add("http://localhost:4000/base?foo=1", "//evil.com/steal", "x=1#frag", "x-secret", "X-Secret", "top")
	f.Add("https://127.0.0.1:8443/api/", "/%2F..%2Fadmin", "raw space\r\n", "Connection, Host", "Host", "evil.com")
	f.Add("0", "", "", "", "Transfer-Encoding", "chunked")
	f.Add("65536", "/path\x00null", "q=\x1b[31m", ",, , X-Drop ,", "x-drop", "1")
	f.Add("javascript:alert(1)", "/", "", "Upgrade", "Upgrade", "websocket")
	f.Add("ftp://localhost:21", "/a", "b=c", "Proxy-Authorization", "Keep-Alive", "timeout=5")

	f.Fuzz(func(t *testing.T, rawTarget, subpath, queryString, connHeader, hdrName, hdrVal string) {
		if len(rawTarget) > 512 || len(subpath) > 1024 || len(queryString) > 1024 {
			return
		}

		// ParseTarget must never panic and only accept ports 1..65535 or http/https URLs with host.
		u, err := ParseTarget(rawTarget)
		if err == nil {
			if u.Scheme != "http" && u.Scheme != "https" {
				t.Fatalf("ParseTarget accepted non-http(s) scheme %q from %q", u.Scheme, rawTarget)
			}
			if u.Host == "" {
				t.Fatalf("ParseTarget accepted empty host from %q", rawTarget)
			}

			fwd := New(u, 0, 0)
			dest := fwd.buildDestinationURL(subpath, queryString)
			// Verify built URL never hijacks scheme/host when parseable.
			if parsed, pErr := url.Parse(dest); pErr == nil {
				if parsed.Host != u.Host {
					t.Fatalf("buildDestinationURL changed host from %q to %q (subpath=%q, query=%q)",
						u.Host, parsed.Host, subpath, queryString)
				}
			}
		}

		// StripHopByHopHeaders must never panic and must strip RFC 9110 hop-by-hop + Connection-nominated + Host.
		src := map[string][]string{
			"Connection":          {connHeader},
			"Keep-Alive":          {"timeout=5"},
			"Proxy-Authenticate":  {"Basic"},
			"Proxy-Authorization": {"Basic xyz"},
			"TE":                  {"trailers"},
			"Trailer":             {"Expires"},
			"Transfer-Encoding":   {"chunked"},
			"Upgrade":             {"h2c"},
			"Host":                {"original.example.com"},
			"X-Safe-Header":       {"ok"},
		}
		if hdrName != "" {
			src[hdrName] = []string{hdrVal}
		}

		clean := StripHopByHopHeaders(src, true)
		for k := range clean {
			lower := strings.ToLower(k)
			if lower == "host" {
				t.Fatalf("StripHopByHopHeaders(stripHost=true) failed to strip Host")
			}
			if _, isHop := hopByHopHeaders[lower]; isHop {
				t.Fatalf("StripHopByHopHeaders failed to strip RFC 9110 hop-by-hop header %q", k)
			}
			for _, tok := range strings.Split(connHeader, ",") {
				if fTok := strings.ToLower(strings.TrimSpace(tok)); fTok != "" && lower == fTok {
					t.Fatalf("StripHopByHopHeaders failed to strip Connection-nominated header %q", k)
				}
			}
		}
	})
}
