package forwarder_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hooktap/hooktap/cli/hooktap/internal/forwarder"
)

func TestParseTarget(t *testing.T) {
	u, err := forwarder.ParseTarget("4000")
	if err != nil || u.String() != "http://127.0.0.1:4000" {
		t.Fatalf("expected http://127.0.0.1:4000, got %v err=%v", u, err)
	}

	u, err = forwarder.ParseTarget("http://localhost:3000/webhooks")
	if err != nil || u.String() != "http://localhost:3000/webhooks" {
		t.Fatalf("expected http://localhost:3000/webhooks, got %v err=%v", u, err)
	}

	for _, bad := range []string{"", "0", "70000", "ftp://localhost:3000", "http://"} {
		if _, err := forwarder.ParseTarget(bad); err == nil {
			t.Fatalf("expected error for invalid target %q", bad)
		}
	}
}

func TestForwarderPreservesRawBytesHeadersAndNoRedirects(t *testing.T) {
	// Pre-compressed gzip payload to prove DisableCompression=true leaves raw bytes & Content-Encoding intact.
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(`{"compressed":true}`))
	_ = gzw.Close()
	rawGzip := gzBuf.Bytes()

	var gotPath, gotQuery, gotCustomHop, gotSig string
	var gotBody []byte

	localSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotCustomHop = r.Header.Get("X-Custom-Req-Hop")
		gotSig = r.Header.Get("Stripe-Signature")
		gotBody, _ = io.ReadAll(r.Body)

		switch r.URL.Path {
		case "/base/redirect":
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(http.StatusFound)
			return
		case "/base/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Connection", "keep-alive, X-Resp-Hop")
			w.Header().Set("X-Resp-Hop", "strip-me")
			w.Header().Set("X-Kept", "ok")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(rawGzip)
			return
		case "/base/huge":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("A"), 2048))
			return
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gotBody)
		}
	}))
	defer localSrv.Close()

	target, err := forwarder.ParseTarget(localSrv.URL + "/base")
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	fwd := forwarder.New(target, 5*time.Second, 1024)
	defer fwd.Close()

	t.Run("raw_binary_and_gzip_unmutated_and_hop_headers_stripped", func(t *testing.T) {
		inBody := []byte{0x00, 0x01, 0xff, 0xfe, '{', ' '}
		res := fwd.Forward(context.Background(), forwarder.Request{
			Method:      http.MethodPost,
			Subpath:     "/gzip",
			QueryString: "env=test&sig=a%2Bb",
			Headers: map[string][]string{
				"Host":             {"external.example.com"},
				"Stripe-Signature": {"t=1,v1=abc"},
				"Connection":       {"keep-alive, X-Custom-Req-Hop"},
				"X-Custom-Req-Hop": {"must-not-forward"},
			},
			RawBody: inBody,
		})
		if res.Error != "" {
			t.Fatalf("unexpected forward error: %s", res.Error)
		}
		if gotPath != "/base/gzip" || gotQuery != "env=test&sig=a%2Bb" {
			t.Fatalf("path/query mismatch: path=%q query=%q", gotPath, gotQuery)
		}
		if gotSig != "t=1,v1=abc" {
			t.Fatalf("expected Stripe-Signature preserved, got %q", gotSig)
		}
		if gotCustomHop != "" {
			t.Fatalf("expected Connection-nominated request header stripped, got %q", gotCustomHop)
		}
		if !bytes.Equal(gotBody, inBody) {
			t.Fatalf("request raw bytes mutated: got %x want %x", gotBody, inBody)
		}
		if !bytes.Equal(res.RawBody, rawGzip) {
			t.Fatalf("gzip response bytes mutated by transport (DisableCompression failed)")
		}
		if vals := res.Headers["Content-Encoding"]; len(vals) != 1 || vals[0] != "gzip" {
			t.Fatalf("expected Content-Encoding: gzip preserved, got %v", res.Headers)
		}
		if _, exists := res.Headers["X-Resp-Hop"]; exists {
			t.Fatalf("expected Connection-nominated response header X-Resp-Hop stripped")
		}
		if _, exists := res.Headers["Connection"]; exists {
			t.Fatalf("expected Connection response header stripped")
		}
	})

	t.Run("does_not_follow_redirects", func(t *testing.T) {
		res := fwd.Forward(context.Background(), forwarder.Request{
			Method:  http.MethodPost,
			Subpath: "/redirect",
		})
		if res.Error != "" || res.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 without following redirect, got status=%d err=%q", res.StatusCode, res.Error)
		}
		if loc := res.Headers["Location"]; len(loc) != 1 || loc[0] != "/elsewhere" {
			t.Fatalf("expected Location=/elsewhere, got %v", loc)
		}
	})

	t.Run("enforces_response_body_cap", func(t *testing.T) {
		res := fwd.Forward(context.Background(), forwarder.Request{
			Method:  http.MethodGet,
			Subpath: "/huge",
		})
		if !strings.Contains(res.Error, "exceeds max limit") {
			t.Fatalf("expected max limit error, got %+v", res)
		}
	})

	t.Run("connection_refused_returns_error", func(t *testing.T) {
		deadTarget, _ := forwarder.ParseTarget("http://127.0.0.1:1")
		deadFwd := forwarder.New(deadTarget, 2*time.Second, 1024)
		defer deadFwd.Close()

		res := deadFwd.Forward(context.Background(), forwarder.Request{Method: http.MethodPost})
		if res.Error == "" {
			t.Fatalf("expected error on unreachable port")
		}
	})
}
