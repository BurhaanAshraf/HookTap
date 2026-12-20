package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRESTClientDevicePollErrorsAndSuccess(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		body     string
		wantErr  error
		wantTok  string
		wantUser string
	}{
		{
			name:    "authorization_pending",
			status:  http.StatusBadRequest,
			body:    `{"error":"authorization_pending"}`,
			wantErr: ErrAuthPending,
		},
		{
			name:    "slow_down",
			status:  http.StatusBadRequest,
			body:    `{"error":"slow_down"}`,
			wantErr: ErrSlowDown,
		},
		{
			name:    "access_denied",
			status:  http.StatusBadRequest,
			body:    `{"error":"access_denied"}`,
			wantErr: ErrAccessDenied,
		},
		{
			name:    "expired_token",
			status:  http.StatusBadRequest,
			body:    `{"error":"expired_token"}`,
			wantErr: ErrTokenExpired,
		},
		{
			name:     "approved_success",
			status:   http.StatusOK,
			body:     `{"token":"ht_live_abc123","github_handle":"alice"}`,
			wantTok:  "ht_live_abc123",
			wantUser: "alice",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			c := NewRESTClient(srv.URL, "")
			res, err := c.DevicePoll(context.Background(), "dev-code-123")
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("got err=%v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if res.Token != tc.wantTok || res.GitHubHandle != tc.wantUser {
				t.Fatalf("unexpected response: %+v", res)
			}
		})
	}
}
