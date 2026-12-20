package tunnel_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

type originTestStore struct {
	tokens    map[string]*db.User
	endpoints map[string]*db.Endpoint
}

func (s *originTestStore) GetUserByCLITokenHash(_ context.Context, hash []byte) (*db.User, error) {
	u, ok := s.tokens[string(hash)]
	if !ok {
		return nil, db.ErrNotFound
	}
	return u, nil
}

func (s *originTestStore) GetEndpointBySlug(_ context.Context, slug string) (*db.Endpoint, error) {
	ep, ok := s.endpoints[slug]
	if !ok {
		return nil, db.ErrNotFound
	}
	return ep, nil
}

func TestTunnelWebSocketOriginEnforcement(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const cliToken = "ht_live_origin_test_token"
	userID := "usr-origin-1"
	store := &originTestStore{
		tokens: map[string]*db.User{
			string(crypto.HashToken(cliToken)): {ID: userID, GitHubHandle: "alice"},
		},
		endpoints: map[string]*db.Endpoint{
			"origin-slug": {
				ID:     "ep-origin-1",
				UserID: &userID,
				Slug:   "origin-slug",
				Name:   "Origin Test",
			},
		},
	}

	hub := tunnel.NewHub(store, nil, nil, tunnel.HubOptions{
		OriginPatterns: tunnel.OriginPatternsFromURLs("https://app.hooktap.example/"),
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = hub.Shutdown(ctx)
	})

	r := gin.New()
	r.GET("/ws/tunnel", hub.ServeWS)
	srv := httptest.NewServer(r)
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/tunnel?endpoint=origin-slug"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. CLI client with NO Origin header succeeds.
	connCLI, respCLI, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + cliToken}},
	})
	if err != nil {
		t.Fatalf("CLI dial without Origin failed: err=%v resp=%v", err, respCLI)
	}
	_ = connCLI.Close(websocket.StatusNormalClosure, "done")

	// 2. Hostile cross-origin browser header is rejected before WebSocket upgrade (403 Forbidden).
	connEvil, respEvil, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": {"Bearer " + cliToken},
			"Origin":        {"https://evil.example"},
		},
	})
	if err == nil {
		_ = connEvil.CloseNow()
		t.Fatalf("expected Origin: https://evil.example to be rejected")
	}
	if respEvil == nil || respEvil.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for evil Origin, got resp=%v err=%v", respEvil, err)
	}

	// 3. Scheme downgrade (http:// instead of configured https://) is also rejected.
	connDowngrade, respDowngrade, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": {"Bearer " + cliToken},
			"Origin":        {"http://app.hooktap.example"},
		},
	})
	if err == nil {
		_ = connDowngrade.CloseNow()
		t.Fatalf("expected scheme-downgraded Origin http://app.hooktap.example to be rejected")
	}
	if respDowngrade == nil || respDowngrade.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for scheme-downgraded Origin, got resp=%v err=%v", respDowngrade, err)
	}

	// 4. Configured WEB_ORIGIN (https://app.hooktap.example) is accepted.
	connAllowed, respAllowed, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": {"Bearer " + cliToken},
			"Origin":        {"https://app.hooktap.example"},
		},
	})
	if err != nil {
		t.Fatalf("configured WEB_ORIGIN dial failed: err=%v resp=%v", err, respAllowed)
	}
	_ = connAllowed.Close(websocket.StatusNormalClosure, "done")
}
