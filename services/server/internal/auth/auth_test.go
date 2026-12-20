package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/handler"
	"github.com/hooktap/hooktap/services/server/internal/sse"
)

const testHexKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

type memSession struct {
	userID    string
	expiresAt time.Time
}

type memCLIToken struct {
	userID    string
	name      string
	revokedAt *time.Time
}

type memDeviceCode struct {
	userCode       string
	status         string
	userID         string
	issuedTokenEnc []byte
	expiresAt      time.Time
}

type memStore struct {
	mu          sync.Mutex
	nextID      int
	usersByID   map[string]*db.User
	usersByGH   map[int64]*db.User
	sessions    map[string]memSession
	cliTokens   map[string]*memCLIToken
	deviceCodes map[string]*memDeviceCode
	endpoints   map[string]*db.Endpoint
	events      map[string]*db.Event
}

func newMemStore() *memStore {
	return &memStore{
		usersByID:   make(map[string]*db.User),
		usersByGH:   make(map[int64]*db.User),
		sessions:    make(map[string]memSession),
		cliTokens:   make(map[string]*memCLIToken),
		deviceCodes: make(map[string]*memDeviceCode),
		endpoints:   make(map[string]*db.Endpoint),
		events:      make(map[string]*db.Event),
	}
}

func (s *memStore) nextUUID(prefix string) string {
	s.nextID++
	return fmt.Sprintf("%s-%d", prefix, s.nextID)
}

func (s *memStore) UpsertUserByGitHub(_ context.Context, githubID int64, handle, avatarURL string) (*db.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.usersByGH[githubID]; ok {
		existing.GitHubHandle = handle
		existing.AvatarURL = avatarURL
		cp := *existing
		return &cp, nil
	}
	u := &db.User{
		ID:           s.nextUUID("usr"),
		GitHubID:     githubID,
		GitHubHandle: handle,
		AvatarURL:    avatarURL,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	s.usersByID[u.ID] = u
	s.usersByGH[githubID] = u
	cp := *u
	return &cp, nil
}

func (s *memStore) CreateSession(_ context.Context, tokenHash []byte, userID string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[string(tokenHash)] = memSession{userID: userID, expiresAt: expiresAt}
	return nil
}

func (s *memStore) GetUserBySessionHash(_ context.Context, tokenHash []byte) (*db.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[string(tokenHash)]
	if !ok || time.Now().UTC().After(sess.expiresAt) {
		return nil, db.ErrNotFound
	}
	u := s.usersByID[sess.userID]
	if u == nil {
		return nil, db.ErrNotFound
	}
	cp := *u
	return &cp, nil
}

func (s *memStore) DeleteSessionByHash(_ context.Context, tokenHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, string(tokenHash))
	return nil
}

func (s *memStore) GetUserByCLITokenHash(_ context.Context, tokenHash []byte) (*db.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tok, ok := s.cliTokens[string(tokenHash)]
	if !ok || tok.revokedAt != nil {
		return nil, db.ErrNotFound
	}
	u := s.usersByID[tok.userID]
	if u == nil {
		return nil, db.ErrNotFound
	}
	cp := *u
	return &cp, nil
}

func (s *memStore) RevokeCLITokenByHash(_ context.Context, tokenHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok, ok := s.cliTokens[string(tokenHash)]; ok && tok.revokedAt == nil {
		now := time.Now().UTC()
		tok.revokedAt = &now
	}
	return nil
}

func (s *memStore) CreateDeviceCode(_ context.Context, deviceCodeHash []byte, userCode string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceCodes[string(deviceCodeHash)] = &memDeviceCode{
		userCode:  strings.ToUpper(strings.TrimSpace(userCode)),
		status:    "pending",
		expiresAt: expiresAt,
	}
	return nil
}

func (s *memStore) ApproveDeviceCodeWithToken(_ context.Context, userCode, userID, tokenName, _ string, tokenHash, issuedTokenEnc []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	norm := strings.ToUpper(strings.TrimSpace(userCode))
	for _, dc := range s.deviceCodes {
		if dc.userCode == norm && dc.status == "pending" && time.Now().UTC().Before(dc.expiresAt) {
			dc.status = "approved"
			dc.userID = userID
			dc.issuedTokenEnc = append([]byte(nil), issuedTokenEnc...)
			s.cliTokens[string(tokenHash)] = &memCLIToken{userID: userID, name: tokenName}
			return nil
		}
	}
	return db.ErrDeviceCodeInvalidOrExpired
}

func (s *memStore) DenyDeviceCode(_ context.Context, userCode, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	norm := strings.ToUpper(strings.TrimSpace(userCode))
	for _, dc := range s.deviceCodes {
		if dc.userCode == norm && dc.status == "pending" && time.Now().UTC().Before(dc.expiresAt) {
			dc.status = "denied"
			dc.userID = userID
			dc.issuedTokenEnc = nil
			return nil
		}
	}
	return db.ErrDeviceCodeInvalidOrExpired
}

func (s *memStore) ConsumeDeviceCode(_ context.Context, deviceCodeHash []byte) ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dc, ok := s.deviceCodes[string(deviceCodeHash)]
	if !ok {
		return nil, "", db.ErrNotFound
	}
	if dc.status == "consumed" {
		return nil, "", db.ErrDeviceCodeConsumed
	}
	if dc.status == "denied" {
		return nil, "", db.ErrDeviceCodeDenied
	}
	if time.Now().UTC().After(dc.expiresAt) {
		return nil, "", db.ErrDeviceCodeExpired
	}
	if dc.status == "pending" {
		return nil, "", db.ErrDeviceCodePending
	}
	if dc.status != "approved" || len(dc.issuedTokenEnc) == 0 {
		return nil, "", db.ErrDeviceCodeInvalidOrExpired
	}
	enc := append([]byte(nil), dc.issuedTokenEnc...)
	dc.status = "consumed"
	dc.issuedTokenEnc = nil
	handle := ""
	if u := s.usersByID[dc.userID]; u != nil {
		handle = u.GitHubHandle
	}
	return enc, handle, nil
}

// EndpointStore methods
func (s *memStore) ListEndpointsByUser(_ context.Context, userID string) ([]*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*db.Endpoint, 0)
	for _, ep := range s.endpoints {
		if !ep.IsSandbox && ep.UserID != nil && *ep.UserID == userID {
			cp := *ep
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (s *memStore) GetEndpointByID(_ context.Context, id string) (*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.endpoints[id]
	if !ok {
		return nil, db.ErrNotFound
	}
	cp := *ep
	return &cp, nil
}

func (s *memStore) CreateEndpoint(_ context.Context, p db.CreateEndpointParams) (*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.endpoints {
		if existing.Slug == p.Slug {
			return nil, db.ErrSlugTaken
		}
	}
	uid := p.UserID
	ep := &db.Endpoint{
		ID:                  s.nextUUID("ep"),
		UserID:              &uid,
		Slug:                p.Slug,
		Name:                p.Name,
		IsSandbox:           false,
		OfflineStatusCode:   p.OfflineStatusCode,
		HMACProvider:        p.HMACProvider,
		HMACHeaderName:      p.HMACHeaderName,
		EncryptedHMACSecret: append([]byte(nil), p.EncryptedHMACSecret...),
		HMACEnforce:         p.HMACEnforce,
		RedactJSONPaths:     p.RedactJSONPaths,
		MaskedHeaders:       p.MaskedHeaders,
		CreatedAt:           time.Now().UTC(),
		UpdatedAt:           time.Now().UTC(),
	}
	s.endpoints[ep.ID] = ep
	cp := *ep
	return &cp, nil
}

func (s *memStore) UpdateEndpoint(_ context.Context, p db.UpdateEndpointParams) (*db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.endpoints[p.ID]
	if !ok || ep.IsSandbox || ep.UserID == nil || *ep.UserID != p.UserID {
		return nil, db.ErrNotFound
	}
	ep.Name = p.Name
	ep.OfflineStatusCode = p.OfflineStatusCode
	ep.HMACProvider = p.HMACProvider
	ep.HMACHeaderName = p.HMACHeaderName
	ep.EncryptedHMACSecret = append([]byte(nil), p.EncryptedHMACSecret...)
	ep.HMACEnforce = p.HMACEnforce
	ep.RedactJSONPaths = p.RedactJSONPaths
	ep.MaskedHeaders = p.MaskedHeaders
	ep.UpdatedAt = time.Now().UTC()
	cp := *ep
	return &cp, nil
}

func (s *memStore) DeleteEndpoint(_ context.Context, id, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ep, ok := s.endpoints[id]
	if !ok || ep.IsSandbox || ep.UserID == nil || *ep.UserID != userID {
		return db.ErrNotFound
	}
	delete(s.endpoints, id)
	return nil
}

// EventStore methods
func (s *memStore) ListEvents(_ context.Context, f db.EventFilter) ([]db.EventSummary, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]db.EventSummary, 0)
	for _, ev := range s.events {
		if ev.EndpointID == f.EndpointID {
			out = append(out, db.EventSummary{
				ID:            ev.ID,
				EndpointID:    ev.EndpointID,
				Method:        ev.Method,
				Subpath:       ev.Subpath,
				BodySizeBytes: ev.BodySizeBytes,
				DeliveryState: ev.DeliveryState,
				ReceivedAt:    ev.ReceivedAt,
			})
		}
	}
	return out, len(out), nil
}

func (s *memStore) GetEventByID(_ context.Context, id string) (*db.Event, *db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.events[id]
	if !ok {
		return nil, nil, db.ErrNotFound
	}
	ep, ok := s.endpoints[ev.EndpointID]
	if !ok {
		return nil, nil, db.ErrNotFound
	}
	evCp := *ev
	epCp := *ep
	return &evCp, &epCp, nil
}

type mockGitHubClient struct {
	user *auth.GitHubUser
}

func (m *mockGitHubClient) ExchangeCode(_ context.Context, code, _ string) (string, error) {
	if code == "" {
		return "", fmt.Errorf("empty code")
	}
	return "gho_mock_access_token", nil
}

func (m *mockGitHubClient) GetUser(_ context.Context, _ string) (*auth.GitHubUser, error) {
	return m.user, nil
}

func newTestServer(t *testing.T, appEnv string, devBypass bool, gh *mockGitHubClient) (*gin.Engine, *memStore, *crypto.Cipher) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	cipher, err := crypto.NewCipherFromHex(testHexKey)
	if err != nil {
		t.Fatalf("NewCipherFromHex: %v", err)
	}
	store := newMemStore()
	authHandler := auth.NewHandler(store, cipher, gh, auth.Options{
		AppEnv:            appEnv,
		WebOrigin:         "http://localhost:3000",
		SessionSecret:     "test-session-secret-32-bytes-long!!",
		GitHubClientID:    "gh-client-123",
		GitHubCallbackURL: "http://localhost:8080/api/v1/auth/github/callback",
		DevLoginBypass:    devBypass,
	})
	endpointsHandler := handler.NewEndpointsHandler(store, cipher, "http://localhost:8080")
	eventsHandler := handler.NewEventsHandler(store)
	sseHandler := sse.NewStreamHandler(store, nil)

	r := gin.New()
	v1 := r.Group("/api/v1")
	{
		authGroup := v1.Group("/auth")
		{
			authGroup.GET("/github/login", authHandler.GitHubLogin)
			authGroup.GET("/github/callback", authHandler.GitHubCallback)
			authGroup.POST("/logout", authHandler.Logout)
			authGroup.GET("/me", authHandler.RequireAuth(), authHandler.Me)
			authGroup.POST("/device/start", authHandler.DeviceStart)
			authGroup.POST("/device/approve", authHandler.RequireSession(), authHandler.DeviceApprove)
			authGroup.POST("/device/deny", authHandler.RequireSession(), authHandler.DeviceDeny)
			authGroup.POST("/device/poll", authHandler.DevicePoll)
			if appEnv == "test" && devBypass {
				authGroup.POST("/dev-login", authHandler.DevLogin)
			}
		}

		epGroup := v1.Group("/endpoints", authHandler.RequireAuth())
		{
			epGroup.GET("", endpointsHandler.List)
			epGroup.POST("", endpointsHandler.Create)
			epGroup.GET("/:id", endpointsHandler.GetByID)
			epGroup.PATCH("/:id", endpointsHandler.Patch)
			epGroup.DELETE("/:id", endpointsHandler.Delete)
		}

		v1.GET("/endpoints/:id/stream", authHandler.OptionalAuth(), sseHandler.Stream)
		v1.GET("/endpoints/:id/events", authHandler.OptionalAuth(), eventsHandler.ListByEndpoint)
		v1.GET("/events/:id", authHandler.OptionalAuth(), eventsHandler.GetByID)
	}
	return r, store, cipher
}

func devLoginCookie(t *testing.T, r *gin.Engine, ghID int64, handle string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"github_id": ghID, "github_handle": handle})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/dev-login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dev-login failed (%d): %s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			return c
		}
	}
	t.Fatalf("dev-login did not set %s cookie", auth.SessionCookieName)
	return nil
}

func TestUnauthenticatedEndpointsReturn401(t *testing.T) {
	r, _, _ := newTestServer(t, "test", true, &mockGitHubClient{})

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/api/v1/endpoints", bytes.NewReader([]byte(`{"name":"test"}`)))
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s /api/v1/endpoints without auth: expected 401, got %d", method, rec.Code)
		}
	}
}

func TestEndpointOwnershipIsolationAndSecretNonLeakage(t *testing.T) {
	r, _, _ := newTestServer(t, "test", true, &mockGitHubClient{})
	cookieA := devLoginCookie(t, r, 1001, "alice")
	cookieB := devLoginCookie(t, r, 1002, "bob")

	// Reserved slug must be rejected
	badSlugReq := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints", bytes.NewReader([]byte(`{"name":"Bad","slug":"admin"}`)))
	badSlugReq.AddCookie(cookieA)
	badSlugRec := httptest.NewRecorder()
	r.ServeHTTP(badSlugRec, badSlugReq)
	if badSlugRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for reserved slug 'admin', got %d", badSlugRec.Code)
	}

	// User A creates endpoint with HMAC secret
	const secretPlain = "whsec_super_secret_do_not_leak"
	createPayload := `{"name":"Stripe Prod","slug":"stripe-prod","hmac_provider":"stripe","hmac_secret":"` + secretPlain + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints", bytes.NewReader([]byte(createPayload)))
	req.AddCookie(cookieA)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create endpoint failed (%d): %s", rec.Code, rec.Body.String())
	}

	var created map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal created: %v", err)
	}
	epID := created["id"].(string)
	if created["has_hmac_secret"] != true {
		t.Fatalf("expected has_hmac_secret=true, got %v", created["has_hmac_secret"])
	}

	// GET /api/v1/endpoints/:id must never leak plaintext secret or encrypted_hmac_secret
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/endpoints/"+epID, nil)
	getReq.AddCookie(cookieA)
	getRec := httptest.NewRecorder()
	r.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET endpoint failed (%d): %s", getRec.Code, getRec.Body.String())
	}
	rawJSON := getRec.Body.String()
	if strings.Contains(rawJSON, secretPlain) || strings.Contains(rawJSON, "encrypted_hmac_secret") {
		t.Fatalf("GET endpoint leaked secret material: %s", rawJSON)
	}

	// PATCH omitting hmac_secret must preserve existing secret
	patchKeepReq := httptest.NewRequest(http.MethodPatch, "/api/v1/endpoints/"+epID, bytes.NewReader([]byte(`{"name":"Stripe Renamed"}`)))
	patchKeepReq.AddCookie(cookieA)
	patchKeepRec := httptest.NewRecorder()
	r.ServeHTTP(patchKeepRec, patchKeepReq)
	if patchKeepRec.Code != http.StatusOK {
		t.Fatalf("PATCH keep secret failed (%d): %s", patchKeepRec.Code, patchKeepRec.Body.String())
	}
	var patched map[string]any
	_ = json.Unmarshal(patchKeepRec.Body.Bytes(), &patched)
	if patched["has_hmac_secret"] != true {
		t.Fatalf("expected PATCH omitting hmac_secret to preserve secret, got has_hmac_secret=%v", patched["has_hmac_secret"])
	}

	// PATCH with explicit hmac_secret="" must clear existing secret
	patchClearReq := httptest.NewRequest(http.MethodPatch, "/api/v1/endpoints/"+epID, bytes.NewReader([]byte(`{"hmac_secret":""}`)))
	patchClearReq.AddCookie(cookieA)
	patchClearRec := httptest.NewRecorder()
	r.ServeHTTP(patchClearRec, patchClearReq)
	if patchClearRec.Code != http.StatusOK {
		t.Fatalf("PATCH clear secret failed (%d): %s", patchClearRec.Code, patchClearRec.Body.String())
	}
	_ = json.Unmarshal(patchClearRec.Body.Bytes(), &patched)
	if patched["has_hmac_secret"] != false {
		t.Fatalf("expected PATCH with empty hmac_secret to clear secret, got has_hmac_secret=%v", patched["has_hmac_secret"])
	}

	// User B attempting GET/PATCH/DELETE on User A's endpoint must get 404
	for _, tc := range []struct {
		method string
		body   string
	}{
		{http.MethodGet, ""},
		{http.MethodPatch, `{"name":"hijacked"}`},
		{http.MethodDelete, ""},
	} {
		bReq := httptest.NewRequest(tc.method, "/api/v1/endpoints/"+epID, bytes.NewReader([]byte(tc.body)))
		bReq.AddCookie(cookieB)
		bRec := httptest.NewRecorder()
		r.ServeHTTP(bRec, bReq)
		if bRec.Code != http.StatusNotFound {
			t.Fatalf("User B %s on User A endpoint: expected 404, got %d", tc.method, bRec.Code)
		}
	}
}

func TestUserBOwnershipIsolationOnEventsAndStream(t *testing.T) {
	r, store, _ := newTestServer(t, "test", true, &mockGitHubClient{})
	cookieA := devLoginCookie(t, r, 2001, "alice")
	cookieB := devLoginCookie(t, r, 2002, "bob")

	// Create User A endpoint
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/endpoints", bytes.NewReader([]byte(`{"name":"Private Hook"}`)))
	createReq.AddCookie(cookieA)
	createRec := httptest.NewRecorder()
	r.ServeHTTP(createRec, createReq)
	var created map[string]any
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	epID := created["id"].(string)

	// Seed an event on User A's endpoint and a public sandbox endpoint + event
	store.mu.Lock()
	store.events["evt-private-1"] = &db.Event{
		ID:            "evt-private-1",
		EndpointID:    epID,
		Method:        "POST",
		Headers:       map[string][]string{"Content-Type": {"application/json"}},
		RawBody:       []byte(`{"private":true}`),
		BodySizeBytes: 16,
		DeliveryState: "captured",
		ReceivedAt:    time.Now().UTC(),
	}
	store.endpoints["ep-sandbox-public"] = &db.Endpoint{
		ID:            "ep-sandbox-public",
		Slug:          "sb-public",
		Name:          "Quick Capture Sandbox",
		IsSandbox:     true,
		MaskedHeaders: []string{"authorization"},
	}
	store.events["evt-sandbox-1"] = &db.Event{
		ID:            "evt-sandbox-1",
		EndpointID:    "ep-sandbox-public",
		Method:        "POST",
		Headers:       map[string][]string{"Authorization": {"Bearer secret"}},
		RawBody:       []byte(`{"public":true}`),
		BodySizeBytes: 15,
		DeliveryState: "captured",
		ReceivedAt:    time.Now().UTC(),
	}
	store.mu.Unlock()

	// User B must get 404 on User A's /events, /events/:id, and /stream
	for _, path := range []string{
		"/api/v1/endpoints/" + epID + "/events",
		"/api/v1/events/evt-private-1",
		"/api/v1/endpoints/" + epID + "/stream",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(cookieB)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("User B GET %s: expected 404, got %d (%s)", path, rec.Code, rec.Body.String())
		}
	}

	// Unauthenticated user must get 401 on User A's private /events and /stream
	for _, path := range []string{
		"/api/v1/endpoints/" + epID + "/events",
		"/api/v1/endpoints/" + epID + "/stream",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("Unauth GET %s: expected 401, got %d", path, rec.Code)
		}
	}

	// Sandbox endpoint /events and /events/:id remain public without auth
	sbListRec := httptest.NewRecorder()
	r.ServeHTTP(sbListRec, httptest.NewRequest(http.MethodGet, "/api/v1/endpoints/ep-sandbox-public/events", nil))
	if sbListRec.Code != http.StatusOK {
		t.Fatalf("Public sandbox /events: expected 200, got %d", sbListRec.Code)
	}
	sbDetailRec := httptest.NewRecorder()
	r.ServeHTTP(sbDetailRec, httptest.NewRequest(http.MethodGet, "/api/v1/events/evt-sandbox-1", nil))
	if sbDetailRec.Code != http.StatusOK {
		t.Fatalf("Public sandbox /events/:id: expected 200, got %d", sbDetailRec.Code)
	}
}

func TestDeviceCodeFlowRevocationAndConcurrentPollRace(t *testing.T) {
	r, _, _ := newTestServer(t, "test", true, &mockGitHubClient{})
	cookieA := devLoginCookie(t, r, 3001, "alice")

	// 1. Start device flow
	startRec := httptest.NewRecorder()
	r.ServeHTTP(startRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/start", nil))
	if startRec.Code != http.StatusOK {
		t.Fatalf("device start failed (%d): %s", startRec.Code, startRec.Body.String())
	}
	var startResp struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURL string `json:"verification_url"`
		IntervalSec     int    `json:"interval_sec"`
		ExpiresIn       int    `json:"expires_in"`
	}
	_ = json.Unmarshal(startRec.Body.Bytes(), &startResp)
	if startResp.DeviceCode == "" || startResp.UserCode == "" {
		t.Fatalf("missing device_code or user_code in start response")
	}

	// 2. Poll before approve -> authorization_pending
	pollBody, _ := json.Marshal(map[string]string{"device_code": startResp.DeviceCode})
	pollRec1 := httptest.NewRecorder()
	r.ServeHTTP(pollRec1, httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/poll", bytes.NewReader(pollBody)))
	if pollRec1.Code != http.StatusBadRequest || !strings.Contains(pollRec1.Body.String(), "authorization_pending") {
		t.Fatalf("expected 400 authorization_pending, got %d: %s", pollRec1.Code, pollRec1.Body.String())
	}

	// 3. Unauthenticated approve -> 401
	approveBody, _ := json.Marshal(map[string]string{"user_code": "  " + strings.ToLower(startResp.UserCode) + "  "})
	unauthApproveRec := httptest.NewRecorder()
	r.ServeHTTP(unauthApproveRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/approve", bytes.NewReader(approveBody)))
	if unauthApproveRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated approve, got %d", unauthApproveRec.Code)
	}

	// 4. Authenticated approve with lowercase/padded user_code -> 200
	approveReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/approve", bytes.NewReader(approveBody))
	approveReq.AddCookie(cookieA)
	approveRec := httptest.NewRecorder()
	r.ServeHTTP(approveRec, approveReq)
	if approveRec.Code != http.StatusOK {
		t.Fatalf("approve failed (%d): %s", approveRec.Code, approveRec.Body.String())
	}

	// 5. Concurrent poll race: 10 goroutines poll simultaneously; exactly 1 must win
	const workers = 10
	var wins atomic.Int32
	var consumed atomic.Int32
	var issuedToken string
	var tokMu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/device/poll", bytes.NewReader(pollBody)))
			if rec.Code == http.StatusOK {
				var resp struct {
					Token        string `json:"token"`
					GitHubHandle string `json:"github_handle"`
				}
				_ = json.Unmarshal(rec.Body.Bytes(), &resp)
				if strings.HasPrefix(resp.Token, "ht_live_") && resp.GitHubHandle == "alice" {
					wins.Add(1)
					tokMu.Lock()
					issuedToken = resp.Token
					tokMu.Unlock()
				}
			} else if strings.Contains(rec.Body.String(), "consumed") {
				consumed.Add(1)
			}
		}()
	}
	wg.Wait()

	if wins.Load() != 1 || consumed.Load() != workers-1 {
		t.Fatalf("expected exactly 1 poll win and %d consumed, got wins=%d consumed=%d", workers-1, wins.Load(), consumed.Load())
	}

	// 6. Issued CLI token authenticates /api/v1/endpoints
	epReq := httptest.NewRequest(http.MethodGet, "/api/v1/endpoints", nil)
	epReq.Header.Set("Authorization", "Bearer "+issuedToken)
	epRec := httptest.NewRecorder()
	r.ServeHTTP(epRec, epReq)
	if epRec.Code != http.StatusOK {
		t.Fatalf("CLI token auth failed (%d): %s", epRec.Code, epRec.Body.String())
	}

	// 7. Revoke CLI token via logout -> subsequent request returns 401
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer "+issuedToken)
	logoutRec := httptest.NewRecorder()
	r.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("CLI logout failed (%d)", logoutRec.Code)
	}

	revokedReq := httptest.NewRequest(http.MethodGet, "/api/v1/endpoints", nil)
	revokedReq.Header.Set("Authorization", "Bearer "+issuedToken)
	revokedRec := httptest.NewRecorder()
	r.ServeHTTP(revokedRec, revokedReq)
	if revokedRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked CLI token, got %d", revokedRec.Code)
	}
}

func TestGitHubOAuthCSRFNextRedirectAndCookieExpiry(t *testing.T) {
	gh := &mockGitHubClient{user: &auth.GitHubUser{ID: 9999, Login: "octocat", AvatarURL: "https://avatars.githubusercontent.com/u/9999"}}
	r, _, _ := newTestServer(t, "development", false, gh)

	// Dev login must NOT be mounted outside APP_ENV=test
	devRec := httptest.NewRecorder()
	r.ServeHTTP(devRec, httptest.NewRequest(http.MethodPost, "/api/v1/auth/dev-login", bytes.NewReader([]byte(`{"github_id":1,"github_handle":"x"}`))))
	if devRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for dev-login in development env, got %d", devRec.Code)
	}

	// 1. Start GitHub OAuth with relative next=/device?code=ABCD-1234
	loginRec := httptest.NewRecorder()
	r.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/github/login?next=%2Fdevice%3Fcode%3DABCD-1234", nil))
	if loginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from github/login, got %d", loginRec.Code)
	}
	loc, _ := url.Parse(loginRec.Header().Get("Location"))
	stateNonce := loc.Query().Get("state")
	if stateNonce == "" {
		t.Fatalf("missing state param in GitHub redirect URL")
	}

	var stateCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == auth.OAuthStateCookieName {
			stateCookie = c
		}
	}
	if stateCookie == nil || !stateCookie.HttpOnly || stateCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax %s cookie, got %+v", auth.OAuthStateCookieName, stateCookie)
	}

	// 2. Tampered state cookie must fail 400 and expire ht_oauth_state
	badCbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/github/callback?code=abc&state="+stateNonce, nil)
	badCbReq.AddCookie(&http.Cookie{Name: auth.OAuthStateCookieName, Value: stateCookie.Value + "tampered"})
	badCbRec := httptest.NewRecorder()
	r.ServeHTTP(badCbRec, badCbReq)
	if badCbRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for tampered oauth state, got %d", badCbRec.Code)
	}

	// 3. Valid callback sets ht_session, expires ht_oauth_state, and redirects to /device?code=ABCD-1234
	cbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/github/callback?code=valid_code&state="+stateNonce, nil)
	cbReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	r.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("expected 302 from github/callback, got %d: %s", cbRec.Code, cbRec.Body.String())
	}
	if got := cbRec.Header().Get("Location"); got != "http://localhost:3000/device?code=ABCD-1234" {
		t.Fatalf("expected redirect to /device?code=ABCD-1234, got %q", got)
	}

	var sessionCookie *http.Cookie
	stateExpired := false
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			sessionCookie = c
		}
		if c.Name == auth.OAuthStateCookieName && c.MaxAge < 0 {
			stateExpired = true
		}
	}
	if sessionCookie == nil || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly SameSite=Lax ht_session cookie, got %+v", sessionCookie)
	}
	if !stateExpired {
		t.Fatalf("expected ht_oauth_state cookie to be expired (MaxAge=-1) on callback")
	}

	// 4. Open-redirect attempt (next=//evil.com) must sanitize to /dashboard
	evilLoginRec := httptest.NewRecorder()
	r.ServeHTTP(evilLoginRec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/github/login?next=//evil.com", nil))
	evilLoc, _ := url.Parse(evilLoginRec.Header().Get("Location"))
	var evilCookie *http.Cookie
	for _, c := range evilLoginRec.Result().Cookies() {
		if c.Name == auth.OAuthStateCookieName {
			evilCookie = c
		}
	}
	evilCbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/github/callback?code=ok&state="+evilLoc.Query().Get("state"), nil)
	evilCbReq.AddCookie(evilCookie)
	evilCbRec := httptest.NewRecorder()
	r.ServeHTTP(evilCbRec, evilCbReq)
	if got := evilCbRec.Header().Get("Location"); got != "http://localhost:3000/dashboard" {
		t.Fatalf("expected sanitized redirect to /dashboard, got %q", got)
	}
}

func TestAuthCookiesAreHostOnly(t *testing.T) {
	gh := &mockGitHubClient{user: &auth.GitHubUser{ID: 7777, Login: "hostonly", AvatarURL: "https://avatars.githubusercontent.com/u/7777"}}
	r, _, _ := newTestServer(t, "test", true, gh)

	assertHostOnly := func(t *testing.T, label string, rec *httptest.ResponseRecorder, expectedNames ...string) {
		t.Helper()
		for _, raw := range rec.Header().Values("Set-Cookie") {
			if strings.Contains(strings.ToLower(raw), "domain=") {
				t.Errorf("%s: Set-Cookie must not include Domain attribute (got %q)", label, raw)
			}
		}
		seen := make(map[string]bool)
		for _, c := range rec.Result().Cookies() {
			seen[c.Name] = true
			if c.Domain != "" {
				t.Errorf("%s: cookie %q Domain = %q, want empty (host-only)", label, c.Name, c.Domain)
			}
		}
		for _, name := range expectedNames {
			if !seen[name] {
				t.Errorf("%s: expected cookie %q to be set", label, name)
			}
		}
	}

	// 1. OAuth login sets host-only ht_oauth_state cookie
	loginRec := httptest.NewRecorder()
	r.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/github/login", nil))
	if loginRec.Code != http.StatusFound {
		t.Fatalf("github/login expected 302, got %d", loginRec.Code)
	}
	assertHostOnly(t, "github/login", loginRec, auth.OAuthStateCookieName)

	loc, _ := url.Parse(loginRec.Header().Get("Location"))
	var stateCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == auth.OAuthStateCookieName {
			stateCookie = c
		}
	}

	// 2. OAuth callback sets host-only ht_session and clears host-only ht_oauth_state
	cbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/github/callback?code=ok&state="+loc.Query().Get("state"), nil)
	cbReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	r.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("github/callback expected 302, got %d", cbRec.Code)
	}
	assertHostOnly(t, "github/callback", cbRec, auth.SessionCookieName, auth.OAuthStateCookieName)

	// 3. Dev-login sets host-only ht_session cookie
	sessionCookie := devLoginCookie(t, r, 7778, "devhostonly")
	if sessionCookie.Domain != "" {
		t.Fatalf("dev-login cookie Domain = %q, want empty", sessionCookie.Domain)
	}

	// 4. Logout clears host-only ht_session cookie
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	logoutReq.AddCookie(sessionCookie)
	logoutRec := httptest.NewRecorder()
	r.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout expected 200, got %d", logoutRec.Code)
	}
	assertHostOnly(t, "logout", logoutRec, auth.SessionCookieName)
}
