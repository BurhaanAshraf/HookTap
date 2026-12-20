package handler_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/handler"
	htmac "github.com/hooktap/hooktap/services/server/internal/hmac"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

type memReplayStore struct {
	mu       sync.Mutex
	events   map[string]*db.Event
	eps      map[string]*db.Endpoint
	attempts []*db.DeliveryAttempt
}

func (s *memReplayStore) GetEventByID(_ context.Context, id string) (*db.Event, *db.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev, ok := s.events[id]
	if !ok {
		return nil, nil, db.ErrNotFound
	}
	return ev, s.eps[ev.EndpointID], nil
}

func (s *memReplayStore) ListDeliveryAttemptsByEvent(_ context.Context, eventID string) ([]*db.DeliveryAttempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*db.DeliveryAttempt, 0)
	for i := len(s.attempts) - 1; i >= 0; i-- {
		if s.attempts[i].EventID == eventID {
			out = append(out, s.attempts[i])
		}
	}
	return out, nil
}

type memReplayForwarder struct {
	mu       sync.Mutex
	online   bool
	lastReq  tunnel.RequestFrame
	store    *memReplayStore
	respCode int
	respBody []byte
}

func (f *memReplayForwarder) IsOnline(_ context.Context, _ string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.online
}

func (f *memReplayForwarder) Forward(_ context.Context, endpointID string, reqFrame tunnel.RequestFrame) (*tunnel.ForwardResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.online {
		return nil, tunnel.ErrTunnelOffline
	}
	f.lastReq = reqFrame
	code := f.respCode
	if code == 0 {
		code = http.StatusOK
	}
	att := &db.DeliveryAttempt{
		ID:                 "att-" + time.Now().Format("150405.000"),
		EventID:            reqFrame.EventID,
		EndpointID:         endpointID,
		TriggerType:        reqFrame.TriggerType,
		Status:             "success",
		ResponseStatusCode: &code,
		ResponseHeaders:    map[string][]string{"Content-Type": {"application/json"}},
		ResponseBody:       f.respBody,
		DurationMS:         7,
		AttemptedAt:        time.Now().UTC(),
	}
	f.store.mu.Lock()
	f.store.attempts = append(f.store.attempts, att)
	f.store.mu.Unlock()
	return &tunnel.ForwardResult{
		StatusCode:    code,
		Headers:       att.ResponseHeaders,
		Body:          f.respBody,
		DurationMS:    7,
		AttemptStatus: "success",
		Attempt:       att,
	}, nil
}

func injectUserMiddleware(u *db.User) gin.HandlerFunc {
	return func(c *gin.Context) {
		if u != nil {
			c.Set("auth_user", u)
		}
		c.Next()
	}
}

func TestReplayEditAndResignStripeAndListAttempts(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cipher, err := crypto.NewCipherFromHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	stripeSecret := []byte("whsec_stripe_replay_123")
	encSecret, _ := cipher.Encrypt(stripeSecret)

	userA := &db.User{ID: "usr-a", GitHubHandle: "alice"}
	userB := &db.User{ID: "usr-b", GitHubHandle: "bob"}

	epUser := &db.Endpoint{
		ID:                  "ep-a",
		UserID:              &userA.ID,
		Slug:                "stripe-a",
		Name:                "Stripe A",
		HMACProvider:        "stripe",
		EncryptedHMACSecret: encSecret,
	}
	epSandbox := &db.Endpoint{
		ID:        "ep-sb",
		Slug:      "sb-1",
		Name:      "Sandbox",
		IsSandbox: true,
	}

	origBody := []byte(`{"id":"evt_orig","amount":100}`)
	evUser := &db.Event{
		ID:          "evt-1",
		EndpointID:  epUser.ID,
		Method:      http.MethodPost,
		Subpath:     "/stripe",
		QueryString: "mode=test",
		Headers: map[string][]string{
			"Content-Type":     {"application/json"},
			"Content-Length":   {"30"},
			"Connection":       {"keep-alive, X-Hop"},
			"X-Hop":            {"drop"},
			"Stripe-Signature": {"t=1000,v1=stale"},
		},
		RawBody:       origBody,
		DeliveryState: "failed",
	}
	evSandbox := &db.Event{
		ID:         "evt-sb",
		EndpointID: epSandbox.ID,
		Method:     http.MethodPost,
		RawBody:    []byte("hi"),
	}

	store := &memReplayStore{
		events: map[string]*db.Event{evUser.ID: evUser, evSandbox.ID: evSandbox},
		eps:    map[string]*db.Endpoint{epUser.ID: epUser, epSandbox.ID: epSandbox},
	}
	fwd := &memReplayForwarder{online: true, store: store, respCode: 200, respBody: []byte(`{"ok":true}`)}

	fixedNow := time.Unix(1700001234, 0).UTC()
	h := handler.NewReplaysHandler(store, fwd, cipher, 2*1024*1024).WithClock(func() time.Time { return fixedNow })

	makeRouter := func(u *db.User) *gin.Engine {
		r := gin.New()
		r.Use(injectUserMiddleware(u))
		r.POST("/api/v1/events/:id/replay", h.Replay)
		r.GET("/api/v1/events/:id/attempts", h.ListAttempts)
		return r
	}

	// Ensure unused import check stays valid for auth package semantics.
	_ = auth.SessionCookieName

	// 1. Original replay (empty body) -> manual_replay, preserves exact bytes, strips Content-Length & hop headers, does not mutate delivery_state.
	rA := makeRouter(userA)
	rec := httptest.NewRecorder()
	rA.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/replay", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on manual_replay, got %d: %s", rec.Code, rec.Body.String())
	}
	if fwd.lastReq.TriggerType != "manual_replay" {
		t.Fatalf("expected trigger_type=manual_replay, got %q", fwd.lastReq.TriggerType)
	}
	gotBody, _ := base64.StdEncoding.DecodeString(fwd.lastReq.BodyB64)
	if !bytes.Equal(gotBody, origBody) {
		t.Fatalf("original replay body mismatch: %q", gotBody)
	}
	if _, hasCL := fwd.lastReq.Headers["Content-Length"]; hasCL {
		t.Fatalf("expected Content-Length stripped on replay")
	}
	if _, hasHop := fwd.lastReq.Headers["X-Hop"]; hasHop {
		t.Fatalf("expected Connection-nominated hop header stripped on replay")
	}
	if evUser.DeliveryState != "failed" {
		t.Fatalf("manual_replay must not mutate events.delivery_state; got %q", evUser.DeliveryState)
	}

	// 2. Both edited_body and edited_body_b64 -> 400 Bad Request.
	recBoth := httptest.NewRecorder()
	rA.ServeHTTP(recBoth, httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/replay",
		bytes.NewBufferString(`{"edited_body":"a","edited_body_b64":"YQ=="}`)))
	if recBoth.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when both edited_body and edited_body_b64 set, got %d", recBoth.Code)
	}

	// 3. Edit & Re-Sign Stripe payload -> edited_replay + valid Stripe-Signature for edited bytes.
	editedJSON := `{"id":"evt_edited","amount":999}`
	payload, _ := json.Marshal(map[string]any{
		"edited_body":        editedJSON,
		"resign_with_secret": true,
	})
	recEdit := httptest.NewRecorder()
	rA.ServeHTTP(recEdit, httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/replay", bytes.NewReader(payload)))
	if recEdit.Code != http.StatusOK {
		t.Fatalf("expected 200 on edited_replay, got %d: %s", recEdit.Code, recEdit.Body.String())
	}
	if fwd.lastReq.TriggerType != "edited_replay" {
		t.Fatalf("expected trigger_type=edited_replay, got %q", fwd.lastReq.TriggerType)
	}
	editedBytes, _ := base64.StdEncoding.DecodeString(fwd.lastReq.BodyB64)
	if string(editedBytes) != editedJSON {
		t.Fatalf("edited body mismatch: got %q want %q", editedBytes, editedJSON)
	}
	okSig, err := htmac.Verify("stripe", "", stripeSecret, fwd.lastReq.Headers, editedBytes)
	if err != nil || !okSig {
		t.Fatalf("expected re-signed Stripe-Signature to verify against edited bytes, got ok=%v err=%v headers=%v", okSig, err, fwd.lastReq.Headers)
	}
	okStrict, err := htmac.VerifyWithOptions("stripe", "", stripeSecret, fwd.lastReq.Headers, editedBytes, htmac.VerifyOptions{
		Now:             fixedNow,
		StripeTolerance: 5 * time.Minute,
	})
	if err != nil || !okStrict {
		t.Fatalf("expected re-signed Stripe-Signature to verify with strict 5m tolerance at fresh clock, got ok=%v err=%v", okStrict, err)
	}

	// 4. Offline tunnel -> 409 TUNNEL_OFFLINE.
	fwd.online = false
	recOff := httptest.NewRecorder()
	rA.ServeHTTP(recOff, httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/replay", nil))
	if recOff.Code != http.StatusConflict {
		t.Fatalf("expected 409 TUNNEL_OFFLINE when disconnected, got %d: %s", recOff.Code, recOff.Body.String())
	}

	// 5. Sandbox endpoint replay rejected with 400; User B gets 404 on replay and attempts.
	recSB := httptest.NewRecorder()
	rA.ServeHTTP(recSB, httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-sb/replay", nil))
	if recSB.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for sandbox replay, got %d", recSB.Code)
	}

	rB := makeRouter(userB)
	recBReplay := httptest.NewRecorder()
	rB.ServeHTTP(recBReplay, httptest.NewRequest(http.MethodPost, "/api/v1/events/evt-1/replay", nil))
	if recBReplay.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for User B replay, got %d", recBReplay.Code)
	}
	recBAtt := httptest.NewRecorder()
	rB.ServeHTTP(recBAtt, httptest.NewRequest(http.MethodGet, "/api/v1/events/evt-1/attempts", nil))
	if recBAtt.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for User B list attempts, got %d", recBAtt.Code)
	}

	// 6. GET /api/v1/events/:id/attempts returns newest-first (edited_replay first, then manual_replay).
	recList := httptest.NewRecorder()
	rA.ServeHTTP(recList, httptest.NewRequest(http.MethodGet, "/api/v1/events/evt-1/attempts", nil))
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200 on list attempts, got %d: %s", recList.Code, recList.Body.String())
	}
	var listResp struct {
		Attempts []handler.AttemptResponse `json:"attempts"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal attempts: %v", err)
	}
	if len(listResp.Attempts) != 2 {
		t.Fatalf("expected 2 recorded attempts, got %d", len(listResp.Attempts))
	}
	if listResp.Attempts[0].TriggerType != "edited_replay" || listResp.Attempts[1].TriggerType != "manual_replay" {
		t.Fatalf("expected newest-first [edited_replay, manual_replay], got [%s, %s]",
			listResp.Attempts[0].TriggerType, listResp.Attempts[1].TriggerType)
	}
}
