package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/handler"
)

type stubEventStore struct {
	ep         *db.Endpoint
	ev         *db.Event
	lastFilter db.EventFilter
}

func (s *stubEventStore) GetEndpointByID(_ context.Context, id string) (*db.Endpoint, error) {
	if s.ep == nil || s.ep.ID != id {
		return nil, db.ErrNotFound
	}
	return s.ep, nil
}

func (s *stubEventStore) ListEvents(_ context.Context, f db.EventFilter) ([]db.EventSummary, int, error) {
	s.lastFilter = f
	return []db.EventSummary{}, 0, nil
}

func (s *stubEventStore) GetEventByID(_ context.Context, id string) (*db.Event, *db.Endpoint, error) {
	if s.ev == nil || s.ev.ID != id {
		return nil, nil, db.ErrNotFound
	}
	return s.ev, s.ep, nil
}

func TestEventsHMACFilterAndUnmaskToggle(t *testing.T) {
	gin.SetMode(gin.TestMode)

	userA := &db.User{ID: "usr-a", GitHubHandle: "alice"}
	userB := &db.User{ID: "usr-b", GitHubHandle: "bob"}

	ep := &db.Endpoint{
		ID:            "ep-1",
		UserID:        &userA.ID,
		Slug:          "ep-1",
		Name:          "EP 1",
		MaskedHeaders: []string{"authorization", "x-api-key"},
	}
	ev := &db.Event{
		ID:         "evt-1",
		EndpointID: ep.ID,
		Method:     http.MethodPost,
		Headers: map[string][]string{
			"Authorization": {"Bearer secret_token"},
			"Content-Type":  {"application/json"},
		},
		RawBody: []byte(`{"ok":true}`),
	}

	store := &stubEventStore{ep: ep, ev: ev}
	h := handler.NewEventsHandler(store)

	makeRouter := func(u *db.User) *gin.Engine {
		r := gin.New()
		r.Use(injectUserMiddleware(u))
		r.GET("/api/v1/endpoints/:id/events", h.ListByEndpoint)
		r.GET("/api/v1/events/:id", h.GetByID)
		return r
	}

	rA := makeRouter(userA)
	rB := makeRouter(userB)
	rAnon := makeRouter(nil)

	// 1. Valid ?hmac_verified=true and ?hmac_verified=false pass through to EventFilter.
	recTrue := httptest.NewRecorder()
	rA.ServeHTTP(recTrue, httptest.NewRequest(http.MethodGet, "/api/v1/endpoints/ep-1/events?hmac_verified=true", nil))
	if recTrue.Code != http.StatusOK || store.lastFilter.HMACVerified == nil || !*store.lastFilter.HMACVerified {
		t.Fatalf("expected hmac_verified=true filter, got code=%d filter=%+v", recTrue.Code, store.lastFilter)
	}

	recFalse := httptest.NewRecorder()
	rA.ServeHTTP(recFalse, httptest.NewRequest(http.MethodGet, "/api/v1/endpoints/ep-1/events?hmac_verified=false", nil))
	if recFalse.Code != http.StatusOK || store.lastFilter.HMACVerified == nil || *store.lastFilter.HMACVerified {
		t.Fatalf("expected hmac_verified=false filter, got code=%d filter=%+v", recFalse.Code, store.lastFilter)
	}

	// 2. Invalid ?hmac_verified returns 400 Bad Request.
	recBad := httptest.NewRecorder()
	rA.ServeHTTP(recBad, httptest.NewRequest(http.MethodGet, "/api/v1/endpoints/ep-1/events?hmac_verified=maybe", nil))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid hmac_verified, got %d", recBad.Code)
	}

	// 3. Default GET /events/:id masks Authorization.
	recMasked := httptest.NewRecorder()
	rA.ServeHTTP(recMasked, httptest.NewRequest(http.MethodGet, "/api/v1/events/evt-1", nil))
	if recMasked.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recMasked.Code)
	}
	var maskedBody struct {
		Headers       map[string][]string `json:"headers"`
		MaskedHeaders []string            `json:"masked_headers"`
	}
	_ = json.Unmarshal(recMasked.Body.Bytes(), &maskedBody)
	if vals := maskedBody.Headers["Authorization"]; len(vals) != 1 || vals[0] != "[MASKED]" {
		t.Fatalf("expected Authorization masked by default, got %v", vals)
	}

	// 4. GET /events/:id?unmask=true reveals Authorization for owner AND sets Cache-Control: no-store.
	recUnmasked := httptest.NewRecorder()
	rA.ServeHTTP(recUnmasked, httptest.NewRequest(http.MethodGet, "/api/v1/events/evt-1?unmask=true", nil))
	if recUnmasked.Code != http.StatusOK {
		t.Fatalf("expected 200 on unmask=true, got %d", recUnmasked.Code)
	}
	if cc := recUnmasked.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on unmask=true, got %q", cc)
	}
	var unmaskedBody struct {
		Headers       map[string][]string `json:"headers"`
		MaskedHeaders []string            `json:"masked_headers"`
	}
	_ = json.Unmarshal(recUnmasked.Body.Bytes(), &unmaskedBody)
	if vals := unmaskedBody.Headers["Authorization"]; len(vals) != 1 || vals[0] != "Bearer secret_token" {
		t.Fatalf("expected Authorization unmasked for owner, got %v", vals)
	}
	if len(unmaskedBody.MaskedHeaders) != 1 || unmaskedBody.MaskedHeaders[0] != "Authorization" {
		t.Fatalf("expected masked_headers metadata preserved on unmask=true, got %v", unmaskedBody.MaskedHeaders)
	}

	// 5. Non-owner (404) and unauthenticated (401) cannot unmask User A's event.
	recB := httptest.NewRecorder()
	rB.ServeHTTP(recB, httptest.NewRequest(http.MethodGet, "/api/v1/events/evt-1?unmask=true", nil))
	if recB.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for User B unmask, got %d", recB.Code)
	}
	recAnon := httptest.NewRecorder()
	rAnon.ServeHTTP(recAnon, httptest.NewRequest(http.MethodGet, "/api/v1/events/evt-1?unmask=true", nil))
	if recAnon.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated unmask, got %d", recAnon.Code)
	}
}
