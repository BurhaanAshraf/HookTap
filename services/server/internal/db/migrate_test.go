package db_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hooktap/hooktap/services/server/internal/db"
)

func TestMigrationsAndHMACEnforceRoundTrip(t *testing.T) {
	dsn := os.Getenv("MIGTEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("MIGTEST_DATABASE_URL not set; skipping live Postgres migration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pool, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("db.Connect: %v", err)
	}
	defer pool.Close()

	migrationsDir := filepath.Clean(filepath.Join("..", "..", "..", "..", "migrations"))
	if err := db.RunMigrations(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("RunMigrations (initial): %v", err)
	}
	// Running migrations a second time must be a clean no-op.
	if err := db.RunMigrations(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("RunMigrations (idempotent re-run): %v", err)
	}

	var appliedCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE filename IN ('0001_init.sql', '0002_hmac_enforce.sql')`).Scan(&appliedCount); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if appliedCount != 2 {
		t.Fatalf("expected 2 applied migrations (0001_init.sql, 0002_hmac_enforce.sql), got %d", appliedCount)
	}

	repo := db.NewRepository(pool)

	sb, err := repo.CreateSandboxEndpoint(ctx, "sb-migtest-1", "Sandbox MigTest", time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("CreateSandboxEndpoint: %v", err)
	}
	if sb.HMACEnforce {
		t.Fatalf("expected sandbox HMACEnforce=false by default")
	}

	user, err := repo.UpsertUserByGitHub(ctx, 424242, "migtester", "")
	if err != nil {
		t.Fatalf("UpsertUserByGitHub: %v", err)
	}

	ep, err := repo.CreateEndpoint(ctx, db.CreateEndpointParams{
		UserID:              user.ID,
		Slug:                "migtest-enforce-1",
		Name:                "MigTest Enforce",
		OfflineStatusCode:   202,
		HMACProvider:        "stripe",
		EncryptedHMACSecret: []byte("ciphertext-bytes"),
		HMACEnforce:         true,
		RedactJSONPaths:     []string{},
		MaskedHeaders:       []string{"authorization"},
	})
	if err != nil {
		t.Fatalf("CreateEndpoint: %v", err)
	}
	if !ep.HMACEnforce {
		t.Fatalf("CreateEndpoint: expected HMACEnforce=true")
	}

	bySlug, err := repo.GetEndpointBySlug(ctx, ep.Slug)
	if err != nil || !bySlug.HMACEnforce {
		t.Fatalf("GetEndpointBySlug: err=%v ep=%+v", err, bySlug)
	}
	byID, err := repo.GetEndpointByID(ctx, ep.ID)
	if err != nil || !byID.HMACEnforce {
		t.Fatalf("GetEndpointByID: err=%v ep=%+v", err, byID)
	}
	listed, err := repo.ListEndpointsByUser(ctx, user.ID)
	if err != nil || len(listed) != 1 || !listed[0].HMACEnforce {
		t.Fatalf("ListEndpointsByUser: err=%v listed=%+v", err, listed)
	}

	ev := &db.Event{
		EndpointID:    ep.ID,
		Method:        "POST",
		Headers:       map[string][]string{"Content-Type": {"application/json"}},
		RawBody:       []byte(`{"ok":true}`),
		BodySizeBytes: 11,
		ContentType:   "application/json",
		SourceIP:      "127.0.0.1",
		DeliveryState: "captured",
		ExpiresAt:     time.Now().UTC().Add(time.Hour),
	}
	if err := repo.InsertEvent(ctx, ev); err != nil {
		t.Fatalf("InsertEvent: %v", err)
	}
	gotEv, gotEP, err := repo.GetEventByID(ctx, ev.ID)
	if err != nil || gotEv.ID != ev.ID || !gotEP.HMACEnforce {
		t.Fatalf("GetEventByID: err=%v gotEv=%+v gotEP=%+v", err, gotEv, gotEP)
	}

	updated, err := repo.UpdateEndpoint(ctx, db.UpdateEndpointParams{
		ID:                  ep.ID,
		UserID:              user.ID,
		Name:                "MigTest Relaxed",
		OfflineStatusCode:   503,
		HMACProvider:        "stripe",
		EncryptedHMACSecret: []byte("ciphertext-bytes"),
		HMACEnforce:         false,
		RedactJSONPaths:     []string{},
		MaskedHeaders:       []string{"authorization"},
	})
	if err != nil || updated.HMACEnforce {
		t.Fatalf("UpdateEndpoint: err=%v updated=%+v", err, updated)
	}
}
