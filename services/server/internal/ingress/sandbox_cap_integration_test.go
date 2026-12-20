//go:build integration

package ingress

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
)

// TestIngressSandboxAtomicCap250ConcurrentPostgres fires 250 concurrent webhook requests
// at a real PostgreSQL-backed sandbox endpoint and asserts pg_advisory_xact_lock enforces
// exact count == 100 stored events and 150 HTTP 429 responses under READ COMMITTED concurrency.
func TestIngressSandboxAtomicCap250ConcurrentPostgres(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("INTEGRATION_DATABASE_URL"))
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	}
	if dsn == "" {
		t.Fatal("INTEGRATION_DATABASE_URL (or DATABASE_URL) must be set when running -tags=integration")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pool, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("db.Connect: %v", err)
	}
	defer pool.Close()

	migrationsDir := filepath.Clean(filepath.Join("..", "..", "..", "..", "migrations"))
	if err := db.RunMigrations(ctx, pool, migrationsDir); err != nil {
		t.Fatalf("db.RunMigrations: %v", err)
	}

	repo := db.NewRepository(pool)
	suffix, err := crypto.RandomTokenHex(6)
	if err != nil {
		t.Fatalf("RandomTokenHex: %v", err)
	}
	slug := "sb-cap-" + suffix
	sb, err := repo.CreateSandboxEndpoint(ctx, slug, "Atomic Cap Integration Sandbox", time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("CreateSandboxEndpoint: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		_, _ = pool.Exec(cleanCtx, `DELETE FROM endpoints WHERE id = $1`, sb.ID)
	})

	// Nil limiter so all 250 concurrent requests reach InsertEventWithCap simultaneously.
	h := NewHandler(repo, nil, nil, 2<<20, 7)
	router := setupRouter(h, "")

	const totalRequests = 250
	var okCount, capCount, otherCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(totalRequests)

	for i := 0; i < totalRequests; i++ {
		go func(idx int) {
			defer wg.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/in/"+slug, strings.NewReader(fmt.Sprintf(`{"seq":%d}`, idx)))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusTooManyRequests:
				capCount.Add(1)
			default:
				otherCount.Add(1)
			}
		}(i)
	}

	close(start)
	wg.Wait()

	if okCount.Load() != SandboxMaxEvents || capCount.Load() != totalRequests-SandboxMaxEvents || otherCount.Load() != 0 {
		t.Fatalf("concurrent 250 sandbox ingress: got 200=%d 429=%d other=%d, want 200=%d 429=%d other=0",
			okCount.Load(), capCount.Load(), otherCount.Load(), SandboxMaxEvents, totalRequests-SandboxMaxEvents)
	}

	stored, err := repo.CountEventsByEndpoint(ctx, sb.ID)
	if err != nil {
		t.Fatalf("CountEventsByEndpoint: %v", err)
	}
	if stored != SandboxMaxEvents {
		t.Fatalf("PostgreSQL stored events = %d, want exact %d", stored, SandboxMaxEvents)
	}
}
