//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type targetDelivery struct {
	ReceivedAt time.Time
	Method     string
	Path       string
	Body       string
	Headers    http.Header
}

type targetReceiver struct {
	server  *httptest.Server
	url     string
	delayNS atomic.Int64

	mu         sync.Mutex
	deliveries []targetDelivery
}

func newTargetReceiver(t *testing.T, preferredPort int) *targetReceiver {
	t.Helper()
	tr := &targetReceiver{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if d := time.Duration(tr.delayNS.Load()); d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-timer.C:
			case <-r.Context().Done():
				timer.Stop()
				return
			}
		}
		tr.mu.Lock()
		tr.deliveries = append(tr.deliveries, targetDelivery{
			ReceivedAt: time.Now().UTC(),
			Method:     r.Method,
			Path:       r.URL.RequestURI(),
			Body:       string(body),
			Headers:    r.Header.Clone(),
		})
		tr.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"received":true}`))
	})

	ln, err := listenPreferred(preferredPort)
	if err != nil {
		t.Fatalf("listen target receiver: %v", err)
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = ln
	srv.Start()
	tr.server = srv
	tr.url = srv.URL
	t.Cleanup(srv.Close)
	return tr
}

func (tr *targetReceiver) SetDelay(d time.Duration) {
	tr.delayNS.Store(int64(d))
}

func (tr *targetReceiver) Reset() {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.deliveries = nil
}

func (tr *targetReceiver) Count() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return len(tr.deliveries)
}

func (tr *targetReceiver) Snapshot() []targetDelivery {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	out := make([]targetDelivery, len(tr.deliveries))
	copy(out, tr.deliveries)
	return out
}

type managedProc struct {
	name     string
	cmd      *exec.Cmd
	logs     *lockedBuffer
	done     chan struct{}
	stopOnce sync.Once
}

func startProcess(t *testing.T, name, dir, bin string, args, env []string) *managedProc {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	logs := &lockedBuffer{}
	cmd.Stdout = logs
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	mp := &managedProc{
		name: name,
		cmd:  cmd,
		logs: logs,
		done: make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(mp.done)
	}()
	t.Cleanup(func() {
		mp.Stop()
		if t.Failed() {
			t.Logf("=== %s logs ===\n%s", mp.name, mp.logs.String())
		}
	})
	return mp
}

func (mp *managedProc) Stop() {
	if mp == nil || mp.cmd == nil || mp.cmd.Process == nil {
		return
	}
	mp.stopOnce.Do(func() {
		select {
		case <-mp.done:
			return
		default:
		}
		_ = mp.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-mp.done:
		case <-time.After(8 * time.Second):
			_ = mp.cmd.Process.Kill()
			<-mp.done
		}
	})
}

type e2eEnv struct {
	t *testing.T

	hooktapRoot   string
	schedulerRoot string
	binDir        string

	jsAPIBin       string
	jsSchedulerBin string
	jsWorkerBin    string
	jsAPIKeyBin    string
	htServerBin    string
	htCLIBin       string

	schedDSN     string
	htDSN        string
	schedRedis   string
	htRedisAddr  string
	schedAPIURL  string
	htServerURL  string
	schedAPIPort int
	htServerPort int
	htRedisPort  int

	encKeyHex            string
	hooktapAPIKey        string
	hooktapSigningSecret string
	tenantBAPIKey        string
	tenantBSigningSecret string

	schedDB    *pgxpool.Pool
	htDB       *pgxpool.Pool
	schedRDB   *redis.Client
	htRDB      *redis.Client
	httpClient *http.Client

	target     *targetReceiver
	sessionCk  *http.Cookie
	cliToken   string
	userID     string
	endpointID string
	slug       string
	eventIDs   []string
}

func TestSchedulerE2EIntegration(t *testing.T) {
	env := setupE2EEnv(t)

	t.Run("S1_DelayedReplay", func(t *testing.T) {
		env.runS1DelayedReplay(t)
	})
	t.Run("S2_ImmediateAndBulkReplay", func(t *testing.T) {
		env.runS2ImmediateAndBulkReplay(t)
	})
	t.Run("S3_FastBurst", func(t *testing.T) {
		env.runS3FastBurst(t)
	})
	t.Run("S4_LongBurstOver10s", func(t *testing.T) {
		env.runS4LongBurstOver10s(t)
	})
	t.Run("S5_RetryWithoutDuplicateReplays", func(t *testing.T) {
		env.runS5RetryWithoutDuplicateReplays(t)
	})
	t.Run("S6_SecurityAndIsolation", func(t *testing.T) {
		env.runS6SecurityAndIsolation(t)
	})
	t.Run("S7_CronRetentionAndRedisRegression", func(t *testing.T) {
		env.runS7CronRetentionAndRedisRegression(t)
	})
}

func setupE2EEnv(t *testing.T) *e2eEnv {
	t.Helper()

	hooktapRoot := resolveHookTapRoot(t)
	schedulerRoot := resolveSchedulerRoot(t, hooktapRoot)

	e := &e2eEnv{
		t:             t,
		hooktapRoot:   hooktapRoot,
		schedulerRoot: schedulerRoot,
		binDir:        t.TempDir(),
		httpClient:    &http.Client{Timeout: 15 * time.Second},
	}

	// 1. Pick strictly unused 127.0.0.1 ports (never colliding with existing compose stacks).
	pgPort := pickFreePort(t, 15432)
	schedRedisPort := pickFreePort(t, 16379)
	htRedisPort := pickFreePort(t, 16380)
	schedAPIPort := pickFreePort(t, 14000)
	htServerPort := pickFreePort(t, 18081)

	e.schedAPIPort = schedAPIPort
	e.htServerPort = htServerPort
	e.htRedisPort = htRedisPort
	e.schedDSN = fmt.Sprintf("postgres://e2e:e2epass@127.0.0.1:%d/job_scheduler_e2e?sslmode=disable", pgPort)
	e.htDSN = fmt.Sprintf("postgres://e2e:e2epass@127.0.0.1:%d/hooktap_e2e?sslmode=disable", pgPort)
	e.schedRedis = fmt.Sprintf("127.0.0.1:%d", schedRedisPort)
	e.htRedisAddr = fmt.Sprintf("127.0.0.1:%d", htRedisPort)
	e.schedAPIURL = fmt.Sprintf("http://127.0.0.1:%d", schedAPIPort)
	e.htServerURL = fmt.Sprintf("http://127.0.0.1:%d", htServerPort)

	// 2. Compile REAL feature-branch binaries for both repos.
	e.jsAPIBin = buildBinary(t, schedulerRoot, filepath.Join(e.binDir, "js-api"), "./cmd/api")
	e.jsSchedulerBin = buildBinary(t, schedulerRoot, filepath.Join(e.binDir, "js-scheduler"), "./cmd/scheduler")
	e.jsWorkerBin = buildBinary(t, schedulerRoot, filepath.Join(e.binDir, "js-worker"), "./cmd/worker")
	e.jsAPIKeyBin = buildBinary(t, schedulerRoot, filepath.Join(e.binDir, "js-apikey"), "./cmd/apikey")
	e.htServerBin = buildBinary(t, filepath.Join(hooktapRoot, "services", "server"), filepath.Join(e.binDir, "ht-server"), "./cmd/server")
	e.htCLIBin = buildBinary(t, filepath.Join(hooktapRoot, "cli", "hooktap"), filepath.Join(e.binDir, "ht-cli"), ".")

	// 3. Launch strictly isolated disposable Postgres + 2 Redis containers.
	suffix := randomHex(t, 4)
	pgContainer := "e2e-sched-pg-" + suffix
	schedRedisContainer := "e2e-sched-redis-" + suffix
	htRedisContainer := "e2e-ht-redis-" + suffix

	startDockerContainer(t, pgContainer, []string{
		"run", "-d", "--name", pgContainer,
		"-p", fmt.Sprintf("127.0.0.1:%d:5432", pgPort),
		"-e", "POSTGRES_USER=e2e",
		"-e", "POSTGRES_PASSWORD=e2epass",
		"-e", "POSTGRES_DB=job_scheduler_e2e",
		"postgres:17-alpine",
	})
	startDockerContainer(t, schedRedisContainer, []string{
		"run", "-d", "--name", schedRedisContainer,
		"-p", fmt.Sprintf("127.0.0.1:%d:6379", schedRedisPort),
		"redis:7.4-alpine",
	})
	startDockerContainer(t, htRedisContainer, []string{
		"run", "-d", "--name", htRedisContainer,
		"-p", fmt.Sprintf("127.0.0.1:%d:6379", htRedisPort),
		"redis:7.4-alpine",
	})

	// 4. Connect to isolated Postgres & Redis and create hooktap_e2e database.
	e.schedDB = waitPostgres(t, e.schedDSN)
	t.Cleanup(e.schedDB.Close)

	if _, err := e.schedDB.Exec(context.Background(), "CREATE DATABASE hooktap_e2e"); err != nil {
		t.Fatalf("create hooktap_e2e database: %v", err)
	}
	e.htDB = waitPostgres(t, e.htDSN)
	t.Cleanup(e.htDB.Close)

	e.schedRDB = waitRedis(t, e.schedRedis, 0)
	t.Cleanup(func() { _ = e.schedRDB.Close() })
	e.htRDB = waitRedis(t, e.htRedisAddr, 0)
	t.Cleanup(func() { _ = e.htRDB.Close() })

	// 5. Apply Job-Scheduler migrations (000001..000007) via migrate/migrate:v4.18.1.
	runCmdChecked(t, schedulerRoot, nil, "docker",
		"run", "--rm", "--network", "host",
		"-v", filepath.Join(schedulerRoot, "migrations")+":/migrations:ro",
		"migrate/migrate:v4.18.1",
		"-path=/migrations",
		"-database", e.schedDSN,
		"up",
	)
	var migVersion int
	var migDirty bool
	if err := e.schedDB.QueryRow(context.Background(), "SELECT version, dirty FROM schema_migrations").Scan(&migVersion, &migDirty); err != nil {
		t.Fatalf("verify job-scheduler schema_migrations: %v", err)
	}
	if migVersion != 7 || migDirty {
		t.Fatalf("expected job-scheduler migration version=7 dirty=false, got version=%d dirty=%v", migVersion, migDirty)
	}

	// 6. Generate 64-hex encryption key and create hooktap-e2e + tenant-b API keys via real cmd/apikey.
	e.encKeyHex = randomHex(t, 32)
	e.hooktapAPIKey, e.hooktapSigningSecret = e.createAPIKey(t, "hooktap-e2e")
	e.tenantBAPIKey, e.tenantBSigningSecret = e.createAPIKey(t, "tenant-b")

	// 7. Start Job-Scheduler services (api, scheduler, worker) with local-test-only ALLOW_PRIVATE_IPS=true.
	jsBaseEnv := append(os.Environ(),
		"JOB_SCHEDULER_DB_DSN="+e.schedDSN,
		"REDIS_ADDR="+e.schedRedis,
		"API_PORT="+strconv.Itoa(schedAPIPort),
		"LOG_LEVEL=info",
		"SCHEDULER_POLL_INTERVAL=200ms",
		"JOB_SCHEDULER_SIGNING_KEY_ENCRYPTION_KEY="+e.encKeyHex,
		"JOB_SCHEDULER_ALLOW_PRIVATE_IPS=true",
	)
	startProcess(t, "js-api", schedulerRoot, e.jsAPIBin, nil, jsBaseEnv)
	waitHTTPStatus(t, e.schedAPIURL+"/healthz", http.StatusOK, 15*time.Second)

	startProcess(t, "js-scheduler", schedulerRoot, e.jsSchedulerBin, nil, jsBaseEnv)
	startProcess(t, "js-worker", schedulerRoot, e.jsWorkerBin, nil, jsBaseEnv)

	// 8. Start HookTap server wired to Job-Scheduler (DISPATCHER=scheduler, SERVER_PUBLIC_URL=127.0.0.1).
	htEnv := append(os.Environ(),
		"APP_ENV=test",
		"DEV_LOGIN_BYPASS=true",
		"SERVER_PORT="+strconv.Itoa(htServerPort),
		"DATABASE_URL="+e.htDSN,
		"REDIS_URL=redis://"+e.htRedisAddr+"/0",
		"MIGRATIONS_DIR="+filepath.Join(hooktapRoot, "migrations"),
		"WEB_ORIGIN=http://127.0.0.1:3000",
		"INGRESS_BASE_URL="+e.htServerURL,
		"DISPATCHER=scheduler",
		"SCHEDULER_API_URL="+e.schedAPIURL,
		"SCHEDULER_API_KEY="+e.hooktapAPIKey,
		"SCHEDULER_WEBHOOK_SECRET="+e.hooktapSigningSecret,
		"SERVER_PUBLIC_URL="+e.htServerURL,
	)
	startProcess(t, "ht-server", hooktapRoot, e.htServerBin, nil, htEnv)
	waitHTTPStatus(t, e.htServerURL+"/api/v1/healthz", http.StatusOK, 15*time.Second)

	// 9. Start local target receiver and bootstrap HookTap user, CLI token, endpoint, and real CLI tunnel.
	e.target = newTargetReceiver(t, 19090)
	e.bootstrapUserAndTunnel(t)
	e.ingestBaselineEvents(t)

	return e
}

func (e *e2eEnv) createAPIKey(t *testing.T, clientName string) (apiKey, signingSecret string) {
	t.Helper()
	env := append(os.Environ(),
		"JOB_SCHEDULER_DB_DSN="+e.schedDSN,
		"REDIS_ADDR="+e.schedRedis,
		"API_PORT="+strconv.Itoa(e.schedAPIPort),
		"JOB_SCHEDULER_SIGNING_KEY_ENCRYPTION_KEY="+e.encKeyHex,
	)
	out := runCmdChecked(t, e.schedulerRoot, env, e.jsAPIKeyBin,
		"--client-name", clientName,
		"--with-signing-secret",
	)
	reKey := regexp.MustCompile(`(?m)^API key:\s*(\S+)\s*$`)
	reSec := regexp.MustCompile(`(?m)^Signing secret:\s*(\S+)\s*$`)
	km := reKey.FindStringSubmatch(out)
	sm := reSec.FindStringSubmatch(out)
	if len(km) != 2 || len(sm) != 2 {
		t.Fatalf("unexpected cmd/apikey output for %s:\n%s", clientName, out)
	}
	return km[1], sm[1]
}

func (e *e2eEnv) bootstrapUserAndTunnel(t *testing.T) {
	t.Helper()

	// Dev login -> session cookie.
	resp, body := e.doJSON(t, http.MethodPost, e.htServerURL+"/api/v1/auth/dev-login",
		map[string]any{"github_id": 99001, "github_handle": "e2e-tester"}, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dev-login status=%d body=%s", resp.StatusCode, body)
	}
	var loginOut struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	mustUnmarshal(t, body, &loginOut)
	e.userID = loginOut.User.ID
	for _, ck := range resp.Cookies() {
		if ck.Name == "ht_session" {
			e.sessionCk = ck
		}
	}
	if e.sessionCk == nil {
		t.Fatalf("dev-login did not set ht_session cookie")
	}

	// Real Device Code flow -> CLI token.
	resp, body = e.doJSON(t, http.MethodPost, e.htServerURL+"/api/v1/auth/device/start", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device/start status=%d body=%s", resp.StatusCode, body)
	}
	var startOut struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	mustUnmarshal(t, body, &startOut)

	resp, body = e.doJSON(t, http.MethodPost, e.htServerURL+"/api/v1/auth/device/approve",
		map[string]any{"user_code": startOut.UserCode, "token_name": "e2e-cli"}, nil, e.sessionCk)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device/approve status=%d body=%s", resp.StatusCode, body)
	}

	resp, body = e.doJSON(t, http.MethodPost, e.htServerURL+"/api/v1/auth/device/poll",
		map[string]any{"device_code": startOut.DeviceCode}, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("device/poll status=%d body=%s", resp.StatusCode, body)
	}
	var pollOut struct {
		Token string `json:"token"`
	}
	mustUnmarshal(t, body, &pollOut)
	if pollOut.Token == "" {
		t.Fatalf("unexpected device/poll output: %s", body)
	}
	e.cliToken = pollOut.Token

	// Create authenticated non-sandbox endpoint.
	e.slug = "e2e-sched-target"
	resp, body = e.doJSON(t, http.MethodPost, e.htServerURL+"/api/v1/endpoints",
		map[string]any{"name": "E2E Scheduler Target", "slug": e.slug},
		map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create endpoint status=%d body=%s", resp.StatusCode, body)
	}
	var epOut struct {
		ID   string `json:"id"`
		Slug string `json:"slug"`
	}
	mustUnmarshal(t, body, &epOut)
	e.endpointID = epOut.ID

	// Write isolated CLI config and start REAL hooktap connect binary.
	cfgPath := filepath.Join(t.TempDir(), "hooktap-config.json")
	cfgBytes, _ := json.Marshal(map[string]string{
		"server_url":    e.htServerURL,
		"token":         e.cliToken,
		"github_handle": "e2e-tester",
	})
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		t.Fatalf("write cli config: %v", err)
	}
	cliEnv := append(os.Environ(), "HOOKTAP_CONFIG="+cfgPath, "NO_COLOR=1")
	startProcess(t, "ht-cli-connect", e.hooktapRoot, e.htCLIBin,
		[]string{"connect", e.target.url, "--endpoint", e.slug}, cliEnv)

	// Wait until HookTap reports tunnel_online == true.
	waitUntil(t, 10*time.Second, 100*time.Millisecond, "CLI tunnel online", func() bool {
		r, b := e.doJSON(t, http.MethodGet, e.htServerURL+"/api/v1/endpoints/"+e.endpointID,
			nil, map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
		if r.StatusCode != http.StatusOK {
			return false
		}
		var ep struct {
			TunnelOnline bool `json:"tunnel_online"`
		}
		_ = json.Unmarshal(b, &ep)
		return ep.TunnelOnline
	})
}

func (e *e2eEnv) ingestBaselineEvents(t *testing.T) {
	t.Helper()
	e.target.Reset()

	payloads := []string{
		`{"event":"e2e-1","seq":1}`,
		`{"event":"e2e-2","seq":2}`,
		`{"event":"e2e-3","seq":3}`,
	}
	for _, p := range payloads {
		req, err := http.NewRequest(http.MethodPost, e.htServerURL+"/in/"+e.slug, strings.NewReader(p))
		if err != nil {
			t.Fatalf("new ingress req: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := e.httpClient.Do(req)
		if err != nil {
			t.Fatalf("post ingress: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected live tunnel ingress 200, got %d", resp.StatusCode)
		}
	}

	if got := e.target.Count(); got != 3 {
		t.Fatalf("expected 3 live baseline deliveries through CLI tunnel, got %d", got)
	}

	// Fetch stored event IDs.
	resp, body := e.doJSON(t, http.MethodGet, e.htServerURL+"/api/v1/endpoints/"+e.endpointID+"/events?limit=10",
		nil, map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list events status=%d body=%s", resp.StatusCode, body)
	}
	var listOut struct {
		Events []struct {
			ID string `json:"id"`
		} `json:"events"`
	}
	mustUnmarshal(t, body, &listOut)
	if len(listOut.Events) != 3 {
		t.Fatalf("expected 3 captured events, got %d", len(listOut.Events))
	}
	for _, ev := range listOut.Events {
		e.eventIDs = append(e.eventIDs, ev.ID)
	}
	e.target.Reset()
}

// ---------------------------------------------------------------------------
// S1 — Delayed Replay (delay_sec: 3)
// ---------------------------------------------------------------------------
func (e *e2eEnv) runS1DelayedReplay(t *testing.T) {
	e.target.SetDelay(0)
	e.target.Reset()

	evID := e.eventIDs[0]
	submitAt := time.Now().UTC()

	resp, body := e.doJSON(t, http.MethodPost,
		e.htServerURL+"/api/v1/events/"+evID+"/schedule-replay",
		map[string]any{"delay_sec": 3},
		map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("schedule-replay status=%d body=%s", resp.StatusCode, body)
	}
	var schedResp struct {
		JobID         string `json:"job_id"`
		Status        string `json:"status"`
		Mode          string `json:"mode"`
		ExternalJobID string `json:"external_job_id"`
	}
	mustUnmarshal(t, body, &schedResp)
	if schedResp.Mode != "scheduler" || schedResp.ExternalJobID == "" {
		t.Fatalf("expected scheduler mode + external_job_id, got %+v", schedResp)
	}

	// Verify job exists in Job-Scheduler immediately (created 201 in DB, sitting in delayed ZSET).
	jsJob := e.getSchedulerJob(t, e.hooktapAPIKey, schedResp.ExternalJobID)
	if jsJob.Status != "pending" && jsJob.Status != "scheduled" {
		t.Fatalf("expected initial scheduler job status=pending|scheduled, got %q", jsJob.Status)
	}
	if zcard, err := e.schedRDB.ZCard(context.Background(), "jobs:scheduled").Result(); err != nil || zcard < 1 {
		t.Fatalf("expected delayed job in Redis ZSET jobs:scheduled, zcard=%d err=%v", zcard, err)
	}

	// Verify it does NOT fire before delay_sec (check at ~1.5s).
	time.Sleep(1500 * time.Millisecond)
	if c := e.target.Count(); c != 0 {
		t.Fatalf("delayed replay fired prematurely before 3s delay: target deliveries=%d", c)
	}

	// Wait for ZSET promotion -> signed callback -> completion.
	e.waitSchedulerJobStatus(t, schedResp.ExternalJobID, "done", 15*time.Second)

	// Confirm exact 1 delivery occurred AFTER delay_sec.
	waitUntil(t, 5*time.Second, 50*time.Millisecond, "S1 target delivery", func() bool {
		return e.target.Count() == 1
	})
	// Wait briefly to guarantee no duplicate delivery.
	time.Sleep(1 * time.Second)
	deliveries := e.target.Snapshot()
	if len(deliveries) != 1 {
		t.Fatalf("expected exactly 1 delayed replay delivery, got %d", len(deliveries))
	}
	elapsed := deliveries[0].ReceivedAt.Sub(submitAt)
	if elapsed < 2500*time.Millisecond {
		t.Fatalf("delayed replay delivered too early (%v < 2.5s)", elapsed)
	}

	// Verify Job-Scheduler execution record.
	execs := e.getJobExecutions(t, schedResp.ExternalJobID)
	if len(execs) != 1 || execs[0].Status != "done" || execs[0].ResponseCode == nil || *execs[0].ResponseCode != 200 {
		t.Fatalf("unexpected S1 job_executions: %+v", execs)
	}

	// Verify HookTap GET /api/v1/jobs/:job_id shows completed.
	htJob := e.waitHookTapJobStatus(t, schedResp.JobID, "completed", 5*time.Second)
	if htJob.Summary.Succeeded != 1 || htJob.Summary.SkippedDuplicate != 0 {
		t.Fatalf("unexpected S1 hooktap job summary: %+v", htJob.Summary)
	}

	// Verify delivery_attempts has scheduled_replay row.
	var scheduledAttempts int
	if err := e.htDB.QueryRow(context.Background(),
		"SELECT COUNT(*) FROM delivery_attempts WHERE event_id = $1 AND trigger_type = 'scheduled_replay' AND status = 'success'",
		evID).Scan(&scheduledAttempts); err != nil {
		t.Fatalf("query delivery_attempts: %v", err)
	}
	if scheduledAttempts < 1 {
		t.Fatalf("expected >=1 scheduled_replay delivery_attempts row, got %d", scheduledAttempts)
	}
	t.Logf("S1 PASS: delayed replay delivered once at +%v, job_id=%s external_job_id=%s", elapsed.Round(time.Millisecond), schedResp.JobID, schedResp.ExternalJobID)
}

// ---------------------------------------------------------------------------
// S2 — Immediate Replay & Multi-Event Bulk Replay
// ---------------------------------------------------------------------------
func (e *e2eEnv) runS2ImmediateAndBulkReplay(t *testing.T) {
	e.target.SetDelay(0)

	// (a) Immediate single-event replay via bulk-replay (1 event, run_at <= now -> immediate stream).
	e.target.Reset()
	resp, body := e.doJSON(t, http.MethodPost,
		e.htServerURL+"/api/v1/endpoints/"+e.endpointID+"/bulk-replay",
		map[string]any{"event_ids": []string{e.eventIDs[0]}},
		map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("single immediate bulk-replay status=%d body=%s", resp.StatusCode, body)
	}
	var singleResp struct {
		JobID         string `json:"job_id"`
		Mode          string `json:"mode"`
		ExternalJobID string `json:"external_job_id"`
	}
	mustUnmarshal(t, body, &singleResp)
	if singleResp.Mode != "scheduler" || singleResp.ExternalJobID == "" {
		t.Fatalf("expected scheduler mode + external_job_id, got %+v", singleResp)
	}
	e.waitSchedulerJobStatus(t, singleResp.ExternalJobID, "done", 10*time.Second)
	htSingle := e.waitHookTapJobStatus(t, singleResp.JobID, "completed", 5*time.Second)
	if e.target.Count() != 1 || htSingle.Summary.Succeeded != 1 {
		t.Fatalf("expected 1 immediate replay delivery, target=%d summary=%+v", e.target.Count(), htSingle.Summary)
	}

	// (b) Multi-event bulk replay (all 3 events, immediate stream).
	e.target.Reset()
	resp, body = e.doJSON(t, http.MethodPost,
		e.htServerURL+"/api/v1/endpoints/"+e.endpointID+"/bulk-replay",
		map[string]any{"event_ids": e.eventIDs},
		map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("multi-event bulk-replay status=%d body=%s", resp.StatusCode, body)
	}
	var bulkResp struct {
		JobID         string `json:"job_id"`
		Mode          string `json:"mode"`
		ExternalJobID string `json:"external_job_id"`
	}
	mustUnmarshal(t, body, &bulkResp)

	e.waitSchedulerJobStatus(t, bulkResp.ExternalJobID, "done", 10*time.Second)
	htBulk := e.waitHookTapJobStatus(t, bulkResp.JobID, "completed", 5*time.Second)
	time.Sleep(500 * time.Millisecond)

	deliveries := e.target.Snapshot()
	if len(deliveries) != 3 {
		t.Fatalf("expected exactly 3 bulk replay deliveries, got %d", len(deliveries))
	}
	seenBodies := map[string]int{}
	for _, d := range deliveries {
		seenBodies[d.Body]++
	}
	if len(seenBodies) != 3 {
		t.Fatalf("expected 3 distinct event bodies delivered once each, got %+v", seenBodies)
	}
	if htBulk.Summary.Requested != 3 || htBulk.Summary.Dispatched != 3 || htBulk.Summary.Succeeded != 3 || htBulk.Summary.SkippedDuplicate != 0 {
		t.Fatalf("unexpected S2 bulk summary: %+v", htBulk.Summary)
	}
	execs := e.getJobExecutions(t, bulkResp.ExternalJobID)
	if len(execs) != 1 || execs[0].Status != "done" || execs[0].ResponseCode == nil || *execs[0].ResponseCode != 200 {
		t.Fatalf("unexpected S2 job_executions: %+v", execs)
	}
	t.Logf("S2 PASS: immediate single + 3-event bulk replay delivered exactly once each")
}

// ---------------------------------------------------------------------------
// S3 — Fast Burst (<5s)
// ---------------------------------------------------------------------------
func (e *e2eEnv) runS3FastBurst(t *testing.T) {
	e.target.SetDelay(0)
	e.target.Reset()

	resp, body := e.doJSON(t, http.MethodPost,
		e.htServerURL+"/api/v1/events/"+e.eventIDs[0]+"/burst",
		map[string]any{"count": 5, "concurrency": 5},
		map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("fast burst status=%d body=%s", resp.StatusCode, body)
	}
	var burstResp struct {
		JobID         string `json:"job_id"`
		Mode          string `json:"mode"`
		ExternalJobID string `json:"external_job_id"`
	}
	mustUnmarshal(t, body, &burstResp)

	e.waitSchedulerJobStatus(t, burstResp.ExternalJobID, "done", 10*time.Second)
	htJob := e.waitHookTapJobStatus(t, burstResp.JobID, "completed", 5*time.Second)

	// Must have completed synchronously with 200 OK on attempt 1.
	execs := e.getJobExecutions(t, burstResp.ExternalJobID)
	if len(execs) != 1 || execs[0].Status != "done" || execs[0].ResponseCode == nil || *execs[0].ResponseCode != 200 {
		t.Fatalf("expected synchronous 200 OK on attempt 1 for fast burst, got %+v", execs)
	}
	if htJob.Summary.Dispatched != 5 || htJob.Summary.Succeeded != 5 || htJob.Summary.SkippedOffline != 0 {
		t.Fatalf("unexpected S3 burst summary: %+v", htJob.Summary)
	}
	if got := e.target.Count(); got != 5 {
		t.Fatalf("expected 5 target deliveries for fast burst, got %d", got)
	}

	// Verify lock:burst:* released and idem:burst:* == "done".
	e.assertBurstLockReleased(t, e.endpointID)
	e.assertBurstIdemValue(t, burstResp.JobID, "done")
	t.Logf("S3 PASS: fast burst sync 200 OK, dispatched=5 succeeded=5, lock released, idem=done")
}

// ---------------------------------------------------------------------------
// S4 — Long Burst (>10s, genuinely crossing Job-Scheduler's 10s callback timeout)
// ---------------------------------------------------------------------------
func (e *e2eEnv) runS4LongBurstOver10s(t *testing.T) {
	e.target.SetDelay(1100 * time.Millisecond)
	defer e.target.SetDelay(0)
	e.target.Reset()

	start := time.Now()
	resp, body := e.doJSON(t, http.MethodPost,
		e.htServerURL+"/api/v1/events/"+e.eventIDs[0]+"/burst",
		map[string]any{"count": 12, "concurrency": 1},
		map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("long burst status=%d body=%s", resp.StatusCode, body)
	}
	var burstResp struct {
		JobID         string `json:"job_id"`
		Mode          string `json:"mode"`
		ExternalJobID string `json:"external_job_id"`
	}
	mustUnmarshal(t, body, &burstResp)

	// Job-Scheduler MUST receive 202 Accepted around t=5s and mark the job done on attempt 1 (zero timeouts!).
	e.waitSchedulerJobStatus(t, burstResp.ExternalJobID, "done", 12*time.Second)
	schedDoneElapsed := time.Since(start)

	jsJob := e.getSchedulerJob(t, e.hooktapAPIKey, burstResp.ExternalJobID)
	if jsJob.Attempts != 1 {
		t.Fatalf("expected Job-Scheduler attempts=1 (zero timeout retries), got %d", jsJob.Attempts)
	}
	execs := e.getJobExecutions(t, burstResp.ExternalJobID)
	if len(execs) != 1 || execs[0].Status != "done" || execs[0].ResponseCode == nil || *execs[0].ResponseCode != 202 {
		t.Fatalf("expected 1 execution with 202 Accepted for long burst, got %+v", execs)
	}
	execDur := execs[0].FinishedAt.Sub(execs[0].StartedAt)
	if execDur < 4500*time.Millisecond || execDur >= 9500*time.Millisecond {
		t.Fatalf("expected callback duration around 5s (<10s timeout), got %v", execDur)
	}

	// HookTap MUST still be running in the background right after 202 Accepted.
	midJob := e.getHookTapJob(t, burstResp.JobID)
	if midJob.Status != "running" {
		t.Fatalf("expected HookTap job status=running immediately after 202 Accepted, got %q", midJob.Status)
	}

	// Wait for HookTap background execution to complete all 12 copies (~13.2s total).
	htJob := e.waitHookTapJobStatus(t, burstResp.JobID, "completed", 25*time.Second)
	totalElapsed := time.Since(start)
	if totalElapsed < 11*time.Second {
		t.Fatalf("expected long burst to genuinely cross 10s, finished too fast in %v", totalElapsed)
	}
	if htJob.Summary.Dispatched != 12 || htJob.Summary.Succeeded != 12 || htJob.Summary.Failed != 0 || htJob.Summary.SkippedOffline != 0 {
		t.Fatalf("unexpected S4 final burst summary: %+v", htJob.Summary)
	}
	if got := e.target.Count(); got != 12 {
		t.Fatalf("expected 12 target deliveries (100%% of long burst), got %d", got)
	}

	e.assertBurstLockReleased(t, e.endpointID)
	e.assertBurstIdemValue(t, burstResp.JobID, "done")
	t.Logf("S4 PASS: scheduler got 202 Accepted at +%v (exec=%v, attempts=1), HookTap completed 12/12 in background at +%v, lock released, idem=done",
		schedDoneElapsed.Round(time.Millisecond), execDur.Round(time.Millisecond), totalElapsed.Round(time.Millisecond))
}

// ---------------------------------------------------------------------------
// S5 — Retry Without Duplicate Replays
// ---------------------------------------------------------------------------
func (e *e2eEnv) runS5RetryWithoutDuplicateReplays(t *testing.T) {
	// Part (a): Direct re-delivery of validly signed callback while in-flight AND after completion.
	t.Run("a_DirectRedeliveryInFlightAndCompleted", func(t *testing.T) {
		e.target.SetDelay(600 * time.Millisecond)
		defer e.target.SetDelay(0)
		e.target.Reset()

		resp, body := e.doJSON(t, http.MethodPost,
			e.htServerURL+"/api/v1/events/"+e.eventIDs[0]+"/burst",
			map[string]any{"count": 4, "concurrency": 1},
			map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("start S5a burst status=%d body=%s", resp.StatusCode, body)
		}
		var burstResp struct {
			JobID         string `json:"job_id"`
			ExternalJobID string `json:"external_job_id"`
		}
		mustUnmarshal(t, body, &burstResp)

		// Wait until at least 1 copy has hit target (burst is actively in-flight).
		waitUntil(t, 8*time.Second, 50*time.Millisecond, "S5a burst in-flight", func() bool {
			return e.target.Count() >= 1
		})

		callbackPayload, _ := json.Marshal(map[string]any{
			"job_id":      burstResp.JobID,
			"user_id":     e.userID,
			"endpoint_id": e.endpointID,
			"event_id":    e.eventIDs[0],
			"count":       4,
			"concurrency": 1,
		})

		// Re-deliver validly signed callback while in-flight.
		dupResp, dupBody := e.postSignedCallback(t, e.htServerURL+"/internal/jobs/burst",
			e.hooktapSigningSecret, time.Now().UTC().Unix(), callbackPayload)
		if dupResp.StatusCode != http.StatusOK {
			t.Fatalf("in-flight duplicate callback status=%d body=%s", dupResp.StatusCode, dupBody)
		}
		var inFlightDup struct {
			Status    string `json:"status"`
			Duplicate bool   `json:"duplicate"`
		}
		mustUnmarshal(t, dupBody, &inFlightDup)
		if !inFlightDup.Duplicate || inFlightDup.Status != "running" {
			t.Fatalf("expected in-flight duplicate=true status=running, got %s", dupBody)
		}

		// Wait for full completion.
		e.waitSchedulerJobStatus(t, burstResp.ExternalJobID, "done", 15*time.Second)
		htJob := e.waitHookTapJobStatus(t, burstResp.JobID, "completed", 10*time.Second)
		if htJob.Summary.Succeeded != 4 || e.target.Count() != 4 {
			t.Fatalf("expected 4 deliveries after in-flight duplicate, target=%d summary=%+v", e.target.Count(), htJob.Summary)
		}

		// Re-deliver validly signed callback AFTER completion.
		postResp, postBody := e.postSignedCallback(t, e.htServerURL+"/internal/jobs/burst",
			e.hooktapSigningSecret, time.Now().UTC().Unix(), callbackPayload)
		if postResp.StatusCode != http.StatusOK {
			t.Fatalf("post-completion duplicate callback status=%d body=%s", postResp.StatusCode, postBody)
		}
		var postDup struct {
			Status    string `json:"status"`
			Duplicate bool   `json:"duplicate"`
			Summary   struct {
				Succeeded int `json:"succeeded"`
			} `json:"summary"`
		}
		mustUnmarshal(t, postBody, &postDup)
		if !postDup.Duplicate || postDup.Status != "completed" || postDup.Summary.Succeeded != 4 {
			t.Fatalf("expected post-completion duplicate=true status=completed succeeded=4, got %s", postBody)
		}
		if got := e.target.Count(); got != 4 {
			t.Fatalf("expected zero extra deliveries after post-completion duplicate, got %d", got)
		}
		t.Logf("S5a PASS: in-flight and post-completion signed duplicates returned duplicate=true with 0 extra target deliveries")
	})

	// Part (b1): Genuine Job-Scheduler retry after transient 503 hides attempt 1's success.
	t.Run("b1_GenuineSchedulerRetryAfterTransient503", func(t *testing.T) {
		e.target.SetDelay(0)
		e.target.Reset()

		var proxyCalls atomic.Int32
		var attempt2RespBody atomic.Value
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			callNum := proxyCalls.Add(1)
			raw, _ := io.ReadAll(r.Body)
			fwdReq, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, e.htServerURL+"/internal/jobs/burst", bytes.NewReader(raw))
			for k, vals := range r.Header {
				for _, v := range vals {
					fwdReq.Header.Add(k, v)
				}
			}
			fwdResp, err := e.httpClient.Do(fwdReq)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			respBytes, _ := io.ReadAll(fwdResp.Body)
			_ = fwdResp.Body.Close()

			if callNum == 1 {
				// Simulate ALB/network 503 AFTER HookTap already processed and delivered attempt 1.
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"injected transient 503"}`))
				return
			}
			attempt2RespBody.Store(string(respBytes))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(fwdResp.StatusCode)
			_, _ = w.Write(respBytes)
		}))
		defer proxy.Close()

		jobID := "job_s5b1_" + randomHex(t, 8)
		schedJobID := e.submitSchedulerJob(t, e.hooktapAPIKey, map[string]any{
			"type": "burst",
			"payload": map[string]any{
				"job_id":      jobID,
				"user_id":     e.userID,
				"endpoint_id": e.endpointID,
				"event_id":    e.eventIDs[0],
				"count":       3,
				"concurrency": 3,
			},
			"run_at":          time.Now().UTC().Format(time.RFC3339),
			"max_attempts":    4,
			"idempotency_key": "burst:" + jobID,
			"callback_url":    proxy.URL + "/internal/jobs/burst",
		})

		e.waitSchedulerJobStatus(t, schedJobID, "done", 15*time.Second)

		jsJob := e.getSchedulerJob(t, e.hooktapAPIKey, schedJobID)
		if jsJob.Attempts != 2 {
			t.Fatalf("expected Job-Scheduler attempts=2 (retry after 503), got %d", jsJob.Attempts)
		}
		execs := e.getJobExecutions(t, schedJobID)
		if len(execs) != 2 ||
			execs[0].Status != "failed" || execs[0].ResponseCode == nil || *execs[0].ResponseCode != 503 ||
			execs[1].Status != "done" || execs[1].ResponseCode == nil || *execs[1].ResponseCode != 200 {
			t.Fatalf("unexpected S5b1 job_executions: %+v", execs)
		}
		body2, _ := attempt2RespBody.Load().(string)
		var dup2 struct {
			Duplicate bool   `json:"duplicate"`
			Status    string `json:"status"`
		}
		mustUnmarshal(t, []byte(body2), &dup2)
		if !dup2.Duplicate || dup2.Status != "completed" {
			t.Fatalf("expected attempt 2 response duplicate=true status=completed, got %s", body2)
		}
		if got := e.target.Count(); got != 3 {
			t.Fatalf("expected exactly 3 target deliveries across scheduler retry (zero duplicates), got %d", got)
		}
		t.Logf("S5b1 PASS: Job-Scheduler retried after injected 503 (attempts=2), HookTap deduped attempt 2, target got exact 3 deliveries")
	})

	// Part (b2): Genuine Job-Scheduler retry after transient 409 lock contention before completion.
	t.Run("b2_GenuineSchedulerRetryAfterTransient409LockConflict", func(t *testing.T) {
		e.target.SetDelay(0)
		e.target.Reset()

		// Hold burst lock artificially so attempt 1 fails with 409 BURST_ALREADY_RUNNING.
		lockKey := "lock:burst:" + e.endpointID
		if err := e.htRDB.Set(context.Background(), lockKey, "competing_burst_job", 15*time.Second).Err(); err != nil {
			t.Fatalf("set competing burst lock: %v", err)
		}
		defer func() { _ = e.htRDB.Del(context.Background(), lockKey).Err() }()

		jobID := "job_s5b2_" + randomHex(t, 8)
		schedJobID := e.submitSchedulerJob(t, e.hooktapAPIKey, map[string]any{
			"type": "burst",
			"payload": map[string]any{
				"job_id":      jobID,
				"user_id":     e.userID,
				"endpoint_id": e.endpointID,
				"event_id":    e.eventIDs[0],
				"count":       3,
				"concurrency": 3,
			},
			"run_at":          time.Now().UTC().Format(time.RFC3339),
			"max_attempts":    4,
			"idempotency_key": "burst:" + jobID,
			"callback_url":    e.htServerURL + "/internal/jobs/burst",
		})

		// Wait for attempt 1 to fail with 409.
		waitUntil(t, 10*time.Second, 100*time.Millisecond, "S5b2 attempt 1 409 conflict", func() bool {
			execs := e.getJobExecutions(t, schedJobID)
			return len(execs) >= 1 && execs[0].Status == "failed" && execs[0].ResponseCode != nil && *execs[0].ResponseCode == 409
		})
		if got := e.target.Count(); got != 0 {
			t.Fatalf("expected 0 target deliveries during 409 conflict, got %d", got)
		}
		// Ensure HookTap released idem:burst:* on 409 so attempt 2 is NOT poisoned as duplicate.
		if exists, err := e.htRDB.Exists(context.Background(), "idem:burst:"+jobID).Result(); err != nil || exists != 0 {
			t.Fatalf("expected idem:burst:%s released after 409 conflict, exists=%d err=%v", jobID, exists, err)
		}

		// Release competing lock so attempt 2 succeeds cleanly.
		if err := e.htRDB.Del(context.Background(), lockKey).Err(); err != nil {
			t.Fatalf("release competing burst lock: %v", err)
		}

		e.waitSchedulerJobStatus(t, schedJobID, "done", 15*time.Second)
		execs := e.getJobExecutions(t, schedJobID)
		if len(execs) != 2 || execs[1].Status != "done" || execs[1].ResponseCode == nil || *execs[1].ResponseCode != 200 {
			t.Fatalf("expected attempt 2 to succeed with 200 after lock release, got %+v", execs)
		}
		if got := e.target.Count(); got != 3 {
			t.Fatalf("expected exactly 3 deliveries after retry recovery, got %d", got)
		}
		e.assertBurstLockReleased(t, e.endpointID)
		e.assertBurstIdemValue(t, jobID, "done")
		t.Logf("S5b2 PASS: Job-Scheduler retried after 409 lock conflict (attempts=2), HookTap executed cleanly once with exact 3 deliveries")
	})
}

// ---------------------------------------------------------------------------
// S6 — Security & Isolation Checks
// ---------------------------------------------------------------------------
func (e *e2eEnv) runS6SecurityAndIsolation(t *testing.T) {
	// (a) tenant-b API key submits job targeting HookTap /internal/jobs/retention -> HookTap rejects 401.
	t.Run("a_CrossTenantSigningIsolation401", func(t *testing.T) {
		schedJobID := e.submitSchedulerJob(t, e.tenantBAPIKey, map[string]any{
			"type":            "retention",
			"payload":         map[string]any{"trigger": "tenant-b-isolation"},
			"run_at":          time.Now().UTC().Format(time.RFC3339),
			"max_attempts":    1,
			"idempotency_key": "tenant-b-iso-" + randomHex(t, 6),
			"callback_url":    e.htServerURL + "/internal/jobs/retention",
		})
		e.waitSchedulerJobStatus(t, schedJobID, "dead", 10*time.Second)
		execs := e.getJobExecutions(t, schedJobID)
		if len(execs) != 1 || execs[0].Status != "failed" || execs[0].ResponseCode == nil || *execs[0].ResponseCode != 401 {
			t.Fatalf("expected tenant-b callback rejected with 401 Unauthorized, got %+v", execs)
		}
		t.Logf("S6a PASS: tenant-b signed callback rejected by HookTap with 401 Unauthorized")
	})

	// (b) Expired timestamp (>5m old) and tampered body rejected with 401 Unauthorized.
	t.Run("b_ExpiredTimestampAndTamperedBody401", func(t *testing.T) {
		expiredBody := []byte(`{"trigger":"expired"}`)
		expiredTS := time.Now().UTC().Add(-6 * time.Minute).Unix()
		resp, respBody := e.postSignedCallback(t, e.htServerURL+"/internal/jobs/retention",
			e.hooktapSigningSecret, expiredTS, expiredBody)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for expired timestamp, got %d body=%s", resp.StatusCode, respBody)
		}

		// Tampered body: sign original bytes, transmit modified bytes.
		origBody := []byte(`{"trigger":"original"}`)
		tamperedBody := []byte(`{"trigger":"tampered"}`)
		freshTS := time.Now().UTC().Unix()
		tsStr, sig := signHookTapWebhook(e.hooktapSigningSecret, freshTS, origBody)
		req, _ := http.NewRequest(http.MethodPost, e.htServerURL+"/internal/jobs/retention", bytes.NewReader(tamperedBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Scheduler-Timestamp", tsStr)
		req.Header.Set("X-Scheduler-Signature", sig)
		tResp, err := e.httpClient.Do(req)
		if err != nil {
			t.Fatalf("tampered callback request: %v", err)
		}
		tBody, _ := io.ReadAll(tResp.Body)
		_ = tResp.Body.Close()
		if tResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for tampered body, got %d body=%s", tResp.StatusCode, tBody)
		}
		t.Logf("S6b PASS: expired timestamp (>5m) and tampered body both rejected with 401 Unauthorized")
	})

	// (c) Revoked API key fails closed permanently without signing or making HTTP delivery.
	t.Run("c_RevokedAPIKeyFailsClosedPermanently", func(t *testing.T) {
		revokedName := "revoked-e2e-" + randomHex(t, 4)
		revokedAPIKey, _ := e.createAPIKey(t, revokedName)

		var callbackHits atomic.Int32
		trapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			callbackHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer trapSrv.Close()

		// Schedule 2s in the future so we can revoke BEFORE worker executes.
		schedJobID := e.submitSchedulerJob(t, revokedAPIKey, map[string]any{
			"type":            "retention",
			"payload":         map[string]any{"trigger": "revoked-key-test"},
			"run_at":          time.Now().UTC().Add(2 * time.Second).Format(time.RFC3339),
			"max_attempts":    4,
			"idempotency_key": "revoked-" + randomHex(t, 6),
			"callback_url":    trapSrv.URL + "/internal/jobs/retention",
		})

		tag, err := e.schedDB.Exec(context.Background(),
			"UPDATE api_keys SET revoked_at = NOW() WHERE client_name = $1", revokedName)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("revoke api_key %s: rows=%d err=%v", revokedName, tag.RowsAffected(), err)
		}

		e.waitSchedulerJobStatus(t, schedJobID, "dead", 12*time.Second)

		var attempts int
		var lastErr *string
		if err := e.schedDB.QueryRow(context.Background(),
			"SELECT attempts, last_error FROM jobs WHERE id = $1", schedJobID).Scan(&attempts, &lastErr); err != nil {
			t.Fatalf("query revoked job: %v", err)
		}
		if attempts != 1 {
			t.Fatalf("expected permanent fail-closed with attempts=1 (no retries), got %d", attempts)
		}
		execs := e.getJobExecutions(t, schedJobID)
		if len(execs) != 1 || execs[0].Status != "failed" || execs[0].ResponseCode != nil {
			t.Fatalf("expected 1 failed execution with NULL response_code (no HTTP call), got %+v", execs)
		}
		if hits := callbackHits.Load(); hits != 0 {
			t.Fatalf("revoked API key must NEVER send callback HTTP request, got %d hits", hits)
		}
		t.Logf("S6c PASS: revoked API key failed closed permanently (attempts=1, status=dead, 0 HTTP callbacks sent)")
	})

	// (d) SSRF blockedHosts rejects localhost and 169.254.169.254 even when ALLOW_PRIVATE_IPS=true.
	t.Run("d_SSRFBlockedHostsRejected400", func(t *testing.T) {
		blocked := []string{
			fmt.Sprintf("http://localhost:%d/internal/jobs/retention", e.htServerPort),
			"http://169.254.169.254/latest/meta-data/",
		}
		for _, badURL := range blocked {
			resp, body := e.doJSON(t, http.MethodPost, e.schedAPIURL+"/v1/jobs",
				map[string]any{
					"type":            "retention",
					"payload":         map[string]any{"trigger": "ssrf-check"},
					"run_at":          time.Now().UTC().Format(time.RFC3339),
					"max_attempts":    1,
					"idempotency_key": "ssrf-" + randomHex(t, 6),
					"callback_url":    badURL,
				},
				map[string]string{"Authorization": "Bearer " + e.hooktapAPIKey}, nil)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 Bad Request for blocked callback_url %q, got %d body=%s", badURL, resp.StatusCode, body)
			}
		}
		t.Logf("S6d PASS: localhost and 169.254.169.254 rejected 400 even with JOB_SCHEDULER_ALLOW_PRIVATE_IPS=true")
	})

	// (e) Production fail-closed startup guard: JOB_SCHEDULER_ENV=production + ALLOW_PRIVATE_IPS=true exits non-zero.
	t.Run("e_ProductionFailClosedStartupExit", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			bin  string
		}{
			{"api", e.jsAPIBin},
			{"worker", e.jsWorkerBin},
		} {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			cmd := exec.CommandContext(ctx, tc.bin)
			cmd.Dir = e.schedulerRoot
			cmd.Env = append(os.Environ(),
				"JOB_SCHEDULER_DB_DSN="+e.schedDSN,
				"REDIS_ADDR="+e.schedRedis,
				"API_PORT="+strconv.Itoa(pickFreePort(t, 14099)),
				"JOB_SCHEDULER_ENV=production",
				"JOB_SCHEDULER_ALLOW_PRIVATE_IPS=true",
			)
			out, err := cmd.CombinedOutput()
			cancel()
			if err == nil {
				t.Fatalf("%s unexpectedly exited 0 with JOB_SCHEDULER_ENV=production + ALLOW_PRIVATE_IPS=true; output=%s", tc.name, out)
			}
			if !strings.Contains(string(out), "JOB_SCHEDULER_ALLOW_PRIVATE_IPS") {
				t.Fatalf("%s failed without expected production guard message: err=%v out=%s", tc.name, err, out)
			}
		}
		t.Logf("S6e PASS: api and worker exit non-zero immediately with JOB_SCHEDULER_ENV=production + ALLOW_PRIVATE_IPS=true")
	})
}

// ---------------------------------------------------------------------------
// S7 — Cron Retention Sweep + DISPATCHER=redis Regression
// ---------------------------------------------------------------------------
func (e *e2eEnv) runS7CronRetentionAndRedisRegression(t *testing.T) {
	t.Run("a_CronRetentionSweepSigned200", func(t *testing.T) {
		// Seed an expired event in HookTap Postgres so we prove real retention deletion.
		var expiredEventID string
		err := e.htDB.QueryRow(context.Background(), `
			INSERT INTO events (
				endpoint_id, method, subpath, query_string, headers_json,
				raw_body, body_size_bytes, content_type, source_ip, delivery_state,
				received_at, expires_at
			) VALUES (
				$1, 'POST', '', '', '{}'::jsonb,
				'{"expired":true}'::bytea, 16, 'application/json', '127.0.0.1', 'captured',
				NOW() - INTERVAL '2 hours', NOW() - INTERVAL '1 hour'
			) RETURNING id`, e.endpointID).Scan(&expiredEventID)
		if err != nil {
			t.Fatalf("seed expired event: %v", err)
		}

		// Register cron job under hooktap-e2e API key.
		resp, body := e.doJSON(t, http.MethodPost, e.schedAPIURL+"/v1/cron-jobs",
			map[string]any{
				"cron_expression": "*/1 * * * *",
				"job_template": map[string]any{
					"type":         "retention",
					"payload":      map[string]any{"trigger": "cron"},
					"max_attempts": 2,
					"callback_url": e.htServerURL + "/internal/jobs/retention",
				},
			},
			map[string]string{"Authorization": "Bearer " + e.hooktapAPIKey}, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create cron job status=%d body=%s", resp.StatusCode, body)
		}
		var cronResp struct {
			ID int64 `json:"id"`
		}
		mustUnmarshal(t, body, &cronResp)

		defer func() {
			_, _ = e.doJSON(t, http.MethodPatch, fmt.Sprintf("%s/v1/cron-jobs/%d", e.schedAPIURL, cronResp.ID),
				map[string]any{"enabled": false},
				map[string]string{"Authorization": "Bearer " + e.hooktapAPIKey}, nil)
		}()

		// Verify cron_jobs.api_key_id matches hooktap-e2e's API key ID.
		var hooktapKeyID, cronKeyID string
		if err := e.schedDB.QueryRow(context.Background(),
			"SELECT id::text FROM api_keys WHERE client_name = 'hooktap-e2e'").Scan(&hooktapKeyID); err != nil {
			t.Fatalf("query hooktap-e2e api_key id: %v", err)
		}
		if err := e.schedDB.QueryRow(context.Background(),
			"SELECT COALESCE(api_key_id::text, '') FROM cron_jobs WHERE id = $1", cronResp.ID).Scan(&cronKeyID); err != nil {
			t.Fatalf("query cron_jobs.api_key_id: %v", err)
		}
		if cronKeyID != hooktapKeyID {
			t.Fatalf("expected cron_jobs.api_key_id=%s, got %q", hooktapKeyID, cronKeyID)
		}

		// Advance next_run_at so scheduler fires on the next 200ms tick without waiting up to 60s.
		if _, err := e.schedDB.Exec(context.Background(),
			"UPDATE cron_jobs SET next_run_at = NOW() - INTERVAL '1 second' WHERE id = $1", cronResp.ID); err != nil {
			t.Fatalf("advance cron next_run_at: %v", err)
		}

		// Wait for scheduler to spawn a retention job with propagated api_key_id and worker to sign & complete it.
		var spawnedJobID string
		waitUntil(t, 15*time.Second, 150*time.Millisecond, "cron retention job spawned and done", func() bool {
			var status string
			qErr := e.schedDB.QueryRow(context.Background(), `
				SELECT id::text, status
				FROM jobs
				WHERE type = 'retention' AND api_key_id = $1::uuid
				ORDER BY created_at DESC
				LIMIT 1`, hooktapKeyID).Scan(&spawnedJobID, &status)
			return qErr == nil && status == "done"
		})

		execs := e.getJobExecutions(t, spawnedJobID)
		if len(execs) < 1 || execs[len(execs)-1].Status != "done" || execs[len(execs)-1].ResponseCode == nil || *execs[len(execs)-1].ResponseCode != 200 {
			t.Fatalf("expected signed cron retention execution 200 OK, got %+v", execs)
		}

		// Confirm expired event was actually swept by HookTap retention handler.
		var remaining int
		if err := e.htDB.QueryRow(context.Background(),
			"SELECT COUNT(*) FROM events WHERE id = $1", expiredEventID).Scan(&remaining); err != nil {
			t.Fatalf("check expired event deleted: %v", err)
		}
		if remaining != 0 {
			t.Fatalf("expected expired event %s deleted by retention sweep, still exists", expiredEventID)
		}
		t.Logf("S7a PASS: cron job %d spawned signed retention job %s -> 200 OK, expired event deleted", cronResp.ID, spawnedJobID)
	})

	t.Run("b_DispatcherRedisRegression", func(t *testing.T) {
		redisPort := pickFreePort(t, 18082)
		redisURL := fmt.Sprintf("http://127.0.0.1:%d", redisPort)
		htRedisEnv := append(os.Environ(),
			"APP_ENV=test",
			"DEV_LOGIN_BYPASS=true",
			"SERVER_PORT="+strconv.Itoa(redisPort),
			"DATABASE_URL="+e.htDSN,
			"REDIS_URL=redis://"+e.htRedisAddr+"/1",
			"MIGRATIONS_DIR="+filepath.Join(e.hooktapRoot, "migrations"),
			"WEB_ORIGIN=http://127.0.0.1:3000",
			"INGRESS_BASE_URL="+redisURL,
			"DISPATCHER=redis",
			"SCHEDULER_WEBHOOK_SECRET="+e.hooktapSigningSecret,
			"SERVER_PUBLIC_URL="+redisURL,
		)
		proc := startProcess(t, "ht-server-redis-mode", e.hooktapRoot, e.htServerBin, nil, htRedisEnv)
		defer proc.Stop()

		waitHTTPStatus(t, redisURL+"/api/v1/healthz", http.StatusOK, 15*time.Second)

		// Schedule a 1s delayed replay under DISPATCHER=redis and verify local worker executes it cleanly.
		resp, body := e.doJSON(t, http.MethodPost,
			redisURL+"/api/v1/events/"+e.eventIDs[0]+"/schedule-replay",
			map[string]any{"delay_sec": 1},
			map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("redis-mode schedule-replay status=%d body=%s", resp.StatusCode, body)
		}
		var schedResp struct {
			JobID string `json:"job_id"`
			Mode  string `json:"mode"`
		}
		mustUnmarshal(t, body, &schedResp)
		if schedResp.Mode != "redis" {
			t.Fatalf("expected mode=redis, got %q", schedResp.Mode)
		}

		waitUntil(t, 10*time.Second, 150*time.Millisecond, "DISPATCHER=redis job completed", func() bool {
			r, b := e.doJSON(t, http.MethodGet, redisURL+"/api/v1/jobs/"+schedResp.JobID,
				nil, map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
			if r.StatusCode != http.StatusOK {
				return false
			}
			var job struct {
				Status string `json:"status"`
				Mode   string `json:"mode"`
			}
			_ = json.Unmarshal(b, &job)
			return job.Status == "completed" && job.Mode == "redis"
		})
		t.Logf("S7b PASS: HookTap DISPATCHER=redis booted healthy and executed local delayed replay job %s", schedResp.JobID)
	})
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type schedulerJobDTO struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Status   string `json:"status"`
	Attempts int    `json:"attempts"`
}

type jobExecutionRow struct {
	AttemptNumber int
	StartedAt     time.Time
	FinishedAt    time.Time
	Status        string
	Error         *string
	ResponseCode  *int
}

type hookTapJobDTO struct {
	JobID   string `json:"job_id"`
	Status  string `json:"status"`
	Mode    string `json:"mode"`
	Error   string `json:"error"`
	Summary struct {
		Requested        int `json:"requested"`
		Dispatched       int `json:"dispatched"`
		Succeeded        int `json:"succeeded"`
		Failed           int `json:"failed"`
		SkippedOffline   int `json:"skipped_offline"`
		SkippedDuplicate int `json:"skipped_duplicate"`
	} `json:"summary"`
}

func (e *e2eEnv) submitSchedulerJob(t *testing.T, apiKey string, payload map[string]any) string {
	t.Helper()
	resp, body := e.doJSON(t, http.MethodPost, e.schedAPIURL+"/v1/jobs", payload,
		map[string]string{"Authorization": "Bearer " + apiKey}, nil)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/jobs status=%d body=%s", resp.StatusCode, body)
	}
	var out struct {
		ID string `json:"id"`
	}
	mustUnmarshal(t, body, &out)
	if out.ID == "" {
		t.Fatalf("empty scheduler job id: %s", body)
	}
	return out.ID
}

func (e *e2eEnv) getSchedulerJob(t *testing.T, apiKey, jobID string) schedulerJobDTO {
	t.Helper()
	resp, body := e.doJSON(t, http.MethodGet, e.schedAPIURL+"/v1/jobs/"+jobID, nil,
		map[string]string{"Authorization": "Bearer " + apiKey}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/jobs/%s status=%d body=%s", jobID, resp.StatusCode, body)
	}
	var out schedulerJobDTO
	mustUnmarshal(t, body, &out)
	return out
}

func (e *e2eEnv) waitSchedulerJobStatus(t *testing.T, jobID, wantStatus string, timeout time.Duration) {
	t.Helper()
	var lastStatus string
	var lastErr *string
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := e.schedDB.QueryRow(context.Background(),
			"SELECT status, last_error FROM jobs WHERE id = $1", jobID).Scan(&lastStatus, &lastErr)
		if err == nil && lastStatus == wantStatus {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	errStr := ""
	if lastErr != nil {
		errStr = *lastErr
	}
	t.Fatalf("timed out waiting for scheduler job %s status=%q (last=%q last_error=%q)", jobID, wantStatus, lastStatus, errStr)
}

func (e *e2eEnv) getJobExecutions(t *testing.T, jobID string) []jobExecutionRow {
	t.Helper()
	rows, err := e.schedDB.Query(context.Background(), `
		SELECT attempt_number, started_at, COALESCE(finished_at, started_at), status, error, response_code
		FROM job_executions
		WHERE job_id = $1
		ORDER BY attempt_number ASC`, jobID)
	if err != nil {
		t.Fatalf("query job_executions(%s): %v", jobID, err)
	}
	defer rows.Close()
	var out []jobExecutionRow
	for rows.Next() {
		var r jobExecutionRow
		if err := rows.Scan(&r.AttemptNumber, &r.StartedAt, &r.FinishedAt, &r.Status, &r.Error, &r.ResponseCode); err != nil {
			t.Fatalf("scan job_execution: %v", err)
		}
		out = append(out, r)
	}
	return out
}

func (e *e2eEnv) getHookTapJob(t *testing.T, jobID string) hookTapJobDTO {
	t.Helper()
	resp, body := e.doJSON(t, http.MethodGet, e.htServerURL+"/api/v1/jobs/"+jobID, nil,
		map[string]string{"Authorization": "Bearer " + e.cliToken}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/jobs/%s status=%d body=%s", jobID, resp.StatusCode, body)
	}
	var out hookTapJobDTO
	mustUnmarshal(t, body, &out)
	return out
}

func (e *e2eEnv) waitHookTapJobStatus(t *testing.T, jobID, wantStatus string, timeout time.Duration) hookTapJobDTO {
	t.Helper()
	var last hookTapJobDTO
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		last = e.getHookTapJob(t, jobID)
		if last.Status == wantStatus {
			return last
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for HookTap job %s status=%q (last=%+v)", jobID, wantStatus, last)
	return last
}

func (e *e2eEnv) assertBurstLockReleased(t *testing.T, endpointID string) {
	t.Helper()
	exists, err := e.htRDB.Exists(context.Background(), "lock:burst:"+endpointID).Result()
	if err != nil {
		t.Fatalf("check lock:burst:%s: %v", endpointID, err)
	}
	if exists != 0 {
		t.Fatalf("expected lock:burst:%s to be released, but still exists", endpointID)
	}
}

func (e *e2eEnv) assertBurstIdemValue(t *testing.T, jobID, want string) {
	t.Helper()
	val, err := e.htRDB.Get(context.Background(), "idem:burst:"+jobID).Result()
	if err != nil {
		t.Fatalf("get idem:burst:%s: %v", jobID, err)
	}
	if val != want {
		t.Fatalf("expected idem:burst:%s == %q, got %q", jobID, want, val)
	}
}

func signHookTapWebhook(secret string, unixTS int64, rawBody []byte) (string, string) {
	ts := strconv.FormatInt(unixTS, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return ts, "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (e *e2eEnv) postSignedCallback(t *testing.T, url, secret string, unixTS int64, rawBody []byte) (*http.Response, []byte) {
	t.Helper()
	ts, sig := signHookTapWebhook(secret, unixTS, rawBody)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(rawBody))
	if err != nil {
		t.Fatalf("new signed callback req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Scheduler-Timestamp", ts)
	req.Header.Set("X-Scheduler-Signature", sig)
	resp, err := e.httpClient.Do(req)
	if err != nil {
		t.Fatalf("do signed callback %s: %v", url, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, body
}

func (e *e2eEnv) doJSON(t *testing.T, method, url string, payload any, headers map[string]string, ck *http.Cookie) (*http.Response, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal json: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, url, err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if ck != nil {
		req.AddCookie(ck)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		t.Fatalf("http %s %s: %v", method, url, err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, b
}

func resolveHookTapRoot(t *testing.T) string {
	t.Helper()
	if v := strings.TrimSpace(os.Getenv("HOOKTAP_REPO_DIR")); v != "" {
		return v
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

func resolveSchedulerRoot(t *testing.T, hooktapRoot string) string {
	t.Helper()
	if v := strings.TrimSpace(os.Getenv("JOB_SCHEDULER_REPO_DIR")); v != "" {
		return v
	}
	candidate := filepath.Join(filepath.Dir(hooktapRoot), "Job-Scheduler")
	if _, err := os.Stat(filepath.Join(candidate, "go.mod")); err != nil {
		t.Fatalf("Job-Scheduler repo not found at %s (set JOB_SCHEDULER_REPO_DIR): %v", candidate, err)
	}
	return candidate
}

func buildBinary(t *testing.T, dir, outPath, pkg string) string {
	t.Helper()
	runCmdChecked(t, dir, nil, "go", "build", "-o", outPath, pkg)
	return outPath
}

func runCmdChecked(t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("command failed: %s %s (dir=%s): %v\n%s", name, strings.Join(args, " "), dir, err, out)
	}
	return string(out)
}

func startDockerContainer(t *testing.T, name string, args []string) {
	t.Helper()
	runCmdChecked(t, ".", nil, "docker", args...)
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", name).Run()
	})
}

func waitPostgres(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	deadline := time.Now().Add(25 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		pool, err := pgxpool.New(ctx, dsn)
		if err == nil {
			if pErr := pool.Ping(ctx); pErr == nil {
				cancel()
				return pool
			} else {
				lastErr = pErr
				pool.Close()
			}
		} else {
			lastErr = err
		}
		cancel()
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("postgres not ready (%s): %v", dsn, lastErr)
	return nil
}

func waitRedis(t *testing.T, addr string, db int) *redis.Client {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: addr, DB: db})
	deadline := time.Now().Add(15 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
		if err := rdb.Ping(ctx).Err(); err == nil {
			cancel()
			return rdb
		} else {
			lastErr = err
		}
		cancel()
		time.Sleep(200 * time.Millisecond)
	}
	_ = rdb.Close()
	t.Fatalf("redis not ready (%s): %v", addr, lastErr)
	return nil
}

func waitHTTPStatus(t *testing.T, url string, want int, timeout time.Duration) {
	t.Helper()
	cli := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := cli.Get(url)
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == want {
				return
			}
			lastErr = fmt.Errorf("status=%d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("endpoint %s did not return %d within %v (last=%v)", url, want, timeout, lastErr)
}

func waitUntil(t *testing.T, timeout, interval time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(interval)
	}
	t.Fatalf("timed out waiting for %s after %v", desc, timeout)
}

func listenPreferred(preferred int) (net.Listener, error) {
	if preferred > 0 {
		if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", preferred)); err == nil {
			return ln, nil
		}
	}
	return net.Listen("tcp", "127.0.0.1:0")
}

func pickFreePort(t *testing.T, preferred int) int {
	t.Helper()
	ln, err := listenPreferred(preferred)
	if err != nil {
		t.Fatalf("pickFreePort(%d): %v", preferred, err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	_ = ln.Close()
	if !ok {
		t.Fatalf("unexpected listener addr type")
	}
	return addr.Port
}

func randomHex(t *testing.T, nBytes int) string {
	t.Helper()
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b)
}

func mustUnmarshal(t *testing.T, raw []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatalf("unmarshal json (%s): %v", string(raw), err)
	}
}

var _ = errors.Is
