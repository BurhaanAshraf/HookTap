package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/hooktap/hooktap/services/server/internal/auth"
	"github.com/hooktap/hooktap/services/server/internal/config"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/dispatcher"
	"github.com/hooktap/hooktap/services/server/internal/handler"
	"github.com/hooktap/hooktap/services/server/internal/ingress"
	"github.com/hooktap/hooktap/services/server/internal/jobs"
	"github.com/hooktap/hooktap/services/server/internal/ratelimit"
	"github.com/hooktap/hooktap/services/server/internal/sse"
	"github.com/hooktap/hooktap/services/server/internal/tunnel"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	cipher, err := crypto.NewCipher(cfg.EncryptionKey)
	if err != nil {
		log.Fatalf("init crypto cipher: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("connect postgres: %v", err)
	}
	defer pool.Close()

	if err := db.RunMigrations(ctx, pool, cfg.MigrationsDir); err != nil {
		log.Fatalf("run migrations: %v", err)
	}
	log.Printf("migrations applied from %s", cfg.MigrationsDir)

	redisOpts, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		log.Fatalf("parse redis url: %v", err)
	}
	rdb := redis.NewClient(redisOpts)
	defer rdb.Close()

	pingCtx, pingCancel := context.WithTimeout(ctx, 5*time.Second)
	if err := rdb.Ping(pingCtx).Err(); err != nil {
		pingCancel()
		log.Fatalf("connect redis: %v", err)
	}
	pingCancel()

	if cfg.AppEnv == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	repo := db.NewRepository(pool)
	rateLimiter := ratelimit.NewRedisRateLimiter(rdb)
	publisher := ingress.NewRedisEventPublisher(rdb)
	ghClient := auth.NewHTTPGitHubClient(cfg.GitHubClientID, cfg.GitHubClientSecret)

	presenceStore := tunnel.NewRedisPresenceStore(rdb)
	bufferTTL := time.Duration(cfg.EventRetentionDays) * 24 * time.Hour
	bufferStore := tunnel.NewRedisBufferStore(rdb, cfg.BufferMaxEvents, bufferTTL)

	var drainer *tunnel.Drainer
	tunnelHub := tunnel.NewHub(repo, repo, presenceStore, tunnel.HubOptions{
		ForwardTimeout: time.Duration(cfg.ForwardTimeoutMS) * time.Millisecond,
		MaxBodyBytes:   cfg.MaxBodyBytes,
		OriginPatterns: tunnel.OriginPatternsFromURLs(cfg.WebOrigin),
		OnConnect: func(endpointID string) {
			if drainer != nil {
				drainer.Trigger(endpointID)
			}
		},
	})
	drainer = tunnel.NewDrainer(tunnelHub, bufferStore, repo, publisher, tunnel.DrainerOptions{})

	authHandler := auth.NewHandler(repo, cipher, ghClient, auth.Options{
		AppEnv:                       cfg.AppEnv,
		WebOrigin:                    cfg.WebOrigin,
		SessionSecret:                cfg.SessionSecret,
		GitHubClientID:               cfg.GitHubClientID,
		GitHubCallbackURL:            cfg.GitHubCallbackURL,
		DevLoginBypass:               cfg.DevLoginBypass,
		DeviceStartRateLimitPerHr:    cfg.DeviceStartRateLimitPerHr,
		DevicePollRateLimitPerMin:    cfg.DevicePollRateLimitPerMin,
		DeviceApproveRateLimitPerMin: cfg.DeviceApproveRateLimitPerMin,
		DeviceApproveMaxFailures:     cfg.DeviceApproveMaxFailures,
		DeviceApproveLockoutWindow:   time.Duration(cfg.DeviceApproveLockoutSec) * time.Second,
	}).WithRateLimiter(rateLimiter)
	ingressHandler := ingress.NewHandler(repo, rateLimiter, publisher, cfg.MaxBodyBytes, cfg.EventRetentionDays).
		WithTunnelForwarder(tunnelHub, repo).
		WithOfflineBuffer(bufferStore).
		WithCipher(cipher).
		WithIngressHostGuard(cfg.IngressPublicDomain, cfg.WildcardIngressDomain).
		WithIngressLimits(cfg.IngressRateLimitPerEndpointPerMin, cfg.IngressRateLimitPerIPPerMin, cfg.MaxEventsPerEndpointPerDay).
		WithStripeTimestampTolerance(time.Duration(cfg.StripeTimestampToleranceSec) * time.Second)
	healthHandler := handler.NewHealthHandler(pool, rdb)
	sandboxHandler := handler.NewSandboxHandler(repo, rateLimiter, cfg.IngressBaseURL)
	endpointsHandler := handler.NewEndpointsHandler(repo, cipher, cfg.IngressBaseURL).
		WithTunnelStatus(tunnelHub).
		WithTunnelDisconnector(tunnelHub).
		WithBufferCounter(bufferStore).
		WithBufferClearer(bufferStore)
	eventsHandler := handler.NewEventsHandler(repo)
	replaysHandler := handler.NewReplaysHandler(repo, tunnelHub, cipher, cfg.MaxBodyBytes)
	sseHandler := sse.NewStreamHandler(repo, rdb)

	jobDispatcher, queueConsumer, err := dispatcher.NewFromConfig(cfg, rdb)
	if err != nil {
		log.Fatalf("init job dispatcher: %v", err)
	}
	jobState := jobs.NewRedisStateStore(rdb)
	jobExecutor := jobs.NewExecutor(repo, repo, tunnelHub, jobState)
	internalJobsHandler := jobs.NewHandler(jobExecutor)
	jobsAPIHandler := handler.NewJobsHandler(repo, tunnelHub, jobDispatcher, jobState, rateLimiter)

	var jobWorker *jobs.Worker
	if queueConsumer != nil {
		jobWorker = jobs.NewWorker(queueConsumer, jobExecutor, jobs.WorkerOptions{
			MaxConcurrentJobs: jobs.DefaultMaxConcurrentJobs,
			PromoteInterval:   jobs.DefaultPromoteInterval,
			PopTimeout:        jobs.DefaultPopTimeout,
			RetentionInterval: jobs.DefaultRetentionInterval,
		})
		jobWorker.Start()
	}

	router := gin.New()
	if err := router.SetTrustedProxies(cfg.TrustedProxies); err != nil {
		log.Fatalf("set trusted proxies: %v", err)
	}
	router.Use(gin.Logger(), gin.Recovery())
	router.Use(corsMiddleware(cfg.WebOrigin))
	router.Use(ingress.WildcardSubdomainMiddleware(cfg.WildcardIngressDomain, ingressHandler))

	// L7 Webhook Ingress
	router.Any("/in/:slug", ingressHandler.Handle)
	router.Any("/in/:slug/*subpath", ingressHandler.Handle)

	// Multiplexed CLI WebSocket Tunnel
	router.GET("/ws/tunnel", tunnelHub.ServeWS)

	// REST API & SSE
	v1 := router.Group("/api/v1")
	{
		v1.GET("/healthz", healthHandler.Healthz)
		v1.POST("/sandbox", sandboxHandler.Create)

		jsonBodyLimit := handler.MaxJSONBodyMiddleware(handler.DefaultMaxJSONBodyBytes)

		// Auth (GitHub OAuth + CLI Device Code)
		authGroup := v1.Group("/auth")
		{
			authGroup.GET("/github/login", authHandler.GitHubLogin)
			authGroup.GET("/github/callback", authHandler.GitHubCallback)
			authGroup.POST("/logout", authHandler.Logout)
			authGroup.GET("/me", authHandler.RequireAuth(), authHandler.Me)
			authGroup.POST("/device/start", authHandler.DeviceStart)
			authGroup.POST("/device/approve", jsonBodyLimit, authHandler.RequireSession(), authHandler.DeviceApprove)
			authGroup.POST("/device/deny", jsonBodyLimit, authHandler.RequireSession(), authHandler.DeviceDeny)
			authGroup.POST("/device/poll", jsonBodyLimit, authHandler.DevicePoll)
			if cfg.AppEnv == "test" && cfg.DevLoginBypass {
				authGroup.POST("/dev-login", jsonBodyLimit, authHandler.DevLogin)
			}
		}

		// Authenticated Endpoint CRUD
		endpointsGroup := v1.Group("/endpoints", authHandler.RequireAuth())
		{
			endpointsGroup.GET("", endpointsHandler.List)
			endpointsGroup.POST("", jsonBodyLimit, endpointsHandler.Create)
			endpointsGroup.GET("/:id", endpointsHandler.GetByID)
			endpointsGroup.PATCH("/:id", jsonBodyLimit, endpointsHandler.Patch)
			endpointsGroup.DELETE("/:id", endpointsHandler.Delete)
		}

		// Events, Attempts & SSE (public for sandbox endpoints; owner-only for user endpoints)
		v1.GET("/endpoints/:id/stream", authHandler.OptionalAuth(), sseHandler.Stream)
		v1.GET("/endpoints/:id/events", authHandler.OptionalAuth(), eventsHandler.ListByEndpoint)
		v1.GET("/events/:id", authHandler.OptionalAuth(), eventsHandler.GetByID)
		v1.GET("/events/:id/attempts", authHandler.OptionalAuth(), replaysHandler.ListAttempts)
		v1.POST("/events/:id/replay", authHandler.RequireAuth(), replaysHandler.Replay)

		// Chunk 6: Scheduled Replay, Bulk Replay, Burst Testing & Job Status
		v1.POST("/events/:id/schedule-replay", jsonBodyLimit, authHandler.RequireAuth(), jobsAPIHandler.ScheduleReplay)
		v1.POST("/endpoints/:id/bulk-replay", jsonBodyLimit, authHandler.RequireAuth(), jobsAPIHandler.BulkReplay)
		v1.POST("/events/:id/burst", jsonBodyLimit, authHandler.RequireAuth(), jobsAPIHandler.Burst)
		v1.GET("/jobs/:job_id", authHandler.RequireAuth(), jobsAPIHandler.GetJob)
	}

	// Internal Job Webhooks (HMAC-SHA256 authenticated via SCHEDULER_WEBHOOK_SECRET)
	internalJobs := router.Group(
		"/internal/jobs",
		jobs.VerifyWebhookMiddleware(cfg.SchedulerWebhookSecret, time.Now, jobs.DefaultMaxWebhookBodyBytes),
	)
	{
		internalJobs.POST("/replay", internalJobsHandler.Replay)
		internalJobs.POST("/burst", internalJobsHandler.Burst)
		internalJobs.POST("/retention", internalJobsHandler.Retention)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.ServerPort,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("hooktap server listening on :%s (env=%s)", cfg.ServerPort, cfg.AppEnv)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen and serve: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down hooktap server...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := internalJobsHandler.Shutdown(shutdownCtx); err != nil {
		log.Printf("internal jobs handler shutdown error: %v", err)
	}
	if err := jobWorker.Shutdown(shutdownCtx); err != nil {
		log.Printf("job worker shutdown error: %v", err)
	}
	if err := drainer.Shutdown(shutdownCtx); err != nil {
		log.Printf("tunnel drainer shutdown error: %v", err)
	}
	if err := tunnelHub.Shutdown(shutdownCtx); err != nil {
		log.Printf("tunnel hub shutdown error: %v", err)
	}
	sseHandler.Shutdown()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("server shutdown error: %v", err)
		os.Exit(1)
	}
}

func corsMiddleware(allowedOrigin string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Vary", "Origin")
		origin := c.GetHeader("Origin")
		if origin != "" && origin == allowedOrigin {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization")
			c.Header("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
		}
		if c.Request.Method == http.MethodOptions {
			// Never swallow HTTP OPTIONS webhooks destined for /in/:slug (unless it is an explicit browser CORS preflight).
			isIngressPath := strings.HasPrefix(c.Request.URL.Path, "/in/")
			isCORSPreflight := origin != "" && c.GetHeader("Access-Control-Request-Method") != ""
			if !isIngressPath || isCORSPreflight {
				c.AbortWithStatus(http.StatusNoContent)
				return
			}
		}
		c.Next()
	}
}
