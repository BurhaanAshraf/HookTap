package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"

	"github.com/hooktap/hooktap/services/server/internal/config"
	"github.com/hooktap/hooktap/services/server/internal/crypto"
	"github.com/hooktap/hooktap/services/server/internal/db"
	"github.com/hooktap/hooktap/services/server/internal/handler"
	"github.com/hooktap/hooktap/services/server/internal/ingress"
	"github.com/hooktap/hooktap/services/server/internal/sse"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	if _, err := crypto.NewCipher(cfg.EncryptionKey); err != nil {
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
	rateLimiter := ingress.NewRedisRateLimiter(rdb)
	publisher := ingress.NewRedisEventPublisher(rdb)

	ingressHandler := ingress.NewHandler(repo, rateLimiter, publisher, cfg.MaxBodyBytes, cfg.EventRetentionDays)
	healthHandler := handler.NewHealthHandler(pool, rdb)
	sandboxHandler := handler.NewSandboxHandler(repo, rateLimiter, cfg.IngressBaseURL)
	eventsHandler := handler.NewEventsHandler(repo)
	sseHandler := sse.NewStreamHandler(repo, rdb)

	router := gin.New()
	router.Use(gin.Logger(), gin.Recovery())
	router.Use(corsMiddleware(cfg.WebOrigin))
	router.Use(ingress.WildcardSubdomainMiddleware(cfg.WildcardIngressDomain, ingressHandler))

	// L7 Webhook Ingress
	router.Any("/in/:slug", ingressHandler.Handle)
	router.Any("/in/:slug/*subpath", ingressHandler.Handle)

	// REST API & SSE
	v1 := router.Group("/api/v1")
	{
		v1.GET("/healthz", healthHandler.Healthz)
		v1.POST("/sandbox", sandboxHandler.Create)
		v1.GET("/endpoints/:id/stream", sseHandler.Stream)
		v1.GET("/endpoints/:id/events", eventsHandler.ListByEndpoint)
		v1.GET("/events/:id", eventsHandler.GetByID)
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
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Printf("server shutdown error: %v", err)
		os.Exit(1)
	}
}

func corsMiddleware(allowedOrigin string) gin.HandlerFunc {
	return func(c *gin.Context) {
		origin := c.GetHeader("Origin")
		if origin != "" && origin == allowedOrigin {
			c.Header("Access-Control-Allow-Origin", origin)
			c.Header("Access-Control-Allow-Credentials", "true")
			c.Header("Access-Control-Allow-Headers", "Content-Type, Authorization")
			c.Header("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
		}
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}
