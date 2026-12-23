package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Shalom-Karr/ContentFilter-v2/backend/internal/api"
	"github.com/Shalom-Karr/ContentFilter-v2/backend/internal/middleware"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	databaseURL := envOrDefault("DATABASE_URL", "postgres://localhost:5432/contentfilter")
	jwtSecret := envOrDefault("JWT_SECRET", "change-me-in-production")
	serverSecret := envOrDefault("SERVER_SECRET", "change-me-server-secret")
	port := envOrDefault("PORT", "8080")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		slog.Error("failed to parse database URL", "error", err)
		os.Exit(1)
	}
	poolConfig.MaxConns = 20

	db, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		slog.Error("failed to connect to database", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	if err := db.Ping(ctx); err != nil {
		slog.Error("failed to ping database", "error", err)
		os.Exit(1)
	}
	slog.Info("connected to database")

	authHandler := &api.AuthHandler{DB: db, JWTSecret: jwtSecret}
	deviceHandler := &api.DeviceHandler{DB: db}
	blocklistHandler := &api.BlocklistHandler{DB: db}
	uninstallHandler := &api.UninstallHandler{DB: db, ServerSecret: serverSecret}
	pinHandler := &api.PinHandler{DB: db}

	r := chi.NewRouter()

	r.Use(chimw.RequestID)
	r.Use(chimw.RealIP)
	r.Use(middleware.RequestLogger)
	r.Use(middleware.RateLimit(100))
	r.Use(chimw.Recoverer)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type", "X-Device-ID", "X-Device-Signature", "X-Device-Timestamp"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: false,
		MaxAge:           300,
	}))

	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"ok"}`))
	})

	r.Route("/api", func(r chi.Router) {
		// Public auth routes
		r.Post("/auth/register", authHandler.Register)
		r.Post("/auth/login", authHandler.Login)

		// Device-authenticated routes
		r.Group(func(r chi.Router) {
			r.Use(middleware.DeviceAuth(db))
			r.Post("/devices/register", deviceHandler.Register)
			r.Post("/devices/{id}/validate", deviceHandler.Validate)
			r.Get("/devices/{id}/settings", deviceHandler.GetSettings)
			r.Post("/devices/{id}/heartbeat", deviceHandler.Heartbeat)
			r.Post("/devices/{id}/logs", deviceHandler.UploadLogs)
			r.Post("/uninstall/challenge", uninstallHandler.CreateChallenge)
			r.Post("/devices/{id}/verify-pin", pinHandler.VerifyPin)
			r.Post("/devices/{id}/pause", pinHandler.CreatePause)
			r.Get("/devices/{id}/pause", pinHandler.GetPauseStatus)
			r.Post("/devices/{id}/request-unblock", pinHandler.RequestUnblock)
		})

		// Admin-authenticated routes
		r.Group(func(r chi.Router) {
			r.Use(middleware.AdminAuth(jwtSecret))
			r.Put("/devices/{id}/settings", deviceHandler.UpdateSettings)
			r.Get("/accounts/{accountId}/devices", deviceHandler.ListByAccount)
			r.Post("/blocklists/{category}", blocklistHandler.AddDomains)
			r.Delete("/blocklists/{category}/{domain}", blocklistHandler.RemoveDomain)
			r.Post("/uninstall/verify", uninstallHandler.Verify)
			r.Put("/devices/{id}/pin", pinHandler.SetPin)
			r.Delete("/devices/{id}/pause", pinHandler.CancelPause)
			r.Get("/accounts/{accountId}/unblock-requests", pinHandler.ListUnblockRequests)
			r.Put("/unblock-requests/{id}", pinHandler.ReviewUnblockRequest)
		})

		// Public blocklist download (devices fetch these)
		r.Get("/blocklists/{category}", blocklistHandler.GetCategory)
	})

	srv := &http.Server{
		Addr:         ":" + port,
		Handler:      r,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		slog.Info("starting server", "port", port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	slog.Info("shutting down server")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("server shutdown error", "error", err)
	}
	slog.Info("server stopped")
}

func envOrDefault(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}
