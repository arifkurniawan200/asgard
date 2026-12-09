package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/joho/godotenv"

	"github.com/arifkurniawan200/asgard/internal/adapter/cache"
	"github.com/arifkurniawan200/asgard/internal/adapter/httpserver"
	"github.com/arifkurniawan200/asgard/internal/adapter/postgres"
	"github.com/arifkurniawan200/asgard/internal/adapter/s3store"
	"github.com/arifkurniawan200/asgard/internal/admin"
	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/config"
	"github.com/arifkurniawan200/asgard/internal/observability"
	"github.com/arifkurniawan200/asgard/internal/port"
	"github.com/arifkurniawan200/asgard/web"
)

func main() {
	// Load local .env if present; ignore when running with injected container env.
	_ = godotenv.Load()

	cfg, err := config.Load()
	if err != nil {
		fallbackLog := observability.NewLogger("error")
		fallbackLog.Error("configuration validation failed", "error", err)
		os.Exit(1)
	}

	logger := observability.NewLogger(cfg.LogLevel)
	logger.Info("starting asgard gateway",
		"env", cfg.Env,
		"base_domain", cfg.BaseDomain,
		"auth_host", cfg.AuthHost,
		"cache_driver", cfg.CacheDriver,
		"storage_driver", cfg.StorageDriver,
		"public_addr", cfg.PublicAddr,
		"internal_addr", cfg.InternalAddr,
	)
	if cfg.EncryptionKey == "" {
		logger.Warn("ASGARD_ENCRYPTION_KEY not set; using deterministic development encryption key")
	}

	bootCtx, cancelBoot := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelBoot()

	pgStore, err := postgres.New(bootCtx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("failed to connect primary postgres store", "error", err)
		os.Exit(1)
	}
	defer pgStore.Close()

	if err := pgStore.Migrate(bootCtx); err != nil {
		logger.Error("failed to run postgres migrations", "error", err)
		os.Exit(1)
	}
	logger.Info("postgres connected and migrations verified")

	ephemeralStore, err := cache.New(bootCtx, cfg)
	if err != nil {
		logger.Error("failed to initialize ephemeral cache store", "driver", cfg.CacheDriver, "error", err)
		os.Exit(1)
	}
	defer func() { _ = ephemeralStore.Close() }()
	logger.Info("ephemeral store initialized", "driver", cfg.CacheDriver)

	var objectStore port.ObjectStore
	switch cfg.StorageDriver {
	case config.StorageDriverS3:
		s3Adapter, err := s3store.NewS3(bootCtx, cfg)
		if err != nil {
			logger.Error("failed to initialize s3 object store", "error", err)
			os.Exit(1)
		}
		objectStore = s3Adapter
	default:
		objectStore = s3store.NewMemory()
	}
	logger.Info("object store initialized", "driver", cfg.StorageDriver)

	authSvc := auth.NewService(pgStore, ephemeralStore, cfg, logger, port.RealClock{})
	if err := authSvc.BootstrapSuperadmin(bootCtx, cfg.BootstrapAdminEmail, cfg.BootstrapAdminPassword); err != nil {
		logger.Error("failed bootstrap superadmin check", "error", err)
		os.Exit(1)
	}

	adminSvc := admin.NewService(pgStore, ephemeralStore, objectStore, authSvc, logger, port.RealClock{})
	if cfg.SeedDemo {
		if err := adminSvc.SeedDemoData(bootCtx, cfg.BaseDomain); err != nil {
			logger.Error("failed seeding demo data", "error", err)
			os.Exit(1)
		}
		logger.Info("demo seed verified", "base_domain", cfg.BaseDomain)
	}

	publicSrv := &http.Server{
		Addr: cfg.PublicAddr,
		Handler: httpserver.NewPublicRouter(httpserver.PublicDeps{
			Config:       cfg,
			AuthService:  authSvc,
			AdminService: adminSvc,
			SPAFS:        web.DistFS(),
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	internalSrv := &http.Server{
		Addr: cfg.InternalAddr,
		Handler: httpserver.NewInternalRouter(httpserver.InternalDeps{
			AuthHost:    cfg.AuthHost,
			Primary:     pgStore,
			Cache:       ephemeralStore,
			ObjectStore: objectStore,
			AuthService: authSvc,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("public listener started", "addr", cfg.PublicAddr)
		if err := publicSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		logger.Info("internal listener started", "addr", cfg.InternalAddr)
		if err := internalSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	select {
	case <-sigCtx.Done():
		logger.Info("shutdown signal received")
	case err := <-errCh:
		logger.Error("http listener failed", "error", err)
	}

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()

	if err := publicSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("public listener shutdown error", "error", err)
	}
	if err := internalSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("internal listener shutdown error", "error", err)
	}
	logger.Info("asgard shutdown complete")
}
