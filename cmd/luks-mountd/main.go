package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/haiquand/luks-mountd/internal/config"
	"github.com/haiquand/luks-mountd/internal/server"
	"github.com/haiquand/luks-mountd/internal/storage"
)

const (
	defaultListenAddr = "127.0.0.1:9090"
	mountInfoPath     = "/proc/self/mountinfo"
	shutdownTimeout   = 30 * time.Second
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe local /healthz endpoint and exit 0 if healthy")
	flag.Parse()

	listenAddr := envOrDefault("LISTEN_ADDR", defaultListenAddr)
	if *healthcheck {
		if err := runHealthcheck(listenAddr); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	mountTarget := strings.TrimSpace(os.Getenv("MOUNT_TARGET"))
	if mountTarget == "" {
		logger.Error("MOUNT_TARGET is required")
		os.Exit(1)
	}

	src := config.SourceConfig{
		File: os.Getenv(config.EnvConfigSOPSFile),
		Glob: os.Getenv(config.EnvConfigSOPSGlob),
	}
	if err := config.ValidateSource(src); err != nil {
		logger.Error("invalid config source", "error", err)
		os.Exit(1)
	}

	loader, err := config.NewLoader(src, config.SOPSSDKDecryptor{})
	if err != nil {
		logger.Error("failed to initialize config loader", "error", err)
		os.Exit(1)
	}

	mgr, err := storage.NewManager(storage.ManagerConfig{
		MountTarget: mountTarget,
	}, loader, storage.OSRunner{})
	if err != nil {
		logger.Error("failed to initialize storage manager", "error", err)
		os.Exit(1)
	}

	runStartupChecks(logger, src, mountTarget)

	api := server.New(loader, mgr, mgr, logger)
	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// No short global WriteTimeout to accommodate long-running SMART polling in M2.
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("luks-mountd listening", "addr", listenAddr, "mount_target", mountTarget)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("http server failed", "error", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("shutting down luks-mountd")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			os.Exit(1)
		}
	}
}

func runHealthcheck(listenAddr string) error {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return err
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	client := &http.Client{Timeout: 5 * time.Second}
	url := fmt.Sprintf("http://%s/healthz", net.JoinHostPort(host, port))
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func runStartupChecks(logger *slog.Logger, src config.SourceConfig, mountTarget string) {
	keyFile := strings.TrimSpace(os.Getenv("SOPS_AGE_KEY_FILE"))
	if keyFile == "" {
		logger.Warn("SOPS_AGE_KEY_FILE is not set; sops decryption will rely on default key discovery")
	} else if info, err := os.Stat(keyFile); err != nil {
		logger.Warn("SOPS_AGE_KEY_FILE is not accessible", "path", keyFile, "error", err)
	} else if info.Mode().Perm()&0o077 != 0 {
		logger.Warn("SOPS_AGE_KEY_FILE permissions are too permissive; recommend 0600 or 0400",
			"path", keyFile,
			"mode", fmt.Sprintf("%04o", info.Mode().Perm()),
		)
	}

	if strings.TrimSpace(src.Glob) != "" {
		if _, err := config.ResolvePath(src); err != nil {
			if errors.Is(err, config.ErrConfigNotFound) {
				logger.Warn("config glob currently matches 0 files; waiting for GitOps sync", "glob", src.Glob)
			} else {
				logger.Warn("config glob check returned warning", "glob", src.Glob, "error", err)
			}
		}
	}

	shared, err := storage.CheckSharedPropagation(mountInfoPath, mountTarget)
	if err != nil {
		logger.Warn("failed to inspect mount propagation", "mount_target", mountTarget, "error", err)
	} else if !shared {
		logger.Warn("mount target lacks shared propagation; check :rshared bind mount option", "mount_target", mountTarget)
	}
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
