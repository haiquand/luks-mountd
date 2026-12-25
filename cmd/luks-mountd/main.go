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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/haiquand/luks-mountd/internal/config"
	"github.com/haiquand/luks-mountd/internal/server"
	"github.com/haiquand/luks-mountd/internal/storage"
)

const (
	defaultListenAddr  = "127.0.0.1:9090"
	defaultMountTarget = "/mnt/cold"
	mountInfoPath      = "/proc/self/mountinfo"
	shutdownTimeout    = 30 * time.Second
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

	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	mountTarget := envOrDefault("MOUNT_TARGET", defaultMountTarget)

	loader, err := config.NewEnvLoader()
	if err != nil {
		logger.Error("failed to load configuration", "error", err)
		os.Exit(1)
	}
	defer loader.Close()

	idleDelay, disableIdle, err := parseIdleSpindownDelay(os.Getenv("IDLE_SPINDOWN_DELAY"))
	if err != nil {
		logger.Error("invalid IDLE_SPINDOWN_DELAY", "error", err)
		os.Exit(1)
	}

	mgr, err := storage.NewManager(storage.ManagerConfig{
		MountTarget:         mountTarget,
		IdleSpindownDelay:   idleDelay,
		DisableIdleSpindown: disableIdle,
		Logger:              logger,
	}, loader, storage.OSRunner{})
	if err != nil {
		logger.Error("failed to initialize storage manager", "error", err)
		os.Exit(1)
	}
	defer mgr.Close()

	runStartupChecks(logger, mountTarget)

	api := server.New(loader, mgr, mgr, logger)
	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// No short global WriteTimeout to accommodate long-running SMART polling.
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

func runStartupChecks(logger *slog.Logger, mountTarget string) {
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

func parseIdleSpindownDelay(raw string) (delay time.Duration, disabled bool, err error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return 10 * time.Minute, false, nil
	}
	if strings.EqualFold(v, "off") {
		return 0, true, nil
	}
	if secs, parseErr := strconv.ParseInt(v, 10, 64); parseErr == nil {
		if secs < 0 {
			return 0, false, fmt.Errorf("duration must be non-negative")
		}
		if secs == 0 {
			return 0, true, nil
		}
		return time.Duration(secs) * time.Second, false, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, false, err
	}
	if d < 0 {
		return 0, false, fmt.Errorf("duration must be non-negative")
	}
	if d == 0 {
		return 0, true, nil
	}
	return d, false, nil
}
