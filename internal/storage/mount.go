package storage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"
)

func syncFilesystem(ctx context.Context, runner Runner, mountTarget string) error {
	res, err := runner.Run(ctx, nil, "sync", "-f", mountTarget)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("sync -f %s failed (exit %d)", mountTarget, res.ExitCode)
	}
	return nil
}

func mountMapper(ctx context.Context, runner Runner, mapperPath, mountTarget string, readOnly bool) error {
	opts := "noatime"
	if readOnly {
		opts = "noatime,ro"
	}
	res, err := runner.Run(ctx, nil, "mount", "-o", opts, mapperPath, mountTarget)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("mount %s on %s failed (exit %d)", mapperPath, mountTarget, res.ExitCode)
	}
	return nil
}

// umountWithRetry executes plain `umount <mountTarget>` without -l, --lazy, or -f.
func umountWithRetry(ctx context.Context, runner Runner, logger *slog.Logger, mountTarget string, retries int, interval time.Duration) error {
	if retries <= 0 {
		retries = defaultRetryCount
	}
	if logger == nil {
		logger = slog.Default()
	}
	var lastExit int
	for attempt := range retries {
		res, err := runner.Run(ctx, nil, "umount", mountTarget)
		if err == nil {
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		lastExit = res.ExitCode
		if attempt < retries-1 {
			logger.Warn("umount failed; retrying",
				"target", mountTarget,
				"attempt", attempt+1,
				"max_attempts", retries,
				"exit_code", res.ExitCode,
			)
			if err := sleepWithContext(ctx, interval); err != nil {
				return err
			}
		} else {
			logger.Warn("umount failed; retries exhausted",
				"target", mountTarget,
				"attempt", attempt+1,
				"max_attempts", retries,
				"exit_code", res.ExitCode,
			)
		}
	}
	return fmt.Errorf("%w: umount %s failed after %d attempts (exit %d)", ErrTargetBusy, mountTarget, retries, lastExit)
}

// checkSentinelWithOpenRoot verifies relPath exists strictly inside mountTarget
// using os.OpenRoot to block symlink escapes outside the mount root.
func checkSentinelWithOpenRoot(mountTarget, relPath string) (bool, error) {
	if relPath == "" {
		return true, nil
	}
	root, err := os.OpenRoot(mountTarget)
	if err != nil {
		return false, err
	}
	defer root.Close()

	_, err = root.Stat(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("%w: %v", ErrSentinelMissing, err)
	}
	return true, nil
}
