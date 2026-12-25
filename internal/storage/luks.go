package storage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	defaultMountInfoPath = "/proc/self/mountinfo"
	byUUIDDir            = "/dev/disk/by-uuid"
	mapperDir            = "/dev/mapper"
)

var safeDevRelPathRegexp = regexp.MustCompile(`^[a-zA-Z0-9._/-]+$`)

// sysFS abstracts host filesystem and procfs probes so Manager operations can
// be unit-tested without touching real block devices or /proc.
type sysFS interface {
	DeviceExists(path string) (bool, error)
	EvalSymlinks(path string) (string, error)
	BlockDeviceNumbers(path string) (major uint32, minor uint32, err error)
	ReadMountInfo() ([]MountInfoEntry, error)
	CheckSentinel(mountTarget, relPath string) (bool, error)
	DeleteBlockDevice(pkname string) error
}

type osSysFS struct {
	mountInfoPath string
}

func (s osSysFS) DeviceExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (s osSysFS) EvalSymlinks(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}

func (s osSysFS) BlockDeviceNumbers(path string) (uint32, uint32, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("unexpected stat type for %s", path)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFBLK {
		return 0, 0, fmt.Errorf("%s is not a block device", path)
	}
	rdev := uint64(st.Rdev)
	return devMajor(rdev), devMinor(rdev), nil
}

func (s osSysFS) ReadMountInfo() ([]MountInfoEntry, error) {
	path := s.mountInfoPath
	if path == "" {
		path = defaultMountInfoPath
	}
	return ReadMountInfo(path)
}

func (s osSysFS) CheckSentinel(mountTarget, relPath string) (bool, error) {
	return checkSentinelWithOpenRoot(mountTarget, relPath)
}

func (s osSysFS) DeleteBlockDevice(pkname string) error {
	if !isSafeDevName(pkname) {
		return fmt.Errorf("invalid block device name %q", pkname)
	}
	sysDeletePath := filepath.Join("/sys/block", pkname, "device", "delete")
	f, err := os.OpenFile(sysDeletePath, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open sysfs delete %s: %w", sysDeletePath, err)
	}
	if _, err := f.Write([]byte("1")); err != nil {
		_ = f.Close()
		return fmt.Errorf("write sysfs delete %s: %w", sysDeletePath, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close sysfs delete %s: %w", sysDeletePath, err)
	}
	return nil
}

// Linux dev_t encoding (matches glibc sys/sysmacros.h).
func devMajor(dev uint64) uint32 {
	return uint32(((dev >> 8) & 0xfff) | ((dev >> 32) & ^uint64(0xfff)))
}

func devMinor(dev uint64) uint32 {
	return uint32((dev & 0xff) | ((dev >> 12) & ^uint64(0xff)))
}

func verifyLUKSDevice(ctx context.Context, runner Runner, devicePath string) error {
	res, err := runner.Run(ctx, nil, "blkid", "-o", "value", "-s", "TYPE", devicePath)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("%w: blkid failed for %s", ErrNotLUKSDevice, devicePath)
	}
	if strings.TrimSpace(string(res.Stdout)) != "crypto_LUKS" {
		return fmt.Errorf("%w: unexpected filesystem type on %s", ErrNotLUKSDevice, devicePath)
	}
	return nil
}

// resolveLUKSDevice locates the block device matching uuid. It checks
// /dev/disk/by-uuid/<uuid> first, and falls back to live `blkid -c /dev/null
// -t UUID=<uuid> -o device` for systems without udev /dev/disk symlinks (such
// as QNAP and other embedded Linux NAS hosts).
func (m *Manager) resolveLUKSDevice(ctx context.Context, uuid string) (string, error) {
	linkPath := filepath.Join(byUUIDDir, uuid)
	exists, err := m.sys.DeviceExists(linkPath)
	if err != nil {
		return "", err
	}
	if exists {
		m.log().Info("resolved LUKS device", "device", linkPath, "source", "by-uuid")
		return linkPath, nil
	}

	res, err := m.runner.Run(ctx, nil, "blkid", "-c", "/dev/null", "-t", "UUID="+uuid, "-o", "device")
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		if res.ExitCode == 2 {
			return "", ErrTargetDiskNotPresent
		}
		return "", fmt.Errorf("blkid UUID lookup failed (exit %d)", res.ExitCode)
	}

	var matches []string
	for _, line := range strings.Split(strings.TrimSpace(string(res.Stdout)), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			matches = append(matches, line)
		}
	}
	if len(matches) == 0 {
		return "", ErrTargetDiskNotPresent
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("ambiguous blkid matches (%d) for UUID %s", len(matches), uuid)
	}

	devPath := filepath.Clean(matches[0])
	if !isSafeDevPath(devPath) {
		return "", fmt.Errorf("unsafe block device path %q from blkid", devPath)
	}
	m.log().Info("resolved LUKS device", "device", devPath, "source", "blkid")
	return devPath, nil
}

func isSafeDevPath(devPath string) bool {
	if !strings.HasPrefix(devPath, "/dev/") {
		return false
	}
	rel := strings.TrimPrefix(devPath, "/dev/")
	if rel == "" || strings.Contains(rel, "..") {
		return false
	}
	return safeDevRelPathRegexp.MatchString(rel)
}

func isLUKSOpen(ctx context.Context, runner Runner, mapperName string) (bool, error) {
	res, err := runner.Run(ctx, nil, "cryptsetup", "status", mapperName)
	if err == nil && res.ExitCode == 0 {
		return true, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	if res.ExitCode == -1 {
		return false, fmt.Errorf("cryptsetup status %s failed: %w", mapperName, err)
	}
	return false, nil
}

func openLUKS(ctx context.Context, runner Runner, devicePath, mapperName string, passphrase []byte) error {
	res, err := runner.Run(ctx, passphrase, "cryptsetup", "open", "--type", "luks", "--key-file", "-", devicePath, mapperName)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("cryptsetup open %s failed (exit %d)", mapperName, res.ExitCode)
	}
	return nil
}

func closeLUKSWithRetry(ctx context.Context, runner Runner, logger *slog.Logger, mapperName string, retries int, interval time.Duration) error {
	if retries <= 0 {
		retries = defaultRetryCount
	}
	if logger == nil {
		logger = slog.Default()
	}
	var lastExit int
	for attempt := range retries {
		res, err := runner.Run(ctx, nil, "cryptsetup", "close", mapperName)
		if err == nil {
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		lastExit = res.ExitCode
		if attempt < retries-1 {
			logger.Warn("cryptsetup close failed; retrying",
				"mapper", mapperName,
				"attempt", attempt+1,
				"max_attempts", retries,
				"exit_code", res.ExitCode,
			)
			if err := sleepWithContext(ctx, interval); err != nil {
				return err
			}
		} else {
			logger.Warn("cryptsetup close failed; retries exhausted",
				"mapper", mapperName,
				"attempt", attempt+1,
				"max_attempts", retries,
				"exit_code", res.ExitCode,
			)
		}
	}
	return fmt.Errorf("%w: cryptsetup close %s failed after %d attempts (exit %d)", ErrTargetBusy, mapperName, retries, lastExit)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
