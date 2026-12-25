package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/haiquand/luks-mountd/internal/config"
)

const (
	defaultRetryCount             = 3
	defaultRetryInterval          = 2 * time.Second
	defaultSMARTShortPollInterval = 15 * time.Second
	defaultSMARTLongPollInterval  = 60 * time.Second
)

// ConfigLoader loads validated drive configuration from encrypted storage.
// *config.Loader implements this interface.
type ConfigLoader interface {
	Load(ctx context.Context) (*config.DriveConfig, error)
	LoadWithoutSecrets(ctx context.Context) (*config.DriveConfig, error)
}

// ManagerConfig configures a storage Manager.
type ManagerConfig struct {
	MountTarget            string
	RetryCount             int
	RetryInterval          time.Duration
	SMARTShortPollInterval time.Duration
	SMARTLongPollInterval  time.Duration
}

// Manager coordinates LUKS unlock/lock, mount/remount/unmount, and SMART
// operations for a single configured cold-backup drive.
type Manager struct {
	mountTarget            string
	loader                 ConfigLoader
	runner                 Runner
	sys                    sysFS
	retryCount             int
	retryInterval          time.Duration
	smartShortPollInterval time.Duration
	smartLongPollInterval  time.Duration

	opMu            sync.Mutex
	smartMu         sync.Mutex
	smartTestActive bool
}

// NewManager validates cfg and returns a ready Manager.
func NewManager(cfg ManagerConfig, loader ConfigLoader, runner Runner) (*Manager, error) {
	if loader == nil {
		return nil, fmt.Errorf("%w: config loader is required", ErrInvalidRequest)
	}
	target := strings.TrimSpace(cfg.MountTarget)
	if target == "" || !filepath.IsAbs(target) {
		return nil, fmt.Errorf("%w: mount target must be a non-empty absolute path", ErrInvalidRequest)
	}
	cleaned := filepath.Clean(target)
	if cleaned == "/" {
		return nil, fmt.Errorf("%w: mount target must not be /", ErrInvalidRequest)
	}
	if runner == nil {
		runner = OSRunner{}
	}

	retryCount := cfg.RetryCount
	if retryCount <= 0 {
		retryCount = defaultRetryCount
	}
	retryInterval := cfg.RetryInterval
	if cfg.RetryCount <= 0 && cfg.RetryInterval <= 0 {
		retryInterval = defaultRetryInterval
	} else if cfg.RetryInterval < 0 {
		retryInterval = defaultRetryInterval
	}

	shortPoll := cfg.SMARTShortPollInterval
	if shortPoll <= 0 {
		shortPoll = defaultSMARTShortPollInterval
	}
	longPoll := cfg.SMARTLongPollInterval
	if longPoll <= 0 {
		longPoll = defaultSMARTLongPollInterval
	}

	return &Manager{
		mountTarget:            cleaned,
		loader:                 loader,
		runner:                 runner,
		sys:                    osSysFS{mountInfoPath: defaultMountInfoPath},
		retryCount:             retryCount,
		retryInterval:          retryInterval,
		smartShortPollInterval: shortPoll,
		smartLongPollInterval:  longPoll,
	}, nil
}

type mountState int

const (
	mountStateEmpty mountState = iota
	mountStateBindBase
	mountStateOurs
	mountStateOther
)

type mapperIdentity struct {
	open     bool
	major    uint32
	minor    uint32
	path     string
	realPath string
}

func matchesMapperSource(source, mapperPath, mapperRealPath string) bool {
	if source == "" {
		return false
	}
	cleanSrc := filepath.Clean(source)
	if mapperPath != "" && cleanSrc == filepath.Clean(mapperPath) {
		return true
	}
	if mapperRealPath != "" && cleanSrc == filepath.Clean(mapperRealPath) {
		return true
	}
	return false
}

func inspectMountAtTarget(entries []MountInfoEntry, target string, id mapperIdentity) (mountState, MountInfoEntry) {
	cleanTarget := filepath.Clean(target)
	count := 0
	var top MountInfoEntry
	for _, e := range entries {
		if filepath.Clean(e.MountPoint) == cleanTarget {
			count++
			top = e
		}
	}
	if count == 0 {
		return mountStateEmpty, MountInfoEntry{}
	}
	if id.open && top.Major == id.major && top.Minor == id.minor {
		return mountStateOurs, top
	}
	// FUSE-backed block filesystems (e.g. ntfs-3g / fuseblk) report an anonymous
	// major:minor (0:XX) in mountinfo instead of the underlying dm device numbers.
	if id.open && top.FSType == "fuseblk" && matchesMapperSource(top.Source, id.path, id.realPath) {
		return mountStateOurs, top
	}
	// A single bind mount entry with Root != "/" (e.g. Docker :rshared) is the
	// host container propagation base, not an occupying mount.
	if count == 1 && top.Root != "/" {
		return mountStateBindBase, top
	}
	return mountStateOther, top
}

func (m *Manager) mapperState(ctx context.Context, mapperPath, mapperName string) (mapperIdentity, error) {
	id := mapperIdentity{path: mapperPath}
	open, err := isLUKSOpen(ctx, m.runner, mapperName)
	if err != nil || !open {
		return id, err
	}
	major, minor, err := m.sys.BlockDeviceNumbers(mapperPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return id, nil
		}
		return id, err
	}
	id.open = true
	id.major = major
	id.minor = minor
	if realPath, err := m.sys.EvalSymlinks(mapperPath); err == nil {
		id.realPath = realPath
	}
	return id, nil
}

// Status returns the current read-only state of the target disk, LUKS mapping,
// and mount point without acquiring opMu.
func (m *Manager) Status(ctx context.Context) (StatusResult, error) {
	res := StatusResult{
		MountTarget: m.mountTarget,
	}

	cfg, err := m.loader.LoadWithoutSecrets(ctx)
	if err != nil {
		return res, err
	}

	mapperPath := filepath.Join(mapperDir, cfg.MapperName)

	_, err = m.resolveLUKSDevice(ctx, cfg.LUKSUUID)
	if err == nil {
		res.DiskPresent = true
	} else if !errors.Is(err, ErrTargetDiskNotPresent) {
		return res, err
	}

	id, err := m.mapperState(ctx, mapperPath, cfg.MapperName)
	if err != nil {
		return res, err
	}
	res.LUKSOpen = id.open

	entries, err := m.sys.ReadMountInfo()
	if err != nil {
		return res, err
	}

	state, top := inspectMountAtTarget(entries, m.mountTarget, id)
	if state == mountStateOurs {
		res.Mounted = true
		res.MountMode = top.Mode()
	}
	return res, nil
}

// Mount unlocks the configured LUKS device (if closed), mounts it at MountTarget
// with the requested mode, verifies mountinfo and optional sentinel file, and
// rolls back cleanly on any failure.
func (m *Manager) Mount(ctx context.Context, opts MountOptions) (MountResult, error) {
	if !m.opMu.TryLock() {
		return MountResult{}, ErrOperationInProgress
	}
	defer m.opMu.Unlock()

	cfg, err := m.loader.Load(ctx)
	if err != nil {
		return MountResult{}, err
	}
	defer cfg.ClearSecrets()

	mapperPath := filepath.Join(mapperDir, cfg.MapperName)

	devicePath, err := m.resolveLUKSDevice(ctx, cfg.LUKSUUID)
	if err != nil {
		return MountResult{}, err
	}

	if err := verifyLUKSDevice(ctx, m.runner, devicePath); err != nil {
		return MountResult{}, err
	}

	id, err := m.mapperState(ctx, mapperPath, cfg.MapperName)
	if err != nil {
		return MountResult{}, err
	}

	entries, err := m.sys.ReadMountInfo()
	if err != nil {
		return MountResult{}, err
	}

	wantMode := "rw"
	if opts.ReadOnly {
		wantMode = "ro"
	}

	state, top := inspectMountAtTarget(entries, m.mountTarget, id)
	switch state {
	case mountStateOurs:
		curMode := top.Mode()
		if curMode == wantMode {
			return MountResult{Status: "already_mounted", Mode: curMode}, nil
		}
		return MountResult{}, fmt.Errorf("%w: currently %s, requested %s", ErrMountModeMismatch, curMode, wantMode)
	case mountStateOther:
		return MountResult{}, fmt.Errorf("%w: %s is mounted by %d:%d", ErrMountTargetOccupied, m.mountTarget, top.Major, top.Minor)
	}

	openedHere := false
	rollbackCtx, cancelRollback := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancelRollback()
	closeIfOpened := func() {
		if openedHere {
			_ = closeLUKSWithRetry(rollbackCtx, m.runner, cfg.MapperName, m.retryCount, m.retryInterval)
		}
	}

	if !id.open {
		if err := openLUKS(ctx, m.runner, devicePath, cfg.MapperName, cfg.LUKSPassphrase); err != nil {
			return MountResult{}, err
		}
		openedHere = true

		major, minor, err := m.sys.BlockDeviceNumbers(mapperPath)
		if err != nil {
			closeIfOpened()
			return MountResult{}, err
		}
		id.open = true
		id.major = major
		id.minor = minor
		if realPath, err := m.sys.EvalSymlinks(mapperPath); err == nil {
			id.realPath = realPath
		}
	}

	if err := mountMapper(ctx, m.runner, mapperPath, m.mountTarget, opts.ReadOnly); err != nil {
		closeIfOpened()
		return MountResult{}, err
	}

	verifyEntries, err := m.sys.ReadMountInfo()
	if err != nil {
		_ = umountWithRetry(rollbackCtx, m.runner, m.mountTarget, m.retryCount, m.retryInterval)
		closeIfOpened()
		return MountResult{}, err
	}

	vState, vTop := inspectMountAtTarget(verifyEntries, m.mountTarget, id)
	if vState != mountStateOurs {
		closeIfOpened()
		return MountResult{}, fmt.Errorf("mount verification failed for %s", m.mountTarget)
	}
	if vTop.Mode() != wantMode {
		_ = umountWithRetry(rollbackCtx, m.runner, m.mountTarget, m.retryCount, m.retryInterval)
		closeIfOpened()
		return MountResult{}, fmt.Errorf("%w: expected %s, got %s", ErrMountModeMismatch, wantMode, vTop.Mode())
	}

	if cfg.SentinelRelPath != "" {
		ok, err := m.sys.CheckSentinel(m.mountTarget, cfg.SentinelRelPath)
		if err != nil || !ok {
			_ = umountWithRetry(rollbackCtx, m.runner, m.mountTarget, m.retryCount, m.retryInterval)
			closeIfOpened()
			if err != nil {
				if errors.Is(err, ErrSentinelMissing) {
					return MountResult{}, err
				}
				return MountResult{}, fmt.Errorf("%w: %v", ErrSentinelMissing, err)
			}
			return MountResult{}, fmt.Errorf("%w: %s", ErrSentinelMissing, cfg.SentinelRelPath)
		}
	}

	return MountResult{Status: "mounted", Mode: wantMode}, nil
}

// RemountRO flushes the mounted target filesystem, unmounts it with retries,
// remounts it read-only, and verifies the resulting mode via mountinfo.
func (m *Manager) RemountRO(ctx context.Context) (RemountResult, error) {
	if !m.opMu.TryLock() {
		return RemountResult{}, ErrOperationInProgress
	}
	defer m.opMu.Unlock()

	cfg, err := m.loader.LoadWithoutSecrets(ctx)
	if err != nil {
		return RemountResult{}, err
	}

	mapperPath := filepath.Join(mapperDir, cfg.MapperName)
	id, err := m.mapperState(ctx, mapperPath, cfg.MapperName)
	if err != nil {
		return RemountResult{}, err
	}
	if !id.open {
		return RemountResult{}, ErrNotMounted
	}

	entries, err := m.sys.ReadMountInfo()
	if err != nil {
		return RemountResult{}, err
	}
	state, _ := inspectMountAtTarget(entries, m.mountTarget, id)
	if state != mountStateOurs {
		return RemountResult{}, ErrNotMounted
	}

	if err := syncFilesystem(ctx, m.runner, m.mountTarget); err != nil {
		return RemountResult{}, err
	}
	if err := umountWithRetry(ctx, m.runner, m.mountTarget, m.retryCount, m.retryInterval); err != nil {
		return RemountResult{}, err
	}
	if err := mountMapper(ctx, m.runner, mapperPath, m.mountTarget, true); err != nil {
		return RemountResult{}, err
	}

	verifyEntries, err := m.sys.ReadMountInfo()
	if err != nil {
		return RemountResult{}, err
	}
	vState, vTop := inspectMountAtTarget(verifyEntries, m.mountTarget, id)
	if vState != mountStateOurs {
		return RemountResult{}, fmt.Errorf("remount-ro verification failed for %s", m.mountTarget)
	}
	if vTop.Mode() != "ro" {
		return RemountResult{}, fmt.Errorf("%w: expected ro after remount, got %s", ErrMountModeMismatch, vTop.Mode())
	}

	return RemountResult{Status: "remounted", Mode: "ro"}, nil
}

// Unmount idempotently flushes and unmounts the target mapper (only when it is
// the topmost mount matching this mapper's major:minor) and closes the LUKS mapping.
func (m *Manager) Unmount(ctx context.Context) (UnmountResult, error) {
	if !m.opMu.TryLock() {
		return UnmountResult{}, ErrOperationInProgress
	}
	defer m.opMu.Unlock()

	cfg, err := m.loader.LoadWithoutSecrets(ctx)
	if err != nil {
		return UnmountResult{}, err
	}

	mapperPath := filepath.Join(mapperDir, cfg.MapperName)
	id, err := m.mapperState(ctx, mapperPath, cfg.MapperName)
	if err != nil {
		return UnmountResult{}, err
	}

	entries, err := m.sys.ReadMountInfo()
	if err != nil {
		return UnmountResult{}, err
	}
	state, _ := inspectMountAtTarget(entries, m.mountTarget, id)

	if state != mountStateOurs && !id.open {
		return UnmountResult{Status: "already_unmounted"}, nil
	}

	if state == mountStateOurs {
		if err := syncFilesystem(ctx, m.runner, m.mountTarget); err != nil {
			return UnmountResult{}, err
		}
		if err := umountWithRetry(ctx, m.runner, m.mountTarget, m.retryCount, m.retryInterval); err != nil {
			return UnmountResult{}, err
		}
	}

	if id.open {
		if err := closeLUKSWithRetry(ctx, m.runner, cfg.MapperName, m.retryCount, m.retryInterval); err != nil {
			return UnmountResult{}, err
		}
	}

	return UnmountResult{Status: "unmounted"}, nil
}
