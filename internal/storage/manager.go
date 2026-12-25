package storage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	defaultIdleSpindownDelay      = 10 * time.Minute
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
	IdleSpindownDelay      time.Duration
	DisableIdleSpindown    bool
	Logger                 *slog.Logger
}

// Manager coordinates LUKS unlock/lock, mount/remount/unmount, SMART,
// explicit eject, and idle auto-spindown for a single cold-backup drive.
type Manager struct {
	mountTarget            string
	loader                 ConfigLoader
	runner                 Runner
	sys                    sysFS
	logger                 *slog.Logger
	retryCount             int
	retryInterval          time.Duration
	smartShortPollInterval time.Duration
	smartLongPollInterval  time.Duration
	idleSpindownDelay      time.Duration
	disableIdleSpindown    bool

	opMu            sync.Mutex
	smartMu         sync.Mutex
	smartTestActive bool

	idleMu     sync.Mutex
	idleTimer  *time.Timer
	idleGen    uint64
	idleClosed bool
	idleWg     sync.WaitGroup
}

func (m *Manager) log() *slog.Logger {
	if m != nil && m.logger != nil {
		return m.logger
	}
	return slog.Default()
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

	idleDelay := cfg.IdleSpindownDelay
	if idleDelay <= 0 {
		idleDelay = defaultIdleSpindownDelay
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Manager{
		mountTarget:            cleaned,
		loader:                 loader,
		runner:                 runner,
		sys:                    osSysFS{mountInfoPath: defaultMountInfoPath},
		logger:                 logger,
		retryCount:             retryCount,
		retryInterval:          retryInterval,
		smartShortPollInterval: shortPoll,
		smartLongPollInterval:  longPoll,
		idleSpindownDelay:      idleDelay,
		disableIdleSpindown:    cfg.DisableIdleSpindown,
	}, nil
}

// CancelIdleSpindown stops any active post-unmount idle spindown timer.
func (m *Manager) CancelIdleSpindown() {
	m.idleMu.Lock()
	m.idleGen++
	canceled := false
	if m.idleTimer != nil {
		if m.idleTimer.Stop() {
			m.idleWg.Done()
		}
		m.idleTimer = nil
		canceled = true
	}
	m.idleMu.Unlock()
	if canceled {
		m.log().Info("cancelled idle spindown timer")
	}
}

// Close cancels any pending idle spindown timer and waits for an in-flight
// idle spindown callback to finish cleanly.
func (m *Manager) Close() {
	m.idleMu.Lock()
	m.idleClosed = true
	m.idleGen++
	if m.idleTimer != nil {
		if m.idleTimer.Stop() {
			m.idleWg.Done()
		}
		m.idleTimer = nil
	}
	m.idleMu.Unlock()
	m.idleWg.Wait()
}

func (m *Manager) scheduleIdleSpindown() {
	if m.disableIdleSpindown || m.idleSpindownDelay <= 0 {
		return
	}
	m.idleMu.Lock()
	if m.idleClosed {
		m.idleMu.Unlock()
		return
	}
	if m.idleTimer != nil {
		if m.idleTimer.Stop() {
			m.idleWg.Done()
		}
		m.idleTimer = nil
	}
	m.idleGen++
	gen := m.idleGen
	delay := m.idleSpindownDelay
	m.idleWg.Add(1)
	m.idleTimer = time.AfterFunc(delay, func() {
		defer m.idleWg.Done()
		m.runIdleSpindown(gen)
	})
	m.idleMu.Unlock()
	m.log().Info("scheduled idle spindown", "delay", delay.String())
}

func (m *Manager) isCurrentIdleGen(gen uint64) bool {
	m.idleMu.Lock()
	defer m.idleMu.Unlock()
	return !m.idleClosed && m.idleGen == gen
}

func (m *Manager) runIdleSpindown(gen uint64) {
	if !m.isCurrentIdleGen(gen) {
		return
	}
	if !m.opMu.TryLock() {
		m.log().Info("skipping idle spindown: storage operation in progress")
		return
	}
	defer m.opMu.Unlock()

	m.idleMu.Lock()
	if m.idleClosed || m.idleGen != gen {
		m.idleMu.Unlock()
		return
	}
	m.idleTimer = nil
	m.idleMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg, err := m.loader.LoadWithoutSecrets(ctx)
	if err != nil {
		m.log().Warn("skipping idle spindown: failed to load config", "error", err)
		return
	}

	mapperPath := filepath.Join(mapperDir, cfg.MapperName)
	id, err := m.mapperState(ctx, mapperPath, cfg.MapperName)
	if err != nil {
		m.log().Warn("skipping idle spindown: failed to inspect LUKS state", "mapper", cfg.MapperName, "error", err)
		return
	}
	if id.open {
		m.log().Warn("aborting idle spindown: LUKS device is open", "mapper", cfg.MapperName)
		return
	}

	entries, err := m.sys.ReadMountInfo()
	if err != nil {
		m.log().Warn("skipping idle spindown: failed to read mountinfo", "error", err)
		return
	}
	state, _ := inspectMountAtTarget(entries, m.mountTarget, id)
	if state == mountStateOurs {
		m.log().Warn("aborting idle spindown: target is still mounted", "mount_target", m.mountTarget, "mapper", cfg.MapperName)
		return
	}

	disk, err := m.ResolveParentDisk(ctx, cfg.LUKSUUID)
	if err != nil {
		if errors.Is(err, ErrTargetDiskNotPresent) {
			m.log().Info("skipping idle spindown: target disk not present")
			return
		}
		m.log().Warn("skipping idle spindown: failed to resolve parent disk", "error", err)
		return
	}

	if _, verified, err := m.spindownDisk(ctx, cfg.SmartDeviceType, disk); err != nil {
		m.log().Warn("idle spindown failed", "device", disk, "error", err)
		return
	} else {
		m.log().Info("idle spindown completed", "device", disk, "standby_verified", verified)
	}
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
	m.CancelIdleSpindown()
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
	m.CancelIdleSpindown()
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

	m.log().Info("mount started", "mount_target", m.mountTarget, "mode", wantMode, "mapper", cfg.MapperName, "device", devicePath)

	state, top := inspectMountAtTarget(entries, m.mountTarget, id)
	switch state {
	case mountStateOurs:
		curMode := top.Mode()
		if curMode == wantMode {
			m.log().Info("already mounted", "mount_target", m.mountTarget, "mode", curMode, "mapper", cfg.MapperName)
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
			m.log().Warn("rolling back: closing LUKS device", "mapper", cfg.MapperName, "mount_target", m.mountTarget)
			_ = closeLUKSWithRetry(rollbackCtx, m.runner, m.log(), cfg.MapperName, m.retryCount, m.retryInterval)
		}
	}

	if !id.open {
		m.log().Info("opening LUKS device", "device", devicePath, "mapper", cfg.MapperName)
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
		m.log().Info("LUKS device opened", "device", devicePath, "mapper", cfg.MapperName, "major", id.major, "minor", id.minor)
	}

	m.log().Info("mounting mapper", "mapper", cfg.MapperName, "mount_target", m.mountTarget, "mode", wantMode)
	if err := mountMapper(ctx, m.runner, mapperPath, m.mountTarget, opts.ReadOnly); err != nil {
		m.log().Warn("mount failed; rolling back", "mapper", cfg.MapperName, "mount_target", m.mountTarget, "close_luks", openedHere)
		closeIfOpened()
		return MountResult{}, err
	}

	verifyEntries, err := m.sys.ReadMountInfo()
	if err != nil {
		m.log().Warn("post-mount mountinfo read failed; rolling back", "mapper", cfg.MapperName, "mount_target", m.mountTarget, "umount", true, "close_luks", openedHere)
		_ = umountWithRetry(rollbackCtx, m.runner, m.log(), m.mountTarget, m.retryCount, m.retryInterval)
		closeIfOpened()
		return MountResult{}, err
	}

	vState, vTop := inspectMountAtTarget(verifyEntries, m.mountTarget, id)
	if vState != mountStateOurs {
		m.log().Warn("post-mount verification failed; rolling back", "mapper", cfg.MapperName, "mount_target", m.mountTarget, "close_luks", openedHere)
		closeIfOpened()
		return MountResult{}, fmt.Errorf("mount verification failed for %s", m.mountTarget)
	}
	if vTop.Mode() != wantMode {
		m.log().Warn("post-mount mode mismatch; rolling back",
			"mapper", cfg.MapperName,
			"mount_target", m.mountTarget,
			"expected_mode", wantMode,
			"actual_mode", vTop.Mode(),
			"umount", true,
			"close_luks", openedHere,
		)
		_ = umountWithRetry(rollbackCtx, m.runner, m.log(), m.mountTarget, m.retryCount, m.retryInterval)
		closeIfOpened()
		return MountResult{}, fmt.Errorf("%w: expected %s, got %s", ErrMountModeMismatch, wantMode, vTop.Mode())
	}
	m.log().Info("mount verified", "mount_target", m.mountTarget, "mode", vTop.Mode(), "fstype", vTop.FSType, "mapper", cfg.MapperName)

	if cfg.SentinelRelPath != "" {
		ok, err := m.sys.CheckSentinel(m.mountTarget, cfg.SentinelRelPath)
		if err != nil || !ok {
			m.log().Warn("sentinel check failed; rolling back",
				"mount_target", m.mountTarget,
				"mapper", cfg.MapperName,
				"sentinel_rel_path", cfg.SentinelRelPath,
				"umount", true,
				"close_luks", openedHere,
			)
			_ = umountWithRetry(rollbackCtx, m.runner, m.log(), m.mountTarget, m.retryCount, m.retryInterval)
			closeIfOpened()
			if err != nil {
				if errors.Is(err, ErrSentinelMissing) {
					return MountResult{}, err
				}
				return MountResult{}, fmt.Errorf("%w: %v", ErrSentinelMissing, err)
			}
			return MountResult{}, fmt.Errorf("%w: %s", ErrSentinelMissing, cfg.SentinelRelPath)
		}
		m.log().Info("sentinel verified", "mount_target", m.mountTarget, "sentinel_rel_path", cfg.SentinelRelPath)
	}

	return MountResult{Status: "mounted", Mode: wantMode}, nil
}

// RemountRO flushes the mounted target filesystem, unmounts it with retries,
// remounts it read-only, and verifies the resulting mode via mountinfo.
func (m *Manager) RemountRO(ctx context.Context) (RemountResult, error) {
	m.CancelIdleSpindown()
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

	m.log().Info("remount-ro started", "mount_target", m.mountTarget, "mapper", cfg.MapperName)

	m.log().Info("syncing filesystem", "mount_target", m.mountTarget)
	if err := syncFilesystem(ctx, m.runner, m.mountTarget); err != nil {
		return RemountResult{}, err
	}
	m.log().Info("unmounting target", "mount_target", m.mountTarget, "mapper", cfg.MapperName)
	if err := umountWithRetry(ctx, m.runner, m.log(), m.mountTarget, m.retryCount, m.retryInterval); err != nil {
		return RemountResult{}, err
	}
	m.log().Info("mounting mapper read-only", "mapper", cfg.MapperName, "mount_target", m.mountTarget, "mode", "ro")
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

	m.log().Info("remount-ro completed", "mount_target", m.mountTarget, "mode", "ro", "mapper", cfg.MapperName)
	return RemountResult{Status: "remounted", Mode: "ro"}, nil
}

// Unmount idempotently flushes and unmounts the target mapper (only when it is
// the topmost mount matching this mapper's major:minor) and closes the LUKS mapping.
func (m *Manager) Unmount(ctx context.Context) (UnmountResult, error) {
	m.CancelIdleSpindown()
	if !m.opMu.TryLock() {
		return UnmountResult{}, ErrOperationInProgress
	}
	scheduleSpindown := false
	defer func() {
		m.opMu.Unlock()
		if scheduleSpindown {
			m.scheduleIdleSpindown()
		}
	}()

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
		m.log().Info("already unmounted", "mount_target", m.mountTarget, "mapper", cfg.MapperName)
		scheduleSpindown = true
		return UnmountResult{Status: "already_unmounted"}, nil
	}

	if state == mountStateOurs {
		m.log().Info("syncing filesystem", "mount_target", m.mountTarget)
		if err := syncFilesystem(ctx, m.runner, m.mountTarget); err != nil {
			return UnmountResult{}, err
		}
		m.log().Info("unmounting target", "mount_target", m.mountTarget, "mapper", cfg.MapperName)
		if err := umountWithRetry(ctx, m.runner, m.log(), m.mountTarget, m.retryCount, m.retryInterval); err != nil {
			return UnmountResult{}, err
		}
	}

	if id.open {
		m.log().Info("closing LUKS device", "mapper", cfg.MapperName)
		if err := closeLUKSWithRetry(ctx, m.runner, m.log(), cfg.MapperName, m.retryCount, m.retryInterval); err != nil {
			return UnmountResult{}, err
		}
	}

	m.log().Info("unmount completed", "mapper", cfg.MapperName, "mount_target", m.mountTarget)
	scheduleSpindown = true
	return UnmountResult{Status: "unmounted"}, nil
}

// Eject safely flushes/unmounts the target mapper (if mounted), closes LUKS
// (if open), double-checks both states, spins down the physical disk (L1), and
// removes the kernel block device via sysfs delete (L2).
func (m *Manager) Eject(ctx context.Context) (EjectResult, error) {
	m.CancelIdleSpindown()
	if !m.opMu.TryLock() {
		return EjectResult{}, ErrOperationInProgress
	}
	defer m.opMu.Unlock()

	cfg, err := m.loader.LoadWithoutSecrets(ctx)
	if err != nil {
		return EjectResult{}, err
	}

	disk, err := m.ResolveParentDisk(ctx, cfg.LUKSUUID)
	if err != nil {
		return EjectResult{}, err
	}
	pkname := filepath.Base(disk)
	if !isSafeDevName(pkname) {
		return EjectResult{}, fmt.Errorf("invalid parent device name %q", pkname)
	}

	mapperPath := filepath.Join(mapperDir, cfg.MapperName)
	id, err := m.mapperState(ctx, mapperPath, cfg.MapperName)
	if err != nil {
		return EjectResult{}, err
	}
	entries, err := m.sys.ReadMountInfo()
	if err != nil {
		return EjectResult{}, err
	}
	state, _ := inspectMountAtTarget(entries, m.mountTarget, id)

	if state == mountStateOurs {
		m.log().Info("eject syncing filesystem", "mount_target", m.mountTarget, "device", disk)
		if err := syncFilesystem(ctx, m.runner, m.mountTarget); err != nil {
			return EjectResult{}, err
		}
		m.log().Info("eject unmounting target", "mount_target", m.mountTarget, "mapper", cfg.MapperName, "device", disk)
		if err := umountWithRetry(ctx, m.runner, m.log(), m.mountTarget, m.retryCount, m.retryInterval); err != nil {
			return EjectResult{}, err
		}
	}

	if id.open {
		m.log().Info("eject closing LUKS device", "mapper", cfg.MapperName, "device", disk)
		if err := closeLUKSWithRetry(ctx, m.runner, m.log(), cfg.MapperName, m.retryCount, m.retryInterval); err != nil {
			return EjectResult{}, err
		}
	}

	// Secondary verification before spinning down or deleting the block device.
	stillOpen, err := isLUKSOpen(ctx, m.runner, cfg.MapperName)
	if err != nil {
		return EjectResult{}, err
	}
	if stillOpen {
		return EjectResult{}, fmt.Errorf("%w: LUKS device %s is still open", ErrTargetBusy, cfg.MapperName)
	}
	verifyEntries, err := m.sys.ReadMountInfo()
	if err != nil {
		return EjectResult{}, err
	}
	if verifyState, _ := inspectMountAtTarget(verifyEntries, m.mountTarget, id); verifyState == mountStateOurs {
		return EjectResult{}, fmt.Errorf("%w: %s is still mounted", ErrTargetBusy, m.mountTarget)
	}

	effectiveType, verified, err := m.spindownDisk(ctx, cfg.SmartDeviceType, disk)
	if err != nil {
		return EjectResult{}, err
	}

	if err := m.sys.DeleteBlockDevice(pkname); err != nil {
		return EjectResult{}, err
	}
	m.log().Info("ejected block device",
		"device", disk,
		"pkname", pkname,
		"device_type", effectiveType,
		"standby_verified", verified,
	)

	return EjectResult{
		Status:          "ejected",
		Device:          disk,
		StandbyVerified: verified,
	}, nil
}
