package storage

import "errors"

// Sentinel errors returned by storage operations for consistent HTTP status
// and error code mapping.
var (
	ErrOperationInProgress    = errors.New("operation_in_progress")
	ErrTargetDiskNotPresent   = errors.New("target_disk_not_present")
	ErrNotLUKSDevice          = errors.New("not_luks_device")
	ErrMountTargetOccupied    = errors.New("mount_target_occupied")
	ErrMountModeMismatch      = errors.New("mount_mode_mismatch")
	ErrNotMounted             = errors.New("not_mounted")
	ErrTargetBusy             = errors.New("target_busy")
	ErrSelfTestAlreadyRunning = errors.New("self_test_already_running")
	ErrSentinelMissing        = errors.New("sentinel_missing")
	ErrDiskUnhealthy          = errors.New("disk_unhealthy")
	ErrSelfTestFailed         = errors.New("self_test_failed")
	ErrInvalidRequest         = errors.New("invalid_request")
)
