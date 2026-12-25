package storage

// StatusResult represents the read-only state of the target cold-backup disk.
type StatusResult struct {
	DiskPresent bool   `json:"disk_present"`
	LUKSOpen    bool   `json:"luks_open"`
	Mounted     bool   `json:"mounted"`
	MountMode   string `json:"mount_mode"`
	MountTarget string `json:"mount_target"`
}

// MountOptions configures a POST /mount operation.
type MountOptions struct {
	ReadOnly bool `json:"read_only"`
}

// MountResult is returned by POST /mount.
type MountResult struct {
	Status string `json:"status"` // "mounted" or "already_mounted"
	Mode   string `json:"mode"`   // "rw" or "ro"
}

// RemountResult is returned by POST /remount-ro.
type RemountResult struct {
	Status string `json:"status"` // "remounted"
	Mode   string `json:"mode"`   // "ro"
}

// UnmountResult is returned by POST /unmount.
type UnmountResult struct {
	Status string `json:"status"` // "unmounted" or "already_unmounted"
}

// EjectResult is returned by POST /eject.
type EjectResult struct {
	Status          string `json:"status"`           // "ejected"
	Device          string `json:"device"`           // e.g. "/dev/sdb"
	StandbyVerified bool   `json:"standby_verified"` // smartctl -n standby -i confirmed STANDBY
}

// SMARTLastTest summarizes the most recent SMART self-test log entry.
type SMARTLastTest struct {
	Type   string `json:"type"`
	Status string `json:"status"`
	Passed bool   `json:"passed"`
}

// SMARTReport is returned by GET /smart.
type SMARTReport struct {
	Device              string         `json:"device"`
	Passed              bool           `json:"passed"`
	TemperatureC        int            `json:"temperature_c"`
	PowerOnHours        int            `json:"power_on_hours"`
	ReallocatedSectors  int            `json:"reallocated_sectors"`
	PendingSectors      int            `json:"pending_sectors"`
	UncorrectableErrors int            `json:"uncorrectable_errors"`
	SelfTestRunning     bool           `json:"self_test_running"`
	RemainingPercent    int            `json:"remaining_percent"`
	LastTest            *SMARTLastTest `json:"last_test,omitempty"`
	ExitCode            int            `json:"exit_code,omitempty"`
	Warnings            []string       `json:"warnings,omitempty"`
}

// SMARTTestRequest configures POST /smart/test.
type SMARTTestRequest struct {
	Mode string `json:"mode"` // "short" or "long"
	Wait bool   `json:"wait"`
}

// SMARTTestResult is returned by POST /smart/test.
type SMARTTestResult struct {
	Status           string         `json:"status"` // "started", "completed", "failed"
	Device           string         `json:"device"`
	Mode             string         `json:"mode"`
	EstimatedMinutes int            `json:"estimated_minutes,omitempty"`
	LastTest         *SMARTLastTest `json:"last_test,omitempty"`
	Error            string         `json:"error,omitempty"`
}
