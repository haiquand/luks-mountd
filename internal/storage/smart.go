package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// smartctl 8-bit exit status bitmask flags.
const (
	smartBitCommandParse = 1 << 0 // 0x01: command line did not parse
	smartBitDeviceOpen   = 1 << 1 // 0x02: device open failed
	smartBitSomeCmdFail  = 1 << 2 // 0x04: some SMART or ATA command failed
	smartBitDiskFailing  = 1 << 3 // 0x08: SMART status returned DISK FAILING
	smartBitPrefail      = 1 << 4 // 0x10: prefail attribute <= threshold
	smartBitPastPrefail  = 1 << 5 // 0x20: attribute <= threshold in the past
	smartBitErrorLog     = 1 << 6 // 0x40: device error log contains errors
	smartBitSelfTestLog  = 1 << 7 // 0x80: self-test log contains errors
)

var parentDevNameRegexp = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

type smartctlOutput struct {
	SmartStatus *struct {
		Passed *bool `json:"passed"`
	} `json:"smart_status"`
	Temperature *struct {
		Current *int `json:"current"`
	} `json:"temperature"`
	PowerOnTime *struct {
		Hours *int `json:"hours"`
	} `json:"power_on_time"`
	ATASmartAttributes *struct {
		Table []smartctlAttr `json:"table"`
	} `json:"ata_smart_attributes"`
	ATASmartData *struct {
		SelfTest *struct {
			Status *struct {
				Value            *int   `json:"value"`
				String           string `json:"string"`
				RemainingPercent *int   `json:"remaining_percent"`
			} `json:"status"`
			PollingMinutes *struct {
				Short    *int `json:"short"`
				Extended *int `json:"extended"`
			} `json:"polling_minutes"`
		} `json:"self_test"`
	} `json:"ata_smart_data"`
	ATASmartSelfTestLog *struct {
		Standard *struct {
			Table []smartctlSelfTestEntry `json:"table"`
		} `json:"standard"`
	} `json:"ata_smart_self_test_log"`
	NVMeSmartHealth *struct {
		Temperature  *int `json:"temperature"`
		PowerOnHours *int `json:"power_on_hours"`
		MediaErrors  *int `json:"media_errors"`
	} `json:"nvme_smart_health_information_log"`
}

type smartctlAttr struct {
	ID  int `json:"id"`
	Raw struct {
		Value  *int64 `json:"value"`
		String string `json:"string"`
	} `json:"raw"`
}

type smartctlSelfTestEntry struct {
	Type struct {
		Value  *int   `json:"value"`
		String string `json:"string"`
	} `json:"type"`
	Status struct {
		Value  *int   `json:"value"`
		String string `json:"string"`
		Passed *bool  `json:"passed"`
	} `json:"status"`
	LifetimeHours *int `json:"lifetime_hours"`
}

func (o *smartctlOutput) hasValidSMARTData() bool {
	if o == nil {
		return false
	}
	if o.SmartStatus != nil && o.SmartStatus.Passed != nil {
		return true
	}
	if o.ATASmartAttributes != nil && len(o.ATASmartAttributes.Table) > 0 {
		return true
	}
	if o.NVMeSmartHealth != nil {
		return true
	}
	return false
}

func (o *smartctlOutput) hasValidControlJSON() bool {
	if o == nil {
		return false
	}
	return o.hasValidSMARTData() || o.ATASmartData != nil || o.ATASmartSelfTestLog != nil
}

// ResolveParentDisk resolves the LUKS device matching uuid to its parent
// whole-disk block device path (e.g. /dev/sda or /dev/nvme0n1).
func (m *Manager) ResolveParentDisk(ctx context.Context, uuid string) (string, error) {
	devicePath, err := m.resolveLUKSDevice(ctx, uuid)
	if err != nil {
		return "", err
	}

	realDev, err := m.sys.EvalSymlinks(devicePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrTargetDiskNotPresent
		}
		return "", fmt.Errorf("resolve symlink for %s: %w", devicePath, err)
	}

	res, err := m.runner.Run(ctx, nil, "lsblk", "-d", "-no", "PKNAME", realDev)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", fmt.Errorf("lsblk PKNAME failed for %s (exit %d)", realDev, res.ExitCode)
	}

	pkname := strings.TrimSpace(string(res.Stdout))
	if pkname != "" {
		if !isSafeDevName(pkname) {
			return "", fmt.Errorf("invalid parent device name %q", pkname)
		}
		return "/dev/" + pkname, nil
	}

	// Whole-disk LUKS without a partition table has empty PKNAME.
	typeRes, err := m.runner.Run(ctx, nil, "lsblk", "-d", "-no", "TYPE", realDev)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", fmt.Errorf("lsblk TYPE failed for %s (exit %d)", realDev, typeRes.ExitCode)
	}
	if strings.TrimSpace(string(typeRes.Stdout)) != "disk" {
		return "", fmt.Errorf("device %s has no parent disk and is not of type disk", realDev)
	}
	cleanReal := filepath.Clean(realDev)
	if !filepath.IsAbs(cleanReal) || !isSafeDevName(filepath.Base(cleanReal)) {
		return "", fmt.Errorf("invalid disk device path %q", realDev)
	}
	return cleanReal, nil
}

func isSafeDevName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	return parentDevNameRegexp.MatchString(name)
}

func buildSmartctlArgs(deviceType string, baseArgs []string, disk string) []string {
	args := make([]string, 0, len(baseArgs)+3)
	if deviceType != "" {
		args = append(args, "-d", deviceType)
	}
	args = append(args, baseArgs...)
	args = append(args, disk)
	return args
}

func parseSmartctlJSON(raw []byte) (*smartctlOutput, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var out smartctlOutput
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, false
	}
	return &out, true
}

// runSmartctlWithFallback executes smartctl with configuredType. When
// configuredType is "" or "auto", it runs without -d first and retries once
// with -d sat if exit code has Bit 1/2 and stdout lacks valid SMART JSON.
func (m *Manager) runSmartctlWithFallback(ctx context.Context, configuredType string, baseArgs []string, disk string, diskCheck func(*smartctlOutput) bool) (CmdResult, *smartctlOutput, bool, string, error) {
	allowFallback := configuredType == "" || configuredType == "auto"
	effectiveType := configuredType
	if allowFallback {
		effectiveType = ""
	}

	m.log().Info("running smartctl", "device", disk, "device_type", effectiveType)
	args := buildSmartctlArgs(effectiveType, baseArgs, disk)
	res, err := m.runner.Run(ctx, nil, "smartctl", args...)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return res, nil, false, effectiveType, ctxErr
	}
	if res.ExitCode < 0 {
		return res, nil, false, effectiveType, fmt.Errorf("smartctl exec failed: %w", err)
	}

	parsed, ok := parseSmartctlJSON(res.Stdout)
	if allowFallback && (res.ExitCode&(smartBitDeviceOpen|smartBitSomeCmdFail)) != 0 && (!ok || !diskCheck(parsed)) {
		effectiveType = "sat"
		m.log().Info("smartctl falling back to -d sat", "device", disk, "device_type", effectiveType, "prev_exit_code", res.ExitCode)
		satArgs := buildSmartctlArgs(effectiveType, baseArgs, disk)
		satRes, satErr := m.runner.Run(ctx, nil, "smartctl", satArgs...)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return satRes, nil, false, effectiveType, ctxErr
		}
		if satRes.ExitCode < 0 {
			return satRes, nil, false, effectiveType, fmt.Errorf("smartctl -d sat exec failed: %w", satErr)
		}
		satParsed, satOK := parseSmartctlJSON(satRes.Stdout)
		return satRes, satParsed, satOK, effectiveType, nil
	}

	return res, parsed, ok, effectiveType, nil
}

func evaluateSmartExitCode(exitCode int, hasValidData bool) (warnings []string, hardErr error) {
	if exitCode&smartBitCommandParse != 0 {
		return nil, fmt.Errorf("smartctl command parse error (exit %d)", exitCode)
	}
	if exitCode&smartBitDeviceOpen != 0 {
		return nil, fmt.Errorf("smartctl failed to open device (exit %d)", exitCode)
	}
	if exitCode&smartBitSomeCmdFail != 0 {
		if !hasValidData {
			return nil, fmt.Errorf("smartctl SMART command failed without valid data (exit %d)", exitCode)
		}
		warnings = append(warnings, "smartctl reported partial SMART command failure (bit 2)")
	}
	if exitCode&smartBitDiskFailing != 0 {
		warnings = append(warnings, "SMART status reports DISK FAILING (bit 3)")
	}
	if exitCode&smartBitPrefail != 0 {
		warnings = append(warnings, "SMART prefail attribute at or below threshold (bit 4)")
	}
	if exitCode&smartBitPastPrefail != 0 {
		warnings = append(warnings, "SMART attribute was below threshold in the past (bit 5)")
	}
	if exitCode&smartBitErrorLog != 0 {
		warnings = append(warnings, "SMART device error log contains historical errors (bit 6)")
	}
	if exitCode&smartBitSelfTestLog != 0 {
		warnings = append(warnings, "SMART self-test log contains historical errors (bit 7)")
	}
	return warnings, nil
}

// SMART collects SMART health metrics for the configured disk without acquiring opMu.
func (m *Manager) SMART(ctx context.Context) (SMARTReport, error) {
	m.CancelIdleSpindown()
	cfg, err := m.loader.LoadWithoutSecrets(ctx)
	if err != nil {
		return SMARTReport{}, err
	}

	disk, err := m.ResolveParentDisk(ctx, cfg.LUKSUUID)
	if err != nil {
		return SMARTReport{}, err
	}
	m.log().Info("resolved parent disk for SMART", "device", disk)

	baseArgs := []string{"-H", "-A", "-c", "-l", "selftest", "-j"}
	res, out, jsonOK, _, err := m.runSmartctlWithFallback(ctx, cfg.SmartDeviceType, baseArgs, disk, (*smartctlOutput).hasValidSMARTData)
	if err != nil {
		return SMARTReport{}, err
	}

	hasData := jsonOK && out.hasValidSMARTData()
	warnings, hardErr := evaluateSmartExitCode(res.ExitCode, hasData)
	if hardErr != nil {
		return SMARTReport{}, hardErr
	}
	if !jsonOK || !hasData {
		return SMARTReport{}, fmt.Errorf("smartctl returned incomplete SMART JSON (exit %d)", res.ExitCode)
	}

	report := SMARTReport{
		Device:   disk,
		ExitCode: res.ExitCode,
		Warnings: warnings,
	}

	populateSMARTReport(&report, out)

	smartStatusPassed := out.SmartStatus != nil && out.SmartStatus.Passed != nil && *out.SmartStatus.Passed
	report.Passed = smartStatusPassed &&
		(res.ExitCode&(smartBitDiskFailing|smartBitPrefail)) == 0 &&
		report.PendingSectors == 0 &&
		report.UncorrectableErrors == 0

	m.log().Info("SMART health summary",
		"device", report.Device,
		"passed", report.Passed,
		"temperature_c", report.TemperatureC,
		"power_on_hours", report.PowerOnHours,
		"reallocated_sectors", report.ReallocatedSectors,
		"pending_sectors", report.PendingSectors,
		"uncorrectable_errors", report.UncorrectableErrors,
		"exit_code", report.ExitCode,
		"warnings", report.Warnings,
	)

	return report, nil
}

// StartSMARTTest starts a short or long SMART self-test on the configured disk.
// It uses smartMu (never opMu) to prevent duplicate concurrent self-tests while
// keeping mount/unmount operations unblocked.
func (m *Manager) StartSMARTTest(ctx context.Context, req SMARTTestRequest) (SMARTTestResult, error) {
	m.CancelIdleSpindown()
	if req.Mode != "short" && req.Mode != "long" {
		return SMARTTestResult{}, fmt.Errorf("%w: mode must be short or long", ErrInvalidRequest)
	}

	m.smartMu.Lock()
	if m.smartTestActive {
		m.smartMu.Unlock()
		return SMARTTestResult{}, ErrSelfTestAlreadyRunning
	}
	m.smartTestActive = true
	m.smartMu.Unlock()
	defer func() {
		m.smartMu.Lock()
		m.smartTestActive = false
		m.smartMu.Unlock()
	}()

	cfg, err := m.loader.LoadWithoutSecrets(ctx)
	if err != nil {
		return SMARTTestResult{}, err
	}

	disk, err := m.ResolveParentDisk(ctx, cfg.LUKSUUID)
	if err != nil {
		return SMARTTestResult{}, err
	}

	checkArgs := []string{"-c", "-l", "selftest", "-j"}
	checkRes, checkOut, checkOK, effectiveType, err := m.runSmartctlWithFallback(ctx, cfg.SmartDeviceType, checkArgs, disk, (*smartctlOutput).hasValidControlJSON)
	if err != nil {
		return SMARTTestResult{}, err
	}
	if _, hardErr := evaluateSmartExitCode(checkRes.ExitCode, checkOK && checkOut.hasValidControlJSON()); hardErr != nil {
		return SMARTTestResult{}, hardErr
	}
	if running, _ := extractSelfTestStatus(checkOut); running {
		return SMARTTestResult{}, ErrSelfTestAlreadyRunning
	}
	estimated := extractEstimatedMinutes(checkOut, req.Mode)

	m.log().Info("starting SMART self-test", "device", disk, "mode", req.Mode, "wait", req.Wait, "device_type", effectiveType)
	startArgs := []string{"-t", req.Mode, "-j"}
	var startRes CmdResult
	var startOut *smartctlOutput
	var startOK bool
	if effectiveType != "" {
		startRes, startOut, startOK, _, err = m.runSmartctlWithFallback(ctx, effectiveType, startArgs, disk, (*smartctlOutput).hasValidControlJSON)
	} else {
		startRes, startOut, startOK, effectiveType, err = m.runSmartctlWithFallback(ctx, cfg.SmartDeviceType, startArgs, disk, (*smartctlOutput).hasValidControlJSON)
	}
	if err != nil {
		return SMARTTestResult{}, err
	}
	if _, hardErr := evaluateSmartExitCode(startRes.ExitCode, startOK && startOut.hasValidControlJSON()); hardErr != nil {
		return SMARTTestResult{}, hardErr
	}
	if est := extractEstimatedMinutes(startOut, req.Mode); est > 0 {
		estimated = est
	}
	m.log().Info("SMART self-test started", "device", disk, "mode", req.Mode, "estimated_minutes", estimated, "device_type", effectiveType)

	if !req.Wait {
		return SMARTTestResult{
			Status:           "started",
			Device:           disk,
			Mode:             req.Mode,
			EstimatedMinutes: estimated,
		}, nil
	}

	pollInterval := m.smartShortPollInterval
	if req.Mode == "long" {
		pollInterval = m.smartLongPollInterval
	}

	for {
		if err := sleepWithContext(ctx, pollInterval); err != nil {
			// Stop polling cleanly without aborting the drive's internal self-test.
			m.log().Warn("SMART self-test polling cancelled; drive test left running", "device", disk, "mode", req.Mode)
			return SMARTTestResult{}, err
		}

		pollArgs := buildSmartctlArgs(effectiveType, checkArgs, disk)
		pollRes, pollErr := m.runner.Run(ctx, nil, "smartctl", pollArgs...)
		if ctxErr := ctx.Err(); ctxErr != nil {
			m.log().Warn("SMART self-test polling cancelled; drive test left running", "device", disk, "mode", req.Mode)
			return SMARTTestResult{}, ctxErr
		}
		if pollRes.ExitCode < 0 {
			return SMARTTestResult{}, fmt.Errorf("smartctl poll exec failed: %w", pollErr)
		}
		pollOut, pollOK := parseSmartctlJSON(pollRes.Stdout)
		if _, hardErr := evaluateSmartExitCode(pollRes.ExitCode, pollOK && pollOut.hasValidControlJSON()); hardErr != nil {
			return SMARTTestResult{}, hardErr
		}

		running, remaining := extractSelfTestStatus(pollOut)
		if running {
			m.log().Info("SMART self-test in progress", "device", disk, "mode", req.Mode, "remaining_percent", remaining)
			continue
		}

		last := extractLastSelfTest(pollOut)
		result := SMARTTestResult{
			Device:           disk,
			Mode:             req.Mode,
			EstimatedMinutes: estimated,
			LastTest:         last,
		}
		if last != nil && last.Passed {
			result.Status = "completed"
			m.log().Info("SMART self-test finished", "device", disk, "mode", req.Mode, "status", result.Status, "passed", true)
			return result, nil
		}
		result.Status = "failed"
		if last != nil && last.Status != "" {
			result.Error = last.Status
		} else {
			result.Error = "self-test did not report passing status"
		}
		m.log().Info("SMART self-test finished", "device", disk, "mode", req.Mode, "status", result.Status, "passed", false)
		return result, ErrSelfTestFailed
	}
}

// spindownDisk issues L1 standby (`smartctl [-d <type>] -s standby,now <disk>`)
// with optional auto fallback to `-d sat`, then verifies STANDBY non-destructively
// with `smartctl [-d <effectiveType>] -n standby -i <disk>`.
func (m *Manager) spindownDisk(ctx context.Context, configuredType, disk string) (effectiveType string, standbyVerified bool, err error) {
	allowFallback := configuredType == "" || configuredType == "auto"
	effectiveType = configuredType
	if allowFallback {
		effectiveType = ""
	}

	standbyArgs := buildSmartctlArgs(effectiveType, []string{"-s", "standby,now"}, disk)
	m.log().Info("issuing disk standby command", "device", disk, "device_type", effectiveType)
	res, runErr := m.runner.Run(ctx, nil, "smartctl", standbyArgs...)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return effectiveType, false, ctxErr
	}
	if res.ExitCode < 0 {
		return effectiveType, false, fmt.Errorf("smartctl standby exec failed: %w", runErr)
	}

	if allowFallback && (res.ExitCode&(smartBitCommandParse|smartBitDeviceOpen|smartBitSomeCmdFail)) != 0 {
		effectiveType = "sat"
		m.log().Info("smartctl standby falling back to -d sat", "device", disk, "device_type", effectiveType, "prev_exit_code", res.ExitCode)
		satArgs := buildSmartctlArgs(effectiveType, []string{"-s", "standby,now"}, disk)
		res, runErr = m.runner.Run(ctx, nil, "smartctl", satArgs...)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return effectiveType, false, ctxErr
		}
		if res.ExitCode < 0 {
			return effectiveType, false, fmt.Errorf("smartctl -d sat standby exec failed: %w", runErr)
		}
	}

	if runErr != nil || res.ExitCode != 0 {
		return effectiveType, false, fmt.Errorf("smartctl standby failed for %s (exit %d)", disk, res.ExitCode)
	}

	// Non-blocking standby check: -n standby returns exit code 2 when drive is in STANDBY without waking it.
	checkArgs := buildSmartctlArgs(effectiveType, []string{"-n", "standby", "-i"}, disk)
	checkRes, _ := m.runner.Run(ctx, nil, "smartctl", checkArgs...)
	if checkRes.ExitCode == 2 {
		standbyVerified = true
	}

	m.log().Info("disk spindown completed",
		"device", disk,
		"device_type", effectiveType,
		"standby_verified", standbyVerified,
	)
	return effectiveType, standbyVerified, nil
}

func populateSMARTReport(report *SMARTReport, out *smartctlOutput) {
	if out.Temperature != nil && out.Temperature.Current != nil {
		report.TemperatureC = *out.Temperature.Current
	} else if out.NVMeSmartHealth != nil && out.NVMeSmartHealth.Temperature != nil {
		report.TemperatureC = *out.NVMeSmartHealth.Temperature
	}

	if out.PowerOnTime != nil && out.PowerOnTime.Hours != nil {
		report.PowerOnHours = *out.PowerOnTime.Hours
	} else if out.NVMeSmartHealth != nil && out.NVMeSmartHealth.PowerOnHours != nil {
		report.PowerOnHours = *out.NVMeSmartHealth.PowerOnHours
	}

	if out.ATASmartAttributes != nil {
		var temp194, temp190 *int
		var hours9 *int
		for _, attr := range out.ATASmartAttributes.Table {
			switch attr.ID {
			case 5:
				report.ReallocatedSectors = int(attrRawValue(attr))
			case 9:
				v := int(attrRawValue(attr))
				hours9 = &v
			case 190:
				v := parseAttrTemperature(attr)
				temp190 = &v
			case 194:
				v := parseAttrTemperature(attr)
				temp194 = &v
			case 197:
				report.PendingSectors = int(attrRawValue(attr))
			case 198:
				report.UncorrectableErrors = int(attrRawValue(attr))
			}
		}
		if report.TemperatureC == 0 {
			if temp194 != nil {
				report.TemperatureC = *temp194
			} else if temp190 != nil {
				report.TemperatureC = *temp190
			}
		}
		if report.PowerOnHours == 0 && hours9 != nil {
			report.PowerOnHours = *hours9
		}
	} else if out.NVMeSmartHealth != nil && out.NVMeSmartHealth.MediaErrors != nil {
		report.UncorrectableErrors = *out.NVMeSmartHealth.MediaErrors
	}

	report.SelfTestRunning, report.RemainingPercent = extractSelfTestStatus(out)
	report.LastTest = extractLastSelfTest(out)
}

func attrRawValue(attr smartctlAttr) int64 {
	if attr.Raw.Value != nil {
		return *attr.Raw.Value
	}
	return 0
}

func parseAttrTemperature(attr smartctlAttr) int {
	if attr.Raw.String != "" {
		fields := strings.Fields(attr.Raw.String)
		if len(fields) > 0 {
			if v, err := strconv.Atoi(fields[0]); err == nil {
				return v
			}
		}
	}
	if attr.Raw.Value != nil {
		return int(*attr.Raw.Value & 0xff)
	}
	return 0
}

func extractSelfTestStatus(out *smartctlOutput) (running bool, remainingPercent int) {
	if out == nil || out.ATASmartData == nil || out.ATASmartData.SelfTest == nil || out.ATASmartData.SelfTest.Status == nil {
		return false, 0
	}
	st := out.ATASmartData.SelfTest.Status
	if (st.Value != nil && (*st.Value&0xf0) == 0xf0) || strings.Contains(strings.ToLower(st.String), "in progress") {
		running = true
		if st.RemainingPercent != nil {
			remainingPercent = *st.RemainingPercent
		} else if st.Value != nil && (*st.Value&0xf0) == 0xf0 {
			remainingPercent = (*st.Value & 0x0f) * 10
		}
	}
	return running, remainingPercent
}

func extractEstimatedMinutes(out *smartctlOutput, mode string) int {
	if out == nil || out.ATASmartData == nil || out.ATASmartData.SelfTest == nil || out.ATASmartData.SelfTest.PollingMinutes == nil {
		return 0
	}
	pm := out.ATASmartData.SelfTest.PollingMinutes
	if mode == "short" && pm.Short != nil {
		return *pm.Short
	}
	if mode == "long" && pm.Extended != nil {
		return *pm.Extended
	}
	return 0
}

func extractLastSelfTest(out *smartctlOutput) *SMARTLastTest {
	if out == nil || out.ATASmartSelfTestLog == nil || out.ATASmartSelfTestLog.Standard == nil {
		return nil
	}
	table := out.ATASmartSelfTestLog.Standard.Table
	if len(table) == 0 {
		return nil
	}
	entry := table[0]
	passed := false
	if entry.Status.Passed != nil {
		passed = *entry.Status.Passed
	} else if entry.Status.Value != nil {
		passed = *entry.Status.Value == 0
	} else {
		passed = strings.Contains(strings.ToLower(entry.Status.String), "completed without error")
	}
	return &SMARTLastTest{
		Type:   entry.Type.String,
		Status: entry.Status.String,
		Passed: passed,
	}
}
