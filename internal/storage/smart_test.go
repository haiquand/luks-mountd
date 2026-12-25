package storage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haiquand/luks-mountd/internal/config"
)

func newSmartTestManager(t *testing.T, devType string, sys *fakeSysFS, runner *fakeRunner) *Manager {
	t.Helper()
	loader := &fakeLoader{
		cfg: func() *config.DriveConfig {
			return &config.DriveConfig{
				LUKSUUID:        testUUID,
				MapperName:      testMapperName,
				SmartDeviceType: devType,
				LUKSPassphrase:  []byte(testPassphrase),
				HelperToken:     []byte(testToken),
			}
		},
	}
	mgr, err := NewManager(ManagerConfig{
		MountTarget:            testMountTarget,
		SMARTShortPollInterval: 5 * time.Millisecond,
		SMARTLongPollInterval:  5 * time.Millisecond,
	}, loader, runner)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.sys = sys
	return mgr
}

func smartFullJSON(passed bool, reallocated, pending, uncorrectable int, temp, hours int, includeTopLevel bool) []byte {
	top := ""
	if includeTopLevel {
		top = fmt.Sprintf(`"temperature": {"current": %d}, "power_on_time": {"hours": %d},`, temp, hours)
	}
	return []byte(fmt.Sprintf(`{
		"smart_status": {"passed": %t},
		%s
		"ata_smart_attributes": {
			"table": [
				{"id": 5, "raw": {"value": %d, "string": "%d"}},
				{"id": 9, "raw": {"value": %d, "string": "%d"}},
				{"id": 190, "raw": {"value": %d, "string": "%d (Min/Max 19/42)"}},
				{"id": 197, "raw": {"value": %d, "string": "%d"}},
				{"id": 198, "raw": {"value": %d, "string": "%d"}}
			]
		},
		"ata_smart_data": {
			"self_test": {
				"status": {"value": 0, "string": "completed without error"},
				"polling_minutes": {"short": 2, "extended": 120}
			}
		},
		"ata_smart_self_test_log": {
			"standard": {
				"table": [
					{
						"type": {"value": 1, "string": "Short offline"},
						"status": {"value": 0, "string": "Completed without error", "passed": true},
						"lifetime_hours": 100
					}
				]
			}
		}
	}`, passed, top, reallocated, reallocated, hours, hours, temp, temp, pending, pending, uncorrectable, uncorrectable))
}

func TestResolveParentDisk(t *testing.T) {
	t.Parallel()

	t.Run("partition resolves to /dev/pkname", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sdb1"}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "lsblk" && slices.Equal(cmd.args, []string{"-d", "-no", "PKNAME", "/dev/sdb1"}) {
				return CmdResult{Stdout: []byte("sdb\n")}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr := newSmartTestManager(t, "", sys, runner)
		disk, err := mgr.ResolveParentDisk(context.Background(), testUUID)
		if err != nil || disk != "/dev/sdb" {
			t.Fatalf("got (%q, %v), want (/dev/sdb, nil)", disk, err)
		}
	})

	t.Run("whole disk without partition", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sdc"}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if slices.Equal(cmd.args, []string{"-d", "-no", "PKNAME", "/dev/sdc"}) {
				return CmdResult{Stdout: []byte("\n")}, nil
			}
			if slices.Equal(cmd.args, []string{"-d", "-no", "TYPE", "/dev/sdc"}) {
				return CmdResult{Stdout: []byte("disk\n")}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr := newSmartTestManager(t, "", sys, runner)
		disk, err := mgr.ResolveParentDisk(context.Background(), testUUID)
		if err != nil || disk != "/dev/sdc" {
			t.Fatalf("got (%q, %v), want (/dev/sdc, nil)", disk, err)
		}
	})

	t.Run("missing disk", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: false}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "blkid" && slices.Equal(cmd.args, []string{"-c", "/dev/null", "-t", "UUID=" + testUUID, "-o", "device"}) {
				return CmdResult{ExitCode: 2}, errors.New("exit status 2")
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr := newSmartTestManager(t, "", sys, runner)
		if _, err := mgr.ResolveParentDisk(context.Background(), testUUID); !errors.Is(err, ErrTargetDiskNotPresent) {
			t.Fatalf("expected ErrTargetDiskNotPresent, got %v", err)
		}
	})

	t.Run("fallback to blkid when /dev/disk/by-uuid is absent (embedded NAS)", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: false, resolvedLink: "/dev/sdb1"}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "blkid" && slices.Equal(cmd.args, []string{"-c", "/dev/null", "-t", "UUID=" + testUUID, "-o", "device"}) {
				return CmdResult{Stdout: []byte("/dev/sdb1\n")}, nil
			}
			if cmd.name == "lsblk" && slices.Equal(cmd.args, []string{"-d", "-no", "PKNAME", "/dev/sdb1"}) {
				return CmdResult{Stdout: []byte("sdb\n")}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr := newSmartTestManager(t, "", sys, runner)
		disk, err := mgr.ResolveParentDisk(context.Background(), testUUID)
		if err != nil || disk != "/dev/sdb" {
			t.Fatalf("got (%q, %v), want (/dev/sdb, nil)", disk, err)
		}
	})

	t.Run("blkid fallback rejects ambiguous or unsafe paths", func(t *testing.T) {
		for _, out := range []string{"/dev/sdb1\n/dev/sdc1\n", "/tmp/evil\n", "/dev/../etc/passwd\n"} {
			sys := &fakeSysFS{diskExists: false}
			runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
				return CmdResult{Stdout: []byte(out)}, nil
			}}
			mgr := newSmartTestManager(t, "", sys, runner)
			if _, err := mgr.ResolveParentDisk(context.Background(), testUUID); err == nil {
				t.Errorf("expected error for blkid output %q", out)
			}
		}
	})

	t.Run("rejects unsafe pkname and non-disk type", func(t *testing.T) {
		for _, badPK := range []string{"..", "sda;id", "sda/sub", "sda\nsdb"} {
			sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sdb1"}
			runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
				return CmdResult{Stdout: []byte(badPK)}, nil
			}}
			mgr := newSmartTestManager(t, "", sys, runner)
			if _, err := mgr.ResolveParentDisk(context.Background(), testUUID); err == nil {
				t.Errorf("expected error for unsafe PKNAME %q", badPK)
			}
		}

		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/dm-0"}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if slices.Equal(cmd.args, []string{"-d", "-no", "PKNAME", "/dev/dm-0"}) {
				return CmdResult{Stdout: []byte("")}, nil
			}
			return CmdResult{Stdout: []byte("crypt\n")}, nil
		}}
		mgr := newSmartTestManager(t, "", sys, runner)
		if _, err := mgr.ResolveParentDisk(context.Background(), testUUID); err == nil {
			t.Fatal("expected error for non-disk type with empty PKNAME")
		}
	})
}

func TestSMARTExitBitmaskAndHealthLogic(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		exitCode     int
		stdout       []byte
		wantErr      bool
		wantPassed   bool
		wantWarnings int
	}{
		{
			name:         "healthy with ATA fallback temp 190 and hours 9",
			exitCode:     0,
			stdout:       smartFullJSON(true, 1, 0, 0, 34, 1234, false),
			wantPassed:   true,
			wantWarnings: 0,
		},
		{
			name:     "bit 0 hard error",
			exitCode: smartBitCommandParse,
			stdout:   smartFullJSON(true, 0, 0, 0, 30, 100, true),
			wantErr:  true,
		},
		{
			name:     "bit 1 hard error",
			exitCode: smartBitDeviceOpen,
			stdout:   []byte(`{}`),
			wantErr:  true,
		},
		{
			name:         "bit 2 with valid data degrades to warning",
			exitCode:     smartBitSomeCmdFail,
			stdout:       smartFullJSON(true, 0, 0, 0, 30, 100, true),
			wantPassed:   true,
			wantWarnings: 1,
		},
		{
			name:     "bit 2 without valid data is hard error",
			exitCode: smartBitSomeCmdFail,
			stdout:   []byte(`{"smartctl": {"exit_status": 4}}`),
			wantErr:  true,
		},
		{
			name:         "bit 3 marks failing",
			exitCode:     smartBitDiskFailing,
			stdout:       smartFullJSON(true, 0, 0, 0, 30, 100, true),
			wantPassed:   false,
			wantWarnings: 1,
		},
		{
			name:         "bit 4 marks failing",
			exitCode:     smartBitPrefail,
			stdout:       smartFullJSON(true, 0, 0, 0, 30, 100, true),
			wantPassed:   false,
			wantWarnings: 1,
		},
		{
			name:         "bits 5 6 7 historical only keep passed true",
			exitCode:     smartBitPastPrefail | smartBitErrorLog | smartBitSelfTestLog,
			stdout:       smartFullJSON(true, 0, 0, 0, 30, 100, true),
			wantPassed:   true,
			wantWarnings: 3,
		},
		{
			name:       "pending sectors > 0 marks unhealthy",
			exitCode:   0,
			stdout:     smartFullJSON(true, 0, 2, 0, 30, 100, true),
			wantPassed: false,
		},
		{
			name:       "uncorrectable errors > 0 marks unhealthy",
			exitCode:   0,
			stdout:     smartFullJSON(true, 0, 0, 1, 30, 100, true),
			wantPassed: false,
		},
		{
			name:       "smart_status passed false marks unhealthy",
			exitCode:   0,
			stdout:     smartFullJSON(false, 0, 0, 0, 30, 100, true),
			wantPassed: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
			runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
				if cmd.name == "lsblk" {
					return CmdResult{Stdout: []byte("sda\n")}, nil
				}
				var err error
				if tc.exitCode != 0 {
					err = fmt.Errorf("exit %d", tc.exitCode)
				}
				return CmdResult{Stdout: tc.stdout, ExitCode: tc.exitCode}, err
			}}
			// Use explicit device type so bit 1/2 tests check exit handling directly without fallback retry.
			mgr := newSmartTestManager(t, "sat", sys, runner)
			report, err := mgr.SMART(context.Background())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got report %+v", report)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if report.Passed != tc.wantPassed {
				t.Fatalf("Passed = %v, want %v (report=%+v)", report.Passed, tc.wantPassed, report)
			}
			if tc.wantWarnings > 0 && len(report.Warnings) != tc.wantWarnings {
				t.Fatalf("Warnings = %v (len %d), want len %d", report.Warnings, len(report.Warnings), tc.wantWarnings)
			}
			if tc.name == "healthy with ATA fallback temp 190 and hours 9" {
				if report.TemperatureC != 34 || report.PowerOnHours != 1234 || report.ReallocatedSectors != 1 {
					t.Fatalf("unexpected parsed metrics: %+v", report)
				}
				if report.LastTest == nil || !report.LastTest.Passed {
					t.Fatalf("unexpected last test: %+v", report.LastTest)
				}
			}
		})
	}
}

func TestSMARTAutoFallbackAndExplicitType(t *testing.T) {
	t.Parallel()

	t.Run("auto falls back to -d sat on bit 2 without valid json", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
		var smartCalls [][]string
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "lsblk" {
				return CmdResult{Stdout: []byte("sda\n")}, nil
			}
			smartCalls = append(smartCalls, cmd.args)
			if !slices.Contains(cmd.args, "-d") {
				return CmdResult{Stdout: []byte(`{}`), ExitCode: smartBitSomeCmdFail}, errors.New("exit 4")
			}
			return CmdResult{Stdout: smartFullJSON(true, 0, 0, 0, 31, 500, true), ExitCode: 0}, nil
		}}
		mgr := newSmartTestManager(t, "auto", sys, runner)
		report, err := mgr.SMART(context.Background())
		if err != nil {
			t.Fatalf("SMART failed: %v", err)
		}
		if !report.Passed || report.TemperatureC != 31 {
			t.Fatalf("unexpected report: %+v", report)
		}
		if len(smartCalls) != 2 {
			t.Fatalf("expected 2 smartctl calls (probe + fallback), got %d: %v", len(smartCalls), smartCalls)
		}
		if slices.Contains(smartCalls[0], "-d") {
			t.Fatalf("first call must not include -d: %v", smartCalls[0])
		}
		if !slices.Equal(smartCalls[1][:2], []string{"-d", "sat"}) {
			t.Fatalf("second call must use -d sat, got %v", smartCalls[1])
		}
	})

	t.Run("explicit type does not fall back to -d sat", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
		smartCalls := 0
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "lsblk" {
				return CmdResult{Stdout: []byte("sda\n")}, nil
			}
			smartCalls++
			if !slices.Equal(cmd.args[:2], []string{"-d", "sntrealtek"}) {
				t.Errorf("expected -d sntrealtek, got %v", cmd.args)
			}
			return CmdResult{Stdout: []byte(`{}`), ExitCode: smartBitDeviceOpen}, errors.New("exit 2")
		}}
		mgr := newSmartTestManager(t, "sntrealtek", sys, runner)
		if _, err := mgr.SMART(context.Background()); err == nil {
			t.Fatal("expected hard error without fallback")
		}
		if smartCalls != 1 {
			t.Fatalf("expected exactly 1 smartctl call (no fallback), got %d", smartCalls)
		}
	})
}

func TestStartSMARTTestFlows(t *testing.T) {
	t.Parallel()

	controlJSON := func(running bool, remaining int, lastPassed bool, lastStatus string) []byte {
		statusVal := 0
		statusStr := "completed without error"
		if running {
			statusVal = 245
			statusStr = "self-test routine in progress"
		}
		return []byte(fmt.Sprintf(`{
			"ata_smart_data": {
				"self_test": {
					"status": {"value": %d, "string": "%s", "remaining_percent": %d},
					"polling_minutes": {"short": 2, "extended": 90}
				}
			},
			"ata_smart_self_test_log": {
				"standard": {
					"table": [{
						"type": {"string": "Short offline"},
						"status": {"string": "%s", "passed": %t}
					}]
				}
			}
		}`, statusVal, statusStr, remaining, lastStatus, lastPassed))
	}

	t.Run("invalid mode rejected", func(t *testing.T) {
		mgr := newSmartTestManager(t, "", &fakeSysFS{}, &fakeRunner{})
		if _, err := mgr.StartSMARTTest(context.Background(), SMARTTestRequest{Mode: "conveyance"}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("expected ErrInvalidRequest, got %v", err)
		}
	})

	t.Run("already running returns ErrSelfTestAlreadyRunning", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "lsblk" {
				return CmdResult{Stdout: []byte("sda\n")}, nil
			}
			return CmdResult{Stdout: controlJSON(true, 60, true, "Completed without error")}, nil
		}}
		mgr := newSmartTestManager(t, "", sys, runner)
		if _, err := mgr.StartSMARTTest(context.Background(), SMARTTestRequest{Mode: "short"}); !errors.Is(err, ErrSelfTestAlreadyRunning) {
			t.Fatalf("expected ErrSelfTestAlreadyRunning, got %v", err)
		}
	})

	t.Run("async start returns started and does not block opMu", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "lsblk" {
				return CmdResult{Stdout: []byte("sda\n")}, nil
			}
			if slices.Contains(cmd.args, "-t") {
				return CmdResult{Stdout: []byte(`{"ata_smart_data":{"self_test":{"polling_minutes":{"short":3}}}}`)}, nil
			}
			return CmdResult{Stdout: controlJSON(false, 0, true, "Completed without error")}, nil
		}}
		mgr := newSmartTestManager(t, "", sys, runner)
		// Hold opMu to prove SMART and StartSMARTTest never acquire it.
		mgr.opMu.Lock()
		defer mgr.opMu.Unlock()

		res, err := mgr.StartSMARTTest(context.Background(), SMARTTestRequest{Mode: "short", Wait: false})
		if err != nil {
			t.Fatalf("StartSMARTTest failed: %v", err)
		}
		if res.Status != "started" || res.Device != "/dev/sda" || res.Mode != "short" || res.EstimatedMinutes != 3 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("sync wait passes and propagates -d sat to polling", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
		var mu sync.Mutex
		pollCount := 0
		var pollArgs [][]string
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "lsblk" {
				return CmdResult{Stdout: []byte("sda\n")}, nil
			}
			if slices.Contains(cmd.args, "-t") {
				if !slices.Equal(cmd.args[:2], []string{"-d", "sat"}) {
					t.Errorf("start call must reuse -d sat, got %v", cmd.args)
				}
				return CmdResult{Stdout: []byte(`{"ata_smart_data":{"self_test":{"polling_minutes":{"short":2}}}}`)}, nil
			}
			if !slices.Contains(cmd.args, "-d") {
				// First probe fails with bit 1 to trigger -d sat fallback.
				return CmdResult{Stdout: []byte(`{}`), ExitCode: smartBitDeviceOpen}, errors.New("exit 2")
			}
			mu.Lock()
			defer mu.Unlock()
			pollCount++
			pollArgs = append(pollArgs, slices.Clone(cmd.args))
			if pollCount == 1 {
				// Pre-check after fallback: idle.
				return CmdResult{Stdout: controlJSON(false, 0, true, "Completed without error")}, nil
			}
			if pollCount == 2 {
				return CmdResult{Stdout: controlJSON(true, 50, true, "Completed without error")}, nil
			}
			return CmdResult{Stdout: controlJSON(false, 0, true, "Completed without error")}, nil
		}}

		mgr := newSmartTestManager(t, "", sys, runner)
		res, err := mgr.StartSMARTTest(context.Background(), SMARTTestRequest{Mode: "short", Wait: true})
		if err != nil {
			t.Fatalf("StartSMARTTest wait failed: %v", err)
		}
		if res.Status != "completed" || res.LastTest == nil || !res.LastTest.Passed {
			t.Fatalf("unexpected result: %+v", res)
		}
		for i, args := range pollArgs {
			if !slices.Equal(args[:2], []string{"-d", "sat"}) {
				t.Fatalf("poll[%d] did not preserve -d sat: %v", i, args)
			}
		}
	})

	t.Run("sync wait failed self-test returns ErrSelfTestFailed with result", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
		started := false
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "lsblk" {
				return CmdResult{Stdout: []byte("sda\n")}, nil
			}
			if slices.Contains(cmd.args, "-t") {
				started = true
				return CmdResult{Stdout: []byte(`{"ata_smart_data":{"self_test":{"polling_minutes":{"short":2}}}}`)}, nil
			}
			if !started {
				return CmdResult{Stdout: controlJSON(false, 0, true, "Completed without error")}, nil
			}
			return CmdResult{Stdout: controlJSON(false, 0, false, "Completed: read failure")}, nil
		}}
		mgr := newSmartTestManager(t, "sat", sys, runner)
		res, err := mgr.StartSMARTTest(context.Background(), SMARTTestRequest{Mode: "short", Wait: true})
		if !errors.Is(err, ErrSelfTestFailed) {
			t.Fatalf("expected ErrSelfTestFailed, got %v", err)
		}
		if res.Status != "failed" || res.LastTest == nil || res.LastTest.Passed {
			t.Fatalf("unexpected failure result: %+v", res)
		}
	})

	t.Run("sync wait ctx cancellation stops polling without aborting", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
		started := false
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "lsblk" {
				return CmdResult{Stdout: []byte("sda\n")}, nil
			}
			if slices.Contains(cmd.args, "-X") {
				t.Errorf("must not abort internal drive self-test on ctx cancel")
			}
			if slices.Contains(cmd.args, "-t") {
				started = true
				return CmdResult{Stdout: []byte(`{"ata_smart_data":{"self_test":{"polling_minutes":{"long":60}}}}`)}, nil
			}
			if !started {
				return CmdResult{Stdout: controlJSON(false, 0, true, "Completed without error")}, nil
			}
			return CmdResult{Stdout: controlJSON(true, 90, true, "Completed without error")}, nil
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()

		mgr := newSmartTestManager(t, "sat", sys, runner)
		_, err := mgr.StartSMARTTest(ctx, SMARTTestRequest{Mode: "long", Wait: true})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("concurrent StartSMARTTest rejected while active", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
		inPoll := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		started := false
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "lsblk" {
				return CmdResult{Stdout: []byte("sda\n")}, nil
			}
			if slices.Contains(cmd.args, "-t") {
				started = true
				return CmdResult{Stdout: []byte(`{"ata_smart_data":{"self_test":{"polling_minutes":{"short":1}}}}`)}, nil
			}
			if !started {
				return CmdResult{Stdout: controlJSON(false, 0, true, "Completed without error")}, nil
			}
			once.Do(func() { close(inPoll) })
			<-release
			return CmdResult{Stdout: controlJSON(false, 0, true, "Completed without error")}, nil
		}}
		mgr := newSmartTestManager(t, "sat", sys, runner)
		done := make(chan error, 1)
		go func() {
			_, err := mgr.StartSMARTTest(context.Background(), SMARTTestRequest{Mode: "short", Wait: true})
			done <- err
		}()

		<-inPoll
		if _, err := mgr.StartSMARTTest(context.Background(), SMARTTestRequest{Mode: "short"}); !errors.Is(err, ErrSelfTestAlreadyRunning) {
			t.Fatalf("expected concurrent StartSMARTTest ErrSelfTestAlreadyRunning, got %v", err)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("first StartSMARTTest failed: %v", err)
		}
	})
}

func TestSMARTDoesNotBlockOpMu(t *testing.T) {
	t.Parallel()

	sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sda1"}
	runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
		if cmd.name == "lsblk" {
			return CmdResult{Stdout: []byte("sda\n")}, nil
		}
		return CmdResult{Stdout: smartFullJSON(true, 0, 0, 0, 32, 200, true)}, nil
	}}
	mgr := newSmartTestManager(t, "sat", sys, runner)

	mgr.opMu.Lock()
	defer mgr.opMu.Unlock()

	report, err := mgr.SMART(context.Background())
	if err != nil {
		t.Fatalf("SMART blocked or failed while opMu held: %v", err)
	}
	if !report.Passed || report.Device != "/dev/sda" {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestSMARTMetadataPreserved(t *testing.T) {
	t.Parallel()
	// Verify JSON parsing strips spaces around numeric raw string.
	var attr smartctlAttr
	attr.Raw.String = "  38 (Min/Max 15/50)"
	if got := parseAttrTemperature(attr); got != 38 {
		t.Fatalf("parseAttrTemperature = %d, want 38", got)
	}
	// Verify fallback to low byte when string is non-numeric.
	var packed int64 = 0x002800140023 // low byte 0x23 = 35
	attr.Raw.String = "invalid"
	attr.Raw.Value = &packed
	if got := parseAttrTemperature(attr); got != 35 {
		t.Fatalf("parseAttrTemperature packed = %d, want 35", got)
	}
	// Verify unknown/nil self-test log stays nil without panic.
	if got := extractLastSelfTest(&smartctlOutput{}); got != nil {
		t.Fatalf("expected nil last test, got %+v", got)
	}
	// Verify warning contains readable description for bit 7.
	warns, err := evaluateSmartExitCode(smartBitSelfTestLog, true)
	if err != nil || len(warns) != 1 || !strings.Contains(warns[0], "bit 7") {
		t.Fatalf("unexpected bit 7 eval: warns=%v err=%v", warns, err)
	}
}
