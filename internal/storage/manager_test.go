package storage

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haiquand/luks-mountd/internal/config"
)

const (
	testUUID        = "11111111-2222-3333-4444-555555555555"
	testMapperName  = "luks-cold"
	testMountTarget = "/mnt/cold"
	testPassphrase  = "super-secret-luks-passphrase"
	testToken       = "super-secret-helper-token"
)

type recordedCmd struct {
	name  string
	args  []string
	stdin []byte
}

type fakeLoader struct {
	mu      sync.Mutex
	cfg     func() *config.DriveConfig
	lastCfg *config.DriveConfig
}

func newFakeLoader(sentinel string) *fakeLoader {
	return &fakeLoader{
		cfg: func() *config.DriveConfig {
			return &config.DriveConfig{
				LUKSUUID:        testUUID,
				MapperName:      testMapperName,
				SmartDeviceType: "sat",
				SentinelRelPath: sentinel,
				LUKSPassphrase:  []byte(testPassphrase),
				HelperToken:     []byte(testToken),
			}
		},
	}
}

func (l *fakeLoader) Load(ctx context.Context) (*config.DriveConfig, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c := l.cfg()
	l.lastCfg = c
	return c, nil
}

func (l *fakeLoader) LoadWithoutSecrets(ctx context.Context) (*config.DriveConfig, error) {
	c, err := l.Load(ctx)
	if err != nil {
		return nil, err
	}
	c.ClearSecrets()
	return c, nil
}

type fakeSysFS struct {
	mu           sync.Mutex
	diskExists   bool
	resolvedLink string
	evalErr      error
	mapperMajor  uint32
	mapperMinor  uint32
	mapperErr    error
	mounts       []MountInfoEntry
	mountErr     error
	sentinelOK   bool
	sentinelErr  error
	deletedDevs  []string
	deleteErr    error
}

func (s *fakeSysFS) DeviceExists(path string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.diskExists, nil
}

func (s *fakeSysFS) EvalSymlinks(path string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.evalErr != nil {
		return "", s.evalErr
	}
	if s.resolvedLink != "" {
		return s.resolvedLink, nil
	}
	return "/dev/sda1", nil
}

func (s *fakeSysFS) BlockDeviceNumbers(path string) (uint32, uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mapperErr != nil {
		return 0, 0, s.mapperErr
	}
	return s.mapperMajor, s.mapperMinor, nil
}

func (s *fakeSysFS) ReadMountInfo() ([]MountInfoEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mountErr != nil {
		return nil, s.mountErr
	}
	out := make([]MountInfoEntry, len(s.mounts))
	copy(out, s.mounts)
	return out, nil
}

func (s *fakeSysFS) CheckSentinel(mountTarget, relPath string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sentinelOK, s.sentinelErr
}

func (s *fakeSysFS) DeleteBlockDevice(pkname string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleteErr != nil {
		return s.deleteErr
	}
	s.deletedDevs = append(s.deletedDevs, pkname)
	return nil
}

type fakeRunner struct {
	mu   sync.Mutex
	cmds []recordedCmd
	fn   func(cmd recordedCmd) (CmdResult, error)
}

func (r *fakeRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) (CmdResult, error) {
	cmd := recordedCmd{
		name:  name,
		args:  slices.Clone(args),
		stdin: slices.Clone(stdin),
	}
	r.mu.Lock()
	r.cmds = append(r.cmds, cmd)
	fn := r.fn
	r.mu.Unlock()
	return fn(cmd)
}

func (r *fakeRunner) assertSafeCommands(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, cmd := range r.cmds {
		// Passphrase must never appear in any command argument.
		for _, arg := range cmd.args {
			if strings.Contains(arg, testPassphrase) {
				t.Fatalf("passphrase leaked into command args: %s %v", cmd.name, cmd.args)
			}
		}
		// umount must NEVER use -l, --lazy, or -f.
		if cmd.name == "umount" {
			for _, arg := range cmd.args {
				if arg == "-l" || arg == "--lazy" || arg == "-f" {
					t.Fatalf("forbidden umount flag %q in %v", arg, cmd.args)
				}
			}
		}
	}
}

func (r *fakeRunner) countCmd(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, cmd := range r.cmds {
		if cmd.name == name {
			n++
		}
	}
	return n
}

func (r *fakeRunner) names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.cmds))
	for _, c := range r.cmds {
		if len(c.args) > 0 && c.name == "cryptsetup" {
			out = append(out, "cryptsetup "+c.args[0])
		} else {
			out = append(out, c.name)
		}
	}
	return out
}

func bindBaseEntry() MountInfoEntry {
	return MountInfoEntry{
		MountID:        10,
		Major:          8,
		Minor:          2,
		Root:           "/share/cold",
		MountPoint:     testMountTarget,
		MountOptions:   []string{"rw", "relatime"},
		OptionalFields: []string{"shared:7"},
		FSType:         "ext4",
		Source:         "/dev/sda2",
		SuperOptions:   []string{"rw"},
	}
}

func mapperMountEntry(mode string) MountInfoEntry {
	return MountInfoEntry{
		MountID:      99,
		Major:        253,
		Minor:        3,
		Root:         "/",
		MountPoint:   testMountTarget,
		MountOptions: []string{mode, "noatime"},
		FSType:       "ext4",
		Source:       "/dev/dm-3", // alias distinct from /dev/mapper/luks-cold
		SuperOptions: []string{"rw"},
	}
}

func newTestManager(t *testing.T, sentinel string, sys *fakeSysFS, runner *fakeRunner) (*Manager, *fakeLoader) {
	t.Helper()
	loader := newFakeLoader(sentinel)
	mgr, err := NewManager(ManagerConfig{
		MountTarget:   testMountTarget,
		RetryCount:    3,
		RetryInterval: 0,
	}, loader, runner)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.sys = sys
	return mgr, loader
}

func TestNewManagerValidation(t *testing.T) {
	t.Parallel()
	loader := newFakeLoader("")

	cases := []struct {
		name   string
		cfg    ManagerConfig
		loader ConfigLoader
	}{
		{name: "nil loader", cfg: ManagerConfig{MountTarget: "/mnt/cold"}, loader: nil},
		{name: "empty target", cfg: ManagerConfig{MountTarget: ""}, loader: loader},
		{name: "relative target", cfg: ManagerConfig{MountTarget: "mnt/cold"}, loader: loader},
		{name: "root target", cfg: ManagerConfig{MountTarget: "/"}, loader: loader},
	}
	for _, tc := range cases {
		if _, err := NewManager(tc.cfg, tc.loader, &fakeRunner{}); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: expected ErrInvalidRequest, got %v", tc.name, err)
		}
	}
}

func TestManagerStatus(t *testing.T) {
	t.Parallel()

	sys := &fakeSysFS{
		diskExists:  true,
		mapperMajor: 253,
		mapperMinor: 3,
		mounts:      []MountInfoEntry{bindBaseEntry()},
	}
	luksOpen := false
	runner := &fakeRunner{
		fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "cryptsetup" && cmd.args[0] == "status" {
				if luksOpen {
					return CmdResult{ExitCode: 0}, nil
				}
				return CmdResult{ExitCode: 4}, errors.New("inactive")
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		},
	}
	mgr, _ := newTestManager(t, "", sys, runner)

	// Bind mount base only -> NOT considered mounted.
	st, err := mgr.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.DiskPresent || st.LUKSOpen || st.Mounted || st.MountMode != "" || st.MountTarget != testMountTarget {
		t.Fatalf("unexpected status for bind base: %+v", st)
	}

	// LUKS open & mounted via /dev/dm-3 alias -> matched by major:minor 253:3.
	luksOpen = true
	sys.mounts = []MountInfoEntry{bindBaseEntry(), mapperMountEntry("ro")}
	st, err = mgr.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.DiskPresent || !st.LUKSOpen || !st.Mounted || st.MountMode != "ro" {
		t.Fatalf("unexpected status for dm-3 mount: %+v", st)
	}
	runner.assertSafeCommands(t)
}

func TestManagerMountFlows(t *testing.T) {
	t.Parallel()

	t.Run("success rw over rshared bind mount", func(t *testing.T) {
		sys := &fakeSysFS{
			diskExists:  true,
			mapperMajor: 253,
			mapperMinor: 3,
			mounts:      []MountInfoEntry{bindBaseEntry()},
			sentinelOK:  true,
		}
		luksOpen := false
		var capturedStdin []byte
		runner := &fakeRunner{
			fn: func(cmd recordedCmd) (CmdResult, error) {
				switch cmd.name {
				case "blkid":
					return CmdResult{Stdout: []byte("crypto_LUKS\n")}, nil
				case "cryptsetup":
					switch cmd.args[0] {
					case "status":
						if luksOpen {
							return CmdResult{ExitCode: 0}, nil
						}
						return CmdResult{ExitCode: 4}, errors.New("inactive")
					case "open":
						capturedStdin = slices.Clone(cmd.stdin)
						luksOpen = true
						return CmdResult{}, nil
					}
				case "mount":
					sys.mounts = append(sys.mounts, mapperMountEntry("rw"))
					return CmdResult{}, nil
				}
				return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
			},
		}
		mgr, loader := newTestManager(t, ".sentinel", sys, runner)
		res, err := mgr.Mount(context.Background(), MountOptions{ReadOnly: false})
		if err != nil {
			t.Fatalf("Mount failed: %v", err)
		}
		if res.Status != "mounted" || res.Mode != "rw" {
			t.Fatalf("unexpected MountResult: %+v", res)
		}
		if string(capturedStdin) != testPassphrase {
			t.Fatalf("passphrase not passed via stdin")
		}
		if loader.lastCfg.LUKSPassphrase != nil || loader.lastCfg.HelperToken != nil {
			t.Fatal("expected ClearSecrets to be called by Mount")
		}
		runner.assertSafeCommands(t)
	})

	t.Run("disk missing", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: false}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) { return CmdResult{}, nil }}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.Mount(context.Background(), MountOptions{}); !errors.Is(err, ErrTargetDiskNotPresent) {
			t.Fatalf("expected ErrTargetDiskNotPresent, got %v", err)
		}
	})

	t.Run("not luks device", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			return CmdResult{Stdout: []byte("ext4\n")}, nil
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.Mount(context.Background(), MountOptions{}); !errors.Is(err, ErrNotLUKSDevice) {
			t.Fatalf("expected ErrNotLUKSDevice, got %v", err)
		}
	})

	t.Run("third party occupied", func(t *testing.T) {
		sys := &fakeSysFS{
			diskExists:  true,
			mapperMajor: 253,
			mapperMinor: 3,
			mounts: []MountInfoEntry{{
				MountID:      5,
				Major:        8,
				Minor:        99,
				Root:         "/",
				MountPoint:   testMountTarget,
				MountOptions: []string{"rw"},
			}},
		}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "blkid" {
				return CmdResult{Stdout: []byte("crypto_LUKS\n")}, nil
			}
			return CmdResult{ExitCode: 4}, errors.New("inactive")
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.Mount(context.Background(), MountOptions{}); !errors.Is(err, ErrMountTargetOccupied) {
			t.Fatalf("expected ErrMountTargetOccupied, got %v", err)
		}
	})

	t.Run("idempotent already mounted and mode mismatch", func(t *testing.T) {
		sys := &fakeSysFS{
			diskExists:  true,
			mapperMajor: 253,
			mapperMinor: 3,
			mounts:      []MountInfoEntry{bindBaseEntry(), mapperMountEntry("rw")},
		}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "blkid" {
				return CmdResult{Stdout: []byte("crypto_LUKS\n")}, nil
			}
			if cmd.name == "cryptsetup" && cmd.args[0] == "status" {
				return CmdResult{ExitCode: 0}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)

		res, err := mgr.Mount(context.Background(), MountOptions{ReadOnly: false})
		if err != nil || res.Status != "already_mounted" || res.Mode != "rw" {
			t.Fatalf("expected already_mounted rw, got (%+v, %v)", res, err)
		}
		if _, err := mgr.Mount(context.Background(), MountOptions{ReadOnly: true}); !errors.Is(err, ErrMountModeMismatch) {
			t.Fatalf("expected ErrMountModeMismatch, got %v", err)
		}
		runner.assertSafeCommands(t)
	})

	t.Run("mount failure rolls back close when opened here", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, mapperMajor: 253, mapperMinor: 3}
		luksOpen := false
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "blkid":
				return CmdResult{Stdout: []byte("crypto_LUKS\n")}, nil
			case "cryptsetup":
				switch cmd.args[0] {
				case "status":
					if luksOpen {
						return CmdResult{ExitCode: 0}, nil
					}
					return CmdResult{ExitCode: 4}, errors.New("inactive")
				case "open":
					luksOpen = true
					return CmdResult{}, nil
				case "close":
					luksOpen = false
					return CmdResult{}, nil
				}
			case "mount":
				return CmdResult{ExitCode: 32}, errors.New("mount failed")
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.Mount(context.Background(), MountOptions{}); err == nil {
			t.Fatal("expected mount error")
		}
		if luksOpen {
			t.Fatal("expected LUKS to be closed on rollback")
		}
		want := []string{"blkid", "cryptsetup status", "cryptsetup open", "mount", "cryptsetup close"}
		if !slices.Equal(runner.names(), want) {
			t.Fatalf("cmd order = %v, want %v", runner.names(), want)
		}
		runner.assertSafeCommands(t)
	})

	t.Run("sentinel missing rolls back umount then close", func(t *testing.T) {
		sys := &fakeSysFS{
			diskExists:  true,
			mapperMajor: 253,
			mapperMinor: 3,
			sentinelOK:  false,
		}
		luksOpen := false
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "blkid":
				return CmdResult{Stdout: []byte("crypto_LUKS\n")}, nil
			case "cryptsetup":
				switch cmd.args[0] {
				case "status":
					if luksOpen {
						return CmdResult{ExitCode: 0}, nil
					}
					return CmdResult{ExitCode: 4}, errors.New("inactive")
				case "open":
					luksOpen = true
					return CmdResult{}, nil
				case "close":
					luksOpen = false
					return CmdResult{}, nil
				}
			case "mount":
				sys.mounts = []MountInfoEntry{mapperMountEntry("rw")}
				return CmdResult{}, nil
			case "umount":
				sys.mounts = nil
				return CmdResult{}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, ".sentinel", sys, runner)
		if _, err := mgr.Mount(context.Background(), MountOptions{}); !errors.Is(err, ErrSentinelMissing) {
			t.Fatalf("expected ErrSentinelMissing, got %v", err)
		}
		want := []string{"blkid", "cryptsetup status", "cryptsetup open", "mount", "umount", "cryptsetup close"}
		if !slices.Equal(runner.names(), want) {
			t.Fatalf("cmd order = %v, want %v", runner.names(), want)
		}
		runner.assertSafeCommands(t)
	})

	t.Run("sentinel missing does not close pre-existing open mapper", func(t *testing.T) {
		sys := &fakeSysFS{
			diskExists:  true,
			mapperMajor: 253,
			mapperMinor: 3,
			sentinelOK:  false,
		}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "blkid":
				return CmdResult{Stdout: []byte("crypto_LUKS\n")}, nil
			case "cryptsetup":
				if cmd.args[0] == "status" {
					return CmdResult{ExitCode: 0}, nil
				}
				return CmdResult{}, fmt.Errorf("unexpected cryptsetup %v", cmd.args)
			case "mount":
				sys.mounts = []MountInfoEntry{mapperMountEntry("rw")}
				return CmdResult{}, nil
			case "umount":
				sys.mounts = nil
				return CmdResult{}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, ".sentinel", sys, runner)
		if _, err := mgr.Mount(context.Background(), MountOptions{}); !errors.Is(err, ErrSentinelMissing) {
			t.Fatalf("expected ErrSentinelMissing, got %v", err)
		}
		want := []string{"blkid", "cryptsetup status", "mount", "umount"}
		if !slices.Equal(runner.names(), want) {
			t.Fatalf("cmd order = %v, want %v", runner.names(), want)
		}
		runner.assertSafeCommands(t)
	})
}

func TestManagerRemountRO(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		sys := &fakeSysFS{
			mapperMajor: 253,
			mapperMinor: 3,
			mounts:      []MountInfoEntry{bindBaseEntry(), mapperMountEntry("rw")},
		}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "cryptsetup":
				return CmdResult{ExitCode: 0}, nil
			case "sync":
				if !slices.Equal(cmd.args, []string{"-f", testMountTarget}) {
					t.Errorf("unexpected sync args: %v", cmd.args)
				}
				return CmdResult{}, nil
			case "umount":
				sys.mounts = []MountInfoEntry{bindBaseEntry()}
				return CmdResult{}, nil
			case "mount":
				if !strings.Contains(cmd.args[1], "ro") {
					t.Errorf("expected ro mount option, got %v", cmd.args)
				}
				sys.mounts = []MountInfoEntry{bindBaseEntry(), mapperMountEntry("ro")}
				return CmdResult{}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		res, err := mgr.RemountRO(context.Background())
		if err != nil {
			t.Fatalf("RemountRO failed: %v", err)
		}
		if res.Status != "remounted" || res.Mode != "ro" {
			t.Fatalf("unexpected RemountResult: %+v", res)
		}
		want := []string{"cryptsetup status", "sync", "umount", "mount"}
		if !slices.Equal(runner.names(), want) {
			t.Fatalf("cmd order = %v, want %v", runner.names(), want)
		}
		runner.assertSafeCommands(t)
	})

	t.Run("bind base only returns ErrNotMounted and never unmounts", func(t *testing.T) {
		sys := &fakeSysFS{
			mapperMajor: 253,
			mapperMinor: 3,
			mounts:      []MountInfoEntry{bindBaseEntry()},
		}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "cryptsetup" && cmd.args[0] == "status" {
				return CmdResult{ExitCode: 0}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.RemountRO(context.Background()); !errors.Is(err, ErrNotMounted) {
			t.Fatalf("expected ErrNotMounted, got %v", err)
		}
		if runner.countCmd("umount") != 0 {
			t.Fatal("must never unmount bind mount base")
		}
	})
}

func TestManagerUnmount(t *testing.T) {
	t.Parallel()

	t.Run("normal unmount preserves bind base", func(t *testing.T) {
		sys := &fakeSysFS{
			mapperMajor: 253,
			mapperMinor: 3,
			mounts:      []MountInfoEntry{bindBaseEntry(), mapperMountEntry("rw")},
		}
		luksOpen := true
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "cryptsetup":
				if cmd.args[0] == "status" {
					if luksOpen {
						return CmdResult{ExitCode: 0}, nil
					}
					return CmdResult{ExitCode: 4}, errors.New("inactive")
				}
				luksOpen = false
				return CmdResult{}, nil
			case "sync":
				return CmdResult{}, nil
			case "umount":
				sys.mounts = []MountInfoEntry{bindBaseEntry()}
				return CmdResult{}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)

		res, err := mgr.Unmount(context.Background())
		if err != nil || res.Status != "unmounted" {
			t.Fatalf("Unmount = (%+v, %v), want unmounted", res, err)
		}
		if len(sys.mounts) != 1 || sys.mounts[0].Root != "/share/cold" {
			t.Fatalf("bind mount base should remain intact, got %+v", sys.mounts)
		}

		// Second call is strictly idempotent and must NEVER unmount bind base.
		res, err = mgr.Unmount(context.Background())
		if err != nil || res.Status != "already_unmounted" {
			t.Fatalf("second Unmount = (%+v, %v), want already_unmounted", res, err)
		}
		if runner.countCmd("umount") != 1 {
			t.Fatalf("expected exactly 1 umount call total, got %d", runner.countCmd("umount"))
		}
		runner.assertSafeCommands(t)
	})

	t.Run("target busy exhausts 3 retries and does not close luks", func(t *testing.T) {
		sys := &fakeSysFS{
			mapperMajor: 253,
			mapperMinor: 3,
			mounts:      []MountInfoEntry{mapperMountEntry("rw")},
		}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "cryptsetup":
				if cmd.args[0] == "status" {
					return CmdResult{ExitCode: 0}, nil
				}
				t.Errorf("cryptsetup close must not run while still mounted")
				return CmdResult{}, nil
			case "sync":
				return CmdResult{}, nil
			case "umount":
				return CmdResult{ExitCode: 32, Stderr: []byte("target is busy")}, errors.New("busy")
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.Unmount(context.Background()); !errors.Is(err, ErrTargetBusy) {
			t.Fatalf("expected ErrTargetBusy, got %v", err)
		}
		if got := runner.countCmd("umount"); got != 3 {
			t.Fatalf("expected 3 umount retries, got %d", got)
		}
		runner.assertSafeCommands(t)
	})

	t.Run("does not unmount when third party is stacked on top", func(t *testing.T) {
		thirdParty := MountInfoEntry{
			MountID:      120,
			Major:        8,
			Minor:        50,
			Root:         "/",
			MountPoint:   testMountTarget,
			MountOptions: []string{"rw"},
		}
		sys := &fakeSysFS{
			mapperMajor: 253,
			mapperMinor: 3,
			mounts:      []MountInfoEntry{bindBaseEntry(), mapperMountEntry("rw"), thirdParty},
		}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "cryptsetup" && cmd.args[0] == "status" {
				return CmdResult{ExitCode: 4}, errors.New("inactive")
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		res, err := mgr.Unmount(context.Background())
		if err != nil || res.Status != "already_unmounted" {
			t.Fatalf("expected already_unmounted, got (%+v, %v)", res, err)
		}
		if runner.countCmd("umount") != 0 {
			t.Fatal("must not unmount third-party mount stacked on top")
		}
		runner.assertSafeCommands(t)
	})

	t.Run("umount succeeds on third attempt and closes luks", func(t *testing.T) {
		sys := &fakeSysFS{
			mapperMajor: 253,
			mapperMinor: 3,
			mounts:      []MountInfoEntry{mapperMountEntry("rw")},
		}
		umountAttempts := 0
		luksOpen := true
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "cryptsetup":
				if cmd.args[0] == "status" {
					if luksOpen {
						return CmdResult{ExitCode: 0}, nil
					}
					return CmdResult{ExitCode: 4}, errors.New("inactive")
				}
				luksOpen = false
				return CmdResult{}, nil
			case "sync":
				return CmdResult{}, nil
			case "umount":
				umountAttempts++
				if umountAttempts < 3 {
					return CmdResult{ExitCode: 32}, errors.New("busy")
				}
				sys.mounts = nil
				return CmdResult{}, nil
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		res, err := mgr.Unmount(context.Background())
		if err != nil || res.Status != "unmounted" {
			t.Fatalf("Unmount = (%+v, %v), want unmounted", res, err)
		}
		if umountAttempts != 3 || luksOpen {
			t.Fatalf("expected 3 umount attempts and closed LUKS, got attempts=%d open=%v", umountAttempts, luksOpen)
		}
		runner.assertSafeCommands(t)
	})

	t.Run("close luks retries 3 times and returns ErrTargetBusy", func(t *testing.T) {
		sys := &fakeSysFS{
			mapperMajor: 253,
			mapperMinor: 3,
			mounts:      nil,
		}
		closeAttempts := 0
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "cryptsetup" && cmd.args[0] == "status" {
				return CmdResult{ExitCode: 0}, nil
			}
			if cmd.name == "cryptsetup" && cmd.args[0] == "close" {
				closeAttempts++
				return CmdResult{ExitCode: 5}, errors.New("busy")
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.Unmount(context.Background()); !errors.Is(err, ErrTargetBusy) {
			t.Fatalf("expected ErrTargetBusy, got %v", err)
		}
		if closeAttempts != 3 {
			t.Fatalf("expected 3 cryptsetup close attempts, got %d", closeAttempts)
		}
		runner.assertSafeCommands(t)
	})
}

func TestManagerOpMuTryLockBusy(t *testing.T) {
	t.Parallel()

	sys := &fakeSysFS{diskExists: true}
	runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
		return CmdResult{}, nil
	}}
	mgr, _ := newTestManager(t, "", sys, runner)

	mgr.opMu.Lock()
	defer mgr.opMu.Unlock()

	if _, err := mgr.Mount(context.Background(), MountOptions{}); !errors.Is(err, ErrOperationInProgress) {
		t.Fatalf("Mount while locked: expected ErrOperationInProgress, got %v", err)
	}
	if _, err := mgr.RemountRO(context.Background()); !errors.Is(err, ErrOperationInProgress) {
		t.Fatalf("RemountRO while locked: expected ErrOperationInProgress, got %v", err)
	}
	if _, err := mgr.Unmount(context.Background()); !errors.Is(err, ErrOperationInProgress) {
		t.Fatalf("Unmount while locked: expected ErrOperationInProgress, got %v", err)
	}
}

func TestManagerFUSEBLKNTFSFlow(t *testing.T) {
	t.Parallel()

	fuseEntry := func(mode, source string) MountInfoEntry {
		return MountInfoEntry{
			MountID:        200,
			Major:          0,
			Minor:          52, // anonymous FUSE device number (does not match dm 252:5)
			Root:           "/",
			MountPoint:     testMountTarget,
			MountOptions:   []string{mode, "noatime"},
			OptionalFields: []string{"shared:1"},
			FSType:         "fuseblk",
			Source:         source,
			SuperOptions:   []string{mode},
		}
	}

	sys := &fakeSysFS{
		diskExists:   true,
		mapperMajor:  252,
		mapperMinor:  5,
		resolvedLink: "/dev/mapper/" + testMapperName,
		mounts:       []MountInfoEntry{bindBaseEntry()},
	}
	luksOpen := false
	runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
		switch cmd.name {
		case "blkid":
			return CmdResult{Stdout: []byte("crypto_LUKS\n")}, nil
		case "cryptsetup":
			switch cmd.args[0] {
			case "status":
				if luksOpen {
					return CmdResult{ExitCode: 0}, nil
				}
				return CmdResult{ExitCode: 4}, errors.New("inactive")
			case "open":
				luksOpen = true
				return CmdResult{}, nil
			case "close":
				luksOpen = false
				return CmdResult{}, nil
			}
		case "mount":
			mode := "rw"
			if strings.Contains(cmd.args[1], "ro") {
				mode = "ro"
			}
			sys.mounts = []MountInfoEntry{bindBaseEntry(), fuseEntry(mode, "/dev/mapper/"+testMapperName)}
			return CmdResult{}, nil
		case "sync":
			return CmdResult{}, nil
		case "umount":
			sys.mounts = []MountInfoEntry{bindBaseEntry()}
			return CmdResult{}, nil
		}
		return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
	}}

	mgr, _ := newTestManager(t, "", sys, runner)
	if res, err := mgr.Mount(context.Background(), MountOptions{}); err != nil || res.Status != "mounted" || res.Mode != "rw" {
		t.Fatalf("Mount fuseblk = (%+v, %v), want mounted rw", res, err)
	}
	if st, err := mgr.Status(context.Background()); err != nil || !st.Mounted || st.MountMode != "rw" {
		t.Fatalf("Status fuseblk = (%+v, %v), want mounted rw", st, err)
	}
	if res, err := mgr.RemountRO(context.Background()); err != nil || res.Mode != "ro" {
		t.Fatalf("RemountRO fuseblk = (%+v, %v), want ro", res, err)
	}
	if res, err := mgr.Unmount(context.Background()); err != nil || res.Status != "unmounted" {
		t.Fatalf("Unmount fuseblk = (%+v, %v), want unmounted", res, err)
	}

	// Unrelated fuseblk source must still be rejected as occupied.
	sys.mounts = []MountInfoEntry{bindBaseEntry(), fuseEntry("rw", "/dev/sdc1")}
	if _, err := mgr.Mount(context.Background(), MountOptions{}); !errors.Is(err, ErrMountTargetOccupied) {
		t.Fatalf("expected ErrMountTargetOccupied for unrelated fuseblk, got %v", err)
	}
}

func TestManagerStructuredLoggingAndRedaction(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	sys := &fakeSysFS{
		diskExists:   false, // trigger blkid UUID fallback
		resolvedLink: "/dev/sdb1",
		mapperMajor:  253,
		mapperMinor:  3,
		mounts:       []MountInfoEntry{bindBaseEntry()},
		sentinelOK:   true,
	}
	luksOpen := false
	umountCalls := 0
	runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
		switch cmd.name {
		case "blkid":
			if slices.Contains(cmd.args, "device") {
				return CmdResult{Stdout: []byte("/dev/sdb1\n")}, nil
			}
			return CmdResult{Stdout: []byte("crypto_LUKS\n")}, nil
		case "lsblk":
			return CmdResult{Stdout: []byte("sdb\n")}, nil
		case "cryptsetup":
			switch cmd.args[0] {
			case "status":
				if luksOpen {
					return CmdResult{ExitCode: 0}, nil
				}
				return CmdResult{ExitCode: 4}, errors.New("inactive")
			case "open":
				luksOpen = true
				return CmdResult{}, nil
			case "close":
				luksOpen = false
				return CmdResult{}, nil
			}
		case "mount":
			mode := "rw"
			if strings.Contains(cmd.args[1], "ro") {
				mode = "ro"
			}
			sys.mounts = []MountInfoEntry{bindBaseEntry(), mapperMountEntry(mode)}
			return CmdResult{}, nil
		case "sync":
			return CmdResult{}, nil
		case "umount":
			umountCalls++
			if umountCalls == 1 {
				return CmdResult{ExitCode: 32, Stderr: []byte("target busy")}, errors.New("busy")
			}
			sys.mounts = []MountInfoEntry{bindBaseEntry()}
			return CmdResult{}, nil
		case "smartctl":
			if !slices.Contains(cmd.args, "-d") {
				return CmdResult{Stdout: []byte(`{}`), ExitCode: smartBitSomeCmdFail}, errors.New("exit 4")
			}
			return CmdResult{Stdout: smartFullJSON(true, 0, 0, 0, 33, 456, true), ExitCode: 0}, nil
		}
		return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
	}}

	loader := &fakeLoader{
		cfg: func() *config.DriveConfig {
			return &config.DriveConfig{
				LUKSUUID:        testUUID,
				MapperName:      testMapperName,
				SmartDeviceType: "auto",
				SentinelRelPath: ".sentinel",
				LUKSPassphrase:  []byte(testPassphrase),
				HelperToken:     []byte(testToken),
			}
		},
	}
	mgr, err := NewManager(ManagerConfig{
		MountTarget:   testMountTarget,
		RetryCount:    3,
		RetryInterval: 0,
		Logger:        logger,
	}, loader, runner)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgr.sys = sys

	if _, err := mgr.Mount(context.Background(), MountOptions{}); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	if _, err := mgr.SMART(context.Background()); err != nil {
		t.Fatalf("SMART: %v", err)
	}
	if _, err := mgr.Unmount(context.Background()); err != nil {
		t.Fatalf("Unmount: %v", err)
	}

	raw := logBuf.String()
	if strings.Contains(raw, testPassphrase) {
		t.Fatalf("logs leaked passphrase: %s", raw)
	}
	if strings.Contains(raw, testToken) {
		t.Fatalf("logs leaked helper token: %s", raw)
	}

	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("invalid JSON log line %q: %v", line, err)
		}
	}

	for _, want := range []string{
		`"msg":"resolved LUKS device"`,
		`"source":"blkid"`,
		`"msg":"mount started"`,
		`"msg":"LUKS device opened"`,
		`"msg":"mount verified"`,
		`"msg":"sentinel verified"`,
		`"msg":"smartctl falling back to -d sat"`,
		`"msg":"SMART health summary"`,
		`"msg":"umount failed; retrying"`,
		`"msg":"unmount completed"`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("expected log substring %s not found in:\n%s", want, raw)
		}
	}
	runner.assertSafeCommands(t)
}

func TestManagerEject(t *testing.T) {
	t.Parallel()

	t.Run("full eject unmounts closes verifies standby and deletes block device", func(t *testing.T) {
		sys := &fakeSysFS{
			diskExists:   true,
			resolvedLink: "/dev/sdb1",
			mapperMajor:  253,
			mapperMinor:  3,
			mounts:       []MountInfoEntry{bindBaseEntry(), mapperMountEntry("rw")},
		}
		luksOpen := true
		var seq []string
		var seqMu sync.Mutex
		record := func(s string) {
			seqMu.Lock()
			seq = append(seq, s)
			seqMu.Unlock()
		}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "lsblk":
				return CmdResult{Stdout: []byte("sdb\n")}, nil
			case "cryptsetup":
				if cmd.args[0] == "status" {
					if luksOpen {
						return CmdResult{ExitCode: 0}, nil
					}
					return CmdResult{ExitCode: 4}, errors.New("inactive")
				}
				record("cryptsetup close")
				luksOpen = false
				return CmdResult{}, nil
			case "sync":
				record("sync")
				return CmdResult{}, nil
			case "umount":
				record("umount")
				sys.mounts = []MountInfoEntry{bindBaseEntry()}
				return CmdResult{}, nil
			case "smartctl":
				if slices.Contains(cmd.args, "-s") {
					if !slices.Contains(cmd.args, "-d") {
						record("standby probe")
						return CmdResult{ExitCode: smartBitSomeCmdFail}, errors.New("exit 4")
					}
					record("standby sat")
					return CmdResult{ExitCode: 0}, nil
				}
				if slices.Contains(cmd.args, "-n") {
					if !slices.Equal(cmd.args[:2], []string{"-d", "sat"}) {
						t.Errorf("standby verify must preserve -d sat, got %v", cmd.args)
					}
					record("standby verify")
					return CmdResult{ExitCode: 2}, errors.New("drive in standby")
				}
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}

		mgr, _ := newTestManager(t, "", sys, runner)
		mgr.loader = &fakeLoader{cfg: func() *config.DriveConfig {
			return &config.DriveConfig{LUKSUUID: testUUID, MapperName: testMapperName, SmartDeviceType: "auto", LUKSPassphrase: []byte(testPassphrase), HelperToken: []byte(testToken)}
		}}
		res, err := mgr.Eject(context.Background())
		if err != nil {
			t.Fatalf("Eject failed: %v", err)
		}
		if res.Status != "ejected" || res.Device != "/dev/sdb" || !res.StandbyVerified {
			t.Fatalf("unexpected EjectResult: %+v", res)
		}
		wantSeq := []string{"sync", "umount", "cryptsetup close", "standby probe", "standby sat", "standby verify"}
		if !slices.Equal(seq, wantSeq) {
			t.Fatalf("sequence = %v, want %v", seq, wantSeq)
		}
		if !slices.Equal(sys.deletedDevs, []string{"sdb"}) {
			t.Fatalf("deletedDevs = %v, want [sdb]", sys.deletedDevs)
		}
		runner.assertSafeCommands(t)
	})

	t.Run("umount busy aborts before standby or delete", func(t *testing.T) {
		sys := &fakeSysFS{
			diskExists:   true,
			resolvedLink: "/dev/sdb1",
			mapperMajor:  253,
			mapperMinor:  3,
			mounts:       []MountInfoEntry{mapperMountEntry("rw")},
		}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "lsblk":
				return CmdResult{Stdout: []byte("sdb\n")}, nil
			case "cryptsetup":
				if cmd.args[0] == "status" {
					return CmdResult{ExitCode: 0}, nil
				}
				t.Errorf("cryptsetup close must not run while umount fails")
			case "sync":
				return CmdResult{}, nil
			case "umount":
				return CmdResult{ExitCode: 32}, errors.New("busy")
			case "smartctl":
				t.Errorf("smartctl standby must not run when umount fails")
			}
			return CmdResult{}, nil
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.Eject(context.Background()); !errors.Is(err, ErrTargetBusy) {
			t.Fatalf("expected ErrTargetBusy, got %v", err)
		}
		if len(sys.deletedDevs) != 0 {
			t.Fatalf("must not delete block device when umount is busy")
		}
		runner.assertSafeCommands(t)
	})

	t.Run("spindown failure aborts before delete", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sdb1"}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "lsblk":
				return CmdResult{Stdout: []byte("sdb\n")}, nil
			case "cryptsetup":
				return CmdResult{ExitCode: 4}, errors.New("inactive")
			case "smartctl":
				return CmdResult{ExitCode: 1}, errors.New("standby failed")
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.Eject(context.Background()); err == nil {
			t.Fatal("expected error when spindown fails")
		}
		if len(sys.deletedDevs) != 0 {
			t.Fatalf("must not delete block device when spindown fails")
		}
	})

	t.Run("missing disk returns ErrTargetDiskNotPresent", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: false}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "blkid" {
				return CmdResult{ExitCode: 2}, errors.New("not found")
			}
			return CmdResult{}, nil
		}}
		mgr, _ := newTestManager(t, "", sys, runner)
		if _, err := mgr.Eject(context.Background()); !errors.Is(err, ErrTargetDiskNotPresent) {
			t.Fatalf("expected ErrTargetDiskNotPresent, got %v", err)
		}
	})
}

func TestManagerIdleSpindown(t *testing.T) {
	t.Parallel()

	newIdleMgr := func(delay time.Duration, sys *fakeSysFS, runner *fakeRunner) *Manager {
		loader := newFakeLoader("")
		mgr, err := NewManager(ManagerConfig{
			MountTarget:       testMountTarget,
			RetryCount:        1,
			RetryInterval:     0,
			IdleSpindownDelay: delay,
		}, loader, runner)
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		mgr.sys = sys
		return mgr
	}

	t.Run("unmount triggers standby after idle delay", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sdb1"}
		standbyDone := make(chan struct{}, 1)
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "cryptsetup":
				return CmdResult{ExitCode: 4}, errors.New("inactive")
			case "lsblk":
				return CmdResult{Stdout: []byte("sdb\n")}, nil
			case "smartctl":
				if slices.Contains(cmd.args, "-s") {
					return CmdResult{ExitCode: 0}, nil
				}
				if slices.Contains(cmd.args, "-n") {
					select {
					case standbyDone <- struct{}{}:
					default:
					}
					return CmdResult{ExitCode: 2}, errors.New("standby")
				}
			}
			return CmdResult{}, fmt.Errorf("unexpected cmd %s %v", cmd.name, cmd.args)
		}}
		mgr := newIdleMgr(25*time.Millisecond, sys, runner)
		defer mgr.Close()

		if _, err := mgr.Unmount(context.Background()); err != nil {
			t.Fatalf("Unmount: %v", err)
		}

		select {
		case <-standbyDone:
		case <-time.After(1 * time.Second):
			t.Fatal("timed out waiting for idle spindown")
		}
	})

	t.Run("Status cancels pending idle spindown", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sdb1"}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "cryptsetup":
				return CmdResult{ExitCode: 4}, errors.New("inactive")
			case "smartctl":
				t.Errorf("smartctl standby must not run after Status cancelled timer")
				return CmdResult{}, nil
			}
			return CmdResult{}, nil
		}}
		mgr := newIdleMgr(50*time.Millisecond, sys, runner)
		defer mgr.Close()

		if _, err := mgr.Unmount(context.Background()); err != nil {
			t.Fatalf("Unmount: %v", err)
		}
		if _, err := mgr.Status(context.Background()); err != nil {
			t.Fatalf("Status: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
		if runner.countCmd("smartctl") != 0 {
			t.Fatalf("expected 0 smartctl calls after cancel, got %d", runner.countCmd("smartctl"))
		}
	})

	t.Run("aborts spindown if LUKS opened before timer fires", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sdb1", mapperMajor: 253, mapperMinor: 3}
		luksOpen := false
		var mu sync.Mutex
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			switch cmd.name {
			case "cryptsetup":
				mu.Lock()
				open := luksOpen
				mu.Unlock()
				if open {
					return CmdResult{ExitCode: 0}, nil
				}
				return CmdResult{ExitCode: 4}, errors.New("inactive")
			case "smartctl":
				t.Errorf("smartctl standby must NEVER run while LUKS is open")
				return CmdResult{}, nil
			}
			return CmdResult{}, nil
		}}
		mgr := newIdleMgr(25*time.Millisecond, sys, runner)
		defer mgr.Close()

		if _, err := mgr.Unmount(context.Background()); err != nil {
			t.Fatalf("Unmount: %v", err)
		}
		mu.Lock()
		luksOpen = true
		mu.Unlock()
		time.Sleep(80 * time.Millisecond)
		if runner.countCmd("smartctl") != 0 {
			t.Fatalf("expected 0 smartctl calls while LUKS open, got %d", runner.countCmd("smartctl"))
		}
	})

	t.Run("Close stops active timer cleanly under race", func(t *testing.T) {
		sys := &fakeSysFS{diskExists: true, resolvedLink: "/dev/sdb1"}
		runner := &fakeRunner{fn: func(cmd recordedCmd) (CmdResult, error) {
			if cmd.name == "cryptsetup" {
				return CmdResult{ExitCode: 4}, errors.New("inactive")
			}
			return CmdResult{}, nil
		}}
		mgr := newIdleMgr(20*time.Millisecond, sys, runner)
		if _, err := mgr.Unmount(context.Background()); err != nil {
			t.Fatalf("Unmount: %v", err)
		}
		mgr.Close()
		mgr.Close() // idempotent
	})
}
