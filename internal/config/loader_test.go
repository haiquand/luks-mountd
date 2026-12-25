package config

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
)

const testUUID = "12345678-9abc-def0-1234-56789abcdef0"

func mapLookup(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func baseEnv() map[string]string {
	return map[string]string{
		EnvLUKSUUID:       testUUID,
		EnvLUKSPassphrase: "test-luks-passphrase",
		EnvHelperToken:    "test-helper-token",
	}
}

func assertAllZero(t *testing.T, label string, b []byte) {
	t.Helper()
	for i, v := range b {
		if v != 0 {
			t.Fatalf("%s byte %d not zeroed: got 0x%02x", label, i, v)
		}
	}
}

func TestNewLoaderFromEnvAndFileSources(t *testing.T) {
	t.Parallel()

	t.Run("loads env vars and applies default mapper_name", func(t *testing.T) {
		env := baseEnv()
		env[EnvSmartDeviceType] = "sat"
		env[EnvSentinelRelPath] = "meta/.sentinel"

		loader, err := NewLoaderFromEnv(mapLookup(env))
		if err != nil {
			t.Fatalf("NewLoaderFromEnv: %v", err)
		}
		defer loader.Close()

		cfg, err := loader.Load(context.Background())
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		defer cfg.ClearSecrets()

		if cfg.LUKSUUID != testUUID || cfg.MapperName != "luks-cold" || cfg.SmartDeviceType != "sat" || cfg.SentinelRelPath != "meta/.sentinel" {
			t.Fatalf("unexpected metadata: %+v", cfg)
		}
		if string(cfg.LUKSPassphrase) != "test-luks-passphrase" {
			t.Fatalf("unexpected passphrase")
		}
		if cfg.HelperToken != nil {
			t.Fatalf("Load must not expose plaintext HelperToken")
		}
	})

	t.Run("nil lookup rejected", func(t *testing.T) {
		if _, err := NewLoaderFromEnv(nil); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig, got %v", err)
		}
	})
}

func TestNewEnvLoaderUnsetsSecretEnvVars(t *testing.T) {
	t.Setenv(EnvLUKSUUID, testUUID)
	t.Setenv(EnvLUKSPassphrase, "ephemeral-env-pass")
	t.Setenv(EnvHelperToken, "ephemeral-env-token")
	t.Setenv(EnvMapperName, "luks-test")
	t.Setenv(EnvSmartDeviceType, "auto")
	t.Setenv(EnvSentinelRelPath, ".sentinel")

	loader, err := NewEnvLoader()
	if err != nil {
		t.Fatalf("NewEnvLoader: %v", err)
	}
	defer loader.Close()

	if _, ok := os.LookupEnv(EnvLUKSPassphrase); ok {
		t.Fatalf("%s must be unset after NewEnvLoader", EnvLUKSPassphrase)
	}
	if _, ok := os.LookupEnv(EnvHelperToken); ok {
		t.Fatalf("%s must be unset after NewEnvLoader", EnvHelperToken)
	}

	cfg, err := loader.Load(context.Background())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer cfg.ClearSecrets()
	if string(cfg.LUKSPassphrase) != "ephemeral-env-pass" {
		t.Fatalf("passphrase lost after unsetenv")
	}
	ok, err := loader.VerifyToken(context.Background(), []byte("ephemeral-env-token"))
	if err != nil || !ok {
		t.Fatalf("VerifyToken = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestNewEnvLoaderUnsetsSecretsEvenOnError(t *testing.T) {
	t.Setenv(EnvLUKSUUID, "invalid-uuid")
	t.Setenv(EnvLUKSPassphrase, "should-still-be-unset")
	t.Setenv(EnvHelperToken, "should-still-be-unset")

	if _, err := NewEnvLoader(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig, got %v", err)
	}
	if _, ok := os.LookupEnv(EnvLUKSPassphrase); ok {
		t.Fatalf("%s must be unset even when validation fails", EnvLUKSPassphrase)
	}
	if _, ok := os.LookupEnv(EnvHelperToken); ok {
		t.Fatalf("%s must be unset even when validation fails", EnvHelperToken)
	}
}

func TestDriveConfigValidate(t *testing.T) {
	t.Parallel()

	base := func() DriveConfig {
		return DriveConfig{
			LUKSUUID:       testUUID,
			LUKSPassphrase: []byte("super-secret-pass"),
			HelperToken:    []byte("helper-token-value"),
		}
	}

	t.Run("nil receiver", func(t *testing.T) {
		var cfg *DriveConfig
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig, got %v", err)
		}
	})

	t.Run("defaults mapper_name", func(t *testing.T) {
		cfg := base()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.MapperName != "luks-cold" {
			t.Fatalf("mapper_name = %q, want luks-cold", cfg.MapperName)
		}
	})

	t.Run("luks_uuid cases", func(t *testing.T) {
		for _, u := range []string{testUUID, strings.ToUpper(testUUID), "00000000-0000-0000-0000-000000000000"} {
			cfg := base()
			cfg.LUKSUUID = u
			if err := cfg.Validate(); err != nil {
				t.Fatalf("uuid %q rejected: %v", u, err)
			}
		}
		for _, u := range []string{"", "not-a-uuid", "123456789abcdef0123456789abcdef0", "12345678-9abc-def0-1234-56789abcdefg", "12345678-9abc-def0-1234-56789abcdef0 "} {
			cfg := base()
			cfg.LUKSUUID = u
			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("uuid %q: expected ErrInvalidConfig, got %v", u, err)
			}
		}
	})

	t.Run("required secrets", func(t *testing.T) {
		cfg := base()
		cfg.LUKSPassphrase = nil
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("empty passphrase: expected ErrInvalidConfig, got %v", err)
		}
		cfg = base()
		cfg.HelperToken = []byte{}
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("empty token: expected ErrInvalidConfig, got %v", err)
		}
	})

	t.Run("mapper_name whitelist", func(t *testing.T) {
		for _, name := range []string{"a", "luks-cold", "Backup_Drive-01", strings.Repeat("a", 64)} {
			cfg := base()
			cfg.MapperName = name
			if err := cfg.Validate(); err != nil {
				t.Fatalf("mapper_name %q rejected: %v", name, err)
			}
		}
		for _, name := range []string{strings.Repeat("a", 65), "luks cold", "luks/cold", "luks.cold", "../cold", "cold;id"} {
			cfg := base()
			cfg.MapperName = name
			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("mapper_name %q: expected ErrInvalidConfig, got %v", name, err)
			}
		}
	})

	t.Run("smart_device_type whitelist", func(t *testing.T) {
		for _, dt := range []string{"", "auto", "sat", "sntjmicron", "sntrealtek", "sntasmedia", "usbjmicron", "usbcypress", "usbsunplus"} {
			cfg := base()
			cfg.SmartDeviceType = dt
			if err := cfg.Validate(); err != nil {
				t.Fatalf("smart_device_type %q rejected: %v", dt, err)
			}
		}
		for _, dt := range []string{"SAT", "scsi", "nvme", "sat,12", "sat;id", "auto "} {
			cfg := base()
			cfg.SmartDeviceType = dt
			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("smart_device_type %q: expected ErrInvalidConfig, got %v", dt, err)
			}
		}
	})

	t.Run("sentinel_rel_path traversal checks", func(t *testing.T) {
		for _, p := range []string{"", ".sentinel", "sentinel.txt", "meta/.luks-sentinel", "dir/a..b/file"} {
			cfg := base()
			cfg.SentinelRelPath = p
			if err := cfg.Validate(); err != nil {
				t.Fatalf("sentinel_rel_path %q rejected: %v", p, err)
			}
		}
		for _, p := range []string{"/", "/etc/passwd", ".", "./sentinel", "dir/.", "dir/./sentinel", "..", "../sentinel", "dir/../sentinel", "dir/..", "sentinel\x00.txt"} {
			cfg := base()
			cfg.SentinelRelPath = p
			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("sentinel_rel_path %q: expected ErrInvalidConfig, got %v", p, err)
			}
		}
	})
}

func TestLoaderIsolationClearCloseAndConcurrency(t *testing.T) {
	t.Parallel()

	loader, err := NewLoaderFromEnv(mapLookup(baseEnv()))
	if err != nil {
		t.Fatalf("NewLoaderFromEnv: %v", err)
	}

	// Copy isolation: clearing returned DriveConfig must not corrupt Loader.
	cfg1, err := loader.Load(context.Background())
	if err != nil {
		t.Fatalf("Load 1: %v", err)
	}
	pass1Ref := cfg1.LUKSPassphrase
	cfg1.ClearSecrets()
	assertAllZero(t, "cfg1 passphrase after ClearSecrets", pass1Ref)

	cfg2, err := loader.Load(context.Background())
	if err != nil {
		t.Fatalf("Load 2: %v", err)
	}
	defer cfg2.ClearSecrets()
	if string(cfg2.LUKSPassphrase) != "test-luks-passphrase" {
		t.Fatal("clearing cfg1 corrupted Loader passphrase")
	}

	// LoadWithoutSecrets returns nil secret slices.
	metaCfg, err := loader.LoadWithoutSecrets(context.Background())
	if err != nil {
		t.Fatalf("LoadWithoutSecrets: %v", err)
	}
	if metaCfg.LUKSPassphrase != nil || metaCfg.HelperToken != nil {
		t.Fatal("LoadWithoutSecrets returned secrets")
	}

	// Empty bearer token returns false without error.
	if ok, err := loader.VerifyToken(context.Background(), nil); err != nil || ok {
		t.Fatalf("empty token: got (%v, %v), want (false, nil)", ok, err)
	}

	// Concurrent Load / LoadWithoutSecrets / VerifyToken.
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx := context.Background()
			if id%3 == 0 {
				c, err := loader.Load(ctx)
				if err != nil {
					t.Errorf("concurrent Load: %v", err)
					return
				}
				if string(c.LUKSPassphrase) != "test-luks-passphrase" {
					t.Errorf("concurrent Load passphrase mismatch")
				}
				c.ClearSecrets()
			} else if id%3 == 1 {
				if _, err := loader.LoadWithoutSecrets(ctx); err != nil {
					t.Errorf("concurrent LoadWithoutSecrets: %v", err)
				}
			} else {
				want := id%2 == 0
				tok := []byte("test-helper-token")
				if !want {
					tok = []byte("wrong-token")
				}
				ok, err := loader.VerifyToken(ctx, tok)
				if err != nil || ok != want {
					t.Errorf("concurrent VerifyToken = (%v, %v), want (%v, nil)", ok, err, want)
				}
			}
		}(i)
	}
	wg.Wait()

	// Close zeroes retained passphrase and token digest and rejects subsequent calls.
	passRef := loader.passphrase
	loader.Close()
	assertAllZero(t, "loader passphrase after Close", passRef)
	assertAllZero(t, "loader tokenDigest after Close", loader.tokenDigest[:])

	if _, err := loader.Load(context.Background()); !errors.Is(err, ErrConfigClosed) {
		t.Fatalf("Load after Close: expected ErrConfigClosed, got %v", err)
	}
	if _, err := loader.LoadWithoutSecrets(context.Background()); !errors.Is(err, ErrConfigClosed) {
		t.Fatalf("LoadWithoutSecrets after Close: expected ErrConfigClosed, got %v", err)
	}
	if _, err := loader.VerifyToken(context.Background(), []byte("test-helper-token")); !errors.Is(err, ErrConfigClosed) {
		t.Fatalf("VerifyToken after Close: expected ErrConfigClosed, got %v", err)
	}

	// Safe on repeated Close and nil receiver.
	loader.Close()
	var nilLoader *Loader
	nilLoader.Close()
}
