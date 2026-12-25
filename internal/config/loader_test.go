package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"go.yaml.in/yaml/v3"
)

const testUUID = "12345678-9abc-def0-1234-56789abcdef0"

type mockDecryptor struct {
	mu      sync.Mutex
	fn      func(ctx context.Context, filePath string) ([]byte, error)
	calls   atomic.Int64
	lastRaw []byte
	paths   []string
}

func (m *mockDecryptor) Decrypt(ctx context.Context, filePath string) ([]byte, error) {
	m.calls.Add(1)
	m.mu.Lock()
	m.paths = append(m.paths, filePath)
	fn := m.fn
	m.mu.Unlock()

	raw, err := fn(ctx, filePath)
	if err == nil {
		m.mu.Lock()
		m.lastRaw = raw
		m.mu.Unlock()
	}
	return raw, err
}

func validYAML(uuid, mapper, smart, sentinel, pass, token string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "luks_uuid: %q\n", uuid)
	if mapper != "" {
		fmt.Fprintf(&b, "mapper_name: %q\n", mapper)
	}
	if smart != "" {
		fmt.Fprintf(&b, "smart_device_type: %q\n", smart)
	}
	if sentinel != "" {
		fmt.Fprintf(&b, "sentinel_rel_path: %q\n", sentinel)
	}
	fmt.Fprintf(&b, "luks_passphrase: %q\n", pass)
	fmt.Fprintf(&b, "helper_token: %q\n", token)
	return []byte(b.String())
}

func writeFileWithTime(t *testing.T, path string, data []byte, modTime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write file %s: %v", path, err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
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

func TestValidateSource(t *testing.T) {
	tests := []struct {
		name    string
		src     SourceConfig
		wantErr error
	}{
		{name: "both empty", src: SourceConfig{}, wantErr: ErrMissingConfigSource},
		{name: "both whitespace", src: SourceConfig{File: "  ", Glob: "\t"}, wantErr: ErrMissingConfigSource},
		{name: "both set", src: SourceConfig{File: "/a.yaml", Glob: "/a/*.yaml"}, wantErr: ErrConflictingConfigSource},
		{name: "only file", src: SourceConfig{File: "/a.yaml"}, wantErr: nil},
		{name: "only glob", src: SourceConfig{Glob: "/a/*.yaml"}, wantErr: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateSource(tc.src)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateSource(%+v) error = %v, want %v", tc.src, err, tc.wantErr)
			}
		})
	}
}

func TestResolvePath(t *testing.T) {
	dir := t.TempDir()
	single := filepath.Join(dir, "drive.sops.yaml")
	writeFileWithTime(t, single, []byte("enc"), time.Now())

	subDir := filepath.Join(dir, "subdir.sops.yaml")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	extra := filepath.Join(dir, "second.sops.yaml")
	writeFileWithTime(t, extra, []byte("enc2"), time.Now())

	singleGlobDir := t.TempDir()
	onlyFile := filepath.Join(singleGlobDir, "only.sops.yaml")
	writeFileWithTime(t, onlyFile, []byte("enc"), time.Now())

	dirOnlyGlob := t.TempDir()
	onlyDir := filepath.Join(dirOnlyGlob, "only.sops.yaml")
	if err := os.Mkdir(onlyDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	t.Run("source validation propagated", func(t *testing.T) {
		if _, err := ResolvePath(SourceConfig{}); !errors.Is(err, ErrMissingConfigSource) {
			t.Fatalf("expected ErrMissingConfigSource, got %v", err)
		}
		if _, err := ResolvePath(SourceConfig{File: single, Glob: "*.yaml"}); !errors.Is(err, ErrConflictingConfigSource) {
			t.Fatalf("expected ErrConflictingConfigSource, got %v", err)
		}
	})

	t.Run("file exists", func(t *testing.T) {
		got, err := ResolvePath(SourceConfig{File: single})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != single {
			t.Fatalf("got %q, want %q", got, single)
		}
	})

	t.Run("file missing", func(t *testing.T) {
		_, err := ResolvePath(SourceConfig{File: filepath.Join(dir, "missing.yaml")})
		if !errors.Is(err, ErrConfigNotFound) {
			t.Fatalf("expected ErrConfigNotFound, got %v", err)
		}
	})

	t.Run("file is directory", func(t *testing.T) {
		_, err := ResolvePath(SourceConfig{File: subDir})
		if !errors.Is(err, ErrConfigNotRegularFile) {
			t.Fatalf("expected ErrConfigNotRegularFile, got %v", err)
		}
	})

	t.Run("glob zero matches", func(t *testing.T) {
		_, err := ResolvePath(SourceConfig{Glob: filepath.Join(dir, "none-*.yaml")})
		if !errors.Is(err, ErrConfigNotFound) {
			t.Fatalf("expected ErrConfigNotFound, got %v", err)
		}
	})

	t.Run("glob single match", func(t *testing.T) {
		got, err := ResolvePath(SourceConfig{Glob: filepath.Join(singleGlobDir, "*.sops.yaml")})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != onlyFile {
			t.Fatalf("got %q, want %q", got, onlyFile)
		}
	})

	t.Run("glob single match directory rejected", func(t *testing.T) {
		_, err := ResolvePath(SourceConfig{Glob: filepath.Join(dirOnlyGlob, "*.sops.yaml")})
		if !errors.Is(err, ErrConfigNotRegularFile) {
			t.Fatalf("expected ErrConfigNotRegularFile, got %v", err)
		}
	})

	t.Run("glob multiple matches", func(t *testing.T) {
		_, err := ResolvePath(SourceConfig{Glob: filepath.Join(dir, "*.sops.yaml")})
		if !errors.Is(err, ErrAmbiguousConfigGlob) {
			t.Fatalf("expected ErrAmbiguousConfigGlob, got %v", err)
		}
	})

	t.Run("glob syntax error", func(t *testing.T) {
		if _, err := ResolvePath(SourceConfig{Glob: "[invalid"}); err == nil {
			t.Fatal("expected error for malformed glob pattern")
		}
	})
}

func TestDriveConfigValidate(t *testing.T) {
	base := func() DriveConfig {
		return DriveConfig{
			LUKSUUID:        testUUID,
			MapperName:      "",
			SmartDeviceType: "",
			SentinelRelPath: "",
			LUKSPassphrase:  []byte("super-secret-pass"),
			HelperToken:     []byte("helper-token-value"),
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
			t.Fatalf("mapper_name = %q, want %q", cfg.MapperName, "luks-cold")
		}
	})

	t.Run("luks_uuid cases", func(t *testing.T) {
		validUUIDs := []string{
			testUUID,
			strings.ToUpper(testUUID),
			"00000000-0000-0000-0000-000000000000",
		}
		for _, u := range validUUIDs {
			cfg := base()
			cfg.LUKSUUID = u
			if err := cfg.Validate(); err != nil {
				t.Fatalf("uuid %q unexpectedly rejected: %v", u, err)
			}
		}

		invalidUUIDs := []string{
			"",
			"not-a-uuid",
			"123456789abcdef0123456789abcdef0",
			"12345678-9abc-def0-1234-56789abcdefg",
			"12345678-9abc-def0-1234-56789abcdef0 ",
			" 12345678-9abc-def0-1234-56789abcdef0",
			"12345678-9abc-def0-1234-56789abcdef",
		}
		for _, u := range invalidUUIDs {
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
		valid := []string{"a", "luks-cold", "Backup_Drive-01", strings.Repeat("a", 64)}
		for _, name := range valid {
			cfg := base()
			cfg.MapperName = name
			if err := cfg.Validate(); err != nil {
				t.Fatalf("mapper_name %q unexpectedly rejected: %v", name, err)
			}
		}

		invalid := []string{strings.Repeat("a", 65), "luks cold", "luks/cold", "luks.cold", "../cold", "cold;id"}
		for _, name := range invalid {
			cfg := base()
			cfg.MapperName = name
			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("mapper_name %q: expected ErrInvalidConfig, got %v", name, err)
			}
		}
	})

	t.Run("smart_device_type whitelist", func(t *testing.T) {
		allowed := []string{
			"", "auto", "sat", "sntjmicron", "sntrealtek",
			"sntasmedia", "usbjmicron", "usbcypress", "usbsunplus",
		}
		for _, dt := range allowed {
			cfg := base()
			cfg.SmartDeviceType = dt
			if err := cfg.Validate(); err != nil {
				t.Fatalf("smart_device_type %q unexpectedly rejected: %v", dt, err)
			}
		}

		disallowed := []string{"SAT", "scsi", "nvme", "sat,12", "sat;id", "auto "}
		for _, dt := range disallowed {
			cfg := base()
			cfg.SmartDeviceType = dt
			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("smart_device_type %q: expected ErrInvalidConfig, got %v", dt, err)
			}
		}
	})

	t.Run("sentinel_rel_path traversal checks", func(t *testing.T) {
		valid := []string{"", ".sentinel", "sentinel.txt", "meta/.luks-sentinel", "dir/a..b/file"}
		for _, p := range valid {
			cfg := base()
			cfg.SentinelRelPath = p
			if err := cfg.Validate(); err != nil {
				t.Fatalf("sentinel_rel_path %q unexpectedly rejected: %v", p, err)
			}
		}

		invalid := []string{
			"/",
			"/etc/passwd",
			"/sentinel",
			".",
			"./sentinel",
			"dir/.",
			"dir/./sentinel",
			"..",
			"../sentinel",
			"dir/../sentinel",
			"dir/..",
			"sentinel\x00.txt",
		}
		for _, p := range invalid {
			cfg := base()
			cfg.SentinelRelPath = p
			if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("sentinel_rel_path %q: expected ErrInvalidConfig, got %v", p, err)
			}
		}
	})
}

func TestDriveConfigUnmarshalYAMLAndClearSecrets(t *testing.T) {
	t.Run("clear secrets zeroes backing arrays", func(t *testing.T) {
		pass := []byte("top-secret-passphrase")
		token := []byte("top-secret-bearer-token")
		passRef := pass
		tokenRef := token

		cfg := &DriveConfig{
			LUKSPassphrase: pass,
			HelperToken:    token,
		}
		cfg.ClearSecrets()

		if cfg.LUKSPassphrase != nil || cfg.HelperToken != nil {
			t.Fatal("expected secret fields to be nil after ClearSecrets")
		}
		assertAllZero(t, "passphrase backing array", passRef)
		assertAllZero(t, "token backing array", tokenRef)

		// Safe on nil receiver and repeated call.
		cfg.ClearSecrets()
		var nilCfg *DriveConfig
		nilCfg.ClearSecrets()
	})

	t.Run("rejects duplicate keys and non-string scalars", func(t *testing.T) {
		cases := []struct {
			name string
			doc  string
		}{
			{
				name: "duplicate helper_token",
				doc:  fmt.Sprintf("luks_uuid: %q\nluks_passphrase: \"a\"\nhelper_token: \"b\"\nhelper_token: \"c\"\n", testUUID),
			},
			{
				name: "int passphrase",
				doc:  fmt.Sprintf("luks_uuid: %q\nluks_passphrase: 12345\nhelper_token: \"b\"\n", testUUID),
			},
			{
				name: "sequence token",
				doc:  fmt.Sprintf("luks_uuid: %q\nluks_passphrase: \"a\"\nhelper_token: [b]\n", testUUID),
			},
			{
				name: "root sequence",
				doc:  "- a\n- b\n",
			},
			{
				name: "bool mapper_name",
				doc:  fmt.Sprintf("luks_uuid: %q\nmapper_name: true\nluks_passphrase: \"a\"\nhelper_token: \"b\"\n", testUUID),
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var cfg DriveConfig
				err := yaml.Unmarshal([]byte(tc.doc), &cfg)
				if !errors.Is(err, ErrInvalidConfig) {
					t.Fatalf("expected ErrInvalidConfig, got %v", err)
				}
				if cfg.LUKSPassphrase != nil || cfg.HelperToken != nil {
					t.Fatal("expected secrets cleared on unmarshal error")
				}
			})
		}
	})
}

func encryptYAMLWithAge(t *testing.T, plaintext []byte, recipient string) []byte {
	t.Helper()

	store := sopsyaml.Store{}
	branches, err := store.LoadPlainFile(plaintext)
	if err != nil {
		t.Fatalf("LoadPlainFile: %v", err)
	}
	mk, err := sopsage.MasterKeyFromRecipient(recipient)
	if err != nil {
		t.Fatalf("MasterKeyFromRecipient: %v", err)
	}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:    []sops.KeyGroup{{mk}},
			LastModified: time.Now().UTC(),
			Version:      "3.13.3",
		},
	}
	dataKey, errs := tree.GenerateDataKey()
	if len(errs) > 0 {
		t.Fatalf("GenerateDataKey: %v", errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dataKey, cipher)
	if err != nil {
		t.Fatalf("tree.Encrypt: %v", err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(
		mac,
		dataKey,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		t.Fatalf("encrypt MAC: %v", err)
	}
	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatalf("EmitEncryptedFile: %v", err)
	}
	return out
}

func TestSOPSSDKDecryptor(t *testing.T) {
	t.Run("empty path rejected", func(t *testing.T) {
		d := SOPSSDKDecryptor{}
		if _, err := d.Decrypt(context.Background(), ""); !errors.Is(err, ErrSOPSDecryptFailed) {
			t.Fatalf("expected ErrSOPSDecryptFailed, got %v", err)
		}
	})

	t.Run("cancelled context rejected", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "cfg.sops.yaml")
		writeFileWithTime(t, cfgPath, []byte("placeholder"), time.Now())

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		d := SOPSSDKDecryptor{}
		if _, err := d.Decrypt(ctx, cfgPath); !errors.Is(err, ErrSOPSDecryptFailed) {
			t.Fatalf("expected ErrSOPSDecryptFailed, got %v", err)
		}
	})

	t.Run("invalid or unencrypted file fails without leaking content", func(t *testing.T) {
		dir := t.TempDir()
		const secret = "LEAK_GUARD_UNENCRYPTED_SECRET_778899"
		cfgPath := filepath.Join(dir, "plain.yaml")
		writeFileWithTime(t, cfgPath, validYAML(testUUID, "", "sat", ".sentinel", secret, "tok"), time.Now())

		d := SOPSSDKDecryptor{}
		out, err := d.Decrypt(context.Background(), cfgPath)
		if err == nil {
			clear(out)
			t.Fatal("expected error when decrypting unencrypted YAML")
		}
		if out != nil {
			t.Fatal("expected nil output on decrypt failure")
		}
		if !errors.Is(err, ErrSOPSDecryptFailed) {
			t.Fatalf("expected ErrSOPSDecryptFailed, got %v", err)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "luks_passphrase") {
			t.Fatalf("error leaked file content: %q", err.Error())
		}
	})

	t.Run("end-to-end SOPS age encrypt and decrypt via SDK and Loader", func(t *testing.T) {
		dir := t.TempDir()

		identity, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatalf("GenerateX25519Identity: %v", err)
		}
		keyPath := filepath.Join(dir, "age.key")
		writeFileWithTime(t, keyPath, []byte(identity.String()+"\n"), time.Now())
		t.Setenv("SOPS_AGE_KEY_FILE", keyPath)

		const (
			pass  = "e2e-ephemeral-luks-passphrase"
			token = "e2e-ephemeral-helper-token"
		)
		plaintext := validYAML(testUUID, "e2e-mapper", "sat", "meta/.sentinel", pass, token)
		encrypted := encryptYAMLWithAge(t, plaintext, identity.Recipient().String())
		clear(plaintext)

		cfgPath := filepath.Join(dir, "cold-drive.sops.yaml")
		writeFileWithTime(t, cfgPath, encrypted, time.Unix(1700000500, 0))

		// Direct SDK decrypt test.
		sdk := SOPSSDKDecryptor{}
		raw, err := sdk.Decrypt(context.Background(), cfgPath)
		if err != nil {
			t.Fatalf("SOPSSDKDecryptor.Decrypt failed: %v", err)
		}
		if !strings.Contains(string(raw), pass) {
			clear(raw)
			t.Fatal("decrypted YAML missing expected passphrase")
		}
		clear(raw)

		// Full Loader.Load + ClearSecrets + Loader.VerifyToken flow using default SDK decryptor.
		loader, err := NewLoader(SourceConfig{File: cfgPath}, nil)
		if err != nil {
			t.Fatalf("NewLoader: %v", err)
		}
		cfg, err := loader.Load(context.Background())
		if err != nil {
			t.Fatalf("Loader.Load: %v", err)
		}
		if cfg.LUKSUUID != testUUID || cfg.MapperName != "e2e-mapper" || cfg.SmartDeviceType != "sat" || cfg.SentinelRelPath != "meta/.sentinel" {
			cfg.ClearSecrets()
			t.Fatalf("unexpected non-secret fields: %+v", cfg)
		}
		if string(cfg.LUKSPassphrase) != pass || string(cfg.HelperToken) != token {
			cfg.ClearSecrets()
			t.Fatal("decrypted secrets mismatch")
		}
		passRef := cfg.LUKSPassphrase
		tokenRef := cfg.HelperToken
		cfg.ClearSecrets()
		assertAllZero(t, "e2e passphrase cleared", passRef)
		assertAllZero(t, "e2e token cleared", tokenRef)

		ok, err := loader.VerifyToken(context.Background(), []byte(token))
		if err != nil || !ok {
			t.Fatalf("VerifyToken(valid) = (%v, %v), want (true, nil)", ok, err)
		}
		ok, err = loader.VerifyToken(context.Background(), []byte("wrong-token"))
		if err != nil || ok {
			t.Fatalf("VerifyToken(wrong) = (%v, %v), want (false, nil)", ok, err)
		}
	})
}

func TestLoaderLoadAndWithoutSecrets(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "drive.sops.yaml")
	writeFileWithTime(t, cfgPath, []byte("ciphertext-v1"), time.Unix(1700000000, 0))

	dec := &mockDecryptor{
		fn: func(ctx context.Context, filePath string) ([]byte, error) {
			return validYAML(testUUID, "", "sat", "meta/.sentinel", "my-luks-pass", "my-token"), nil
		},
	}

	loader, err := NewLoader(SourceConfig{File: cfgPath}, dec)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}

	// Load returns valid secrets and zeroes raw decrypted buffer.
	cfg, err := loader.Load(context.Background())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.MapperName != "luks-cold" {
		t.Fatalf("mapper_name = %q, want default luks-cold", cfg.MapperName)
	}
	if cfg.SmartDeviceType != "sat" || cfg.SentinelRelPath != "meta/.sentinel" {
		t.Fatalf("unexpected metadata fields: %+v", cfg)
	}
	if string(cfg.LUKSPassphrase) != "my-luks-pass" || string(cfg.HelperToken) != "my-token" {
		t.Fatalf("unexpected secrets returned")
	}
	assertAllZero(t, "raw decrypted buffer after Load", dec.lastRaw)
	passRef := cfg.LUKSPassphrase
	tokenRef := cfg.HelperToken
	cfg.ClearSecrets()
	assertAllZero(t, "passRef after ClearSecrets", passRef)
	assertAllZero(t, "tokenRef after ClearSecrets", tokenRef)

	// Load always decrypts on demand (never caches passphrase).
	cfg2, err := loader.LoadWithoutSecrets(context.Background())
	if err != nil {
		t.Fatalf("LoadWithoutSecrets: %v", err)
	}
	if dec.calls.Load() != 2 {
		t.Fatalf("expected 2 decrypt calls (passphrase not cached), got %d", dec.calls.Load())
	}
	if cfg2.LUKSPassphrase != nil || cfg2.HelperToken != nil {
		t.Fatal("LoadWithoutSecrets must return nil secrets")
	}
	if cfg2.LUKSUUID != testUUID || cfg2.MapperName != "luks-cold" || cfg2.SmartDeviceType != "sat" {
		t.Fatalf("unexpected non-secret fields: %+v", cfg2)
	}
	assertAllZero(t, "raw decrypted buffer after LoadWithoutSecrets", dec.lastRaw)

	// Token digest cache was refreshed by Load/LoadWithoutSecrets, so VerifyToken hits cache.
	ok, err := loader.VerifyToken(context.Background(), []byte("my-token"))
	if err != nil || !ok {
		t.Fatalf("VerifyToken = (%v, %v), want (true, nil)", ok, err)
	}
	if dec.calls.Load() != 2 {
		t.Fatalf("expected VerifyToken to hit cache refreshed by LoadWithoutSecrets, got %d decrypt calls", dec.calls.Load())
	}
}

func TestLoaderVerifyTokenCacheAndInvalidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "drive.sops.yaml")
	t1 := time.Unix(1700000100, 0)
	writeFileWithTime(t, cfgPath, []byte("cipher-1"), t1)

	var mu sync.Mutex
	currentToken := "token-v1"
	dec := &mockDecryptor{
		fn: func(ctx context.Context, filePath string) ([]byte, error) {
			mu.Lock()
			tok := currentToken
			mu.Unlock()
			return validYAML(testUUID, "custom-mapper", "auto", ".sentinel", "pass-v1", tok), nil
		},
	}

	loader, err := NewLoader(SourceConfig{File: cfgPath}, dec)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}

	// Empty bearer token returns false without decrypting.
	ok, err := loader.VerifyToken(context.Background(), nil)
	if err != nil || ok {
		t.Fatalf("empty token VerifyToken = (%v, %v), want (false, nil)", ok, err)
	}
	if dec.calls.Load() != 0 {
		t.Fatalf("expected 0 decrypt calls for empty token, got %d", dec.calls.Load())
	}

	// Cold miss decrypts once.
	ok, err = loader.VerifyToken(context.Background(), []byte("token-v1"))
	if err != nil || !ok {
		t.Fatalf("VerifyToken(token-v1) = (%v, %v), want (true, nil)", ok, err)
	}
	if dec.calls.Load() != 1 {
		t.Fatalf("expected 1 decrypt call, got %d", dec.calls.Load())
	}
	assertAllZero(t, "raw decrypted buffer after VerifyToken", dec.lastRaw)

	// Cache hit for valid and invalid tokens.
	ok, err = loader.VerifyToken(context.Background(), []byte("token-v1"))
	if err != nil || !ok {
		t.Fatalf("cached VerifyToken(token-v1) = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = loader.VerifyToken(context.Background(), []byte("wrong-token"))
	if err != nil || ok {
		t.Fatalf("cached VerifyToken(wrong-token) = (%v, %v), want (false, nil)", ok, err)
	}
	if dec.calls.Load() != 1 {
		t.Fatalf("expected cache hits (still 1 decrypt call), got %d", dec.calls.Load())
	}

	// ModTime change with identical size invalidates cache.
	mu.Lock()
	currentToken = "token-v2"
	mu.Unlock()
	writeFileWithTime(t, cfgPath, []byte("cipher-2"), t1.Add(time.Second))

	ok, err = loader.VerifyToken(context.Background(), []byte("token-v1"))
	if err != nil || ok {
		t.Fatalf("after mtime change VerifyToken(token-v1) = (%v, %v), want (false, nil)", ok, err)
	}
	if dec.calls.Load() != 2 {
		t.Fatalf("expected 2 decrypt calls after mtime change, got %d", dec.calls.Load())
	}
	ok, err = loader.VerifyToken(context.Background(), []byte("token-v2"))
	if err != nil || !ok {
		t.Fatalf("after mtime change VerifyToken(token-v2) = (%v, %v), want (true, nil)", ok, err)
	}
	if dec.calls.Load() != 2 {
		t.Fatalf("expected cache hit after refresh, got %d", dec.calls.Load())
	}

	// Size change with identical mtime invalidates cache.
	mu.Lock()
	currentToken = "token-v3"
	mu.Unlock()
	writeFileWithTime(t, cfgPath, []byte("cipher-3-longer"), t1.Add(time.Second))

	ok, err = loader.VerifyToken(context.Background(), []byte("token-v3"))
	if err != nil || !ok {
		t.Fatalf("after size change VerifyToken(token-v3) = (%v, %v), want (true, nil)", ok, err)
	}
	if dec.calls.Load() != 3 {
		t.Fatalf("expected 3 decrypt calls after size change, got %d", dec.calls.Load())
	}
}

func TestLoaderVerifyTokenConcurrency(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "drive.sops.yaml")
	writeFileWithTime(t, cfgPath, []byte("cipher"), time.Unix(1700000200, 0))

	dec := &mockDecryptor{
		fn: func(ctx context.Context, filePath string) ([]byte, error) {
			time.Sleep(15 * time.Millisecond)
			return validYAML(testUUID, "", "", "", "pass", "concurrent-token"), nil
		},
	}

	loader, err := NewLoader(SourceConfig{File: cfgPath}, dec)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}

	const workers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			wantOK := id%2 == 0
			tok := []byte("concurrent-token")
			if !wantOK {
				tok = []byte("invalid-token")
			}
			ok, err := loader.VerifyToken(context.Background(), tok)
			if err != nil {
				errs <- err
				return
			}
			if ok != wantOK {
				errs <- fmt.Errorf("worker %d: got %v, want %v", id, ok, wantOK)
			}
		}(i)
	}

	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent VerifyToken error: %v", err)
	}
	if got := dec.calls.Load(); got != 1 {
		t.Fatalf("expected single coalesced decrypt call, got %d", got)
	}
}

func TestLoaderInvalidYAMLAndRawClearOnError(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "drive.sops.yaml")
	writeFileWithTime(t, cfgPath, []byte("cipher"), time.Unix(1700000300, 0))

	t.Run("invalid YAML does not leak secret", func(t *testing.T) {
		const secret = "LEAK_TEST_SECRET_VALUE_42"
		dec := &mockDecryptor{
			fn: func(ctx context.Context, filePath string) ([]byte, error) {
				return []byte(fmt.Sprintf("luks_passphrase: [unterminated %s", secret)), nil
			},
		}
		loader, err := NewLoader(SourceConfig{File: cfgPath}, dec)
		if err != nil {
			t.Fatalf("NewLoader: %v", err)
		}
		_, err = loader.Load(context.Background())
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig, got %v", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("YAML error leaked plaintext: %q", err.Error())
		}
		assertAllZero(t, "raw buffer cleared on YAML error", dec.lastRaw)
	})

	t.Run("raw buffer cleared on validation failure", func(t *testing.T) {
		dec := &mockDecryptor{
			fn: func(ctx context.Context, filePath string) ([]byte, error) {
				return validYAML("bad-uuid", "", "", "", "secret-pass", "secret-token"), nil
			},
		}
		loader, err := NewLoader(SourceConfig{File: cfgPath}, dec)
		if err != nil {
			t.Fatalf("NewLoader: %v", err)
		}
		_, err = loader.Load(context.Background())
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig, got %v", err)
		}
		assertAllZero(t, "raw buffer cleared on validation error", dec.lastRaw)
	})

	t.Run("NewLoader validates source", func(t *testing.T) {
		if _, err := NewLoader(SourceConfig{}, nil); !errors.Is(err, ErrMissingConfigSource) {
			t.Fatalf("expected ErrMissingConfigSource, got %v", err)
		}
		if _, err := NewLoader(SourceConfig{File: cfgPath, Glob: "*.yaml"}, nil); !errors.Is(err, ErrConflictingConfigSource) {
			t.Fatalf("expected ErrConflictingConfigSource, got %v", err)
		}
		if _, err := NewLoader(SourceConfig{File: cfgPath}, nil); err != nil {
			t.Fatalf("expected default decryptor to succeed, got %v", err)
		}
	})
}
