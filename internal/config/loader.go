package config

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"os"
	"strings"
	"sync"
)

// Environment variable names supported by luks-mountd.
const (
	EnvLUKSUUID        = "LUKS_UUID"
	EnvLUKSPassphrase  = "LUKS_PASSPHRASE"
	EnvHelperToken     = "HELPER_TOKEN"
	EnvMapperName      = "MAPPER_NAME"
	EnvSmartDeviceType = "SMART_DEVICE_TYPE"
	EnvSentinelRelPath = "SENTINEL_REL_PATH"
)

// DriveConfig holds validated drive configuration. Sensitive fields are stored
// as mutable byte slices and must be cleared with ClearSecrets once no longer needed.
type DriveConfig struct {
	LUKSUUID        string
	MapperName      string
	SmartDeviceType string
	SentinelRelPath string
	LUKSPassphrase  []byte
	HelperToken     []byte
}

// ClearSecrets zeroes the backing arrays of sensitive byte slices and sets them to nil.
func (c *DriveConfig) ClearSecrets() {
	if c == nil {
		return
	}
	if c.LUKSPassphrase != nil {
		clear(c.LUKSPassphrase)
		c.LUKSPassphrase = nil
	}
	if c.HelperToken != nil {
		clear(c.HelperToken)
		c.HelperToken = nil
	}
}

type driveMeta struct {
	luksUUID        string
	mapperName      string
	smartDeviceType string
	sentinelRelPath string
}

// Loader serves validated drive configuration loaded strictly from environment
// variables (and optional *_FILE paths). It retains only the SHA-256 digest of
// HELPER_TOKEN (never the plaintext token) and hands out isolated copies of
// LUKS_PASSPHRASE on Load.
type Loader struct {
	mu          sync.RWMutex
	closed      bool
	meta        driveMeta
	passphrase  []byte
	tokenDigest [sha256.Size]byte
}

// NewEnvLoader loads and validates configuration from process environment
// variables. It always unsets LUKS_PASSPHRASE and HELPER_TOKEN from the
// process environment before returning so child processes never inherit them.
func NewEnvLoader() (*Loader, error) {
	defer func() {
		_ = os.Unsetenv(EnvLUKSPassphrase)
		_ = os.Unsetenv(EnvHelperToken)
	}()
	return NewLoaderFromEnv(os.Getenv)
}

// NewLoaderFromEnv loads and validates configuration using lookup (such as
// os.Getenv). Plaintext helper_token is hashed with SHA-256 and cleared
// immediately before returning.
func NewLoaderFromEnv(lookup func(string) string) (*Loader, error) {
	if lookup == nil {
		return nil, fmt.Errorf("%w: env lookup function is nil", ErrInvalidConfig)
	}

	pass := copyEnvBytes(lookup(EnvLUKSPassphrase))
	token := copyEnvBytes(lookup(EnvHelperToken))

	cfg := DriveConfig{
		LUKSUUID:        strings.TrimSpace(lookup(EnvLUKSUUID)),
		MapperName:      strings.TrimSpace(lookup(EnvMapperName)),
		SmartDeviceType: strings.TrimSpace(lookup(EnvSmartDeviceType)),
		SentinelRelPath: lookup(EnvSentinelRelPath),
		LUKSPassphrase:  pass,
		HelperToken:     token,
	}
	defer cfg.ClearSecrets()

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	tokenDigest := sha256.Sum256(cfg.HelperToken)
	passOwned := make([]byte, len(cfg.LUKSPassphrase))
	copy(passOwned, cfg.LUKSPassphrase)

	return &Loader{
		meta: driveMeta{
			luksUUID:        cfg.LUKSUUID,
			mapperName:      cfg.MapperName,
			smartDeviceType: cfg.SmartDeviceType,
			sentinelRelPath: cfg.SentinelRelPath,
		},
		passphrase:  passOwned,
		tokenDigest: tokenDigest,
	}, nil
}

func copyEnvBytes(val string) []byte {
	if val == "" {
		return nil
	}
	buf := make([]byte, len(val))
	copy(buf, val)
	return buf
}

// VerifyToken checks bearerToken against the stored SHA-256 digest of
// helper_token using constant-time comparison.
func (l *Loader) VerifyToken(ctx context.Context, bearerToken []byte) (bool, error) {
	if len(bearerToken) == 0 {
		return false, nil
	}
	candidate := sha256.Sum256(bearerToken)

	l.mu.RLock()
	if l.closed {
		l.mu.RUnlock()
		return false, ErrConfigClosed
	}
	digest := l.tokenDigest
	l.mu.RUnlock()

	return subtle.ConstantTimeCompare(digest[:], candidate[:]) == 1, nil
}

// Load returns a DriveConfig containing an isolated copy of LUKSPassphrase
// (HelperToken is omitted). Callers must defer cfg.ClearSecrets().
func (l *Loader) Load(ctx context.Context) (*DriveConfig, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return nil, ErrConfigClosed
	}

	passCopy := make([]byte, len(l.passphrase))
	copy(passCopy, l.passphrase)

	return &DriveConfig{
		LUKSUUID:        l.meta.luksUUID,
		MapperName:      l.meta.mapperName,
		SmartDeviceType: l.meta.smartDeviceType,
		SentinelRelPath: l.meta.sentinelRelPath,
		LUKSPassphrase:  passCopy,
	}, nil
}

// LoadWithoutSecrets returns non-sensitive drive configuration fields with both
// secret slices set to nil.
func (l *Loader) LoadWithoutSecrets(ctx context.Context) (*DriveConfig, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return nil, ErrConfigClosed
	}

	return &DriveConfig{
		LUKSUUID:        l.meta.luksUUID,
		MapperName:      l.meta.mapperName,
		SmartDeviceType: l.meta.smartDeviceType,
		SentinelRelPath: l.meta.sentinelRelPath,
	}, nil
}

// Close zeroes the passphrase and token digest retained by Loader.
func (l *Loader) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.passphrase != nil {
		clear(l.passphrase)
		l.passphrase = nil
	}
	clear(l.tokenDigest[:])
	l.closed = true
}
