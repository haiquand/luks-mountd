package config

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	// EnvConfigSOPSFile is the environment variable naming an explicit SOPS config file path.
	EnvConfigSOPSFile = "COLD_CONFIG_SOPS_FILE"
	// EnvConfigSOPSGlob is the environment variable naming a glob pattern for the SOPS config file.
	EnvConfigSOPSGlob = "COLD_CONFIG_SOPS_GLOB"
)

// SourceConfig specifies how to locate the encrypted SOPS configuration file.
// Exactly one of File or Glob must be set.
type SourceConfig struct {
	File string
	Glob string
}

// ValidateSource ensures exactly one of File or Glob is configured.
func ValidateSource(src SourceConfig) error {
	file := strings.TrimSpace(src.File)
	glob := strings.TrimSpace(src.Glob)
	if file != "" && glob != "" {
		return ErrConflictingConfigSource
	}
	if file == "" && glob == "" {
		return ErrMissingConfigSource
	}
	return nil
}

// ResolvePath validates src and resolves it to exactly one existing regular file path.
func ResolvePath(src SourceConfig) (string, error) {
	resolved, _, err := resolvePathWithStat(src)
	return resolved, err
}

func resolvePathWithStat(src SourceConfig) (string, os.FileInfo, error) {
	if err := ValidateSource(src); err != nil {
		return "", nil, err
	}

	file := strings.TrimSpace(src.File)
	glob := strings.TrimSpace(src.Glob)

	if file != "" {
		info, err := os.Stat(file)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", nil, fmt.Errorf("%w: %s", ErrConfigNotFound, file)
			}
			return "", nil, fmt.Errorf("stat config file: %w", err)
		}
		if !info.Mode().IsRegular() {
			return "", nil, fmt.Errorf("%w: %s", ErrConfigNotRegularFile, file)
		}
		return filepath.Clean(file), info, nil
	}

	matches, err := filepath.Glob(glob)
	if err != nil {
		return "", nil, fmt.Errorf("glob config file: %w", err)
	}
	switch len(matches) {
	case 0:
		return "", nil, fmt.Errorf("%w: %s", ErrConfigNotFound, glob)
	case 1:
		match := matches[0]
		info, err := os.Stat(match)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", nil, fmt.Errorf("%w: %s", ErrConfigNotFound, match)
			}
			return "", nil, fmt.Errorf("stat config file: %w", err)
		}
		if !info.Mode().IsRegular() {
			return "", nil, fmt.Errorf("%w: %s", ErrConfigNotRegularFile, match)
		}
		return filepath.Clean(match), info, nil
	default:
		return "", nil, fmt.Errorf("%w: matched %d files", ErrAmbiguousConfigGlob, len(matches))
	}
}

type tokenCacheKey struct {
	path    string
	size    int64
	modTime time.Time
}

func newTokenCacheKey(resolvedPath string, info os.FileInfo) tokenCacheKey {
	return tokenCacheKey{
		path:    resolvedPath,
		size:    info.Size(),
		modTime: info.ModTime().UTC(),
	}
}

// Loader decrypts, validates, and serves drive configuration on demand.
// It caches only the SHA-256 digest of helper_token keyed by (path, size, modTime)
// and never caches luks_passphrase.
type Loader struct {
	src       SourceConfig
	decryptor Decryptor

	refreshMu sync.Mutex

	cacheMu       sync.RWMutex
	hasTokenCache bool
	tokenCacheKey tokenCacheKey
	tokenDigest   [sha256.Size]byte
}

// NewLoader validates src and creates a Loader. If decryptor is nil,
// SOPSSDKDecryptor is used.
func NewLoader(src SourceConfig, decryptor Decryptor) (*Loader, error) {
	if err := ValidateSource(src); err != nil {
		return nil, err
	}
	if decryptor == nil {
		decryptor = SOPSSDKDecryptor{}
	}
	return &Loader{
		src: SourceConfig{
			File: strings.TrimSpace(src.File),
			Glob: strings.TrimSpace(src.Glob),
		},
		decryptor: decryptor,
	}, nil
}

// VerifyToken verifies bearerToken against the helper_token SHA-256 digest using
// constant-time comparison. On a cache miss or file metadata change it decrypts
// the config, refreshes the digest cache, and clears all decrypted secrets before returning.
func (l *Loader) VerifyToken(ctx context.Context, bearerToken []byte) (bool, error) {
	if len(bearerToken) == 0 {
		return false, nil
	}

	resolved, info, err := resolvePathWithStat(l.src)
	if err != nil {
		return false, err
	}
	key := newTokenCacheKey(resolved, info)
	candidate := sha256.Sum256(bearerToken)

	if digest, ok := l.lookupTokenDigest(key); ok {
		return subtle.ConstantTimeCompare(digest[:], candidate[:]) == 1, nil
	}

	// Serialize cache refreshes so concurrent cold calls perform a single decrypt.
	l.refreshMu.Lock()
	defer l.refreshMu.Unlock()

	if digest, ok := l.lookupTokenDigest(key); ok {
		return subtle.ConstantTimeCompare(digest[:], candidate[:]) == 1, nil
	}

	cfg, err := l.decryptAndValidate(ctx, resolved)
	if err != nil {
		return false, err
	}
	defer cfg.ClearSecrets()

	digest := l.updateTokenCache(key, cfg.HelperToken)
	return subtle.ConstantTimeCompare(digest[:], candidate[:]) == 1, nil
}

// Load decrypts and validates the configuration on demand, refreshing the
// helper_token digest cache as a side effect. It never caches luks_passphrase.
// Callers must defer cfg.ClearSecrets().
func (l *Loader) Load(ctx context.Context) (*DriveConfig, error) {
	resolved, info, err := resolvePathWithStat(l.src)
	if err != nil {
		return nil, err
	}
	key := newTokenCacheKey(resolved, info)

	cfg, err := l.decryptAndValidate(ctx, resolved)
	if err != nil {
		return nil, err
	}
	l.updateTokenCache(key, cfg.HelperToken)
	return cfg, nil
}

// LoadWithoutSecrets loads and validates the configuration on demand, refreshes
// the helper_token digest cache, and clears all secrets before returning.
func (l *Loader) LoadWithoutSecrets(ctx context.Context) (*DriveConfig, error) {
	cfg, err := l.Load(ctx)
	if err != nil {
		return nil, err
	}
	cfg.ClearSecrets()
	return cfg, nil
}

func (l *Loader) lookupTokenDigest(key tokenCacheKey) ([sha256.Size]byte, bool) {
	l.cacheMu.RLock()
	defer l.cacheMu.RUnlock()
	if l.hasTokenCache && l.tokenCacheKey == key {
		return l.tokenDigest, true
	}
	return [sha256.Size]byte{}, false
}

func (l *Loader) updateTokenCache(key tokenCacheKey, helperToken []byte) [sha256.Size]byte {
	digest := sha256.Sum256(helperToken)
	l.cacheMu.Lock()
	l.hasTokenCache = true
	l.tokenCacheKey = key
	l.tokenDigest = digest
	l.cacheMu.Unlock()
	return digest
}

func (l *Loader) decryptAndValidate(ctx context.Context, path string) (*DriveConfig, error) {
	raw, err := l.decryptor.Decrypt(ctx, path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)

	var cfg DriveConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		cfg.ClearSecrets()
		if errors.Is(err, ErrInvalidConfig) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: invalid YAML syntax", ErrInvalidConfig)
	}
	if err := cfg.Validate(); err != nil {
		cfg.ClearSecrets()
		return nil, err
	}
	return &cfg, nil
}
