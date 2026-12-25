package config

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// DefaultMapperName is used when mapper_name is omitted or empty.
	DefaultMapperName = "luks-cold"
)

var (
	luksUUIDRegexp   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	mapperNameRegexp = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

	allowedSmartDeviceTypes = map[string]struct{}{
		"":           {},
		"auto":       {},
		"sat":        {},
		"sntjmicron": {},
		"sntrealtek": {},
		"sntasmedia": {},
		"usbjmicron": {},
		"usbcypress": {},
		"usbsunplus": {},
	}
)

// Validate applies defaults and validates all DriveConfig fields against strict
// whitelists. Error messages never include secret values.
func (c *DriveConfig) Validate() error {
	if c == nil {
		return fmt.Errorf("%w: config is nil", ErrInvalidConfig)
	}

	if c.MapperName == "" {
		c.MapperName = DefaultMapperName
	}

	if c.LUKSUUID == "" {
		return fmt.Errorf("%w: luks_uuid is required", ErrInvalidConfig)
	}
	if !luksUUIDRegexp.MatchString(c.LUKSUUID) {
		return fmt.Errorf("%w: luks_uuid format is invalid", ErrInvalidConfig)
	}

	if len(c.LUKSPassphrase) == 0 {
		return fmt.Errorf("%w: luks_passphrase is required", ErrInvalidConfig)
	}

	if len(c.HelperToken) == 0 {
		return fmt.Errorf("%w: helper_token is required", ErrInvalidConfig)
	}

	if !mapperNameRegexp.MatchString(c.MapperName) {
		return fmt.Errorf("%w: mapper_name format is invalid", ErrInvalidConfig)
	}

	if _, ok := allowedSmartDeviceTypes[c.SmartDeviceType]; !ok {
		return fmt.Errorf("%w: smart_device_type is not allowed", ErrInvalidConfig)
	}

	if err := validateSentinelRelPath(c.SentinelRelPath); err != nil {
		return err
	}

	return nil
}

func validateSentinelRelPath(rel string) error {
	if rel == "" {
		return nil
	}
	if strings.IndexByte(rel, 0) >= 0 {
		return fmt.Errorf("%w: sentinel_rel_path must not contain NUL byte", ErrInvalidConfig)
	}
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: sentinel_rel_path must be relative", ErrInvalidConfig)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: sentinel_rel_path must not contain '.' or '..' segments", ErrInvalidConfig)
		}
	}
	cleaned := path.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return fmt.Errorf("%w: sentinel_rel_path escapes mount root", ErrInvalidConfig)
	}
	return nil
}
