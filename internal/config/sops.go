package config

import (
	"context"
	"fmt"

	"github.com/getsops/sops/v3/decrypt"
	"go.yaml.in/yaml/v3"
)

// Decryptor decrypts a SOPS-encrypted config file and returns the plaintext bytes.
// Callers are responsible for clearing the returned slice after parsing.
type Decryptor interface {
	Decrypt(ctx context.Context, filePath string) ([]byte, error)
}

// SOPSSDKDecryptor decrypts SOPS-encrypted YAML files in-process using the
// official github.com/getsops/sops/v3/decrypt Go SDK. Errors are redacted to
// avoid exposing decrypted content or raw file fragments.
type SOPSSDKDecryptor struct{}

// Decrypt decrypts filePath as YAML via the SOPS Go SDK.
func (SOPSSDKDecryptor) Decrypt(ctx context.Context, filePath string) ([]byte, error) {
	if filePath == "" {
		return nil, fmt.Errorf("%w: empty file path", ErrSOPSDecryptFailed)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrSOPSDecryptFailed, ctxErr)
	}

	plaintext, err := decrypt.File(filePath, "yaml")
	if err != nil {
		clear(plaintext)
		return nil, fmt.Errorf("%w: failed to decrypt file", ErrSOPSDecryptFailed)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		clear(plaintext)
		return nil, fmt.Errorf("%w: %v", ErrSOPSDecryptFailed, ctxErr)
	}

	return plaintext, nil
}

// DriveConfig holds decrypted drive configuration. Sensitive fields are stored
// as mutable byte slices and must be cleared with ClearSecrets once no longer needed.
type DriveConfig struct {
	LUKSUUID        string `yaml:"luks_uuid"`
	MapperName      string `yaml:"mapper_name"`
	SmartDeviceType string `yaml:"smart_device_type"`
	SentinelRelPath string `yaml:"sentinel_rel_path"`
	LUKSPassphrase  []byte `yaml:"luks_passphrase"`
	HelperToken     []byte `yaml:"helper_token"`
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

// UnmarshalYAML decodes DriveConfig from a yaml.Node, copying sensitive fields
// directly into owned mutable []byte slices and rejecting duplicate keys or
// non-string scalar types.
func (c *DriveConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("%w: root document must be a mapping", ErrInvalidConfig)
	}

	seen := make(map[string]struct{}, len(value.Content)/2)
	for i := 0; i < len(value.Content); i += 2 {
		keyNode := value.Content[i]
		valNode := value.Content[i+1]

		if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
			c.ClearSecrets()
			return fmt.Errorf("%w: mapping key must be a string", ErrInvalidConfig)
		}

		key := keyNode.Value
		if _, dup := seen[key]; dup {
			c.ClearSecrets()
			return fmt.Errorf("%w: duplicate key %q", ErrInvalidConfig, key)
		}
		seen[key] = struct{}{}

		switch key {
		case "luks_uuid":
			s, err := decodeStringScalar(key, valNode)
			if err != nil {
				c.ClearSecrets()
				return err
			}
			c.LUKSUUID = s
		case "mapper_name":
			s, err := decodeStringScalar(key, valNode)
			if err != nil {
				c.ClearSecrets()
				return err
			}
			c.MapperName = s
		case "smart_device_type":
			s, err := decodeStringScalar(key, valNode)
			if err != nil {
				c.ClearSecrets()
				return err
			}
			c.SmartDeviceType = s
		case "sentinel_rel_path":
			s, err := decodeStringScalar(key, valNode)
			if err != nil {
				c.ClearSecrets()
				return err
			}
			c.SentinelRelPath = s
		case "luks_passphrase":
			b, err := decodeBytesScalar(key, valNode)
			if err != nil {
				c.ClearSecrets()
				return err
			}
			c.LUKSPassphrase = b
		case "helper_token":
			b, err := decodeBytesScalar(key, valNode)
			if err != nil {
				c.ClearSecrets()
				return err
			}
			c.HelperToken = b
		}
	}

	return nil
}

func decodeStringScalar(field string, node *yaml.Node) (string, error) {
	if node.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("%w: %s must be a string scalar", ErrInvalidConfig, field)
	}
	if node.Tag == "!!null" {
		return "", nil
	}
	if node.Tag != "!!str" {
		return "", fmt.Errorf("%w: %s must be a string scalar", ErrInvalidConfig, field)
	}
	return node.Value, nil
}

func decodeBytesScalar(field string, node *yaml.Node) ([]byte, error) {
	if node.Kind != yaml.ScalarNode {
		return nil, fmt.Errorf("%w: %s must be a string scalar", ErrInvalidConfig, field)
	}
	if node.Tag == "!!null" {
		return nil, nil
	}
	if node.Tag != "!!str" {
		return nil, fmt.Errorf("%w: %s must be a string scalar", ErrInvalidConfig, field)
	}
	if len(node.Value) == 0 {
		return nil, nil
	}
	buf := make([]byte, len(node.Value))
	copy(buf, node.Value)
	return buf, nil
}
