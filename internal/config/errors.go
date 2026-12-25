package config

import "errors"

// Sentinel errors returned by configuration loading, decryption, and validation.
var (
	ErrConflictingConfigSource = errors.New("conflicting_config_source")
	ErrMissingConfigSource     = errors.New("missing_config_source")
	ErrConfigNotFound          = errors.New("config_not_found")
	ErrAmbiguousConfigGlob     = errors.New("ambiguous_config_glob")
	ErrConfigNotRegularFile    = errors.New("config_not_regular_file")
	ErrSOPSDecryptFailed       = errors.New("sops_decrypt_failed")
	ErrInvalidConfig           = errors.New("invalid_config")
)
