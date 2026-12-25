package config

import "errors"

// Sentinel errors returned by configuration loading and validation.
var (
	ErrInvalidConfig = errors.New("invalid_config")
	ErrConfigClosed  = errors.New("config_closed")
)
