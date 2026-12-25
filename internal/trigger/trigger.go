package trigger

import "context"

// Trigger is an optional extension point for external hardware or event
// triggers (e.g., physical front-panel backup buttons) that invoke backup
// workflows. Disabled by default so luks-mountd remains hardware-agnostic.
type Trigger interface {
	Name() string
	Run(ctx context.Context) error
}
