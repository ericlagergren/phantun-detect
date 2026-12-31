//go:build !linux

package phantundetect

import (
	"context"
	"errors"
)

// ErrProbeUnsupported is returned on non-Linux platforms where raw-socket probing is unsupported.
var ErrProbeUnsupported = errors.New("active probing requires Linux raw TCP sockets")

// Probe is only implemented on Linux.
func Probe(_ context.Context, _ string, _ ProbeOptions) (ProbeResult, error) {
	return ProbeResult{}, ErrProbeUnsupported
}
