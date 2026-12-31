//go:build !linux

package phantundetect

import (
	"context"
	"errors"
)

// ErrLiveCaptureUnsupported is returned on non-Linux platforms where AF_PACKET is unavailable.
var ErrLiveCaptureUnsupported = errors.New("live capture requires Linux AF_PACKET; use pcap subcommand on this platform")

// LiveCapture is only implemented on Linux.
func LiveCapture(_ context.Context, _ CaptureConfig, _ func(CapturedPacket) error) error {
	return ErrLiveCaptureUnsupported
}
