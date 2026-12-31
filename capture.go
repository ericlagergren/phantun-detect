package phantundetect

import "time"

// CaptureConfig configures live packet capture on Linux AF_PACKET sockets.
type CaptureConfig struct {
	Interface   string        // Interface name (e.g. "eth0"), or "" / "any" for all interfaces.
	Promiscuous bool          // Enable promiscuous mode when bound to a specific interface.
	SnapLen     int           // Receive buffer size in bytes (defaults to 65536 if <= 0).
	ReadTimeout time.Duration // Socket SO_RCVTIMEO poll interval (defaults to 250ms if <= 0).
}
