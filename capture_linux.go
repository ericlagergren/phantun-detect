//go:build linux

package phantundetect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
	"unsafe"
)

const (
	solPacket           = 263
	packetAddMembership = 1
	packetMRPromisc     = 1
	packetOutgoing      = 4

	arphrdEther    = 1
	arphrdPPP      = 512
	arphrdLoopback = 772
	arphrdNone     = 65534
)

type packetMreq struct {
	ifindex int32
	typ     uint16
	alen    uint16
	address [8]byte
}

func htons(v uint16) uint16 {
	return (v<<8)&0xff00 | v>>8
}

// LiveCapture captures raw packets from a Linux AF_PACKET socket until ctx is
// canceled or fn returns a non-nil error.
func LiveCapture(ctx context.Context, cfg CaptureConfig, fn func(CapturedPacket) error) error {
	if cfg.SnapLen <= 0 {
		cfg.SnapLen = 65536
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = 250 * time.Millisecond
	}

	proto := htons(syscall.ETH_P_ALL)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(proto))
	if err != nil {
		return fmt.Errorf("open AF_PACKET socket: %w", err)
	}
	defer syscall.Close(fd)

	if cfg.Interface != "" && cfg.Interface != "any" {
		iface, err := net.InterfaceByName(cfg.Interface)
		if err != nil {
			return fmt.Errorf("lookup interface %q: %w", cfg.Interface, err)
		}
		sll := &syscall.SockaddrLinklayer{
			Protocol: proto,
			Ifindex:  iface.Index,
		}
		if err := syscall.Bind(fd, sll); err != nil {
			return fmt.Errorf("bind AF_PACKET to %q: %w", cfg.Interface, err)
		}
		if cfg.Promiscuous {
			mreq := packetMreq{
				ifindex: int32(iface.Index),
				typ:     packetMRPromisc,
			}
			_, _, errno := syscall.Syscall6(
				syscall.SYS_SETSOCKOPT,
				uintptr(fd),
				solPacket,
				packetAddMembership,
				uintptr(unsafe.Pointer(&mreq)),
				unsafe.Sizeof(mreq),
				0,
			)
			if errno != 0 {
				return fmt.Errorf("enable promiscuous mode on %q: %w", cfg.Interface, errno)
			}
		}
	}

	tv := syscall.NsecToTimeval(cfg.ReadTimeout.Nanoseconds())
	if tv.Sec == 0 && tv.Usec == 0 {
		tv.Usec = 1000
	}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("set SO_RCVTIMEO: %w", err)
	}

	buf := make([]byte, cfg.SnapLen)
	for {
		if err := ctx.Err(); err != nil {
			return nil
		}
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("recvfrom AF_PACKET: %w", err)
		}
		if n <= 0 {
			continue
		}

		sll, ok := from.(*syscall.SockaddrLinklayer)
		if !ok {
			continue
		}
		// Avoid duplicate frames on loopback.
		if sll.Hatype == arphrdLoopback && sll.Pkttype == packetOutgoing {
			continue
		}

		var linkType uint32
		switch sll.Hatype {
		case arphrdEther, arphrdLoopback:
			linkType = LinkTypeEthernet
		case arphrdNone, arphrdPPP:
			linkType = LinkTypeRaw
		default:
			continue
		}

		data := make([]byte, n)
		copy(data, buf[:n])
		pkt := CapturedPacket{
			Timestamp: time.Now(),
			LinkType:  linkType,
			OrigLen:   uint32(n),
			Data:      data,
		}
		if err := fn(pkt); err != nil {
			return err
		}
	}
}
