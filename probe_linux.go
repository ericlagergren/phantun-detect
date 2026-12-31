//go:build linux

package phantundetect

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// Probe actively tests whether addr hosts a dndx/phantun fake-TCP server by
// sending a non-zero-ISN control SYN and a seq=0 SYN with Phantun's static
// options over a raw TCP socket (requires CAP_NET_RAW or root on Linux).
func Probe(ctx context.Context, addr string, opts ProbeOptions) (ProbeResult, error) {
	opts = opts.withDefaults()
	res := ProbeResult{Target: addr}

	target, err := resolveTarget(ctx, addr)
	if err != nil {
		return res, err
	}
	res.Resolved = target.String()

	localIP, err := outboundIP(target, opts.Timeout)
	if err != nil {
		return res, err
	}
	res.LocalIP = localIP.String()

	srcPort1, srcPort2, controlSeq, err := randomProbeParams()
	if err != nil {
		return res, err
	}
	res.ControlSeq = controlSeq

	af := syscall.AF_INET
	if target.Addr().Is6() {
		af = syscall.AF_INET6
	}
	fd, err := syscall.Socket(af, syscall.SOCK_RAW, syscall.IPPROTO_TCP)
	if err != nil {
		return res, fmt.Errorf("open raw TCP socket: %w", err)
	}
	defer syscall.Close(fd)

	destSA := makeRawSockaddr(target.Addr())

	// Step 1: Control SYN with random non-zero ISN.
	ctrlSeg := BuildTCPSegment(
		localIP, target.Addr(),
		srcPort1, target.Port(),
		controlSeq, 0,
		FlagSYN, 65535,
		PhantunSynOptions[:], nil,
	)
	sentAt := time.Now()
	if err := syscall.Sendto(fd, ctrlSeg, 0, destSA); err != nil {
		return res, fmt.Errorf("send control SYN: %w", err)
	}
	res.ControlReply, err = recvProbeReply(ctx, fd, localIP, target, srcPort1, sentAt, opts.Timeout, nil)
	if err != nil {
		return res, err
	}

	// Step 2: Zero-ISN SYN with Phantun options.
	zeroSeg := BuildTCPSegment(
		localIP, target.Addr(),
		srcPort2, target.Port(),
		0, 0,
		FlagSYN, 65535,
		PhantunSynOptions[:], nil,
	)
	sentAt = time.Now()
	if err := syscall.Sendto(fd, zeroSeg, 0, destSA); err != nil {
		return res, fmt.Errorf("send zero-ISN SYN: %w", err)
	}
	res.ZeroReply, err = recvProbeReply(ctx, fd, localIP, target, srcPort2, sentAt, opts.Timeout, nil)
	if err != nil {
		return res, err
	}

	// Step 3 (optional): Send ACK + FIN|ACK if Step 2 returned Phantun SYN|ACK.
	if opts.FinProbe && replyIsStockPhantunSynAck(res.ZeroReply) {
		res.FinAttempted = true
		res.Notes = append(res.Notes, "FIN probe requires local kernel RST suppression (e.g. iptables/nftables dropping outbound RST to target port) so the OS does not abort the raw-socket handshake before the server responds.")
		ackSeg := BuildTCPSegment(
			localIP, target.Addr(),
			srcPort2, target.Port(),
			1, 1,
			FlagACK, 65535,
			nil, nil,
		)
		finSeg := BuildTCPSegment(
			localIP, target.Addr(),
			srcPort2, target.Port(),
			1, 1,
			FlagFIN|FlagACK, 65535,
			nil, nil,
		)
		if err := syscall.Sendto(fd, ackSeg, 0, destSA); err != nil {
			return res, fmt.Errorf("send handshake ACK: %w", err)
		}
		sentAt = time.Now()
		if err := syscall.Sendto(fd, finSeg, 0, destSA); err != nil {
			return res, fmt.Errorf("send FIN|ACK: %w", err)
		}
		res.FinReply, err = recvProbeReply(ctx, fd, localIP, target, srcPort2, sentAt, opts.Timeout, func(p Packet) bool {
			return p.Flags&(FlagFIN|FlagRST|FlagACK) != 0
		})
		if err != nil {
			return res, err
		}
	}

	res.Verdict, res.Evidence = classifyProbe(res.ControlSeq, res.ControlReply, res.ZeroReply, res.FinReply, res.FinAttempted)
	return res, nil
}

func resolveTarget(ctx context.Context, addr string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("parse target %q: %w", addr, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, fmt.Errorf("invalid port %q", portStr)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("no IP addresses found for %q", host)
	}
	return netip.AddrPortFrom(ips[0].Unmap(), uint16(port)), nil
}

func outboundIP(target netip.AddrPort, timeout time.Duration) (netip.Addr, error) {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("udp", target.String())
	if err != nil {
		return netip.Addr{}, fmt.Errorf("determine outbound IP to %s: %w", target, err)
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, fmt.Errorf("unexpected local address type %T", conn.LocalAddr())
	}
	ip := ua.AddrPort().Addr().Unmap()
	if target.Addr().Is4() && !ip.Is4() {
		return netip.Addr{}, fmt.Errorf("outbound IP %s does not match IPv4 target %s", ip, target)
	}
	if target.Addr().Is6() && !ip.Is6() {
		return netip.Addr{}, fmt.Errorf("outbound IP %s does not match IPv6 target %s", ip, target)
	}
	return ip, nil
}

func randomProbeParams() (srcPort1, srcPort2 uint16, controlSeq uint32, err error) {
	var b [8]byte
	if _, err = rand.Read(b[:]); err != nil {
		return 0, 0, 0, fmt.Errorf("generate random probe parameters: %w", err)
	}
	const basePort = 49152
	const portSpan = 65535 - basePort + 1
	srcPort1 = uint16(basePort + (int(binary.BigEndian.Uint16(b[0:2])) % portSpan))
	srcPort2 = uint16(basePort + (int(binary.BigEndian.Uint16(b[2:4])) % portSpan))
	if srcPort2 == srcPort1 {
		srcPort2 = uint16(basePort + ((int(srcPort1-basePort) + 1) % portSpan))
	}
	controlSeq = binary.BigEndian.Uint32(b[4:8])
	if controlSeq == 0 {
		controlSeq = 1
	}
	return srcPort1, srcPort2, controlSeq, nil
}

func makeRawSockaddr(ip netip.Addr) syscall.Sockaddr {
	if ip.Is6() {
		return &syscall.SockaddrInet6{Addr: ip.As16()}
	}
	return &syscall.SockaddrInet4{Addr: ip.As4()}
}

func recvProbeReply(
	ctx context.Context,
	fd int,
	localIP netip.Addr,
	target netip.AddrPort,
	localPort uint16,
	sentAt time.Time,
	timeout time.Duration,
	match func(Packet) bool,
) (*ProbeReply, error) {
	deadline := sentAt.Add(timeout)
	buf := make([]byte, 4096)

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, nil
		}
		if rem > 250*time.Millisecond {
			rem = 250 * time.Millisecond
		}
		tv := syscall.NsecToTimeval(rem.Nanoseconds())
		if tv.Sec == 0 && tv.Usec == 0 {
			tv.Usec = 1000
		}
		if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
			return nil, fmt.Errorf("set SO_RCVTIMEO: %w", err)
		}

		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return nil, fmt.Errorf("recvfrom raw TCP socket: %w", err)
		}
		if n <= 0 {
			continue
		}

		var pkt Packet
		if target.Addr().Is4() {
			// On Linux AF_INET SOCK_RAW IPPROTO_TCP, recvfrom includes the IPv4 header.
			pkt, err = ParseIP(buf[:n])
			if err != nil {
				continue
			}
		} else {
			// On Linux AF_INET6 SOCK_RAW IPPROTO_TCP, recvfrom returns the TCP segment only.
			sa6, ok := from.(*syscall.SockaddrInet6)
			if !ok {
				continue
			}
			pkt = Packet{
				IPVersion: 6,
				SrcIP:     netip.AddrFrom16(sa6.Addr).Unmap(),
				DstIP:     localIP,
			}
			if err = parseTCP(&pkt, buf[:n]); err != nil {
				continue
			}
		}

		if pkt.SrcIP != target.Addr() || pkt.SrcPort != target.Port() || pkt.DstPort != localPort {
			continue
		}
		if match != nil && !match(pkt) {
			continue
		}
		return replyFromPacket(pkt, time.Since(sentAt)), nil
	}
}
