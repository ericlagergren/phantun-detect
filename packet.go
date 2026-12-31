// Package phantundetect detects dndx/phantun fake-TCP obfuscated UDP tunnels
// via passive packet/flow analysis, PCAP/PCAPNG inspection, live Linux capture,
// active TCP probing, and IDS/firewall rule generation.
package phantundetect

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Link-layer header types matching libpcap/pcapng definitions.
const (
	LinkTypeNull      uint32 = 0
	LinkTypeEthernet  uint32 = 1
	LinkTypeRaw       uint32 = 101
	LinkTypeLoop      uint32 = 108
	LinkTypeLinuxSLL  uint32 = 113
	LinkTypeLinuxSLL2 uint32 = 276
)

// TCP header flag bits.
const (
	FlagFIN uint8 = 0x01
	FlagSYN uint8 = 0x02
	FlagRST uint8 = 0x04
	FlagPSH uint8 = 0x08
	FlagACK uint8 = 0x10
	FlagURG uint8 = 0x20
	FlagECE uint8 = 0x40
	FlagCWR uint8 = 0x80
)

const (
	etherTypeIPv4 = 0x0800
	etherTypeIPv6 = 0x86dd
	etherType8021 = 0x8100
	etherTypeQinQ = 0x88a8

	ipProtoHopByHop = 0
	ipProtoTCP      = 6
	ipProtoRouting  = 43
	ipProtoFragment = 44
	ipProtoDstOpts  = 60

	// Address family constants for LinkTypeNull / LinkTypeLoop.
	afInet        uint32 = 2
	afInet6Linux  uint32 = 10
	afInet6Open   uint32 = 24
	afInet6Free   uint32 = 28
	afInet6Darwin uint32 = 30
)

// PhantunSynOptions is the exact 4-byte TCP option list emitted by dndx/phantun
// on SYN and SYN|ACK segments: NOP (0x01), Window Scale (0x03), len (0x03), shift 14 (0x0e).
var PhantunSynOptions = [4]byte{0x01, 0x03, 0x03, 0x0e}

var (
	// ErrTruncated indicates the packet ended before a required header completed.
	ErrTruncated = errors.New("truncated packet")
	// ErrUnsupportedLinkType indicates an unknown pcap link-layer type.
	ErrUnsupportedLinkType = errors.New("unsupported link type")
	// ErrNotIP indicates the frame does not carry IPv4 or IPv6.
	ErrNotIP = errors.New("not an IP packet")
	// ErrNotTCP indicates the IP packet does not carry TCP.
	ErrNotTCP = errors.New("not a TCP packet")
	// ErrFragmented indicates a non-first IP fragment without a TCP header.
	ErrFragmented = errors.New("fragmented IP packet")
)

// Packet represents a decoded IPv4/IPv6 TCP segment.
// Options and Payload alias the input buffer passed to ParsePacket or ParseIP.
type Packet struct {
	IPVersion  uint8
	SrcIP      netip.Addr
	DstIP      netip.Addr
	TTL        uint8 // IPv4 TTL or IPv6 Hop Limit.
	DF         bool  // IPv4 Don't Fragment flag (always false for IPv6).
	SrcPort    uint16
	DstPort    uint16
	Seq        uint32
	Ack        uint32
	DataOffset uint8 // TCP header length in bytes.
	Flags      uint8
	Window     uint16
	Options    []byte
	Payload    []byte
}

// FormatFlags formats TCP flag bits in compact uppercase notation (e.g. "SYN|ACK").
func FormatFlags(flags uint8) string {
	if flags == 0 {
		return "NONE"
	}
	var parts []string
	if flags&FlagFIN != 0 {
		parts = append(parts, "FIN")
	}
	if flags&FlagSYN != 0 {
		parts = append(parts, "SYN")
	}
	if flags&FlagRST != 0 {
		parts = append(parts, "RST")
	}
	if flags&FlagPSH != 0 {
		parts = append(parts, "PSH")
	}
	if flags&FlagACK != 0 {
		parts = append(parts, "ACK")
	}
	if flags&FlagURG != 0 {
		parts = append(parts, "URG")
	}
	if flags&FlagECE != 0 {
		parts = append(parts, "ECE")
	}
	if flags&FlagCWR != 0 {
		parts = append(parts, "CWR")
	}
	return strings.Join(parts, "|")
}

// ParsePacket decodes a link-layer frame carrying an IPv4 or IPv6 TCP segment.
func ParsePacket(linkType uint32, raw []byte) (Packet, error) {
	switch linkType {
	case LinkTypeEthernet:
		if len(raw) < 14 {
			return Packet{}, ErrTruncated
		}
		ethType := binary.BigEndian.Uint16(raw[12:14])
		off := 14
		// Unwrap up to 4 stacked 802.1Q / 802.1ad VLAN tags.
		for range 4 {
			if ethType != etherType8021 && ethType != etherTypeQinQ {
				break
			}
			if off+4 > len(raw) {
				return Packet{}, ErrTruncated
			}
			ethType = binary.BigEndian.Uint16(raw[off+2 : off+4])
			off += 4
		}
		if ethType != etherTypeIPv4 && ethType != etherTypeIPv6 {
			return Packet{}, ErrNotIP
		}
		return ParseIP(raw[off:])

	case LinkTypeLinuxSLL:
		if len(raw) < 16 {
			return Packet{}, ErrTruncated
		}
		proto := binary.BigEndian.Uint16(raw[14:16])
		if proto != etherTypeIPv4 && proto != etherTypeIPv6 {
			return Packet{}, ErrNotIP
		}
		return ParseIP(raw[16:])

	case LinkTypeLinuxSLL2:
		if len(raw) < 20 {
			return Packet{}, ErrTruncated
		}
		proto := binary.BigEndian.Uint16(raw[0:2])
		if proto != etherTypeIPv4 && proto != etherTypeIPv6 {
			return Packet{}, ErrNotIP
		}
		return ParseIP(raw[20:])

	case LinkTypeRaw:
		return ParseIP(raw)

	case LinkTypeNull, LinkTypeLoop:
		if len(raw) < 4 {
			return Packet{}, ErrTruncated
		}
		fam := binary.LittleEndian.Uint32(raw[:4])
		if fam == 0 || fam > 0xffff {
			fam = binary.BigEndian.Uint32(raw[:4])
		}
		switch fam {
		case afInet, afInet6Linux, afInet6Open, afInet6Free, afInet6Darwin:
			return ParseIP(raw[4:])
		default:
			return Packet{}, ErrNotIP
		}

	default:
		return Packet{}, fmt.Errorf("%w: %d", ErrUnsupportedLinkType, linkType)
	}
}

// ParseIP decodes a raw IPv4 or IPv6 packet containing a TCP segment.
func ParseIP(raw []byte) (Packet, error) {
	if len(raw) < 1 {
		return Packet{}, ErrTruncated
	}
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < 20 {
			return Packet{}, ErrTruncated
		}
		ihl := int(raw[0]&0x0f) * 4
		if ihl < 20 || ihl > len(raw) {
			return Packet{}, ErrTruncated
		}
		totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
		if totalLen >= ihl && totalLen <= len(raw) {
			raw = raw[:totalLen]
		}
		frag := binary.BigEndian.Uint16(raw[6:8])
		if frag&0x1fff != 0 {
			return Packet{}, ErrFragmented
		}
		if raw[9] != ipProtoTCP {
			return Packet{}, ErrNotTCP
		}
		var src4, dst4 [4]byte
		copy(src4[:], raw[12:16])
		copy(dst4[:], raw[16:20])
		pkt := Packet{
			IPVersion: 4,
			SrcIP:     netip.AddrFrom4(src4),
			DstIP:     netip.AddrFrom4(dst4),
			TTL:       raw[8],
			DF:        frag&0x4000 != 0,
		}
		if err := parseTCP(&pkt, raw[ihl:]); err != nil {
			return Packet{}, err
		}
		return pkt, nil

	case 6:
		if len(raw) < 40 {
			return Packet{}, ErrTruncated
		}
		payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
		if payloadLen > 0 && 40+payloadLen <= len(raw) {
			raw = raw[:40+payloadLen]
		}
		next := raw[6]
		off := 40
		// Walk a bounded chain of standard IPv6 extension headers.
		for range 8 {
			if next == ipProtoTCP {
				break
			}
			switch next {
			case ipProtoHopByHop, ipProtoRouting, ipProtoDstOpts:
				if off+2 > len(raw) {
					return Packet{}, ErrTruncated
				}
				extLen := (int(raw[off+1]) + 1) * 8
				if off+extLen > len(raw) {
					return Packet{}, ErrTruncated
				}
				next = raw[off]
				off += extLen
			case ipProtoFragment:
				if off+8 > len(raw) {
					return Packet{}, ErrTruncated
				}
				if binary.BigEndian.Uint16(raw[off+2:off+4])&0xfff8 != 0 {
					return Packet{}, ErrFragmented
				}
				next = raw[off]
				off += 8
			default:
				return Packet{}, ErrNotTCP
			}
		}
		if next != ipProtoTCP {
			return Packet{}, ErrNotTCP
		}
		var src16, dst16 [16]byte
		copy(src16[:], raw[8:24])
		copy(dst16[:], raw[24:40])
		pkt := Packet{
			IPVersion: 6,
			SrcIP:     netip.AddrFrom16(src16),
			DstIP:     netip.AddrFrom16(dst16),
			TTL:       raw[7],
		}
		if err := parseTCP(&pkt, raw[off:]); err != nil {
			return Packet{}, err
		}
		return pkt, nil

	default:
		return Packet{}, ErrNotIP
	}
}

func parseTCP(pkt *Packet, tcp []byte) error {
	if len(tcp) < 20 {
		return ErrTruncated
	}
	dataOffset := int(tcp[12]>>4) * 4
	if dataOffset < 20 || dataOffset > len(tcp) {
		return ErrTruncated
	}
	pkt.SrcPort = binary.BigEndian.Uint16(tcp[0:2])
	pkt.DstPort = binary.BigEndian.Uint16(tcp[2:4])
	pkt.Seq = binary.BigEndian.Uint32(tcp[4:8])
	pkt.Ack = binary.BigEndian.Uint32(tcp[8:12])
	pkt.DataOffset = uint8(dataOffset)
	pkt.Flags = tcp[13]
	pkt.Window = binary.BigEndian.Uint16(tcp[14:16])
	if dataOffset > 20 {
		pkt.Options = tcp[20:dataOffset]
	} else {
		pkt.Options = nil
	}
	if dataOffset < len(tcp) {
		pkt.Payload = tcp[dataOffset:]
	} else {
		pkt.Payload = nil
	}
	return nil
}

// IPv4Checksum computes the RFC 1071 header checksum for an IPv4 header,
// ignoring the existing checksum field at bytes 10..11.
func IPv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	if len(hdr)%2 == 1 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	return foldChecksum(sum)
}

// TCPChecksum computes the RFC 793 / RFC 8200 TCP checksum over the IPv4 or IPv6
// pseudo-header and tcpSegment, ignoring the existing checksum field at bytes 16..17.
// Returns 0 if srcIP/dstIP are invalid or have mismatched address families.
func TCPChecksum(srcIP, dstIP netip.Addr, tcpSegment []byte) uint16 {
	if !srcIP.IsValid() || !dstIP.IsValid() || len(tcpSegment) < 20 {
		return 0
	}
	var sum uint32
	switch {
	case srcIP.Is4() && dstIP.Is4():
		s := srcIP.As4()
		d := dstIP.As4()
		sum += uint32(binary.BigEndian.Uint16(s[0:2]))
		sum += uint32(binary.BigEndian.Uint16(s[2:4]))
		sum += uint32(binary.BigEndian.Uint16(d[0:2]))
		sum += uint32(binary.BigEndian.Uint16(d[2:4]))
		sum += uint32(ipProtoTCP)
		sum += uint32(len(tcpSegment))
	case srcIP.Is6() && dstIP.Is6():
		s := srcIP.As16()
		d := dstIP.As16()
		for i := 0; i < 16; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(s[i : i+2]))
			sum += uint32(binary.BigEndian.Uint16(d[i : i+2]))
		}
		segLen := uint32(len(tcpSegment))
		sum += segLen >> 16
		sum += segLen & 0xffff
		sum += uint32(ipProtoTCP)
	default:
		return 0
	}

	for i := 0; i+1 < len(tcpSegment); i += 2 {
		if i == 16 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(tcpSegment[i : i+2]))
	}
	if len(tcpSegment)%2 == 1 {
		sum += uint32(tcpSegment[len(tcpSegment)-1]) << 8
	}
	return foldChecksum(sum)
}

func foldChecksum(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// BuildTCPSegment constructs a TCP header (with options padded to a 4-byte boundary)
// plus payload, populated with a valid TCP checksum for the given IPv4 or IPv6 endpoints.
func BuildTCPSegment(
	srcIP, dstIP netip.Addr,
	srcPort, dstPort uint16,
	seq, ack uint32,
	flags uint8,
	window uint16,
	options, payload []byte,
) []byte {
	optLen := (len(options) + 3) &^ 3
	hdrLen := 20 + optLen
	seg := make([]byte, hdrLen+len(payload))
	binary.BigEndian.PutUint16(seg[0:2], srcPort)
	binary.BigEndian.PutUint16(seg[2:4], dstPort)
	binary.BigEndian.PutUint32(seg[4:8], seq)
	binary.BigEndian.PutUint32(seg[8:12], ack)
	seg[12] = uint8((hdrLen / 4) << 4)
	seg[13] = flags
	binary.BigEndian.PutUint16(seg[14:16], window)
	copy(seg[20:], options)
	copy(seg[hdrLen:], payload)
	csum := TCPChecksum(srcIP, dstIP, seg)
	binary.BigEndian.PutUint16(seg[16:18], csum)
	return seg
}
