package phantundetect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func buildTestIPv4Packet(src, dst netip.Addr, ttl uint8, df bool, srcPort, dstPort uint16, seq, ack uint32, flags uint8, win uint16, opts, payload []byte) []byte {
	tcpSeg := BuildTCPSegment(src, dst, srcPort, dstPort, seq, ack, flags, win, opts, payload)
	ipLen := 20 + len(tcpSeg)
	buf := make([]byte, ipLen)
	buf[0] = 0x45
	binary.BigEndian.PutUint16(buf[2:4], uint16(ipLen))
	if df {
		binary.BigEndian.PutUint16(buf[6:8], 0x4000)
	}
	buf[8] = ttl
	buf[9] = 6
	s4 := src.As4()
	d4 := dst.As4()
	copy(buf[12:16], s4[:])
	copy(buf[16:20], d4[:])
	binary.BigEndian.PutUint16(buf[10:12], IPv4Checksum(buf[:20]))
	copy(buf[20:], tcpSeg)
	return buf
}

func buildTestIPv6Packet(src, dst netip.Addr, hopLimit uint8, extHeaders [][]byte, nextHdr uint8, srcPort, dstPort uint16, seq, ack uint32, flags uint8, win uint16, opts, payload []byte) []byte {
	tcpSeg := BuildTCPSegment(src, dst, srcPort, dstPort, seq, ack, flags, win, opts, payload)
	var body []byte
	for _, eh := range extHeaders {
		body = append(body, eh...)
	}
	body = append(body, tcpSeg...)
	buf := make([]byte, 40+len(body))
	buf[0] = 0x60
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(body)))
	buf[6] = nextHdr
	buf[7] = hopLimit
	s16 := src.As16()
	d16 := dst.As16()
	copy(buf[8:24], s16[:])
	copy(buf[24:40], d16[:])
	copy(buf[40:], body)
	return buf
}

func wrapEthernet(ip []byte, ethType uint16, vlans ...uint16) []byte {
	hdrLen := 14 + 4*len(vlans)
	frame := make([]byte, hdrLen+len(ip))
	copy(frame[0:6], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(frame[6:12], []byte{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb})
	off := 12
	for _, v := range vlans {
		binary.BigEndian.PutUint16(frame[off:off+2], v)
		binary.BigEndian.PutUint16(frame[off+2:off+4], 0x0064) // VLAN ID 100
		off += 4
	}
	binary.BigEndian.PutUint16(frame[off:off+2], ethType)
	copy(frame[hdrLen:], ip)
	return frame
}

func TestParsePacketLinkTypesAndIP(t *testing.T) {
	v4Src := netip.MustParseAddr("198.51.100.1")
	v4Dst := netip.MustParseAddr("203.0.113.2")
	payload := []byte("hello-phantun")
	ip4 := buildTestIPv4Packet(v4Src, v4Dst, 63, true, 40000, 4567, 0, 0, FlagSYN, 65535, PhantunSynOptions[:], payload)

	// Pad IPv4 Ethernet frame beyond IPv4 totalLen to verify padding trim.
	eth4 := append(wrapEthernet(ip4, etherTypeIPv4), 0, 0, 0, 0, 0, 0)
	pkt, err := ParsePacket(LinkTypeEthernet, eth4)
	if err != nil {
		t.Fatalf("ethernet IPv4: %v", err)
	}
	if pkt.IPVersion != 4 || pkt.SrcIP != v4Src || pkt.DstIP != v4Dst || pkt.TTL != 63 || !pkt.DF {
		t.Fatalf("unexpected IPv4 header: %+v", pkt)
	}
	if pkt.SrcPort != 40000 || pkt.DstPort != 4567 || pkt.Seq != 0 || pkt.Flags != FlagSYN || pkt.Window != 65535 || pkt.DataOffset != 24 {
		t.Fatalf("unexpected TCP header: %+v", pkt)
	}
	if !bytes.Equal(pkt.Options, PhantunSynOptions[:]) {
		t.Fatalf("options mismatch: %x", pkt.Options)
	}
	if !bytes.Equal(pkt.Payload, payload) {
		t.Fatalf("payload mismatch (padding not trimmed?): %q", pkt.Payload)
	}

	// Double-tagged QinQ VLAN Ethernet frame (802.1ad + 802.1Q).
	ethVLAN := wrapEthernet(ip4, etherTypeIPv4, etherTypeQinQ, etherType8021)
	if pkt, err := ParsePacket(LinkTypeEthernet, ethVLAN); err != nil {
		t.Fatalf("VLAN ethernet: %v", err)
	} else if pkt.DstPort != 4567 {
		t.Fatalf("VLAN dst port = %d, want 4567", pkt.DstPort)
	}

	// Linux SLL (16 bytes, proto at 14:16).
	sll := make([]byte, 16+len(ip4))
	binary.BigEndian.PutUint16(sll[14:16], etherTypeIPv4)
	copy(sll[16:], ip4)
	if pkt, err := ParsePacket(LinkTypeLinuxSLL, sll); err != nil || pkt.DstPort != 4567 {
		t.Fatalf("LinuxSLL: pkt=%+v err=%v", pkt, err)
	}

	// Linux SLL2 (20 bytes, proto at 0:2).
	sll2 := make([]byte, 20+len(ip4))
	binary.BigEndian.PutUint16(sll2[0:2], etherTypeIPv4)
	copy(sll2[20:], ip4)
	if pkt, err := ParsePacket(LinkTypeLinuxSLL2, sll2); err != nil || pkt.DstPort != 4567 {
		t.Fatalf("LinuxSLL2: pkt=%+v err=%v", pkt, err)
	}

	// Raw IP.
	if pkt, err := ParsePacket(LinkTypeRaw, ip4); err != nil || pkt.DstPort != 4567 {
		t.Fatalf("Raw: pkt=%+v err=%v", pkt, err)
	}

	// Null / Loopback (LE & BE).
	nullLE := make([]byte, 4+len(ip4))
	binary.LittleEndian.PutUint32(nullLE[0:4], afInet)
	copy(nullLE[4:], ip4)
	if pkt, err := ParsePacket(LinkTypeNull, nullLE); err != nil || pkt.DstPort != 4567 {
		t.Fatalf("Null LE: pkt=%+v err=%v", pkt, err)
	}
	loopBE := make([]byte, 4+len(ip4))
	binary.BigEndian.PutUint32(loopBE[0:4], afInet)
	copy(loopBE[4:], ip4)
	if pkt, err := ParsePacket(LinkTypeLoop, loopBE); err != nil || pkt.DstPort != 4567 {
		t.Fatalf("Loop BE: pkt=%+v err=%v", pkt, err)
	}

	// IPv6 with Hop-by-Hop + Destination Options + atomic Fragment header before TCP.
	v6Src := netip.MustParseAddr("2001:db8::1")
	v6Dst := netip.MustParseAddr("2001:db8::2")
	hbh := []byte{ipProtoDstOpts, 0, 0, 0, 0, 0, 0, 0}
	dstOpts := []byte{ipProtoFragment, 0, 0, 0, 0, 0, 0, 0}
	fragHdr := []byte{ipProtoTCP, 0, 0, 0, 0x12, 0x34, 0x56, 0x78} // frag offset 0
	ip6 := buildTestIPv6Packet(v6Src, v6Dst, 64, [][]byte{hbh, dstOpts, fragHdr}, ipProtoHopByHop, 50000, 4567, 0, 0, FlagSYN, 65535, PhantunSynOptions[:], nil)
	ip6Padded := append(append([]byte{}, ip6...), 0xde, 0xad)
	pkt6, err := ParsePacket(LinkTypeEthernet, wrapEthernet(ip6Padded, etherTypeIPv6))
	if err != nil {
		t.Fatalf("IPv6 ext headers: %v", err)
	}
	if pkt6.IPVersion != 6 || pkt6.SrcIP != v6Src || pkt6.DstIP != v6Dst || pkt6.TTL != 64 || pkt6.DF {
		t.Fatalf("unexpected IPv6 header: %+v", pkt6)
	}
	if len(pkt6.Payload) != 0 {
		t.Fatalf("expected IPv6 padding trimmed, got %d bytes", len(pkt6.Payload))
	}

	// Non-zero IPv6 fragment offset must be rejected.
	nonFirstFrag := []byte{ipProtoTCP, 0, 0x00, 0x08, 0, 0, 0, 1}
	ip6Frag := buildTestIPv6Packet(v6Src, v6Dst, 64, [][]byte{nonFirstFrag}, ipProtoFragment, 50000, 4567, 0, 0, FlagACK, 65535, nil, payload)
	if _, err := ParseIP(ip6Frag); !errors.Is(err, ErrFragmented) {
		t.Fatalf("IPv6 non-first fragment err = %v, want ErrFragmented", err)
	}
}

func TestParsePacketMalformedNoPanic(t *testing.T) {
	cases := []struct {
		name     string
		linkType uint32
		data     []byte
		wantErr  error
	}{
		{"empty raw", LinkTypeRaw, nil, ErrTruncated},
		{"short eth", LinkTypeEthernet, make([]byte, 13), ErrTruncated},
		{"5 vlan tags", LinkTypeEthernet, wrapEthernet(make([]byte, 40), etherTypeIPv4, etherType8021, etherType8021, etherType8021, etherType8021, etherType8021), ErrNotIP},
		{"truncated vlan", LinkTypeEthernet, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x00, 0x00}, ErrTruncated},
		{"arp eth", LinkTypeEthernet, wrapEthernet(make([]byte, 28), 0x0806), ErrNotIP},
		{"short sll", LinkTypeLinuxSLL, make([]byte, 15), ErrTruncated},
		{"short sll2", LinkTypeLinuxSLL2, make([]byte, 19), ErrTruncated},
		{"short null", LinkTypeNull, make([]byte, 3), ErrTruncated},
		{"unknown link", 999, make([]byte, 40), ErrUnsupportedLinkType},
		{"ipv4 too short", LinkTypeRaw, []byte{0x45, 0, 0, 20}, ErrTruncated},
		{"ipv4 bad ihl", LinkTypeRaw, []byte{0x43, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}, ErrTruncated},
		{"ipv4 udp", LinkTypeRaw, []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}, ErrNotTCP},
		{"ipv4 frag", LinkTypeRaw, []byte{0x45, 0, 0, 40, 0, 0, 0x00, 0x01, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}, ErrFragmented},
		{"ipv6 too short", LinkTypeRaw, []byte{0x60, 0, 0, 0}, ErrTruncated},
		{"ipv6 bad ext loop", LinkTypeRaw, append([]byte{0x60, 0, 0, 0, 0, 4, ipProtoHopByHop, 64}, make([]byte, 36)...), ErrTruncated},
		{"tcp bad data offset < 20", LinkTypeRaw, func() []byte {
			b := make([]byte, 40)
			b[0] = 0x45
			binary.BigEndian.PutUint16(b[2:4], 40)
			b[9] = 6
			b[32] = 0x40 // 16 bytes
			return b
		}(), ErrTruncated},
		{"tcp bad data offset > len", LinkTypeRaw, func() []byte {
			b := make([]byte, 40)
			b[0] = 0x45
			binary.BigEndian.PutUint16(b[2:4], 40)
			b[9] = 6
			b[32] = 0x60 // 24 bytes, only 20 present
			return b
		}(), ErrTruncated},
		{"unknown ip version", LinkTypeRaw, []byte{0x55, 0, 0, 0}, ErrNotIP},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParsePacket(tc.linkType, tc.data)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestChecksumsKnownVectors(t *testing.T) {
	// RFC 1071 / Wikipedia classic IPv4 header checksum vector -> 0xb861.
	hdr := []byte{
		0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00,
		0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01,
		0xc0, 0xa8, 0x00, 0xc7,
	}
	if got := IPv4Checksum(hdr); got != 0xb861 {
		t.Fatalf("IPv4Checksum = 0x%04x, want 0xb861", got)
	}
	// Computing again with checksum populated should yield the same value (bytes 10:12 ignored).
	hdr[10], hdr[11] = 0xb8, 0x61
	if got := IPv4Checksum(hdr); got != 0xb861 {
		t.Fatalf("IPv4Checksum (populated) = 0x%04x, want 0xb861", got)
	}

	// Verify IPv4 TCP checksum against known synthetic vector (odd payload length too).
	src4 := netip.MustParseAddr("192.0.2.1")
	dst4 := netip.MustParseAddr("198.51.100.2")
	seg4 := BuildTCPSegment(src4, dst4, 12345, 4567, 0, 0, FlagSYN, 65535, PhantunSynOptions[:], []byte("abc"))
	got4 := binary.BigEndian.Uint16(seg4[16:18])
	if want4 := TCPChecksum(src4, dst4, seg4); got4 != want4 || got4 == 0 {
		t.Fatalf("IPv4 TCP checksum = 0x%04x, recomputed = 0x%04x", got4, want4)
	}
	// Verify full pseudo-header + segment folds to 0x0000 when checksum is included.
	if sum := verifyTCPChecksum(src4, dst4, seg4); sum != 0 {
		t.Fatalf("IPv4 TCP checksum verification residual = 0x%04x, want 0", sum)
	}

	// Verify IPv6 TCP checksum.
	src6 := netip.MustParseAddr("2001:db8::10")
	dst6 := netip.MustParseAddr("2001:db8::20")
	seg6 := BuildTCPSegment(src6, dst6, 54321, 4567, 0, 0, FlagSYN, 65535, PhantunSynOptions[:], []byte("odd!1"))
	if sum := verifyTCPChecksum(src6, dst6, seg6); sum != 0 {
		t.Fatalf("IPv6 TCP checksum verification residual = 0x%04x, want 0", sum)
	}

	// Mismatched families return 0.
	if got := TCPChecksum(src4, dst6, seg4); got != 0 {
		t.Fatalf("mismatched family checksum = 0x%04x, want 0", got)
	}
}

func verifyTCPChecksum(src, dst netip.Addr, seg []byte) uint16 {
	var sum uint32
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		sum += uint32(binary.BigEndian.Uint16(s[0:2])) + uint32(binary.BigEndian.Uint16(s[2:4]))
		sum += uint32(binary.BigEndian.Uint16(d[0:2])) + uint32(binary.BigEndian.Uint16(d[2:4]))
		sum += uint32(ipProtoTCP) + uint32(len(seg))
	} else {
		s, d := src.As16(), dst.As16()
		for i := 0; i < 16; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(s[i:i+2])) + uint32(binary.BigEndian.Uint16(d[i:i+2]))
		}
		sum += uint32(len(seg)) + uint32(ipProtoTCP)
	}
	for i := 0; i+1 < len(seg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(seg[i : i+2]))
	}
	if len(seg)%2 == 1 {
		sum += uint32(seg[len(seg)-1]) << 8
	}
	return foldChecksum(sum)
}
