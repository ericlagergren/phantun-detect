package phantundetect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"
)

func writeClassicPCAPVariant(t *testing.T, bo binary.ByteOrder, magic uint32, linkType uint32, nano bool, pkts []CapturedPacket) []byte {
	t.Helper()
	var buf bytes.Buffer
	var gh [24]byte
	binary.LittleEndian.PutUint32(gh[0:4], magic)
	bo.PutUint16(gh[4:6], 2)
	bo.PutUint16(gh[6:8], 4)
	bo.PutUint32(gh[16:20], 65535)
	bo.PutUint32(gh[20:24], linkType)
	buf.Write(gh[:])

	for _, p := range pkts {
		var ph [16]byte
		bo.PutUint32(ph[0:4], uint32(p.Timestamp.Unix()))
		sub := uint32(p.Timestamp.Nanosecond())
		if !nano {
			sub /= 1000
		}
		bo.PutUint32(ph[4:8], sub)
		bo.PutUint32(ph[8:12], uint32(len(p.Data)))
		bo.PutUint32(ph[12:16], uint32(len(p.Data)))
		buf.Write(ph[:])
		buf.Write(p.Data)
	}
	return buf.Bytes()
}

func buildPCAPNGFixture(bo binary.ByteOrder, linkType uint32, tsResol byte, pktData []byte, ts uint64) []byte {
	var out bytes.Buffer

	// Section Header Block (28 bytes).
	shb := make([]byte, 28)
	binary.LittleEndian.PutUint32(shb[0:4], pcapngBlockSHB)
	bo.PutUint32(shb[4:8], 28)
	bo.PutUint32(shb[8:12], pcapngBOM)
	bo.PutUint16(shb[12:14], 1)
	bo.PutUint16(shb[14:16], 0)
	bo.PutUint64(shb[16:24], ^uint64(0))
	bo.PutUint32(shb[24:28], 28)
	out.Write(shb)

	// Interface Description Block with if_tsresol (option 9) + end (option 0).
	idb := make([]byte, 32)
	bo.PutUint32(idb[0:4], pcapngBlockIDB)
	bo.PutUint32(idb[4:8], 32)
	bo.PutUint16(idb[8:10], uint16(linkType))
	bo.PutUint32(idb[12:16], 65535)
	bo.PutUint16(idb[16:18], 9)
	bo.PutUint16(idb[18:20], 1)
	idb[20] = tsResol
	// bytes 21..23 padding, 24..27 opt_endofopt (0,0)
	bo.PutUint32(idb[28:32], 32)
	out.Write(idb)

	// Unknown block type to verify clean skipping (16 bytes).
	unk := make([]byte, 16)
	bo.PutUint32(unk[0:4], 0x00000005) // Statistics/other
	bo.PutUint32(unk[4:8], 16)
	bo.PutUint32(unk[12:16], 16)
	out.Write(unk)

	// Enhanced Packet Block.
	padded := (len(pktData) + 3) &^ 3
	epbLen := 32 + padded
	epb := make([]byte, epbLen)
	bo.PutUint32(epb[0:4], pcapngBlockEPB)
	bo.PutUint32(epb[4:8], uint32(epbLen))
	bo.PutUint32(epb[8:12], 0) // interface_id 0
	bo.PutUint32(epb[12:16], uint32(ts>>32))
	bo.PutUint32(epb[16:20], uint32(ts))
	bo.PutUint32(epb[20:24], uint32(len(pktData)))
	bo.PutUint32(epb[24:28], uint32(len(pktData)))
	copy(epb[28:28+len(pktData)], pktData)
	bo.PutUint32(epb[epbLen-4:epbLen], uint32(epbLen))
	out.Write(epb)

	// Simple Packet Block (no timestamp, origLen = len(pktData)).
	spbLen := 16 + padded
	spb := make([]byte, spbLen)
	bo.PutUint32(spb[0:4], pcapngBlockSPB)
	bo.PutUint32(spb[4:8], uint32(spbLen))
	bo.PutUint32(spb[8:12], uint32(len(pktData)))
	copy(spb[12:12+len(pktData)], pktData)
	bo.PutUint32(spb[spbLen-4:spbLen], uint32(spbLen))
	out.Write(spb)

	return out.Bytes()
}

func TestPacketReaderClassicPCAPVariants(t *testing.T) {
	src := netip.MustParseAddr("198.51.100.1")
	dst := netip.MustParseAddr("203.0.113.1")
	frame := wrapEthernet(buildTestIPv4Packet(src, dst, 64, true, 41234, 4567, 0, 0, FlagSYN, 65535, PhantunSynOptions[:], nil), etherTypeIPv4)
	ts := time.Unix(1700000000, 123456789)
	input := []CapturedPacket{{Timestamp: ts, LinkType: LinkTypeEthernet, Data: frame}}

	variants := []struct {
		name  string
		bo    binary.ByteOrder
		magic uint32
		nano  bool
	}{
		{"LE micro", binary.LittleEndian, pcapMagicLEMicro, false},
		{"BE micro", binary.BigEndian, pcapMagicBEMicro, false},
		{"LE nano", binary.LittleEndian, pcapMagicLENano, true},
		{"BE nano", binary.BigEndian, pcapMagicBENano, true},
	}

	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			raw := writeClassicPCAPVariant(t, v.bo, v.magic, LinkTypeEthernet, v.nano, input)
			pr, err := NewPacketReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("NewPacketReader: %v", err)
			}
			cp, err := pr.Next()
			if err != nil {
				t.Fatalf("Next: %v", err)
			}
			wantNsec := 123456789
			if !v.nano {
				wantNsec = 123456000
			}
			if cp.Timestamp.Unix() != 1700000000 || cp.Timestamp.Nanosecond() != wantNsec {
				t.Fatalf("timestamp = %v, want sec=1700000000 nsec=%d", cp.Timestamp, wantNsec)
			}
			pkt, err := ParsePacket(cp.LinkType, cp.Data)
			if err != nil {
				t.Fatalf("ParsePacket: %v", err)
			}
			det := NewDetector(DetectorConfig{MinConfidence: ConfidenceHigh})
			if a := det.Observe(pkt, cp.Timestamp); a == nil || a.Confidence != ConfidenceDefinitive {
				t.Fatalf("expected definitive alert, got %+v", a)
			}
			if _, err := pr.Next(); !errors.Is(err, io.EOF) {
				t.Fatalf("expected EOF, got %v", err)
			}
		})
	}
}

func TestPacketReaderWritePCAPAndPCAPNG(t *testing.T) {
	src := netip.MustParseAddr("198.51.100.5")
	dst := netip.MustParseAddr("203.0.113.5")
	frame := wrapEthernet(buildTestIPv4Packet(src, dst, 64, true, 40001, 4567, 0, 0, FlagSYN, 65535, PhantunSynOptions[:], nil), etherTypeIPv4)

	// Round-trip WritePCAP.
	var buf bytes.Buffer
	ts := time.Unix(1700000123, 456000)
	if err := WritePCAP(&buf, LinkTypeEthernet, []CapturedPacket{{Timestamp: ts, Data: frame}}); err != nil {
		t.Fatalf("WritePCAP: %v", err)
	}
	pr, err := NewPacketReader(&buf)
	if err != nil {
		t.Fatalf("NewPacketReader after WritePCAP: %v", err)
	}
	cp, err := pr.Next()
	if err != nil || !bytes.Equal(cp.Data, frame) || !cp.Timestamp.Equal(ts) {
		t.Fatalf("WritePCAP round-trip mismatch: ts=%v err=%v", cp.Timestamp, err)
	}

	// PCAPNG LE (nanosecond if_tsresol=9) and BE (microsecond if_tsresol=6).
	for _, tc := range []struct {
		name  string
		bo    binary.ByteOrder
		resol byte
		ts    uint64
		wantS int64
		wantN int
	}{
		{"NG LE ns", binary.LittleEndian, 9, 1700000000_987654321, 1700000000, 987654321},
		{"NG BE us", binary.BigEndian, 6, 1700000000_123456, 1700000000, 123456000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildPCAPNGFixture(tc.bo, LinkTypeEthernet, tc.resol, frame, tc.ts)
			pr, err := NewPacketReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("NewPacketReader: %v", err)
			}
			// First packet: EPB.
			epb, err := pr.Next()
			if err != nil {
				t.Fatalf("EPB Next: %v", err)
			}
			if epb.Timestamp.Unix() != tc.wantS || epb.Timestamp.Nanosecond() != tc.wantN {
				t.Fatalf("EPB timestamp = %v, want %d.%09d", epb.Timestamp, tc.wantS, tc.wantN)
			}
			pkt, err := ParsePacket(epb.LinkType, epb.Data)
			if err != nil {
				t.Fatalf("ParsePacket: %v", err)
			}
			det := NewDetector(DetectorConfig{MinConfidence: ConfidenceHigh})
			if a := det.Observe(pkt, epb.Timestamp); a == nil || a.Confidence != ConfidenceDefinitive {
				t.Fatalf("expected definitive alert from PCAPNG EPB, got %+v", a)
			}
			// Second packet: SPB.
			spb, err := pr.Next()
			if err != nil || !bytes.Equal(spb.Data, frame) {
				t.Fatalf("SPB mismatch: len=%d err=%v", len(spb.Data), err)
			}
			if _, err := pr.Next(); !errors.Is(err, io.EOF) {
				t.Fatalf("expected EOF, got %v", err)
			}
		})
	}
}
