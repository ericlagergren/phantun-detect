package phantundetect

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"time"
)

const (
	pcapMagicLEMicro uint32 = 0xa1b2c3d4
	pcapMagicBEMicro uint32 = 0xd4c3b2a1
	pcapMagicLENano  uint32 = 0xa1b23c4d
	pcapMagicBENano  uint32 = 0x4d3cb2a1

	pcapngBlockSHB uint32 = 0x0a0d0d0a
	pcapngBlockIDB uint32 = 0x00000001
	pcapngBlockSPB uint32 = 0x00000003
	pcapngBlockEPB uint32 = 0x00000006
	pcapngBOM      uint32 = 0x1a2b3c4d

	maxCapturePacketLen = 16 << 20 // 16 MiB safety cap against corrupt headers.
)

// CapturedPacket is a raw link-layer packet read from a PCAP/PCAPNG stream
// or live capture interface.
type CapturedPacket struct {
	Timestamp time.Time
	LinkType  uint32
	OrigLen   uint32
	Data      []byte
}

type pcapngInterface struct {
	linkType uint32
	snapLen  uint32
	tsBase   uint8 // 10 or 2
	tsExp    uint8 // exponent for 10^-tsExp or 2^-tsExp
}

func (iface pcapngInterface) decodeTimestamp(ts uint64) time.Time {
	if iface.tsBase == 2 {
		shift := iface.tsExp
		if shift == 0 {
			return time.Unix(int64(ts), 0)
		}
		if shift >= 64 {
			return time.Unix(0, 0)
		}
		sec := ts >> shift
		mask := (uint64(1) << shift) - 1
		frac := ts & mask
		nsec := (frac * 1_000_000_000) >> shift
		return time.Unix(int64(sec), int64(nsec))
	}
	exp := iface.tsExp
	switch {
	case exp == 0:
		return time.Unix(int64(ts), 0)
	case exp <= 9:
		div := uint64(math.Pow10(int(exp)))
		mul := uint64(math.Pow10(int(9 - exp)))
		return time.Unix(int64(ts/div), int64((ts%div)*mul))
	default:
		div := uint64(math.Pow10(int(exp - 9)))
		nsecTotal := ts / div
		return time.Unix(int64(nsecTotal/1_000_000_000), int64(nsecTotal%1_000_000_000))
	}
}

// PacketReader streams packets from classic PCAP (LE/BE, μs/ns) or PCAPNG files.
type PacketReader struct {
	r io.Reader

	isNG     bool
	bo       binary.ByteOrder
	nano     bool
	linkType uint32

	ifaces []pcapngInterface
}

// NewPacketReader detects the capture format from the stream header and returns
// a streaming PacketReader.
func NewPacketReader(r io.Reader) (*PacketReader, error) {
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return nil, err
	}
	m := binary.LittleEndian.Uint32(magic[:])
	pr := &PacketReader{r: r}
	switch m {
	case pcapMagicLEMicro:
		pr.bo = binary.LittleEndian
	case pcapMagicBEMicro:
		pr.bo = binary.BigEndian
	case pcapMagicLENano:
		pr.bo = binary.LittleEndian
		pr.nano = true
	case pcapMagicBENano:
		pr.bo = binary.BigEndian
		pr.nano = true
	case pcapngBlockSHB:
		pr.isNG = true
		var shbRest [8]byte
		if _, err := io.ReadFull(r, shbRest[:]); err != nil {
			return nil, fmt.Errorf("read pcapng section header: %w", err)
		}
		bomLE := binary.LittleEndian.Uint32(shbRest[4:8])
		bomBE := binary.BigEndian.Uint32(shbRest[4:8])
		switch {
		case bomLE == pcapngBOM:
			pr.bo = binary.LittleEndian
		case bomBE == pcapngBOM:
			pr.bo = binary.BigEndian
		default:
			return nil, fmt.Errorf("invalid pcapng byte-order magic: %x", bomLE)
		}
		blockLen := pr.bo.Uint32(shbRest[0:4])
		if blockLen < 28 || blockLen%4 != 0 || blockLen > maxCapturePacketLen {
			return nil, fmt.Errorf("invalid pcapng section header length: %d", blockLen)
		}
		if err := discardExact(r, int64(blockLen-12)); err != nil {
			return nil, fmt.Errorf("skip pcapng section header: %w", err)
		}
		return pr, nil
	default:
		return nil, fmt.Errorf("unrecognized capture magic: 0x%08x", binary.BigEndian.Uint32(magic[:]))
	}

	var rest [20]byte
	if _, err := io.ReadFull(r, rest[:]); err != nil {
		return nil, fmt.Errorf("read pcap global header: %w", err)
	}
	pr.linkType = pr.bo.Uint32(rest[16:20])
	return pr, nil
}

// Next returns the next CapturedPacket from the stream, or io.EOF when complete.
func (pr *PacketReader) Next() (CapturedPacket, error) {
	if pr.isNG {
		return pr.nextNG()
	}
	return pr.nextPCAP()
}

func (pr *PacketReader) nextPCAP() (CapturedPacket, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(pr.r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return CapturedPacket{}, io.EOF
		}
		return CapturedPacket{}, err
	}
	tsSec := pr.bo.Uint32(hdr[0:4])
	tsSub := pr.bo.Uint32(hdr[4:8])
	inclLen := pr.bo.Uint32(hdr[8:12])
	origLen := pr.bo.Uint32(hdr[12:16])
	if inclLen > maxCapturePacketLen {
		return CapturedPacket{}, fmt.Errorf("pcap packet too large: %d bytes", inclLen)
	}
	data := make([]byte, inclLen)
	if _, err := io.ReadFull(pr.r, data); err != nil {
		return CapturedPacket{}, err
	}
	var nsec int64
	if pr.nano {
		nsec = int64(tsSub)
	} else {
		nsec = int64(tsSub) * 1000
	}
	return CapturedPacket{
		Timestamp: time.Unix(int64(tsSec), nsec),
		LinkType:  pr.linkType,
		OrigLen:   origLen,
		Data:      data,
	}, nil
}

func (pr *PacketReader) nextNG() (CapturedPacket, error) {
	for {
		var hdr [8]byte
		if _, err := io.ReadFull(pr.r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return CapturedPacket{}, io.EOF
			}
			return CapturedPacket{}, err
		}
		blockType := binary.LittleEndian.Uint32(hdr[0:4])
		if blockType == pcapngBlockSHB {
			var bomBuf [4]byte
			if _, err := io.ReadFull(pr.r, bomBuf[:]); err != nil {
				return CapturedPacket{}, err
			}
			switch {
			case binary.LittleEndian.Uint32(bomBuf[:]) == pcapngBOM:
				pr.bo = binary.LittleEndian
			case binary.BigEndian.Uint32(bomBuf[:]) == pcapngBOM:
				pr.bo = binary.BigEndian
			default:
				return CapturedPacket{}, fmt.Errorf("invalid pcapng byte-order magic in subsequent section")
			}
			blockLen := pr.bo.Uint32(hdr[4:8])
			if blockLen < 28 || blockLen%4 != 0 || blockLen > maxCapturePacketLen {
				return CapturedPacket{}, fmt.Errorf("invalid pcapng section header length: %d", blockLen)
			}
			if err := discardExact(pr.r, int64(blockLen-12)); err != nil {
				return CapturedPacket{}, err
			}
			pr.ifaces = nil
			continue
		}

		blockType = pr.bo.Uint32(hdr[0:4])
		blockLen := pr.bo.Uint32(hdr[4:8])
		if blockLen < 12 || blockLen%4 != 0 || blockLen > maxCapturePacketLen {
			return CapturedPacket{}, fmt.Errorf("invalid pcapng block length %d for type 0x%08x", blockLen, blockType)
		}
		bodyLen := int(blockLen) - 8 // Includes trailing 4-byte block total length.

		switch blockType {
		case pcapngBlockIDB:
			if bodyLen < 12 {
				return CapturedPacket{}, fmt.Errorf("truncated pcapng IDB: %d", blockLen)
			}
			body := make([]byte, bodyLen)
			if _, err := io.ReadFull(pr.r, body); err != nil {
				return CapturedPacket{}, err
			}
			iface := pcapngInterface{
				linkType: uint32(pr.bo.Uint16(body[0:2])),
				snapLen:  pr.bo.Uint32(body[4:8]),
				tsBase:   10,
				tsExp:    6,
			}
			opts := body[8 : len(body)-4]
			for len(opts) >= 4 {
				code := pr.bo.Uint16(opts[0:2])
				length := int(pr.bo.Uint16(opts[2:4]))
				opts = opts[4:]
				if code == 0 {
					break
				}
				padded := (length + 3) &^ 3
				if padded > len(opts) {
					break
				}
				if code == 9 && length == 1 {
					b := opts[0]
					if b&0x80 != 0 {
						iface.tsBase = 2
						iface.tsExp = b & 0x7f
					} else {
						iface.tsBase = 10
						iface.tsExp = b
					}
				}
				opts = opts[padded:]
			}
			pr.ifaces = append(pr.ifaces, iface)

		case pcapngBlockEPB:
			if bodyLen < 24 {
				return CapturedPacket{}, fmt.Errorf("truncated pcapng EPB: %d", blockLen)
			}
			body := make([]byte, bodyLen)
			if _, err := io.ReadFull(pr.r, body); err != nil {
				return CapturedPacket{}, err
			}
			ifaceID := pr.bo.Uint32(body[0:4])
			if int(ifaceID) >= len(pr.ifaces) {
				return CapturedPacket{}, fmt.Errorf("pcapng EPB references unknown interface %d", ifaceID)
			}
			iface := pr.ifaces[ifaceID]
			tsHigh := pr.bo.Uint32(body[4:8])
			tsLow := pr.bo.Uint32(body[8:12])
			capLen := pr.bo.Uint32(body[12:16])
			origLen := pr.bo.Uint32(body[16:20])
			if uint64(20)+uint64(capLen) > uint64(len(body)-4) {
				return CapturedPacket{}, fmt.Errorf("pcapng EPB captured length %d exceeds block size", capLen)
			}
			data := make([]byte, capLen)
			copy(data, body[20:20+capLen])
			ts64 := (uint64(tsHigh) << 32) | uint64(tsLow)
			return CapturedPacket{
				Timestamp: iface.decodeTimestamp(ts64),
				LinkType:  iface.linkType,
				OrigLen:   origLen,
				Data:      data,
			}, nil

		case pcapngBlockSPB:
			if bodyLen < 8 {
				return CapturedPacket{}, fmt.Errorf("truncated pcapng SPB: %d", blockLen)
			}
			body := make([]byte, bodyLen)
			if _, err := io.ReadFull(pr.r, body); err != nil {
				return CapturedPacket{}, err
			}
			if len(pr.ifaces) == 0 {
				return CapturedPacket{}, errors.New("pcapng SPB before any IDB")
			}
			iface := pr.ifaces[0]
			origLen := pr.bo.Uint32(body[0:4])
			capLen := origLen
			if iface.snapLen > 0 && capLen > iface.snapLen {
				capLen = iface.snapLen
			}
			avail := uint32(len(body) - 8)
			if capLen > avail {
				capLen = avail
			}
			data := make([]byte, capLen)
			copy(data, body[4:4+capLen])
			return CapturedPacket{
				LinkType: iface.linkType,
				OrigLen:  origLen,
				Data:     data,
			}, nil

		default:
			if err := discardExact(pr.r, int64(bodyLen)); err != nil {
				return CapturedPacket{}, err
			}
		}
	}
}

func discardExact(r io.Reader, n int64) error {
	if n <= 0 {
		return nil
	}
	copied, err := io.CopyN(io.Discard, r, n)
	if err != nil {
		return err
	}
	if copied != n {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// WritePCAP writes packets as a little-endian microsecond classic PCAP stream.
func WritePCAP(w io.Writer, linkType uint32, packets []CapturedPacket) error {
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], pcapMagicLEMicro)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2) // major version
	binary.LittleEndian.PutUint16(ghdr[6:8], 4) // minor version
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], linkType)
	if _, err := w.Write(ghdr[:]); err != nil {
		return err
	}

	var phdr [16]byte
	for _, p := range packets {
		var sec, usec uint32
		if !p.Timestamp.IsZero() {
			sec = uint32(p.Timestamp.Unix())
			usec = uint32(p.Timestamp.Nanosecond() / 1000)
		}
		origLen := p.OrigLen
		if origLen == 0 {
			origLen = uint32(len(p.Data))
		}
		binary.LittleEndian.PutUint32(phdr[0:4], sec)
		binary.LittleEndian.PutUint32(phdr[4:8], usec)
		binary.LittleEndian.PutUint32(phdr[8:12], uint32(len(p.Data)))
		binary.LittleEndian.PutUint32(phdr[12:16], origLen)
		if _, err := w.Write(phdr[:]); err != nil {
			return err
		}
		if _, err := w.Write(p.Data); err != nil {
			return err
		}
	}
	return nil
}
