package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pd "github.com/ericlagergren/phantun-detect"
)

func ethIPv4Frame(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags uint8, win uint16, opts, payload []byte) []byte {
	tcp := pd.BuildTCPSegment(src, dst, srcPort, dstPort, seq, ack, flags, win, opts, payload)
	ipLen := 20 + len(tcp)
	frame := make([]byte, 14+ipLen)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = 64
	ip[9] = 6
	s4, d4 := src.As4(), dst.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:12], pd.IPv4Checksum(ip[:20]))
	copy(ip[20:], tcp)
	return frame
}

func TestCLIRules(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"rules", "-format", "suricata", "-sid", "1500001", "-port", "4567"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("rules exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "sid:1500001;") || !strings.Contains(out.String(), "-> any 4567") {
		t.Fatalf("unexpected rules output:\n%s", out.String())
	}
}

func TestCLIPCAPPipeAndFile(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	c := netip.MustParseAddr("198.51.100.1")
	s := netip.MustParseAddr("203.0.113.1")
	linuxOpts := []byte{0x02, 0x04, 0x05, 0xb4, 0x04, 0x02, 0x01, 0x03, 0x03, 0x07, 0x00, 0x00}

	pkts := []pd.CapturedPacket{
		// Stock Phantun flow.
		{Timestamp: t0, Data: ethIPv4Frame(c, s, 40000, 4567, 0, 0, pd.FlagSYN, 65535, pd.PhantunSynOptions[:], nil)},
		{Timestamp: t0.Add(time.Millisecond), Data: ethIPv4Frame(s, c, 4567, 40000, 0, 1, pd.FlagSYN|pd.FlagACK, 65535, pd.PhantunSynOptions[:], nil)},
		{Timestamp: t0.Add(2 * time.Millisecond), Data: ethIPv4Frame(c, s, 40000, 4567, 1, 1, pd.FlagACK, 65535, nil, nil)},
		// Normal TCP flow.
		{Timestamp: t0.Add(3 * time.Millisecond), Data: ethIPv4Frame(c, s, 40001, 443, 99999, 0, pd.FlagSYN, 64240, linuxOpts, nil)},
		{Timestamp: t0.Add(4 * time.Millisecond), Data: ethIPv4Frame(s, c, 443, 40001, 88888, 100000, pd.FlagSYN|pd.FlagACK, 65160, linuxOpts, nil)},
		{Timestamp: t0.Add(5 * time.Millisecond), Data: ethIPv4Frame(c, s, 40001, 443, 100000, 88889, pd.FlagPSH|pd.FlagACK, 512, nil, []byte("hello"))},
	}

	var pcapBuf bytes.Buffer
	if err := pd.WritePCAP(&pcapBuf, pd.LinkTypeEthernet, pkts); err != nil {
		t.Fatalf("WritePCAP: %v", err)
	}
	pcapPath := filepath.Join(t.TempDir(), "test.pcap")
	if err := os.WriteFile(pcapPath, pcapBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// Text output from file with -exit-code should return 2 and report only Phantun flow.
	var out, errBuf bytes.Buffer
	code := run([]string{"pcap", "-exit-code", pcapPath}, nil, &out, &errBuf)
	if code != 2 {
		t.Fatalf("pcap -exit-code = %d, want 2 (stderr: %s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "DEFINITIVE") || !strings.Contains(out.String(), "4567") || strings.Contains(out.String(), ":443") {
		t.Fatalf("unexpected text pcap output:\n%s", out.String())
	}

	// JSON output via stdin ("-") with -all-flows.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"pcap", "-json", "-all-flows", "-"}, bytes.NewReader(pcapBuf.Bytes()), &out, &errBuf)
	if code != 0 {
		t.Fatalf("pcap -json - exited %d: %s", code, errBuf.String())
	}
	var report struct {
		TotalPackets int  `json:"total_packets"`
		TCPPackets   int  `json:"tcp_packets"`
		Detected     bool `json:"detected"`
		Alerts       []struct {
			Confidence string   `json:"confidence"`
			Signals    []string `json:"signals"`
		} `json:"alerts"`
		Flows []struct {
			Confidence string `json:"confidence"`
		} `json:"flows"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("json unmarshal: %v\nraw:\n%s", err, out.String())
	}
	if !report.Detected || report.TotalPackets != 6 || report.TCPPackets != 6 || len(report.Flows) != 2 || len(report.Alerts) != 1 {
		t.Fatalf("unexpected JSON report: %+v", report)
	}
	if report.Alerts[0].Confidence != "definitive" {
		t.Fatalf("alert confidence = %q, want definitive", report.Alerts[0].Confidence)
	}
}
