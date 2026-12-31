package phantundetect

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"
	"time"
)

func makeWGType1() []byte {
	b := make([]byte, 148)
	b[0] = 1
	return b
}

func makeWGType4(size int, tag byte) []byte {
	b := make([]byte, size)
	b[0] = 4
	for i := 16; i < size; i++ {
		b[i] = tag
	}
	return b
}

func TestMatchPacketStockPhantunIPv4AndIPv6(t *testing.T) {
	c4 := netip.MustParseAddr("198.51.100.10")
	s4 := netip.MustParseAddr("203.0.113.20")
	syn4 := Packet{
		IPVersion:  4,
		SrcIP:      c4,
		DstIP:      s4,
		TTL:        63,
		DF:         true,
		SrcPort:    45000,
		DstPort:    4567,
		Seq:        0,
		Ack:        0,
		DataOffset: 24,
		Flags:      FlagSYN,
		Window:     65535,
		Options:    PhantunSynOptions[:],
	}
	alert, ok := MatchPacket(syn4)
	if !ok {
		t.Fatal("expected IPv4 SYN to match MatchPacket")
	}
	if alert.Confidence != ConfidenceDefinitive || alert.Score != 100 || alert.Signals != SignalSynStaticFingerprint {
		t.Fatalf("unexpected alert: %+v", alert)
	}

	// JSON marshaling checks for Confidence and Signal.
	raw, err := json.Marshal(alert)
	if err != nil {
		t.Fatalf("json marshal: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"definitive"`)) || !bytes.Contains(raw, []byte(`"syn_static_fingerprint"`)) {
		t.Fatalf("unexpected alert JSON: %s", raw)
	}

	// IPv6 SYN|ACK.
	c6 := netip.MustParseAddr("2001:db8::10")
	s6 := netip.MustParseAddr("2001:db8::20")
	synAck6 := Packet{
		IPVersion:  6,
		SrcIP:      s6,
		DstIP:      c6,
		TTL:        64,
		SrcPort:    4567,
		DstPort:    45000,
		Seq:        0,
		Ack:        1,
		DataOffset: 24,
		Flags:      FlagSYN | FlagACK,
		Window:     65535,
		Options:    PhantunSynOptions[:],
	}
	det := NewDetector(DetectorConfig{MinConfidence: ConfidenceHigh})
	a6 := det.Observe(synAck6, time.Unix(1000, 0))
	if a6 == nil || a6.Confidence != ConfidenceDefinitive {
		t.Fatalf("expected definitive alert on IPv6 SYN|ACK, got %+v", a6)
	}
}

func TestDetectorModifiedForkRandomizedISN(t *testing.T) {
	c := netip.MustParseAddr("198.51.100.1")
	s := netip.MustParseAddr("203.0.113.2")
	t0 := time.Unix(2000, 0)
	det := NewDetector(DetectorConfig{MinConfidence: ConfidenceHigh})

	// Randomized ISN SYN with Phantun options (score = 55, below High).
	if a := det.Observe(Packet{
		IPVersion: 4, SrcIP: c, DstIP: s, TTL: 64, DF: true,
		SrcPort: 50001, DstPort: 4567, Seq: 0x12345678, Ack: 0,
		DataOffset: 24, Flags: FlagSYN, Window: 65535, Options: PhantunSynOptions[:],
	}, t0); a != nil {
		t.Fatalf("expected no High alert yet, got %+v", a)
	}

	// Server SYN|ACK with randomized ISN and Phantun options.
	det.Observe(Packet{
		IPVersion: 4, SrcIP: s, DstIP: c, TTL: 64, DF: true,
		SrcPort: 4567, DstPort: 50001, Seq: 0x87654321, Ack: 0x12345679,
		DataOffset: 24, Flags: FlagSYN | FlagACK, Window: 65535, Options: PhantunSynOptions[:],
	}, t0.Add(time.Millisecond))

	// Send 10 ACK-only data segments with WireGuard Type 1 first (55 + 30 = 85 High, then +20 no-PSH = 105 Definitive).
	seq := uint32(0x12345679)
	var alerts []*Alert
	for i := range 10 {
		var payload []byte
		if i == 0 {
			payload = makeWGType1()
		} else {
			payload = makeWGType4(96, byte(i))
		}
		if a := det.Observe(Packet{
			IPVersion: 4, SrcIP: c, DstIP: s, TTL: 64, DF: true,
			SrcPort: 50001, DstPort: 4567, Seq: seq, Ack: 0x87654322,
			DataOffset: 20, Flags: FlagACK, Window: 65535, Payload: payload,
		}, t0.Add(time.Duration(i+2)*time.Millisecond)); a != nil {
			alerts = append(alerts, a)
		}
		seq += uint32(len(payload))
	}
	if len(alerts) != 2 {
		t.Fatalf("expected 2 alerts (High then Definitive upgrade), got %d: %+v", len(alerts), alerts)
	}
	if alerts[0].Confidence != ConfidenceHigh || alerts[1].Confidence != ConfidenceDefinitive {
		t.Fatalf("unexpected alert progression: %s -> %s", alerts[0].Confidence, alerts[1].Confidence)
	}
	if alerts[1].Signals&SignalPhantunSynOptions == 0 || alerts[1].Signals&SignalWireGuardPayload == 0 || alerts[1].Signals&SignalConstantMaxWindow == 0 {
		t.Fatalf("missing expected signals on Definitive upgrade: %s", alerts[1].Signals)
	}
	flows := det.Flows()
	if len(flows) != 1 || flows[0].Signals&SignalNeverUsesPSH == 0 || flows[0].Score != 120 {
		t.Fatalf("expected final flow score=120 with never_uses_psh, got %+v", flows)
	}
}

func TestDetectorMidStreamCapture(t *testing.T) {
	c := netip.MustParseAddr("10.0.0.1")
	s := netip.MustParseAddr("10.0.0.2")
	t0 := time.Unix(3000, 0)
	det := NewDetector(DetectorConfig{MinConfidence: ConfidenceHigh})

	// No SYN seen. Send 100 x 1400B = 140,000 bytes (>128 KiB) ACK-only without peer advancing Ack.
	seq := uint32(5000)
	chunk := bytes.Repeat([]byte{0xaa}, 1400)
	var highAlert *Alert
	for i := range 100 {
		a := det.Observe(Packet{
			IPVersion: 4, SrcIP: c, DstIP: s, TTL: 63, DF: true,
			SrcPort: 40000, DstPort: 4567, Seq: seq, Ack: 1000,
			DataOffset: 20, Flags: FlagACK, Window: 65535, Payload: chunk,
		}, t0.Add(time.Duration(i)*time.Millisecond))
		if a != nil {
			highAlert = a
		}
		seq += uint32(len(chunk))
	}
	if highAlert == nil || highAlert.Confidence != ConfidenceHigh {
		t.Fatalf("expected High alert from mid-stream starvation+noPSH+maxWin, got %+v", highAlert)
	}

	// Trigger backwards ACK (underflow from out-of-order packet) -> upgrade to Definitive.
	det.Observe(Packet{
		IPVersion: 4, SrcIP: s, DstIP: c, TTL: 64, DF: true,
		SrcPort: 4567, DstPort: 40000, Seq: 1000, Ack: 9000,
		DataOffset: 20, Flags: FlagACK, Window: 65535,
	}, t0.Add(200*time.Millisecond))
	upgrade := det.Observe(Packet{
		IPVersion: 4, SrcIP: s, DstIP: c, TTL: 64, DF: true,
		SrcPort: 4567, DstPort: 40000, Seq: 1000, Ack: 7600, // moves backwards by 1400 bytes
		DataOffset: 20, Flags: FlagACK, Window: 65535,
	}, t0.Add(201*time.Millisecond))
	if upgrade == nil || upgrade.Confidence != ConfidenceDefinitive || upgrade.Signals&SignalBackwardsAck == 0 {
		t.Fatalf("expected Definitive upgrade with backwards_ack, got %+v", upgrade)
	}

	// Bare RST teardown with ack=0 and no FIN.
	det.Observe(Packet{
		IPVersion: 4, SrcIP: c, DstIP: s, TTL: 64, DF: true,
		SrcPort: 40000, DstPort: 4567, Seq: seq, Ack: 0,
		DataOffset: 20, Flags: FlagRST, Window: 65535,
	}, t0.Add(202*time.Millisecond))

	flows := det.Flows()
	if len(flows) != 1 || flows[0].Signals&SignalBareRstTeardown == 0 {
		t.Fatalf("expected bare_rst_teardown in flow report, got %+v", flows)
	}
}

func TestDetectorDuplicateSeqRaceVsRetransmission(t *testing.T) {
	c := netip.MustParseAddr("192.0.2.1")
	s := netip.MustParseAddr("192.0.2.2")
	t0 := time.Unix(4000, 0)

	// Legitimate retransmission: identical seq, len, and bytes -> MUST NOT trigger.
	detRetx := NewDetector(DetectorConfig{MinConfidence: ConfidenceLow})
	p1 := []byte("exact-same-payload-bytes")
	detRetx.Observe(Packet{
		IPVersion: 4, SrcIP: c, DstIP: s, SrcPort: 1234, DstPort: 443,
		Seq: 100, Ack: 1, DataOffset: 32, Flags: FlagACK | FlagPSH, Window: 64240, Payload: p1,
	}, t0)
	detRetx.Observe(Packet{
		IPVersion: 4, SrcIP: c, DstIP: s, SrcPort: 1234, DstPort: 443,
		Seq: 100, Ack: 1, DataOffset: 32, Flags: FlagACK | FlagPSH, Window: 64240, Payload: append([]byte(nil), p1...),
	}, t0.Add(10*time.Millisecond))
	if flows := detRetx.Flows(); flows[0].Signals&SignalDuplicateSeqDifferentPayload != 0 {
		t.Fatalf("legitimate retransmission falsely flagged: %s", flows[0].Signals)
	}

	// Multi-core race: same seq, different payload bytes -> MUST trigger.
	detRace := NewDetector(DetectorConfig{MinConfidence: ConfidenceLow})
	detRace.Observe(Packet{
		IPVersion: 4, SrcIP: c, DstIP: s, SrcPort: 1234, DstPort: 4567,
		Seq: 100, Ack: 1, DataOffset: 20, Flags: FlagACK, Window: 65535, Payload: []byte("packet-A-payload"),
	}, t0)
	detRace.Observe(Packet{
		IPVersion: 4, SrcIP: c, DstIP: s, SrcPort: 1234, DstPort: 4567,
		Seq: 100, Ack: 1, DataOffset: 20, Flags: FlagACK, Window: 65535, Payload: []byte("packet-B-payload"),
	}, t0.Add(time.Millisecond))
	if flows := detRace.Flows(); flows[0].Signals&SignalDuplicateSeqDifferentPayload == 0 {
		t.Fatalf("expected duplicate_seq_different_payload, got %s", flows[0].Signals)
	}
}

func TestDetectorNormalTCPNoFalsePositives(t *testing.T) {
	det := NewDetector(DetectorConfig{MinConfidence: ConfidenceLow})
	t0 := time.Unix(5000, 0)
	linuxOpts := []byte{0x02, 0x04, 0x05, 0xb4, 0x04, 0x02, 0x08, 0x0a, 0, 0, 0, 1, 0, 0, 0, 0, 0x01, 0x03, 0x03, 0x07}

	// 1. Bulk download with delayed ACKs (ACK every 2 segments) and FIN teardown.
	c1, s1 := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.10")
	det.Observe(Packet{IPVersion: 4, SrcIP: c1, DstIP: s1, TTL: 63, DF: true, SrcPort: 51000, DstPort: 443, Seq: 9001, DataOffset: 40, Flags: FlagSYN, Window: 64240, Options: linuxOpts}, t0)
	det.Observe(Packet{IPVersion: 4, SrcIP: s1, DstIP: c1, TTL: 56, DF: true, SrcPort: 443, DstPort: 51000, Seq: 50001, Ack: 9002, DataOffset: 40, Flags: FlagSYN | FlagACK, Window: 65160, Options: linuxOpts}, t0.Add(time.Millisecond))
	det.Observe(Packet{IPVersion: 4, SrcIP: c1, DstIP: s1, TTL: 63, DF: true, SrcPort: 51000, DstPort: 443, Seq: 9002, Ack: 50002, DataOffset: 32, Flags: FlagACK, Window: 502}, t0.Add(2*time.Millisecond))
	sSeq := uint32(50002)
	blk := bytes.Repeat([]byte{0x42}, 1448)
	for i := range 200 {
		fl := FlagACK
		if i == 199 {
			fl |= FlagPSH
		}
		det.Observe(Packet{IPVersion: 4, SrcIP: s1, DstIP: c1, TTL: 56, DF: true, SrcPort: 443, DstPort: 51000, Seq: sSeq, Ack: 9002, DataOffset: 32, Flags: fl, Window: 509, Payload: blk}, t0.Add(time.Duration(i+3)*time.Millisecond))
		sSeq += uint32(len(blk))
		if i%2 == 1 {
			det.Observe(Packet{IPVersion: 4, SrcIP: c1, DstIP: s1, TTL: 63, DF: true, SrcPort: 51000, DstPort: 443, Seq: 9002, Ack: sSeq, DataOffset: 32, Flags: FlagACK, Window: 1024}, t0.Add(time.Duration(i+3)*time.Millisecond))
		}
	}
	det.Observe(Packet{IPVersion: 4, SrcIP: s1, DstIP: c1, TTL: 56, DF: true, SrcPort: 443, DstPort: 51000, Seq: sSeq, Ack: 9002, DataOffset: 32, Flags: FlagFIN | FlagACK, Window: 509}, t0.Add(time.Second))

	// 2. Interactive SSH session with PSH|ACK.
	c2, s2 := netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("198.51.100.20")
	det.Observe(Packet{IPVersion: 4, SrcIP: c2, DstIP: s2, TTL: 128, DF: true, SrcPort: 52000, DstPort: 22, Seq: 11111, DataOffset: 40, Flags: FlagSYN, Window: 64240, Options: linuxOpts}, t0)
	det.Observe(Packet{IPVersion: 4, SrcIP: s2, DstIP: c2, TTL: 64, DF: true, SrcPort: 22, DstPort: 52000, Seq: 22222, Ack: 11112, DataOffset: 40, Flags: FlagSYN | FlagACK, Window: 29200, Options: linuxOpts}, t0.Add(time.Millisecond))
	for i := range 20 {
		det.Observe(Packet{IPVersion: 4, SrcIP: c2, DstIP: s2, TTL: 128, DF: true, SrcPort: 52000, DstPort: 22, Seq: uint32(11112 + i*36), Ack: uint32(22223 + i*36), DataOffset: 32, Flags: FlagPSH | FlagACK, Window: 512, Payload: make([]byte, 36)}, t0.Add(time.Duration(i+2)*time.Millisecond))
		det.Observe(Packet{IPVersion: 4, SrcIP: s2, DstIP: c2, TTL: 64, DF: true, SrcPort: 22, DstPort: 52000, Seq: uint32(22223 + i*36), Ack: uint32(11112 + (i+1)*36), DataOffset: 32, Flags: FlagPSH | FlagACK, Window: 500, Payload: make([]byte, 36)}, t0.Add(time.Duration(i+2)*time.Millisecond))
	}

	// 3. HTTPS TLS handshake + FIN teardown + normal retransmission.
	c3, s3 := netip.MustParseAddr("192.0.2.30"), netip.MustParseAddr("198.51.100.30")
	det.Observe(Packet{IPVersion: 4, SrcIP: c3, DstIP: s3, TTL: 64, DF: true, SrcPort: 53000, DstPort: 443, Seq: 33333, DataOffset: 40, Flags: FlagSYN, Window: 65535, Options: linuxOpts}, t0)
	det.Observe(Packet{IPVersion: 4, SrcIP: s3, DstIP: c3, TTL: 54, DF: true, SrcPort: 443, DstPort: 53000, Seq: 44444, Ack: 33334, DataOffset: 40, Flags: FlagSYN | FlagACK, Window: 65535, Options: linuxOpts}, t0.Add(time.Millisecond))
	clientHello := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00}
	det.Observe(Packet{IPVersion: 4, SrcIP: c3, DstIP: s3, TTL: 64, DF: true, SrcPort: 53000, DstPort: 443, Seq: 33334, Ack: 44445, DataOffset: 32, Flags: FlagPSH | FlagACK, Window: 2048, Payload: clientHello}, t0.Add(2*time.Millisecond))
	det.Observe(Packet{IPVersion: 4, SrcIP: c3, DstIP: s3, TTL: 64, DF: true, SrcPort: 53000, DstPort: 443, Seq: 33334, Ack: 44445, DataOffset: 32, Flags: FlagPSH | FlagACK, Window: 2048, Payload: clientHello}, t0.Add(50*time.Millisecond))
	det.Observe(Packet{IPVersion: 4, SrcIP: c3, DstIP: s3, TTL: 64, DF: true, SrcPort: 53000, DstPort: 443, Seq: 33344, Ack: 44445, DataOffset: 32, Flags: FlagFIN | FlagACK, Window: 2048}, t0.Add(60*time.Millisecond))

	for _, f := range det.Flows() {
		if f.Confidence >= ConfidenceLow {
			t.Errorf("false positive on normal flow %s: score=%d conf=%s signals=%s", f.Flow, f.Score, f.Confidence, f.Signals)
		}
	}
}

func TestDetectorEvictionAndExpire(t *testing.T) {
	det := NewDetector(DetectorConfig{
		MaxFlows:        2,
		FlowIdleTimeout: 10 * time.Second,
		MinConfidence:   ConfidenceHigh,
	})
	t0 := time.Unix(6000, 0)
	dst := netip.MustParseAddr("203.0.113.1")
	for i := range 3 {
		src := netip.MustParseAddr("198.51.100." + string(rune('1'+i)))
		det.Observe(Packet{IPVersion: 4, SrcIP: src, DstIP: dst, SrcPort: 10000, DstPort: 443, Seq: uint32(i + 1), DataOffset: 20, Flags: FlagSYN, Window: 64240}, t0.Add(time.Duration(i)*time.Second))
	}
	flows := det.Flows()
	if len(flows) != 2 {
		t.Fatalf("expected MaxFlows=2, got %d flows", len(flows))
	}
	// Oldest (198.51.100.1) should have been evicted.
	for _, f := range flows {
		if f.Flow.AddrA == netip.MustParseAddr("198.51.100.1") {
			t.Fatalf("expected oldest flow 198.51.100.1 to be evicted, still present: %+v", flows)
		}
	}

	if expired := det.Expire(t0.Add(12 * time.Second)); expired != 1 {
		t.Fatalf("expected 1 expired flow (at t+1s), got %d", expired)
	}
	if len(det.Flows()) != 1 {
		t.Fatalf("expected 1 remaining flow, got %d", len(det.Flows()))
	}
}
