package phantundetect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Signal is a bitmask of Phantun detection indicators.
type Signal uint32

const (
	// SignalSynStaticFingerprint matches stock Phantun SYN (ack=0) or SYN|ACK (ack=1)
	// with seq=0, window=65535, data_offset=24, and options=[01 03 03 0e].
	SignalSynStaticFingerprint Signal = 1 << iota
	// SignalZeroISN matches raw TCP sequence number 0 on a SYN or SYN|ACK.
	SignalZeroISN
	// SignalPhantunSynOptions matches SYN or SYN|ACK with window=65535, data_offset=24,
	// and exact 4-byte options [01 03 03 0e] (catches randomized-ISN forks).
	SignalPhantunSynOptions
	// SignalHandshakeExactAck matches the 3rd handshake ACK with seq=1, ack=1,
	// window=65535, data_offset=20 following a zero-ISN handshake.
	SignalHandshakeExactAck
	// SignalConstantMaxWindow matches flows with >= 8 packets where every packet has
	// window=65535 and every non-SYN packet has data_offset=20.
	SignalConstantMaxWindow
	// SignalNeverUsesPSH matches flows with >= 10 data-carrying segments and zero PSH flags.
	SignalNeverUsesPSH
	// SignalAckStarvation matches a direction sending >= AckStarvationBytes across
	// >= 16 data segments without the peer advancing Ack past the burst start.
	SignalAckStarvation
	// SignalBackwardsAck matches a non-SYN, non-RST ACK moving backwards in a direction
	// after the handshake (caused by unsigned underflow in Phantun's Socket::recv).
	SignalBackwardsAck
	// SignalDuplicateSeqDifferentPayload matches a direction reusing a sequence number
	// within the last 16 data segments with a different length or FNV-1a payload hash.
	SignalDuplicateSeqDifferentPayload
	// SignalBareRstTeardown matches an established flow seeing a bare RST with ack=0
	// and never having seen a FIN.
	SignalBareRstTeardown
	// SignalWireGuardPayload matches raw WireGuard framing at TCP payload byte 0.
	SignalWireGuardPayload
	// SignalLocalForwardedTTL matches TTL/HopLimit == 63 (with DF on IPv4), corroborating only.
	SignalLocalForwardedTTL
)

var allSignals = []struct {
	sig  Signal
	name string
}{
	{SignalSynStaticFingerprint, "syn_static_fingerprint"},
	{SignalZeroISN, "zero_isn"},
	{SignalPhantunSynOptions, "phantun_syn_options"},
	{SignalHandshakeExactAck, "handshake_exact_ack"},
	{SignalConstantMaxWindow, "constant_max_window"},
	{SignalNeverUsesPSH, "never_uses_psh"},
	{SignalAckStarvation, "ack_starvation"},
	{SignalBackwardsAck, "backwards_ack"},
	{SignalDuplicateSeqDifferentPayload, "duplicate_seq_different_payload"},
	{SignalBareRstTeardown, "bare_rst_teardown"},
	{SignalWireGuardPayload, "wireguard_payload"},
	{SignalLocalForwardedTTL, "local_forwarded_ttl"},
}

// String returns the snake_case name(s) of the set signals joined by "|",
// or "none" if zero.
func (s Signal) String() string {
	if s == 0 {
		return "none"
	}
	var names []string
	for _, entry := range allSignals {
		if s&entry.sig != 0 {
			names = append(names, entry.name)
		}
	}
	if len(names) == 0 {
		return fmt.Sprintf("signal(0x%x)", uint32(s))
	}
	return strings.Join(names, "|")
}

// Signals decomposes the bitmask into individual set Signal flags in canonical order.
func (s Signal) Signals() []Signal {
	var out []Signal
	for _, entry := range allSignals {
		if s&entry.sig != 0 {
			out = append(out, entry.sig)
		}
	}
	return out
}

// MarshalJSON encodes the bitmask as a JSON array of signal names.
func (s Signal) MarshalJSON() ([]byte, error) {
	names := make([]string, 0, len(allSignals))
	for _, entry := range allSignals {
		if s&entry.sig != 0 {
			names = append(names, entry.name)
		}
	}
	return json.Marshal(names)
}

// Confidence classifies a flow's Phantun detection score.
type Confidence int

const (
	ConfidenceNone       Confidence = iota // score < 40
	ConfidenceLow                          // score 40-69
	ConfidenceHigh                         // score 70-99
	ConfidenceDefinitive                   // score >= 100
)

func confidenceFromScore(score int) Confidence {
	switch {
	case score >= 100:
		return ConfidenceDefinitive
	case score >= 70:
		return ConfidenceHigh
	case score >= 40:
		return ConfidenceLow
	default:
		return ConfidenceNone
	}
}

// String returns the lowercase confidence name.
func (c Confidence) String() string {
	switch c {
	case ConfidenceNone:
		return "none"
	case ConfidenceLow:
		return "low"
	case ConfidenceHigh:
		return "high"
	case ConfidenceDefinitive:
		return "definitive"
	default:
		return fmt.Sprintf("confidence(%d)", int(c))
	}
}

// ParseConfidence parses a lowercase/case-insensitive confidence name.
func ParseConfidence(s string) (Confidence, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "none":
		return ConfidenceNone, nil
	case "low":
		return ConfidenceLow, nil
	case "high":
		return ConfidenceHigh, nil
	case "definitive":
		return ConfidenceDefinitive, nil
	default:
		return ConfidenceNone, fmt.Errorf("invalid confidence %q (want none, low, high, or definitive)", s)
	}
}

// MarshalJSON encodes Confidence as a lowercase JSON string.
func (c Confidence) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.String())
}

// UnmarshalJSON decodes Confidence from a lowercase/case-insensitive JSON string.
func (c *Confidence) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := ParseConfidence(s)
	if err != nil {
		return err
	}
	*c = parsed
	return nil
}

// FlowKey canonically identifies a bidirectional TCP flow regardless of direction.
type FlowKey struct {
	AddrA netip.Addr `json:"addr_a"`
	PortA uint16     `json:"port_a"`
	AddrB netip.Addr `json:"addr_b"`
	PortB uint16     `json:"port_b"`
}

// NewFlowKey returns a canonical FlowKey and indicates whether the input direction
// matches A->B (true) or B->A (false).
func NewFlowKey(srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16) (FlowKey, bool) {
	cmp := srcIP.Compare(dstIP)
	if cmp < 0 || (cmp == 0 && srcPort <= dstPort) {
		return FlowKey{
			AddrA: srcIP,
			PortA: srcPort,
			AddrB: dstIP,
			PortB: dstPort,
		}, true
	}
	return FlowKey{
		AddrA: dstIP,
		PortA: dstPort,
		AddrB: srcIP,
		PortB: srcPort,
	}, false
}

// String formats the flow key as "<addrA:portA> <-> <addrB:portB>".
func (k FlowKey) String() string {
	return fmt.Sprintf("%s <-> %s", netip.AddrPortFrom(k.AddrA, k.PortA), netip.AddrPortFrom(k.AddrB, k.PortB))
}

// MarshalJSON encodes FlowKey as its canonical string representation.
func (k FlowKey) MarshalJSON() ([]byte, error) {
	return json.Marshal(k.String())
}

// PacketSummary captures lightweight metadata from the packet that triggered an alert.
type PacketSummary struct {
	SrcIP      netip.Addr `json:"src_ip"`
	DstIP      netip.Addr `json:"dst_ip"`
	SrcPort    uint16     `json:"src_port"`
	DstPort    uint16     `json:"dst_port"`
	Seq        uint32     `json:"seq"`
	Ack        uint32     `json:"ack"`
	Flags      string     `json:"flags"`
	Window     uint16     `json:"window"`
	DataOffset uint8      `json:"data_offset"`
	TTL        uint8      `json:"ttl"`
	PayloadLen int        `json:"payload_len"`
}

func summarizePacket(pkt Packet) PacketSummary {
	return PacketSummary{
		SrcIP:      pkt.SrcIP,
		DstIP:      pkt.DstIP,
		SrcPort:    pkt.SrcPort,
		DstPort:    pkt.DstPort,
		Seq:        pkt.Seq,
		Ack:        pkt.Ack,
		Flags:      FormatFlags(pkt.Flags),
		Window:     pkt.Window,
		DataOffset: pkt.DataOffset,
		TTL:        pkt.TTL,
		PayloadLen: len(pkt.Payload),
	}
}

// Alert is emitted when a packet or flow first reaches MinConfidence or upgrades
// to a higher Confidence tier.
type Alert struct {
	Flow       FlowKey       `json:"flow"`
	Score      int           `json:"score"`
	Confidence Confidence    `json:"confidence"`
	Signals    Signal        `json:"signals"`
	Timestamp  time.Time     `json:"timestamp"`
	Packet     PacketSummary `json:"packet"`
}

// FlowReport summarizes the accumulated detection state for a tracked flow.
type FlowReport struct {
	Flow       FlowKey    `json:"flow"`
	Packets    uint64     `json:"packets"`
	Bytes      uint64     `json:"bytes"`
	Score      int        `json:"score"`
	Confidence Confidence `json:"confidence"`
	Signals    Signal     `json:"signals"`
	FirstSeen  time.Time  `json:"first_seen"`
	LastSeen   time.Time  `json:"last_seen"`
}

// DetectorConfig configures the stateful Detector.
type DetectorConfig struct {
	MaxFlows           int           // Defaults to 65536 if <= 0.
	FlowIdleTimeout    time.Duration // Defaults to 5m if <= 0.
	MinConfidence      Confidence    // Defaults to ConfidenceHigh if == 0.
	AckStarvationBytes uint64        // Defaults to 128 KiB if == 0.
}

func (c DetectorConfig) withDefaults() DetectorConfig {
	if c.MaxFlows <= 0 {
		c.MaxFlows = 65536
	}
	if c.FlowIdleTimeout <= 0 {
		c.FlowIdleTimeout = 5 * time.Minute
	}
	if c.MinConfidence == ConfidenceNone {
		c.MinConfidence = ConfidenceHigh
	}
	if c.AckStarvationBytes == 0 {
		c.AckStarvationBytes = 128 * 1024
	}
	return c
}

// MatchPacket performs a stateless single-packet check for stock Phantun's
// static SYN / SYN|ACK wire fingerprint.
func MatchPacket(pkt Packet) (Alert, bool) {
	if !isPhantunSynStaticFingerprint(pkt) {
		return Alert{}, false
	}
	fk, _ := NewFlowKey(pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort)
	return Alert{
		Flow:       fk,
		Score:      100,
		Confidence: ConfidenceDefinitive,
		Signals:    SignalSynStaticFingerprint,
		Packet:     summarizePacket(pkt),
	}, true
}

func isPhantunSynOptions(pkt Packet) bool {
	return pkt.Flags&FlagSYN != 0 &&
		pkt.Window == 65535 &&
		pkt.DataOffset == 24 &&
		len(pkt.Options) == len(PhantunSynOptions) &&
		bytes.Equal(pkt.Options, PhantunSynOptions[:])
}

func isPhantunSynStaticFingerprint(pkt Packet) bool {
	if !isPhantunSynOptions(pkt) || pkt.Seq != 0 {
		return false
	}
	isSyn := pkt.Flags&(FlagSYN|FlagACK) == FlagSYN && pkt.Ack == 0
	isSynAck := pkt.Flags&(FlagSYN|FlagACK) == (FlagSYN|FlagACK) && pkt.Ack == 1
	return isSyn || isSynAck
}

func fnv1a64(b []byte) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for _, c := range b {
		h ^= uint64(c)
		h *= prime64
	}
	return h
}

type recentSeg struct {
	seq    uint32
	length int
	hash   uint64
	valid  bool
}

type dirState struct {
	seenZeroISNSyn bool

	hasAck bool
	maxAck uint32

	burstActive   bool
	burstStartSeq uint32
	burstBytes    uint64
	burstPackets  int

	ring    [16]recentSeg
	ringIdx int
}

type flowState struct {
	key        FlowKey
	firstSeen  time.Time
	lastSeen   time.Time
	packets    uint64
	bytes      uint64
	dataPkts   uint64
	pshPkts    uint64
	seenFIN    bool
	allMaxWin  bool
	allNoOpts  bool
	wgType4Cnt int

	dirs [2]dirState

	signals           Signal
	score             int
	alertedConfidence Confidence
}

// Detector tracks bidirectional TCP flows and emits alerts when Phantun
// indicators accumulate past the configured confidence threshold.
// All methods are safe for concurrent use.
type Detector struct {
	mu    sync.Mutex
	cfg   DetectorConfig
	flows map[FlowKey]*flowState
}

// NewDetector creates a Detector initialized with cfg (applying defaults for zero values).
func NewDetector(cfg DetectorConfig) *Detector {
	return &Detector{
		cfg:   cfg.withDefaults(),
		flows: make(map[FlowKey]*flowState),
	}
}

// Observe ingests a single decoded TCP packet observed at timestamp ts.
// It returns a non-nil *Alert when the flow first reaches MinConfidence or
// whenever its Confidence tier upgrades.
func (d *Detector) Observe(pkt Packet, ts time.Time) *Alert {
	if !pkt.SrcIP.IsValid() || !pkt.DstIP.IsValid() {
		return nil
	}
	if ts.IsZero() {
		ts = time.Now()
	}

	fk, forward := NewFlowKey(pkt.SrcIP, pkt.SrcPort, pkt.DstIP, pkt.DstPort)
	dirIdx := 0
	if !forward {
		dirIdx = 1
	}
	revIdx := 1 - dirIdx

	d.mu.Lock()
	defer d.mu.Unlock()

	fs := d.flows[fk]
	if fs == nil {
		if len(d.flows) >= d.cfg.MaxFlows {
			d.expireLocked(ts)
		}
		if len(d.flows) >= d.cfg.MaxFlows {
			d.evictOldestLocked()
		}
		fs = &flowState{
			key:       fk,
			firstSeen: ts,
			lastSeen:  ts,
			allMaxWin: true,
			allNoOpts: true,
		}
		d.flows[fk] = fs
	}

	if ts.Before(fs.firstSeen) {
		fs.firstSeen = ts
	}
	if ts.After(fs.lastSeen) {
		fs.lastSeen = ts
	}

	fs.packets++
	fs.bytes += uint64(len(pkt.Payload))

	if pkt.Window != 65535 {
		fs.allMaxWin = false
	}
	if pkt.Flags&FlagSYN == 0 && pkt.DataOffset != 20 {
		fs.allNoOpts = false
	}

	dir := &fs.dirs[dirIdx]
	rev := &fs.dirs[revIdx]

	// SYN / SYN|ACK checks.
	if pkt.Flags&FlagSYN != 0 {
		if pkt.Seq == 0 {
			dir.seenZeroISNSyn = true
			fs.signals |= SignalZeroISN
		}
		if isPhantunSynOptions(pkt) {
			fs.signals |= SignalPhantunSynOptions
		}
		if isPhantunSynStaticFingerprint(pkt) {
			fs.signals |= SignalSynStaticFingerprint
		}
	}

	// 3rd handshake ACK following a zero-ISN SYN/SYN|ACK.
	if pkt.Flags == FlagACK && len(pkt.Payload) == 0 &&
		pkt.Seq == 1 && pkt.Ack == 1 && pkt.Window == 65535 && pkt.DataOffset == 20 &&
		(fs.dirs[0].seenZeroISNSyn || fs.dirs[1].seenZeroISNSyn) {
		fs.signals |= SignalHandshakeExactAck
	}

	// Track FIN and bare RST teardown.
	if pkt.Flags&FlagFIN != 0 {
		fs.seenFIN = true
		fs.signals &^= SignalBareRstTeardown
	}
	if fs.dataPkts > 0 && pkt.Flags == FlagRST && pkt.Ack == 0 && !fs.seenFIN {
		fs.signals |= SignalBareRstTeardown
	}

	// Corroborating forwarded TTL check (TTL 64 -> 63 after one forwarding hop).
	if pkt.TTL == 63 && ((pkt.IPVersion == 4 && pkt.DF) || pkt.IPVersion == 6) {
		fs.signals |= SignalLocalForwardedTTL
	}

	// ACK progression checks (skip SYN and RST; Phantun bare RST uses ack=0).
	if pkt.Flags&FlagACK != 0 && pkt.Flags&(FlagSYN|FlagRST) == 0 {
		if !dir.hasAck {
			dir.hasAck = true
			dir.maxAck = pkt.Ack
		} else {
			diff := int32(pkt.Ack - dir.maxAck)
			if diff > 0 {
				dir.maxAck = pkt.Ack
			} else if diff < 0 && diff > -64*1024*1024 {
				fs.signals |= SignalBackwardsAck
			}
		}

		// Clear peer's unacked burst if this ACK advances past the burst start.
		if rev.burstActive && int32(pkt.Ack-rev.burstStartSeq) > 0 {
			rev.burstActive = false
			rev.burstBytes = 0
			rev.burstPackets = 0
		}
	}

	// Data-carrying segment checks.
	if len(pkt.Payload) > 0 {
		fs.dataPkts++
		if pkt.Flags&FlagPSH != 0 {
			fs.pshPkts++
		}

		// ACK starvation tracking.
		if !dir.burstActive {
			dir.burstActive = true
			dir.burstStartSeq = pkt.Seq
			dir.burstBytes = 0
			dir.burstPackets = 0
		}
		dir.burstBytes += uint64(len(pkt.Payload))
		dir.burstPackets++
		if dir.burstBytes >= d.cfg.AckStarvationBytes && dir.burstPackets >= 16 {
			fs.signals |= SignalAckStarvation
		}

		// Duplicate seq with different payload (multi-core Phantun race).
		h := fnv1a64(pkt.Payload)
		for i := range dir.ring {
			entry := &dir.ring[i]
			if entry.valid && entry.seq == pkt.Seq {
				if entry.length != len(pkt.Payload) || entry.hash != h {
					fs.signals |= SignalDuplicateSeqDifferentPayload
				}
				break
			}
		}
		dir.ring[dir.ringIdx] = recentSeg{
			seq:    pkt.Seq,
			length: len(pkt.Payload),
			hash:   h,
			valid:  true,
		}
		dir.ringIdx = (dir.ringIdx + 1) % len(dir.ring)

		// Raw WireGuard packet detection at TCP payload byte 0.
		if checkWireGuardPayload(pkt.Payload, &fs.wgType4Cnt) {
			fs.signals |= SignalWireGuardPayload
		}
	}

	// Flow-wide invariants (recomputed so later normal packets can clear them).
	if fs.packets >= 8 && fs.allMaxWin && fs.allNoOpts {
		fs.signals |= SignalConstantMaxWindow
	} else {
		fs.signals &^= SignalConstantMaxWindow
	}
	if fs.dataPkts >= 10 && fs.pshPkts == 0 {
		fs.signals |= SignalNeverUsesPSH
	} else {
		fs.signals &^= SignalNeverUsesPSH
	}

	fs.score = computeScore(fs)
	conf := confidenceFromScore(fs.score)
	if conf >= d.cfg.MinConfidence && conf > fs.alertedConfidence {
		fs.alertedConfidence = conf
		return &Alert{
			Flow:       fs.key,
			Score:      fs.score,
			Confidence: conf,
			Signals:    fs.signals,
			Timestamp:  ts,
			Packet:     summarizePacket(pkt),
		}
	}
	return nil
}

func checkWireGuardPayload(p []byte, type4Count *int) bool {
	if len(p) < 4 || p[1] != 0 || p[2] != 0 || p[3] != 0 {
		return false
	}
	switch p[0] {
	case 1:
		return len(p) == 148
	case 2:
		return len(p) == 92
	case 3:
		return len(p) == 64
	case 4:
		if len(p) >= 32 && (len(p)-16)%16 == 0 {
			*type4Count++
			return *type4Count >= 3
		}
	}
	return false
}

func computeScore(fs *flowState) int {
	sig := fs.signals
	score := 0
	if sig&SignalSynStaticFingerprint != 0 {
		// Supersedes single-side zero-ISN and SYN-options component weights.
		score += 100
		if fs.dirs[0].seenZeroISNSyn && fs.dirs[1].seenZeroISNSyn {
			score += 40
		}
	} else {
		if sig&SignalZeroISN != 0 {
			score += 45
			if fs.dirs[0].seenZeroISNSyn && fs.dirs[1].seenZeroISNSyn {
				score += 40
			}
		}
		if sig&SignalPhantunSynOptions != 0 {
			score += 55
		}
	}
	if sig&SignalHandshakeExactAck != 0 {
		score += 15
	}
	if sig&SignalConstantMaxWindow != 0 {
		score += 15
	}
	if sig&SignalNeverUsesPSH != 0 {
		score += 20
	}
	if sig&SignalAckStarvation != 0 {
		score += 35
	}
	if sig&SignalBackwardsAck != 0 {
		score += 40
	}
	if sig&SignalDuplicateSeqDifferentPayload != 0 {
		score += 35
	}
	if sig&SignalBareRstTeardown != 0 {
		score += 10
	}
	if sig&SignalWireGuardPayload != 0 {
		score += 30
	}
	if sig&SignalLocalForwardedTTL != 0 {
		score += 5
	}
	return score
}

// Expire removes flows idle for longer than FlowIdleTimeout relative to now
// and returns the number of evicted flows.
func (d *Detector) Expire(now time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.expireLocked(now)
}

func (d *Detector) expireLocked(now time.Time) int {
	removed := 0
	for k, fs := range d.flows {
		if now.Sub(fs.lastSeen) > d.cfg.FlowIdleTimeout {
			delete(d.flows, k)
			removed++
		}
	}
	return removed
}

func (d *Detector) evictOldestLocked() {
	var oldestKey FlowKey
	var oldest *flowState
	for k, fs := range d.flows {
		if oldest == nil ||
			fs.lastSeen.Before(oldest.lastSeen) ||
			(fs.lastSeen.Equal(oldest.lastSeen) && fs.firstSeen.Before(oldest.firstSeen)) ||
			(fs.lastSeen.Equal(oldest.lastSeen) && fs.firstSeen.Equal(oldest.firstSeen) && k.String() < oldestKey.String()) {
			oldestKey = k
			oldest = fs
		}
	}
	if oldest != nil {
		delete(d.flows, oldestKey)
	}
}

// Flows returns a snapshot of all tracked flows sorted by score descending,
// then by canonical flow key ascending.
func (d *Detector) Flows() []FlowReport {
	d.mu.Lock()
	defer d.mu.Unlock()

	reports := make([]FlowReport, 0, len(d.flows))
	for _, fs := range d.flows {
		reports = append(reports, FlowReport{
			Flow:       fs.key,
			Packets:    fs.packets,
			Bytes:      fs.bytes,
			Score:      fs.score,
			Confidence: confidenceFromScore(fs.score),
			Signals:    fs.signals,
			FirstSeen:  fs.firstSeen,
			LastSeen:   fs.lastSeen,
		})
	}
	sort.Slice(reports, func(i, j int) bool {
		if reports[i].Score != reports[j].Score {
			return reports[i].Score > reports[j].Score
		}
		return reports[i].Flow.String() < reports[j].Flow.String()
	})
	return reports
}
