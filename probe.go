package phantundetect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// ProbeOptions configures active Phantun server probing.
type ProbeOptions struct {
	Timeout  time.Duration // Per-step receive timeout (defaults to 2s if <= 0).
	FinProbe bool          // Send ACK + FIN|ACK after Phantun SYN|ACK to verify FIN is ignored.
}

func (o ProbeOptions) withDefaults() ProbeOptions {
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Second
	}
	return o
}

// ProbeVerdict classifies the result of an active probe.
type ProbeVerdict int

const (
	VerdictInconclusive ProbeVerdict = iota
	VerdictPhantun
	VerdictNormalTCP
	VerdictClosed
	VerdictFiltered
)

// String returns the lowercase verdict identifier.
func (v ProbeVerdict) String() string {
	switch v {
	case VerdictPhantun:
		return "phantun"
	case VerdictNormalTCP:
		return "normal_tcp"
	case VerdictClosed:
		return "closed"
	case VerdictFiltered:
		return "filtered"
	default:
		return "inconclusive"
	}
}

// MarshalJSON encodes ProbeVerdict as a lowercase JSON string.
func (v ProbeVerdict) MarshalJSON() ([]byte, error) {
	return json.Marshal(v.String())
}

// ProbeReply captures relevant TCP header fields from a probe response.
type ProbeReply struct {
	SrcPort    uint16        `json:"src_port"`
	DstPort    uint16        `json:"dst_port"`
	Seq        uint32        `json:"seq"`
	Ack        uint32        `json:"ack"`
	Flags      uint8         `json:"flags"`
	FlagsText  string        `json:"flags_text"`
	Window     uint16        `json:"window"`
	DataOffset uint8         `json:"data_offset"`
	Options    []byte        `json:"options,omitempty"`
	TTL        uint8         `json:"ttl,omitempty"`
	RTT        time.Duration `json:"rtt"`
}

func replyFromPacket(pkt Packet, rtt time.Duration) *ProbeReply {
	var opts []byte
	if len(pkt.Options) > 0 {
		opts = make([]byte, len(pkt.Options))
		copy(opts, pkt.Options)
	}
	return &ProbeReply{
		SrcPort:    pkt.SrcPort,
		DstPort:    pkt.DstPort,
		Seq:        pkt.Seq,
		Ack:        pkt.Ack,
		Flags:      pkt.Flags,
		FlagsText:  FormatFlags(pkt.Flags),
		Window:     pkt.Window,
		DataOffset: pkt.DataOffset,
		Options:    opts,
		TTL:        pkt.TTL,
		RTT:        rtt,
	}
}

// ProbeResult reports the outcome and collected wire evidence of an active probe.
type ProbeResult struct {
	Target       string       `json:"target"`
	Resolved     string       `json:"resolved"`
	LocalIP      string       `json:"local_ip"`
	Verdict      ProbeVerdict `json:"verdict"`
	ControlSeq   uint32       `json:"control_seq"`
	ControlReply *ProbeReply  `json:"control_reply,omitempty"`
	ZeroReply    *ProbeReply  `json:"zero_reply,omitempty"`
	FinAttempted bool         `json:"fin_attempted"`
	FinReply     *ProbeReply  `json:"fin_reply,omitempty"`
	Evidence     []string     `json:"evidence,omitempty"`
	Notes        []string     `json:"notes,omitempty"`
}

func replyHasPhantunSynOptions(r *ProbeReply) bool {
	return r != nil &&
		r.Flags&(FlagSYN|FlagACK) == (FlagSYN|FlagACK) &&
		r.Window == 65535 &&
		r.DataOffset == 24 &&
		len(r.Options) == len(PhantunSynOptions) &&
		bytes.Equal(r.Options, PhantunSynOptions[:])
}

func replyIsStockPhantunSynAck(r *ProbeReply) bool {
	return replyHasPhantunSynOptions(r) && r.Seq == 0 && r.Ack == 1
}

func replyIsPhantunBadSynRst(controlSeq uint32, r *ProbeReply) bool {
	return r != nil &&
		r.Flags&(FlagRST|FlagACK) == (FlagRST|FlagACK) &&
		r.Seq == 0 &&
		r.Ack == controlSeq+1 &&
		r.Window == 65535 &&
		r.DataOffset == 20
}

func classifyProbe(controlSeq uint32, controlReply, zeroReply, finReply *ProbeReply, finAttempted bool) (ProbeVerdict, []string) {
	var evidence []string

	if controlReply == nil && zeroReply == nil {
		return VerdictFiltered, []string{"no reply to either control SYN or seq=0 SYN"}
	}

	// Both replied with RST (or one timed out while the other sent RST).
	if zeroReply != nil && zeroReply.Flags&FlagRST != 0 && (controlReply == nil || controlReply.Flags&FlagRST != 0) {
		evidence = append(evidence, fmt.Sprintf("seq=0 SYN received %s (seq=%d, ack=%d, win=%d)", FormatFlags(zeroReply.Flags), zeroReply.Seq, zeroReply.Ack, zeroReply.Window))
		if controlReply != nil {
			evidence = append(evidence, fmt.Sprintf("control SYN (seq=%d) received %s (seq=%d, ack=%d, win=%d)", controlSeq, FormatFlags(controlReply.Flags), controlReply.Seq, controlReply.Ack, controlReply.Window))
		}
		return VerdictClosed, evidence
	}

	// Control SYN rejected (RST|ACK) or dropped, while seq=0 SYN returned SYN|ACK.
	controlRejected := controlReply == nil || controlReply.Flags&FlagRST != 0
	if controlRejected && zeroReply != nil && zeroReply.Flags&(FlagSYN|FlagACK) == (FlagSYN|FlagACK) {
		if replyIsPhantunBadSynRst(controlSeq, controlReply) {
			evidence = append(evidence, fmt.Sprintf("control SYN (seq=%d) rejected with Phantun RST|ACK (seq=0, ack=%d, win=65535, hdr=20)", controlSeq, controlReply.Ack))
		} else if controlReply != nil {
			evidence = append(evidence, fmt.Sprintf("control SYN (seq=%d) rejected with %s (seq=%d, ack=%d, win=%d)", controlSeq, FormatFlags(controlReply.Flags), controlReply.Seq, controlReply.Ack, controlReply.Window))
		} else {
			evidence = append(evidence, fmt.Sprintf("control SYN (seq=%d) received no reply", controlSeq))
		}

		verdict := VerdictInconclusive
		if replyIsStockPhantunSynAck(zeroReply) {
			evidence = append(evidence, "seq=0 SYN accepted with stock Phantun SYN|ACK (seq=0, ack=1, win=65535, opts=0103030e)")
			verdict = VerdictPhantun
		} else if replyHasPhantunSynOptions(zeroReply) {
			evidence = append(evidence, fmt.Sprintf("seq=0 SYN accepted with Phantun SYN|ACK options (seq=%d, ack=%d, win=65535, opts=0103030e)", zeroReply.Seq, zeroReply.Ack))
			verdict = VerdictPhantun
		} else {
			evidence = append(evidence, fmt.Sprintf("seq=0 SYN accepted with non-standard SYN|ACK (seq=%d, ack=%d, win=%d, opts=%x)", zeroReply.Seq, zeroReply.Ack, zeroReply.Window, zeroReply.Options))
		}

		if finAttempted {
			evidence = appendFinEvidence(evidence, finReply)
		}
		return verdict, evidence
	}

	// Both control SYN and seq=0 SYN received SYN|ACK.
	if controlReply != nil && controlReply.Flags&(FlagSYN|FlagACK) == (FlagSYN|FlagACK) &&
		zeroReply != nil && zeroReply.Flags&(FlagSYN|FlagACK) == (FlagSYN|FlagACK) {
		if replyIsStockPhantunSynAck(zeroReply) || (replyHasPhantunSynOptions(controlReply) && replyHasPhantunSynOptions(zeroReply)) {
			evidence = append(evidence, "both control SYN and seq=0 SYN returned Phantun SYN|ACK options (win=65535, hdr=24, opts=0103030e) — consistent with a fork accepting non-zero ISN")
			if finAttempted {
				evidence = appendFinEvidence(evidence, finReply)
			}
			return VerdictPhantun, evidence
		}
		evidence = append(evidence, fmt.Sprintf("control SYN (seq=%d) returned standard SYN|ACK (seq=%d, win=%d, hdr=%d)", controlSeq, controlReply.Seq, controlReply.Window, controlReply.DataOffset))
		evidence = append(evidence, fmt.Sprintf("seq=0 SYN returned standard SYN|ACK (seq=%d, win=%d, hdr=%d)", zeroReply.Seq, zeroReply.Window, zeroReply.DataOffset))
		return VerdictNormalTCP, evidence
	}

	if controlReply != nil {
		evidence = append(evidence, fmt.Sprintf("control SYN (seq=%d) received %s (seq=%d, ack=%d, win=%d)", controlSeq, FormatFlags(controlReply.Flags), controlReply.Seq, controlReply.Ack, controlReply.Window))
	} else {
		evidence = append(evidence, fmt.Sprintf("control SYN (seq=%d) timed out", controlSeq))
	}
	if zeroReply != nil {
		evidence = append(evidence, fmt.Sprintf("seq=0 SYN received %s (seq=%d, ack=%d, win=%d)", FormatFlags(zeroReply.Flags), zeroReply.Seq, zeroReply.Ack, zeroReply.Window))
	} else {
		evidence = append(evidence, "seq=0 SYN timed out")
	}
	if finAttempted {
		evidence = appendFinEvidence(evidence, finReply)
	}
	return VerdictInconclusive, evidence
}

func appendFinEvidence(evidence []string, finReply *ProbeReply) []string {
	switch {
	case finReply == nil:
		return append(evidence, "FIN|ACK ignored (no FIN/ACK/RST reply) — consistent with Phantun fake-TCP")
	case finReply.Flags&FlagFIN != 0:
		return append(evidence, fmt.Sprintf("server replied %s to FIN|ACK — inconsistent with stock Phantun", FormatFlags(finReply.Flags)))
	default:
		return append(evidence, fmt.Sprintf("server replied %s to FIN|ACK (seq=%d, ack=%d, win=%d)", FormatFlags(finReply.Flags), finReply.Seq, finReply.Ack, finReply.Window))
	}
}
