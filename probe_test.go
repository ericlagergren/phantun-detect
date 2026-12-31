package phantundetect

import (
	"strings"
	"testing"
)

func TestClassifyProbeOutcomes(t *testing.T) {
	const ctrlSeq uint32 = 0xdeadbeef
	linuxOpts := []byte{0x02, 0x04, 0x05, 0xb4, 0x04, 0x02, 0x08, 0x0a, 0, 0, 0, 1, 0, 0, 0, 0, 0x01, 0x03, 0x03, 0x07}

	phantunRst := &ProbeReply{Flags: FlagRST | FlagACK, Seq: 0, Ack: ctrlSeq + 1, Window: 65535, DataOffset: 20}
	phantunSynAck := &ProbeReply{Flags: FlagSYN | FlagACK, Seq: 0, Ack: 1, Window: 65535, DataOffset: 24, Options: PhantunSynOptions[:]}
	forkSynAck := &ProbeReply{Flags: FlagSYN | FlagACK, Seq: 0x11223344, Ack: 1, Window: 65535, DataOffset: 24, Options: PhantunSynOptions[:]}
	forkCtrlSynAck := &ProbeReply{Flags: FlagSYN | FlagACK, Seq: 0x55667788, Ack: ctrlSeq + 1, Window: 65535, DataOffset: 24, Options: PhantunSynOptions[:]}
	normalCtrlSynAck := &ProbeReply{Flags: FlagSYN | FlagACK, Seq: 12345, Ack: ctrlSeq + 1, Window: 65160, DataOffset: 40, Options: linuxOpts}
	normalZeroSynAck := &ProbeReply{Flags: FlagSYN | FlagACK, Seq: 67890, Ack: 1, Window: 65160, DataOffset: 40, Options: linuxOpts}
	closedCtrlRst := &ProbeReply{Flags: FlagRST | FlagACK, Seq: 0, Ack: ctrlSeq + 1, Window: 0, DataOffset: 20}
	closedZeroRst := &ProbeReply{Flags: FlagRST | FlagACK, Seq: 0, Ack: 1, Window: 0, DataOffset: 20}

	cases := []struct {
		name         string
		ctrl         *ProbeReply
		zero         *ProbeReply
		fin          *ProbeReply
		finAttempted bool
		wantVerdict  ProbeVerdict
		wantSubstr   string
	}{
		{"stock phantun", phantunRst, phantunSynAck, nil, false, VerdictPhantun, "Phantun RST|ACK"},
		{"stock phantun with fin ignored", phantunRst, phantunSynAck, nil, true, VerdictPhantun, "FIN|ACK ignored"},
		{"stock phantun with unexpected fin reply", phantunRst, phantunSynAck, &ProbeReply{Flags: FlagFIN | FlagACK}, true, VerdictPhantun, "inconsistent with stock Phantun"},
		{"fork rejects nonzero isn", phantunRst, forkSynAck, nil, false, VerdictPhantun, "Phantun SYN|ACK options"},
		{"fork accepts nonzero isn", forkCtrlSynAck, forkSynAck, nil, false, VerdictPhantun, "accepting non-zero ISN"},
		{"normal tcp server", normalCtrlSynAck, normalZeroSynAck, nil, false, VerdictNormalTCP, "standard SYN|ACK"},
		{"closed port", closedCtrlRst, closedZeroRst, nil, false, VerdictClosed, "RST|ACK"},
		{"filtered port", nil, nil, nil, false, VerdictFiltered, "no reply"},
		{"asymmetric non-standard reply", phantunRst, normalZeroSynAck, nil, false, VerdictInconclusive, "non-standard SYN|ACK"},
		{"only ctrl syn-ack", normalCtrlSynAck, nil, nil, false, VerdictInconclusive, "timed out"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verdict, ev := classifyProbe(ctrlSeq, tc.ctrl, tc.zero, tc.fin, tc.finAttempted)
			if verdict != tc.wantVerdict {
				t.Fatalf("verdict = %s, want %s (evidence: %v)", verdict, tc.wantVerdict, ev)
			}
			joined := strings.Join(ev, "\n")
			if !strings.Contains(joined, tc.wantSubstr) {
				t.Fatalf("evidence %q missing %q", joined, tc.wantSubstr)
			}
		})
	}
}
