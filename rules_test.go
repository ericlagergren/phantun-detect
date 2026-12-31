package phantundetect

import (
	"strings"
	"testing"
)

func TestRulesGeneration(t *testing.T) {
	sr := SuricataRules(RuleOptions{BaseSID: 2000010, Port: "4567"})
	lines := strings.Split(strings.TrimSpace(sr), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 Suricata rules, got %d:\n%s", len(lines), sr)
	}
	for i, wantSID := range []string{"sid:2000010;", "sid:2000011;", "sid:2000012;"} {
		if !strings.Contains(lines[i], wantSID) {
			t.Errorf("rule %d missing %s: %s", i, wantSID, lines[i])
		}
		if !strings.Contains(lines[i], "-> any 4567 ") {
			t.Errorf("rule %d missing custom port 4567: %s", i, lines[i])
		}
	}
	if !strings.Contains(lines[0], `content:"|01 03 03 0e|"; offset:20; depth:4;`) {
		t.Errorf("rule 0 missing exact Phantun options offset: %s", lines[0])
	}

	wantV4 := "tcp and (tcp[13] & 0x02 != 0) and tcp[4:4] == 0 and tcp[14:2] == 0xffff and tcp[12] == 0x60 and tcp[20:4] == 0x0103030e"
	wantV6 := "ip6 and ip6[6] == 6 and (ip6[53] & 0x02 != 0) and ip6[44:4] == 0 and ip6[54:2] == 0xffff and ip6[52] == 0x60 and ip6[60:4] == 0x0103030e"
	if BPFFilterIPv4() != wantV4 {
		t.Errorf("BPFFilterIPv4 = %q, want %q", BPFFilterIPv4(), wantV4)
	}
	if BPFFilterIPv6() != wantV6 {
		t.Errorf("BPFFilterIPv6 = %q, want %q", BPFFilterIPv6(), wantV6)
	}
	if !strings.Contains(BPFFilter(), wantV4) || !strings.Contains(BPFFilter(), wantV6) {
		t.Errorf("BPFFilter missing IPv4 or IPv6 expression: %s", BPFFilter())
	}

	if ws := WiresharkFilter(); !strings.Contains(ws, "tcp.seq_raw == 0") || !strings.Contains(ws, "01:03:03:0e") {
		t.Errorf("unexpected WiresharkFilter: %s", ws)
	}
	if wsf := WiresharkFilterForkResistant(); strings.Contains(wsf, "tcp.seq_raw") || !strings.Contains(wsf, "01:03:03:0e") {
		t.Errorf("unexpected WiresharkFilterForkResistant: %s", wsf)
	}

	nft := NftablesRules()
	for _, tok := range []string{"@th,32,32 0", "@th,96,8 0x60", "@th,112,16 0xffff", "@th,160,32 0x0103030e", "tcp flags & syn == syn"} {
		if !strings.Contains(nft, tok) {
			t.Errorf("NftablesRules missing %q:\n%s", tok, nft)
		}
	}

	all := AllRules(RuleOptions{})
	for _, tok := range []string{"sid:1000001;", wantV4, wantV6, "table inet phantun_detect"} {
		if !strings.Contains(all, tok) {
			t.Errorf("AllRules missing %q", tok)
		}
	}
}
