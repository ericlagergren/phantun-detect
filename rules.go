package phantundetect

import (
	"fmt"
	"strings"
)

// RuleOptions configures generated IDS/firewall detection rules.
type RuleOptions struct {
	BaseSID int    // Starting Suricata SID (defaults to 1000001).
	Port    string // Target port expression for Suricata (defaults to "any").
}

func (o RuleOptions) withDefaults() RuleOptions {
	if o.BaseSID <= 0 {
		o.BaseSID = 1000001
	}
	if strings.TrimSpace(o.Port) == "" {
		o.Port = "any"
	}
	return o
}

// SuricataRules returns three Suricata rules detecting stock Phantun handshakes,
// randomized-ISN forks with Phantun's static SYN options/window, and raw WireGuard
// handshakes carried in ACK-only fake-TCP segments.
func SuricataRules(opts RuleOptions) string {
	o := opts.withDefaults()
	rules := []string{
		fmt.Sprintf(
			`alert tcp any any -> any %s (msg:"Phantun fake-TCP handshake (static ISN=0, win=65535, WScale=14)"; flags:S; seq:0; window:65535; tcp.hdr; content:"|60|"; offset:12; depth:1; content:"|01 03 03 0e|"; offset:20; depth:4; classtype:trojan-activity; sid:%d; rev:1;)`,
			o.Port, o.BaseSID,
		),
		fmt.Sprintf(
			`alert tcp any any -> any %s (msg:"Phantun-like fake-TCP handshake (win=65535, NOP+WScale=14 only)"; flags:S; window:65535; tcp.hdr; content:"|60|"; offset:12; depth:1; content:"|01 03 03 0e|"; offset:20; depth:4; classtype:policy-violation; sid:%d; rev:1;)`,
			o.Port, o.BaseSID+1,
		),
		fmt.Sprintf(
			`alert tcp any any -> any %s (msg:"WireGuard handshake inside Phantun fake-TCP (ACK only, no PSH)"; flow:established; flags:A,CE; window:65535; dsize:148; content:"|01 00 00 00|"; startswith; classtype:policy-violation; sid:%d; rev:1;)`,
			o.Port, o.BaseSID+2,
		),
	}
	return strings.Join(rules, "\n") + "\n"
}

// BPFFilterIPv4 returns the libpcap/tcpdump BPF filter matching stock Phantun IPv4 SYN/SYN-ACK packets.
func BPFFilterIPv4() string {
	return "tcp and (tcp[13] & 0x02 != 0) and tcp[4:4] == 0 and tcp[14:2] == 0xffff and tcp[12] == 0x60 and tcp[20:4] == 0x0103030e"
}

// BPFFilterIPv6 returns the libpcap/tcpdump BPF filter matching stock Phantun IPv6 SYN/SYN-ACK packets
// (assuming no IPv6 extension headers before TCP).
func BPFFilterIPv6() string {
	return "ip6 and ip6[6] == 6 and (ip6[53] & 0x02 != 0) and ip6[44:4] == 0 and ip6[54:2] == 0xffff and ip6[52] == 0x60 and ip6[60:4] == 0x0103030e"
}

// BPFFilter returns the combined IPv4 and IPv6 BPF filter matching stock Phantun SYN/SYN-ACK packets.
func BPFFilter() string {
	return fmt.Sprintf("(%s) or (%s)", BPFFilterIPv4(), BPFFilterIPv6())
}

// WiresharkFilter returns a Wireshark display filter matching stock Phantun SYN/SYN-ACK packets.
func WiresharkFilter() string {
	return "tcp.flags.syn == 1 && tcp.seq_raw == 0 && tcp.window_size_value == 65535 && tcp.hdr_len == 24 && tcp.options == 01:03:03:0e"
}

// WiresharkFilterForkResistant returns a Wireshark display filter that also matches
// Phantun forks with randomized initial sequence numbers.
func WiresharkFilterForkResistant() string {
	return "tcp.flags.syn == 1 && tcp.window_size_value == 65535 && tcp.hdr_len == 24 && tcp.options == 01:03:03:0e"
}

// NftablesRules returns a ready-to-use nftables inet filter snippet matching stock
// Phantun SYN/SYN-ACK packets via raw transport-header payload expressions.
func NftablesRules() string {
	return `table inet phantun_detect {
    chain input {
        type filter hook input priority filter; policy accept;
        tcp flags & syn == syn @th,32,32 0 @th,96,8 0x60 @th,112,16 0xffff @th,160,32 0x0103030e counter log prefix "phantun-detect: " comment "stock Phantun SYN/SYN-ACK"
        # Replace "log ..." above with "drop" to block instead of alert.
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
        tcp flags & syn == syn @th,32,32 0 @th,96,8 0x60 @th,112,16 0xffff @th,160,32 0x0103030e counter log prefix "phantun-detect-fwd: " comment "stock Phantun SYN/SYN-ACK"
    }
}
`
}

// AllRules renders Suricata, BPF, Wireshark, and nftables rules in one document.
func AllRules(opts RuleOptions) string {
	var b strings.Builder
	b.WriteString("# Suricata Rules\n")
	b.WriteString(SuricataRules(opts))
	b.WriteString("\n# BPF Filter (tcpdump / libpcap)\n")
	b.WriteString(BPFFilter())
	b.WriteString("\n\n# Wireshark Display Filter (stock Phantun)\n")
	b.WriteString(WiresharkFilter())
	b.WriteString("\n\n# Wireshark Display Filter (fork-resistant, randomized ISN)\n")
	b.WriteString(WiresharkFilterForkResistant())
	b.WriteString("\n\n# nftables\n")
	b.WriteString(NftablesRules())
	return b.String()
}
