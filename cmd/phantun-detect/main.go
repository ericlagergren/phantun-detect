package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	pd "github.com/ericlagergren/phantun-detect"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}
	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "sniff":
		return runSniff(args[1:], stdout, stderr)
	case "pcap":
		return runPCAP(args[1:], stdin, stdout, stderr)
	case "probe":
		return runProbe(args[1:], stdout, stderr)
	case "rules":
		return runRules(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `phantun-detect — detect dndx/phantun fake-TCP obfuscated UDP tunnels

Usage:
  phantun-detect <command> [flags] [args]

Commands:
  sniff   Live-capture packets on a Linux interface (AF_PACKET)
  pcap    Analyze one or more .pcap/.pcapng files (use "-" for stdin)
  probe   Actively probe a target host:port for a Phantun server
  rules   Print Suricata, BPF, Wireshark, and nftables detection rules

Run "phantun-detect <command> -h" for command-specific flags.

Examples:
  phantun-detect sniff -i eth0
  tcpdump -U -w - | phantun-detect pcap -
  phantun-detect pcap -json -exit-code capture.pcapng
  phantun-detect probe -timeout 2s 203.0.113.10:4567
  phantun-detect rules -format suricata -sid 1000001 -port 4567
`)
}

func permissionHint(err error, w io.Writer) {
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		fmt.Fprintln(w, "hint: raw sockets require CAP_NET_RAW or root.")
		fmt.Fprintln(w, "      Run with sudo, grant capability via:")
		fmt.Fprintln(w, "        sudo setcap cap_net_raw=+ep $(command -v phantun-detect)")
		fmt.Fprintln(w, "      or pipe tcpdump into stdin:")
		fmt.Fprintln(w, "        sudo tcpdump -U -w - | phantun-detect pcap -")
	}
}

func runSniff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sniff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	iface := fs.String("i", "any", "network interface to capture (or \"any\")")
	promisc := fs.Bool("promisc", false, "enable promiscuous mode on a specific interface")
	jsonOut := fs.Bool("json", false, "emit newline-delimited JSON alerts and summary")
	minConfStr := fs.String("min-confidence", "high", "minimum alert confidence (low, high, definitive)")
	idleTimeout := fs.Duration("idle-timeout", 5*time.Minute, "flow idle expiration timeout")
	summary := fs.Bool("summary", true, "print flow summary on exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	minConf, err := pd.ParseConfidence(*minConfStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if minConf == pd.ConfidenceNone {
		fmt.Fprintln(stderr, "error: -min-confidence must be low, high, or definitive")
		return 1
	}

	det := pd.NewDetector(pd.DetectorConfig{
		FlowIdleTimeout: *idleTimeout,
		MinConfidence:   minConf,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var (
		capturedPackets uint64
		tcpPackets      uint64
		parseErrors     uint64
		alertsEmitted   uint64
		lastExpire      = time.Now()
		expireEvery     = *idleTimeout / 2
	)
	if expireEvery < time.Second {
		expireEvery = time.Second
	}
	if expireEvery > 30*time.Second {
		expireEvery = 30 * time.Second
	}

	enc := json.NewEncoder(stdout)
	if !*jsonOut {
		fmt.Fprintf(stderr, "sniffing interface %s (min-confidence=%s, idle-timeout=%s); press Ctrl-C to stop\n", *iface, minConf, *idleTimeout)
	}

	err = pd.LiveCapture(ctx, pd.CaptureConfig{
		Interface:   *iface,
		Promiscuous: *promisc,
	}, func(cp pd.CapturedPacket) error {
		capturedPackets++
		pkt, perr := pd.ParsePacket(cp.LinkType, cp.Data)
		if perr != nil {
			if !errors.Is(perr, pd.ErrNotIP) && !errors.Is(perr, pd.ErrNotTCP) && !errors.Is(perr, pd.ErrFragmented) {
				parseErrors++
			}
			return nil
		}
		tcpPackets++
		if alert := det.Observe(pkt, cp.Timestamp); alert != nil {
			alertsEmitted++
			if *jsonOut {
				if jerr := enc.Encode(alert); jerr != nil {
					return jerr
				}
			} else {
				fmt.Fprintf(stdout, "[%s] %s score=%d flow=%s signals=%s\n",
					alert.Timestamp.UTC().Format(time.RFC3339),
					strings.ToUpper(alert.Confidence.String()),
					alert.Score,
					alert.Flow,
					alert.Signals,
				)
			}
		}
		if time.Since(lastExpire) >= expireEvery {
			det.Expire(cp.Timestamp)
			lastExpire = time.Now()
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		permissionHint(err, stderr)
		return 1
	}

	if *summary {
		flows := det.Flows()
		flagged := 0
		for _, f := range flows {
			if f.Confidence >= minConf {
				flagged++
			}
		}
		if *jsonOut {
			_ = enc.Encode(map[string]any{
				"type":             "summary",
				"captured_packets": capturedPackets,
				"tcp_packets":      tcpPackets,
				"parse_errors":     parseErrors,
				"alerts":           alertsEmitted,
				"tracked_flows":    len(flows),
				"flagged_flows":    flagged,
			})
		} else {
			fmt.Fprintf(stderr, "summary: captured=%d tcp=%d parse_errors=%d alerts=%d tracked_flows=%d flagged_flows=%d\n",
				capturedPackets, tcpPackets, parseErrors, alertsEmitted, len(flows), flagged)
		}
	}
	return 0
}

func runPCAP(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pcap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON report")
	minConfStr := fs.String("min-confidence", "high", "minimum confidence to flag (low, high, definitive)")
	allFlows := fs.Bool("all-flows", false, "include flows below min-confidence in output")
	exitCode := fs.Bool("exit-code", false, "exit with status 2 if any Phantun flow is detected")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	files := fs.Args()
	if len(files) == 0 {
		fmt.Fprintln(stderr, "error: specify at least one .pcap/.pcapng file or \"-\" for stdin")
		return 1
	}

	minConf, err := pd.ParseConfidence(*minConfStr)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if minConf == pd.ConfidenceNone {
		fmt.Fprintln(stderr, "error: -min-confidence must be low, high, or definitive")
		return 1
	}

	det := pd.NewDetector(pd.DetectorConfig{
		MinConfidence: minConf,
	})

	var (
		totalPackets uint64
		tcpPackets   uint64
		parseErrors  uint64
		alerts       []pd.Alert
	)

	for _, path := range files {
		var r io.Reader
		var closer io.Closer
		if path == "-" {
			r = stdin
		} else {
			f, err := os.Open(path)
			if err != nil {
				fmt.Fprintf(stderr, "error: open %s: %v\n", path, err)
				return 1
			}
			r = f
			closer = f
		}

		pr, err := pd.NewPacketReader(r)
		if err != nil {
			if closer != nil {
				_ = closer.Close()
			}
			fmt.Fprintf(stderr, "error: read %s: %v\n", path, err)
			return 1
		}

		for {
			cp, err := pr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				if closer != nil {
					_ = closer.Close()
				}
				fmt.Fprintf(stderr, "error: reading packet from %s: %v\n", path, err)
				return 1
			}
			totalPackets++
			pkt, perr := pd.ParsePacket(cp.LinkType, cp.Data)
			if perr != nil {
				if !errors.Is(perr, pd.ErrNotIP) && !errors.Is(perr, pd.ErrNotTCP) && !errors.Is(perr, pd.ErrFragmented) {
					parseErrors++
				}
				continue
			}
			tcpPackets++
			if alert := det.Observe(pkt, cp.Timestamp); alert != nil {
				alerts = append(alerts, *alert)
			}
		}
		if closer != nil {
			_ = closer.Close()
		}
	}

	all := det.Flows()
	var selected []pd.FlowReport
	detected := false
	for _, f := range all {
		if f.Confidence >= minConf {
			detected = true
			selected = append(selected, f)
		} else if *allFlows {
			selected = append(selected, f)
		}
	}

	if *jsonOut {
		payload := struct {
			TotalPackets uint64          `json:"total_packets"`
			TCPPackets   uint64          `json:"tcp_packets"`
			ParseErrors  uint64          `json:"parse_errors"`
			Detected     bool            `json:"detected"`
			Alerts       []pd.Alert      `json:"alerts"`
			Flows        []pd.FlowReport `json:"flows"`
		}{
			TotalPackets: totalPackets,
			TCPPackets:   tcpPackets,
			ParseErrors:  parseErrors,
			Detected:     detected,
			Alerts:       alerts,
			Flows:        selected,
		}
		if payload.Alerts == nil {
			payload.Alerts = []pd.Alert{}
		}
		if payload.Flows == nil {
			payload.Flows = []pd.FlowReport{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			fmt.Fprintf(stderr, "error: encode JSON: %v\n", err)
			return 1
		}
	} else {
		if len(selected) == 0 {
			fmt.Fprintf(stdout, "no Phantun flows detected (packets=%d tcp=%d flows=%d)\n", totalPackets, tcpPackets, len(all))
		} else {
			for _, f := range selected {
				fmt.Fprintf(stdout, "%-10s score=%-3d pkts=%-6d bytes=%-8d flow=%s signals=%s\n",
					strings.ToUpper(f.Confidence.String()),
					f.Score,
					f.Packets,
					f.Bytes,
					f.Flow,
					f.Signals,
				)
			}
			fmt.Fprintf(stdout, "summary: packets=%d tcp=%d parse_errors=%d flows=%d flagged=%d\n",
				totalPackets, tcpPackets, parseErrors, len(all), countFlagged(all, minConf))
		}
	}

	if *exitCode && detected {
		return 2
	}
	return 0
}

func countFlagged(flows []pd.FlowReport, minConf pd.Confidence) int {
	n := 0
	for _, f := range flows {
		if f.Confidence >= minConf {
			n++
		}
	}
	return n
}

func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", 2*time.Second, "per-step receive timeout")
	fin := fs.Bool("fin", false, "also send ACK + FIN|ACK after Phantun SYN|ACK (requires local kernel RST suppression)")
	jsonOut := fs.Bool("json", false, "output JSON result")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: usage: phantun-detect probe [flags] <host:port>")
		return 1
	}
	target := fs.Arg(0)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := pd.Probe(ctx, target, pd.ProbeOptions{
		Timeout:  *timeout,
		FinProbe: *fin,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		permissionHint(err, stderr)
		return 1
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			fmt.Fprintf(stderr, "error: encode JSON: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "target:   %s (resolved %s, local %s)\n", res.Target, res.Resolved, res.LocalIP)
	fmt.Fprintf(stdout, "verdict:  %s\n", res.Verdict)
	if res.ControlReply != nil {
		fmt.Fprintf(stdout, "control:  SYN(seq=%d) -> %s seq=%d ack=%d win=%d hdr=%d opts=%x rtt=%s\n",
			res.ControlSeq, res.ControlReply.FlagsText, res.ControlReply.Seq, res.ControlReply.Ack,
			res.ControlReply.Window, res.ControlReply.DataOffset, res.ControlReply.Options, res.ControlReply.RTT.Round(time.Microsecond))
	} else {
		fmt.Fprintf(stdout, "control:  SYN(seq=%d) -> timeout\n", res.ControlSeq)
	}
	if res.ZeroReply != nil {
		fmt.Fprintf(stdout, "zero-isn: SYN(seq=0) -> %s seq=%d ack=%d win=%d hdr=%d opts=%x rtt=%s\n",
			res.ZeroReply.FlagsText, res.ZeroReply.Seq, res.ZeroReply.Ack,
			res.ZeroReply.Window, res.ZeroReply.DataOffset, res.ZeroReply.Options, res.ZeroReply.RTT.Round(time.Microsecond))
	} else {
		fmt.Fprintf(stdout, "zero-isn: SYN(seq=0) -> timeout\n")
	}
	if res.FinAttempted {
		if res.FinReply != nil {
			fmt.Fprintf(stdout, "fin:      FIN|ACK -> %s seq=%d ack=%d win=%d rtt=%s\n",
				res.FinReply.FlagsText, res.FinReply.Seq, res.FinReply.Ack, res.FinReply.Window, res.FinReply.RTT.Round(time.Microsecond))
		} else {
			fmt.Fprintln(stdout, "fin:      FIN|ACK -> no reply (ignored)")
		}
	}
	for _, ev := range res.Evidence {
		fmt.Fprintf(stdout, "evidence: %s\n", ev)
	}
	for _, note := range res.Notes {
		fmt.Fprintf(stdout, "note:     %s\n", note)
	}
	return 0
}

func runRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "all", "rule format (all, suricata, bpf, wireshark, nftables)")
	sid := fs.Int("sid", 1000001, "starting Suricata SID")
	port := fs.String("port", "any", "target port expression for Suricata rules")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	opts := pd.RuleOptions{
		BaseSID: *sid,
		Port:    *port,
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "all":
		fmt.Fprint(stdout, pd.AllRules(opts))
	case "suricata":
		fmt.Fprint(stdout, pd.SuricataRules(opts))
	case "bpf":
		fmt.Fprintln(stdout, pd.BPFFilter())
	case "wireshark":
		fmt.Fprintf(stdout, "# Stock Phantun\n%s\n\n# Fork-resistant (randomized ISN)\n%s\n",
			pd.WiresharkFilter(), pd.WiresharkFilterForkResistant())
	case "nftables":
		fmt.Fprint(stdout, pd.NftablesRules())
	default:
		fmt.Fprintf(stderr, "error: unknown format %q (want all, suricata, bpf, wireshark, or nftables)\n", *format)
		return 1
	}
	return 0
}
