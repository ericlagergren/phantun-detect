# phantun-detect

Zero-dependency Go library and single-binary Linux CLI for detecting [`dndx/phantun`](https://github.com/dndx/phantun) fake-TCP obfuscated UDP tunnels.

Phantun wraps UDP datagrams (commonly WireGuard) inside a minimal userspace TCP stack over TUN to bypass UDP blocking/throttling. Because it does not implement a full RFC 793/9293 state machine, both stock Phantun and modified forks leave distinctive wire-level and behavioral fingerprints:

- **Static handshake (stock):** `seq=0` on both sides, `window=65535`, `data_offset=24`, and exact 4-byte options `01 03 03 0e` (`NOP`, `WScale(14)`) with no MSS/SACK/Timestamps.
- **Data-plane quirks (fork-resistant):** `data_offset=20`, constant `window=65535`, `ACK`-only (never `PSH`), severe ACK starvation (bare `ACK` only after >128 MiB unacked), backwards-moving `ACK`s on out-of-order packets (unsigned underflow in `Socket::recv`), multi-core duplicate `seq` with different payloads, bare `RST(ack=0)` teardown without `FIN`, and raw WireGuard framing at TCP payload byte 0.

## Install & Build

Pure Go standard library only (no `libpcap`, no CGO):

```sh
go install github.com/ericlagergren/phantun-detect/cmd/phantun-detect@latest
```

Or build a static Linux binary from source:

```sh
CGO_ENABLED=0 go build -o phantun-detect ./cmd/phantun-detect
```

Grant `CAP_NET_RAW` to run `sniff` or `probe` without full root:

```sh
sudo setcap cap_net_raw=+ep ./phantun-detect
```

## CLI Usage

```sh
# Live capture on Linux (AF_PACKET)
phantun-detect sniff -i eth0
phantun-detect sniff -i any -min-confidence high -json

# Pipe from tcpdump (works without granting setcap to phantun-detect)
sudo tcpdump -U -w - | phantun-detect pcap -

# Analyze PCAP / PCAPNG files (exits 2 if Phantun traffic is found)
phantun-detect pcap -exit-code -json capture.pcapng

# Active probe (sends control SYN with random ISN, then SYN with seq=0)
phantun-detect probe -timeout 2s 203.0.113.10:4567

# Generate IDS / capture / firewall rules
phantun-detect rules -format all
phantun-detect rules -format suricata -sid 1000001 -port 4567
phantun-detect rules -format bpf
phantun-detect rules -format wireshark
phantun-detect rules -format nftables
```

> **Caveat on `probe -fin`:** Sending raw `SYN` -> `ACK` -> `FIN|ACK` on Linux triggers the local kernel to emit an automatic `RST` in response to the server's `SYN|ACK` unless suppressed (e.g., via `iptables`/`nftables` dropping outbound `RST` to the target port). Without local `RST` suppression, the server may close the connection before the `FIN|ACK` test completes.

## Library Usage

```go
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	pd "github.com/ericlagergren/phantun-detect"
)

func main() {
	// 1. Stateless single-packet check (stock Phantun SYN / SYN|ACK).
	var rawEthFrame []byte
	if pkt, err := pd.ParsePacket(pd.LinkTypeEthernet, rawEthFrame); err == nil {
		if alert, ok := pd.MatchPacket(pkt); ok {
			fmt.Printf("stock phantun: %s (%s)\n", alert.Flow, alert.Confidence)
		}
	}

	// 2. Stateful flow detector over a PCAP or PCAPNG file.
	f, err := os.Open("capture.pcapng")
	if err != nil {
		panic(err)
	}
	defer f.Close()

	pr, err := pd.NewPacketReader(f)
	if err != nil {
		panic(err)
	}
	det := pd.NewDetector(pd.DetectorConfig{MinConfidence: pd.ConfidenceHigh})
	for {
		cp, err := pr.Next()
		if err != nil {
			break
		}
		pkt, err := pd.ParsePacket(cp.LinkType, cp.Data)
		if err != nil {
			continue
		}
		if alert := det.Observe(pkt, cp.Timestamp); alert != nil {
			fmt.Printf("[%s] score=%d %s signals=%s\n", alert.Confidence, alert.Score, alert.Flow, alert.Signals)
		}
	}

	// 3. Active server probe (Linux, requires CAP_NET_RAW).
	res, err := pd.Probe(context.Background(), "203.0.113.10:4567", pd.ProbeOptions{
		Timeout: 2 * time.Second,
	})
	if err == nil {
		fmt.Printf("probe verdict: %s\n", res.Verdict)
	}
}
```

## Detection Signals & Scoring

| Signal | Weight | Description |
| --- | ---: | --- |
| `syn_static_fingerprint` | 100 | `SYN` (`ack=0`) or `SYN\|ACK` (`ack=1`) with `seq=0`, `window=65535`, `data_offset=24`, options `0103030e` (supersedes single-side `zero_isn` + `phantun_syn_options`) |
| `zero_isn` | 45 (+40) | Raw `seq=0` on `SYN` / `SYN\|ACK`; `+40` when seen on both sides |
| `phantun_syn_options` | 55 | `SYN` / `SYN\|ACK` with `window=65535`, `data_offset=24`, options `0103030e` (catches randomized-ISN forks) |
| `handshake_exact_ack` | 15 | 3rd handshake `ACK` with `seq=1`, `ack=1`, `window=65535`, `data_offset=20` after a zero-ISN SYN |
| `constant_max_window` | 15 | >= 8 packets all with `window=65535` and all non-SYN packets having `data_offset=20` |
| `never_uses_psh` | 20 | >= 10 data segments and zero `PSH` flags |
| `ack_starvation` | 35 | >= 128 KiB (configurable) across >= 16 data segments in one direction without peer `Ack` advancing past burst start |
| `backwards_ack` | 40 | Non-SYN, non-RST `Ack` moves backwards in a direction (unsigned underflow on out-of-order packets) |
| `duplicate_seq_different_payload` | 35 | Reused `seq` in last 16 data segments of same direction with different length or FNV-1a hash (retransmissions ignored) |
| `bare_rst_teardown` | 10 | Established flow sees bare `RST` (`ack=0`) with no prior `FIN` |
| `wireguard_payload` | 30 | WireGuard Type 1 (148B), Type 2 (92B), Type 3 (64B), or >= 3 Type 4 Transport Data frames at TCP payload byte 0 |
| `local_forwarded_ttl` | 5 | `TTL=63` with `DF` (IPv4) or `HopLimit=63` (IPv6); corroborating only |

Confidence thresholds:

- `none`: `< 40`
- `low`: `40–69`
- `high`: `70–99`
- `definitive`: `>= 100`

## License

MIT — Copyright (c) 2026 Eric Lagergren.
