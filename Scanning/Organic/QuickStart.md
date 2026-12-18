# organicScan.py — Quick Start Guide

`organicScan.py` is a discovery front-end for `VibeScan.py`. It narrows a large target
space (a `/8`, or a big list of subnets) down to the *live* subnets **before** the
expensive VibeScan pipeline runs, so empty subnets never get scanned.

It has two modes:

| Mode | When to use | Trigger |
|------|-------------|---------|
| **Organic spread** | You're on the network and want to grow the target list outward from your own subnet — discover DNS servers, dump domains, probe gateways. | `--scope` (or no flags) |
| **List mode** | You already have a list of subnets/IPs and just want to prune the dead ones fast. | `-L/--list <file>` |

Both modes end the same way: the surviving **Hot + Warm** subnets are handed off to
`VibeScan.py`'s 5-phase pipeline (P1 discovery → P2 ping → P3 ports → P4 service → P5 NSE).
**Cold** subnets are parked to a file for a later slow sweep.

> **VibeScan.py is never modified** — organicScan imports its `process_single_target`.

---

## 1. Requirements

- Python 3
- `nmap` on `PATH` (VibeScan's pipeline drives it)
- **Optional but recommended:** `dnspython` (`pip install dnspython`) for fast, rate-limited
  batch DNS. Without it, the tool falls back to calling `dig` per query (slower, still works).
- `ip` / `ip route` (Linux) to auto-detect your local subnet and gateway.

Check the install:

```bash
python3 -c "import organicScan; print('OK')"; python3 -c "import dns.resolver"  # dnspython present
which nmap
```

Put both files in the same folder:

```
OrganicSweep/
├── VibeScan.py
├── organicScan.py
└── <your-subnet-list>.txt   # for list mode
```

---

## 2. Mode A — Organic spread

Start from your current subnet. No target file needed.

```bash
# Spread across your local /16 (the default when --scope is omitted)
python3 organicScan.py --write-subnets

# Spread across a specific supernet (e.g. the whole 10/8)
python3 organicScan.py -s 10.0.0.0/8 --write-subnets
```

What it does, step by step (two phases — organic first, then the accelerated TTL leftover sweep):

 **Phase 1 — Organic discovery**
1. Detects your local IP, gateway, and DNS servers (`/etc/resolv.conf`, `ip route`).
2. Infers the internal domain from the gateway's PTR record (recorded in the report).
3. Rate-limited **reverse-DNS** sweep over candidate /24s.
4. **Gateway/edge TCP probe** (`.1/.2/.3/.254`) — an RST/SYN-ACK proves the subnet is routed
   even when ICMP and DNS are silent.
5. Classifies every /24: **Hot** (DNS + gateway), **Warm** (one of them), **Cold** (neither).

**Phase 2 — TTL / route-inference leftover sweep (opt-in with `--ttl`)**
6. For the still-Cold subnets, runs the doc's third check: trace each /24's `.1` edge with a
    TTL budget sized from the distance to a known-live host (H+1 hops). If the edge router
    answers within budget, the subnet is **routed** even though DNS + gateway saw nothing
    (heavily filtered / silent edge). Those Cold subnets are promoted to **Warm**.
7. Runs VibeScan on Hot + Warm; writes Cold to `cold_subnets.txt`.

Example output:

```
[*] Scope        : 10.168.0.0/16
[*] Gateway      : 10.168.137.1
[*] DNS servers  : 10.35.4.5, 10.43.2.19
[*] Inferred dom : dominionnet.com
[*] Reverse-DNS sweep over scope 10.168.0.0/16 (rate 200/s) ...
[*] Gateway probe of N /24 edges ...
[*] After organic pass: 12 hot, 30 warm, 4054 cold
[*] TTL route-inference sweep: known-live=10.35.4.5 hop_budget=7, scanning up to 2000 cold /24s ...
[*] TTL check: 405 previously-cold /24 confirmed routed (now Warm); remaining cold=3649
[*] Final: 12 hot, 435 warm, 3649 cold
[*] Wrote hot_warm_subnets.txt (447) and cold_subnets.txt (3649)
--- starting VibeScan pipeline on 447 refined subnet(s) ...
```

---

## 3. Mode B — List mode (fast pruning)

You already have a subnet list (e.g. from router tables, a spreadsheet, a prior recon tool).
organicScan skips all DNS discovery and just runs the fast gateway/edge probe to drop empty
subnets, then hands survivors to VibeScan.

```bash
python3 organicScan.py -L Full_10dot_and_172dot_Network.txt --write-subnets
```

**How the list is read** (important):
- Any block **wider than /24** is expanded to all its /24s — a `/16` in the file yields all
  256 of its /24s, a `/10` yields ~65,536. This makes big files fully covered, nothing missed.
- Any block **smaller than /24** (`/25`–`/32`) collapses to its containing /24 (the gateway
  probe works at /24 granularity).
- Malformed lines (e.g. `10.72.10.72.192.0/24`) are logged and skipped — they don't crash it.
- `#` comment lines are ignored.

> **Cost warning:** a large list expands to many /24s, and list mode probes 8 edge IPs per /24.
> A ~43k-/24 file means ~345k socket probes (~3–5 min at the default concurrency). That is
> expected and safe — list mode sends **no DNS queries**, so it can't stress a DNS server.
> Set `--gw-timeout 0.3` for a snappier probe on trusted, low-latency segments.

---

## 4. Common options

| Flag | Default | Meaning |
|------|---------|---------|
| `-s, --scope CIDR` | local `/16` | Supernet to spread across (organic mode only). |
| `-L, --list FILE` | — | Preset subnet list to verify (list mode). |
| `-r, --dns-rate N` | `200` | Max DNS queries/sec. **Lower it** (e.g. `50`) to protect a fragile DNS server. |
| `--gw-ports LIST` | `22,80,443,135,139,389,445,3389,8000,8080` | Edge ports to probe for TCP state. |
| `--gw-timeout SECS` | `1.0` | Per-socket timeout for the gateway probe. |
| `--ttl` | off | Scope mode: after organic pass, run TTL/route-inference over cold leftovers to resurrect routed subnets. |
| `--max-unknowns N` | `2000` | Cap on cold /24s the TTL sweep probes. |
| `--ttl-max-hops N` | `12` | Max hop budget for TTL probes (bounds traceroute). |
| `--top-ports N` | `1000` | Passed to VibeScan Phase 1. |
| `--phase3 SPEC` | `-p-` | Passed to VibeScan Phase 3. |
| `--skip-ping-sweep` | off | Passed to VibeScan Phase 2. |
| `-j, --parallel-scans N` | `20` | VibeScan Phase 4/5 worker threads. |
| `-o, --output-dir DIR` | `.` | Where results + VibeScan output go. |
| `--scan-title NAME` | auto | Scan title / output folder name. |
| `--write-subnets` | off | Write `hot_warm_subnets.txt` + `cold_subnets.txt`. |
| `--report-file FILE` | none | Also write the final tracking report to `FILE` (it's always printed to the console). |
| `-v, --verbose` | off | DEBUG logging to stdout. |

---

## 5. Output files

- **`hot_warm_subnets.txt`** (with `--write-subnets`) — the subnets handed to VibeScan.
- **`cold_subnets.txt`** (with `--write-subnets`) — empty/unrouted subnets, parked for a later slow sweep.
- **`organicScan.log`** — the discovery run log (only written when not `--verbose`).
- **Final tracking report** — printed to the console at the end of every run; with `--report-file FILE`
  also written to `FILE`. It records the input-file status (list mode: lines read / valid / IPv6 /
  malformed / /24s expanded) and the discovery activity (organic mode: DNS servers, domain,
  reverse-swept /24s, hosts via PTR, gateway-routed, TTL probed + revived) plus the final
  Hot/Warm/Cold counts and how many subnets VibeScan actually scanned.

---

## 6. Minimal examples

```bash
# Fast test on a tiny list, no DNS, snappy probe
python3 organicScan.py -L small.txt -s 10.0.0.0/8 --gw-timeout 0.3 -j 2



# Full organic spread of the 10/8, gentle on DNS, then TTL-route-inference over cold leftovers
python3 organicScan.py -s 10.0.0.0/8 -r 50 --ttl --max-unknowns 3000 --write-subnets

# Big pre-built list, verify + write pruned lists (then run VibeScan yourself if you prefer)
python3 organicScan.py -L Full_10dot_and_172dot_Network.txt --write-subnets
```

---

## 7. Safety notes

- **DNS protection:** organicScan rate-limits every DNS query through a token bucket
  (`--dns-rate`). The companion doc, *Optimizing Nmap Network Scanning Speeds.md*, warns that an
  unthrottled `/8` reverse-DNS sweep can crash an internal DNS server. Keep `--dns-rate` at a
  sane level (100–300), or lower for a small Windows Server / BIND forwarder.
- **AXFR intentionally disabled:** zone transfers (`AXFR`) are no longer attempted. Most modern
  DNS servers refuse them (a no-op), and when they *do* work a full-zone transfer of every
  discovered domain is noisy and load-heavy. Hosts are instead discovered live by the
  rate-limited reverse-DNS sweep + gateway probe — same coverage, far lower footprint.
- **Gateway probe = outbound TCP** to your target edge IPs. It's the same class of activity as
  VibeScan's own Phase 1, just narrower (8 IPs per /24 vs. a full port scan).
- **TTL / route-inference (`--ttl`, scope mode only):** for each cold /24 it runs
  `traceroute` to the `.1` edge. `traceroute` is unprivileged and low-volume, but it *does*
  emit one trace per cold /24 (bounded by `--max-unknowns`). The hop budget is derived from a
  known-live host's hop count, so `--ttl-max-hops` upper-bounds how far each trace walks —
  keep it modest (8–16) on high-latency or lossy links.
