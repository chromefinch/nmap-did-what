# organicScan.py — Quick Start Guide

`organicScan.py` is a fast, cross-platform (Linux & macOS) discovery front-end for `VibeScan.py`. It narrows large private supernets (up to `/8`) or preset VLAN lists down to live `/24`s **before** deep Nmap scanning runs, so dead subnets are never wasted on expensive scans.

It supports two modes:

| Mode | When to use | Trigger |
|---|---|---|
| **Organic spread** | Grow outward from your local subnet using zone-pruned reverse DNS + active discovery. | `--scope` (or no flags) |
| **List mode** | Verify and prune an existing list of VLANs/subnets/IPs (skips DNS). | `-L/--list <file>` |

Hot + Warm subnets are handed off to `VibeScan.py` (unless `--discover-only` is set); Cold subnets can be written to `cold_subnets.txt` with `--write-subnets`.

---

## 1. Requirements

- **Python 3**
- **`nmap`** on `PATH` (required)
- **Optional accelerators (recommended for speed):**
  - **`masscan`** (best for `/16`–`/8` discovery & Phase 3 when running with `sudo`/root):
    - macOS: `brew install masscan`
    - Debian/Ubuntu: `sudo apt install masscan`
  - **`rustscan`** (fast unprivileged Phase 3 port scanner):
    - macOS: `brew install rustscan`
- **Optional Phase 6 web tools (enabled with `--web-enum`, `--whatweb`, or `--nikto`):**
  - macOS: `brew install nikto` (if `whatweb` is unavailable on macOS, `--web-enum` gracefully skips WhatWeb with a single notice and still runs Nikto)
  - Debian/Ubuntu: `sudo apt install whatweb nikto`
- **Optional Python extras:**
  - `dnspython` (`pip install dnspython`) — faster rate-limited DNS & `NXDOMAIN` zone pruning (falls back to `dig` if absent).
  - Terminal colors work natively via ANSI escape codes (`colorama` is optional).

Check your setup:

```bash
python3 -c "import organicScan; print('OK')"
which nmap masscan rustscan
```

---

## 2. Mode A — List Mode (Recommended for Known VLANs / Home Labs)

Create a text file with one CIDR or IP per line (`#` comments and non-CIDR label lines are safely skipped):

```text
# Home lab VLANs
192.168.99.0/24
192.168.2.0/24
192.168.68.0/24
10.2.12.0/24
172.16.8.0/24
10.138.128.0/18
```

> **RFC1918 safety guard:** Non-private (public) IPv4 ranges are automatically skipped unless you explicitly pass `--allow-public`.

### Step 1: Test discovery only (fast dry-run before Nmap Phase 4/5)

```bash
# With root/sudo (uses masscan full-scope + nmap RST edge fallback if masscan is installed)
sudo python3 organicScan.py -L my_subnets.txt --discover-only --write-subnets --scan-rate 2000

# Without root (uses nmap -sn edge discovery automatically)
python3 organicScan.py -L my_subnets.txt --discover-only --write-subnets
```

### Step 2: Run full inventory scan (optionally add `--web-enum` for WhatWeb + Nikto)

Output directories (`-o ./results`) are created automatically, and every stage displays live progress bars, ETAs, and 5-second heartbeats showing active targets:

```bash
# Core Nmap inventory
sudo python3 organicScan.py -L my_subnets.txt --scan-title home_lab -o ./results --scan-rate 2000 --write-subnets

# Include Phase 6 WhatWeb fingerprinting + Nikto checks on found HTTP/HTTPS services
# (gracefully skips WhatWeb if not installed, while still running Nikto)
sudo python3 organicScan.py -L my_subnets.txt --scan-title home_lab -o ./results --scan-rate 2000 --web-enum
```

How list expansion works:
- Blocks wider than `/24` (e.g., `/18`, `/16`) are expanded into their constituent `/24`s and deduplicated.
- Blocks narrower than `/24` (`/25`–`/32`) collapse to their containing `/24`.
- Duplicate `/24`s are probed only once.

---

## 3. Mode B — Organic Spread (Discovering Unknown Subnets in a Supernet)

Start from your current interface (auto-detected via `ip route` on Linux or `route`/`ifconfig`/`scutil` on macOS):

```bash
# Spread across your local /16 (default when --scope is omitted)
sudo python3 organicScan.py --write-subnets --discover-only

# Spread across 10.0.0.0/8 using zone-pruned DNS + masscan + TTL leftover check
sudo python3 organicScan.py -s 10.0.0.0/8 -r 100 --dns-mode zone-prune --scan-rate 3000 --ttl --write-subnets
```

What happens in Organic mode:
1. Detects local IP, gateway, subnet, and DNS servers.
2. Runs rate-limited reverse DNS with `--dns-mode zone-prune` (default): checks each `/24` reverse zone first and skips `NXDOMAIN` zones in 1 query instead of 254.
3. Runs active discovery (`--discovery-engine auto`):
   - **Root + `masscan`:** sweeps all IPs in collapsed CIDRs on `--gw-ports` + ICMP `--ping`, then runs an RST-aware `nmap -sn` check on remaining Cold `/24` edges.
   - **No root / no `masscan`:** runs `nmap -sn` against `/24` edges (or Python sockets via `--discovery-engine socket`).
4. Optionally runs `--ttl` route-inference over remaining Cold `/24`s to promote routed-but-silent subnets to **Warm**.
5. Hands **Hot + Warm** subnets to `VibeScan.py`, which defaults to **accuracy-first Nmap** on confirmed-live subnets (running full Phase 1 + adaptive `-T4 --max-retries 2` Phase 3 so no odd-port or IoT services are dropped, plus batched per-host Phase 5 NSE).

---

## 4. Common Options

| Flag | Default | Meaning |
|---|---|---|
| `-s, --scope CIDR` | local `/16` | Target supernet for organic mode (RFC1918 enforced unless `--allow-public`). |
| `-L, --list FILE` | — | List mode: verify & prune subnets from `FILE` (skips DNS). |
| `--discover-only` | off | Stop after discovery, report, and subnet file output (skip VibeScan). |
| `--discovery-engine` | `auto` | Active subnet discovery backend: `auto` (`masscan` if root + RST edge fallback), `masscan`, `nmap`, or `socket`. |
| `--port-scanner` | `nmap` | Phase 3 port scanner for VibeScan: `nmap` (default for maximum accuracy), or opt-in `masscan`, `rustscan`, `auto`. |
| `--scan-rate N` | `2000` | Packet rate (pps) for `masscan` discovery / `nmap` edge discovery (auto-capped per host if `masscan` is opted into for Phase 3). |
| `--fast-skip-p1` | off | Skip VibeScan Phase 1 on subnets with Masscan hits (faster, may miss odd-port/ICMP-silent hosts). |
| `--web-enum` | off | Phase 6: run both WhatWeb and Nikto against discovered HTTP/HTTPS services. |
| `--whatweb` | off | Phase 6a: run WhatWeb (`--aggression 1`) on discovered HTTP/HTTPS services. |
| `--nikto` | off | Phase 6b: run Nikto (`-Format json`) on discovered HTTP/HTTPS services. |
| `--nikto-maxtime` | `3m` | Max scan time per target URL for Nikto. |
| `--nikto-workers` | `4` | Max concurrent Nikto workers. |
| `--dns-mode MODE` | `zone-prune` | Organic DNS strategy: `zone-prune`, `edge-only`, `full`, or `off`. |
| `-r, --dns-rate N` | `200` | Max DNS queries/sec (lower to `50` for fragile internal DNS servers). |
| `--gw-ports LIST` | `22,80,443,135,139,389,445,3389,8000,8080` | TCP ports probed during active discovery. |
| `--gw-timeout SECS` | `1.0` | Per-socket timeout when using `--discovery-engine socket`. |
| `--ttl` | off | Scope mode: run traceroute TTL route-inference over cold leftovers. |
| `--max-unknowns N` | `2000` | Cap on cold `/24`s probed by `--ttl`. |
| `--ttl-max-hops N` | `12` | Max hop budget for `--ttl`. |
| `--top-ports N` | `1000` | Passed to VibeScan Phase 1 (skipped on Masscan fast-path). |
| `--phase3 SPEC` | `-p-` | Passed to VibeScan Phase 3 (or `skip`). |
| `--skip-ping-sweep` | off | Passed to VibeScan Phase 2. |
| `-j, --parallel-scans N` | `20` | VibeScan Phase 4/5 concurrent host workers. |
| `-o, --output-dir DIR` | `.` | Output directory for subnet lists and VibeScan XMLs. |
| `--scan-title NAME` | auto | Prefix/title for VibeScan output files. |
| `--write-subnets` | off | Write `hot_warm_subnets.txt` and `cold_subnets.txt`. |
| `--allow-public` | off | Allow non-RFC1918 ranges (use only on explicitly authorized scopes). |
| `--report-file FILE` | none | Also save the final tracking report to `FILE`. |
| `-v, --verbose` | off | DEBUG logging to stdout. |

---

## 5. Importing Results to Grafana

After a scan completes, batch-import all Phase 4 and Phase 5 XMLs into SQLite in a single transaction:

```bash
cd ../../data
python3 UnifiedSecurityImporter.py --db nmap_results.db --dir ../Scanning/Organic/results
```

Then start Grafana (`cd ../grafana-docker && docker compose up -d`) and open `http://127.0.0.1:3000`.

---

## 6. Safety & Tuning Notes

- **Accuracy vs. speed split:** Masscan is used by default **only** to rip through dead/inaccessible `/24`s (`--discovery-engine auto` with `--retries 2 --wait 5` + RST-aware `nmap -sn` fallback). Once a `/24` is confirmed live, `VibeScan.py` defaults to adaptive Nmap (`--port-scanner nmap`, `--max-retries 2`) so embedded/IoT devices and inter-VLAN firewalls don't drop open ports.
- **Rate limiting:** On 1G switches, `--scan-rate 2000`–`5000` pps uses <0.5% link bandwidth; keep it conservative (`1000`–`3000` pps) across VPN tunnels or stateful firewalls.
- **DNS protection:** `--dns-mode zone-prune` + `--dns-rate` prevents overwhelming internal DNS servers on large `/8` or `/16` scopes.
- **Private scope default:** Public IP ranges are skipped by default; pass `--allow-public` only when you own/are authorized to scan the target range.
