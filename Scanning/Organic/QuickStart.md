# organicScan.py — Quick Start Guide

`organicScan.py` is a fast Kali Linux discovery front-end for `VibeScan.py`. It narrows large private supernets (up to `/8`) or preset VLAN lists down to live `/24`s **before** deep Nmap scanning runs, so dead subnets never waste scan time or firewall states.

It supports two modes:

| Mode | When to use | Trigger |
|---|---|---|
| **List mode** | Verify and prune a known list of VLANs/subnets/IPs (skips DNS). | `-L/--list <file>` |
| **Organic spread** | Grow outward from your local subnet using zone-pruned reverse DNS + active discovery. | `--scope` (or no flags) |

Hot + Warm subnets are handed off to `VibeScan.py` (unless `--discover-only` is set); Cold subnets can be written to `cold_subnets.txt` with `--write-subnets`. Every phase displays live progress bars, ETAs, and 5-second heartbeats showing active targets.

---

## How the Scan Phases Work

Each phase narrows the target set for the next so dead IPs and closed ports never waste scan time or firewall states:

| Phase | Tool / Mode | What It Does | Output / Downstream Use |
|---|---|---|---|
| **Pre-Scan (Organic Spread)** | `organicScan.py` (DNS `zone-prune` + Masscan/Nmap edge probe + optional `--ttl`) | Prunes dead/unrouted `/24`s across a supernet (`-s`) or VLAN list (`-L`) into **Hot**, **Warm**, and **Cold** buckets. | `hot_warm_subnets.txt`, `cold_subnets.txt`, tracking report |
| **Phase 1 — Initial Host Discovery** | Standard: Nmap `--top-ports 1000` (`-Pn`)<br>`--firewall-friendly`: Nmap `-sn` multi-probe + RST-storm filter | Discovers live IPs inside each Hot/Warm `/24` and unions any Masscan-discovered hosts. `--firewall-friendly` uses ~14 probes/IP instead of 1,000 SYNs to avoid OPNsense/pfSense state-table exhaustion. | Feeds live IP list into Phases 2–3 |
| **Phase 2 — Ping Sweep** | Nmap `-sn` *(skipped with `--skip-ping-sweep` or `--firewall-friendly`)* | Catches ICMP/ARP-responsive hosts that did not answer any top-1,000 TCP port. | Merged into live IP list for Phase 3 |
| **Phase 3 — Full Port Discovery** | Default `auto`: **RustScan** normally (falls back to Nmap if missing), **adaptive Nmap `-p-`** under `--firewall-friendly` *(Masscan opt-in only)* | Scans **all 65,535 TCP ports** (or custom `--phase3` spec, e.g., `--top-ports 5000`) **only on live hosts** from Phases 1–2. | Exact `IP -> open ports` map for Phase 4 |
| **Phase 4 — Deep Service & OS Scan** | Nmap `-A` (root) / `-sV -sC` (unprivileged), `-j` workers | Fingerprints **only open ports per live IP** to collect service banners, versions, CPEs, OS detection, MAC/vendor, and default NSE scripts. | `*_phase4_DeepScan_HOST_<ip>.xml` *(imported into SQLite)* |
| **Phase 5 — Batched Targeted NSE** | Nmap `--script` (1 batched run per host), `-j` workers | Reads Phase 4 services and runs tailored read-only NSE checks per host (HTTP headers/methods/titles, TLS certs/ciphers, SMBv1/signing/OS info, SSH auth/algos, open DBs, etc.). | `*_phase5_NSE_HOST_<ip>.xml` *(merged onto Phase 4 SQLite rows)* |
| **Phase 6 — Web & Headless Enumeration** *(on by default)* | **6a** WhatWeb + **6c** Nuclei (`--web-enum`, default ON)<br>**6d** `fingerprintx` (`--fingerprintx`, default ON)<br>**6b** Nikto *(opt-in `--nikto`)* | Runs Nuclei + WhatWeb on verified HTTP/HTTPS services and Praetorian `fingerprintx` on non-web/headless ports (DBs, SSH, SMB, RDP, MQTT, Modbus, IPMI, RTSP, SNMP, gRPC), gracefully skipping any missing binary. Automatically breaks out into detached `tmux` windows **immediately after Phase 4** (in reverse IP order to run concurrently with Phase 5 NSE; pass `--no-phase6-tmux`, `--no-web-enum`, or `--no-fingerprintx` to opt out). | `*_phase6_nuclei_*.jsonl`, `*_phase6_whatweb_*.json`, `*_phase6_fingerprintx_*.jsonl` *(imported into SQLite)* |

> **Resumable by design:** Every phase skips hosts/URLs whose output file already exists (unless `-f/--force-overwrite` is passed), and you can batch-import results into SQLite/Grafana even while a multi-subnet scan is still running.

---

## 1. Requirements (Kali Linux)

Install core & optional tools on Kali Linux:

```bash
sudo apt update && sudo apt install -y \
  nmap masscan whatweb nuclei nikto tmux python3-dnspython
nuclei -ut
```

- **Required:** Python 3 and `nmap` on `PATH`.
- **Discovery & port accelerators:**
  - **`masscan`** — used across the board for fast Phase 0 subnet discovery with `sudo`/root (`sudo apt install masscan`).
  - **`rustscan`** — default Phase 3 port scanner when `--firewall-friendly` is not set (install via `sudo apt install rustscan` or GitHub `.deb` release; gracefully falls back to `nmap` if absent).
- **Phase 6 web & headless tools:**
  - **`nuclei` + `whatweb`** — enabled via `--web-enum` (auto-breaks out into detached `tmux` windows right after Phase 4; any missing binary is skipped gracefully).
  - **`fingerprintx`** — optional Phase 6d headless/non-web protocol fingerprinter (`go install github.com/praetorian-inc/fingerprintx/cmd/fingerprintx@latest`).
  - **`nikto`** — optional legacy Phase 6b (`--nikto`).
- **Optional Python extras:**
  - `python3-dnspython` — faster rate-limited DNS & `NXDOMAIN` zone pruning (falls back to `dig` if absent).
  - Terminal colors work natively via ANSI escape codes (`colorama` is not required).

Check your setup:

```bash
python3 -c "import organicScan; print('OK')"
which nmap masscan rustscan nuclei whatweb fingerprintx tmux
```

---

## 2. Use-Case Recipes (Copy-Paste Examples)

### Use Case 1: Standard Full Inventory Scan (Batteries Included)
Out of the box, one simple command runs **Masscan subnet discovery → host discovery → RustScan (or Nmap fallback) full 65,535-port discovery → Deep `-A` Service/OS scan → detached `tmux` Phase 6 (Nuclei + WhatWeb + `fingerprintx`) right after Phase 4 → Batched Targeted NSE**:

```bash
sudo python3 organicScan.py -L ~/lab_subnets.txt \
  --scan-title lab_scan -o ~/results_$(date +%F)
```

- Add `--subnet-batch 4` on small/sparse multi-VLAN labs to keep `-j 20` Phase 4/5 workers busy across 4 `/24`s at once.
- Add `--phase6-tmux-wait` if you want the command to wait until the background `tmux` Phase 6 workers finish draining (handy before chaining `UnifiedSecurityImporter.py`).
- For faster **weekly/routine** runs (top 5,000 ports instead of all 65,535):

```bash
sudo python3 organicScan.py -L ~/lab_subnets.txt \
  --scan-title lab_weekly -o ~/results_$(date +%F) \
  --phase3 "--top-ports 5000"
```

---

### Use Case 2: Fast Dry-Run (Discover Live Subnets Only — No Deep Scans Yet)
Great for validating a new VLAN list or measuring how many `/24`s are alive before committing to a full scan:

```bash
sudo python3 organicScan.py -L ~/lab_subnets.txt \
  --discover-only --write-subnets
```

Outputs `hot_warm_subnets.txt`, `cold_subnets.txt`, and the summary report without launching VibeScan.

---

### Use Case 3: Customizing Phase 6 (Nuclei / WhatWeb / `fingerprintx` / Optional Nikto)
Nuclei, WhatWeb, and `fingerprintx` are all **on by default** (any missing binary is skipped gracefully). You can opt out or add legacy Nikto anytime:

```bash
# Nmap-only inventory (disable Phase 6 web & headless checks)
sudo python3 organicScan.py -L ~/lab_subnets.txt \
  --scan-title nmap_only -o ~/results_$(date +%F) \
  --no-web-enum --no-fingerprintx

# Add legacy Nikto alongside the default Nuclei + WhatWeb + fingerprintx
sudo python3 organicScan.py -L ~/lab_subnets.txt \
  --scan-title full_with_nikto -o ~/results_$(date +%F) \
  --nikto --nikto-maxtime 2m --nikto-workers 3
```

---

### Use Case 4: Enterprise `/8` Supernet (`10.0.0.0/8`) Organic Discovery
Discover unknown live subnets across a huge private address space without overwhelming internal DNS servers:

```bash
# Step 1: Discover and save live subnets first (gentle DNS rate + zone pruning + TTL check)
sudo python3 organicScan.py -s 10.0.0.0/8 \
  -r 100 --dns-mode zone-prune \
  --scan-rate 3000 --ttl --max-unknowns 3000 \
  --write-subnets --discover-only -o ./corp_discovery --report-file ./corp_report.txt

# Step 2: Review hot_warm_subnets.txt, then scan the survivors
sudo python3 organicScan.py -L ./corp_discovery/hot_warm_subnets.txt \
  --scan-title corp_q1 -o ~/corp_results_$(date +%F)
```

---

### Use Case 5: Fragile IoT VLANs, VPN Tunnels, or Slow WAN Links
Extra-gentle pacing and wider RTT timeouts so low-power IoT devices (cameras, printers, ESP32s) and VPN tunnels never drop packets:

```bash
sudo python3 organicScan.py -L ~/iot_and_vpn.txt \
  --scan-title iot_gentle -o ~/results_$(date +%F) \
  --latency-profile vpn --scan-rate 500 --max-rate 250 --max-hostgroup 2 \
  --phase3 "--top-ports 1000" -j 8
```

---

### Use Case 6: Unprivileged Scan (No `sudo` / Non-Root)
Runs cleanly without root privileges—automatically uses `nmap -sn` TCP-connect edge discovery, RustScan for fast Phase 3 port discovery, and Nmap `-sT` / `-sV -sC` (skipping `-O`):

```bash
python3 organicScan.py -L ~/lab_subnets.txt \
  --scan-title unpriv_lab -o ~/results_$(date +%F)
```

---

### Use Case 7: Resuming an Interrupted Scan
Every phase checks for existing output files before running. If you Ctrl-C a long campaign or lose SSH, simply **re-run the exact same command** (same `--scan-title` and `-o` directory)—completed phases, hosts, and URLs are skipped automatically and scanning picks up where it left off.

---

### Use Case 8: Watching Phase 6 Live in `tmux` (Default)
Nuclei, WhatWeb, and `fingerprintx` **automatically** break out into a detached campaign `tmux` session (`p6_<title>`) with one bounded-concurrency worker window per tool **immediately after Phase 4** (in reverse IP order so it overlaps safely with Phase 5 NSE). Pass `--no-phase6-tmux` if you prefer inline sequential Phase 6:

```bash
sudo python3 organicScan.py -L ~/lab_subnets.txt \
  --scan-title lab_scan -o ~/results_$(date +%F)
# Add --phase6-tmux-wait if you want the main script to wait until all queued Phase 6 checks finish
# Or pass --no-phase6-tmux to disable tmux breakout and run Phase 6 inline after Phase 5
```

#### Quick `tmux` Cheat Sheet *(also printed at launch, inside each worker window, and at campaign end)*
```bash
sudo tmux attach -t p6_home_lab        # Attach to watch live (omit sudo if non-root)
sudo tmux kill-session -t p6_home_lab  # Stop background Phase 6 workers early if needed

# Replay Phase 6 on an existing results folder (without re-running Nmap Phases 1-5):
sudo python3 VibeScan.py --replay-phase6 ~/results_2026-12-19 --phase6-tmux-wait
```
Once attached (prefix is **`Ctrl-b`**):
- **`Ctrl-b w`** — Window list (pick `nuclei`, `whatweb`, `fingerprintx`, or `nikto`)
- **`Ctrl-b n`** — Next window
- **`Ctrl-b p`** — Previous window
- **`Ctrl-b d`** — Detach (leaves the scans running in the background)
- **`Ctrl-b [`** — Scroll / copy mode (use arrows or `PgUp`/`PgDn`, press **`q`** to exit)
- Per-tool worker logs are also written to `<output_dir>/.phase6_queue/worker_<tool>.log`.

---

## 3. Common Options Reference

| Flag | Default | Meaning |
|---|---|---|
| `-s, --scope CIDR` | local `/16` | Target supernet for organic mode (RFC1918 enforced unless `--allow-public`). |
| `-L, --list FILE` | — | List mode: verify & prune subnets from `FILE` (skips DNS). |
| `--discover-only` | off | Stop after discovery, report, and subnet file output (skip VibeScan). |
| `--discovery-engine` | `auto` | Active subnet discovery backend: `auto` (`masscan` if root + RST edge fallback), `masscan`, `nmap`, or `socket`. |
| `--port-scanner` | `auto` | Phase 3 port scanner: `auto` (**RustScan** normally, **adaptive Nmap** under `--firewall-friendly`), or explicit `nmap`, `rustscan`, `masscan`. |
| `--scan-rate N` | `2000` | Packet rate (pps) for `masscan` discovery / `nmap` edge discovery (auto-capped per host if `masscan` is opted into for Phase 3). |
| `--firewall-friendly` | off | Stateful-firewall safe mode: keeps Masscan for subnet discovery, runs host-discovery-first + RST-storm filter (~75× fewer dead-IP states), and uses adaptive Nmap for Phase 3 port discovery. |
| `--max-rate N` | none | Hard packet-rate ceiling (pps) passed to Nmap `--max-rate` and discovery. |
| `--max-hostgroup N` | none | Max hosts scanned simultaneously per Nmap Phase 1/3 batch. |
| `--latency-profile MODE` | `lan` | Nmap RTT timeout profile: `lan` (150–500ms), `vpn` (300–1000ms), or `wan` (500–2000ms) for high-latency links. |
| `--max-rtt-timeout TIME` | none | Explicit override for Nmap `--max-rtt-timeout` across discovery and Phases 1/3/4 (e.g. `1200ms`). |
| `--edge-octets LIST` | `1,2,3,4,10,100,250,253,254` | Last octets probed per `/24` during edge discovery (local gateway's last octet is also auto-included). |
| `--fast-skip-p1` | off | Skip VibeScan Phase 1 on subnets with Masscan hits (faster, may miss odd-port/ICMP-silent hosts). |
| `--dns-mode MODE` | `zone-prune` | Organic DNS strategy: `zone-prune` (skips `NXDOMAIN` `/24`s), `edge-only`, `full`, or `off`. |
| `-r, --dns-rate N` | `200` | Max DNS queries/sec (lower to `50`–`100` for fragile internal DNS servers). |
| `--gw-ports LIST` | `22,80,443,135,139,389,445,3389,8000,8080` | TCP ports probed during active discovery. |
| `--gw-timeout SECS` | `1.0` | Per-socket timeout when using `--discovery-engine socket`. |
| `--ttl` | off | Scope mode: run traceroute TTL route-inference over cold leftovers. |
| `--max-unknowns N` | `2000` | Cap on cold `/24`s probed by `--ttl`. |
| `--ttl-max-hops N` | `12` | Max hop budget for `--ttl`. |
| `--top-ports N` | `1000` | Passed to VibeScan Phase 1 (standard mode). |
| `--phase3 SPEC` | `-p-` | Passed to VibeScan Phase 3 (e.g., `-p-`, `"--top-ports 5000"`, or `skip`). |
| `--skip-ping-sweep` | off | Skip VibeScan Phase 2 (standard mode). |
| `-j, --parallel-scans N` | `20` | VibeScan Phase 4/5/6a concurrent host workers. |
| `--web-enum` / `--no-web-enum` | **on** | Phase 6: run **Nuclei + WhatWeb** (gracefully skips any missing binary) against discovered HTTP/HTTPS services. Pass `--no-web-enum` to disable. |
| `--whatweb` | off | Phase 6a: explicitly enable WhatWeb (`--aggression 1`) even when `--no-web-enum` is set. |
| `--nikto` | off | Phase 6b *(opt-in legacy)*: run Nikto (`-Format json`) on discovered HTTP/HTTPS services (excluded from `--web-enum` due to SPA false positives). |
| `--nikto-maxtime TIME` | `3m` | Max scan time per target URL for Nikto. |
| `--nikto-tuning SPEC` | `123b` | Nikto `-Tuning` categories (`123b` = files/misconfig/info/software; `all` for every test). |
| `--nikto-workers N` | `4` | Max concurrent Nikto workers. |
| `--nuclei` | off | Phase 6c: explicitly enable Nuclei even when `--no-web-enum` is set. |
| `--nuclei-tags SPEC` | `tech,panel,misconfig,exposure,iot` | Nuclei `-tags` filter (`dos,fuzz,intrusive,brute-force` are always excluded). |
| `--nuclei-severity SPEC` | `info,low,medium,high,critical` | Nuclei `-severity` filter (includes `info` for tech/panel version extraction). |
| `--nuclei-rate-limit N` | `25` | Max HTTP requests/sec per Nuclei worker. |
| `--nuclei-workers N` | `4` | Max concurrent Nuclei workers. |
| `--fingerprintx` / `--no-fingerprintx` | **on** | Phase 6d: run Praetorian `fingerprintx --json` on non-web/headless open ports (gracefully skipped if not installed; pass `--no-fingerprintx` to disable). |
| `--fingerprintx-timeout MS` | `2000` | Per-target probe timeout in milliseconds for `fingerprintx`. |
| `--phase6-tmux` / `--no-phase6-tmux` | **on** | Break Phase 6 (Nuclei/WhatWeb/`fingerprintx`/Nikto) out into a detached tmux session (`p6_<title>`) right after Phase 4 (default on when `tmux` is installed; pass `--no-phase6-tmux` to run inline). |
| `--phase6-tmux-wait` | off | Wait at the end of the campaign until all queued tmux workers finish draining. |
| `--subnet-batch N` | `1` | `/24`s pooled together for Phases 4–6 (`1` = strict per-`/24` freshness for massive `/8` runs; `3`–`6` fills idle workers on sparse VLANs). |
| `-o, --output-dir DIR` | `.` | Output directory (auto-created if missing). |
| `--scan-title NAME` | auto | Prefix/title for VibeScan output files. |
| `--write-subnets` | off | Write `hot_warm_subnets.txt` and `cold_subnets.txt`. |
| `--allow-public` | off | Allow non-RFC1918 ranges (use only on explicitly authorized scopes). |
| `-f, --force-overwrite` | off | Re-run VibeScan phases even if cached output files already exist. |
| `--report-file FILE` | none | Also save the final tracking report to `FILE`. |
| `-v, --verbose` | off | DEBUG logging to stdout. |

### Choosing a `--dns-mode` (Organic / Scope Mode)

`--dns-mode` controls how reverse-DNS (PTR) discovery runs in **Organic/Scope mode** (`-s 10.0.0.0/8` or default local `/16` without `-L`). *(List mode `-L` always skips DNS discovery.)*

How **`zone-prune`** (default) works: for each `/24` (e.g., `10.42.17.0/24`), `organicScan.py` sends **1 `SOA` query** for `17.42.10.in-addr.arpa` first:
- **`NXDOMAIN`:** Per DNS rules (RFC 1034 / RFC 8020), nothing exists anywhere underneath that `/24` subtree—all 254 IP PTR lookups are skipped immediately (**254× fewer queries, zero missed PTRs**).
- **`NOERROR`** (SOA answer or `NODATA` empty non-terminal when reverse zones are delegated at `/16` or `/8`): PTR records may exist inside, so all 254 IPs are swept at `--dns-rate`.
- **Timeout / Error:** Treated conservatively as `unknown` and swept normally.

Comparison on a **`/8` (65,536 `/24`s = 16.6M IPs)** at default `--dns-rate 200`/s assuming ~100 `/24`s have DNS records:

| Mode | Queries per `/24` | Est. Queries (`/8`) | Est. Time (`200/s`) | When to Use |
|---|---|---|---|---|
| **`zone-prune`** *(default)* | 1 `SOA`; 254 PTRs only if not `NXDOMAIN` | ~91,000 | **~7.5 min** | Standard AD / BIND / Unbound DNS—fast with full PTR coverage. |
| **`edge-only`** | 6 PTRs only (`.1–.4`, `.253–.254`) | ~393,000 | **~33 min** | DNS servers that return `NOERROR` for empty `/24`s (`pruned empty zones: 0` in the report). |
| **`full`** | All 254 usable IPs | 16,646,144 | **~23 hours** | Small scopes (`/16` ≈ 5.4 min) or brute-force PTR sweeps. |
| **`off`** | 0 | 0 | **0 sec** | Networks with no internal reverse DNS or zero-DNS-load runs (Masscan/Nmap/TTL only). |

> **Tip:** Check `DNS mode : zone-prune (pruned empty zones: N)` in the final tracking report—if `N` is `0` on a mostly-empty scope, switch to `--dns-mode edge-only` or `--dns-mode off`.

---

## 4. Importing Results, Enriching CVEs / EOL & Viewing Grafana

After a scan completes (or even mid-campaign on already-finished subnets), batch-import all Phase 4/5 Nmap XMLs and Phase 6 WhatWeb/Nikto JSONs, run the zero-extra-packet CVE/KEV + `endoflife.date` enrichers, and launch Grafana:

```bash
cd ../../data
python3 UnifiedSecurityImporter.py --db nmap_results.db --dir ../Scanning/Organic/results

# Enrich discovered services, HTTP/SMB NSE, WhatWeb & Nuclei versions (cached in SQLite)
# Optional: export NVD_API_KEY="your-free-key" for 10x faster first-time NVD queries
python3 cve_enricher.py --db nmap_results.db --services-only --min-cvss 4.0
python3 eol_enricher.py --db nmap_results.db

cd ../grafana-docker
docker compose up -d
```

Open **`http://127.0.0.1:3000`** (`admin` / `admin`) to browse all **7 auto-provisioned dashboards** (Asset Inventory & Drift, Security Posture & Quick Wins, Web Attack Surface, Host Deep-Dive, Exposed Management/RTSP/VoIP/Printers, CVE & CISA KEV, and Software & OS End-of-Life). See [../../data/QuickStart.md](../../data/QuickStart.md) for offline/air-gapped enrichment and cron recipes.

---

## 5. OPNsense / pfSense Stateless Rule (Zero FW States)

If you scan across internal VLANs through OPNsense/pfSense and want **zero** PF state-table pressure without throttling scan speed:

1. Create an alias `RFC1918_Internal` (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) under **Firewall → Aliases**.
2. **Outbound rule** on the scanner's interface (**Firewall → Rules → LAN**, placed **above** your default allow rule):
   - Action: `Pass` | Protocol: `Any` | Source: `<scanner-ip>/32` | Destination: `RFC1918_Internal`
   - **Advanced Features → State Type:** **`None`** *(never apply `None` to WAN/NAT traffic)*
3. **Return-traffic rule** (**Firewall → Rules → Floating**, Quick: checked):
   - Direction: `in` | Interfaces: target internal VLANs | Action: `Pass` | Protocol: `Any`
   - Source: `RFC1918_Internal` | Destination: `<scanner-ip>/32` | **State Type:** **`None`**

*(Alternative without stateless rules: set **Firewall → Settings → Advanced → Firewall Optimization** to **`aggressive`** and run `organicScan.py` with `--firewall-friendly`.)*

---

## 6. Safety Notes

- **RFC1918 default:** Public IP ranges are skipped by default in both list and scope modes; pass `--allow-public` only for explicitly authorized ranges.
- **Accuracy vs. speed:** Masscan is used by default **only** to rip through dead `/24`s; confirmed-live subnets default to adaptive Nmap (`--port-scanner nmap`, `--max-retries 2`) so embedded/IoT hosts and firewalls don't drop open ports.
- **DNS protection:** `--dns-mode zone-prune` + `--dns-rate` prevents overwhelming internal DNS servers on large `/8` or `/16` scopes.
