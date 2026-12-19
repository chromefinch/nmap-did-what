# Organic Discovery & VibeScan — Architecture & Theory

This directory implements a two-layer, open-source network inventory pipeline:

1. **`organicScan.py`** — fast Kali Linux subnet discovery and pruning front-end. It narrows large RFC1918 supernets (up to `/8`) or preset subnet lists down to confirmed live `/24`s before handing them off.
2. **`VibeScan.py`** — a 6-phase, memory-bounded reconnaissance and inventory pipeline backed by `nmap`, with optional `masscan` or `rustscan` acceleration for Phase 3 all-port discovery, per-host batched Phase 5 NSE enumeration, and optional Phase 6 WhatWeb/Nikto web checks.

```
organicScan.py (Prune dead space first)
  Local context (Linux ip + /etc/resolv.conf)
     │
     ├─► DNS discovery (optional, organic mode)
     │      └─ zone-prune SOA check skips NXDOMAIN /24s (up to 254x fewer queries)
     │
     ├─► Active subnet discovery (--discovery-engine auto|masscan|nmap|socket)
     │      ├─ masscan full-scope SYN + ICMP (--ping) on collapsed CIDRs (when root)
     │      └─ RST-aware nmap -sn edge sweep on remaining Cold /24s (catches silent/RST edges)
     │
     └─► Optional TTL / route-inference leftover check (--ttl)
            │
            ▼ Hot + Warm /24s (plus pre-discovered hosts unioned into Phase 1)
VibeScan.py (Per-subnet inventory pipeline — accuracy over speed on live /24s)
  Phase 1              Phase 2        Phase 3                         Phase 4          Phase 5          Phase 6 (opt-in)
  top-ports discovery → ping sweep →  all-port scan                →  deep scan    →   batched NSE  →   WhatWeb & Nikto
  (nmap -T4, union)    (nmap -sn)     (nmap default; masscan/rs opt)  (-A / -sV -sC)   (1 nmap/host)    (HTTP/HTTPS only)
```

---

## 1. `organicScan.py` — Discovery Front-End

### RFC1918 Safety Guard
By default, `organicScan.py` enforces private-address safety (`is_rfc1918`) across both scope mode and list mode, automatically skipping public IPv4 blocks outside `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16` unless `--allow-public` is explicitly supplied.

### Reverse-DNS Zone Pruning (`--dns-mode`)
A naive `/8` reverse-DNS sweep issues ~16.6M PTR queries (nearly a day at 200 queries/sec). `organicScan.py` rate-limits all DNS traffic through a shared thread-safe token bucket (`RateLimiter`) and defaults to `--dns-mode zone-prune`:
- Queries `SOA` on `<c>.<b>.<a>.in-addr.arpa` once per `/24`.
- If the resolver returns `NXDOMAIN`, the entire `/24` subtree is confirmed empty and skipped immediately (1 query instead of 254).
- If `NOERROR` (including `NoAnswer` empty non-terminals for `/16`-delegated zones), the `/24` is PTR-swept normally.
- Alternative modes: `edge-only` (6 edge IPs per `/24`), `full` (all 254 hosts), or `off`.

### Active Subnet Discovery (`--discovery-engine`)
`resolve_discovery_engine()` selects the fastest reliable backend given installed binaries and privileges:

| Engine | Selection in `auto` | How It Works | Strengths |
|---|---|---|---|
| `masscan` | 1st (requires `masscan` + root) | Collapses candidate `/24`s via `ipaddress.collapse_addresses()`, sweeps **all** IPs on `--gw-ports` + ICMP `--ping` at `--scan-rate` (`--retries 1 --wait 5`), then runs an RST-aware `nmap -sn` edge fallback on remaining Cold `/24`s. | Rips through dead `/24`s 33% faster while double-checking every Cold `/24` via Nmap RST fallback. |
| `nmap` | 2nd (when unprivileged or no `masscan`) | Runs `nmap -sn -n --max-retries 1 --min-rate <rate>` with `-PS<ports>` (plus `-PE -PA<ports>` when root) against `/24` edge IPs (`.1–.4`, `.253–.254`). | Catches SYN-ACK, TCP `RST`, and ICMP in a single sweep; works cleanly without root. |
| `socket` | Fallback | Multi-threaded Python `connect_ex` probe against edge IPs checking `0` (SYN-ACK) and `errno.ECONNREFUSED` (`RST`). | Zero external binary dependencies. |

### Classification & TTL Leftover Sweep
Every candidate `/24` is classified into:
- **Hot** — confirmed by both DNS and active discovery.
- **Warm** — confirmed by one signal (or revived by `--ttl`).
- **Cold** — neither signal responded; parked to `cold_subnets.txt` (with `--write-subnets`).

With `--ttl` (scope mode), Cold `/24`s (bounded by `--max-unknowns`) are traced toward `.1` using a dynamic hop budget (`H + 1` hops from a known-live host, capped by `--ttl-max-hops`). Any `/24` returning hops beyond the local gateway is promoted to **Warm**.

---

## 2. `VibeScan.py` — 6-Phase Inventory Pipeline

`VibeScan.py` processes each refined subnet sequentially with explicit `gc.collect()` between targets to prevent memory creep over large scopes. Every phase checks for existing outputs and skips on re-run unless `-f/--force-overwrite` is set, making long runs resumable.

### Command-line Interface (`VibeScan.py`)

| Flag | Long form | Default | Meaning |
|---|---|---|---|
| `-s` | `--scan-title` | prompt | Scan name and output folder prefix. |
| `-L` | `--host-list` | prompt | File of target hosts/subnets (one per line). |
| `-t` | `--top-ports` | `1000` | Common ports for Phase 1. |
| `-i` | `--ignore-port` | `None` | Drop a host from Phase 1 if only this single port is open. |
| — | `--skip-ping-sweep` | `False` | Skip Phase 2 (`nmap -sn`). |
| — | `--phase3` | `"-p-"` | Phase 3 port spec (default: all 65,535 TCP ports) or `skip`. |
| — | `--port-scanner` | `"auto"` | Phase 3 engine: `auto` (`rustscan` normally with `nmap` fallback; adaptive `nmap` under `--firewall-friendly`), or explicit `nmap`, `rustscan`, `masscan`. |
| — | `--scan-rate` | `2000` | Packet rate ceiling (pps) for opt-in `masscan` Phase 3 (auto-capped per live host). |
| — | `--fast-skip-p1` | `False` | Opt-in: skip Phase 1 top-ports sweep when Masscan already found hosts (faster, may miss odd-port hosts). |
| — | `--firewall-friendly` | `False` | Protect stateful firewalls (OPNsense/pfSense/etc.): keeps Masscan for subnet discovery, runs lightweight multi-probe host discovery (`-sn`) + RST-storm filtering first (~75× fewer dead-IP states), and uses adaptive Nmap for Phase 3 port discovery (still honors explicit `--max-rate` / `--max-hostgroup`). |
| — | `--max-rate` | `None` | Hard packet-rate ceiling (pps) passed to Nmap `--max-rate`. |
| — | `--max-hostgroup` | `None` | Max hosts scanned simultaneously per Nmap Phase 1/3 batch (`--max-hostgroup`). |
| `-j` | `--parallel-scans` | `20` | Concurrent worker threads for Phase 4 & Phase 5. |
| `-o` | `--output-dir` | `"."` | Base output directory. |
| `-v` | `--verbose` | `False` | DEBUG-level logging. |
| `-f` | `--force-overwrite` | `False` | Re-run phases even if output exists. |
| — | `--smb-user` / `--smb-pass` / `--smb-domain` | `None` | Optional credentials for Phase 5 SMB/MSSQL NSE scripts. |
| — | `--web-enum` / `--no-web-enum` | `True` | Phase 6 (default ON): run **Nuclei + WhatWeb** against discovered HTTP/HTTPS services (gracefully skips missing binaries; legacy `--nikto` is opt-in separately). |
| — | `--fingerprintx` / `--no-fingerprintx` | `True` | Phase 6d (default ON): run Praetorian `fingerprintx` on non-web/headless TCP ports (gracefully skips if not installed). |
| — | `--whatweb` | `False` | Opt-in Phase 6a: run WhatWeb (`--aggression 1`) on HTTP/HTTPS services. |
| — | `--nikto` | `False` | Opt-in legacy Phase 6b: run Nikto (`-Format json`) on HTTP/HTTPS services (not included in `--web-enum` due to SPA catch-all false positives). |
| — | `--nikto-maxtime` | `"3m"` | Max Nikto duration per target URL. |
| — | `--nikto-tuning` | `"123b"` | Nikto `-Tuning` categories (`123b` = files/misconfig/info/software; `all` for every category). |
| — | `--nikto-workers` | `4` | Max concurrent Nikto workers (kept conservative for routers/embedded devices). |

### The 6 Phases (`process_single_target`)

1. **Phase 1 & Phase 2 — Host discovery (standard vs. `--firewall-friendly`):**
   - **Standard mode:** Runs Phase 1 (`nmap -sS/-sT -T4 --max-retries 2 --max-rtt-timeout 500ms --host-timeout 5m -n -Pn --top-ports <N>`) and optional Phase 2 (`nmap -sn -T4 -n`) on every confirmed-live `/24`, **unioning** any `pre_discovered_hosts` from Masscan so odd-port/ICMP-silent hosts are never missed. (Pass `--fast-skip-p1` only to skip Phase 1 on Masscan-hit subnets.)
   - **Firewall-friendly mode (`--firewall-friendly`):** Keeps Masscan for fast subnet discovery, flips host discovery to run first (`nmap -sn -PE -PP -PS22,53,80,135,139,389,443,445,3389,5000,8080,8443,9100`, intentionally **omitting `-PA`** to avoid OPNsense/firewall Reject ACK-RST storms). `parse_xml_live_hosts_smart()` strips `.0`/`.255`, detects firewall Reject/RST storms, discards RST-only ghosts, and validates real open ports via `--open --top-ports 100` before Phase 3 scans confirmed-live hosts using adaptive Nmap (explicit `--max-hostgroup`/`--max-rate` still honored when passed).
2. **Phase 3 — All-port discovery (`--port-scanner`, default `auto`):**
   - **`auto` (default):** Uses **`rustscan`** when `--firewall-friendly` is **not** set (falling back cleanly to `nmap` if `rustscan` isn't installed), and switches to **adaptive `nmap`** when `--firewall-friendly` **is** set (never auto-picks `masscan` for full-port sweeps).
   - **`nmap` (default — accuracy over speed):** `nmap -sS/-sT -Pn -n -T4 --max-retries 2 --initial-rtt-timeout 150ms --max-rtt-timeout 400ms` (plus `--defeat-rst-ratelimit` on `-sS`, which only skips waiting on rate-limited closed-port RSTs and never misses open-port SYN-ACKs). Honors `--max-rate` and `--max-hostgroup` when set.
   - **`masscan` (opt-in, root):** automatically caps rate per live host (`min(scan_rate, max(200, hosts * 150))`) with `--retries 2 --wait 8`.
   - **`rustscan` (opt-in, unprivileged):** chunked batches of 64 IPs (`-b 1000 -t 2000 --tries 2 --scan-order random`), caching results to `.gnmap` for resume support.
4. **Phase 4 — Deep service & OS scan (thread pool, `-j` workers):**
   - Runs per live IP on **only** its discovered open ports: `nmap -A` (when root) or `nmap -sV -sC` (when unprivileged) `-T4 --max-retries 3 --max-rtt-timeout 300ms --host-timeout 15m -Pn -p <ports>`.
   - Produces `{title}_phase4_DeepScan_HOST_{ip}.xml` with OS, MAC/vendor, service versions, and CPE tags.
5. **Phase 5 — Batched targeted NSE (thread pool, `-j` workers):**
   - Streams Phase 4 XMLs with `ET.iterparse` (`elem.clear()` per host) and groups matched services **by IP**.
   - Runs **one** `nmap` invocation per host across all matched ports and deduplicated NSE scripts (`{title}_phase5_NSE_HOST_{ip}.xml`) rather than spawning a separate process per port.
6. **Phase 6 — Web & Headless Fingerprinting (ON by default via `--web-enum` + `--fingerprintx`; pass `--no-web-enum` / `--no-fingerprintx` to skip, or `--nikto` for legacy opt-in):**
   - `extract_web_targets()` filters Phase 4 services strictly to HTTP/HTTPS services (skipping non-web TLS ports like `ssl/ldap`, `ssl/imap`, `ssl/smtp`).
   - **Phase 6a (WhatWeb):** `--aggression 1 --open-timeout 10 --read-timeout 15 --no-errors --log-json=<file>` -> `{title}_phase6_whatweb_HOST_{ip}_Port{port}.json`.
   - **Phase 6b (Nikto):** `-h <url> -Format json -output <file> -maxtime <3m> -timeout 5 -Tuning 123b -nointeractive` with capped concurrency (`--nikto-workers 4`) -> `{title}_phase6_nikto_HOST_{ip}_Port{port}.json`.
   - **Phase 6c (Nuclei):** `-u <url> -tags tech,panel,misconfig,exposure -etags dos,fuzz,intrusive,brute-force -severity info,low,medium,high,critical -rl 25 -timeout 10 -retries 1 -jsonl -no-interactsh -o <file>` with capped concurrency (`--nuclei-workers 4`) -> `{title}_phase6_nuclei_HOST_{ip}_Port{port}.jsonl`.
   - **Non-blocking tmux breakout (`--phase6-tmux`, default ON; opt-out via `--no-phase6-tmux`):** Spawns a single campaign tmux session (`p6_<title>`, pinned to `$TMUX` via `-S <socket>` when already inside tmux) with one bounded-concurrency worker window per enabled & installed tool (`nuclei`, `whatweb`, `fingerprintx`, `nikto`). Because Phase 6 depends only on Phase 4 (not Phase 5), each subnet's web & headless targets are atomically dropped into `<output_dir>/.phase6_queue/` **immediately after Phase 4** in reverse IP order—allowing Phase 6 to run concurrently with Phase 5 NSE (ascending IP order) and subsequent subnets without colliding on fragile embedded devices. On campaign completion, a `DONE` sentinel lets the tmux workers drain cleanly (or block until drained with `--phase6-tmux-wait`). Falls back to sequential inline Phase 6 after Phase 5 if `tmux` is unavailable or `--no-phase6-tmux` is passed.
   - **Bounded batching (`--subnet-batch N`, default `1`):** Defaults to `1` `/24` at a time so massive `/8` campaigns finish Phases 1–6 per subnet without going stale; passing `--subnet-batch 3..6` pools Phases 4–6 across small fresh windows of sparse VLANs to keep worker threads utilized.

## 3. Live Progress & Terminal Visualization

Long-running scans stream real-time progress and elapsed heartbeats so large scopes never appear stalled:
- **`run_command_live()`** (`VibeScan.py`, shared with `organicScan.py`) parses live Masscan progress (`rate`, `% done`, `ETA`, `found=`) and Nmap `--stats-every 5s` timing updates (`About X% done`, remaining time) into a single updating terminal progress bar with an elapsed clock and 5-second heartbeat.
- **`PhaseHeartbeat`** updates the terminal on every completed host/URL and every 5 seconds while worker threads run (showing completed count, percentage, elapsed time, and active in-flight IPs/URLs across DNS sweeps, TTL checks, Phase 4 DeepScan, Phase 5 NSE, and Phase 6 WhatWeb/Nikto).
- **Campaign progress banner** in `organicScan.py`'s `run_vibescan()` prints `[Subnet X/N | Campaign Elapsed MM:SS]` before each subnet and auto-creates `-o/--output-dir`.
- **Zero-dependency colors:** falls back cleanly to native terminal ANSI escape codes if `colorama` is not installed.

---

## 4. Downstream Handoff to SQLite, Enrichers & Grafana

Phase 4/5 XMLs, Phase 6 WhatWeb/Nikto JSONs, and optional Nuclei JSONLs are batch-imported together by `data/UnifiedSecurityImporter.py --dir <folder>`:
- Phase 4 files are imported first, updating both historical `hosts` snapshots (for port drift/delta tracking) and the deduplicated `assets` table (`ip`, `subnet`, `mac`, `vendor`, `os`, `os_cpe` from top `<osmatch>` with `accuracy >= 95%`, `first_seen`, `last_seen`). `<hostscript>` SMB outputs (`smb-os-discovery`, `smb-protocols`, `smb-security-mode`) attach cleanly to port `445`/`139`.
- Phase 5 NSE XMLs are **merged** directly onto the matching Phase 4 host/port records (enriching `script_results`, `http_title`, `ssl_common_name`, `ssl_issuer`, and the FTS5 `v_search` index) without creating duplicate `Unknown`-OS host entries.
- Phase 6 WhatWeb JSONs populate `whatweb_results` and normalized `whatweb_technologies`; Nikto JSONs populate `nikto_results` (supporting both Nikto 2.1 array and 2.5 dict JSON formats) with deduplication and FTS5 enrichment.
- Post-import passive enrichers (`data/cve_enricher.py`, `data/eol_enricher.py`, and shared `data/intel_extractors.py`) combine Nmap CPEs, HTTP/SMB NSE scripts, WhatWeb `plugins_json`, and Nuclei outputs against NIST NVD (`&isVulnerable`), CISA KEV, and `endoflife.date` for the 7-dashboard Grafana suite. See root [../../theory.md](../../theory.md) for full end-to-end architecture and invariants.

---

## 5. Verification & Unit Tests

Run offline unit tests (26 scanner tests + 17 data/enricher tests) covering all parsers (including `Timestamp:`-prefixed Masscan `-oG` output), privilege-aware engine resolution, RFC1918 guards, DNS zone pruning, Phase 1 unioning, `--firewall-friendly` host-discovery-first pacing & Reject-storm filtering, batched Phase 5 NSE, Phase 6 WhatWeb/Nikto/Nuclei command generation, live progress parsers, multi-source intelligence extraction, Exploit-DB, EPSS, OSV/GHSA, and false-positive suppression:

```bash
python3 -m unittest discover -s Scanning/Organic -p 'test_*.py' -v
python3 -m unittest discover -s data -p 'test_*.py' -v
```
