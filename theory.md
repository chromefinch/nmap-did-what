# nmap-did-what — Architecture, Theory & Contributing Guide

> **Audience**: Future engineers and AI coding agents working on this repository.
> **Goal**: Explain *why* every script and subsystem exists, how data flows end-to-end from raw network probes to SQLite and Grafana, and the hard architectural invariants discovered during real-world testing so changes never regress accuracy, firewall safety, or dashboard reliability.

---

## 1. Why nmap-did-what Exists (Core Design Principles)

`nmap-did-what` is a 100% open-source, low-cost network asset inventory, configuration-drift, exposure, and vulnerability-lifecycle platform built on **Nmap** (with optional **Masscan** / **RustScan** / **WhatWeb** / **Nikto**), **SQLite**, and **Grafana**.

Five architectural decisions define the codebase:

1. **Speed Through Dead Space, Accuracy on Live Subnets**:
   Enterprise and lab RFC1918 ranges (`/16`–`/8` or sparse VLAN lists) are overwhelmingly empty. `organicScan.py` burns through dead `/24`s quickly using zone-pruned reverse DNS + high-rate Masscan/Nmap edge discovery. Once a `/24` is confirmed live, `VibeScan.py` switches to **accuracy over speed**—defaulting to adaptive Nmap (`--max-retries 2`, `--defeat-rst-ratelimit`, LAN RTT bounds) so modern 1G switches and hosts never silently drop ports.
2. **Firewall-State-Table & Reject-Storm Awareness**:
   Running stateless full-port scans through a stateful router/firewall (OPNsense, pfSense, Palo Alto, Fortinet) exhausts NAT/PF state tables (~65,535 states per host × concurrency) and triggers spoofed-RST ("Reject") storms that make 256 dead IPs look "up". `--firewall-friendly` keeps Masscan for fast subnet discovery, runs multi-probe host discovery first (without `-PA`), filters firewall-generated RST ghosts, and uses adaptive Nmap for Phase 3 port discovery (while non-`--firewall-friendly` runs default Phase 3 to RustScan, never auto-running Masscan for full-port sweeps).
3. **Truthful Deduplicated Asset State & Non-Destructive Enrichment**:
   Raw historical `hosts` snapshots cannot be queried naively for current inventory without double-counting devices or corrupting OS/MAC metadata when Phase 5 NSE runs. `UnifiedSecurityImporter.py` maintains a deduplicated `assets` table (one current row per IP with `first_seen`/`last_seen` preserved) and merges Phase 5 NSE XMLs directly onto their parent Phase 4 host/port record instead of inserting duplicate `Unknown`-OS hosts.
4. **Zero-Cost, Offline-Capable Passive Enrichment**:
   High-leverage vulnerability intelligence should not require paid SaaS scanners or extra probe traffic against production hosts. `cve_enricher.py` (NIST NVD v2.0 + CISA KEV) and `eol_enricher.py` (`endoflife.date`) enrich CPEs, banners, and WhatWeb versions *already stored in SQLite*, cache feeds locally in SQLite + JSON, and support full air-gapped `--offline` execution with zero external Python dependencies (pure Python 3 stdlib).
5. **RFC1918 Safety & Graceful Optional-Tool Degradation**:
   All public/non-RFC1918 subnets are automatically dropped unless `--allow-public` is explicitly passed. Optional external binaries (`masscan`, `rustscan`, `whatweb`, `nikto`, `dnspython`) degrade cleanly with clear warnings rather than crashing a multi-hour scan campaign.

---

## 2. Repository & Code Section Map

```text
nmap-did-what/
├── theory.md                                     # THIS FILE: end-to-end architecture, contracts & invariants
├── README.md                                     # Project overview, prerequisites & top-level quick start
├── LICENSE                                       # Repository license
├── .gitignore                                    # Ignores results/, cve_cache/, eol_cache/, *.db*, my_home_subnets.txt
│
├── Scanning/
│   ├── Organic/                                  # Active, maintained discovery & scanning engine
│   │   ├── organicScan.py                        # Front-end: RFC1918 scope guard, DNS zone-pruning, Masscan/Nmap/Socket discovery, VibeScan handoff
│   │   ├── VibeScan.py                           # 6-phase per-subnet/batch inventory scanner (Nmap/Masscan/RustScan + NSE + WhatWeb/Nikto)
│   │   ├── test_organicScan.py                   # Offline unit test suite (25 tests) for organicScan.py & VibeScan.py
│   │   ├── QuickStart.md                         # Operational recipes, CLI flags, --dns-mode guide & OPNsense stateless rule tips
│   │   └── Theory.md                             # Deep-dive theory for organic spread & 6-phase scanning math
│   └── Archive/                                  # Historical legacy scripts kept for reference only (not maintained)
│       ├── bulkScan.py, multiStageScan.py, Multi_Phase_Scanner_With_Auth.py
│       ├── vibeScan.py, status.py, nmapXML2html.py
│       ├── listShortten.sh, masscanLiveNets.sh, parse.sh
│       └── dev/
│
├── data/                                         # Ingestion, SQLite schema owner & offline-capable enrichers (pure stdlib)
│   ├── UnifiedSecurityImporter.py                # Schema owner + single-transaction batch importer (Phase 4/5 XML, WhatWeb, Nikto, Nuclei)
│   ├── intel_extractors.py                       # Shared false-positive filters & multi-source version extractors (HTTP/SMB NSE, WhatWeb, Nuclei)
│   ├── cve_enricher.py                           # Multi-source NVD (&isVulnerable) + OSV.dev/GHSA + CISA KEV + FIRST.org EPSS + Exploit-DB enricher
│   ├── exploitdb_enricher.py                     # Local Exploit-DB / searchsploit files_exploits.csv CVE cross-referencer
│   ├── eol_enricher.py                           # endoflife.date OS/service/HTTP-NSE/WhatWeb/Nuclei End-of-Life (EOL) enricher
│   ├── xml_Import_Unified.sh                     # Thin bash wrapper calling UnifiedSecurityImporter.py --dir
│   ├── QuickStart.md                             # Data pipeline recipes, SQLite one-liners & cron automation
│   ├── test_UnifiedSecurityImporter.py           # Offline unit tests (5 tests) for schema, Phase 4+5 merge, deltas, WhatWeb/Nikto
│   ├── test_cve_enricher.py                      # Offline unit tests (6 tests) for CPE/NVD/KEV/EPSS/OSV/GHSA & false-positive filters
│   ├── test_exploitdb_enricher.py                # Offline unit tests (2 tests) for Exploit-DB CSV parsing & remote/verified priority
│   ├── test_eol_enricher.py                      # Offline unit tests (4 tests) for product mapping, cycle matching, EOL math & Proxmox 3.0 filter
│   └── nmap-to-sqlite.py / nmap-to-sqlite-NG.py / xml_Import*.sh  # Legacy importers (superseded by UnifiedSecurityImporter.py)
│
└── grafana-docker/                               # Self-hosted Grafana OSS + frser-sqlite-datasource stack
    ├── docker-compose.yml                        # Hardened Compose stack (healthcheck, restart policy, dark theme, home dashboard, :ro mounts)
    ├── datasources/
    │   └── datasource.yml                        # Provisioned SQLite datasource (`uid: sqlite-nmap`, `_busy_timeout=5000`)
    ├── dashboards/
    │   ├── dashboard.yml                         # Provisioning provider (folder 'Network Security & Inventory', 30s reload)
    │   ├── UnifiedSecurityDashboard.json         # Dashboard 1: Asset Inventory & Drift Overview (`uid: nmap-asset-inventory`)
    │   ├── QuickWinsSecurityPosture.json         # Dashboard 2: Security Posture & Quick-Win Remediations (`uid: nmap-quick-wins`)
    │   ├── WebAttackSurfaceDashboard.json        # Dashboard 3: Web Attack Surface & Hygiene — WhatWeb + Nikto (`uid: nmap-web-surface`)
    │   ├── HostDeepDiveDashboard.json            # Dashboard 4: Host Forensic Deep-Dive (`uid: nmap-host-deepdive`)
    │   ├── ExposedManagementDashboard.json       # Dashboard 5: Exposed Management, VoIP, Printers & RTSP (`uid: nmap-exposed-mgmt`)
    │   ├── CveKevDashboard.json                  # Dashboard 6: CVE & CISA KEV Vulnerability Management (`uid: nmap-cve-kev`)
    │   └── EndOfLifeDashboard.json               # Dashboard 7: Software & OS End-of-Life — endoflife.date (`uid: nmap-eol`)
    └── dashboards-archive/                       # Legacy single-dashboard JSON/XML files (archived out of active provisioning)
```

---

## 3. Code Section Goals & Contracts

### 3.1 Subnet Discovery & Organic Spread (`Scanning/Organic/organicScan.py`)
- **Responsibility**: Discover and classify live RFC1918 `/24` subnets before deep scanning begins, eliminating wasted scan hours on dead/unrouted space.
- **Two Modes**:
  - **Organic mode** (default / `-s <CIDR>`): Auto-detects local IP, `/24`, gateway, and DNS servers (Linux `ip` & `/etc/resolv.conf`), infers supernet scope, and radiates outward from local subnet using DNS + active probes + optional `--ttl` hop inference.
  - **List mode** (`-L <file>`): Reads user-supplied CIDR/VLAN lists, drops IPv6/malformed/non-RFC1918 entries (unless `--allow-public`), expands larger blocks into `/24`s, and verifies reachability.
- **Pluggable Discovery Engines** (`--discovery-engine {auto,masscan,nmap,socket}`):
  - `masscan` (default across the board when `root`): Full-scope multi-port SYN sweep (`--retries 1 --wait 5`) followed by an RST-aware `nmap -sn` edge check on remaining `/24`s (catches firewalled hosts that return `RST` instead of `SYN-ACK`).
  - `nmap` (fallback without Masscan/root): Edge-IP `nmap -sn` reachability check.
  - `socket`: Unprivileged TCP connect fallback using cross-platform `errno.ECONNREFUSED` (treats refused connections as live routed hosts).
- **DNS Strategies** (`--dns-mode {zone-prune,edge-only,full,off}`):
  - `zone-prune` (default): Queries SOA/NS on each `/24`'s reverse zone (`<c>.<b>.<a>.in-addr.arpa`) first; skips all 254 PTR lookups on `NXDOMAIN` zones.
  - `edge-only`: PTR lookups only on high-probability edge IPs (`.1`, `.2`, `.10`, `.254`, etc.).
  - `full`: Complete 254-IP PTR sweep. `off`: No reverse DNS.
- **Handoff Contract**: Classifies `/24`s into **Hot** (DNS + active), **Warm** (one signal), and **Cold** (none). Hands Hot + Warm subnets (plus any Masscan-discovered IPs as seed hints) to `VibeScan.py`, or stops after writing reports if `--discover-only` is set.

### 3.2 6-Phase Accuracy-First Inventory Scanner (`Scanning/Organic/VibeScan.py`)
- **Responsibility**: Produce complete, accurate Nmap XMLs (Phases 4 & 5) and optional Web JSONs (Phase 6) for every confirmed-live `/24` without dropping ports or blowing up firewall state tables.
- **Pipeline Phases**:
  - **Phase 1 — Live Host Discovery**: Multi-probe `nmap -sn` (`-PE -PP -PS22,80,443,445,3389,8080`, intentionally **no `-PA`**) unioned with any Masscan seed hits. In `--firewall-friendly` mode, `parse_xml_live_hosts_smart()` strips `.0`/`.255`, detects firewall Reject/RST storms, discards RST-only ghosts, and verifies real open ports via `--open --top-ports 100`.
  - **Phase 2 — Fast Triage**: Optional quick top-ports visibility.
  - **Phase 3 — Full TCP Port Discovery (`-p-`)**: Defaults to adaptive Nmap (`--max-retries 2`, `--defeat-rst-ratelimit`, `--initial-rtt-timeout 150ms`, `--max-rtt-timeout 400ms`, optional `--max-rate`/`--max-hostgroup`) for zero dropped ports on modern 1G LANs. Opt-in `--port-scanner masscan` (with per-host rate cap via `calc_safe_masscan_rate()`) or `--port-scanner rustscan` available for stateless/direct-L2 runs. Automatically falls back to `-sT` / `-sV -sC` when unprivileged.
  - **Phase 4 — Deep Service, OS & CPE Fingerprinting (`-A` / `-sV -sC`)**: Targets only discovered open ports per live host, producing `*_phase4_*.xml` with accurate OS matches, MAC/OUI vendor, service banners, and CPE 2.2 tags.
  - **Phase 5 — Targeted Service-Specific NSE Enumeration**: Batches all relevant security/inventory NSE scripts per host (e.g., `ssl-enum-ciphers`, `ssl-cert`, `ssh-auth-methods`, `ssh2-enum-algos`, `smb-protocols`, `smb-security-mode`, `smb-enum-shares`, `http-methods`, `http-headers`, `ftp-anon`, `mysql-empty-password`, `snmp-info`) into a single Nmap invocation per host (`*_phase5_NSE_*.xml`).
  - **Phase 6 — Web & Headless Fingerprinting (ON by default: `--web-enum` + `--fingerprintx` in tmux; `--no-web-enum` / `--no-fingerprintx` to opt out; `--nikto` legacy opt-in)**:
    - **6a WhatWeb**: Passive-leaning (`--aggression 1`) tech stack fingerprinting (`*_phase6_whatweb_*.json`). Missing `whatweb` binary emits a single warning and skips gracefully.
    - **6b Nikto**: Bounded web hygiene checks (`-Tuning 123b -timeout 5 -maxtime 3m`, parallelized with `--nikto-workers`) outputting `*_phase6_nikto_*.json`.
    - **6c Nuclei**: Non-destructive tech/panel/misconfig/exposure checks (`-tags tech,panel,misconfig,exposure`, always excluding `-etags dos,fuzz,intrusive,brute-force`, `-no-interactsh` to prevent external OOB callbacks, `-rl 25`, `-jsonl`) outputting `*_phase6_nuclei_*.jsonl`. Missing `nuclei` binary warns once and skips gracefully.
    - **Non-Blocking tmux Breakout (default ON via `--phase6-tmux` / opt-out `--no-phase6-tmux`, optional `--phase6-tmux-wait`)**: Spawns one detached campaign tmux session (`p6_<title>`, pinned via `-S <socket>` when `$TMUX` is set) with 1 bounded-concurrency worker window per tool pulling from `<output_dir>/.phase6_queue/`. Targets are enqueued **immediately after Phase 4** (in reverse IP order) so Phase 6 runs concurrently with Phase 5 NSE (ascending IP order) and subsequent subnets without blocking (falls back cleanly to inline if `tmux` is unavailable).
- **Execution & UX Contract**: Uses unbuffered binary `os.read()` in `run_command_live()`, thread-safe `PhaseHeartbeat` (`--stats-every 5s` Nmap progress parsing + Masscan progress parsing), and `start_new_session=True` so `Ctrl-C` kills the entire child process group cleanly with zero orphaned scanners.

### 3.3 Unified SQLite Importer & Schema Owner (`data/UnifiedSecurityImporter.py`)
- **Responsibility**: Single source of truth for the `nmap_results.db` SQLite schema, safe migrations on legacy DBs, and single-transaction recursive batch ingestion (`--dir`).
- **Core Tables**:
  - `scans` — scan metadata (`start_time`, `command_line`, `scan_phase`, `elapsed_time`, counts).
  - `hosts` — historical per-scan host snapshots (`ip`, `ip_int`, `subnet`, `hostname`, `mac`, `vendor`, `os`, `os_cpe`, timestamps).
  - `assets` — **deduplicated latest state per IP** (`ip PRIMARY KEY`, `latest_host_id`, `latest_scan_id`, `first_seen`, `last_seen`, preserving non-empty `hostname`/`mac`/`vendor`/`os`/`os_cpe`).
  - `ports` — open/closed/filtered ports linked to `host_id` with `state_change` (`new_host`, `unchanged`, `newly_opened`, `open -> closed`), `service_info`, `cpe`, `http_title`, `ssl_common_name`, `ssl_issuer`.
  - `script_results` — deduplicated `(port_id, script_id)` NSE script outputs.
  - `whatweb_results` & `whatweb_technologies` — normalized web tech fingerprints & versions.
  - `nikto_results` — deduplicated `(ip, port, uri, vulnerability)` web findings (parses Nikto 2.1 array, 2.5 dict, and NDJSON).
  - `nuclei_results` & `gowitness_results` — optional extension tables.
  - `cisa_kev`, `cve_catalog`, `cpe_cache_meta`, `cpe_cve_map`, `asset_cves` — CVE/KEV enrichment tables.
  - `eol_cache_meta`, `eol_cycles`, `asset_eol` — `endoflife.date` lifecycle enrichment tables.
  - `v_search` — FTS5 full-text search index across host metadata, banners, scripts, and CVE IDs.
- **Ingestion Contract**: `--dir` walks recursively (`rglob`), imports **all Phase 4 XMLs before Phase 5 XMLs**, deduplicates scans via `(start_time, command_line)`, merges Phase 5 NSE onto `assets.latest_host_id`, and commits in a single SQLite transaction with `PRAGMA journal_mode=WAL` and `busy_timeout`.

### 3.4 Multi-Source Vulnerability & Exploitability Enrichers (`data/cve_enricher.py` & `data/exploitdb_enricher.py`)
- **Responsibility**: Enrich detected services/OSes with **NIST NVD (`&isVulnerable`)**, **OSV.dev / GHSA**, **CISA KEV**, **FIRST.org EPSS**, and **local Exploit-DB (`files_exploits.csv`)** with zero extra probe traffic to scanned hosts.
- **Behavior**:
  - Converts CPE 2.2 → CPE 2.3 (splitting OpenSSH `9.6p1` → `9.6:p1`), drops versionless/broad/bogus/ambiguous-OS CPEs, and drops NVD `Rejected`/`Disputed` CVEs by default.
  - Queries **OSV.dev / GHSA** (`POST api.osv.dev/v1/query`, free/no key, 7-day SQLite cache) for modern OSS/web stacks (`Grafana`, `WordPress`, `jQuery`, `Bootstrap`, `Docker`, `Kubernetes`, `Nextcloud`, `Python`, `Node.js`, `OpenSSL`, `nginx`, `PHP`).
  - Streams **FIRST.org EPSS** (`epss_scores-current.csv.gz`, 24h cache) line-by-line and stores scores *only* for CVEs present in SQLite (zero DB bloat).
  - Cross-references **local Exploit-DB / `searchsploit`** (`files_exploits.csv`, auto-detecting Kali/Linux `/usr/share/exploitdb/files_exploits.csv` or caching from GitLab) to set `has_public_exploit`, `edb_ids`, `exploit_type` (`remote > webapps > local > dos`), and `exploit_verified`—automatically elevating verified remote/webapp exploits, CISA KEVs, and High EPSS (`>= 50%`) CVEs into Dashboard #2 Quick Wins as `CRITICAL`.
  - Supports full air-gapped `--offline` execution (`--kev-file`, `--local-nvd-json`, `--epss-file`, `--local-osv-json`, `--exploitdb-csv`).

### 3.5 End-of-Life Lifecycle Enricher (`data/eol_enricher.py`)
- **Responsibility**: Identify End-of-Life (`EOL`) and expiring (`EOL_SOON`, default ≤180 days) operating systems, network services, and web stacks via free no-auth `https://endoflife.date/api/<product>.json` feeds.
- **Multi-Source Extraction & Priority**: Collects candidates from (1) `ports.cpe` & `assets.os_cpe`, (2) `whatweb_technologies` (`technology` + `version`), and (3) conservative banner regexes on `assets.os` & `ports.service_info` (e.g., Windows Server 2012 R2, Ubuntu 20.04, ESXi, nginx, Apache, PHP, MySQL/MariaDB, PostgreSQL, Samba, OpenSSL). Deduplicates per `(ip, port, product)` preferring `cpe > whatweb > banner` and longer version specificity.
- **Matching & Offline Resilience**: Uses boundary-safe longest-prefix cycle matching (so `10.0` never matches cycle `1`, and `2012-r2` matches `2012-r2` before `2012`). Caches cycles in SQLite (`eol_cycles`, `eol_cache_meta`) and disk JSON (`data/eol_cache/<product>.json`), handles HTTP 404s gracefully by caching a skip entry, and supports `--offline`, `--local-eol-dir`, `--soon-days`, and `--reference-date`.

### 3.6 Auto-Provisioned 7-Dashboard Grafana Stack (`grafana-docker/`)
- **Responsibility**: Turn `data/nmap_results.db` into an actionable, Security Onion / Wazuh-inspired operational console with zero manual UI setup.
- **Provisioning Contract**:
  - `docker-compose.yml` mounts `../data` at `/var/lib/grafana/data` and provisioning configs as `:ro`, pins `frser-sqlite-datasource`, enables `/api/health` healthcheck, sets dark theme default and home dashboard (`UnifiedSecurityDashboard.json`), and disables telemetry.
  - `datasources/datasource.yml` defines stable `uid: sqlite-nmap` with `pathOptions: "_busy_timeout=5000"` so Grafana reads never collide with WAL writes during imports.
  - All 7 dashboards share tag `nmap-suite` (auto-populating the top navigation bar) and clickable IP data links jumping straight to **Dashboard 4 (`nmap-host-deepdive`)**:
    1. **`UnifiedSecurityDashboard.json`** (`nmap-asset-inventory`) — Deduplicated asset inventory, subnet/OS/MAC-OUI breakdowns, open ports/CPEs, port drift deltas.
    2. **`QuickWinsSecurityPosture.json`** (`nmap-quick-wins`) — Pure-SQLite remediation engine surfacing `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` quick wins (anonymous/open access, cleartext admin, SMBv1/signing, weak TLS/self-signed certs, exposed DBs, SSH hardening, Nikto findings, and `EOL` software from `asset_eol`).
    3. **`WebAttackSurfaceDashboard.json`** (`nmap-web-surface`) — HTTP vs. HTTPS exposure, WhatWeb stack breakdown, repeating Nikto findings, HTTP headers/methods.
    4. **`HostDeepDiveDashboard.json`** (`nmap-host-deepdive`) — Single-host forensic view (identity, host quick wins, open ports/TLS, WhatWeb, NSE outputs, Nikto, historical drift, CVEs/KEV, and EOL status).
    5. **`ExposedManagementDashboard.json`** (`nmap-exposed-mgmt`) — Assumes the scanner has no legitimate access to management VLANs (zero hardcoded lab subnets): every reachable OOB BMC (`iLO`/`iDRAC`/`IPMI`), hypervisor (`vSphere`/`ESXi`/`Proxmox`), `RTSP`/camera/NVR, VoIP (`Avaya`/`SIP`), printer/MFP, network gear, NAS/UPS, or DevOps UI is surfaced directly as an exposure, while restricting host-vendor matching to actual web/admin/management ports so unrelated ephemeral `Unknown` high ports are never misclassified.
    6. **`CveKevDashboard.json`** (`nmap-cve-kev`) — CISA KEV & ransomware priority queue, CVSS severity breakdown, widespread CVEs ("patch once, fix many"), subnet vulnerability scorecard.
    7. **`EndOfLifeDashboard.json`** (`nmap-eol`) — EOL & `EOL_SOON` upgrade queue, OS vs. service EOL KPIs, per-VLAN EOL exposure, grouped fleet upgrade leverage, and full lifecycle matrix.

### 3.7 Legacy & Archive Scripts
- `Scanning/Archive/*` and `data/nmap-to-sqlite*.py` / `data/xml_Import.sh` / `data/xml_Import_NG.sh` / `grafana-docker/dashboards-archive/*` are retained strictly for historical reference. Do not extend or wire new features into them.

---

## 4. Tested Platforms & Critical Invariants (DO NOT VIOLATE)

Tested on **Kali / Ubuntu Linux behind an OPNsense stateful firewall**. Never violate these hard-won invariants:

1. **Masscan `-oG` Prefix Invariant**:
   Real Masscan grepable output prefixes every hit line with `Timestamp: <epoch>\tHost: <ip> ...`. Regexes MUST match `\bHost:` (never `^Host:`), or every single Masscan discovery/port hit will be silently dropped.
2. **OPNsense / Firewall Reject-Storm & State-Table Invariant**:
   - **Never** include `-PA` (TCP ACK ping) in Phase 1 host discovery: stateful firewalls with Reject rules reply with spoofed `RST`s for all 256 IPs in an unreachable VLAN, turning 1 dead subnet into 256 fake live hosts fed into Phase 3 `-p-`.
   - Always run `parse_xml_live_hosts_smart()` in `--firewall-friendly` mode: it strips `.0`/`.255`, detects Reject/RST storms, discards RST-only ghosts, and validates real open ports via `--open --top-ports 100`.
   - Keep Masscan for fast Phase 0 subnet discovery across the board, while blocking Masscan from auto-running in Phase 3 full-port sweeps (defaulting Phase 3 to `nmap` under `--firewall-friendly` and `rustscan` otherwise).
3. **Phase 4 + Phase 5 Merge Invariant**:
   - In `UnifiedSecurityImporter.py`, Phase 5 NSE XMLs (`phase5` / `_nse_` or `--script` without `-A`/`-sV`/`-O`) MUST enrich the existing Phase 4 host (`assets.latest_host_id`) and NEVER insert a new `hosts` row (which would overwrite OS with `Unknown` and break port-change deltas).
   - Batch directory imports MUST process Phase 4 XMLs before Phase 5 XMLs.
   - **Do not** strip scripts out of Phase 4 `-A` or prune Phase 5 NSE categories unless explicitly requested; accuracy and full NSE fidelity take precedence.
4. **Strict Tuple Types & Cross-Platform Socket Invariant**:
   - `socket.connect_ex` requires `(str, int)`. Always cast IPs via `str(ip)` (never raw `IPv4Address`) and ports via `int(p)` (never string tokens from `shlex`).
   - Always check `errno.ECONNREFUSED` via Python's `errno` module rather than hardcoding a numeric errno value.
5. **Subprocess Output, CWD & Clean Cancellation Invariant**:
   - Always `mkdir(parents=True, exist_ok=True)` on output directories before passing `cwd=` to `subprocess.Popen` (missing `./results` crashes Nmap with `FileNotFoundError`).
   - Use binary unbuffered `os.read()` in `run_command_live()` so Nmap/Masscan carriage-return (`\r`) progress updates flush live without blocking.
   - Launch child scanners with `start_new_session=True` and terminate process groups cleanly on `KeyboardInterrupt`.
6. **Versioned CPE & Zero-Noise Enrichment Invariant**:
   - `UnifiedSecurityImporter.py` only stores OS CPEs from the single top `<osmatch>` with `accuracy >= 95%` (preventing multi-guess OS fan-out like 9 Cisco IOS + 7 Android versions on ambiguous IoT/routers), and attaches `<hostscript>` outputs (`smb-os-discovery`, `smb-protocols`, `smb-security-mode`) cleanly to port `445`/`139`.
   - `cve_enricher.py` appends NVD API v2.0's valueless `&isVulnerable` flag (dropping non-vulnerable "running on OS" noise), drops `Rejected`/`Disputed` CVEs by default, normalizes OpenSSH portable `9.6p1` → `9.6:p1`, verifies Debian/Ubuntu security backports against the **Debian Security Tracker** and **OSV.dev** (downgrading `unimportant`/ancient unbounded NVD ghosts and unverified backports to `LOW`), checks OS/libc applicability (e.g., dropping `musl`-only CVEs on Ubuntu/Debian), tags CVSS `attack_vector` + 4-tier `confidence` (`VERIFIED`/`HIGH`/`MEDIUM`/`LOW`), and skips versionless, coarse major-only (`samba:4`, `lwip:1`), bogus library-to-runtime (`aiohttp` → `python`), and known bogus Nmap CPEs (`proxmox_virtual_environment:3.0`).
   - `intel_extractors.py` feeds higher-precision versions from Nmap HTTP/SMB NSE scripts (`http-headers`, `http-server-header`, `http-generator`, `smb-os-discovery`), WhatWeb (`whatweb_technologies` + `plugins_json`, including real Proxmox `pvemanagerlib.js?ver=...`), Praetorian `fingerprintx` (versioned CPEs & HTTP/banner headers), and Nuclei (`extracted_results` + direct verified CVE templates) into both `cve_enricher.py` and `eol_enricher.py`.
   - `eol_enricher.py` parses structured distro banners (`Debian 7+deb13u4` → `debian 13`, `Ubuntu 3ubuntu13.20` → `ubuntu 24.04`), suppresses Nmap `-O` guessed kernel EOLs on Nuclei/`fingerprintx`-confirmed appliances, skips ambiguous ranges and bogus `proxmox-ve` `3.0` banners, assigns `confidence`, and uses boundary-safe longest-prefix cycle matching (`10.0` must never match cycle `1`).
7. **SQLite WAL & Grafana Provisioning Invariant**:
   - Never use `${DS_SQLITE}` template placeholders in provisioned Grafana dashboard JSONs—always bind panels and variables explicitly to `{"type": "frser-sqlite-datasource", "uid": "sqlite-nmap"}`.
   - Always keep `pathOptions: "_busy_timeout=5000"` in `datasource.yml` and `PRAGMA journal_mode=WAL` in `UnifiedSecurityImporter.py`.
   - Never rely on `Path.with_suffix()` on filenames containing IP addresses (e.g., `192.168.99.0_24`); dots in IPs cause `.with_suffix()` to truncate the IP.
   - Always wrap `ET.iterparse()` in `with open(path, "rb") as fh:` to avoid `ResourceWarning` file-descriptor leaks on Python 3.12+.
8. **RFC1918 Safety & Offline-Testable Code Invariant**:
   - Non-RFC1918 CIDRs are filtered out by default unless `--allow-public` is explicitly passed.
   - All unit tests MUST run 100% offline with zero live network or loopback socket calls (mock sockets/HTTP or use local JSON/XML fixtures).

---

## 5. Development, Deployment & Testing Workflow

```bash
# 1. Run full offline unit test suites (Scanning + Data/Enrichers)
python3 -m unittest discover -s Scanning/Organic -p 'test_*.py' -v
python3 -m unittest discover -s data -p 'test_*.py' -v

# 2. Syntax & JSON integrity checks
python3 -m py_compile Scanning/Organic/organicScan.py Scanning/Organic/VibeScan.py \
  data/UnifiedSecurityImporter.py data/cve_enricher.py data/eol_enricher.py
bash -n data/xml_Import_Unified.sh
for f in grafana-docker/dashboards/*.json; do python3 -m json.tool "$f" > /dev/null; done

# 3. Run an organic / VLAN-list scan (Masscan subnet disco, RustScan Phase 3, Phase 6 Nuclei + WhatWeb + fingerprintx in tmux all on by default)
cd Scanning/Organic
sudo python3 organicScan.py -L ~/lab_subnets.txt --scan-title lab_scan \
  -o ~/results_$(date +%F)

# 4. Ingest results into SQLite and run the full enrichment pipeline in one command
cd ../../data
python3 run_pipeline.py ~/results_$(date +%F)          # optional: export NVD_API_KEY=...

# 5. Start Grafana (7 auto-provisioned dashboards on http://127.0.0.1:3000)
cd ../grafana-docker
docker compose up -d
```

---

## 6. Roadmap

### Phase 1 — Implemented `[x]`
- [x] Kali Linux `organicScan.py` with RFC1918 guard, `zone-prune` DNS, Masscan subnet discovery, and live terminal progress bars.
- [x] Accuracy-first 6-phase `VibeScan.py` with RustScan/adaptive-Nmap Phase 3, `--firewall-friendly` OPNsense Reject-storm filtering (`parse_xml_live_hosts_smart`), batched per-host Phase 5 NSE, default-on Phase 6 Nuclei + WhatWeb + `fingerprintx` in detached `tmux` right after Phase 4 (with `--replay-phase6` queue replay).
- [x] `UnifiedSecurityImporter.py` + `device_identifier.py` + `wappalyzer_taxonomy.py` + single-command `run_pipeline.py`: deduplicated `assets`, safe Phase 4 + Phase 5 merging, port-drift tracking, normalized `asset_apps`, Nuclei/WhatWeb/`fingerprintx`/Nikto import, and FTS5 search.
- [x] High-signal `cve_enricher.py` + `exploitdb_enricher.py` (NVD `&isVulnerable`, OSV/GHSA, CISA KEV, FIRST.org EPSS, local Exploit-DB, Debian Security Tracker + OSV distro backport verification, OS/libc applicability, CVSS `attack_vector`, and 4-tier `confidence`).
- [x] High-signal `eol_enricher.py` (`endoflife.date` lifecycle tracking with accurate distro-banner parsing, appliance `-O` kernel suppression, and `confidence` tagging).
- [x] Hardened `grafana-docker/` stack with 7 cross-linked, 1-click filterable, SQL-validated dashboards (Inventory/Drift, Quick-Win Remediations + Peer Outlier Detection, Web Attack Surface + HTTP Security Header Grade A–F, Host Deep-Dive, Exposed Management/RTSP/VoIP/Printers, CVE/KEV/EPSS with Confidence & AttackVector filters, Software & OS End-of-Life).

### Phase 2 — Planned `[ ]`
- [ ] **TLS / Certificate Expiry & Hygiene Enrichment (Dashboard 8)**: Parse `ssl-cert` `notAfter` dates into a dedicated `tls_certificates` table to alert on expiring (<30d), expired, weak-key, SAN-mismatched certs, and weak SSH algorithms.
- [ ] **Scheduled Diff Alerts / Change Digest**: Lightweight CLI digest (`diff_report.py`) comparing latest scan vs. prior scan to emit Slack/Discord/email summaries for new hosts, newly opened ports, new CISA KEV hits, and new exposed management interfaces.
- [ ] **Optional Passive Asset Enrichment**: Import ARP/DHCP/switch CAM tables or OPNsense DHCP leases (`--leases`) to populate hostnames/MACs/VLAN labels for firewalled hosts with zero open ports.
- [ ] **Accepted-Risk Suppressions Overlay (`suppressions.csv`)**: Optional CSV overlay to mark reviewed/intentional findings (`suppressed = 1`) for clean audit trails without deleting evidence.

### Phase 3 — Stretch / Future `[ ]`
- [ ] **IPv6 Discovery & Inventory Support**: Optional neighbor-discovery / dual-stack inventory alongside RFC1918 IPv4.
- [ ] **Asset Tagging & Ownership Metadata**: Lightweight YAML/CSV overlay (`owners.csv` → `asset_tags` table) mapping subnets/IPs to business owners, criticality tiers, and accepted-risk suppressions.
- [ ] **Compliance Baseline Snapshots**: Exportable HTML/CSV executive posture summaries (CIS / NIST / EOL / KEV trends over time).

---

## 7. Golden Rules for Contributing Agents

1. **Preserve Accuracy First**: Never trade away port-detection accuracy on live subnets for marginal speedups; keep adaptive Nmap as the default Phase 3 engine and keep Phase 4 `-A` + full Phase 5 NSE intact.
2. **Keep `data/` Zero-Dependency**: `UnifiedSecurityImporter.py`, `cve_enricher.py`, and `eol_enricher.py` must run on stock Python 3 stdlib with zero `pip install` requirements.
3. **Never Hand-Patch SQL Without Validating**: Whenever modifying SQLite schema or Grafana dashboard SQL, validate every single panel and template variable query against a populated fixture SQLite DB before committing.
4. **Protect Firewall State Tables**: Any new discovery or scanning probe must be evaluated against stateful firewalls (OPNsense/pfSense); never reintroduce `-PA` ACK-ping storms or unbounded full-port concurrency under `--firewall-friendly`.
5. **Respect Offline & Air-Gap Workflows**: Every new enrichment source must support local caching and an `--offline` / local-file path, and every unit test must pass without network access.
6. **Never Commit Sensitive Local Data**: Keep scan XMLs (`results/`), local VLAN lists (`my_home_subnets.txt`), SQLite DBs (`data/*.db*`), and API caches (`cve_cache/`, `eol_cache/`) strictly gitignored.
7. **Update Docs & Tests Together**: Any new CLI flag, schema table, or dashboard panel requires corresponding offline unit tests and updates to `theory.md`, `README.md`, and the relevant `QuickStart.md`.
