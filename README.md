# nmap-did-what

**nmap-did-what** is an open-source network discovery, device inventory, and drift-tracking toolkit built on **Nmap** (with optional **Masscan** / **RustScan** acceleration), **SQLite**, and **Grafana**.

![Grafana Dashboard](https://hackertarget.com/images/nmap-grafana-dashboard.webp)
![ScanDemo](https://github.com/chromefinch/nmap-did-what/blob/master/Scanning/ScanDemo.png)
![MultiDemo](https://github.com/chromefinch/nmap-did-what/blob/master/Scanning/Multi.png)
![SummaryDemo](https://github.com/chromefinch/nmap-did-what/blob/master/Scanning/Summary.png)

---

## Overview

The toolkit consists of three integrated components:

1. **Fast Organic Scanner (`Scanning/Organic/`)** — Rips through dead/inaccessible subnets across large RFC1918 networks (up to `/8`) or preset VLAN lists using zone-pruned reverse DNS + **Masscan** / **Nmap** active discovery (with RST-aware edge fallback), then prioritizes **accuracy over speed** on confirmed-live subnets using adaptive **Nmap** (`--max-retries 2`, with optional `masscan`/`rustscan` opt-in), deep service/OS fingerprinting, batched per-host NSE enumeration, optional Phase 6 **Nuclei** + **WhatWeb** web checks (`--web-enum`, with legacy `--nikto` opt-in and `--phase6-tmux` breakout), and live terminal progress bars/heartbeats across every stage.
2. **SQLite Asset Importer & Passive Enrichers (`data/`)** — Single-transaction batch importer (`UnifiedSecurityImporter.py --dir`) that loads Nmap Phase 4/5 XMLs (including `<hostscript>` SMB outputs and `>= 95%`-confidence OS CPEs), Phase 6 WhatWeb/Nikto JSONs, and optional Nuclei JSONLs into SQLite, maintaining a deduplicated `assets` inventory, port-state drift (`newly_opened`, `open -> closed`), and FTS5 search. Zero-dependency enrichers (`cve_enricher.py`, `eol_enricher.py`, `intel_extractors.py`) extract high-precision versions across Nmap CPEs, HTTP/SMB NSE scripts, WhatWeb `plugins_json`, and Nuclei findings while suppressing known false positives (e.g., Proxmox `pve-api-daemon/3.0`, ambiguous OS guesses, and NVD Rejected/Disputed or non-vulnerable platform CVEs).
3. **Auto-Provisioned 7-Dashboard Grafana Suite (`grafana-docker/`)** — Docker Compose stack pre-wired with the SQLite datasource (`uid: sqlite-nmap`) and 7 cross-linked, Security Onion / Wazuh-inspired dashboards:
   - **1. Asset Inventory & Drift Overview** (`UnifiedSecurityDashboard.json`) — Live deduplicated device inventory, subnet/OS/MAC-OUI breakdowns, open services & CPEs, and port-state drift deltas.
   - **2. Security Posture & Quick-Win Remediations** (`QuickWinsSecurityPosture.json`) — Prioritized `CRITICAL`/`HIGH`/`MEDIUM`/`LOW` quick-win remediation queue (cleartext protocols, SMBv1/signing, weak TLS/self-signed certs, anonymous/open access, exposed DBs, SSH password/cipher hardening, Nikto findings, and EOL software), grouped highest-leverage fixes, riskiest hosts, and per-VLAN risk scorecard.
   - **3. Web Attack Surface & Hygiene (Nuclei + WhatWeb)** (`WebAttackSurfaceDashboard.json`) — HTTP vs. HTTPS exposure, prioritized **Nuclei** misconfig/exposure/panel/CVE explorer, combined Nuclei + WhatWeb technology breakdown, aggregated missing security headers, TLS certificates, and filtered legacy Nikto findings (with SPA noise suppressed).
   - **4. Host Forensic Deep-Dive** (`HostDeepDiveDashboard.json`) — Single-host drill-down (reached by clicking any IP in Dashboards 1–3 & 5–7) showing identity/CPEs, host-specific quick-win remediations, CVEs & CISA KEV matches, EOL status, full Phase 4/5 NSE outputs, WhatWeb/Nikto findings, and historical port-change timeline.
   - **5. Exposed Management, VoIP, Printers & RTSP** (`ExposedManagementDashboard.json`) — Assumes the scanner runs from a standard/user network with zero legitimate management access, surfacing every reachable out-of-band BMC (`iLO`, `iDRAC`, `IPMI`, `Redfish`), hypervisor (`vSphere`, `ESXi`, `Proxmox`), `RTSP`/IP camera/NVR, printer/MFP, VoIP phone/PBX (`Avaya`, `SIP`), network gear/firewall, NAS/UPS, and admin UI (ignoring unrelated ephemeral `Unknown` high ports).
   - **6. CVE, CISA KEV, Exploit-DB & EPSS** (`CveKevDashboard.json`) — Risk-prioritized vulnerability management (`data/cve_enricher.py` + `data/exploitdb_enricher.py`) combining **NIST NVD (`&isVulnerable`)**, **OSV.dev / GHSA**, **CISA KEV**, **FIRST.org EPSS** exploitation probability, and **local Exploit-DB / `searchsploit`** public exploit flags—zero extra scan packets sent to your hosts.
   - **7. Software & OS End-of-Life (endoflife.date)** (`EndOfLifeDashboard.json`) — Automated End-of-Life (`EOL`) and expiring (`EOL_SOON`) software/OS tracking (`data/eol_enricher.py`) powered by free no-auth `endoflife.date` lifecycle feeds across Nmap CPEs, banners, and WhatWeb stacks.

### Repository Layout

- **`theory.md`** — End-to-end architecture, component contracts, tested invariants, and contributing guide.
- **`Scanning/Organic/organicScan.py`** — Cross-platform (Linux & macOS) subnet discovery & pruning front-end (RFC1918 safety guard, `zone-prune` DNS, pluggable `masscan`/`nmap`/`socket` discovery, optional `--ttl` route inference, `--discover-only`).
- **`Scanning/Organic/VibeScan.py`** — 6-phase inventory scanner defaulting to adaptive Nmap for zero dropped ports on live subnets (with `--firewall-friendly` OPNsense-safe mode, opt-in `masscan`/`rustscan` Phase 3 acceleration, unprivileged fallbacks, per-host batched Phase 5 NSE, and optional Phase 6 WhatWeb/Nikto).
- **`Scanning/Organic/QuickStart.md`** & **`Theory.md`** — Scanning usage guide and theory reference.
- **`data/UnifiedSecurityImporter.py`** — Batch XML/JSON-to-SQLite importer (`--dir`, `--nmap`, `--init`, plus `--whatweb` / `--nikto` / `--nuclei`) with automatic Nuclei-first device classification.
- **`data/device_identifier.py`** & **`data/wappalyzer_taxonomy.py`** — Nuclei + Praetorian `fingerprintx` + open-source Wappalyzer (`enthec/webappanalyzer`) taxonomy engine populating `assets.device_role`, `detected_apps`, `identity_confidence`, `identity_source`, and the normalized `asset_apps` catalog.
- **`data/intel_extractors.py`** — Shared false-positive filters (bogus `pve-api-daemon/3.0`, broad major-only CPEs, ambiguous OS guesses) and multi-source version extractors (HTTP/SMB NSE, WhatWeb `plugins_json`, Nuclei).
- **`data/cve_enricher.py`** — Offline-friendly multi-source enrichment combining **NIST NVD API v2.0 (`&isVulnerable`)**, **OSV.dev / GHSA**, **CISA KEV**, **FIRST.org EPSS**, local **Exploit-DB**, and Nuclei-verified CVEs with SQLite caching (`--services-only` supported).
- **`data/exploitdb_enricher.py`** — Standalone & integrated local **Exploit-DB / `searchsploit`** (`files_exploits.csv`) CVE cross-referencer elevating verified remote/webapp exploits into Dashboard #2 Quick Wins.
- **`data/eol_enricher.py`** — Offline-friendly **endoflife.date** End-of-Life lifecycle enrichment across Nmap CPEs, HTTP/SMB NSE, WhatWeb, and Nuclei detections.
- **`data/QuickStart.md`** & **`data/xml_Import_Unified.sh`** — Data pipeline recipes and shell import wrapper.
- **`grafana-docker/docker-compose.yml`** — Grafana OSS container with `frser-sqlite-datasource` plugin and auto-provisioned datasource/dashboards.
- **`grafana-docker/dashboards/`** — Auto-provisioned 7-dashboard suite (`UnifiedSecurityDashboard.json`, `QuickWinsSecurityPosture.json`, `WebAttackSurfaceDashboard.json`, `HostDeepDiveDashboard.json`, `ExposedManagementDashboard.json`, `CveKevDashboard.json`, `EndOfLifeDashboard.json`); legacy dashboards archived under `grafana-docker/dashboards-archive/`.

### How the Scan Phases Work

`organicScan.py` prunes dead subnets first, then drives `VibeScan.py` through 6 progressive phases so heavy scans only touch confirmed-live hosts and open ports:

| Phase | Engine / Tool | What It Does |
|---|---|---|
| **Phase 0 — Subnet Discovery & Pruning** (`organicScan.py`) | Zone-pruned reverse DNS + Masscan / Nmap edge check (+ optional `--ttl`) | Classifies candidate `/24`s into **Hot / Warm / Cold** across large supernets (up to `/8`) or `-L` lists, dropping dead/unrouted subnets before deep scanning starts. |
| **Phase 1 — Top-Port Host Discovery** | Nmap (`--top-ports 1000`, `-Pn`) | Finds live hosts on each Hot/Warm `/24` and unions them with any Masscan hits. *(In `--firewall-friendly` mode, replaced by lightweight `nmap -sn` multi-probe discovery with RST-storm filtering to avoid filling stateful firewall tables.)* |
| **Phase 2 — Ping Sweep** | Nmap (`-sn`) | Optional ICMP/ARP sweep (skipped with `--skip-ping-sweep` or in `--firewall-friendly` mode) to catch live hosts that have none of the top 1,000 ports open. |
| **Phase 3 — All-Port Discovery** | `auto` (**RustScan** normally; **adaptive Nmap `-p-`** under `--firewall-friendly`; `masscan` opt-in only) | Sweeps **all 65,535 TCP ports** (or custom `--phase3` spec) **only on live hosts** from Phases 1–2 (Masscan is used across the board for fast Phase 0 subnet discovery, never auto-run for Phase 3 full-port sweeps). |
| **Phase 4 — Deep Service & OS Scan** | Nmap `-A` (root) or `-sV -sC` (non-root) | Runs in parallel (`-j 20`) against **only each host's discovered open ports** to capture service versions, CPEs, OS fingerprints, MAC/vendor, and default scripts. *Imported into SQLite.* |
| **Phase 5 — Targeted NSE Scripts** | Nmap `--script` (batched 1 run per host) | Inspects Phase 4 services and runs service-specific read-only NSE checks (HTTP titles/headers/methods, TLS certs/ciphers, SMB signing/SMBv1/OS discovery, SSH algos, DBs, SNMP, etc.). *Merged into Phase 4 SQLite records.* |
| **Phase 6 — Web & Headless Fingerprinting** *(opt-in)* | **Nuclei** + **WhatWeb** (`--web-enum`); **fingerprintx** (`--fingerprintx`); legacy **Nikto** (`--nikto`) | Runs Nuclei + WhatWeb on HTTP/HTTPS services and Praetorian `fingerprintx` on non-web/headless TCP ports (SSH, SMB, RDP, DBs, MQTT, Modbus, IPMI, RTSP, SNMP, gRPC). Automatically breaks out into a detached `tmux` session **immediately after Phase 4** by default (in reverse IP order to avoid colliding with Phase 5 NSE; pass `--no-phase6-tmux` to run inline). *Imported into SQLite.* |

---

## Quick Start

### 1. Prerequisites

- **Python 3** and **Nmap** (`brew install nmap` on macOS, `apt install nmap` on Debian/Ubuntu)
- **Docker** & **Docker Compose** (for Grafana)
- **Optional speed accelerators (recommended):**
  - **Masscan** (fastest `/8`–`/16` discovery & all-port sweeps with `sudo`): `brew install masscan` / `sudo apt install masscan`
  - **RustScan** (fast unprivileged all-port sweeps): `brew install rustscan`
  - **WhatWeb, Nikto & Nuclei** (optional Phase 6 web checks via `--web-enum` or `--whatweb`/`--nikto`/`--nuclei`): `brew install nikto nuclei` on macOS (missing `whatweb` is skipped gracefully) / `sudo apt install whatweb nikto` + ProjectDiscovery `nuclei` on Debian/Ubuntu
  - **Praetorian `fingerprintx`** (optional Phase 6d headless/non-web service fingerprinting via `--fingerprintx`): `go install github.com/praetorian-inc/fingerprintx/cmd/fingerprintx@latest` (or GitHub release binary)
  - **tmux** (optional, for `--phase6-tmux` non-blocking Phase 6 worker windows): `brew install tmux` / `sudo apt install tmux`
  - **Exploit-DB / `searchsploit`** (optional local offline exploit index): `brew install exploitdb` / `sudo apt install exploitdb` (auto-cached from Exploit-DB GitLab CSV if not installed locally)
  - **dnspython** (faster zone-pruned DNS): `pip install dnspython`

### 2. Discover & Scan Private Subnets

See [Scanning/Organic/QuickStart.md](Scanning/Organic/QuickStart.md) for all flags and tuning options.

```bash
cd Scanning/Organic

# Optional dry-run: verify live subnets from a VLAN/CIDR list before deep scanning
sudo python3 organicScan.py -L subnets.txt --discover-only --write-subnets --scan-rate 2000

# Run full inventory scan behind a stateful firewall (OPNsense/pfSense/corporate FW)
# Phase 6 (Nuclei/WhatWeb) automatically breaks out into a detached tmux session right after Phase 4 (pass --no-phase6-tmux to run inline)
sudo python3 organicScan.py -L subnets.txt --scan-title home_lab -o ./results --firewall-friendly --web-enum
# Attach to watch Phase 6 live: sudo tmux attach -t p6_home_lab
#   tmux shortcuts (prefix Ctrl-b): w = window list | n/p = next/prev tool | d = detach | [ = scroll (q exits)

# Or run at full speed when scanning through a stateless rule / direct L2
sudo python3 organicScan.py -L subnets.txt --scan-title home_lab -o ./results --scan-rate 5000 --web-enum
```

Or run organic spread across a private supernet (e.g., `10.0.0.0/8`):

```bash
sudo python3 organicScan.py -s 10.0.0.0/8 --dns-mode zone-prune --scan-rate 3000 --ttl --write-subnets -o ./results
```

### 3. Batch-Import Results & Enrich CVEs / CISA KEV / End-of-Life

```bash
cd data
python3 UnifiedSecurityImporter.py --db nmap_results.db --dir ../Scanning/Organic/results

# Enrich discovered services/HTTP/WhatWeb/Nuclei versions with NIST NVD CVEs + CISA KEV (cached in SQLite)
# Optional: export NVD_API_KEY="your-free-key" for 10x faster NVD lookups
# Tip: add --services-only --min-cvss 4.0 for highest signal-to-noise (skips OS-fingerprint CPEs)
python3 cve_enricher.py --db nmap_results.db --services-only --min-cvss 4.0

# Enrich discovered OSes, services, HTTP/SMB NSE, WhatWeb & Nuclei stacks with endoflife.date EOL status (free, no API key)
python3 eol_enricher.py --db nmap_results.db

# Re-run completely offline using cached SQLite mappings
python3 cve_enricher.py --db nmap_results.db --offline
python3 eol_enricher.py --db nmap_results.db --offline
```

*(Or run `./xml_Import_Unified.sh ../Scanning/Organic/results` for the XML import step; see [data/QuickStart.md](data/QuickStart.md) for air-gapped & cron recipes.)*

Phase 4 deep scans are imported first, and Phase 5 NSE XMLs are merged directly onto their matching host/port records—preserving accurate OS detection, MAC/vendor details, and port-change deltas.

### 4. Launch Grafana

If starting Grafana before your first scan, initialize an empty database first:

```bash
python3 data/UnifiedSecurityImporter.py --db data/nmap_results.db --init
```

Start the container:

```bash
cd grafana-docker
docker compose up -d
```

Open **`http://127.0.0.1:3000`** (`admin` / `admin`)—all 7 dashboards load automatically and include a top navigation bar plus clickable IP drill-downs into **4. Host Forensic Deep-Dive**.

---

## Running Unit Tests

```bash
python3 -m unittest discover -s Scanning/Organic -p 'test_*.py' -v
python3 -m unittest discover -s data -p 'test_*.py' -v
```

---

## Credits

Originally forked from HackerTarget's [Nmap Dashboard using Grafana](https://hackertarget.com/nmap-dashboard-with-grafana/) tutorial. Built on the open-source **Nmap**, **Masscan**, **RustScan**, **SQLite**, and **Grafana** projects.
