# data/ — Importer, CVE/KEV & End-of-Life Quick Start

This directory turns raw Nmap XMLs (Phases 4 & 5) and web outputs (Phase 6 WhatWeb & Nikto) into a single SQLite database (`nmap_results.db`) enriched with **NIST NVD CVEs**, **CISA Known Exploited Vulnerabilities (KEV)**, and **endoflife.date** End-of-Life (EOL) tracking for the 7-dashboard Grafana suite.

---

## 1. Files in This Directory

| Script | Purpose |
|---|---|
| `run_pipeline.py` | **One-command runner** that executes the full import + Wappalyzer sync + CVE/OSV/KEV/EPSS + local Exploit-DB + EOL pipeline in order (`python3 run_pipeline.py /path/to/results`). |
| `UnifiedSecurityImporter.py` | Batch-imports Phase 4/5 Nmap XMLs (merging Phase 5 NSE & `<hostscript>` SMB outputs cleanly) + Phase 6 Nuclei / WhatWeb / `fingerprintx` / Nikto outputs into SQLite, then automatically runs device & app identification. |
| `device_identifier.py` | Nuclei + `fingerprintx` + Wappalyzer device & app identification engine populating `assets.device_role`, `detected_apps`, `identity_confidence`, `identity_source`, and normalized `asset_apps` (auto-run on import, or standalone via `--db`). |
| `wappalyzer_taxonomy.py` | Offline-capable loader/cache for the open-source `enthec/webappanalyzer` catalog (~4,000+ apps across ~100 standardized categories + CPEs). Run once with `--refresh` or `device_identifier.py --sync-wappalyzer` to cache locally. |
| `intel_extractors.py` | Shared false-positive filters (bogus `pve-api-daemon/3.0`, broad major-only CPEs, ambiguous OS guesses) & multi-source version extractors (HTTP/SMB NSE, WhatWeb `plugins_json`, Nuclei). |
| `cve_enricher.py` | Zero-dependency Python script that enriches Nmap CPEs, HTTP/SMB NSE, WhatWeb, and Nuclei findings with **NIST NVD (`&isVulnerable`)**, **OSV.dev/GHSA**, **CISA KEV**, **FIRST.org EPSS**, and local **Exploit-DB** (cached locally in SQLite). |
| `exploitdb_enricher.py` | Standalone or integrated local **Exploit-DB / `searchsploit`** (`files_exploits.csv`) cross-referencer flagging public & verified remote/webapp exploits. |
| `eol_enricher.py` | Zero-dependency Python script that maps detected OSes, Nmap CPEs/service banners, and WhatWeb stacks to **endoflife.date** lifecycle feeds (free, no API key, cached in SQLite + JSON) to flag `EOL` and `EOL_SOON` software. |
| `xml_Import_Unified.sh` | Thin shell wrapper around `UnifiedSecurityImporter.py --dir`. |
| `test_*.py` | Offline unit test suites for importer, CVE/KEV enricher, and EOL enricher. |

---

## 2. Fast Deployment Workflow (Recommended Kali Linux Pipeline)

Kali Linux already ships (or easily installs) `exploitdb` (`searchsploit`) at `/usr/share/exploitdb/files_exploits.csv`, making it ideal for running the full import + enrichment stack. From `/path/to/nmap-did-what/data`:

### Option A: Single-Command Runner (Recommended)
```bash
# (One-time on Kali) Make sure local Exploit-DB index & Docker Compose are installed/up to date
sudo apt update && sudo apt install -y exploitdb docker.io docker-compose-plugin
sudo searchsploit -u

# Optional: 10x faster first-time NVD queries
# export NVD_API_KEY="your-free-nist-key"

# Run all 5 stages (Import -> Wappalyzer/Device ID -> CVE/OSV/KEV/EPSS -> Exploit-DB -> EOL) in one shot:
python3 run_pipeline.py ../Scanning/Organic/results

# Or pass a dated results folder + optional VLAN/CIDR map:
python3 run_pipeline.py ~/results_2026-12-19 --subnets-file ~/my_home_subnets.txt

# Start (or refresh) Grafana
cd ../grafana-docker && docker compose up -d
```

Useful `run_pipeline.py` flags: `--db PATH` (default `data/nmap_results.db`), `--offline` (strictly local caches), `--sync-wappalyzer` (force refresh; auto-synced once on first run), `--min-cvss 4.0`, `--include-os-cpes`, `--skip-cve` / `--skip-exploitdb` / `--skip-eol`, `--continue-on-error`.

### Option B: Run Individual Steps Manually
```bash
# 1. Batch-import all Phase 4/5 XMLs and Phase 6 Nuclei/WhatWeb/fingerprintx/Nikto outputs (recursively!)
python3 UnifiedSecurityImporter.py --db nmap_results.db --dir ../Scanning/Organic/results

# (Optional, recommended once) Sync the full ~4,000-app open-source Wappalyzer taxonomy & refresh device/app categories
python3 device_identifier.py --db nmap_results.db --sync-wappalyzer

# 2. Enrich discovered services/HTTP/WhatWeb/Nuclei versions with NIST NVD CVEs, OSV.dev, CISA KEV & FIRST.org EPSS
#    Optional: export NVD_API_KEY="your-free-nist-key" for 10x faster first-time NVD queries
#    (--services-only --min-cvss 4.0 skips noisy OS-fingerprint CPEs for high-signal results)
python3 cve_enricher.py --db nmap_results.db --services-only --min-cvss 4.0

# 3. Cross-reference CVEs against Kali's local Exploit-DB / searchsploit index (instant, 100% offline)
#    (Auto-detects /usr/share/exploitdb/files_exploits.csv; also safe to re-run anytime after `searchsploit -u`)
python3 exploitdb_enricher.py --db nmap_results.db --exploitdb-csv /usr/share/exploitdb/files_exploits.csv --offline

# 4. Enrich discovered OSes, services, HTTP/SMB NSE, WhatWeb & Nuclei stacks with endoflife.date EOL status (free, no API key)
python3 eol_enricher.py --db nmap_results.db

# 5. Start (or refresh) Grafana
cd ../grafana-docker && docker compose up -d
```

> **Debian / Ubuntu note:** Everything above works identically on Debian/Ubuntu—install `exploitdb` via `sudo apt install exploitdb`, or omit `--exploitdb-csv ... --offline` to let `exploitdb_enricher.py` auto-detect `/usr/share/exploitdb/files_exploits.csv` or cache the official Exploit-DB CSV automatically.

Open **`http://127.0.0.1:3000`** (`admin` / `admin`) — you'll land directly on **1. Asset Inventory & Drift Overview**, with top-bar links to all 7 dashboards.

---

## 3. Common Command Recipes

### Initialize an Empty Database (Before Your First Scan)
Creates all tables, indexes, and FTS5 search index so Grafana starts cleanly even before scan data exists (also safe to run on older databases to migrate & backfill `assets`):

```bash
python3 UnifiedSecurityImporter.py --db nmap_results.db --init
```

### Batch-Import a Scan Results Directory
Works whether files sit flat (`organicScan.py -o ./results`) or inside `<scan_title>/` subfolders (`VibeScan.py`). Re-running skips duplicate scans automatically:

```bash
python3 UnifiedSecurityImporter.py --db nmap_results.db --dir ../Scanning/Organic/results

# Or via the shell wrapper:
./xml_Import_Unified.sh ../Scanning/Organic/results

# Include non-phase-named Nmap XMLs (e.g., manual `nmap -oX` scans):
python3 UnifiedSecurityImporter.py --db nmap_results.db --dir /path/to/manual_xmls --all-xml

# Apply real VLAN / CIDR boundaries & optional friendly labels (instead of /24 bucketing):
# Supports plain CIDRs, `cidr,Label` CSV, or `cidr # Label` inline comments (longest-prefix match!)
python3 UnifiedSecurityImporter.py --db nmap_results.db --subnets-file ../Scanning/Organic/my_home_subnets.txt
```

### Import Individual Files (Nmap, WhatWeb, Nikto, Nuclei)

```bash
python3 UnifiedSecurityImporter.py --db nmap_results.db --nmap host_phase4.xml
python3 UnifiedSecurityImporter.py --db nmap_results.db --whatweb host_whatweb.json
python3 UnifiedSecurityImporter.py --db nmap_results.db --nikto host_nikto.json
python3 UnifiedSecurityImporter.py --db nmap_results.db --nuclei findings.jsonl
```

### CVE & CISA KEV Enrichment Options

```bash
# Fast online run using a free NIST NVD API key (50 req/30s vs 5 req/30s)
# Request free key: https://nvd.nist.gov/developers/request-an-api-key
export NVD_API_KEY="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
python3 cve_enricher.py --db nmap_results.db

# Pure offline re-run after importing new scans (reuses SQLite CPE cache + cached CISA KEV)
python3 cve_enricher.py --db nmap_results.db --offline

# Only store Medium+ vulnerabilities (CVSS >= 4.0) to reduce noise
python3 cve_enricher.py --db nmap_results.db --min-cvss 4.0

# High-signal service/web-only mode (skips Nmap -O OS-fingerprint CPEs completely)
python3 cve_enricher.py --db nmap_results.db --services-only --min-cvss 4.0

# Refresh cached CPEs after upgrading to `&isVulnerable` + Disputed filtering
python3 cve_enricher.py --db nmap_results.db --refresh-cpes

# Run standalone local Exploit-DB / searchsploit cross-reference (auto-detects /usr/share/exploitdb/files_exploits.csv)
python3 exploitdb_enricher.py --db nmap_results.db

# Air-gapped run with local KEV + NVD + EPSS + OSV + Exploit-DB files
python3 cve_enricher.py --db nmap_results.db --offline \
  --kev-file /path/to/known_exploited_vulnerabilities.json \
  --local-nvd-json /path/to/nvd_feeds_dir/ \
  --epss-file /path/to/epss_scores-current.csv.gz \
  --local-osv-json /path/to/osv_cache.json \
  --exploitdb-csv /usr/share/exploitdb/files_exploits.csv

# Air-gapped network using locally downloaded NVD JSON 2.0 (.json / .json.gz) + KEV JSON
python3 cve_enricher.py --db nmap_results.db --offline \
  --kev-file /path/to/known_exploited_vulnerabilities.json \
  --local-nvd-json /path/to/nvd_feeds_dir/

# Force refresh of cached CISA KEV and all CPEs (default CPE cache TTL is 7 days)
python3 cve_enricher.py --db nmap_results.db --refresh-kev --refresh-cpes
```

### End-of-Life (`endoflife.date`) Enrichment Options

```bash
# Standard online run (fetches 1 tiny JSON per unique detected product; free, no API key, 7-day cache)
python3 eol_enricher.py --db nmap_results.db

# Flag software expiring within 1 year (365 days) as EOL_SOON instead of default 180 days
python3 eol_enricher.py --db nmap_results.db --soon-days 365

# Pure offline re-run using cached SQLite/disk EOL feeds
python3 eol_enricher.py --db nmap_results.db --offline

# Air-gapped network using locally mirrored endoflife.date <product>.json files
python3 eol_enricher.py --db nmap_results.db --offline --local-eol-dir /path/to/eol_jsons/

# Force refresh of all cached product lifecycle feeds
python3 eol_enricher.py --db nmap_results.db --refresh
```

---

## 4. Quick CLI Sanity Checks (SQLite One-Liners)

Verify what landed in the database right from the terminal:

```bash
# Asset count by subnet
sqlite3 -column -header nmap_results.db \
  "SELECT subnet, COUNT(*) AS assets, SUM(ports_open) AS open_ports FROM assets GROUP BY subnet ORDER BY assets DESC;"

# Top CISA KEV & Critical CVEs
sqlite3 -column -header nmap_results.db \
  "SELECT ip, port, cve_id, cvss_score, is_kev, service_info FROM asset_cves ORDER BY is_kev DESC, cvss_score DESC LIMIT 20;"

# Recent port drift (newly opened or closed ports)
sqlite3 -column -header nmap_results.db \
  "SELECT h.ip, p.port, p.service_info, p.state_change FROM ports p JOIN hosts h ON p.host_id = h.id WHERE p.state_change NOT IN ('unchanged', 'new_host') LIMIT 25;"

# End-of-Life (EOL) OSes and services
sqlite3 -column -header nmap_results.db \
  "SELECT eol_status, ip, port, product, detected_version, eol_date, latest_version FROM asset_eol WHERE eol_status IN ('EOL', 'EOL_SOON') ORDER BY eol_status, days_to_eol LIMIT 25;"
```

---

## 5. Automated Cron Pipeline Example (Linux)

```cron
# Every night at 02:00: import any new XML/JSONs and refresh CVEs/CISA KEV + End-of-Life
0 2 * * * cd /home/user/nmap-did-what/data && /usr/bin/python3 UnifiedSecurityImporter.py --db nmap_results.db --dir ../Scanning/Organic/results && /usr/bin/python3 cve_enricher.py --db nmap_results.db && /usr/bin/python3 eol_enricher.py --db nmap_results.db >> /var/log/nmap_import.log 2>&1
```

---

## 6. Running Unit Tests

```bash
python3 -m unittest discover -s . -p 'test_*.py' -v
```
