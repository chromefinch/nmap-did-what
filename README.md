# nmap-did-what

**nmap-did-what** is an open-source network discovery, device inventory, and drift-tracking toolkit built on **Nmap** (with optional **Masscan** / **RustScan** acceleration), **SQLite**, and **Grafana**.

![Grafana Dashboard](https://hackertarget.com/images/nmap-grafana-dashboard.webp)
![ScanDemo](https://github.com/chromefinch/nmap-did-what/blob/master/Scanning/ScanDemo.png)
![MultiDemo](https://github.com/chromefinch/nmap-did-what/blob/master/Scanning/Multi.png)
![SummaryDemo](https://github.com/chromefinch/nmap-did-what/blob/master/Scanning/Summary.png)

---

## Overview

The toolkit consists of three integrated components:

1. **Fast Organic Scanner (`Scanning/Organic/`)** — Rips through dead/inaccessible subnets across large RFC1918 networks (up to `/8`) or preset VLAN lists using zone-pruned reverse DNS + **Masscan** / **Nmap** active discovery (with RST-aware edge fallback), then prioritizes **accuracy over speed** on confirmed-live subnets using adaptive **Nmap** (`--max-retries 2`, with optional `masscan`/`rustscan` opt-in), deep service/OS fingerprinting, batched per-host NSE enumeration, optional Phase 6 **WhatWeb** + **Nikto** web checks (`--web-enum`), and live terminal progress bars/heartbeats across every stage.
2. **SQLite Asset Importer (`data/UnifiedSecurityImporter.py`)** — Single-transaction batch importer (`--dir`) that loads Nmap Phase 4 & Phase 5 XMLs plus Phase 6 WhatWeb & Nikto JSONs into SQLite, maintaining a deduplicated `assets` inventory (IP, subnet, hostname, MAC, vendor, OS, CPEs, first/last seen), normalized web technology fingerprints, historical port-state drift (`newly_opened`, `open -> closed`), and full-text search (FTS5).
3. **Auto-Provisioned Grafana Stack (`grafana-docker/`)** — Docker Compose stack pre-wired with the SQLite datasource (`uid: sqlite-nmap`) and the **Network Asset Inventory & Web Stack (Nmap + WhatWeb + Nikto)** dashboard featuring subnet filtering, vendor/OS breakdowns, latest-state device/service tables, WhatWeb technology stack charts, Nikto findings, SSL/HTTP views, and port drift tracking.

### Repository Layout

- **`Scanning/Organic/organicScan.py`** — Cross-platform (Linux & macOS) subnet discovery & pruning front-end (RFC1918 safety guard, `zone-prune` DNS, pluggable `masscan`/`nmap`/`socket` discovery, optional `--ttl` route inference, `--discover-only`).
- **`Scanning/Organic/VibeScan.py`** — 5-phase inventory scanner defaulting to adaptive Nmap for zero dropped ports on live subnets (with opt-in `masscan`/`rustscan` Phase 3 acceleration, unprivileged fallbacks, and per-host batched Phase 5 NSE scanning).
- **`Scanning/Organic/QuickStart.md`** & **`Theory.md`** — Usage guide and architecture reference.
- **`data/UnifiedSecurityImporter.py`** — Batch XML-to-SQLite importer (`--dir`, `--nmap`, `--init`, plus `--nikto` / `--nuclei`).
- **`data/xml_Import_Unified.sh`** — Thin shell wrapper around `UnifiedSecurityImporter.py --dir`.
- **`grafana-docker/docker-compose.yml`** — Grafana OSS container with `frser-sqlite-datasource` plugin and auto-provisioned datasource/dashboard.
- **`grafana-docker/dashboards/UnifiedSecurityDashboard.json`** — Main Grafana inventory & drift dashboard (legacy dashboards archived under `grafana-docker/dashboards-archive/`).

---

## Quick Start

### 1. Prerequisites

- **Python 3** and **Nmap** (`brew install nmap` on macOS, `apt install nmap` on Debian/Ubuntu)
- **Docker** & **Docker Compose** (for Grafana)
- **Optional speed accelerators (recommended):**
  - **Masscan** (fastest `/8`–`/16` discovery & all-port sweeps with `sudo`): `brew install masscan` / `sudo apt install masscan`
  - **RustScan** (fast unprivileged all-port sweeps): `brew install rustscan`
  - **WhatWeb & Nikto** (optional Phase 6 web checks via `--web-enum`): `brew install nikto` on macOS (missing `whatweb` is skipped gracefully while Nikto still runs) / `sudo apt install whatweb nikto` on Debian/Ubuntu
  - **dnspython** (faster zone-pruned DNS): `pip install dnspython`

### 2. Discover & Scan Private Subnets

See [Scanning/Organic/QuickStart.md](Scanning/Organic/QuickStart.md) for all flags and tuning options.

```bash
cd Scanning/Organic

# Optional dry-run: verify live subnets from a VLAN/CIDR list before deep scanning
sudo python3 organicScan.py -L subnets.txt --discover-only --write-subnets --scan-rate 2000

# Run full inventory scan behind a stateful firewall (OPNsense/pfSense/corporate FW)
sudo python3 organicScan.py -L subnets.txt --scan-title home_lab -o ./results --firewall-friendly --web-enum

# Or run at full speed when scanning through a stateless rule / direct L2
sudo python3 organicScan.py -L subnets.txt --scan-title home_lab -o ./results --scan-rate 5000 --web-enum
```

Or run organic spread across a private supernet (e.g., `10.0.0.0/8`):

```bash
sudo python3 organicScan.py -s 10.0.0.0/8 --dns-mode zone-prune --scan-rate 3000 --ttl --write-subnets -o ./results
```

### 3. Batch-Import Nmap XML Results into SQLite

```bash
cd data
python3 UnifiedSecurityImporter.py --db nmap_results.db --dir ../Scanning/Organic/results
```

*(Or run `./xml_Import_Unified.sh ../Scanning/Organic/results`.)*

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

Open **`http://127.0.0.1:3000`** (default login `admin` / `admin`) and open the **Network Asset Inventory & Drift (Nmap)** dashboard.

---

## Running Unit Tests

```bash
python3 -m unittest discover -s Scanning/Organic -p 'test_*.py' -v
python3 -m unittest discover -s data -p 'test_*.py' -v
```

---

## Credits

Originally forked from HackerTarget's [Nmap Dashboard using Grafana](https://hackertarget.com/nmap-dashboard-with-grafana/) tutorial. Built on the open-source **Nmap**, **Masscan**, **RustScan**, **SQLite**, and **Grafana** projects.
