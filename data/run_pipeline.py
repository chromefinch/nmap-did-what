#!/usr/bin/env python3
"""
run_pipeline.py — Single-command import & enrichment orchestrator for nmap-did-what.

Runs the full data pipeline in order:
  1. UnifiedSecurityImporter.py  (batch-import Phase 4/5 XMLs + Phase 6 Nuclei/WhatWeb/fingerprintx/Nikto)
  2. device_identifier.py        (sync Wappalyzer taxonomy on first run + refresh device/app categories)
  3. cve_enricher.py             (NIST NVD CVEs, OSV.dev/GHSA, CISA KEV & FIRST.org EPSS)
  4. exploitdb_enricher.py       (cross-reference CVEs against local Kali Exploit-DB / searchsploit CSV)
  5. eol_enricher.py             (endoflife.date OS & software lifecycle tracking)
  6. materialize_views.py        (pre-compute indexed exposed_mgmt, quick_wins & deduplicated FTS5 v_search)

Zero third-party dependencies (Python 3 stdlib only).

Examples:
  python3 run_pipeline.py ~/results_2026-12-19
  python3 run_pipeline.py --dir ../Scanning/Organic/results --db nmap_results.db
  python3 run_pipeline.py ~/results_2026-12-19 --subnets-file ~/my_home_subnets.txt
  python3 run_pipeline.py ~/results_2026-12-19 --offline
"""

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_KALI_EXPLOITDB_CSV = Path("/usr/share/exploitdb/files_exploits.csv")


def _format_elapsed(seconds):
    secs = max(0, int(seconds))
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def build_pipeline_steps(args, script_dir=SCRIPT_DIR):
    """Build the ordered list of (step_label, cmd_list) tuples for the pipeline."""
    py = sys.executable or "python3"
    db_path = Path(args.db).resolve()
    results_dir = args.dir or args.results_dir

    steps = []

    # Step 1: Import XML + Phase 6 outputs
    if results_dir:
        rdir = Path(results_dir).expanduser().resolve()
        if not rdir.is_dir():
            raise FileNotFoundError(f"Results directory does not exist: {rdir}")
        cmd = [py, str(script_dir / "UnifiedSecurityImporter.py"), "--db", str(db_path), "--dir", str(rdir)]
        if args.subnets_file:
            cmd.extend(["--subnets-file", str(Path(args.subnets_file).expanduser().resolve())])
        if args.all_xml:
            cmd.append("--all-xml")
        steps.append(("Import Nmap & Phase 6 results", cmd))
    elif args.subnets_file:
        cmd = [
            py, str(script_dir / "UnifiedSecurityImporter.py"),
            "--db", str(db_path),
            "--subnets-file", str(Path(args.subnets_file).expanduser().resolve()),
        ]
        steps.append(("Apply CIDR/VLAN subnet map", cmd))

    # Step 2: Wappalyzer taxonomy sync + device/app identification
    if not args.skip_wappalyzer:
        wapp_cache = db_path.parent / "cve_cache" / "wappalyzer_catalog.json"
        should_sync = bool(args.sync_wappalyzer) or (not args.offline and not wapp_cache.is_file())
        cmd = [py, str(script_dir / "device_identifier.py"), "--db", str(db_path)]
        if args.local_wappalyzer_dir:
            cmd.extend(["--local-wappalyzer-dir", str(Path(args.local_wappalyzer_dir).expanduser().resolve())])
        elif should_sync:
            cmd.append("--sync-wappalyzer")
        label = "Sync Wappalyzer taxonomy & identify devices" if should_sync else "Refresh device & app identification"
        steps.append((label, cmd))

    # Step 3: CVE / OSV / KEV / EPSS enrichment
    if not args.skip_cve:
        cmd = [
            py, str(script_dir / "cve_enricher.py"),
            "--db", str(db_path),
            "--min-cvss", str(args.min_cvss),
        ]
        if not args.include_os_cpes:
            cmd.append("--services-only")
        if args.offline:
            cmd.append("--offline")
        if args.refresh_cpes:
            cmd.append("--refresh-cpes")
        steps.append(("Enrich CVEs (NVD, OSV/GHSA, CISA KEV, EPSS)", cmd))

    # Step 4: Local Exploit-DB / searchsploit cross-reference
    if not args.skip_exploitdb:
        cmd = [py, str(script_dir / "exploitdb_enricher.py"), "--db", str(db_path)]
        csv_path = Path(args.exploitdb_csv).expanduser() if args.exploitdb_csv else DEFAULT_KALI_EXPLOITDB_CSV
        if csv_path.is_file():
            cmd.extend(["--exploitdb-csv", str(csv_path.resolve()), "--offline"])
        elif args.exploitdb_csv:
            # Explicit path passed even if not yet validated — let exploitdb_enricher report cleanly
            cmd.extend(["--exploitdb-csv", str(csv_path)])
            if args.offline:
                cmd.append("--offline")
        elif args.offline:
            cmd.append("--offline")
        steps.append(("Cross-reference local Exploit-DB / searchsploit", cmd))

    # Step 5: endoflife.date EOL enrichment
    if not args.skip_eol:
        cmd = [py, str(script_dir / "eol_enricher.py"), "--db", str(db_path)]
        if args.offline:
            cmd.append("--offline")
        steps.append(("Enrich software & OS End-of-Life (endoflife.date)", cmd))

    # Step 6: Materialize indexed exposed_mgmt, quick_wins & deduplicated FTS5 v_search for sub-second Grafana loads
    if not args.skip_materialize:
        cmd = [py, str(script_dir / "materialize_views.py"), "--db", str(db_path)]
        steps.append(("Materialize indexed Grafana views (exposed_mgmt, quick_wins, FTS5)", cmd))

    return steps


def run_pipeline(args, script_dir=SCRIPT_DIR):
    steps = build_pipeline_steps(args, script_dir=script_dir)
    if not steps:
        print("[!] No pipeline steps selected.")
        return 0

    total = len(steps)
    campaign_start = time.monotonic()
    failures = []

    print("=" * 64)
    print(f" nmap-did-what Data Pipeline ({total} step(s))")
    print(f" Database : {Path(args.db).resolve()}")
    if args.dir or args.results_dir:
        print(f" Results  : {Path(args.dir or args.results_dir).expanduser().resolve()}")
    if os.environ.get("NVD_API_KEY"):
        print(" NVD Key  : set (fast API rate)")
    elif not args.skip_cve and not args.offline:
        print(" NVD Key  : not set (tip: export NVD_API_KEY=... for 10x faster NVD lookups)")
    print("=" * 64)

    for idx, (label, cmd) in enumerate(steps, 1):
        step_start = time.monotonic()
        print(f"\n[{idx}/{total}] {label}...")
        print(f"    $ {' '.join(cmd)}", flush=True)
        res = subprocess.run(cmd, check=False)
        elapsed = _format_elapsed(time.monotonic() - step_start)
        if res.returncode != 0:
            print(f"[!] Step {idx}/{total} failed (exit {res.returncode}) after {elapsed}: {label}", file=sys.stderr)
            failures.append((idx, label, res.returncode))
            if not args.continue_on_error:
                return res.returncode
        else:
            print(f"[+] Step {idx}/{total} done in {elapsed}.")

    total_elapsed = _format_elapsed(time.monotonic() - campaign_start)
    print("\n" + "=" * 64)
    if failures:
        print(f"[!] Pipeline finished with {len(failures)} error(s) in {total_elapsed}.")
        return failures[0][2]
    print(f"[+] Pipeline complete ({total}/{total} steps succeeded) in {total_elapsed}.")
    print("=" * 64)
    return 0


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Run the full nmap-did-what SQLite import + Wappalyzer + CVE/KEV/EPSS + Exploit-DB + EOL pipeline in one command.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("results_dir", nargs="?", default=None,
                   help="Scan results directory to import (same as --dir; omit to re-enrich an existing DB).")
    p.add_argument("--dir", default=None,
                   help="Scan results directory to batch-import recursively.")
    p.add_argument("--db", default=str(SCRIPT_DIR / "nmap_results.db"),
                   help="Path to SQLite database.")
    p.add_argument("--subnets-file", default=None,
                   help="Optional CIDR/VLAN list (e.g. my_home_subnets.txt) for real subnet boundaries & labels.")
    p.add_argument("--all-xml", action="store_true",
                   help="Import all Nmap XMLs in --dir, not just Phase 4/5 filenames.")

    p.add_argument("--sync-wappalyzer", action="store_true",
                   help="Force refresh of the ~4,000-app Wappalyzer catalog from GitHub (auto-synced once if cache is missing).")
    p.add_argument("--local-wappalyzer-dir", default=None,
                   help="Air-gapped local enthec/webappanalyzer directory.")
    p.add_argument("--min-cvss", type=float, default=4.0,
                   help="Minimum CVSS score stored by cve_enricher.py.")
    p.add_argument("--include-os-cpes", action="store_true",
                   help="Include noisy Nmap OS-fingerprint CPEs in CVE enrichment (default skips them via --services-only).")
    p.add_argument("--refresh-cpes", action="store_true",
                   help="Force re-query of cached CPEs in cve_enricher.py.")
    p.add_argument("--exploitdb-csv", default=None,
                   help="Path to Exploit-DB files_exploits.csv (auto-detects /usr/share/exploitdb/files_exploits.csv on Kali).")
    p.add_argument("--offline", action="store_true",
                   help="Run all enrichment steps strictly offline using local caches/files.")

    p.add_argument("--skip-wappalyzer", action="store_true", help="Skip Step 2 (device_identifier.py).")
    p.add_argument("--skip-cve", action="store_true", help="Skip Step 3 (cve_enricher.py).")
    p.add_argument("--skip-exploitdb", action="store_true", help="Skip Step 4 (exploitdb_enricher.py).")
    p.add_argument("--skip-eol", action="store_true", help="Skip Step 5 (eol_enricher.py).")
    p.add_argument("--skip-materialize", action="store_true", help="Skip Step 6 (materialize_views.py).")
    p.add_argument("--continue-on-error", action="store_true",
                   help="Continue remaining enrichment steps even if one step exits non-zero.")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if not (args.dir or args.results_dir) and not Path(args.db).exists():
        print(f"[!] Database '{args.db}' does not exist and no results directory was provided.", file=sys.stderr)
        print("    Usage: python3 run_pipeline.py /path/to/results_dir", file=sys.stderr)
        sys.exit(2)
    try:
        rc = run_pipeline(args)
    except FileNotFoundError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        sys.exit(2)
    sys.exit(rc)


if __name__ == "__main__":
    main()
