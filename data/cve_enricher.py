#!/usr/bin/env python3
"""
cve_enricher.py — Offline-friendly CPE -> CVE + CISA KEV enrichment for nmap_results.db.

Reads Nmap CPE 2.2 tags already stored in `ports.cpe` and `assets.os_cpe` (zero extra
network traffic to scanned hosts!), converts them to CPE 2.3, enriches them against:
  1. CISA Known Exploited Vulnerabilities (KEV) JSON catalog (free, no API key)
  2. NIST NVD CVE API v2.0 (free; optional NVD_API_KEY for 10x faster rate limit)
     OR local NVD JSON 2.0 files (--local-nvd-json) / cached SQLite mappings (--offline)

Populates `cisa_kev`, `cve_catalog`, `cpe_cache_meta`, `cpe_cve_map`, and `asset_cves`
for Grafana Dashboard 6 (`6. CVE & CISA KEV Vulnerability Management`) and Dashboard 4.
"""

import argparse
import gzip
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from UnifiedSecurityImporter import init_database  # noqa: E402

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "nmap-did-what-cve-enricher/1.0 (open-source asset inventory)"


# ==========================================
# CPE 2.2 <-> CPE 2.3 NORMALIZATION
# ==========================================
def cpe_22_to_23(cpe_str):
    """Convert Nmap CPE 2.2 URI (e.g. 'cpe:/a:openbsd:openssh:9.6') to CPE 2.3
    ('cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*'). Passes valid CPE 2.3 through."""
    raw = (cpe_str or "").strip()
    if not raw:
        return None
    if raw.startswith("cpe:2.3:"):
        parts = raw.split(":")
        if len(parts) < 6:
            return None
        while len(parts) < 13:
            parts.append("*")
        return ":".join(parts[:13])
    if not raw.startswith("cpe:/"):
        return None
    body = raw[5:]  # strip 'cpe:/'
    tokens = body.split(":")
    if len(tokens) < 3:
        return None
    part = tokens[0].lower()
    if part not in ("a", "o", "h"):
        return None
    # Map CPE 2.2 fields: part, vendor, product, version, update, edition, language
    fields = [part] + [t.strip() if t.strip() else "*" for t in tokens[1:7]]
    while len(fields) < 11:
        fields.append("*")
    return "cpe:2.3:" + ":".join(fields[:11])


def cpe23_has_version(cpe23):
    """Return True if a CPE 2.3 string has a concrete (non-wildcard) version component."""
    if not cpe23 or not cpe23.startswith("cpe:2.3:"):
        return False
    parts = cpe23.split(":")
    if len(parts) < 6:
        return False
    ver = parts[5].strip()
    return bool(ver) and ver not in ("*", "-", "any")


def parse_cpe_list(cpe_csv):
    """Split a comma-separated CPE column into deduplicated (cpe22, cpe23) tuples."""
    out = []
    seen = set()
    for tok in (cpe_csv or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        cpe23 = cpe_22_to_23(tok)
        if cpe23 and cpe23 not in seen:
            seen.add(cpe23)
            out.append((tok, cpe23))
    return out


# ==========================================
# CVSS & NVD JSON 2.0 PARSING
# ==========================================
def extract_cvss(cve_obj):
    """Extract (score: float, version: str, severity: str) from an NVD v2.0 `cve` dict."""
    metrics = cve_obj.get("metrics") or {}
    for key, ver_label in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key) or []
        if not entries:
            continue
        # Prefer Primary metric if available
        chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        cvss_data = chosen.get("cvssData") or {}
        try:
            score = float(cvss_data.get("baseScore") or 0.0)
        except Exception:
            score = 0.0
        severity = (
            cvss_data.get("baseSeverity")
            or chosen.get("baseSeverity")
            or _score_to_severity(score)
        ).upper()
        return score, ver_label, severity
    return 0.0, "", "UNKNOWN"


def _score_to_severity(score):
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "UNKNOWN"


def parse_nvd_cve_item(vuln_wrapper):
    """Parse one item from NVD v2.0 `vulnerabilities[]` into a normalized CVE dict."""
    cve = vuln_wrapper.get("cve") if isinstance(vuln_wrapper, dict) and "cve" in vuln_wrapper else vuln_wrapper
    if not isinstance(cve, dict):
        return None
    cve_id = (cve.get("id") or "").strip()
    if not cve_id:
        return None
    score, cvss_ver, severity = extract_cvss(cve)
    descs = cve.get("descriptions") or []
    desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
    if not desc and descs:
        desc = descs[0].get("value", "")
    refs = cve.get("references") or []
    ref_url = refs[0].get("url", "") if refs else f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    published = (cve.get("published") or "")[:10]
    return {
        "cve_id": cve_id,
        "cvss_score": score,
        "cvss_version": cvss_ver,
        "severity": severity,
        "description": desc.strip()[:600],
        "published_date": published,
        "reference_url": ref_url,
    }


def _http_get_json(url, headers=None, timeout=30, retries=3):
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    last_exc = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                if resp.headers.get("Content-Encoding") == "gzip" or raw[:2] == b"\x1f\x8b":
                    raw = gzip.decompress(raw)
                return json.loads(raw.decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in (429, 503, 504):
                backoff = 6.0 * (attempt + 1)
                print(f"    [!] HTTP {exc.code} rate/server limit; backing off {backoff:.0f}s...")
                time.sleep(backoff)
                continue
            raise
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < retries:
                time.sleep(2.0 * (attempt + 1))
                continue
            raise
    raise last_exc


# ==========================================
# CISA KEV SYNC
# ==========================================
def sync_cisa_kev(conn, cache_dir, kev_file=None, offline=False, refresh=False):
    """Load CISA KEV catalog from local file, cached JSON, or live CISA feed into `cisa_kev`."""
    cache_path = Path(cache_dir) / "cisa_kev.json"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    data = None

    if kev_file:
        print(f"[*] Loading CISA KEV from local file: {kev_file}")
        data = json.loads(Path(kev_file).read_text(encoding="utf-8"))
    elif not refresh and cache_path.exists():
        age_secs = time.time() - cache_path.stat().st_mtime
        if offline or age_secs < 86400:
            print(f"[*] Using cached CISA KEV ({cache_path.name}, age {int(age_secs // 3600)}h)")
            data = json.loads(cache_path.read_text(encoding="utf-8"))

    if data is None:
        if offline:
            print("[!] --offline set and no cached CISA KEV file found; skipping KEV sync.")
            return 0
        print("[*] Fetching latest CISA KEV catalog...")
        try:
            data = _http_get_json(CISA_KEV_URL, timeout=30)
            cache_path.write_text(json.dumps(data), encoding="utf-8")
        except Exception as exc:
            print(f"[!] Failed to fetch CISA KEV ({exc}); continuing with existing DB KEV rows.")
            return 0

    vulns = data.get("vulnerabilities") or []
    cursor = conn.cursor()
    for v in vulns:
        cve_id = (v.get("cveID") or "").strip()
        if not cve_id:
            continue
        cursor.execute(
            """
            INSERT INTO cisa_kev (
                cve_id, vendor_project, product, vulnerability_name,
                date_added, due_date, known_ransomware_use, required_action, short_description
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                vendor_project = excluded.vendor_project,
                product = excluded.product,
                vulnerability_name = excluded.vulnerability_name,
                date_added = excluded.date_added,
                due_date = excluded.due_date,
                known_ransomware_use = excluded.known_ransomware_use,
                required_action = excluded.required_action,
                short_description = excluded.short_description
            """,
            (
                cve_id,
                v.get("vendorProject", ""),
                v.get("product", ""),
                v.get("vulnerabilityName", ""),
                v.get("dateAdded", ""),
                v.get("dueDate", ""),
                v.get("knownRansomwareCampaignUse", ""),
                v.get("requiredAction", ""),
                v.get("shortDescription", ""),
            ),
        )
    conn.commit()
    print(f"[+] Synced {len(vulns)} CISA KEV entries into SQLite.")
    return len(vulns)


# ==========================================
# NVD CVE LOOKUP & LOCAL JSON IMPORT
# ==========================================
def upsert_cve_catalog(cursor, cve_dict):
    cursor.execute(
        """
        INSERT INTO cve_catalog (
            cve_id, cvss_score, cvss_version, severity, description, published_date, reference_url
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cve_id) DO UPDATE SET
            cvss_score = excluded.cvss_score,
            cvss_version = excluded.cvss_version,
            severity = excluded.severity,
            description = excluded.description,
            published_date = excluded.published_date,
            reference_url = excluded.reference_url
        """,
        (
            cve_dict["cve_id"],
            cve_dict["cvss_score"],
            cve_dict["cvss_version"],
            cve_dict["severity"],
            cve_dict["description"],
            cve_dict["published_date"],
            cve_dict["reference_url"],
        ),
    )


def fetch_nvd_cves_for_cpe(cpe23, api_key=None):
    """Query NIST NVD API v2.0 for all CVEs matching `cpe23` (handles pagination)."""
    headers = {"apiKey": api_key} if api_key else {}
    start_idx = 0
    per_page = 2000
    all_cves = []
    while True:
        params = urllib.parse.urlencode({
            "cpeName": cpe23,
            "startIndex": start_idx,
            "resultsPerPage": per_page,
        })
        data = _http_get_json(f"{NVD_API_URL}?{params}", headers=headers, timeout=30)
        vulns = data.get("vulnerabilities") or []
        for item in vulns:
            parsed = parse_nvd_cve_item(item)
            if parsed:
                all_cves.append(parsed)
        total = int(data.get("totalResults") or 0)
        start_idx += len(vulns)
        if not vulns or start_idx >= total:
            break
        time.sleep(0.65 if api_key else 6.2)
    return all_cves


def _extract_cpe23_criteria(cve_item):
    """Extract all vulnerable CPE 2.3 criteria strings from an NVD v2.0 CVE item (for offline feeds)."""
    cve = cve_item.get("cve") if "cve" in cve_item else cve_item
    cpes = set()
    for cfg in cve.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                if match.get("vulnerable", True) and match.get("criteria"):
                    cpes.add(match["criteria"])
    return cpes


def _cpe_matches_criteria(asset_cpe23, criteria_cpe23):
    """Simple prefix/version match for offline NVD JSON feeds (exact part/vendor/product + version)."""
    a = asset_cpe23.split(":")
    c = criteria_cpe23.split(":")
    if len(a) < 6 or len(c) < 6:
        return False
    # part, vendor, product must match
    if a[2:5] != c[2:5]:
        return False
    # Exact version match (or wildcard criteria without version bounds handled conservatively)
    return c[5] == a[5]


def ingest_local_nvd_json(conn, local_path, target_cpe23s):
    """Air-gapped offline matching: scan local NVD JSON 2.0 file(s) (.json or .json.gz)
    for CVEs matching `target_cpe23s`."""
    p = Path(local_path)
    files = sorted(p.rglob("*.json*")) if p.is_dir() else [p]
    cursor = conn.cursor()
    now = int(time.time())
    matched_by_cpe = {c: [] for c in target_cpe23s}

    for f in files:
        if not f.is_file():
            continue
        raw = gzip.decompress(f.read_bytes()) if f.suffix == ".gz" else f.read_bytes()
        data = json.loads(raw.decode("utf-8", errors="replace"))
        for item in data.get("vulnerabilities") or []:
            parsed = parse_nvd_cve_item(item)
            if not parsed:
                continue
            criteria_set = _extract_cpe23_criteria(item)
            hit_cpes = [
                tc for tc in target_cpe23s
                if any(_cpe_matches_criteria(tc, crit) for crit in criteria_set)
            ]
            if hit_cpes:
                upsert_cve_catalog(cursor, parsed)
                for tc in hit_cpes:
                    matched_by_cpe[tc].append(parsed["cve_id"])

    for cpe23, cve_ids in matched_by_cpe.items():
        cursor.execute("DELETE FROM cpe_cve_map WHERE cpe23 = ?", (cpe23,))
        for cid in sorted(set(cve_ids)):
            cursor.execute("INSERT OR IGNORE INTO cpe_cve_map (cpe23, cve_id) VALUES (?, ?)", (cpe23, cid))
        cursor.execute(
            "INSERT INTO cpe_cache_meta (cpe23, cve_count, fetched_at) VALUES (?, ?, ?) "
            "ON CONFLICT(cpe23) DO UPDATE SET cve_count = excluded.cve_count, fetched_at = excluded.fetched_at",
            (cpe23, len(set(cve_ids)), now),
        )
    conn.commit()
    total_links = sum(len(set(v)) for v in matched_by_cpe.values())
    print(f"[+] Offline NVD JSON matched {total_links} CPE->CVE link(s) across {len(target_cpe23s)} unique CPE(s).")


# ==========================================
# ASSET ENRICHMENT & MATERIALIZATION
# ==========================================
def collect_asset_cpes(conn, include_unversioned=False):
    """Collect all (asset_info, port, service_info, cpe22, cpe23) tuples from latest assets & open ports."""
    cursor = conn.cursor()
    rows = []

    # 1. Service-level CPEs from latest open ports
    svc_rows = cursor.execute(
        """
        SELECT a.ip, a.ip_int, a.subnet, a.hostname, a.latest_host_id,
               CAST(p.port AS INTEGER), COALESCE(p.service_info, ''), COALESCE(p.cpe, '')
        FROM ports p
        JOIN assets a ON p.host_id = a.latest_host_id
        WHERE p.state = 'open' AND p.cpe IS NOT NULL AND p.cpe != ''
        """
    ).fetchall()
    for ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe_csv in svc_rows:
        for cpe22, cpe23 in parse_cpe_list(cpe_csv):
            if include_unversioned or cpe23_has_version(cpe23):
                rows.append((ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23))

    # 2. OS-level CPEs from assets
    os_rows = cursor.execute(
        """
        SELECT ip, ip_int, subnet, hostname, latest_host_id, COALESCE(os, ''), COALESCE(os_cpe, '')
        FROM assets
        WHERE os_cpe IS NOT NULL AND os_cpe != ''
        """
    ).fetchall()
    for ip, ip_int, subnet, hostname, host_id, os_name, os_cpe_csv in os_rows:
        for cpe22, cpe23 in parse_cpe_list(os_cpe_csv):
            if include_unversioned or cpe23_has_version(cpe23):
                rows.append((ip, ip_int, subnet, hostname, host_id, 0, f"OS: {os_name}", cpe22, cpe23))

    return rows


def enrich_database(
    db_path="nmap_results.db",
    cache_dir=None,
    api_key=None,
    offline=False,
    refresh_kev=False,
    refresh_cpes=False,
    cache_ttl_days=7,
    kev_file=None,
    local_nvd_json=None,
    include_unversioned=False,
    min_cvss=0.0,
):
    """Run full CPE -> CVE + CISA KEV enrichment on `db_path` and materialize `asset_cves`."""
    cache_dir = Path(cache_dir) if cache_dir else (Path(db_path).resolve().parent / "cve_cache")
    api_key = api_key or os.environ.get("NVD_API_KEY")

    conn = sqlite3.connect(db_path, timeout=30.0)
    try:
        init_database(db_path, conn=conn)

        # 1. Sync CISA KEV catalog
        sync_cisa_kev(conn, cache_dir, kev_file=kev_file, offline=offline, refresh=refresh_kev)

        # 2. Collect all versioned CPEs from latest assets & open ports
        asset_cpe_rows = collect_asset_cpes(conn, include_unversioned=include_unversioned)
        unique_cpes = sorted({r[8] for r in asset_cpe_rows})
        print(f"[*] Found {len(unique_cpes)} unique versioned CPE(s) across {len(asset_cpe_rows)} asset/port occurrence(s).")

        # 3. Populate CPE -> CVE mappings (local NVD JSON, cached SQLite, or NVD API v2.0)
        cursor = conn.cursor()
        if local_nvd_json and unique_cpes:
            ingest_local_nvd_json(conn, local_nvd_json, unique_cpes)
        elif unique_cpes and not offline:
            ttl_secs = max(0, int(cache_ttl_days)) * 86400
            now = int(time.time())
            to_fetch = []
            for cpe23 in unique_cpes:
                if refresh_cpes:
                    to_fetch.append(cpe23)
                    continue
                row = cursor.execute(
                    "SELECT fetched_at FROM cpe_cache_meta WHERE cpe23 = ?", (cpe23,)
                ).fetchone()
                if not row or (now - int(row[0] or 0)) > ttl_secs:
                    to_fetch.append(cpe23)

            cached_cnt = len(unique_cpes) - len(to_fetch)
            if cached_cnt:
                print(f"[*] Reusing cached NVD results for {cached_cnt} CPE(s).")
            if to_fetch:
                delay = 0.65 if api_key else 6.2
                key_note = "API key detected (fast rate)" if api_key else "no NVD_API_KEY (6.2s/req polite rate)"
                print(f"[*] Querying NIST NVD API v2.0 for {len(to_fetch)} uncached CPE(s) — {key_note}...")
                for idx, cpe23 in enumerate(to_fetch, 1):
                    try:
                        cves = fetch_nvd_cves_for_cpe(cpe23, api_key=api_key)
                        cursor.execute("DELETE FROM cpe_cve_map WHERE cpe23 = ?", (cpe23,))
                        for c in cves:
                            upsert_cve_catalog(cursor, c)
                            cursor.execute(
                                "INSERT OR IGNORE INTO cpe_cve_map (cpe23, cve_id) VALUES (?, ?)",
                                (cpe23, c["cve_id"]),
                            )
                        cursor.execute(
                            "INSERT INTO cpe_cache_meta (cpe23, cve_count, fetched_at) VALUES (?, ?, ?) "
                            "ON CONFLICT(cpe23) DO UPDATE SET cve_count = excluded.cve_count, fetched_at = excluded.fetched_at",
                            (cpe23, len(cves), int(time.time())),
                        )
                        conn.commit()
                        print(f"    [{idx}/{len(to_fetch)}] {cpe23} -> {len(cves)} CVE(s)")
                    except Exception as exc:
                        print(f"    [{idx}/{len(to_fetch)}] [!] Failed {cpe23}: {exc}")
                    if idx < len(to_fetch):
                        time.sleep(delay)

        # 4. Cross-join `cve_catalog` with `cisa_kev` so even previously cached CVEs get latest KEV flags
        cursor.execute(
            """
            UPDATE cve_catalog
            SET
                is_kev = CASE WHEN EXISTS (SELECT 1 FROM cisa_kev k WHERE k.cve_id = cve_catalog.cve_id) THEN 1 ELSE 0 END,
                kev_ransomware = COALESCE((SELECT k.known_ransomware_use FROM cisa_kev k WHERE k.cve_id = cve_catalog.cve_id), ''),
                kev_due_date = COALESCE((SELECT k.due_date FROM cisa_kev k WHERE k.cve_id = cve_catalog.cve_id), ''),
                kev_action = COALESCE((SELECT k.required_action FROM cisa_kev k WHERE k.cve_id = cve_catalog.cve_id), '')
            """
        )

        # 5. Materialize current `asset_cves` snapshot (rebuilt cleanly so patched services drop off!)
        now_ms = int(time.time() * 1000)
        cursor.execute("DELETE FROM asset_cves")
        inserted = 0
        fts_by_host = {}

        for ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23 in asset_cpe_rows:
            cves = cursor.execute(
                """
                SELECT c.cve_id, c.cvss_score, c.severity, c.is_kev, c.kev_ransomware,
                       c.description, c.kev_action, c.reference_url
                FROM cpe_cve_map m
                JOIN cve_catalog c ON m.cve_id = c.cve_id
                WHERE m.cpe23 = ? AND c.cvss_score >= ?
                """,
                (cpe23, float(min_cvss)),
            ).fetchall()
            for cve_id, score, sev, is_kev, kev_rw, desc, kev_act, ref_url in cves:
                cursor.execute(
                    """
                    INSERT OR IGNORE INTO asset_cves (
                        ip, ip_int, subnet, hostname, port, service_info, cpe22, cpe23,
                        cve_id, cvss_score, severity, is_kev, kev_ransomware,
                        description, kev_action, reference_url, enriched_ts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ip, ip_int, subnet, hostname, port, svc_info, cpe22, cpe23,
                        cve_id, score, sev, is_kev, kev_rw,
                        desc, kev_act, ref_url, now_ms,
                    ),
                )
                if cursor.rowcount:
                    inserted += 1
                    if host_id:
                        fts_by_host.setdefault(host_id, set()).add(cve_id)

        for host_id, cve_ids in fts_by_host.items():
            cursor.execute(
                "INSERT INTO v_search (host_id, content) VALUES (?, ?)",
                (host_id, " ".join(sorted(cve_ids))),
            )

        conn.commit()

        # Print concise posture summary
        stats = cursor.execute(
            """
            SELECT
                COUNT(*) AS total,
                COUNT(DISTINCT cve_id) AS unique_cves,
                COUNT(DISTINCT ip) AS vuln_hosts,
                SUM(CASE WHEN is_kev = 1 THEN 1 ELSE 0 END) AS kev_hits,
                SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS crit,
                SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high,
                SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END) AS med,
                SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END) AS low
            FROM asset_cves
            """
        ).fetchone()
        total, uniq, vhosts, kevs, crit, high, med, low = [int(x or 0) for x in stats]
        print(
            f"[SUCCESS] Enriched {vhosts} vulnerable asset(s): {total} finding(s) ({uniq} unique CVEs) | "
            f"CISA KEV={kevs} | CRITICAL={crit}, HIGH={high}, MEDIUM={med}, LOW={low}"
        )
        return {
            "unique_cpes": len(unique_cpes),
            "findings": total,
            "unique_cves": uniq,
            "vulnerable_hosts": vhosts,
            "kev_hits": kevs,
            "critical": crit,
            "high": high,
            "medium": med,
            "low": low,
        }
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(
        description="Enrich Nmap CPEs in nmap_results.db with NIST NVD CVEs + CISA KEV (offline-capable)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--db", default="nmap_results.db", help="Path to SQLite database.")
    parser.add_argument("--cache-dir", default=None, help="Directory for cached CISA KEV JSON (default: <db_dir>/cve_cache).")
    parser.add_argument("--nvd-api-key", default=None, help="Optional free NIST NVD API key (or set NVD_API_KEY env var) for 10x faster queries.")
    parser.add_argument("--offline", action="store_true", help="Zero outbound HTTP calls; use cached SQLite CPE->CVE maps & cached CISA KEV only.")
    parser.add_argument("--kev-file", default=None, help="Path to a local CISA known_exploited_vulnerabilities.json file.")
    parser.add_argument("--local-nvd-json", default=None, help="Path to local NVD JSON 2.0 file or folder (.json/.json.gz) for air-gapped enrichment.")
    parser.add_argument("--refresh-kev", action="store_true", help="Force re-download of CISA KEV catalog.")
    parser.add_argument("--refresh-cpes", action="store_true", help="Ignore CPE cache TTL and re-query NVD for all CPEs.")
    parser.add_argument("--cache-ttl-days", type=int, default=7, help="Days to reuse cached NVD results per unique CPE.")
    parser.add_argument("--min-cvss", type=float, default=0.0, help="Only store findings with CVSS >= this threshold (e.g. 4.0).")
    parser.add_argument("--include-unversioned", action="store_true", help="Also query CPEs lacking a version string (noisy; off by default).")
    args = parser.parse_args()

    enrich_database(
        db_path=args.db,
        cache_dir=args.cache_dir,
        api_key=args.nvd_api_key,
        offline=args.offline,
        refresh_kev=args.refresh_kev,
        refresh_cpes=args.refresh_cpes,
        cache_ttl_days=args.cache_ttl_days,
        kev_file=args.kev_file,
        local_nvd_json=args.local_nvd_json,
        include_unversioned=args.include_unversioned,
        min_cvss=args.min_cvss,
    )


if __name__ == "__main__":
    main()
