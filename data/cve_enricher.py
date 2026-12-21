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
import csv
import gzip
import io
import json
import os
import re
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

from UnifiedSecurityImporter import init_database, ip_to_int, ip_to_subnet24  # noqa: E402
from exploitdb_enricher import enrich_exploitdb  # noqa: E402
from intel_extractors import (  # noqa: E402
    APPLIANCE_DEVICE_ROLES,
    WHATWEB_TECH_TO_SLUG,
    cve_applicable_to_host,
    dpkg_version_compare,
    extract_attack_vector,
    extract_fingerprintx_intel,
    extract_http_nse_intel,
    extract_nuclei_cve_ids,
    extract_nuclei_version_intel,
    extract_smb_nse_intel,
    extract_whatweb_plugins_intel,
    is_ambiguous_os_cpes,
    is_bogus_cpe,
    is_bogus_service_cpe,
    is_broad_cpe,
    is_generic_os_guess_cpe,
    normalize_cpe23_for_nvd,
    parse_distro_package_banner,
    slug_version_to_cpe23,
)

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_CSV_GZ_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
OSV_API_URL = "https://api.osv.dev/v1/query"
DEBIAN_SECURITY_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
USER_AGENT = "nmap-did-what-cve-enricher/1.0 (open-source asset inventory)"

# Maps (cpe_vendor, cpe_product) -> (osv_ecosystem, osv_package_name) for modern OSS/web stacks
CPE_TO_OSV_PACKAGE = {
    ("grafana", "grafana"): ("Go", "github.com/grafana/grafana"),
    ("kubernetes", "kubernetes"): ("Go", "k8s.io/kubernetes"),
    ("docker", "docker"): ("Go", "github.com/moby/moby"),
    ("traefik", "traefik"): ("Go", "github.com/traefik/traefik"),
    ("prometheus", "prometheus"): ("Go", "github.com/prometheus/prometheus"),
    ("jquery", "jquery"): ("npm", "jquery"),
    ("getbootstrap", "bootstrap"): ("npm", "bootstrap"),
    ("drupal", "drupal"): ("Packagist", "drupal/core"),
    ("nextcloud", "nextcloud"): ("Packagist", "nextcloud/server"),
    ("joomla", "joomla"): ("Packagist", "joomla/joomla-cms"),
    ("wordpress", "wordpress"): ("WordPress", "wordpress"),
    ("nodejs", "node.js"): ("npm", "node"),
    ("python", "python"): ("OSS-Fuzz", "cpython3"),
    ("php", "php"): ("OSS-Fuzz", "php-src"),
    ("openssl", "openssl"): ("OSS-Fuzz", "openssl"),
    ("f5", "nginx"): ("OSS-Fuzz", "nginx"),
    ("igor_sysoev", "nginx"): ("OSS-Fuzz", "nginx"),
    ("redis", "redis"): ("OSS-Fuzz", "redis"),
}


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
        return normalize_cpe23_for_nvd(":".join(parts[:13]))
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
    return normalize_cpe23_for_nvd("cpe:2.3:" + ":".join(fields[:11]))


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


def extract_cvss_vector(cve_obj):
    """Extract (attack_vector, cvss_vector_string) from an NVD v2.0 `cve` dict."""
    metrics = cve_obj.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        cvss_data = chosen.get("cvssData") or {}
        vec = str(cvss_data.get("vectorString") or "").strip()
        av = str(cvss_data.get("attackVector") or cvss_data.get("accessVector") or "").strip().upper()
        if av == "ADJACENT_NETWORK":
            av = "ADJACENT"
        if not av and vec:
            av = extract_attack_vector(vec)
        if av or vec:
            return av, vec
    return "", ""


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


def parse_nvd_cve_item(vuln_wrapper, include_disputed=False):
    """Parse one item from NVD v2.0 `vulnerabilities[]` into a normalized CVE dict.
    Always drops Rejected/Deferred CVEs, and drops Disputed CVEs unless `include_disputed=True`."""
    cve = vuln_wrapper.get("cve") if isinstance(vuln_wrapper, dict) and "cve" in vuln_wrapper else vuln_wrapper
    if not isinstance(cve, dict):
        return None
    status = (cve.get("vulnStatus") or "").strip().lower()
    if status in ("rejected", "deferred"):
        return None
    if not include_disputed and status == "disputed":
        return None
    # Also catch older NVD entries marked ** DISPUTED ** / ** REJECT ** in English description
    descs = cve.get("descriptions") or []
    desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
    if not desc and descs:
        desc = descs[0].get("value", "")
    desc_upper = desc.upper()
    if "** REJECT **" in desc_upper:
        return None
    if not include_disputed and "** DISPUTED **" in desc_upper:
        return None
    cve_id = (cve.get("id") or "").strip()
    if not cve_id:
        return None
    score, cvss_ver, severity = extract_cvss(cve)
    attack_vector, cvss_vector = extract_cvss_vector(cve)
    refs = cve.get("references") or []
    ref_url = refs[0].get("url", "") if refs else f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    published = (cve.get("published") or "")[:10]
    return {
        "cve_id": cve_id,
        "cvss_score": score,
        "cvss_version": cvss_ver,
        "severity": severity,
        "attack_vector": attack_vector,
        "cvss_vector": cvss_vector,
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
def _http_post_json(url, payload, timeout=25, retries=3):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        method="POST",
    )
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
                time.sleep(3.0 * (attempt + 1))
                continue
            raise
        except Exception as exc:
            last_exc = exc
            if attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    raise last_exc


def upsert_cve_catalog(cursor, cve_dict, advisory_source="NVD"):
    """Insert or update a CVE/GHSA catalog entry without clobbering richer NVD CVSS scores."""
    cursor.execute(
        """
        INSERT INTO cve_catalog (
            cve_id, cvss_score, cvss_version, severity, description,
            published_date, reference_url, advisory_source, attack_vector, cvss_vector
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(cve_id) DO UPDATE SET
            cvss_score = CASE
                WHEN excluded.cvss_score > cve_catalog.cvss_score OR cve_catalog.cvss_score = 0 THEN excluded.cvss_score
                ELSE cve_catalog.cvss_score
            END,
            cvss_version = CASE
                WHEN excluded.cvss_version != '' THEN excluded.cvss_version
                ELSE cve_catalog.cvss_version
            END,
            severity = CASE
                WHEN excluded.cvss_score >= cve_catalog.cvss_score AND excluded.severity != 'UNKNOWN' THEN excluded.severity
                ELSE cve_catalog.severity
            END,
            description = CASE
                WHEN excluded.description != '' AND (cve_catalog.description = '' OR excluded.advisory_source = 'NVD') THEN excluded.description
                ELSE cve_catalog.description
            END,
            published_date = COALESCE(NULLIF(excluded.published_date, ''), cve_catalog.published_date),
            reference_url = COALESCE(NULLIF(excluded.reference_url, ''), cve_catalog.reference_url),
            advisory_source = CASE
                WHEN cve_catalog.advisory_source = 'NVD' THEN 'NVD'
                ELSE excluded.advisory_source
            END,
            attack_vector = COALESCE(NULLIF(excluded.attack_vector, ''), cve_catalog.attack_vector),
            cvss_vector = COALESCE(NULLIF(excluded.cvss_vector, ''), cve_catalog.cvss_vector)
        """,
        (
            cve_dict["cve_id"],
            cve_dict["cvss_score"],
            cve_dict["cvss_version"],
            cve_dict["severity"],
            cve_dict["description"],
            cve_dict["published_date"],
            cve_dict["reference_url"],
            cve_dict.get("advisory_source") or advisory_source,
            cve_dict.get("attack_vector") or "",
            cve_dict.get("cvss_vector") or "",
        ),
    )


# ==========================================
# OSV.DEV / GITHUB SECURITY ADVISORIES (GHSA)
# ==========================================
def parse_osv_vuln(vuln_obj):
    """Normalize one OSV.dev / GHSA vulnerability object into a `cve_catalog` dict."""
    if not isinstance(vuln_obj, dict):
        return None
    osv_id = (vuln_obj.get("id") or "").strip()
    aliases = [str(a).strip() for a in (vuln_obj.get("aliases") or []) if str(a).strip()]
    # Prefer canonical CVE-* alias so it joins seamlessly with CISA KEV, EPSS, and Exploit-DB
    cve_alias = next((a.upper() for a in aliases if a.upper().startswith("CVE-")), None)
    ghsa_alias = next((a for a in aliases if a.upper().startswith("GHSA-")), None)
    primary_id = cve_alias or ghsa_alias or osv_id
    if not primary_id:
        return None

    # Extract CVSS / severity
    db_spec = vuln_obj.get("database_specific") or {}
    sev_label = str(db_spec.get("severity") or "").strip().upper()
    if sev_label == "MODERATE":
        sev_label = "MEDIUM"
    score = 0.0
    cvss_ver = ""
    try:
        if db_spec.get("cvss_score") is not None:
            score = float(db_spec["cvss_score"])
            cvss_ver = "3.1"
    except Exception:
        score = 0.0

    attack_vector = ""
    cvss_vector = ""
    for sev_entry in vuln_obj.get("severity") or []:
        if not isinstance(sev_entry, dict):
            continue
        raw_s = str(sev_entry.get("score") or "").strip()
        if raw_s.upper().startswith("CVSS:") and not cvss_vector:
            cvss_vector = raw_s
            attack_vector = extract_attack_vector(raw_s)
        try:
            cand_score = float(raw_s)
            if cand_score > score:
                score = cand_score
                cvss_ver = "3.1" if "V3" in str(sev_entry.get("type") or "") else "2.0"
        except ValueError:
            pass

    if score == 0.0 and sev_label:
        score = {"CRITICAL": 9.5, "HIGH": 7.8, "MEDIUM": 5.5, "LOW": 3.0}.get(sev_label, 0.0)
    if not sev_label or sev_label not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        sev_label = _score_to_severity(score)

    summary = (vuln_obj.get("summary") or vuln_obj.get("details") or "").strip()[:600]
    refs = vuln_obj.get("references") or []
    ref_url = next((r.get("url", "") for r in refs if isinstance(r, dict) and r.get("url")), "")
    if not ref_url:
        ref_url = f"https://osv.dev/vulnerability/{osv_id}" if osv_id else f"https://nvd.nist.gov/vuln/detail/{primary_id}"
    published = str(vuln_obj.get("published") or "")[:10]

    return {
        "cve_id": primary_id,
        "cvss_score": score,
        "cvss_version": cvss_ver,
        "severity": sev_label,
        "attack_vector": attack_vector,
        "cvss_vector": cvss_vector,
        "description": summary,
        "published_date": published,
        "reference_url": ref_url,
        "advisory_source": "OSV/GHSA",
    }


def collect_osv_observations(asset_cpe_rows):
    """Map collected high-confidence CPE observations to OSV.dev (ecosystem, package, version) queries."""
    obs = []
    seen = set()
    for row in asset_cpe_rows:
        ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23, source = row
        parts = (cpe23 or "").split(":")
        if len(parts) < 6:
            continue
        vendor, product, version = parts[3].lower(), parts[4].lower(), parts[5].strip()
        if not version or version in ("*", "-"):
            continue
        osv_pkg = CPE_TO_OSV_PACKAGE.get((vendor, product))
        if not osv_pkg:
            continue
        eco, pkg_name = osv_pkg
        pkg_key = f"{eco}:{pkg_name}:{version}"
        dedup = (ip, port, pkg_key)
        if dedup in seen:
            continue
        seen.add(dedup)
        obs.append((ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23, source, eco, pkg_name, version, pkg_key))
    return obs


def sync_osv_advisories(
    conn,
    osv_obs,
    offline=False,
    refresh=False,
    cache_ttl_days=7,
    local_osv_json=None,
):
    """Query OSV.dev (or load local OSV JSON) for unique detected OSS packages, caching in SQLite."""
    unique_pkgs = {}
    for item in osv_obs:
        eco, pkg_name, ver, pkg_key = item[10], item[11], item[12], item[13]
        unique_pkgs[pkg_key] = (eco, pkg_name, ver)
    if not unique_pkgs:
        return 0

    cursor = conn.cursor()
    now = int(time.time())
    total_links = 0

    if local_osv_json:
        raw = json.loads(Path(local_osv_json).read_text(encoding="utf-8"))
        # Supports either {"pkg_key": {"vulns": [...]}} or flat {"vulns": [...]}
        for pkg_key in sorted(unique_pkgs):
            if isinstance(raw, dict) and pkg_key in raw:
                vulns = (raw[pkg_key] or {}).get("vulns") or []
            elif isinstance(raw, dict) and "vulns" in raw:
                vulns = raw.get("vulns") or []
            else:
                vulns = []
            cursor.execute("DELETE FROM osv_vuln_map WHERE pkg_key = ?", (pkg_key,))
            parsed_ids = set()
            for v in vulns:
                parsed = parse_osv_vuln(v)
                if parsed:
                    upsert_cve_catalog(cursor, parsed, advisory_source="OSV/GHSA")
                    cursor.execute("INSERT OR IGNORE INTO osv_vuln_map (pkg_key, cve_id) VALUES (?, ?)", (pkg_key, parsed["cve_id"]))
                    parsed_ids.add(parsed["cve_id"])
            cursor.execute(
                "INSERT INTO osv_cache_meta (pkg_key, vuln_count, fetched_at) VALUES (?, ?, ?) "
                "ON CONFLICT(pkg_key) DO UPDATE SET vuln_count = excluded.vuln_count, fetched_at = excluded.fetched_at",
                (pkg_key, len(parsed_ids), now),
            )
            total_links += len(parsed_ids)
        conn.commit()
        print(f"[+] Offline OSV/GHSA matched {total_links} advisory link(s) across {len(unique_pkgs)} package(s).")
        return total_links

    if offline:
        return 0

    ttl_secs = max(0, int(cache_ttl_days)) * 86400
    to_fetch = []
    for pkg_key in sorted(unique_pkgs):
        if refresh:
            to_fetch.append(pkg_key)
            continue
        row = cursor.execute("SELECT fetched_at FROM osv_cache_meta WHERE pkg_key = ?", (pkg_key,)).fetchone()
        if not row or (now - int(row[0] or 0)) > ttl_secs:
            to_fetch.append(pkg_key)

    cached_cnt = len(unique_pkgs) - len(to_fetch)
    if cached_cnt:
        print(f"[*] Reusing cached OSV.dev/GHSA results for {cached_cnt} package(s).")
    if to_fetch:
        print(f"[*] Querying OSV.dev/GHSA API (free, no key) for {len(to_fetch)} OSS package(s)...")
        for idx, pkg_key in enumerate(to_fetch, 1):
            eco, pkg_name, ver = unique_pkgs[pkg_key]
            try:
                data = _http_post_json(
                    OSV_API_URL,
                    {"version": ver, "package": {"name": pkg_name, "ecosystem": eco}},
                    timeout=20,
                )
                vulns = (data or {}).get("vulns") or []
                cursor.execute("DELETE FROM osv_vuln_map WHERE pkg_key = ?", (pkg_key,))
                parsed_ids = set()
                for v in vulns:
                    parsed = parse_osv_vuln(v)
                    if parsed:
                        upsert_cve_catalog(cursor, parsed, advisory_source="OSV/GHSA")
                        cursor.execute("INSERT OR IGNORE INTO osv_vuln_map (pkg_key, cve_id) VALUES (?, ?)", (pkg_key, parsed["cve_id"]))
                        parsed_ids.add(parsed["cve_id"])
                cursor.execute(
                    "INSERT INTO osv_cache_meta (pkg_key, vuln_count, fetched_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(pkg_key) DO UPDATE SET vuln_count = excluded.vuln_count, fetched_at = excluded.fetched_at",
                    (pkg_key, len(parsed_ids), int(time.time())),
                )
                conn.commit()
                total_links += len(parsed_ids)
                print(f"    [{idx}/{len(to_fetch)}] OSV {pkg_key} -> {len(parsed_ids)} advisory(ies)")
            except Exception as exc:
                print(f"    [{idx}/{len(to_fetch)}] [!] OSV failed {pkg_key}: {exc}")
            if idx < len(to_fetch):
                time.sleep(0.2)
    return total_links


# ==========================================
# FIRST.ORG EPSS (EXPLOIT PREDICTION SCORING)
# ==========================================
def sync_epss_scores(conn, cache_dir, epss_file=None, offline=False, refresh=False):
    """
    Stream FIRST.org daily EPSS CSV (.csv or .csv.gz) and store scores ONLY for CVEs present
    in `cve_catalog` or `asset_cves` (keeps SQLite fast and tiny!), then apply to both tables.
    """
    cache_path = Path(cache_dir) / "epss_scores.csv.gz"
    cache_path.parent.mkdir(parents=True, exist_ok=True)

    target_cves = {
        r[0].upper() for r in conn.execute(
            "SELECT cve_id FROM cve_catalog WHERE cve_id LIKE 'CVE-%' "
            "UNION SELECT cve_id FROM asset_cves WHERE cve_id LIKE 'CVE-%'"
        ).fetchall()
    }
    if not target_cves:
        return 0

    src_path = None
    if epss_file:
        src_path = Path(epss_file)
        print(f"[*] Loading FIRST.org EPSS scores from local file: {src_path}")
    elif not refresh and cache_path.is_file():
        age_secs = time.time() - cache_path.stat().st_mtime
        if offline or age_secs < 86400:
            src_path = cache_path
            print(f"[*] Using cached FIRST.org EPSS ({cache_path.name}, age {int(age_secs // 3600)}h)")

    if src_path is None:
        if offline:
            print("[*] --offline: reusing existing EPSS scores in SQLite.")
        else:
            print("[*] Downloading latest FIRST.org EPSS daily feed (~2MB gzip)...")
            try:
                req = urllib.request.Request(EPSS_CSV_GZ_URL, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=45) as resp:
                    cache_path.write_bytes(resp.read())
                src_path = cache_path
            except Exception as exc:
                print(f"[!] Failed to download EPSS feed ({exc}); continuing with existing DB scores.")

    loaded = 0
    if src_path and src_path.is_file():
        opener = gzip.open if str(src_path).endswith(".gz") else open
        score_date = ""
        rows_to_upsert = []
        with opener(src_path, "rt", encoding="utf-8", errors="replace", newline="") as fh:
            for line in fh:
                if line.startswith("#"):
                    if "score_date:" in line:
                        score_date = line.split("score_date:", 1)[1].strip()[:10]
                    continue
                if line.lower().startswith("cve,"):
                    continue
                parts = line.strip().split(",")
                if len(parts) < 3:
                    continue
                cid = parts[0].strip().upper()
                if cid not in target_cves:
                    continue
                try:
                    sc = float(parts[1])
                    pct = float(parts[2])
                except ValueError:
                    continue
                rows_to_upsert.append((cid, sc, pct, score_date))

        cursor = conn.cursor()
        cursor.executemany(
            """
            INSERT INTO epss_scores (cve_id, epss_score, epss_percentile, score_date)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                epss_score = excluded.epss_score,
                epss_percentile = excluded.epss_percentile,
                score_date = excluded.score_date
            """,
            rows_to_upsert,
        )
        loaded = len(rows_to_upsert)

    # Apply EPSS scores onto `cve_catalog` and `asset_cves`
    cursor = conn.cursor()
    cursor.execute(
        """
        UPDATE cve_catalog
        SET
            epss_score = COALESCE((SELECT e.epss_score FROM epss_scores e WHERE e.cve_id = cve_catalog.cve_id), epss_score, 0.0),
            epss_percentile = COALESCE((SELECT e.epss_percentile FROM epss_scores e WHERE e.cve_id = cve_catalog.cve_id), epss_percentile, 0.0)
        """
    )
    cursor.execute(
        """
        UPDATE asset_cves
        SET
            epss_score = COALESCE((SELECT e.epss_score FROM epss_scores e WHERE e.cve_id = asset_cves.cve_id), epss_score, 0.0),
            epss_percentile = COALESCE((SELECT e.epss_percentile FROM epss_scores e WHERE e.cve_id = asset_cves.cve_id), epss_percentile, 0.0)
        """
    )
    conn.commit()
    print(f"[+] Applied FIRST.org EPSS probability scores to {loaded} matched CVE(s).")
    return loaded


def fetch_nvd_cves_for_cpe(cpe23, api_key=None, include_disputed=False):
    """Query NIST NVD API v2.0 for CVEs where `cpe23` is actually vulnerable (`&isVulnerable`)."""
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
        # NVD API v2.0 requires `isVulnerable` as a valueless query flag (drops "running on OS" noise!)
        data = _http_get_json(f"{NVD_API_URL}?{params}&isVulnerable", headers=headers, timeout=30)
        vulns = data.get("vulnerabilities") or []
        for item in vulns:
            parsed = parse_nvd_cve_item(item, include_disputed=include_disputed)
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


def ingest_local_nvd_json(conn, local_path, target_cpe23s, include_disputed=False):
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
            parsed = parse_nvd_cve_item(item, include_disputed=include_disputed)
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
def collect_asset_cpes(
    conn,
    include_unversioned=False,
    services_only=False,
    include_broad_cpes=False,
    include_os_guesses=False,
):
    """
    Collect deduplicated (ip, ip_int, subnet, hostname, host_id, port, service_info, cpe22, cpe23, source)
    tuples from:
      1. Nmap open-port CPEs (`ports.cpe`)
      2. High-confidence Nmap OS CPEs (`assets.os_cpe`, unless `--services-only` or ambiguous fan-out)
      3. Nmap HTTP & SMB NSE scripts (`script_results`: http-server-header, http-headers, http-generator, smb-os-discovery)
      4. WhatWeb versioned technologies & `plugins_json` (e.g., PHP, WordPress, Proxmox `pvemanagerlib.js?ver=...`)
      5. Nuclei version-detection templates (`nuclei_results.extracted_results`)

    Returns (rows, skipped_stats_dict).
    """
    cursor = conn.cursor()
    seen_keys = {}  # (ip, port, cpe23) -> row tuple (keeps highest-confidence source)
    SOURCE_RANK = {
        "nuclei-version": 5,
        "smb-nse": 4,
        "http-nse": 4,
        "fingerprintx": 4,
        "whatweb": 3,
        "nmap-cpe": 2,
        "os-cpe": 1,
    }
    skipped = {"bogus": 0, "broad": 0, "ambiguous_os": 0, "unversioned": 0}

    def _consider(ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23, source):
        if not cpe23:
            return
        if not include_unversioned and not cpe23_has_version(cpe23):
            skipped["unversioned"] += 1
            return
        bogus, _ = is_bogus_cpe(cpe23)
        if bogus:
            skipped["bogus"] += 1
            return
        if not include_broad_cpes and is_broad_cpe(cpe23):
            skipped["broad"] += 1
            return
        key = (ip, int(port or 0), cpe23)
        prev = seen_keys.get(key)
        if prev is None or SOURCE_RANK.get(source, 0) > SOURCE_RANK.get(prev[9], 0):
            seen_keys[key] = (ip, ip_int or 0, subnet or "", hostname or "", host_id, int(port or 0), svc_info, cpe22, cpe23, source)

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
            if is_bogus_service_cpe(svc_info, cpe23):
                skipped["bogus"] += 1
                continue
            _consider(ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23, "nmap-cpe")

    # 2. High-confidence OS-level CPEs from assets (skipped when --services-only, ambiguous multi-guess,
    #    or on confirmed Nuclei/fingerprintx appliances whose Nmap -O kernel guess is unreliable)
    if not services_only:
        os_rows = cursor.execute(
            """
            SELECT ip, ip_int, subnet, hostname, latest_host_id,
                   COALESCE(os, ''), COALESCE(os_cpe, ''), COALESCE(os_accuracy, 0),
                   COALESCE(device_role, ''), COALESCE(identity_confidence, '')
            FROM assets
            WHERE os_cpe IS NOT NULL AND os_cpe != ''
            """
        ).fetchall()
        for ip, ip_int, subnet, hostname, host_id, os_name, os_cpe_csv, os_acc, dev_role, id_conf in os_rows:
            parsed_cpes = parse_cpe_list(os_cpe_csv)
            is_confirmed_appliance = (
                dev_role in APPLIANCE_DEVICE_ROLES
                and (str(id_conf).startswith("High") or str(id_conf).startswith("Medium"))
            )
            if not include_os_guesses and is_ambiguous_os_cpes(parsed_cpes, os_accuracy=os_acc):
                skipped["ambiguous_os"] += len(parsed_cpes)
                continue
            for cpe22, cpe23 in parsed_cpes:
                if not include_os_guesses and is_confirmed_appliance and is_generic_os_guess_cpe(cpe23):
                    skipped["ambiguous_os"] += 1
                    continue
                _consider(ip, ip_int, subnet, hostname, host_id, 0, f"OS: {os_name}", cpe22, cpe23, "os-cpe")

    # 3. Nmap HTTP, SMB & RDP NSE scripts (much higher precision than OS TCP/IP guesses!)
    nse_rows = cursor.execute(
        """
        SELECT a.ip, a.ip_int, a.subnet, a.hostname, a.latest_host_id,
               CAST(p.port AS INTEGER), sr.script_id, COALESCE(sr.output, '')
        FROM script_results sr
        JOIN ports p ON sr.port_id = p.id
        JOIN assets a ON p.host_id = a.latest_host_id
        WHERE p.state = 'open'
          AND sr.script_id IN (
            'http-server-header', 'http-headers', 'http-generator',
            'http-title', 'http-enum', 'smb-os-discovery', 'rdp-ntlm-info'
          )
        """
    ).fetchall()
    for ip, ip_int, subnet, hostname, host_id, port, sid, out in nse_rows:
        for slug, ver, label in extract_http_nse_intel(sid, out):
            cpe23 = slug_version_to_cpe23(slug, ver)
            if cpe23:
                _consider(ip, ip_int, subnet, hostname, host_id, port, label, "", cpe23, "http-nse")
        for slug, ver, label in extract_smb_nse_intel(sid, out):
            cpe23 = slug_version_to_cpe23(slug, ver)
            if cpe23:
                _consider(ip, ip_int, subnet, hostname, host_id, port, label, "", cpe23, "smb-nse")

    # 4. WhatWeb versioned technologies + plugins_json (e.g. PHP, WordPress, Proxmox JS version)
    ww_tech_rows = cursor.execute(
        """
        SELECT w.ip, COALESCE(a.ip_int, w.ip_int, 0), COALESCE(a.subnet, w.subnet, ''),
               COALESCE(a.hostname, ''), a.latest_host_id, CAST(COALESCE(w.port, 0) AS INTEGER),
               t.technology, COALESCE(t.version, ''), COALESCE(w.url, '')
        FROM whatweb_technologies t
        JOIN whatweb_results w ON t.whatweb_id = w.id
        LEFT JOIN assets a ON w.ip = a.ip
        WHERE t.version IS NOT NULL AND t.version != ''
        """
    ).fetchall()
    for ip, ip_int, subnet, hostname, host_id, port, tech, ver, url in ww_tech_rows:
        slug = WHATWEB_TECH_TO_SLUG.get((tech or "").strip().lower())
        if not slug:
            continue
        cpe23 = slug_version_to_cpe23(slug, ver)
        if cpe23:
            _consider(ip, ip_int, subnet, hostname, host_id, port, f"WhatWeb: {tech} {ver}", "", cpe23, "whatweb")

    ww_plugin_rows = cursor.execute(
        """
        SELECT w.ip, COALESCE(a.ip_int, w.ip_int, 0), COALESCE(a.subnet, w.subnet, ''),
               COALESCE(a.hostname, ''), a.latest_host_id, CAST(COALESCE(w.port, 0) AS INTEGER),
               COALESCE(w.plugins_json, '')
        FROM whatweb_results w
        LEFT JOIN assets a ON w.ip = a.ip
        WHERE w.plugins_json IS NOT NULL AND w.plugins_json != '' AND w.plugins_json != '{}'
        """
    ).fetchall()
    for ip, ip_int, subnet, hostname, host_id, port, pjson in ww_plugin_rows:
        for slug, ver, label in extract_whatweb_plugins_intel(pjson):
            cpe23 = slug_version_to_cpe23(slug, ver)
            if cpe23:
                _consider(ip, ip_int, subnet, hostname, host_id, port, label, "", cpe23, "whatweb")

    # 5. Nuclei version-detection templates (`extracted_results`)
    nu_rows = cursor.execute(
        """
        SELECT n.ip, COALESCE(a.ip_int, 0), COALESCE(a.subnet, ''), COALESCE(a.hostname, ''),
               a.latest_host_id, CAST(COALESCE(n.port, 0) AS INTEGER),
               COALESCE(n.template_id, ''), COALESCE(n.template_name, ''),
               COALESCE(n.extracted_results, ''), COALESCE(n.description, '')
        FROM nuclei_results n
        LEFT JOIN assets a ON n.ip = a.ip
        WHERE n.ip IS NOT NULL AND n.ip != ''
          AND n.extracted_results IS NOT NULL AND n.extracted_results != ''
        """
    ).fetchall()
    for ip, ip_int, subnet, hostname, host_id, port, tid, tname, ext, desc in nu_rows:
        ip_int = ip_int or ip_to_int(ip)
        subnet = subnet or ip_to_subnet24(ip)
        for slug, ver, label in extract_nuclei_version_intel(tid, tname, ext, desc):
            cpe23 = slug_version_to_cpe23(slug, ver)
            if cpe23:
                _consider(ip, ip_int, subnet, hostname, host_id, port, label, "", cpe23, "nuclei-version")

    # 6. Praetorian `fingerprintx` versioned CPEs & HTTP/banner headers
    try:
        fpx_rows = cursor.execute(
            """
            SELECT f.ip, COALESCE(a.ip_int, f.ip_int, 0), COALESCE(a.subnet, f.subnet, ''),
                   COALESCE(a.hostname, ''), a.latest_host_id, CAST(COALESCE(f.port, 0) AS INTEGER),
                   COALESCE(f.protocol, ''), COALESCE(f.version, ''),
                   COALESCE(f.banner, ''), COALESCE(f.metadata_json, '')
            FROM fingerprintx_results f
            LEFT JOIN assets a ON f.ip = a.ip
            WHERE f.ip IS NOT NULL AND f.ip != ''
            """
        ).fetchall()
    except sqlite3.OperationalError:
        fpx_rows = []
    for ip, ip_int, subnet, hostname, host_id, port, proto, ver, banner, meta_json in fpx_rows:
        ip_int = ip_int or ip_to_int(ip)
        subnet = subnet or ip_to_subnet24(ip)
        direct_cpes, slug_items = extract_fingerprintx_intel(proto, ver, banner, meta_json)
        for cpe23, label in direct_cpes:
            _consider(ip, ip_int, subnet, hostname, host_id, port, label, "", cpe23, "fingerprintx")
        for slug, sver, label in slug_items:
            cpe23 = slug_version_to_cpe23(slug, sver)
            if cpe23:
                _consider(ip, ip_int, subnet, hostname, host_id, port, label, "", cpe23, "fingerprintx")

    return list(seen_keys.values()), skipped


def collect_nuclei_direct_cves(conn):
    """Collect directly verified CVE hits from `nuclei_results` (highest precision, zero CPE guessing)."""
    rows = conn.execute(
        """
        SELECT n.ip, COALESCE(a.ip_int, 0), COALESCE(a.subnet, ''), COALESCE(a.hostname, ''),
               a.latest_host_id, CAST(COALESCE(n.port, 0) AS INTEGER),
               COALESCE(n.template_id, ''), COALESCE(n.template_name, ''),
               COALESCE(n.severity, 'medium'), COALESCE(n.description, ''),
               COALESCE(n.matched_at, ''), COALESCE(n.cve_ids, '')
        FROM nuclei_results n
        LEFT JOIN assets a ON n.ip = a.ip
        WHERE n.ip IS NOT NULL AND n.ip != ''
        """
    ).fetchall()
    out = []
    for ip, ip_int, subnet, hostname, host_id, port, tid, tname, sev, desc, matched_at, cve_csv in rows:
        cids = extract_nuclei_cve_ids(tid, cve_csv)
        if not cids:
            continue
        ip_int = ip_int or ip_to_int(ip)
        subnet = subnet or ip_to_subnet24(ip)
        for cid in cids:
            out.append({
                "ip": ip,
                "ip_int": ip_int,
                "subnet": subnet,
                "hostname": hostname,
                "host_id": host_id,
                "port": port,
                "template_id": tid,
                "template_name": tname,
                "severity": (sev or "MEDIUM").upper(),
                "description": desc or tname,
                "matched_at": matched_at,
                "cve_id": cid,
            })
    return out


# ==========================================
# DEBIAN SECURITY TRACKER & HOST PLATFORM CONTEXT
# ==========================================
def load_debian_security_tracker(cache_dir, tracker_file=None, offline=False, refresh=False, cache_ttl_days=1):
    """Load Debian Security Tracker JSON (local file, gzip cache, or live download).
    Returns dict mapping `source_pkg -> {cve_id -> {releases: {codename: {status, fixed_version}}}}` or {}."""
    cache_path = Path(cache_dir) / "debian_security_tracker.json.gz"
    cache_path.parent.mkdir(parents=True, exist_ok=True)

    if tracker_file:
        p = Path(tracker_file)
        if not p.is_file():
            return {}
        print(f"[*] Loading Debian Security Tracker from local file: {p}")
        if str(p).endswith(".gz"):
            with gzip.open(p, "rt", encoding="utf-8", errors="replace") as fh:
                return json.load(fh)
        return json.loads(p.read_text(encoding="utf-8"))

    if not refresh and cache_path.is_file():
        age_secs = time.time() - cache_path.stat().st_mtime
        if offline or age_secs <= max(1, int(cache_ttl_days)) * 86400:
            try:
                with gzip.open(cache_path, "rt", encoding="utf-8", errors="replace") as fh:
                    data = json.load(fh)
                print(f"[*] Using cached Debian Security Tracker ({cache_path.name}, age {int(age_secs // 3600)}h)")
                return data if isinstance(data, dict) else {}
            except Exception:
                pass

    if offline:
        return {}

    print("[*] Downloading Debian Security Tracker feed (~3MB gzip) for exact Debian backport verification...")
    try:
        req = urllib.request.Request(
            DEBIAN_SECURITY_TRACKER_URL,
            headers={"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"},
        )
        with urllib.request.urlopen(req, timeout=45) as resp:
            raw = resp.read()
            if resp.headers.get("Content-Encoding") == "gzip" or raw[:2] == b"\x1f\x8b":
                cache_path.write_bytes(raw)
                raw = gzip.decompress(raw)
            else:
                with gzip.open(cache_path, "wb") as gz:
                    gz.write(raw)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            return data if isinstance(data, dict) else {}
    except Exception as exc:
        print(f"[!] Debian Security Tracker download failed ({exc}); continuing with confidence downgrade for unverified Debian backports.")
        return {}


def check_debian_backport(tracker_data, pkg_name, cve_id, codename, installed_pkg_version):
    """Check whether `cve_id` is patched/not-affected/vulnerable in Debian `codename` for `installed_pkg_version`.
    Returns `(status, reason)` where status in ('patched', 'not_affected', 'vulnerable', 'unknown')."""
    if not tracker_data or not pkg_name or not cve_id or not codename:
        return "unknown", ""
    pkg_map = tracker_data.get(pkg_name)
    if not isinstance(pkg_map, dict):
        return "unknown", ""
    cve_entry = pkg_map.get(cve_id)
    if not isinstance(cve_entry, dict):
        return "unknown", ""
    rel = (cve_entry.get("releases") or {}).get(codename)
    if not isinstance(rel, dict):
        return "unknown", ""
    st = (rel.get("status") or "").strip().lower()
    urgency = (rel.get("urgency") or "").strip().lower()
    nodsa = (rel.get("nodsa_reason") or "").strip().lower()
    fixed_ver = (rel.get("fixed_version") or "").strip()
    if st == "not-affected" or fixed_ver == "0":
        return "not_affected", f"Debian {codename}: not affected"
    if st == "resolved" and fixed_ver and installed_pkg_version:
        if dpkg_version_compare(installed_pkg_version, fixed_ver) >= 0:
            return "patched", f"Patched in Debian {codename} ({fixed_ver})"
        return "vulnerable", f"Debian {codename} requires >= {fixed_ver} (installed {installed_pkg_version})"
    if st == "open":
        if urgency == "unimportant" or nodsa == "ignored":
            return "unimportant", f"Debian {codename}: unimportant / minor ({urgency or nodsa})"
        return "vulnerable", f"Debian {codename}: confirmed open"
    return "unknown", ""


def _is_ancient_unbounded_cve(cve_id, cpe23, desc, is_kev=0):
    """Detect ancient unbounded NVD CPE ghosts (e.g. CVE-2007-2768 OPIE on OpenSSH 9.x/10.x)
    that NVD never capped with an upper version bound."""
    if is_kev:
        return False
    desc_low = (desc or "").lower()
    if "opie (one-time passwords in everything)" in desc_low:
        return True
    m = re.match(r"^CVE-(\d{4})-", str(cve_id or ""), re.I)
    if not m or int(m.group(1)) > 2012:
        return False
    cpe_low = (cpe23 or "").lower()
    parts = cpe_low.split(":")
    if len(parts) < 6:
        return False
    prod, ver = parts[4], parts[5]
    vm = re.match(r"^(\d+)(?:\.(\d+))?", ver)
    if not vm:
        return False
    maj = int(vm.group(1))
    minor = int(vm.group(2) or 0)
    if prod == "openssh" and maj >= 8:
        return True
    if prod == "nginx" and (maj > 1 or (maj == 1 and minor >= 20)):
        return True
    if prod == "python" and (maj > 3 or (maj == 3 and minor >= 8)):
        return True
    if prod == "http_server" and (maj > 2 or (maj == 2 and minor >= 4)):
        return True
    return False


def build_host_platform_context(conn):
    """Build per-IP OS/distro/libc context from assets, open port banners, fingerprintx, and Nuclei."""
    ctx_by_ip = {}
    cur = conn.cursor()

    def _get(ip):
        return ctx_by_ip.setdefault(ip, {"libc": "", "os_family": "", "distro": "", "device_role": "", "id_conf": ""})

    for ip, os_name, dev_role, det_apps, id_conf in cur.execute(
        "SELECT ip, COALESCE(os, ''), COALESCE(device_role, ''), COALESCE(detected_apps, ''), COALESCE(identity_confidence, '') FROM assets"
    ).fetchall():
        c = _get(ip)
        c["device_role"] = dev_role
        c["id_conf"] = id_conf
        low = os_name.lower()
        apps_low = det_apps.lower()
        role_low = dev_role.lower()
        if "windows" in low or "windows" in apps_low or role_low in (
            "windows / ad server", "windows workstation", "windows server / workstation", "identity / active directory dc"
        ):
            c["os_family"] = "windows"
            c["libc"] = c["libc"] or "windows"
        elif "freebsd" in low or "opnsense" in low or "pfsense" in low or "opnsense" in apps_low or "pfsense" in apps_low:
            c["os_family"] = "freebsd"
            c["libc"] = c["libc"] or "bsd"
        elif "mac os" in low or "darwin" in low or "apple" in low:
            c["os_family"] = "macos"
            c["libc"] = c["libc"] or "darwin"
        elif "alpine" in low or "openwrt" in low or "openwrt" in apps_low:
            c["os_family"] = "linux"
            c["libc"] = "musl"
        elif any(k in low for k in ("ubuntu", "debian", "red hat", "centos", "rocky", "almalinux", "fedora")):
            c["os_family"] = "linux"
            c["libc"] = "glibc"
        elif "linux" in low:
            c["os_family"] = c["os_family"] or "linux"

    # Explicit Phase 5 NSE OS discovery (smb-os-discovery, rdp-ntlm-info, snmp-sysdescr)
    try:
        for ip, sid, sout in cur.execute(
            """
            SELECT a.ip, sr.script_id, COALESCE(sr.output, '')
            FROM script_results sr
            JOIN ports p ON sr.port_id = p.id
            JOIN assets a ON p.host_id = a.latest_host_id
            WHERE p.state = 'open'
              AND sr.script_id IN ('smb-os-discovery', 'rdp-ntlm-info', 'snmp-sysdescr', 'snmp-info')
            """
        ).fetchall():
            c = _get(ip)
            low_s = sout.lower()
            if "windows" in low_s:
                c["os_family"] = "windows"
                c["libc"] = "windows"
            elif "freebsd" in low_s:
                c["os_family"] = "freebsd"
                c["libc"] = "bsd"
            elif "alpine" in low_s or "openwrt" in low_s:
                c["os_family"] = "linux"
                c["libc"] = "musl"
            elif any(k in low_s for k in ("ubuntu", "debian", "red hat", "centos", "rocky", "almalinux", "fedora")):
                c["os_family"] = "linux"
                c["libc"] = "glibc"
    except sqlite3.OperationalError:
        pass

    # Explicit distro banners on open ports (e.g. SSH "OpenSSH 10.2p1 Ubuntu 2ubuntu3.8") are ground truth for libc!
    for ip, svc_info in cur.execute(
        """
        SELECT a.ip, COALESCE(p.service_info, '')
        FROM ports p
        JOIN assets a ON p.host_id = a.latest_host_id
        WHERE p.state = 'open' AND p.service_info IS NOT NULL AND p.service_info != ''
        """
    ).fetchall():
        c = _get(ip)
        dinfo = parse_distro_package_banner(svc_info)
        if dinfo:
            if dinfo["libc"]:
                c["libc"] = dinfo["libc"]
            if dinfo["distro"]:
                c["distro"] = dinfo["distro"]
                if dinfo["distro"] in ("debian", "ubuntu", "rhel", "alpine", "openwrt"):
                    c["os_family"] = "linux"
                elif dinfo["distro"] == "freebsd":
                    c["os_family"] = "freebsd"
        low = svc_info.lower()
        if "windows" in low and not c["os_family"]:
            c["os_family"] = "windows"
            c["libc"] = "windows"

    # Also incorporate Nuclei panel detections (OPNsense/pfSense -> FreeBSD)
    try:
        for ip, tid in cur.execute(
            "SELECT DISTINCT ip, lower(COALESCE(template_id, '')) FROM nuclei_results WHERE ip IS NOT NULL AND ip != ''"
        ).fetchall():
            c = _get(ip)
            if "opnsense" in tid or "pfsense" in tid:
                c["os_family"] = "freebsd"
                c["libc"] = "bsd"
    except sqlite3.OperationalError:
        pass

    return ctx_by_ip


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
    epss_file=None,
    refresh_epss=False,
    skip_epss=False,
    local_osv_json=None,
    refresh_osv=False,
    skip_osv=False,
    exploitdb_csv=None,
    refresh_exploitdb=False,
    skip_exploitdb=False,
    debian_tracker_file=None,
    refresh_debian_tracker=False,
    skip_backport_check=False,
    include_local=False,
    include_unversioned=False,
    services_only=False,
    include_broad_cpes=False,
    include_os_guesses=False,
    include_disputed=False,
    min_cvss=0.0,
):
    """Run full multi-source CPE -> NVD + OSV/GHSA + CISA KEV + FIRST.org EPSS + Exploit-DB enrichment."""
    cache_dir = Path(cache_dir) if cache_dir else (Path(db_path).resolve().parent / "cve_cache")
    api_key = api_key or os.environ.get("NVD_API_KEY")

    conn = sqlite3.connect(db_path, timeout=30.0)
    try:
        init_database(db_path, conn=conn)

        # 1. Sync CISA KEV catalog
        sync_cisa_kev(conn, cache_dir, kev_file=kev_file, offline=offline, refresh=refresh_kev)

        # 2. Collect high-precision CPEs from Nmap, HTTP/SMB NSE, WhatWeb, and Nuclei
        asset_cpe_rows, skipped = collect_asset_cpes(
            conn,
            include_unversioned=include_unversioned,
            services_only=services_only,
            include_broad_cpes=include_broad_cpes,
            include_os_guesses=include_os_guesses,
        )
        unique_cpes = sorted({r[8] for r in asset_cpe_rows})
        print(
            f"[*] Found {len(unique_cpes)} unique high-confidence CPE(s) across {len(asset_cpe_rows)} observation(s) "
            f"(filtered: {skipped['bogus']} bogus, {skipped['broad']} broad, {skipped['ambiguous_os']} ambiguous-OS, {skipped['unversioned']} unversioned)."
        )

        # 3. Populate CPE -> CVE mappings (local NVD JSON, cached SQLite, or NVD API v2.0 with &isVulnerable)
        cursor = conn.cursor()
        if local_nvd_json and unique_cpes:
            ingest_local_nvd_json(conn, local_nvd_json, unique_cpes, include_disputed=include_disputed)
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
                print(f"[*] Querying NIST NVD API v2.0 (&isVulnerable) for {len(to_fetch)} uncached CPE(s) — {key_note}...")
                for idx, cpe23 in enumerate(to_fetch, 1):
                    try:
                        cves = fetch_nvd_cves_for_cpe(cpe23, api_key=api_key, include_disputed=include_disputed)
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

        # 3b. Query OSV.dev / GHSA for modern OSS/web stacks AND exact Debian/Ubuntu distro packages
        osv_obs = []
        distro_osv_keys = set()
        if not skip_osv:
            osv_obs = collect_osv_observations(asset_cpe_rows)
            # Also queue exact distro package versions (e.g. Ubuntu:24.04:LTS / Debian:12) for backport verification!
            if not skip_backport_check:
                seen_distro_obs = set()
                for ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23, source in asset_cpe_rows:
                    dinfo = parse_distro_package_banner(svc_info)
                    if not dinfo or not dinfo.get("pkg") or not dinfo.get("pkg_version"):
                        continue
                    eco = dinfo.get("osv_ecosystem") or ""
                    # Only query OSV when we have a specific release ecosystem (e.g. Debian:12, Ubuntu:24.04:LTS)
                    if ":" not in eco:
                        continue
                    pkg_name = dinfo["pkg"]
                    pkg_ver = dinfo["pkg_version"]
                    pkg_key = f"{eco}:{pkg_name}:{pkg_ver}"
                    distro_osv_keys.add(pkg_key)
                    obs_key = (ip, port, pkg_key)
                    if obs_key not in seen_distro_obs:
                        seen_distro_obs.add(obs_key)
                        osv_obs.append((ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23, source, eco, pkg_name, pkg_ver, pkg_key))
            if osv_obs:
                sync_osv_advisories(
                    conn,
                    osv_obs,
                    offline=offline,
                    refresh=refresh_osv,
                    cache_ttl_days=cache_ttl_days,
                    local_osv_json=local_osv_json,
                )

        # 3c. Load Debian Security Tracker if any Debian banners exist (for exact backport verification)
        has_debian_banner = any(
            (parse_distro_package_banner(r[6]) or {}).get("distro") == "debian"
            for r in asset_cpe_rows
        )
        debian_tracker = {}
        if not skip_backport_check and (has_debian_banner or debian_tracker_file):
            debian_tracker = load_debian_security_tracker(
                cache_dir,
                tracker_file=debian_tracker_file,
                offline=offline,
                refresh=refresh_debian_tracker,
            )

        # Build verified OSV distro CVE sets for any distro pkg_key cached in osv_cache_meta
        osv_distro_verified = {}
        for dkey in distro_osv_keys:
            meta = cursor.execute("SELECT fetched_at FROM osv_cache_meta WHERE pkg_key = ?", (dkey,)).fetchone()
            if meta:
                vuln_ids = {
                    r[0] for r in cursor.execute(
                        "SELECT cve_id FROM osv_vuln_map WHERE pkg_key = ?", (dkey,)
                    ).fetchall()
                }
                osv_distro_verified[dkey] = vuln_ids

        # Build per-host platform/OS/libc context (from assets, SSH banners, Nuclei, fingerprintx)
        host_ctx_by_ip = build_host_platform_context(conn)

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

        # 5. Materialize current `asset_cves` snapshot (with backport, platform, attack-vector & confidence filtering!)
        now_ms = int(time.time() * 1000)
        cursor.execute("DELETE FROM asset_cves")
        inserted = 0
        filtered_backport = 0
        filtered_platform = 0
        downgraded_local = 0
        fts_by_host = {}

        def _classify_confidence(source, svc_info, attack_vector, backport_note="", backport_unverified=False):
            if source == "nuclei-verified":
                return "VERIFIED", "Actively verified by Nuclei CVE template"
            if attack_vector in ("LOCAL", "PHYSICAL") and not include_local:
                return "LOW", f"{attack_vector} attack vector (not remotely exploitable)"
            if backport_unverified:
                return "LOW", backport_note or "Unverified upstream CPE on distro-backported package"
            if backport_note:
                return "HIGH", backport_note
            if source == "os-cpe":
                return "LOW", "Nmap -O TCP/IP OS guess"
            if source in ("nuclei-version", "fingerprintx", "smb-nse", "http-nse", "whatweb") or source.startswith("osv:"):
                return "HIGH", f"Exact version from {source}"
            return "HIGH", "Direct service banner CPE"

        for ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23, source in asset_cpe_rows:
            dinfo = parse_distro_package_banner(svc_info) if not skip_backport_check else None
            host_ctx = host_ctx_by_ip.get(ip, {})
            cves = cursor.execute(
                """
                SELECT c.cve_id, c.cvss_score, c.severity, c.is_kev, c.kev_ransomware,
                       c.description, c.kev_action, c.reference_url,
                       COALESCE(c.advisory_source, 'NVD'), COALESCE(c.attack_vector, '')
                FROM cpe_cve_map m
                JOIN cve_catalog c ON m.cve_id = c.cve_id
                WHERE m.cpe23 = ? AND c.cvss_score >= ?
                """,
                (cpe23, float(min_cvss)),
            ).fetchall()
            for cve_id, score, sev, is_kev, kev_rw, desc, kev_act, ref_url, adv_src, atk_vec in cves:
                # 5a. Platform / libc applicability check (e.g. drop musl-only CVE-2026-123158 on Ubuntu/Debian!)
                ok_plat, _ = cve_applicable_to_host(cve_id, desc, host_ctx)
                if not ok_plat:
                    filtered_platform += 1
                    continue

                # 5b. Distro backport verification (Debian Security Tracker & OSV exact distro package check)
                bp_note = ""
                bp_unverified = False
                if dinfo and dinfo.get("is_backported"):
                    checked = False
                    if dinfo.get("distro") == "debian" and debian_tracker and dinfo.get("pkg") and dinfo.get("codename"):
                        bst, breason = check_debian_backport(
                            debian_tracker, dinfo["pkg"], cve_id, dinfo["codename"], dinfo.get("pkg_version", "")
                        )
                        if bst in ("patched", "not_affected"):
                            filtered_backport += 1
                            continue
                        if bst == "unimportant":
                            bp_unverified = True
                            bp_note = breason
                            checked = True
                        elif bst == "vulnerable":
                            bp_note = breason
                            checked = True

                    if not checked and dinfo.get("pkg") and dinfo.get("pkg_version") and ":" in (dinfo.get("osv_ecosystem") or ""):
                        dkey = f"{dinfo['osv_ecosystem']}:{dinfo['pkg']}:{dinfo['pkg_version']}"
                        if dkey in osv_distro_verified:
                            if cve_id not in osv_distro_verified[dkey]:
                                filtered_backport += 1
                                continue
                            bp_note = f"OSV {dinfo['osv_ecosystem']} confirmed unpatched"
                            checked = True

                    if not checked:
                        bp_unverified = True
                        bp_note = f"Unverified upstream CPE on {dinfo.get('distro', 'distro')} backported package"

                # 5c. Ancient unbounded NVD CPE ghosts (e.g. CVE-2007-2768 OPIE on modern OpenSSH 9.x/10.x)
                if not bp_unverified and _is_ancient_unbounded_cve(cve_id, cpe23, desc, is_kev=is_kev):
                    bp_unverified = True
                    bp_note = "Legacy pre-2013/obsolete-config NVD CPE match on modern software"

                conf, conf_reason = _classify_confidence(source, svc_info, atk_vec, bp_note, bp_unverified)
                if atk_vec in ("LOCAL", "PHYSICAL") and not include_local:
                    downgraded_local += 1

                cursor.execute(
                    """
                    INSERT OR IGNORE INTO asset_cves (
                        ip, ip_int, subnet, hostname, port, service_info, cpe22, cpe23,
                        cve_id, cvss_score, severity, is_kev, kev_ransomware, advisory_source,
                        description, kev_action, reference_url, source,
                        confidence, confidence_reason, attack_vector, enriched_ts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ip, ip_int, subnet, hostname, port, svc_info, cpe22, cpe23,
                        cve_id, score, sev, is_kev, kev_rw, adv_src,
                        desc, kev_act, ref_url, source,
                        conf, conf_reason, atk_vec, now_ms,
                    ),
                )
                if cursor.rowcount:
                    inserted += 1
                    if host_id:
                        fts_by_host.setdefault(host_id, set()).add(cve_id)

        # 5b. Materialize OSV.dev / GHSA advisories mapped to detected packages
        for ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe22, cpe23, source, eco, pkg_name, ver, pkg_key in osv_obs:
            host_ctx = host_ctx_by_ip.get(ip, {})
            osv_cves = cursor.execute(
                """
                SELECT c.cve_id, c.cvss_score, c.severity, c.is_kev, c.kev_ransomware,
                       c.description, c.kev_action, c.reference_url,
                       COALESCE(c.advisory_source, 'OSV/GHSA'), COALESCE(c.attack_vector, '')
                FROM osv_vuln_map m
                JOIN cve_catalog c ON m.cve_id = c.cve_id
                WHERE m.pkg_key = ? AND c.cvss_score >= ?
                """,
                (pkg_key, float(min_cvss)),
            ).fetchall()
            for cve_id, score, sev, is_kev, kev_rw, desc, kev_act, ref_url, adv_src, atk_vec in osv_cves:
                ok_plat, _ = cve_applicable_to_host(cve_id, desc, host_ctx)
                if not ok_plat:
                    filtered_platform += 1
                    continue
                conf, conf_reason = _classify_confidence(f"osv:{source}", svc_info, atk_vec, f"OSV {eco} advisory match")
                cursor.execute(
                    """
                    INSERT OR IGNORE INTO asset_cves (
                        ip, ip_int, subnet, hostname, port, service_info, cpe22, cpe23,
                        cve_id, cvss_score, severity, is_kev, kev_ransomware, advisory_source,
                        description, kev_action, reference_url, source,
                        confidence, confidence_reason, attack_vector, enriched_ts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ip, ip_int, subnet, hostname, port, svc_info, cpe22, cpe23,
                        cve_id, score, sev, is_kev, kev_rw, adv_src,
                        desc, kev_act, ref_url, f"osv:{source}",
                        conf, conf_reason, atk_vec, now_ms,
                    ),
                )
                if cursor.rowcount:
                    inserted += 1
                    if host_id:
                        fts_by_host.setdefault(host_id, set()).add(cve_id)

        # 6. Merge directly verified Nuclei CVE templates (highest-confidence active checks!)
        sev_to_default_cvss = {"CRITICAL": 9.5, "HIGH": 7.8, "MEDIUM": 5.5, "LOW": 3.0, "INFO": 0.0}
        for hit in collect_nuclei_direct_cves(conn):
            cid = hit["cve_id"]
            cat = cursor.execute(
                "SELECT cvss_score, severity, is_kev, kev_ransomware, description, kev_action, reference_url, COALESCE(attack_vector, '') FROM cve_catalog WHERE cve_id = ?",
                (cid,),
            ).fetchone()
            kev = cursor.execute(
                "SELECT known_ransomware_use, required_action FROM cisa_kev WHERE cve_id = ?",
                (cid,),
            ).fetchone()
            if cat:
                score, sev, is_kev, kev_rw, desc, kev_act, ref_url, atk_vec = cat
            else:
                sev = hit["severity"] if hit["severity"] in sev_to_default_cvss else "MEDIUM"
                score = sev_to_default_cvss.get(sev, 5.5)
                is_kev = 1 if kev else 0
                kev_rw = kev[0] if kev else ""
                kev_act = kev[1] if kev else ""
                desc = hit["description"]
                ref_url = f"https://nvd.nist.gov/vuln/detail/{cid}"
                atk_vec = "NETWORK"
            if score < float(min_cvss):
                continue
            cursor.execute(
                """
                INSERT OR IGNORE INTO asset_cves (
                    ip, ip_int, subnet, hostname, port, service_info, cpe22, cpe23,
                    cve_id, cvss_score, severity, is_kev, kev_ransomware, advisory_source,
                    description, kev_action, reference_url, source,
                    confidence, confidence_reason, attack_vector, enriched_ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hit["ip"], hit["ip_int"], hit["subnet"], hit["hostname"], hit["port"],
                    f"Nuclei: {hit['template_name'] or hit['template_id']}", "", f"nuclei:{hit['template_id']}",
                    cid, score, sev, is_kev, kev_rw, "Nuclei", desc, kev_act, ref_url, "nuclei-verified",
                    "VERIFIED", "Actively verified by Nuclei CVE template", atk_vec or "NETWORK", now_ms,
                ),
            )
            if cursor.rowcount:
                inserted += 1
                if hit["host_id"]:
                    fts_by_host.setdefault(hit["host_id"], set()).add(cid)

        if filtered_backport or filtered_platform or downgraded_local:
            print(
                f"[*] False-positive filters applied: dropped {filtered_backport} distro-patched backport(s), "
                f"dropped {filtered_platform} OS/libc-inapplicable CVE(s), downgraded {downgraded_local} local/physical vector finding(s)."
            )

        for host_id, cve_ids in fts_by_host.items():
            cursor.execute(
                "INSERT INTO v_search (host_id, content) VALUES (?, ?)",
                (host_id, " ".join(sorted(cve_ids))),
            )

        conn.commit()

        # 7. Enrich with FIRST.org EPSS exploitation probability scores
        if not skip_epss:
            sync_epss_scores(conn, cache_dir, epss_file=epss_file, offline=offline, refresh=refresh_epss)

        # 8. Cross-reference local Exploit-DB / searchsploit files_exploits.csv
        if not skip_exploitdb:
            enrich_exploitdb(
                db_path=db_path,
                cache_dir=cache_dir,
                exploitdb_csv=exploitdb_csv,
                offline=offline,
                refresh=refresh_exploitdb,
                cache_ttl_days=cache_ttl_days,
                conn=conn,
            )

        # Print concise posture summary
        stats = cursor.execute(
            """
            SELECT
                COUNT(*) AS total,
                COUNT(DISTINCT cve_id) AS unique_cves,
                COUNT(DISTINCT ip) AS vuln_hosts,
                SUM(CASE WHEN is_kev = 1 THEN 1 ELSE 0 END) AS kev_hits,
                SUM(CASE WHEN has_public_exploit = 1 THEN 1 ELSE 0 END) AS edb_hits,
                SUM(CASE WHEN epss_score >= 0.50 THEN 1 ELSE 0 END) AS high_epss,
                SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS crit,
                SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high,
                SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END) AS med,
                SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END) AS low
            FROM asset_cves
            """
        ).fetchone()
        total, uniq, vhosts, kevs, edb_hits, high_epss, crit, high, med, low = [int(x or 0) for x in stats]
        print(
            f"[SUCCESS] Enriched {vhosts} vulnerable asset(s): {total} finding(s) ({uniq} unique CVEs) | "
            f"CISA KEV={kevs} | Exploit-DB={edb_hits} | High EPSS(>=50%)={high_epss} | "
            f"CRITICAL={crit}, HIGH={high}, MEDIUM={med}, LOW={low}"
        )
        return {
            "unique_cpes": len(unique_cpes),
            "findings": total,
            "unique_cves": uniq,
            "vulnerable_hosts": vhosts,
            "kev_hits": kevs,
            "exploitdb_hits": edb_hits,
            "high_epss": high_epss,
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
    parser.add_argument("--epss-file", default=None, help="Path to local FIRST.org EPSS CSV (.csv or .csv.gz) file.")
    parser.add_argument("--local-osv-json", default=None, help="Path to local OSV.dev JSON fixture/cache file for air-gapped enrichment.")
    parser.add_argument("--exploitdb-csv", default=None, help="Explicit path to local Exploit-DB / searchsploit files_exploits.csv.")
    parser.add_argument("--debian-tracker-file", default=None, help="Path to local Debian Security Tracker JSON (.json or .json.gz) for air-gapped backport checks.")
    parser.add_argument("--refresh-kev", action="store_true", help="Force re-download of CISA KEV catalog.")
    parser.add_argument("--refresh-cpes", action="store_true", help="Ignore CPE cache TTL and re-query NVD for all CPEs.")
    parser.add_argument("--refresh-epss", action="store_true", help="Force re-download of FIRST.org EPSS daily feed.")
    parser.add_argument("--refresh-osv", action="store_true", help="Ignore OSV.dev cache TTL and re-query OSS packages.")
    parser.add_argument("--refresh-exploitdb", action="store_true", help="Force re-download of cached Exploit-DB files_exploits.csv.")
    parser.add_argument("--refresh-debian-tracker", action="store_true", help="Force re-download of Debian Security Tracker JSON.")
    parser.add_argument("--skip-epss", action="store_true", help="Skip FIRST.org EPSS probability enrichment.")
    parser.add_argument("--skip-osv", action="store_true", help="Skip OSV.dev / GHSA open-source advisory enrichment.")
    parser.add_argument("--skip-exploitdb", action="store_true", help="Skip local Exploit-DB / searchsploit cross-referencing.")
    parser.add_argument("--skip-backport-check", action="store_true", help="Disable Debian/Ubuntu distro backport verification (not recommended; increases false positives).")
    parser.add_argument("--include-local", action="store_true", help="Keep LOCAL/PHYSICAL attack-vector CVEs at HIGH confidence instead of downgrading to LOW.")
    parser.add_argument("--cache-ttl-days", type=int, default=7, help="Days to reuse cached NVD/OSV/Exploit-DB results.")
    parser.add_argument("--min-cvss", type=float, default=0.0, help="Only store findings with CVSS >= this threshold (e.g. 4.0).")
    parser.add_argument("--services-only", action="store_true", help="Skip OS-fingerprint CPEs completely; enrich only service, HTTP/SMB NSE, WhatWeb, and Nuclei detections.")
    parser.add_argument("--include-unversioned", action="store_true", help="Also query CPEs lacking a version string (noisy; off by default).")
    parser.add_argument("--include-broad-cpes", action="store_true", help="Also query coarse major-only CPEs like samba:4 or lwip:1 (noisy; off by default).")
    parser.add_argument("--include-os-guesses", action="store_true", help="Also query low-confidence multi-guess Nmap OS CPEs (noisy; off by default).")
    parser.add_argument("--include-disputed", action="store_true", help="Include NVD Disputed CVEs (filtered out by default to reduce false positives).")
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
        epss_file=args.epss_file,
        refresh_epss=args.refresh_epss,
        skip_epss=args.skip_epss,
        local_osv_json=args.local_osv_json,
        refresh_osv=args.refresh_osv,
        skip_osv=args.skip_osv,
        exploitdb_csv=args.exploitdb_csv,
        refresh_exploitdb=args.refresh_exploitdb,
        skip_exploitdb=args.skip_exploitdb,
        debian_tracker_file=args.debian_tracker_file,
        refresh_debian_tracker=args.refresh_debian_tracker,
        skip_backport_check=args.skip_backport_check,
        include_local=args.include_local,
        include_unversioned=args.include_unversioned,
        services_only=args.services_only,
        include_broad_cpes=args.include_broad_cpes,
        include_os_guesses=args.include_os_guesses,
        include_disputed=args.include_disputed,
        min_cvss=args.min_cvss,
    )


if __name__ == "__main__":
    main()
