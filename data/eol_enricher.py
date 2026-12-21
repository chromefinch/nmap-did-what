#!/usr/bin/env python3
"""
eol_enricher.py — Automated End-of-Life (EOL) enrichment for nmap_results.db via endoflife.date.

Reads OSes, services, CPEs, and WhatWeb technologies already stored in SQLite (zero extra
network packets to scanned hosts!), maps them to official endoflife.date product slugs,
fetches free no-auth lifecycle JSON from https://endoflife.date/api/<product>.json (cached
locally in SQLite + disk JSON for offline/air-gapped reuse), and populates `eol_cache_meta`,
`eol_cycles`, and `asset_eol` for Grafana Dashboard 7 (`7. Software & OS End-of-Life`),
Dashboard 4 (`Host Deep-Dive`), and Dashboard 2 (`Quick-Win Remediations`).
"""

import argparse
import datetime
import gzip
import json
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from UnifiedSecurityImporter import init_database, ip_to_int, ip_to_subnet24  # noqa: E402
from cve_enricher import parse_cpe_list  # noqa: E402
from intel_extractors import (  # noqa: E402
    APPLIANCE_DEVICE_ROLES,
    _is_bogus_slug_version,
    extract_fingerprintx_intel,
    extract_http_nse_intel,
    extract_nuclei_version_intel,
    extract_smb_nse_intel,
    extract_whatweb_plugins_intel,
    is_ambiguous_os_cpes,
    is_bogus_cpe,
    is_bogus_service_cpe,
    is_generic_os_guess_cpe,
    parse_distro_package_banner,
)

EOL_API_BASE = "https://endoflife.date/api"
USER_AGENT = "nmap-did-what-eol-enricher/1.0 (open-source asset inventory)"


# ==========================================
# PRODUCT SLUG MAPPING TABLES
# ==========================================
# Maps (cpe_vendor, cpe_product) -> endoflife.date slug.
# Use "*" as vendor wildcard when product token alone is unambiguous.
CPE_TO_EOL_SLUG = {
    # Web servers & proxies
    ("apache", "http_server"): "apache",
    ("igor_sysoev", "nginx"): "nginx",
    ("f5", "nginx"): "nginx",
    ("nginx", "nginx"): "nginx",
    ("apache", "tomcat"): "apache-tomcat",
    ("haproxy", "haproxy"): "haproxy",
    ("squid-cache", "squid"): "squid",
    ("traefik", "traefik"): "traefik",
    # Languages, runtimes & crypto
    ("php", "php"): "php",
    ("python", "python"): "python",
    ("nodejs", "node.js"): "nodejs",
    ("openssl", "openssl"): "openssl",
    ("ruby-lang", "ruby"): "ruby",
    ("golang", "go"): "go",
    ("oracle", "jdk"): "oracle-jdk",
    ("oracle", "jre"): "oracle-jdk",
    # Databases & caches
    ("mysql", "mysql"): "mysql",
    ("oracle", "mysql"): "mysql",
    ("mariadb", "mariadb"): "mariadb",
    ("postgresql", "postgresql"): "postgresql",
    ("redis", "redis"): "redis",
    ("redislabs", "redis"): "redis",
    ("mongodb", "mongodb"): "mongodb",
    ("elastic", "elasticsearch"): "elasticsearch",
    ("elasticsearch", "elasticsearch"): "elasticsearch",
    # Core network / file / mail daemons
    ("samba", "samba"): "samba",
    ("postfix", "postfix"): "postfix",
    ("exim", "exim"): "exim",
    ("isc", "bind"): "bind",
    # Apps, CMS & DevOps
    ("wordpress", "wordpress"): "wordpress",
    ("drupal", "drupal"): "drupal",
    ("joomla", "joomla"): "joomla",
    ("grafana", "grafana"): "grafana",
    ("jenkins", "jenkins"): "jenkins",
    ("gitlab", "gitlab"): "gitlab",
    ("kubernetes", "kubernetes"): "kubernetes",
    ("docker", "docker"): "docker-engine",
    ("docker", "docker_engine"): "docker-engine",
    ("jquery", "jquery"): "jquery",
    ("getbootstrap", "bootstrap"): "bootstrap",
    ("nextcloud", "nextcloud"): "nextcloud",
    ("zabbix", "zabbix"): "zabbix",
    ("prometheus", "prometheus"): "prometheus",
    # Operating Systems, Hypervisors & Firewalls
    ("canonical", "ubuntu_linux"): "ubuntu",
    ("ubuntu", "ubuntu_linux"): "ubuntu",
    ("debian", "debian_linux"): "debian",
    ("redhat", "enterprise_linux"): "rhel",
    ("centos", "centos"): "centos",
    ("rocky", "rocky_linux"): "rocky-linux",
    ("almalinux", "almalinux"): "almalinux",
    ("alpinelinux", "alpine_linux"): "alpine",
    ("fedoraproject", "fedora"): "fedora",
    ("suse", "linux_enterprise_server"): "sles",
    ("oracle", "linux"): "oracle-linux",
    ("linux", "linux_kernel"): "linux",
    ("freebsd", "freebsd"): "freebsd",
    ("openbsd", "openbsd"): "openbsd",
    ("vmware", "esxi"): "esxi",
    ("proxmox", "virtual_environment"): "proxmox-ve",
    ("proxmox", "proxmox_virtual_environment"): "proxmox-ve",
    ("netgate", "pfsense"): "pfsense",
    ("pfsense", "pfsense"): "pfsense",
    ("opnsense", "opnsense"): "opnsense",
    ("fortinet", "fortios"): "fortios",
    ("microsoft", "windows_server"): "windows-server",
    ("microsoft", "windows"): "windows",
}

# Maps lowercase WhatWeb technology names -> endoflife.date slug
WHATWEB_TO_EOL_SLUG = {
    "apache": "apache",
    "apache httpd": "apache",
    "nginx": "nginx",
    "php": "php",
    "openssl": "openssl",
    "wordpress": "wordpress",
    "drupal": "drupal",
    "joomla": "joomla",
    "jquery": "jquery",
    "bootstrap": "bootstrap",
    "apache-tomcat": "apache-tomcat",
    "tomcat": "apache-tomcat",
    "grafana": "grafana",
    "jenkins": "jenkins",
    "gitlab": "gitlab",
    "nextcloud": "nextcloud",
    "ubuntu": "ubuntu",
    "debian": "debian",
    "centos": "centos",
    "freebsd": "freebsd",
    "python": "python",
    "node.js": "nodejs",
    "haproxy": "haproxy",
    "squid": "squid",
    "zabbix": "zabbix",
    "traefik": "traefik",
    "proxmox": "proxmox-ve",
    "pfsense": "pfsense",
    "opnsense": "opnsense",
}

# Conservative regex extractors for Nmap `assets.os` and `ports.service_info` banners
# Each tuple: (regex, product_slug, normalizer_fn_or_None)
def _norm_win_server(match):
    year = match.group(1)
    r2 = match.group(2)
    return f"{year}-r2" if r2 else year


BANNER_REGEXES = [
    # Windows Server (must precede generic Windows)
    (re.compile(r"\bWindows\s+Server\s+(2008|2012|2016|2019|2022|2025)(?:\s+(R2))?\b", re.I), "windows-server", _norm_win_server),
    # Windows Desktop
    (re.compile(r"\bWindows\s+(XP|Vista|7|8\.1|8|10|11)\b", re.I), "windows", lambda m: m.group(1).lower()),
    # Linux distros & BSD / Firewalls / Hypervisors
    (re.compile(r"\bUbuntu(?:\s+Linux)?\s+(\d{2}\.\d{2}(?:\.\d+)?)\b", re.I), "ubuntu", None),
    # Negative lookahead prevents Debian package revisions like "Debian 7+deb13u4" from matching Debian 7!
    (re.compile(r"\bDebian(?:\s+GNU/Linux)?\s+(\d+(?:\.\d+)?)(?!\s*\+deb)\b", re.I), "debian", None),
    (re.compile(r"\bCentOS(?:\s+Linux)?\s+(\d+(?:\.\d+)?)\b", re.I), "centos", None),
    (re.compile(r"\b(?:Red Hat Enterprise Linux|RHEL)\s+(\d+(?:\.\d+)?)\b", re.I), "rhel", None),
    (re.compile(r"\bRocky\s+Linux\s+(\d+(?:\.\d+)?)\b", re.I), "rocky-linux", None),
    (re.compile(r"\bAlmaLinux\s+(\d+(?:\.\d+)?)\b", re.I), "almalinux", None),
    (re.compile(r"\bAlpine(?:\s+Linux)?\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "alpine", None),
    (re.compile(r"\bFreeBSD\s+(\d+\.\d+(?:-RELEASE)?)\b", re.I), "freebsd", None),
    (re.compile(r"\bOpenBSD\s+(\d+\.\d+)\b", re.I), "openbsd", None),
    (re.compile(r"\b(?:VMware\s+)?ESXi\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "esxi", None),
    (re.compile(r"\bProxmox(?:\s+VE)?\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "proxmox-ve", None),
    (re.compile(r"\bpfSense\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "pfsense", None),
    (re.compile(r"\bOPNsense\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "opnsense", None),
    (re.compile(r"\bFortiOS\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "fortios", None),
    # Common network services & databases
    (re.compile(r"\bApache\s+httpd\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "apache", None),
    (re.compile(r"\bnginx\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "nginx", None),
    (re.compile(r"\bApache\s+Tomcat(?:/Coyote)?(?:\s+JSP\s+engine)?\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "apache-tomcat", None),
    (re.compile(r"\bPHP\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "php", None),
    (re.compile(r"\bOpenSSL\s+(\d+\.\d+\.\d+[a-z]?)\b", re.I), "openssl", None),
    (re.compile(r"\bMySQL\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "mysql", None),
    (re.compile(r"\bMariaDB\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "mariadb", None),
    (re.compile(r"\bPostgreSQL(?:\s+DB)?\s+(\d+(?:\.\d+){0,2})\b", re.I), "postgresql", None),
    (re.compile(r"\bRedis(?:\s+key-value\s+store)?\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "redis", None),
    (re.compile(r"\bMongoDB\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "mongodb", None),
    (re.compile(r"\bSamba(?:\s+smbd)?\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "samba", None),
    (re.compile(r"\bPostfix(?:\s+smtpd)?\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "postfix", None),
    (re.compile(r"\bExim(?:\s+smtpd)?\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "exim", None),
    (re.compile(r"\bISC\s+BIND\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "bind", None),
    (re.compile(r"\bSquid(?:\s+http\s+proxy)?\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "squid", None),
    (re.compile(r"\bHAProxy\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "haproxy", None),
    (re.compile(r"\bGrafana\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "grafana", None),
    (re.compile(r"\bJenkins\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "jenkins", None),
    (re.compile(r"\bGitLab\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "gitlab", None),
    (re.compile(r"\bElasticsearch\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "elasticsearch", None),
    (re.compile(r"\bWordPress\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "wordpress", None),
    (re.compile(r"\bDrupal\s+(\d+(?:\.\d+){0,2})\b", re.I), "drupal", None),
]

# Special Microsoft CPE product names embedding the release year/version
_WIN_SERVER_CPE_RE = re.compile(r"^windows_server_(2008|2012|2016|2019|2022|2025)$")
_WIN_DESKTOP_CPE_RE = re.compile(r"^windows_(xp|vista|7|8\.1|8|10|11)$")


# ==========================================
# VERSION & CPE NORMALIZATION
# ==========================================
def clean_version(ver):
    """Normalize a detected software/OS version string for matching."""
    raw = (ver or "").strip()
    if not raw or raw in ("*", "-", "any", "unknown", "Unknown"):
        return ""
    raw = raw.lstrip("vV")
    # Strip trailing distro tags like "+deb11u1", "~ubuntu20.04", "-RELEASE"
    raw = re.split(r"[+~]", raw, maxsplit=1)[0].strip()
    raw = re.sub(r"-RELEASE$", "", raw, flags=re.I)
    return raw


def cpe23_to_eol_candidate(cpe23):
    """Map a CPE 2.3 string to (product_slug, detected_version) or None."""
    if not cpe23 or not cpe23.startswith("cpe:2.3:"):
        return None
    bogus, _ = is_bogus_cpe(cpe23)
    if bogus:
        return None
    parts = cpe23.split(":")
    if len(parts) < 7:
        return None
    vendor = parts[3].strip().lower()
    product = parts[4].strip().lower()
    version = parts[5].strip()
    update = parts[6].strip()

    # Special Microsoft Windows Server CPEs like cpe:2.3:o:microsoft:windows_server_2012:r2:...
    if vendor == "microsoft":
        m_ws = _WIN_SERVER_CPE_RE.match(product)
        if m_ws:
            year = m_ws.group(1)
            is_r2 = (version.lower() == "r2" or update.lower() == "r2")
            return ("windows-server", f"{year}-r2" if is_r2 else year)
        m_wd = _WIN_DESKTOP_CPE_RE.match(product)
        if m_wd:
            base = m_wd.group(1)
            ver_clean = clean_version(version)
            # e.g., windows_10:1809 -> "10-1809" or fallback to "10"
            if base in ("10", "11") and ver_clean and re.match(r"^\d{2}h\d$|^\d{4}$", ver_clean, re.I):
                return ("windows", f"{base}-{ver_clean.lower()}")
            return ("windows", base)

    slug = CPE_TO_EOL_SLUG.get((vendor, product))
    if not slug:
        return None

    ver = clean_version(version)
    if not ver:
        return None
    # Skip Nmap range guesses like "4.15 - 5.6" (ambiguous for deterministic EOL)
    if " - " in ver or " " in ver and slug != "windows-server":
        return None
    return (slug, ver)


def whatweb_to_eol_candidate(technology, version):
    """Map a WhatWeb (technology, version) pair to (product_slug, version) or None."""
    tech_key = (technology or "").strip().lower()
    slug = WHATWEB_TO_EOL_SLUG.get(tech_key)
    if not slug:
        return None
    ver = clean_version(version)
    if not ver or not re.match(r"^\d", ver):
        return None
    return (slug, ver)


def extract_banner_eol_candidates(text):
    """Extract [(product_slug, version), ...] from Nmap OS or service_info banners."""
    if not text:
        return []
    found = []
    seen_slugs = set()

    # Check structured distro-packaged SSH/service banners FIRST (e.g. "Debian 7+deb13u4" -> debian 13,
    # "Ubuntu 3ubuntu13.20" -> ubuntu 24.04) so package revision digits are never misread as OS releases.
    distro_info = parse_distro_package_banner(text)
    if distro_info and distro_info.get("distro") in ("debian", "ubuntu") and distro_info.get("release"):
        found.append((distro_info["distro"], distro_info["release"]))
        seen_slugs.add(distro_info["distro"])

    for pattern, slug, norm_fn in BANNER_REGEXES:
        if slug in seen_slugs:
            continue
        m = pattern.search(text)
        if not m:
            continue
        ver = norm_fn(m) if norm_fn else clean_version(m.group(1))
        if ver:
            found.append((slug, ver))
            seen_slugs.add(slug)
    return found


# ==========================================
# CYCLE MATCHING & EOL DATE MATH
# ==========================================
def _parse_iso_date(date_str):
    if not date_str or not isinstance(date_str, str):
        return None
    s = date_str.strip()[:10]
    try:
        return datetime.date.fromisoformat(s)
    except ValueError:
        return None


def parse_eol_cycle_item(product, item):
    """Normalize one object from endoflife.date/api/<product>.json into a DB tuple dict."""
    if not isinstance(item, dict):
        return None
    cycle = str(item.get("cycle", "")).strip()
    if not cycle:
        return None

    raw_eol = item.get("eol")
    eol_date = ""
    is_eol_flag = 0
    if isinstance(raw_eol, bool):
        is_eol_flag = 1 if raw_eol else 0
    elif isinstance(raw_eol, str) and raw_eol.strip():
        eol_date = raw_eol.strip()[:10]

    raw_lts = item.get("lts")
    lts = 1 if (raw_lts is True or (isinstance(raw_lts, str) and raw_lts.strip())) else 0

    raw_support = item.get("support")
    support_date = raw_support.strip()[:10] if isinstance(raw_support, str) else ""

    return {
        "product": product,
        "cycle": cycle,
        "release_date": str(item.get("releaseDate") or "")[:10],
        "eol_date": eol_date,
        "is_eol_flag": is_eol_flag,
        "latest": str(item.get("latest") or "").strip(),
        "lts": lts,
        "support_date": support_date,
    }


def match_version_to_cycle(detected_version, cycles):
    """
    Find the best matching endoflife.date cycle dict for `detected_version`.
    Uses case-insensitive exact match first, then boundary-safe longest prefix match
    (e.g., '1.24.0' -> '1.24', '2012-r2' -> '2012-r2', '14.11' -> '14', '8.2p1' -> '8.2').
    """
    ver_norm = clean_version(detected_version).lower().replace(" ", "-")
    if not ver_norm or not cycles:
        return None

    # 1. Exact match
    for c in cycles:
        if c["cycle"].lower() == ver_norm:
            return c

    # 2. Boundary-safe longest prefix match (prefer most specific cycle)
    candidates = []
    for c in cycles:
        cy = c["cycle"].lower()
        if not cy:
            continue
        if re.match(rf"^{re.escape(cy)}(?:[.\-p_a-z]|$)", ver_norm):
            # Guard against '1' matching '10.0' — only allow letter boundary after digit if not digit
            if len(ver_norm) > len(cy) and ver_norm[len(cy)].isdigit():
                continue
            candidates.append((len(cy), c))

    if candidates:
        candidates.sort(key=lambda x: x[0], reverse=True)
        return candidates[0][1]

    # 3. Handle OpenSSL / major.minor style where detected version is shorter or matches major.minor
    # e.g., Windows '10-1809' when cycle is '10-1809-e' or '10'
    if "-" in ver_norm:
        prefix = ver_norm.split("-", 1)[0]
        for c in cycles:
            if c["cycle"].lower() == prefix:
                return c

    return None


def evaluate_eol_status(cycle_dict, reference_date=None, soon_days=180):
    """
    Compute (eol_status, eol_date, days_to_eol) from a matched cycle dict.
    Returns status in {'EOL', 'EOL_SOON', 'SUPPORTED'}.
    """
    ref = reference_date or datetime.date.today()
    eol_date_str = cycle_dict.get("eol_date") or ""
    eol_dt = _parse_iso_date(eol_date_str)

    if eol_dt is not None:
        days = (eol_dt - ref).days
        if days < 0:
            return "EOL", eol_date_str, days
        if days <= int(soon_days):
            return "EOL_SOON", eol_date_str, days
        return "SUPPORTED", eol_date_str, days

    if int(cycle_dict.get("is_eol_flag") or 0) == 1:
        return "EOL", "", None
    return "SUPPORTED", "", None


# ==========================================
# HTTP & CACHE SYNC
# ==========================================
def _http_get_json(url, timeout=20, retries=3):
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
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
            if exc.code == 404:
                return None  # Product slug not tracked by endoflife.date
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


def upsert_product_cycles(conn, product, raw_cycles):
    """Store parsed endoflife.date cycles for `product` in SQLite cache tables."""
    cursor = conn.cursor()
    parsed = []
    for item in raw_cycles or []:
        c = parse_eol_cycle_item(product, item)
        if c:
            parsed.append(c)

    cursor.execute("DELETE FROM eol_cycles WHERE product = ?", (product,))
    for c in parsed:
        cursor.execute(
            """
            INSERT INTO eol_cycles (
                product, cycle, release_date, eol_date, is_eol_flag, latest, lts, support_date
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                c["product"],
                c["cycle"],
                c["release_date"],
                c["eol_date"],
                c["is_eol_flag"],
                c["latest"],
                c["lts"],
                c["support_date"],
            ),
        )
    cursor.execute(
        """
        INSERT INTO eol_cache_meta (product, cycle_count, fetched_at) VALUES (?, ?, ?)
        ON CONFLICT(product) DO UPDATE SET
            cycle_count = excluded.cycle_count,
            fetched_at = excluded.fetched_at
        """,
        (product, len(parsed), int(time.time())),
    )
    conn.commit()
    return len(parsed)


def load_cycles_for_product(conn, product):
    rows = conn.execute(
        """
        SELECT product, cycle, release_date, eol_date, is_eol_flag, latest, lts, support_date
        FROM eol_cycles
        WHERE product = ?
        """,
        (product,),
    ).fetchall()
    return [
        {
            "product": r[0],
            "cycle": r[1],
            "release_date": r[2],
            "eol_date": r[3],
            "is_eol_flag": r[4],
            "latest": r[5],
            "lts": r[6],
            "support_date": r[7],
        }
        for r in rows
    ]


# ==========================================
# CANDIDATE COLLECTION & DB ENRICHMENT
# ==========================================
def collect_asset_software(conn):
    """
    Collect deduplicated software/OS candidates from Nmap CPEs, high-confidence OS detections,
    Nmap HTTP/SMB NSE scripts, WhatWeb technologies + plugins_json, and Nuclei version templates.
    Automatically filters out bogus Nmap signatures (e.g., Proxmox pve-api-daemon/3.0) and
    ambiguous multi-guess OS CPEs.
    """
    cursor = conn.cursor()
    # Keyed by (ip, port, product) -> best candidate (prefer Nuclei > HTTP/SMB NSE > CPE > WhatWeb > banner)
    SOURCE_RANK = {
        "nuclei": 6,
        "smb-nse": 5,
        "http-nse": 5,
        "fingerprintx": 5,
        "distro-banner": 5,
        "cpe": 4,
        "whatweb": 3,
        "banner": 2,
        "os-cpe": 1,
        "os-banner": 1,
    }
    SOURCE_CONFIDENCE = {
        "nuclei": ("HIGH", "Nuclei version detection"),
        "smb-nse": ("HIGH", "SMB/RDP OS/service discovery"),
        "http-nse": ("HIGH", "HTTP server/header NSE"),
        "fingerprintx": ("HIGH", "fingerprintx protocol/header detection"),
        "distro-banner": ("HIGH", "Explicit distro package banner"),
        "cpe": ("HIGH", "Nmap service banner CPE"),
        "whatweb": ("HIGH", "WhatWeb technology fingerprint"),
        "banner": ("MEDIUM", "Service banner regex"),
        "os-cpe": ("LOW", "Nmap -O TCP/IP OS guess"),
        "os-banner": ("LOW", "Nmap -O TCP/IP OS guess"),
    }
    best = {}

    def _register(ip, ip_int, subnet, hostname, host_id, port, source, product, version, service_info):
        ver = clean_version(version)
        if not product or not ver or _is_bogus_slug_version(product, ver):
            return
        key = (ip, int(port or 0), product)
        score = (SOURCE_RANK.get(source, 0), len(ver))
        prev = best.get(key)
        if prev is None or score > prev["_score"]:
            conf, conf_reason = SOURCE_CONFIDENCE.get(source, ("MEDIUM", source))
            best[key] = {
                "_score": score,
                "ip": ip,
                "ip_int": ip_int or 0,
                "subnet": subnet or "",
                "hostname": hostname or "",
                "host_id": host_id,
                "port": int(port or 0),
                "source": source,
                "product": product,
                "detected_version": ver,
                "service_info": service_info or "",
                "confidence": conf,
                "confidence_reason": conf_reason,
            }

    # 1. Open ports: CPEs + banner fallback (skipping Nmap library-to-runtime false CPEs like aiohttp -> python)
    port_rows = cursor.execute(
        """
        SELECT a.ip, a.ip_int, a.subnet, a.hostname, a.latest_host_id,
               CAST(p.port AS INTEGER), COALESCE(p.service_info, ''), COALESCE(p.cpe, '')
        FROM ports p
        JOIN assets a ON p.host_id = a.latest_host_id
        WHERE p.state = 'open'
        """
    ).fetchall()
    for ip, ip_int, subnet, hostname, host_id, port, svc_info, cpe_csv in port_rows:
        for _, cpe23 in parse_cpe_list(cpe_csv):
            if is_bogus_service_cpe(svc_info, cpe23):
                continue
            cand = cpe23_to_eol_candidate(cpe23)
            if cand:
                _register(ip, ip_int, subnet, hostname, host_id, port, "cpe", cand[0], cand[1], svc_info)
        distro_info = parse_distro_package_banner(svc_info)
        for slug, ver in extract_banner_eol_candidates(svc_info):
            src = "distro-banner" if (distro_info and slug == distro_info.get("distro") and ver == distro_info.get("release")) else "banner"
            _register(ip, ip_int, subnet, hostname, host_id, port, src, slug, ver, svc_info)

    # 2. Asset OS: high-confidence OS CPEs + OS banner fallback (port=0)
    #    On confirmed appliances (High or Medium confidence), suppress generic Nmap -O kernel guesses
    #    (linux_kernel, android, freebsd, openbsd) while keeping genuine vendor OS CPEs (fortios, cisco:ios, junos, etc.)!
    GENERIC_APPLIANCE_BANNER_SLUGS = {"linux", "android", "freebsd", "openbsd"}
    os_rows = cursor.execute(
        """
        SELECT ip, ip_int, subnet, hostname, latest_host_id,
               COALESCE(os, ''), COALESCE(os_cpe, ''), COALESCE(os_accuracy, 0),
               COALESCE(device_role, ''), COALESCE(identity_confidence, '')
        FROM assets
        """
    ).fetchall()
    for ip, ip_int, subnet, hostname, host_id, os_name, os_cpe_csv, os_acc, dev_role, id_conf in os_rows:
        is_confirmed_appliance = (
            dev_role in APPLIANCE_DEVICE_ROLES
            and (str(id_conf).startswith("High") or str(id_conf).startswith("Medium"))
        )
        svc_label = f"OS: {os_name}" if os_name else "OS"
        parsed_os = parse_cpe_list(os_cpe_csv)
        if not is_ambiguous_os_cpes(parsed_os, os_accuracy=os_acc):
            for _, cpe23 in parsed_os:
                if is_confirmed_appliance and is_generic_os_guess_cpe(cpe23):
                    continue
                cand = cpe23_to_eol_candidate(cpe23)
                if cand:
                    _register(ip, ip_int, subnet, hostname, host_id, 0, "os-cpe", cand[0], cand[1], svc_label)
        if not os_acc or int(os_acc) >= 95:
            for slug, ver in extract_banner_eol_candidates(os_name):
                if is_confirmed_appliance and slug in GENERIC_APPLIANCE_BANNER_SLUGS:
                    continue
                _register(ip, ip_int, subnet, hostname, host_id, 0, "os-banner", slug, ver, svc_label)

    # 3. Nmap HTTP, SMB & RDP NSE scripts (high-precision headers, generators, smb-os-discovery, rdp-ntlm-info)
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
            _register(ip, ip_int, subnet, hostname, host_id, port, "http-nse", slug, ver, label)
        for slug, ver, label in extract_smb_nse_intel(sid, out):
            _register(ip, ip_int, subnet, hostname, host_id, port, "smb-nse", slug, ver, label)

    # 4. WhatWeb detected technologies + plugins_json (including Proxmox JS ver, X-Powered-By, MetaGenerator)
    ww_rows = cursor.execute(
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
    for ip, ip_int, subnet, hostname, host_id, port, tech, ver, url in ww_rows:
        cand = whatweb_to_eol_candidate(tech, ver)
        if cand:
            _register(
                ip, ip_int, subnet, hostname, host_id, port,
                "whatweb", cand[0], cand[1], f"WhatWeb: {tech} {ver} ({url})" if url else f"WhatWeb: {tech} {ver}",
            )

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
            _register(ip, ip_int, subnet, hostname, host_id, port, "whatweb", slug, ver, label)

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
            _register(ip, ip_int, subnet, hostname, host_id, port, "nuclei", slug, ver, label)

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
            cand = cpe23_to_eol_candidate(cpe23)
            if cand:
                _register(ip, ip_int, subnet, hostname, host_id, port, "fingerprintx", cand[0], cand[1], label)
        for slug, sver, label in slug_items:
            _register(ip, ip_int, subnet, hostname, host_id, port, "fingerprintx", slug, sver, label)

    results = []
    for item in best.values():
        item.pop("_score", None)
        results.append(item)
    return results


def enrich_eol_database(
    db_path="nmap_results.db",
    cache_dir=None,
    local_eol_dir=None,
    offline=False,
    refresh=False,
    cache_ttl_days=7,
    soon_days=180,
    reference_date=None,
):
    """Run full endoflife.date enrichment on `db_path` and materialize `asset_eol`."""
    cache_dir = Path(cache_dir) if cache_dir else (Path(db_path).resolve().parent / "eol_cache")
    cache_dir.mkdir(parents=True, exist_ok=True)
    local_dir = Path(local_eol_dir) if local_eol_dir else None

    if isinstance(reference_date, str):
        ref_date = _parse_iso_date(reference_date) or datetime.date.today()
    else:
        ref_date = reference_date or datetime.date.today()

    conn = sqlite3.connect(db_path, timeout=30.0)
    try:
        init_database(db_path, conn=conn)
        candidates = collect_asset_software(conn)
        unique_products = sorted({c["product"] for c in candidates})
        print(f"[*] Detected {len(candidates)} versioned software/OS instance(s) across {len(unique_products)} trackable product(s).")

        # Sync lifecycle JSON for each unique product
        ttl_secs = max(0, int(cache_ttl_days)) * 86400
        now = int(time.time())
        to_fetch = []
        loaded_local = 0
        reused_cache = 0

        for slug in unique_products:
            # 1. Explicit air-gapped local directory takes highest priority
            if local_dir:
                local_file = local_dir / f"{slug}.json"
                if local_file.is_file():
                    raw = json.loads(local_file.read_text(encoding="utf-8"))
                    upsert_product_cycles(conn, slug, raw)
                    loaded_local += 1
                    continue

            # 2. Check SQLite cache TTL (or reuse unconditionally when --offline)
            row = conn.execute(
                "SELECT fetched_at FROM eol_cache_meta WHERE product = ?", (slug,)
            ).fetchone()
            if not refresh and row and (offline or (now - int(row[0] or 0)) <= ttl_secs):
                reused_cache += 1
                continue

            # 3. Disk JSON cache fallback (useful when migrating DB or running --offline)
            disk_file = cache_dir / f"{slug}.json"
            if not refresh and disk_file.is_file():
                age = now - int(disk_file.stat().st_mtime)
                if offline or age <= ttl_secs:
                    raw = json.loads(disk_file.read_text(encoding="utf-8"))
                    upsert_product_cycles(conn, slug, raw)
                    reused_cache += 1
                    continue

            if not offline:
                to_fetch.append(slug)

        if loaded_local:
            print(f"[*] Loaded {loaded_local} product lifecycle feed(s) from {local_dir}.")
        if reused_cache:
            print(f"[*] Reused cached endoflife.date data for {reused_cache} product(s).")

        if to_fetch:
            print(f"[*] Fetching {len(to_fetch)} product feed(s) from endoflife.date...")
            for idx, slug in enumerate(to_fetch, 1):
                url = f"{EOL_API_BASE}/{slug}.json"
                try:
                    raw = _http_get_json(url, timeout=20)
                    if raw is None:
                        upsert_product_cycles(conn, slug, [])
                        print(f"    [{idx}/{len(to_fetch)}] {slug} -> not found (404; cached skip)")
                    else:
                        count = upsert_product_cycles(conn, slug, raw)
                        (cache_dir / f"{slug}.json").write_text(json.dumps(raw), encoding="utf-8")
                        print(f"    [{idx}/{len(to_fetch)}] {slug} -> {count} cycle(s)")
                except Exception as exc:
                    print(f"    [{idx}/{len(to_fetch)}] [!] Failed {slug}: {exc}")
                if idx < len(to_fetch):
                    time.sleep(0.25)

        # Match every candidate against cached cycles and materialize `asset_eol`
        cycles_by_product = {slug: load_cycles_for_product(conn, slug) for slug in unique_products}
        now_ms = int(time.time() * 1000)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM asset_eol")

        matched = 0
        unmatched = 0
        for cand in candidates:
            cycles = cycles_by_product.get(cand["product"]) or []
            if not cycles:
                unmatched += 1
                continue
            matched_cycle = match_version_to_cycle(cand["detected_version"], cycles)
            if not matched_cycle:
                unmatched += 1
                continue
            status, eol_date, days_to_eol = evaluate_eol_status(
                matched_cycle, reference_date=ref_date, soon_days=soon_days
            )
            cursor.execute(
                """
                INSERT OR REPLACE INTO asset_eol (
                    ip, ip_int, subnet, hostname, port, source, product,
                    detected_version, matched_cycle, eol_status, eol_date,
                    latest_version, days_to_eol, lts, service_info,
                    confidence, confidence_reason, enriched_ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cand["ip"],
                    cand["ip_int"],
                    cand["subnet"],
                    cand["hostname"],
                    cand["port"],
                    cand["source"],
                    cand["product"],
                    cand["detected_version"],
                    matched_cycle["cycle"],
                    status,
                    eol_date,
                    matched_cycle["latest"],
                    days_to_eol,
                    matched_cycle["lts"],
                    cand["service_info"],
                    cand.get("confidence", "HIGH"),
                    cand.get("confidence_reason", ""),
                    now_ms,
                ),
            )
            matched += 1

        conn.commit()

        stats = cursor.execute(
            """
            SELECT
                COUNT(*) AS total,
                COUNT(DISTINCT CASE WHEN eol_status = 'EOL' THEN ip END) AS eol_hosts,
                SUM(CASE WHEN eol_status = 'EOL' THEN 1 ELSE 0 END) AS eol_cnt,
                SUM(CASE WHEN eol_status = 'EOL_SOON' THEN 1 ELSE 0 END) AS soon_cnt,
                SUM(CASE WHEN eol_status = 'SUPPORTED' THEN 1 ELSE 0 END) AS ok_cnt
            FROM asset_eol
            """
        ).fetchone()
        total, eol_hosts, eol_cnt, soon_cnt, ok_cnt = [int(x or 0) for x in stats]
        print(
            f"[SUCCESS] EOL enrichment complete: {total} matched instance(s) ({unmatched} unmatched) | "
            f"EOL={eol_cnt} (across {eol_hosts} host(s)), EOL_SOON(<={soon_days}d)={soon_cnt}, SUPPORTED={ok_cnt}"
        )
        return {
            "candidates": len(candidates),
            "unique_products": len(unique_products),
            "matched": matched,
            "unmatched": unmatched,
            "eol_hosts": eol_hosts,
            "eol": eol_cnt,
            "eol_soon": soon_cnt,
            "supported": ok_cnt,
        }
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(
        description="Enrich OS/service/WhatWeb versions in nmap_results.db with endoflife.date EOL status (free, no API key)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--db", default="nmap_results.db", help="Path to SQLite database.")
    parser.add_argument("--cache-dir", default=None, help="Directory for cached endoflife.date JSON files (default: <db_dir>/eol_cache).")
    parser.add_argument("--local-eol-dir", default=None, help="Air-gapped folder containing local <product>.json files from endoflife.date.")
    parser.add_argument("--offline", action="store_true", help="Zero outbound HTTP calls; use SQLite/disk cached EOL feeds only.")
    parser.add_argument("--refresh", action="store_true", help="Ignore cache TTL and re-fetch all detected product feeds.")
    parser.add_argument("--cache-ttl-days", type=int, default=7, help="Days to reuse cached endoflife.date feeds per product.")
    parser.add_argument("--soon-days", type=int, default=180, help="Flag cycles reaching EOL within this many days as EOL_SOON.")
    parser.add_argument("--reference-date", default=None, help="Override today's date (YYYY-MM-DD) for deterministic EOL evaluation.")
    args = parser.parse_args()

    enrich_eol_database(
        db_path=args.db,
        cache_dir=args.cache_dir,
        local_eol_dir=args.local_eol_dir,
        offline=args.offline,
        refresh=args.refresh,
        cache_ttl_days=args.cache_ttl_days,
        soon_days=args.soon_days,
        reference_date=args.reference_date,
    )


if __name__ == "__main__":
    main()
