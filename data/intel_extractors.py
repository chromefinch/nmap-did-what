#!/usr/bin/env python3
"""
intel_extractors.py — Shared false-positive filtering & multi-source version intelligence
for cve_enricher.py and eol_enricher.py (pure Python 3 stdlib).

Improves signal-to-noise in two ways:
  1. Suppresses known Nmap false-positive signatures (e.g. Proxmox's hardcoded
     `pve-api-daemon/3.0` banner on Proxmox VE 4-9), wildcard branch versions (`12.x`),
     imprecise single-integer service CPEs (`samba:4`, `lwip:1`), and multi-guess
     low-confidence Nmap `-O` OS fingerprint fan-out.
  2. Extracts high-precision software & OS versions already stored in SQLite from:
       - Nmap HTTP NSE scripts (`http-server-header`, `http-headers`, `http-generator`)
       - Nmap SMB hostscripts (`smb-os-discovery`)
       - WhatWeb (`whatweb_technologies` + `whatweb_results.plugins_json`, incl. Proxmox `pvemanagerlib.js?ver=...`)
       - Nuclei (`nuclei_results` version extractors & direct verified CVE templates)
"""

import json
import re

# ==========================================
# CANONICAL PRODUCT -> CPE 2.3 REGISTRY
# ==========================================
# Maps endoflife.date product slug -> (cpe_part, cpe_vendor, cpe_product)
SLUG_TO_CPE = {
    "apache": ("a", "apache", "http_server"),
    "nginx": ("a", "f5", "nginx"),
    "lighttpd": ("a", "lighttpd", "lighttpd"),
    "apache-tomcat": ("a", "apache", "tomcat"),
    "haproxy": ("a", "haproxy", "haproxy"),
    "squid": ("a", "squid-cache", "squid"),
    "traefik": ("a", "traefik", "traefik"),
    "php": ("a", "php", "php"),
    "python": ("a", "python", "python"),
    "nodejs": ("a", "nodejs", "node.js"),
    "openssl": ("a", "openssl", "openssl"),
    "mysql": ("a", "oracle", "mysql"),
    "mariadb": ("a", "mariadb", "mariadb"),
    "postgresql": ("a", "postgresql", "postgresql"),
    "redis": ("a", "redis", "redis"),
    "mongodb": ("a", "mongodb", "mongodb"),
    "elasticsearch": ("a", "elastic", "elasticsearch"),
    "samba": ("a", "samba", "samba"),
    "postfix": ("a", "postfix", "postfix"),
    "exim": ("a", "exim", "exim"),
    "bind": ("a", "isc", "bind"),
    "openssh": ("a", "openbsd", "openssh"),
    "wordpress": ("a", "wordpress", "wordpress"),
    "drupal": ("a", "drupal", "drupal"),
    "joomla": ("a", "joomla", "joomla"),
    "mediawiki": ("a", "mediawiki", "mediawiki"),
    "grafana": ("a", "grafana", "grafana"),
    "jenkins": ("a", "jenkins", "jenkins"),
    "gitlab": ("a", "gitlab", "gitlab"),
    "nextcloud": ("a", "nextcloud", "nextcloud"),
    "zabbix": ("a", "zabbix", "zabbix"),
    "prometheus": ("a", "prometheus", "prometheus"),
    "kubernetes": ("a", "kubernetes", "kubernetes"),
    "docker-engine": ("a", "docker", "docker"),
    "jquery": ("a", "jquery", "jquery"),
    "bootstrap": ("a", "getbootstrap", "bootstrap"),
    "proxmox-ve": ("a", "proxmox", "proxmox_virtual_environment"),
    "esxi": ("o", "vmware", "esxi"),
    "pfsense": ("o", "netgate", "pfsense"),
    "opnsense": ("o", "opnsense", "opnsense"),
    "fortios": ("o", "fortinet", "fortios"),
    "ubuntu": ("o", "canonical", "ubuntu_linux"),
    "debian": ("o", "debian", "debian_linux"),
    "rhel": ("o", "redhat", "enterprise_linux"),
    "centos": ("o", "centos", "centos"),
    "freebsd": ("o", "freebsd", "freebsd"),
    "openbsd": ("o", "openbsd", "openbsd"),
    "iis": ("a", "microsoft", "internet_information_services"),
    "jetty": ("a", "eclipse", "jetty"),
}

# Known bogus Nmap CPEs caused by static upstream daemon headers (not actual product version)
# Format: (vendor, product, version)
BOGUS_NMAP_CPES = {
    # Proxmox VE 4/5/6/7/8/9 all send `Server: pve-api-daemon/3.0`, which Nmap mis-tags as PVE 3.0!
    ("proxmox", "proxmox_virtual_environment", "3.0"),
    ("proxmox", "virtual_environment", "3.0"),
}

# Wildcard / branch / range version strings that produce massive NVD false positives
_WILDCARD_VER_RE = re.compile(r"(?:^|\.)x$|[*?]| - ", re.I)
_SINGLE_INT_RE = re.compile(r"^\d+$")
_OPENSSH_PORTABLE_RE = re.compile(r"^(\d+\.\d+(?:\.\d+)?)(p\d+)$", re.I)
_SEMVER_EXTRACT_RE = re.compile(r"\b(\d+\.\d+(?:\.\d+)?(?:p\d+)?)\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

# Products where a single major integer version IS a genuine release cycle (e.g. Debian 12, Drupal 10)
SINGLE_INT_VALID_PRODUCTS = {
    "debian_linux",
    "enterprise_linux",
    "centos",
    "fedora",
    "drupal",
    "postgresql",
    "windows_7",
    "windows_10",
    "windows_11",
    "windows_server_2012",
    "windows_server_2016",
    "windows_server_2019",
    "windows_server_2022",
    "windows_server_2025",
}


# ==========================================
# FALSE-POSITIVE FILTERS & CPE NORMALIZATION
# ==========================================
def clean_version(ver):
    raw = (ver or "").strip()
    if not raw or raw in ("*", "-", "any", "unknown", "Unknown"):
        return ""
    raw = raw.lstrip("vV")
    raw = re.split(r"[+~]", raw, maxsplit=1)[0].strip()
    raw = re.sub(r"-RELEASE$", "", raw, flags=re.I)
    return raw


def normalize_cpe23_for_nvd(cpe23):
    """
    Normalize known CPE 2.3 quirks so NIST NVD v2.0 matches accurately.
    Specifically splits OpenSSH portable `9.6p1` / `10.0p2` into `version=9.6, update=p1`
    matching NIST's official CPE dictionary (`cpe:2.3:a:openbsd:openssh:9.6:p1:...`).
    """
    if not cpe23 or not cpe23.startswith("cpe:2.3:"):
        return cpe23
    parts = cpe23.split(":")
    if len(parts) < 13:
        return cpe23
    vendor = parts[3].lower()
    product = parts[4].lower()
    version = parts[5]
    update = parts[6]
    if vendor == "openbsd" and product == "openssh" and update in ("*", "-", ""):
        m = _OPENSSH_PORTABLE_RE.match(version)
        if m:
            parts[5] = m.group(1)
            parts[6] = m.group(2).lower()
            return ":".join(parts)
    return cpe23


def is_bogus_cpe(cpe23):
    """Return (is_bogus: bool, reason: str) for known false-positive Nmap CPE signatures."""
    if not cpe23 or not cpe23.startswith("cpe:2.3:"):
        return True, "malformed"
    parts = cpe23.split(":")
    if len(parts) < 6:
        return True, "malformed"
    vendor = parts[3].lower()
    product = parts[4].lower()
    version = parts[5].strip()

    if (vendor, product, version.lower()) in BOGUS_NMAP_CPES:
        return True, "known bogus Nmap banner version (pve-api-daemon/3.0)"
    if _WILDCARD_VER_RE.search(version):
        return True, f"wildcard/range version '{version}'"
    return False, ""


def is_broad_cpe(cpe23):
    """Return True if a CPE only specifies a coarse single-number major version (e.g. `samba:4`, `lwip:1`, `cisco:ios:12`)."""
    if not cpe23 or not cpe23.startswith("cpe:2.3:"):
        return False
    parts = cpe23.split(":")
    if len(parts) < 6:
        return False
    product = parts[4].lower()
    version = parts[5].strip()
    if product in SINGLE_INT_VALID_PRODUCTS:
        return False
    return bool(_SINGLE_INT_RE.match(version))


def is_ambiguous_os_cpes(cpe_list, os_accuracy=0):
    """
    Detect low-confidence Nmap `-O` OS fingerprint fan-out (e.g. an ambiguous IoT/router
    emitting 6 different Cisco IOS or Android OS guesses on legacy DBs).
    """
    if os_accuracy and int(os_accuracy) < 95:
        return True
    # More than 2 OS CPEs on a single asset is a classic multi-osmatch guess fan-out
    if len(cpe_list) > 2:
        return True
    # Multiple distinct OS versions of the same OS product (e.g. android:10 + android:11)
    if len(cpe_list) == 2:
        prods = [c.split(":")[3:5] for _, c in cpe_list if len(c.split(":")) >= 6]
        vers = [c.split(":")[5] for _, c in cpe_list if len(c.split(":")) >= 6]
        if len(prods) == 2 and prods[0] == prods[1] and vers[0] != vers[1]:
            return True
    return False


def slug_version_to_cpe23(slug, version):
    """Convert a (product_slug, version) pair into a canonical CPE 2.3 string, or None."""
    ver = clean_version(version)
    if not ver:
        return None
    if slug == "windows-server":
        m = re.match(r"^(2008|2012|2016|2019|2022|2025)(?:-?(r2))?$", ver, re.I)
        if not m:
            return None
        year = m.group(1)
        upd = "r2" if m.group(2) else "*"
        return f"cpe:2.3:o:microsoft:windows_server_{year}:{upd}:*:*:*:*:*:*:*"
    mapping = SLUG_TO_CPE.get(slug)
    if not mapping:
        return None
    part, vendor, product = mapping
    cpe = f"cpe:2.3:{part}:{vendor}:{product}:{ver}:*:*:*:*:*:*:*"
    return normalize_cpe23_for_nvd(cpe)


# ==========================================
# MULTI-SOURCE HTTP / SMB / WHATWEB / NUCLEI EXTRACTORS
# ==========================================
# Patterns extracted from HTTP headers, generators, and HTML/script URLs
# Each tuple: (regex, product_slug, label)
_HTTP_INTEL_REGEXES = [
    # Real Proxmox VE version leaked in login HTML/JS (replaces fake pve-api-daemon/3.0!)
    (re.compile(r"pvemanagerlib\.js\?ver=(\d+\.\d+(?:\.\d+)?)", re.I), "proxmox-ve", "Proxmox VE JS ver"),
    (re.compile(r"\bpve-manager[/\s]+(\d+\.\d+(?:\.\d+)?)", re.I), "proxmox-ve", "pve-manager"),
    (re.compile(r"\bProxmox\s+(?:Virtual\s+Environment|VE)\s+(\d+\.\d+(?:\.\d+)?)", re.I), "proxmox-ve", "Proxmox VE"),
    # Web servers & proxies (exact versions from Server / http-server-header)
    (re.compile(r"\bApache/(\d+\.\d+(?:\.\d+)?)\b", re.I), "apache", "Apache HTTP Server"),
    (re.compile(r"\bnginx/(\d+\.\d+(?:\.\d+)?)\b", re.I), "nginx", "nginx"),
    (re.compile(r"\blighttpd/(\d+\.\d+(?:\.\d+)?)\b", re.I), "lighttpd", "lighttpd"),
    (re.compile(r"\bMicrosoft-IIS/(\d+\.\d+)\b", re.I), "iis", "Microsoft IIS"),
    (re.compile(r"\bJetty\((\d+\.\d+(?:\.\d+)?)\)", re.I), "jetty", "Eclipse Jetty"),
    (re.compile(r"\bApache-Coyote/(\d+\.\d+)\b", re.I), "apache-tomcat", "Apache Tomcat"),
    (re.compile(r"\bTomcat[/\s]+(\d+\.\d+(?:\.\d+)?)\b", re.I), "apache-tomcat", "Apache Tomcat"),
    (re.compile(r"\bsquid/(\d+\.\d+(?:\.\d+)?)\b", re.I), "squid", "Squid"),
    (re.compile(r"\bHAProxy[/\s]+(\d+\.\d+(?:\.\d+)?)\b", re.I), "haproxy", "HAProxy"),
    # Frameworks, runtimes & apps (X-Powered-By, X-Jenkins, X-Grafana-Version, MetaGenerator)
    (re.compile(r"\bPHP/(\d+\.\d+(?:\.\d+)?)\b", re.I), "php", "PHP"),
    (re.compile(r"\bOpenSSL/(\d+\.\d+\.\d+[a-z]?)\b", re.I), "openssl", "OpenSSL"),
    (re.compile(r"\bPython/(\d+\.\d+(?:\.\d+)?)\b", re.I), "python", "Python"),
    (re.compile(r"\bWordPress\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "wordpress", "WordPress"),
    (re.compile(r"\bDrupal\s+(\d+(?:\.\d+){0,2})\b", re.I), "drupal", "Drupal"),
    (re.compile(r"\bJoomla!?\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "joomla", "Joomla"),
    (re.compile(r"\bMediaWiki\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "mediawiki", "MediaWiki"),
    (re.compile(r"X-Jenkins:\s*(\d+\.\d+(?:\.\d+)?)", re.I), "jenkins", "Jenkins"),
    (re.compile(r"X-Grafana-Version:\s*v?(\d+\.\d+(?:\.\d+)?)", re.I), "grafana", "Grafana"),
    (re.compile(r"\bGrafana\s+v?(\d+\.\d+(?:\.\d+)?)\b", re.I), "grafana", "Grafana"),
    (re.compile(r"X-Nextcloud-Version:\s*(\d+\.\d+(?:\.\d+)?)", re.I), "nextcloud", "Nextcloud"),
    (re.compile(r"\bNextcloud\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "nextcloud", "Nextcloud"),
    (re.compile(r"\bOPNsense\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "opnsense", "OPNsense"),
    (re.compile(r"\bpfSense\s+(\d+\.\d+(?:\.\d+)?)\b", re.I), "pfsense", "pfSense"),
    # Distro hints inside Server: Apache/2.4.58 (Ubuntu) / (Debian) -> only when versioned
    (re.compile(r"\bUbuntu[-/ ](\d{2}\.\d{2}(?:\.\d+)?)\b", re.I), "ubuntu", "Ubuntu"),
]

# SMB OS Discovery patterns (`smb-os-discovery` gives exact negotiated OS & Samba versions!)
_SMB_INTEL_REGEXES = [
    (re.compile(r"\bSamba\s+(\d+\.\d+(?:\.\d+)?)", re.I), "samba", "Samba (smb-os-discovery)"),
    (re.compile(r"\bWindows\s+Server\s+(2008|2012|2016|2019|2022|2025)(?:\s+(R2))?\b", re.I), "windows-server", "Windows Server (smb-os-discovery)"),
    (re.compile(r"\bWindows\s+(7|8\.1|10|11)\b", re.I), "windows", "Windows (smb-os-discovery)"),
]

# WhatWeb technology name (lowercase) -> canonical product slug
WHATWEB_TECH_TO_SLUG = {
    "apache": "apache",
    "apache httpd": "apache",
    "nginx": "nginx",
    "lighttpd": "lighttpd",
    "php": "php",
    "openssl": "openssl",
    "wordpress": "wordpress",
    "drupal": "drupal",
    "joomla": "joomla",
    "mediawiki": "mediawiki",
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
    "proxmox-ve": "proxmox-ve",
    "pfsense": "pfsense",
    "opnsense": "opnsense",
    "microsoft-iis": "iis",
    "iis": "iis",
    "jetty": "jetty",
}

# Nuclei template-id / template-name keyword -> canonical product slug
NUCLEI_KEYWORD_TO_SLUG = [
    ("proxmox", "proxmox-ve"),
    ("grafana", "grafana"),
    ("jenkins", "jenkins"),
    ("wordpress", "wordpress"),
    ("drupal", "drupal"),
    ("joomla", "joomla"),
    ("gitlab", "gitlab"),
    ("nextcloud", "nextcloud"),
    ("tomcat", "apache-tomcat"),
    ("nginx", "nginx"),
    ("apache", "apache"),
    ("lighttpd", "lighttpd"),
    ("openssh", "openssh"),
    ("openssl", "openssl"),
    ("php", "php"),
    ("esxi", "esxi"),
    ("vmware-esxi", "esxi"),
    ("opnsense", "opnsense"),
    ("pfsense", "pfsense"),
    ("zabbix", "zabbix"),
    ("prometheus", "prometheus"),
    ("traefik", "traefik"),
    ("haproxy", "haproxy"),
    ("squid", "squid"),
    ("elasticsearch", "elasticsearch"),
    ("redis", "redis"),
    ("mongodb", "mongodb"),
    ("mysql", "mysql"),
    ("mariadb", "mariadb"),
    ("postgresql", "postgresql"),
    ("kubernetes", "kubernetes"),
    ("docker", "docker-engine"),
    ("mediawiki", "mediawiki"),
]


def _is_bogus_slug_version(slug, version):
    """Reject known false-positive version extractions (like pve-api-daemon/3.0)."""
    if slug == "proxmox-ve" and clean_version(version) == "3.0":
        return True
    if _WILDCARD_VER_RE.search(version or ""):
        return True
    return False


def extract_http_nse_intel(script_id, output):
    """Extract [(slug, version, evidence_label), ...] from Nmap HTTP NSE script output."""
    if not output:
        return []
    sid = (script_id or "").lower()
    if sid not in (
        "http-server-header",
        "http-headers",
        "http-generator",
        "http-title",
        "http-robots.txt",
        "http-enum",
    ):
        return []

    found = []
    seen = set()
    for pat, slug, label in _HTTP_INTEL_REGEXES:
        m = pat.search(output)
        if not m:
            continue
        ver = clean_version(m.group(1))
        if not ver or _is_bogus_slug_version(slug, ver):
            continue
        key = (slug, ver)
        if key not in seen:
            seen.add(key)
            found.append((slug, ver, f"{label} ({sid})"))
    return found


def extract_smb_nse_intel(script_id, output):
    """Extract [(slug, version, evidence_label), ...] from Nmap `smb-os-discovery` output."""
    if not output or (script_id or "").lower() != "smb-os-discovery":
        return []
    found = []
    seen = set()
    for pat, slug, label in _SMB_INTEL_REGEXES:
        m = pat.search(output)
        if not m:
            continue
        if slug == "windows-server":
            ver = f"{m.group(1)}-r2" if m.group(2) else m.group(1)
        else:
            ver = clean_version(m.group(1))
        if not ver:
            continue
        key = (slug, ver)
        if key not in seen:
            seen.add(key)
            found.append((slug, ver, label))
    return found


def extract_whatweb_plugins_intel(plugins_json_str):
    """
    Inspect WhatWeb `plugins_json` (e.g. HTTPServer, X-Powered-By, MetaGenerator, Script)
    for high-precision version clues not always promoted into `whatweb_technologies`.
    """
    if not plugins_json_str:
        return []
    try:
        plugins = json.loads(plugins_json_str) if isinstance(plugins_json_str, str) else plugins_json_str
    except Exception:
        return []
    if not isinstance(plugins, dict):
        return []

    blob_parts = []
    for pname in ("HTTPServer", "X-Powered-By", "MetaGenerator", "Script", "UncommonHeaders", "Title"):
        pdata = plugins.get(pname)
        if not isinstance(pdata, dict):
            continue
        for field in ("string", "version", "os"):
            vals = pdata.get(field) or []
            if isinstance(vals, list):
                blob_parts.extend(str(v) for v in vals if v)
            elif vals:
                blob_parts.append(str(vals))

    blob = "\n".join(blob_parts)
    if not blob:
        return []

    found = []
    seen = set()
    for pat, slug, label in _HTTP_INTEL_REGEXES:
        m = pat.search(blob)
        if not m:
            continue
        ver = clean_version(m.group(1))
        if not ver or _is_bogus_slug_version(slug, ver):
            continue
        key = (slug, ver)
        if key not in seen:
            seen.add(key)
            found.append((slug, ver, f"{label} (WhatWeb)"))
    return found


def extract_nuclei_version_intel(template_id, template_name, extracted_results, description=""):
    """
    Extract [(slug, version, evidence_label), ...] from Nuclei tech/version detection findings.
    """
    tid = (template_id or "").lower()
    tname = (template_name or "").lower()
    ext = (extracted_results or "").strip()

    found = []
    seen = set()

    # 1. If extracted_results has a version token, pair it with the product named in template_id/name
    if ext:
        # First try explicit regexes directly against extracted_results (e.g. "pve-manager/9.2.1", "nginx/1.26.2")
        for pat, slug, label in _HTTP_INTEL_REGEXES:
            m = pat.search(ext)
            if m:
                ver = clean_version(m.group(1))
                if ver and not _is_bogus_slug_version(slug, ver) and (slug, ver) not in seen:
                    seen.add((slug, ver))
                    found.append((slug, ver, f"Nuclei {template_id}: {ext}"))

        # Next pair bare version tokens like "9.2.1" or "10.4.1" with template_id/template_name keyword
        matched_slug = None
        haystack = f"{tid} {tname}"
        for kw, slug in NUCLEI_KEYWORD_TO_SLUG:
            if kw in haystack:
                matched_slug = slug
                break
        if matched_slug:
            for m in _SEMVER_EXTRACT_RE.finditer(ext):
                ver = clean_version(m.group(1))
                if ver and not _is_bogus_slug_version(matched_slug, ver) and (matched_slug, ver) not in seen:
                    seen.add((matched_slug, ver))
                    found.append((matched_slug, ver, f"Nuclei {template_id}: {ver}"))
                    break

    return found


def extract_nuclei_cve_ids(template_id, cve_ids_csv=""):
    """Return deduplicated uppercase CVE IDs verified directly by a Nuclei template."""
    out = []
    for tok in (cve_ids_csv or "").split(","):
        t = tok.strip().upper()
        if t.startswith("CVE-") and t not in out:
            out.append(t)
    for m in _CVE_RE.findall(template_id or ""):
        t = m.upper()
        if t not in out:
            out.append(t)
    return out


def extract_fingerprintx_intel(protocol, version="", banner="", metadata_json=""):
    """
    Extract versioned CPEs and software intel from Praetorian `fingerprintx` rows:
      1. Direct versioned `cpes` inside `metadata_json` (skipping unversioned `*`/`-` CPEs)
      2. Versioned `responseHeaders` (`Server`, `X-Powered-By`, `X-Generator`), `version`, and `banner`
         matched against `_HTTP_INTEL_REGEXES` -> `(slug, version, evidence_label)`.

    Returns `(direct_cpes, slug_ver_list)` where:
      - `direct_cpes` = `[(cpe23, evidence_label), ...]`
      - `slug_ver_list` = `[(slug, version, evidence_label), ...]`
    """
    direct_cpes = []
    slug_items = []
    seen_cpes = set()
    seen_slugs = set()

    meta_obj = {}
    if metadata_json:
        try:
            parsed = json.loads(metadata_json) if isinstance(metadata_json, str) else metadata_json
            if isinstance(parsed, dict):
                meta_obj = parsed
        except Exception:
            meta_obj = {}

    proto = (protocol or "").strip().lower()

    # 1. Direct versioned CPEs reported by fingerprintx
    for raw_cpe in meta_obj.get("cpes") or []:
        c = str(raw_cpe or "").strip()
        if not c.startswith("cpe:2.3:"):
            continue
        parts = c.split(":")
        if len(parts) < 6:
            continue
        ver_part = parts[5]
        if ver_part in ("", "*", "-"):
            continue
        c_norm = normalize_cpe23_for_nvd(c)
        if c_norm not in seen_cpes:
            seen_cpes.add(c_norm)
            direct_cpes.append((c_norm, f"fingerprintx ({proto}): {parts[4]} {ver_part}"))

    # 2. Versioned banners & HTTP response headers (Server, X-Powered-By, etc.)
    blob_parts = [str(version or ""), str(banner or "")]
    resp_headers = meta_obj.get("responseHeaders") or {}
    if isinstance(resp_headers, dict):
        for hk, hv in resp_headers.items():
            if str(hk).lower() in ("server", "x-powered-by", "x-generator"):
                vals = hv if isinstance(hv, list) else [hv]
                blob_parts.extend(str(v) for v in vals if v)
    blob = "\n".join(p for p in blob_parts if p)

    if blob:
        for pat, slug, label in _HTTP_INTEL_REGEXES:
            m = pat.search(blob)
            if not m:
                continue
            ver = clean_version(m.group(1))
            if not ver or _is_bogus_slug_version(slug, ver):
                continue
            key = (slug, ver)
            if key not in seen_slugs:
                seen_slugs.add(key)
                slug_items.append((slug, ver, f"{label} (fingerprintx:{proto})"))

    return direct_cpes, slug_items
