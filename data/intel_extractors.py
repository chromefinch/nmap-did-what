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
    Only counts OS CPEs (`cpe:2.3:o:*`) so paired hardware CPEs (`cpe:2.3:h:*`, like
    `cpe:/h:cisco:catalyst_2960` + `cpe:/o:cisco:ios:15.2`) are not miscounted as fan-out.
    """
    if os_accuracy and int(os_accuracy) < 95:
        return True
    os_only = [(raw, c) for raw, c in cpe_list if c.startswith("cpe:2.3:o:")]
    # More than 2 OS CPEs on a single asset is a classic multi-osmatch guess fan-out
    if len(os_only) > 2:
        return True
    # Multiple distinct OS versions of the same OS product (e.g. android:10 + android:11)
    if len(os_only) == 2:
        prods = [c.split(":")[3:5] for _, c in os_only if len(c.split(":")) >= 6]
        vers = [c.split(":")[5] for _, c in os_only if len(c.split(":")) >= 6]
        if len(prods) == 2 and prods[0] == prods[1] and vers[0] != vers[1]:
            return True
    return False


# Generic Nmap `-O` TCP/IP OS guesses that produce false-positive CVEs/EOLs on confirmed
# embedded/network/OT appliances (whereas vendor-specific OS CPEs like fortios, cisco:ios,
# juniper:junos, paloaltonetworks:pan-os, mikrotik:routeros are genuine and MUST be kept!)
GENERIC_OS_GUESS_PRODUCTS = {
    ("linux", "linux_kernel"),
    ("google", "android"),
    ("apple", "iphone_os"),
    ("lwip_project", "lwip"),
    ("freebsd", "freebsd"),
    ("openbsd", "openbsd"),
    ("netbsd", "netbsd"),
}


def is_generic_os_guess_cpe(cpe23):
    """Return True if `cpe23` is a generic OS/kernel TCP/IP stack guess (e.g. linux_kernel, android,
    freebsd) rather than a vendor-specific appliance OS (e.g. fortios, cisco:ios, pan-os, junos)."""
    if not cpe23 or not cpe23.startswith("cpe:2.3:o:"):
        return False
    parts = cpe23.split(":")
    if len(parts) < 5:
        return False
    return (parts[3].lower(), parts[4].lower()) in GENERIC_OS_GUESS_PRODUCTS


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
    """Extract [(slug, version, evidence_label), ...] from Nmap `smb-os-discovery` and `rdp-ntlm-info` output."""
    sid = (script_id or "").lower()
    if not output or sid not in ("smb-os-discovery", "rdp-ntlm-info"):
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
            lbl = label.replace("smb-os-discovery", sid)
            found.append((slug, ver, lbl))
    # Unambiguous Server-only NTLM build numbers (e.g., 10.0.20348 = Windows Server 2022)
    if sid == "rdp-ntlm-info" and not any(s in ("windows-server", "windows") for s, _, _ in found):
        if re.search(r"Product_Version:\s*10\.0\.20348\b", output, re.I):
            found.append(("windows-server", "2022", "Windows Server 2022 (rdp-ntlm-info build 20348)"))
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


# ==========================================
# DISTRO BACKPORT, DPKG VERSION COMPARE & PLATFORM APPLICABILITY
# ==========================================
DEBIAN_CODENAME_BY_RELEASE = {
    "10": "buster",
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
    "14": "forky",
}

# Known Ubuntu LTS/release mapping by OpenSSH base version + Ubuntu revision prefix
_UBUNTU_OPENSSH_RELEASE_HINTS = {
    "8.2": ("20.04", "Ubuntu:20.04:LTS"),
    "8.9": ("22.04", "Ubuntu:22.04:LTS"),
    "9.6": ("24.04", "Ubuntu:24.04:LTS"),
    "9.7": ("24.10", "Ubuntu:24.10"),
    "9.9": ("25.04", "Ubuntu:25.04"),
    "10.0": ("25.10", "Ubuntu:25.10"),
    "10.2": ("26.04", "Ubuntu:26.04:LTS"),
}

_OPENSSH_DEBIAN_BANNER_RE = re.compile(
    r"openssh\s+(\d+\.\d+(?:p\d+)?)\s+(?:debian|raspbian)\s+(\d+(?:[\w.+~-]+)?)",
    re.I,
)
_OPENSSH_UBUNTU_BANNER_RE = re.compile(
    r"openssh\s+(\d+\.\d+(?:p\d+)?)\s+ubuntu\s+(\d+ubuntu[\w.+~-]+)",
    re.I,
)
_DEB_REL_RE = re.compile(r"\+deb(\d+)u\d+", re.I)

# Appliance roles whose Nmap `-O` guessed Linux/Cisco/Android OS CPEs should be suppressed
APPLIANCE_DEVICE_ROLES = {
    "NVR / IP Camera",
    "Printer / MFP",
    "IoT / Smart Home",
    "Firewall / Router / Proxy",
    "Out-of-Band BMC / IPMI",
    "VoIP / PBX",
    "OT / ICS / PLC",
}


def parse_distro_package_banner(service_info):
    """
    Parse distro-packaged service banners (especially Debian/Ubuntu OpenSSH) into structured metadata:
      - `OpenSSH 9.2p1 Debian 2+deb12u10` -> Debian 12 (bookworm), pkg=openssh, pkg_version=1:9.2p1-2+deb12u10
      - `OpenSSH 10.0p2 Debian 7+deb13u4` -> Debian 13 (trixie),   pkg=openssh, pkg_version=1:10.0p2-7+deb13u4
      - `OpenSSH 9.6p1 Ubuntu 3ubuntu13.20` -> Ubuntu 24.04 LTS,   pkg=openssh, pkg_version=1:9.6p1-3ubuntu13.20
      - `OpenSSH 10.2p1 Ubuntu 2ubuntu3.8`  -> Ubuntu (backported), pkg=openssh, pkg_version=1:10.2p1-2ubuntu3.8
    Returns dict or None.
    """
    s = (service_info or "").strip()
    if not s:
        return None

    m = _OPENSSH_DEBIAN_BANNER_RE.search(s)
    if m:
        up_ver, deb_rev = m.group(1), m.group(2)
        rm = _DEB_REL_RE.search(deb_rev)
        deb_rel = rm.group(1) if rm else ""
        codename = DEBIAN_CODENAME_BY_RELEASE.get(deb_rel, "")
        return {
            "distro": "debian",
            "release": deb_rel,
            "codename": codename,
            "pkg": "openssh",
            "upstream_version": up_ver,
            "pkg_version": f"1:{up_ver}-{deb_rev}",
            "osv_ecosystem": f"Debian:{deb_rel}" if deb_rel else "Debian",
            "is_backported": True,
            "libc": "glibc",
        }

    m = _OPENSSH_UBUNTU_BANNER_RE.search(s)
    if m:
        up_ver, ub_rev = m.group(1), m.group(2)
        base_ver = up_ver.split("p", 1)[0]
        rel, eco = _UBUNTU_OPENSSH_RELEASE_HINTS.get(base_ver, ("", "Ubuntu"))
        return {
            "distro": "ubuntu",
            "release": rel,
            "codename": "",
            "pkg": "openssh",
            "upstream_version": up_ver,
            "pkg_version": f"1:{up_ver}-{ub_rev}",
            "osv_ecosystem": eco,
            "is_backported": True,
            "libc": "glibc",
        }

    # Generic distro-backported banner detection (e.g. Apache/nginx/Samba on Ubuntu/Debian/el8/el9)
    low = s.lower()
    if any(tok in low for tok in ("ubuntu", "debian", "+deb", ".el7", ".el8", ".el9", ".el10", "rhel", "centos", "rocky", "almalinux", "fedora")):
        distro = "ubuntu" if "ubuntu" in low else ("debian" if ("debian" in low or "+deb" in low) else "rhel")
        rm = _DEB_REL_RE.search(s)
        deb_rel = rm.group(1) if rm else ""
        return {
            "distro": distro,
            "release": deb_rel,
            "codename": DEBIAN_CODENAME_BY_RELEASE.get(deb_rel, ""),
            "pkg": "",
            "upstream_version": "",
            "pkg_version": "",
            "osv_ecosystem": "",
            "is_backported": True,
            "libc": "glibc",
        }

    if "alpine" in low or "openwrt" in low:
        return {
            "distro": "alpine" if "alpine" in low else "openwrt",
            "release": "",
            "codename": "",
            "pkg": "",
            "upstream_version": "",
            "pkg_version": "",
            "osv_ecosystem": "",
            "is_backported": False,
            "libc": "musl",
        }

    if "freebsd" in low:
        return {
            "distro": "freebsd",
            "release": "",
            "codename": "",
            "pkg": "",
            "upstream_version": "",
            "pkg_version": "",
            "osv_ecosystem": "",
            "is_backported": False,
            "libc": "bsd",
        }

    return None


def _dpkg_char_order(ch):
    if ch == "~":
        return -1
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _dpkg_cmp_part(a, b):
    """Compare Debian upstream or revision strings per deb-version(7)."""
    i, j = 0, 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        # Compare non-digit prefix
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ca = _dpkg_char_order(a[i]) if (i < la and not a[i].isdigit()) else 0
            cb = _dpkg_char_order(b[j]) if (j < lb and not b[j].isdigit()) else 0
            if ca != cb:
                return -1 if ca < cb else 1
            if i < la and not a[i].isdigit():
                i += 1
            if j < lb and not b[j].isdigit():
                j += 1
        # Compare integer segment
        sa = i
        while i < la and a[i].isdigit():
            i += 1
        sb = j
        while j < lb and b[j].isdigit():
            j += 1
        na = int(a[sa:i]) if i > sa else 0
        nb = int(b[sb:j]) if j > sb else 0
        if na != nb:
            return -1 if na < nb else 1
    return 0


def dpkg_version_compare(v1, v2):
    """Compare two Debian/Ubuntu package versions (`[epoch:]upstream[-revision]`). Returns -1, 0, or 1."""
    def _split(v):
        v = str(v or "").strip()
        epoch = 0
        if ":" in v:
            ep_s, rest = v.split(":", 1)
            if ep_s.isdigit():
                epoch = int(ep_s)
                v = rest
        if "-" in v:
            up, rev = v.rsplit("-", 1)
        else:
            up, rev = v, ""
        return epoch, up, rev

    e1, u1, r1 = _split(v1)
    e2, u2, r2 = _split(v2)
    if e1 != e2:
        return -1 if e1 < e2 else 1
    c = _dpkg_cmp_part(u1, u2)
    if c != 0:
        return c
    return _dpkg_cmp_part(r1, r2)


def is_bogus_service_cpe(service_info, cpe23):
    """
    Catch known Nmap service-to-runtime CPE misattributions:
      - `http aiohttp 3.14.5` -> Nmap emits `cpe:2.3:a:python:python:3.14` (aiohttp version != Python version!)
      - `uvicorn` / `gunicorn` / `werkzeug` / `tornado` version misattributed as Python version
    """
    low_svc = (service_info or "").lower()
    low_cpe = (cpe23 or "").lower()
    if ":python:python:" in low_cpe:
        if any(lib in low_svc for lib in ("aiohttp", "uvicorn", "gunicorn", "werkzeug", "tornado", "twisted")) and "python/" not in low_svc and "python " not in low_svc:
            return True
    return False


def cve_applicable_to_host(cve_id, description, host_ctx):
    """
    Cross-check CVE description prerequisites against known host OS/distro/libc context.
    Returns `(is_applicable: bool, reason: str)`.
    """
    desc = (description or "").lower()
    if not desc or not host_ctx:
        return True, ""

    libc = (host_ctx.get("libc") or "").lower()
    os_family = (host_ctx.get("os_family") or "").lower()

    # 1. musl libc / Alpine-only CVEs (e.g. CVE-2026-123158 "sshole")
    is_musl_only = (
        "musl libc" in desc
        or "musl c library" in desc
        or ("alpine linux" in desc and "musl" in desc)
    )
    if is_musl_only and libc in ("glibc", "bsd", "windows", "darwin"):
        return False, f"CVE requires musl libc; host is confirmed {libc}"

    # 2. Strictly Windows-only CVEs on confirmed Linux/BSD/macOS hosts
    if any(p in desc for p in ("only affects windows", "on microsoft windows", "windows only", "only on windows")):
        if os_family in ("linux", "freebsd", "bsd", "macos"):
            return False, f"CVE is Windows-only; host is confirmed {os_family}"

    # 3. Strictly macOS/iOS-only CVEs on confirmed Linux/Windows hosts
    if any(p in desc for p in ("only affects macos", "on macos only", "only on macos")):
        if os_family in ("linux", "windows", "freebsd"):
            return False, f"CVE is macOS-only; host is confirmed {os_family}"

    # 4. Strictly FreeBSD/OpenBSD-only CVEs on confirmed Debian/Ubuntu/Windows hosts
    if any(p in desc for p in ("only affects freebsd", "only on freebsd", "only affects openbsd", "only on openbsd")):
        if os_family in ("linux", "windows"):
            return False, f"CVE is BSD-only; host is confirmed {os_family}"

    return True, ""


def extract_attack_vector(cvss_vector_str):
    """Extract normalized attack vector ('NETWORK', 'ADJACENT', 'LOCAL', 'PHYSICAL', or '') from CVSS v2/v3/v4 vector."""
    vec = (cvss_vector_str or "").upper()
    if not vec:
        return ""
    if "AV:N" in vec:
        return "NETWORK"
    if "AV:A" in vec:
        return "ADJACENT"
    if "AV:L" in vec:
        return "LOCAL"
    if "AV:P" in vec:
        return "PHYSICAL"
    return ""
