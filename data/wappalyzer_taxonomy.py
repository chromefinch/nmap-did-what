#!/usr/bin/env python3
"""
wappalyzer_taxonomy.py — Offline-capable Open-Source Wappalyzer Taxonomy Loader
(`enthec/webappanalyzer` — `src/categories.json` + `src/technologies/{_,a..z}.json`).

Maps ~4,000+ web & server technologies onto ~100 standardized Wappalyzer categories
(Monitoring, Reverse Proxies, CMS, Databases, DevOps, IoT, Security, Media, etc.)
and official CPE strings—so Nuclei `tech-detect`, WhatWeb, and service detections
automatically inherit consistent categories without hand-maintaining regex rules forever.

Features:
  - Pure Python 3 stdlib (zero external dependencies)
  - Caches a single compact JSON catalog at `<cache_dir>/wappalyzer_catalog.json` (30-day TTL)
  - Supports `--offline` and `--local-wappalyzer-dir` (for air-gapped networks)
  - Ships a curated built-in fallback map so lookups always succeed even before the first sync
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import re
import string
import time
import urllib.request
from pathlib import Path

WAPPALYZER_RAW_BASE = "https://raw.githubusercontent.com/enthec/webappanalyzer/main/src"
USER_AGENT = "nmap-did-what-wappalyzer-taxonomy/1.0 (open-source asset inventory)"
DEFAULT_CACHE_TTL_DAYS = 30

# Map official Wappalyzer category names -> concise nmap-did-what App Categories & Device Roles
WAPPALYZER_CAT_TO_ROLE = {
    # Infrastructure / Network / Proxy / Security
    "Reverse proxies": ("Reverse Proxy / Networking", "Firewall / Router / Proxy", 22),
    "Load balancers": ("Reverse Proxy / Networking", "Firewall / Router / Proxy", 22),
    "Network devices": ("Networking / Infrastructure", "Firewall / Router / Proxy", 20),
    "Network storage": ("NAS / Storage", "NAS / Storage", 32),
    "Remote access": ("Remote Access / Mgmt", "Out-of-Band BMC / IPMI", 24),
    "Security": ("Security / SIEM", "SIEM / Monitoring", 26),
    "Authentication": ("Identity / Auth", "Identity / Directory", 28),
    "DNS": ("DNS / Core Infra", "DNS / Ad-Blocker", 28),
    # Observability / DevOps / Databases
    "Analytics": ("Monitoring / Analytics", "SIEM / Monitoring", 26),
    "Performance": ("Monitoring / Analytics", "SIEM / Monitoring", 26),
    "RUM": ("Monitoring / Analytics", "SIEM / Monitoring", 26),
    "DevOps": ("DevOps / CI-CD", "DevOps / Container Platform", 40),
    "CI": ("DevOps / CI-CD", "DevOps / Container Platform", 40),
    "Containers": ("Containers / PaaS", "DevOps / Container Platform", 40),
    "PaaS": ("Containers / PaaS", "DevOps / Container Platform", 40),
    "Issue trackers": ("DevOps / Collaboration", "DevOps / Container Platform", 42),
    "Development": ("DevOps / Development", "DevOps / Container Platform", 45),
    "Databases": ("Databases", "Database Server", 38),
    "Database managers": ("Database Management", "Database Server", 38),
    "Search engines": ("Search / Indexing", "SIEM / Monitoring", 35),
    "Message queues": ("Messaging / Queues", "Application Server", 46),
    # Apps / Collaboration / Media / CMS
    "Documentation": ("Docs / Knowledge Base", "File Sync / Collaboration", 50),
    "Wikis": ("Docs / Knowledge Base", "File Sync / Collaboration", 50),
    "Document management": ("File Sync / Collaboration", "File Sync / Collaboration", 50),
    "Photo galleries": ("Media / Photos", "Media / App Server", 55),
    "Video players": ("Media / Streaming", "Media / App Server", 55),
    "Media servers": ("Media / Streaming", "Media / App Server", 55),
    "CMS": ("CMS / Web App", "Web / CMS Application", 68),
    "Blogs": ("CMS / Web App", "Web / CMS Application", 68),
    "Ecommerce": ("Ecommerce / Web App", "Web / CMS Application", 68),
    "Message boards": ("Collaboration / Forum", "Web / CMS Application", 66),
    "Webmail": ("Mail / Collaboration", "Mail / Collaboration Server", 48),
    "CRM": ("Business App / CRM", "Web / Application Server", 64),
    "ERP": ("Business App / ERP", "Web / Application Server", 64),
    "LMS": ("Business App / LMS", "Web / Application Server", 64),
    "Control panels": ("Admin / Control Panel", "Admin Panel / Web App", 35),
    "Hosting panels": ("Admin / Control Panel", "Admin Panel / Web App", 35),
    # Web runtimes (recorded as lower-priority stack components, never primary appliance role)
    "Web servers": ("Web Server", "Web / Application Server", 85),
    "Web frameworks": ("Web Framework", "Web / Application Server", 88),
    "Programming languages": ("Runtime / Language", "Web / Application Server", 90),
    "Operating systems": ("Operating System", "Linux / Unix Server", 92),
    "JavaScript frameworks": ("Frontend Framework", "Web / Application Server", 95),
    "JavaScript libraries": ("Frontend Library", "Web / Application Server", 98),
    "UI frameworks": ("Frontend Library", "Web / Application Server", 98),
    "Font scripts": ("Frontend Library", "Web / Application Server", 99),
}

# Categories that are pure frontend/cosmetic noise and shouldn't clutter `asset_apps`
IGNORED_WAPPALYZER_CATS = {
    "Font scripts",
    "JavaScript libraries",
    "UI frameworks",
    "Tag managers",
    "Advertising",
    "Cookie compliance",
    "A/B Testing",
    "SEO",
    "Accessibility",
    "Miscellaneous",
}

# Built-in compact fallback catalog (used seamlessly when offline before first sync)
BUILTIN_FALLBACK_TECHS = {
    "grafana": {"name": "Grafana", "categories": ["Analytics", "Performance"], "cpe": "cpe:2.3:a:grafana:grafana"},
    "prometheus": {"name": "Prometheus", "categories": ["Analytics", "DevOps"], "cpe": "cpe:2.3:a:prometheus:prometheus"},
    "zabbix": {"name": "Zabbix", "categories": ["Analytics", "Performance"], "cpe": "cpe:2.3:a:zabbix:zabbix"},
    "kibana": {"name": "Kibana", "categories": ["Analytics", "Search engines"], "cpe": "cpe:2.3:a:elastic:kibana"},
    "elasticsearch": {"name": "Elasticsearch", "categories": ["Search engines", "Databases"], "cpe": "cpe:2.3:a:elastic:elasticsearch"},
    "opensearch": {"name": "OpenSearch", "categories": ["Search engines", "Analytics"], "cpe": "cpe:2.3:a:opensearch:opensearch"},
    "splunk": {"name": "Splunk", "categories": ["Security", "Analytics"], "cpe": "cpe:2.3:a:splunk:splunk"},
    "wazuh": {"name": "Wazuh", "categories": ["Security"], "cpe": "cpe:2.3:a:wazuh:wazuh"},
    "influxdb": {"name": "InfluxDB", "categories": ["Databases", "Analytics"], "cpe": "cpe:2.3:a:influxdata:influxdb"},
    "traefik": {"name": "Traefik", "categories": ["Reverse proxies", "Load balancers"], "cpe": "cpe:2.3:a:traefik:traefik"},
    "haproxy": {"name": "HAProxy", "categories": ["Reverse proxies", "Load balancers"], "cpe": "cpe:2.3:a:haproxy:haproxy"},
    "caddy": {"name": "Caddy", "categories": ["Web servers", "Reverse proxies"], "cpe": "cpe:2.3:a:caddyserver:caddy"},
    "nginx": {"name": "Nginx", "categories": ["Web servers", "Reverse proxies"], "cpe": "cpe:2.3:a:f5:nginx"},
    "apache": {"name": "Apache HTTP Server", "categories": ["Web servers"], "cpe": "cpe:2.3:a:apache:http_server"},
    "apache http server": {"name": "Apache HTTP Server", "categories": ["Web servers"], "cpe": "cpe:2.3:a:apache:http_server"},
    "lighttpd": {"name": "lighttpd", "categories": ["Web servers"], "cpe": "cpe:2.3:a:lighttpd:lighttpd"},
    "iis": {"name": "Microsoft IIS", "categories": ["Web servers"], "cpe": "cpe:2.3:a:microsoft:internet_information_services"},
    "tomcat": {"name": "Apache Tomcat", "categories": ["Web servers"], "cpe": "cpe:2.3:a:apache:tomcat"},
    "nextcloud": {"name": "Nextcloud", "categories": ["Document management"], "cpe": "cpe:2.3:a:nextcloud:nextcloud"},
    "owncloud": {"name": "ownCloud", "categories": ["Document management"], "cpe": "cpe:2.3:a:owncloud:owncloud"},
    "gitlab": {"name": "GitLab", "categories": ["DevOps", "Issue trackers"], "cpe": "cpe:2.3:a:gitlab:gitlab"},
    "gitea": {"name": "Gitea", "categories": ["DevOps", "Development"], "cpe": "cpe:2.3:a:gitea:gitea"},
    "jenkins": {"name": "Jenkins", "categories": ["CI", "DevOps"], "cpe": "cpe:2.3:a:jenkins:jenkins"},
    "portainer": {"name": "Portainer", "categories": ["Containers", "DevOps"], "cpe": "cpe:2.3:a:portainer:portainer"},
    "rancher": {"name": "Rancher", "categories": ["Containers", "DevOps"], "cpe": "cpe:2.3:a:rancher:rancher"},
    "harbor": {"name": "Harbor", "categories": ["Containers", "DevOps"], "cpe": "cpe:2.3:a:linuxfoundation:harbor"},
    "sonarqube": {"name": "SonarQube", "categories": ["DevOps", "Development"], "cpe": "cpe:2.3:a:sonarsource:sonarqube"},
    "wordpress": {"name": "WordPress", "categories": ["CMS", "Blogs"], "cpe": "cpe:2.3:a:wordpress:wordpress"},
    "drupal": {"name": "Drupal", "categories": ["CMS"], "cpe": "cpe:2.3:a:drupal:drupal"},
    "joomla": {"name": "Joomla", "categories": ["CMS"], "cpe": "cpe:2.3:a:joomla:joomla"},
    "mediawiki": {"name": "MediaWiki", "categories": ["Wikis"], "cpe": "cpe:2.3:a:mediawiki:mediawiki"},
    "bookstack": {"name": "BookStack", "categories": ["Wikis", "Documentation"], "cpe": ""},
    "confluence": {"name": "Atlassian Confluence", "categories": ["Wikis", "Documentation"], "cpe": "cpe:2.3:a:atlassian:confluence"},
    "jira": {"name": "Atlassian Jira", "categories": ["Issue trackers"], "cpe": "cpe:2.3:a:atlassian:jira"},
    "phpmyadmin": {"name": "phpMyAdmin", "categories": ["Database managers"], "cpe": "cpe:2.3:a:phpmyadmin:phpmyadmin"},
    "adminer": {"name": "Adminer", "categories": ["Database managers"], "cpe": "cpe:2.3:a:adminer:adminer"},
    "roundcube": {"name": "Roundcube", "categories": ["Webmail"], "cpe": "cpe:2.3:a:roundcube:webmail"},
    "plex": {"name": "Plex Media Server", "categories": ["Media servers"], "cpe": "cpe:2.3:a:plex:plex_media_server"},
    "jellyfin": {"name": "Jellyfin", "categories": ["Media servers"], "cpe": "cpe:2.3:a:jellyfin:jellyfin"},
    "emby": {"name": "Emby", "categories": ["Media servers"], "cpe": "cpe:2.3:a:emby:emby_server"},
    "pi-hole": {"name": "Pi-hole", "categories": ["DNS", "Security"], "cpe": "cpe:2.3:a:pi-hole:pi-hole"},
    "pihole": {"name": "Pi-hole", "categories": ["DNS", "Security"], "cpe": "cpe:2.3:a:pi-hole:pi-hole"},
    "home assistant": {"name": "Home Assistant", "categories": ["Control panels"], "cpe": "cpe:2.3:a:home-assistant:home-assistant"},
    "synology": {"name": "Synology DSM", "categories": ["Network storage"], "cpe": "cpe:2.3:o:synology:diskstation_manager"},
    "truenas": {"name": "TrueNAS", "categories": ["Network storage"], "cpe": "cpe:2.3:o:ixsystems:truenas"},
    "opnsense": {"name": "OPNsense", "categories": ["Network devices", "Security"], "cpe": "cpe:2.3:o:opnsense:opnsense"},
    "pfsense": {"name": "pfSense", "categories": ["Network devices", "Security"], "cpe": "cpe:2.3:o:netgate:pfsense"},
    "proxmox": {"name": "Proxmox VE", "categories": ["Control panels", "PaaS"], "cpe": "cpe:2.3:a:proxmox:proxmox_virtual_environment"},
    "vmware": {"name": "VMware", "categories": ["Control panels", "PaaS"], "cpe": ""},
    "webmin": {"name": "Webmin", "categories": ["Hosting panels", "Control panels"], "cpe": "cpe:2.3:a:webmin:webmin"},
    "cockpit": {"name": "Cockpit", "categories": ["Control panels"], "cpe": "cpe:2.3:a:cockpit-project:cockpit"},
    "laravel": {"name": "Laravel", "categories": ["Web frameworks"], "cpe": "cpe:2.3:a:laravel:laravel"},
    "django": {"name": "Django", "categories": ["Web frameworks"], "cpe": "cpe:2.3:a:djangoproject:django"},
    "express": {"name": "Express", "categories": ["Web frameworks"], "cpe": "cpe:2.3:a:expressjs:express"},
    "next.js": {"name": "Next.js", "categories": ["Web frameworks"], "cpe": "cpe:2.3:a:vercel:next.js"},
    "uvicorn": {"name": "Uvicorn", "categories": ["Web servers"], "cpe": ""},
    "php": {"name": "PHP", "categories": ["Programming languages"], "cpe": "cpe:2.3:a:php:php"},
    "python": {"name": "Python", "categories": ["Programming languages"], "cpe": "cpe:2.3:a:python:python"},
    "node.js": {"name": "Node.js", "categories": ["Programming languages"], "cpe": "cpe:2.3:a:nodejs:node.js"},
}


def _norm_key(name):
    return re.sub(r"[^a-z0-9.+#-]+", " ", (name or "").strip().lower()).strip()


def _fetch_json(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def build_catalog_from_local_dir(src_dir):
    """Build compact catalog dict from a local checkout of `enthec/webappanalyzer/src/`."""
    root = Path(src_dir)
    cat_file = root / "categories.json"
    if not cat_file.is_file() and (root / "src" / "categories.json").is_file():
        root = root / "src"
        cat_file = root / "categories.json"
    if not cat_file.is_file():
        raise FileNotFoundError(f"categories.json not found under {src_dir}")

    raw_cats = json.loads(cat_file.read_text(encoding="utf-8"))
    cat_id_to_name = {str(cid): str(meta.get("name") or "") for cid, meta in raw_cats.items()}

    techs = {}
    tech_dir = root / "technologies"
    if tech_dir.is_dir():
        for jf in sorted(tech_dir.glob("*.json")):
            data = json.loads(jf.read_text(encoding="utf-8"))
            for tname, meta in data.items():
                if not isinstance(meta, dict):
                    continue
                cats = [cat_id_to_name[str(c)] for c in (meta.get("cats") or []) if str(c) in cat_id_to_name]
                entry = {
                    "name": tname,
                    "categories": cats,
                    "cpe": str(meta.get("cpe") or ""),
                }
                techs[_norm_key(tname)] = entry
                # Also index hyphen/compact alias for Nuclei `tech-detect` matchers (e.g. "next-js" / "nextjs")
                slug = re.sub(r"[^a-z0-9]+", "-", tname.lower()).strip("-")
                if slug and slug not in techs:
                    techs[slug] = entry
    return {
        "fetched_at": int(time.time()),
        "source": f"local:{root}",
        "categories": cat_id_to_name,
        "technologies": techs,
    }


def sync_wappalyzer_catalog(cache_path, local_dir=None, offline=False, refresh=False, cache_ttl_days=DEFAULT_CACHE_TTL_DAYS):
    """Ensure `<cache_path>` has a fresh compact Wappalyzer taxonomy catalog and return it."""
    cache_path = Path(cache_path)

    if local_dir:
        catalog = build_catalog_from_local_dir(local_dir)
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(catalog), encoding="utf-8")
        print(f"[+] Built Wappalyzer taxonomy cache from {local_dir} ({len(catalog['technologies'])} tech keys).")
        return catalog

    if cache_path.is_file() and not refresh:
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            age_days = (time.time() - float(cached.get("fetched_at") or 0)) / 86400.0
            if offline or age_days <= cache_ttl_days:
                return cached
        except Exception:
            pass

    if offline:
        return {"fetched_at": 0, "source": "builtin-fallback", "categories": {}, "technologies": dict(BUILTIN_FALLBACK_TECHS)}

    try:
        print("[*] Syncing open-source Wappalyzer taxonomy (enthec/webappanalyzer)...")
        raw_cats = _fetch_json(f"{WAPPALYZER_RAW_BASE}/categories.json")
        cat_id_to_name = {str(cid): str(meta.get("name") or "") for cid, meta in raw_cats.items()}
        shards = ["_"] + list(string.ascii_lowercase)
        techs = {}

        def _fetch_shard(ch):
            return _fetch_json(f"{WAPPALYZER_RAW_BASE}/technologies/{ch}.json")

        with ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_fetch_shard, ch) for ch in shards]
            for fut in as_completed(futs):
                data = fut.result()
                for tname, meta in data.items():
                    if not isinstance(meta, dict):
                        continue
                    cats = [cat_id_to_name[str(c)] for c in (meta.get("cats") or []) if str(c) in cat_id_to_name]
                    entry = {
                        "name": tname,
                        "categories": cats,
                        "cpe": str(meta.get("cpe") or ""),
                    }
                    techs[_norm_key(tname)] = entry
                    slug = re.sub(r"[^a-z0-9]+", "-", tname.lower()).strip("-")
                    if slug and slug not in techs:
                        techs[slug] = entry

        catalog = {
            "fetched_at": int(time.time()),
            "source": "enthec/webappanalyzer",
            "categories": cat_id_to_name,
            "technologies": techs,
        }
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = cache_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(catalog), encoding="utf-8")
        tmp_path.replace(cache_path)
        print(f"[+] Cached open-source Wappalyzer taxonomy ({len(techs)} tech keys across {len(cat_id_to_name)} categories).")
        return catalog
    except Exception as exc:
        print(f"[!] Wappalyzer online sync failed ({exc}); using cached/built-in taxonomy.")
        if cache_path.is_file():
            try:
                return json.loads(cache_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"fetched_at": 0, "source": "builtin-fallback", "categories": {}, "technologies": dict(BUILTIN_FALLBACK_TECHS)}


class WappalyzerTaxonomy:
    """Fast in-memory lookup wrapper over the cached `enthec/webappanalyzer` catalog + built-in fallback."""

    def __init__(self, catalog=None):
        merged = dict(BUILTIN_FALLBACK_TECHS)
        if catalog and isinstance(catalog.get("technologies"), dict):
            merged.update(catalog["technologies"])
        self._techs = merged
        self.source = (catalog or {}).get("source", "builtin-fallback")

    def lookup(self, raw_name):
        """
        Look up a Nuclei `tech-detect` matcher or WhatWeb technology name.
        Returns None if unknown or purely cosmetic frontend noise; otherwise returns:
          {"name", "app_category", "device_role", "role_priority", "wappalyzer_categories", "cpe", "is_runtime_only"}
        """
        key = _norm_key(raw_name)
        if not key:
            return None
        entry = self._techs.get(key)
        if not entry:
            slug = re.sub(r"[^a-z0-9]+", "-", key).strip("-")
            entry = self._techs.get(slug)
        if not entry:
            # Strip trailing punctuation/version fragments e.g. "nginx/1.24" -> "nginx"
            base = re.split(r"[/\s]", key, maxsplit=1)[0]
            entry = self._techs.get(base)
        if not entry:
            return None

        cats = [c for c in (entry.get("categories") or []) if c]
        if cats and all(c in IGNORED_WAPPALYZER_CATS for c in cats):
            return None

        best_app_cat = cats[0] if cats else "Web Application"
        best_role = "Web / Application Server"
        best_prio = 75
        for c in cats:
            if c in WAPPALYZER_CAT_TO_ROLE:
                mapped_cat, mapped_role, mapped_prio = WAPPALYZER_CAT_TO_ROLE[c]
                if mapped_prio < best_prio:
                    best_app_cat = mapped_cat
                    best_role = mapped_role
                    best_prio = mapped_prio

        return {
            "name": entry.get("name") or raw_name,
            "app_category": best_app_cat,
            "device_role": best_role,
            "role_priority": best_prio,
            "wappalyzer_categories": cats,
            "cpe": entry.get("cpe") or "",
            "is_runtime_only": best_prio >= 85,
        }


def load_taxonomy(cache_dir=None, local_dir=None, offline=True, refresh=False):
    """Load WappalyzerTaxonomy (defaults to offline/cached so imports never block on network)."""
    cdir = Path(cache_dir) if cache_dir else (Path(__file__).resolve().parent / "cve_cache")
    catalog = sync_wappalyzer_catalog(
        cdir / "wappalyzer_catalog.json",
        local_dir=local_dir,
        offline=offline,
        refresh=refresh,
    )
    return WappalyzerTaxonomy(catalog)


def main():
    parser = argparse.ArgumentParser(
        description="Sync and inspect the open-source Wappalyzer taxonomy (enthec/webappanalyzer).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--cache-dir", default=str(Path(__file__).resolve().parent / "cve_cache"),
                        help="Directory where wappalyzer_catalog.json is stored.")
    parser.add_argument("--local-wappalyzer-dir", default=None,
                        help="Build cache from a local enthec/webappanalyzer checkout (air-gapped mode).")
    parser.add_argument("--offline", action="store_true", help="Do not make outbound HTTP requests.")
    parser.add_argument("--refresh", action="store_true", help="Force re-download from GitHub.")
    parser.add_argument("--lookup", default=None, help="Test lookup for a technology name (e.g. 'grafana').")
    args = parser.parse_args()

    tax = load_taxonomy(
        cache_dir=args.cache_dir,
        local_dir=args.local_wappalyzer_dir,
        offline=args.offline,
        refresh=args.refresh,
    )
    print(f"[*] Taxonomy source: {tax.source} ({len(tax._techs)} indexed tech keys)")
    if args.lookup:
        print(json.dumps(tax.lookup(args.lookup), indent=2))


if __name__ == "__main__":
    main()
