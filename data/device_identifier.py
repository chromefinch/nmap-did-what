#!/usr/bin/env python3
"""
device_identifier.py — Nuclei + Wappalyzer Taxonomy + Fingerprintx Device & App Catalog Engine.

Heavily augments asset identification and populates a normalized `asset_apps` catalog:
  1. Nuclei ground-truth detections (panels, appliances, favicons, FingerPrintHub,
     and `tech-detect` categorized via the open-source `enthec/webappanalyzer` taxonomy)
  2. Praetorian `fingerprintx` non-web/headless protocol detections (IPMI, Modbus/BACnet,
     MQTT, PostgreSQL/MySQL/Redis/MongoDB, SMB/RDP/LDAP, RTSP, SNMP, gRPC, SSH)
  3. Nmap HTTP titles / service banners & WhatWeb stacks (also enriched via Wappalyzer taxonomy)
  4. MAC OUI / open port / OS heuristics fallback

Populates:
  - `assets`: `device_role`, `detected_apps`, `identity_confidence`, `identity_source`
  - `asset_apps`: normalized `(ip, port, app_name, app_category, version, confidence, source, url)`

Pure Python 3 stdlib — zero external dependencies, 100% offline-capable.
"""

import argparse
import json
import re
import sqlite3
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from wappalyzer_taxonomy import WappalyzerTaxonomy, load_taxonomy  # noqa: E402

_VER_RE = re.compile(r"\b(?:v)?(\d+\.\d+(?:\.\d+){0,2})\b")

# Generic / noise Nuclei templates that should NOT pollute `detected_apps` or `device_role`
NOISE_TEMPLATES = {
    "http-missing-security-headers",
    "waf-detect",
    "weak-csp-detect",
    "xss-deprecated-header",
    "missing-sri",
    "mixed-passive-content",
    "cookies-without-secure",
    "cookies-without-httponly",
    "missing-cookie-samesite-strict",
    "browserconfig-xml",
    "cors-misconfig",
    "s3-detect",
    "readme-md",
    "swagger-api",
    "redoc-api-docs",
    "ssh-sha1-hmac-algo",
    "ssh-cbc-mode-ciphers",
    "wordpress-plugin-detect",     # matches JS/CSS names like 'canvas'/'heatmap' on non-WP apps
    "go-pprof-debug",
    "prometheus-metrics",          # generic /metrics path matched by many exporters/apps
    "kubernetes-metrics",          # false-triggers on Grafana /metrics
    "postgres-exporter-metrics",   # false-triggers on Grafana /metrics
    "laravel-debug-enabled",       # framework debug flag, not standalone appliance
    "php-detect",
    "nginx-version",
    "apache-detect",
    "robots-txt-endpoint",
    "options-method",
    "http-trace",
}

# Generic frontend/runtime matchers that shouldn't crowd `detected_apps`
GENERIC_TECH_MATCHERS = {
    "bootstrap", "font-awesome", "fontawesome", "animate.css", "jquery", "jquery-ui",
    "jquery-migrate", "modernizr", "lodash", "moment.js", "tailwind", "tailwindcss",
    "html5", "css", "javascript", "google-fonts", "google-analytics", "webpack", "vite",
    "nginx", "apache", "lighttpd", "iis", "caddy", "php", "python", "uvicorn", "gunicorn",
    "express", "next.js", "nextjs", "react", "vue", "vue.js", "angular", "svelte",
    "openssl", "httpserver", "cookies", "redirectlocation", "title", "x-powered-by",
    "strict-transport-security", "x-frame-options", "x-ua-compatible", "ip", "country",
    "metagenerator", "script", "frame", "passwordfield", "email", "uncommonheaders",
    "cloudflare", "hsts", "content-security-policy",
}

# Curated high-precision rules:
# (priority_rank, device_role, app_category, canonical_app, regex_pattern)
CURATED_RULES = [
    # --- Priority 10: Out-of-Band Management / BMC ---
    (10, "Out-of-Band BMC / IPMI", "Out-of-Band Management", "HP iLO", r"\b(?:hp[-_ ]?ilo|ilo[2345]?[-_ ]?panel|integrated lights[- ]out)\b"),
    (10, "Out-of-Band BMC / IPMI", "Out-of-Band Management", "Dell iDRAC", r"\b(?:idrac|dell[-_ ]?idrac)\b"),
    (10, "Out-of-Band BMC / IPMI", "Out-of-Band Management", "Supermicro IPMI", r"\b(?:supermicro|ipmi[-_ ]?(?:panel|detect)|aten[-_ ]?ipmi)\b"),
    (10, "Out-of-Band BMC / IPMI", "Out-of-Band Management", "Lenovo XClarity", r"\b(?:xclarity|lenovo[-_ ]?imm)\b"),
    (10, "Out-of-Band BMC / IPMI", "Out-of-Band Management", "PiKVM", r"\b(?:pikvm|tinypilot|jetkvm)\b"),
    (10, "Out-of-Band BMC / IPMI", "Out-of-Band Management", "Redfish / BMC", r"\b(?:redfish|openbmc|bmc[-_ ]?panel)\b"),

    # --- Priority 15: Hypervisor / Virtualization ---
    (15, "Hypervisor / Virtualization", "Virtualization", "Proxmox VE", r"\b(?:proxmox[-_ ]?(?:ve|panel|virtual|login)|pve[-_ ]?api)\b"),
    (15, "Hypervisor / Virtualization", "Virtualization", "VMware ESXi / vSphere", r"\b(?:vmware[-_ ]?(?:esxi|vsphere|vcenter)|esxi[-_ ]?panel|vsphere)\b"),
    (15, "Hypervisor / Virtualization", "Virtualization", "XCP-ng / Xen Orchestra", r"\b(?:xcp[-_ ]?ng|xen[-_ ]?orchestra|xenserver)\b"),
    (15, "Hypervisor / Virtualization", "Virtualization", "Nutanix Prism", r"\b(?:nutanix|prism[-_ ]?element|prism[-_ ]?central)\b"),
    (15, "Hypervisor / Virtualization", "Backup / Storage", "Proxmox Backup Server", r"\bproxmox[-_ ]?backup\b"),

    # --- Priority 20: Firewall / Router / Network / Reverse Proxy ---
    (20, "Firewall / Router / Proxy", "Firewall / Routing", "OPNsense", r"\bopnsense\b"),
    (20, "Firewall / Router / Proxy", "Firewall / Routing", "pfSense", r"\bpfsense\b"),
    (20, "Firewall / Router / Proxy", "Firewall / Routing", "FortiGate / FortiOS", r"\b(?:fortigate|fortios|fortinet|fortimanager|fortianalyzer)\b"),
    (20, "Firewall / Router / Proxy", "Firewall / Routing", "Palo Alto PAN-OS", r"\b(?:palo[-_ ]?alto|pan[-_ ]?os|globalprotect)\b"),
    (20, "Firewall / Router / Proxy", "Firewall / Routing", "Cisco Network / ASA", r"\b(?:cisco[-_ ]?(?:asa|ios|nx[-_ ]?os|meraki|anyconnect|firepower|ise))\b"),
    (20, "Firewall / Router / Proxy", "Networking / Wireless", "Ubiquiti UniFi", r"\b(?:unifi[-_ ]?(?:network|controller|os|panel)|ubiquiti[-_ ]?edgeos|edgemax)\b"),
    (20, "Firewall / Router / Proxy", "Firewall / Routing", "MikroTik RouterOS", r"\b(?:mikrotik|routeros)\b"),
    (20, "Firewall / Router / Proxy", "Firewall / Routing", "Sophos Firewall", r"\b(?:sophos[-_ ]?(?:xg|utm|firewall))\b"),
    (20, "Firewall / Router / Proxy", "Firewall / Routing", "SonicWall", r"\bsonicwall\b"),
    (20, "Firewall / Router / Proxy", "Firewall / Routing", "OpenWrt / RaspAP", r"\b(?:openwrt|luci[-_ ]?panel|raspap)\b"),
    (20, "Firewall / Router / Proxy", "Reverse Proxy / Networking", "Traefik Proxy", r"\btraefik\b"),
    (20, "Firewall / Router / Proxy", "Reverse Proxy / Networking", "Nginx Proxy Manager", r"\bnginx[-_ ]?proxy[-_ ]?manager\b"),
    (20, "Firewall / Router / Proxy", "VPN / Remote Access", "WireGuard UI", r"\b(?:wg[-_ ]?easy|wireguard[-_ ]?(?:ui|panel))\b"),

    # --- Priority 25: SIEM / Security / Monitoring ---
    (25, "SIEM / Monitoring", "Security / SIEM", "Wazuh", r"\bwazuh\b"),
    (25, "SIEM / Monitoring", "Search / SIEM", "OpenSearch Dashboard", r"\bopensearch\b"),
    (25, "SIEM / Monitoring", "Search / SIEM", "Elasticsearch / Kibana", r"\b(?:kibana|elasticsearch)\b"),
    (25, "SIEM / Monitoring", "Security / SIEM", "Splunk", r"\bsplunk\b"),
    (25, "SIEM / Monitoring", "Security / SIEM", "Graylog", r"\bgraylog\b"),
    (25, "SIEM / Monitoring", "Monitoring / Analytics", "Grafana", r"\bgrafana\b"),
    (25, "SIEM / Monitoring", "Databases / Metrics", "InfluxDB", r"\b(?:influxdb|influxdata)\b"),
    (25, "SIEM / Monitoring", "Monitoring / Analytics", "Zabbix", r"\bzabbix\b"),
    (25, "SIEM / Monitoring", "Monitoring / Analytics", "Netdata", r"\bnetdata\b"),
    (25, "SIEM / Monitoring", "Monitoring / Analytics", "Scrutiny", r"\bscrutiny\b"),
    (25, "SIEM / Monitoring", "Monitoring / Analytics", "Uptime Kuma", r"\buptime[-_ ]?kuma\b"),
    (25, "SIEM / Monitoring", "Monitoring / Analytics", "Checkmk / Nagios", r"\b(?:checkmk|check_mk|nagios|icinga|librenms|prtg)\b"),
    (25, "SIEM / Monitoring", "Security / SIEM", "Security Onion", r"\bsecurity[-_ ]?onion\b"),

    # --- Priority 28: DNS / Ad-Blocker ---
    (28, "DNS / Ad-Blocker", "DNS / Core Infra", "Pi-hole", r"\bpi[-_ ]?hole\b"),
    (28, "DNS / Ad-Blocker", "DNS / Core Infra", "AdGuard Home", r"\badguard[-_ ]?home\b"),
    (28, "DNS / Ad-Blocker", "DNS / Core Infra", "Technitium DNS", r"\btechnitium\b"),

    # --- Priority 30: NVR / IP Camera ---
    (30, "NVR / IP Camera", "Surveillance / NVR", "Frigate NVR", r"\bfrigate\b"),
    (30, "NVR / IP Camera", "Surveillance / NVR", "UniFi Protect", r"\bunifi[-_ ]?protect\b"),
    (30, "NVR / IP Camera", "Surveillance / NVR", "Blue Iris NVR", r"\bblue[-_ ]?iris\b"),
    (30, "NVR / IP Camera", "Surveillance / NVR", "ZoneMinder / Shinobi", r"\b(?:zoneminder|shinobi)\b"),
    (30, "NVR / IP Camera", "Surveillance / NVR", "Hikvision Camera/NVR", r"\bhikvision\b"),
    (30, "NVR / IP Camera", "Surveillance / NVR", "Dahua Camera/NVR", r"\bdahua\b"),
    (30, "NVR / IP Camera", "Surveillance / NVR", "Axis IP Camera", r"\baxis[-_ ]?(?:camera|network|vapix)\b"),
    (30, "NVR / IP Camera", "Surveillance / NVR", "Reolink / Amcrest Camera", r"\b(?:reolink|amcrest)\b"),

    # --- Priority 32: NAS / Storage ---
    (32, "NAS / Storage", "NAS / Storage", "TrueNAS", r"\b(?:truenas|freenas)\b"),
    (32, "NAS / Storage", "NAS / Storage", "Synology DSM", r"\b(?:synology|diskstation)\b"),
    (32, "NAS / Storage", "NAS / Storage", "QNAP QTS", r"\bqnap\b"),
    (32, "NAS / Storage", "NAS / Storage", "Unraid", r"\bunraid\b"),
    (32, "NAS / Storage", "NAS / Storage", "OpenMediaVault", r"\bopenmediavault\b"),
    (32, "NAS / Storage", "NAS / Storage", "MinIO", r"\bminio\b"),
    (32, "NAS / Storage", "Backup / Storage", "Veeam Backup", r"\bveeam\b"),

    # --- Priority 34: Printer / MFP ---
    (34, "Printer / MFP", "Printing", "HP Printer", r"\b(?:hp[-_ ]?(?:laserjet|officejet|deskjet|pagewide|color[-_ ]?laserjet|embedded web server))\b"),
    (34, "Printer / MFP", "Printing", "Brother / Canon / Epson / Ricoh Printer", r"\b(?:brother[-_ ]?(?:hl|mfc|dcp)|canon[-_ ]?(?:imagerunner|mf|pixma)|epson[-_ ]?(?:web[-_ ]?config|linux|upnp)|ricoh[-_ ]?web|xerox[-_ ]?workcentre|kyocera|lexmark|konica[-_ ]?minolta)\b"),
    (34, "Printer / MFP", "Printing", "CUPS Print Server", r"\bcups[-_ ]?(?:panel|web|detect|print)\b"),

    # --- Priority 36: VoIP / PBX ---
    (36, "VoIP / PBX", "VoIP / Communications", "Avaya VoIP", r"\bavaya\b"),
    (36, "VoIP / PBX", "VoIP / Communications", "FreePBX / Asterisk", r"\b(?:freepbx|asterisk|3cx)\b"),
    (36, "VoIP / PBX", "VoIP / Communications", "Yealink / Polycom / Grandstream VoIP", r"\b(?:yealink|polycom|grandstream|snom)\b"),

    # --- Priority 40: DevOps / Container / CI-CD ---
    (40, "DevOps / Container Platform", "Containers / PaaS", "Portainer", r"\bportainer\b"),
    (40, "DevOps / Container Platform", "Containers / PaaS", "Rancher", r"\brancher\b"),
    (40, "DevOps / Container Platform", "DevOps / CI-CD", "GitLab", r"\bgitlab\b"),
    (40, "DevOps / Container Platform", "DevOps / CI-CD", "Gitea / Forgejo", r"\b(?:gitea|forgejo|gogs)\b"),
    (40, "DevOps / Container Platform", "DevOps / CI-CD", "Jenkins", r"\bjenkins\b"),
    (40, "DevOps / Container Platform", "DevOps / CI-CD", "ArgoCD", r"\bargocd\b"),
    (40, "DevOps / Container Platform", "Containers / PaaS", "Harbor Registry", r"\bharbor[-_ ]?(?:panel|registry|detect)\b"),
    (40, "DevOps / Container Platform", "Security / Secrets", "HashiCorp Vault", r"\b(?:hashicorp[-_ ]?vault|vault[-_ ]?panel)\b"),
    (40, "DevOps / Container Platform", "DevOps / CI-CD", "SonarQube", r"\bsonarqube\b"),
    (40, "DevOps / Container Platform", "DevOps / CI-CD", "Ansible AWX", r"\b(?:ansible[-_ ]?awx|awx[-_ ]?panel)\b"),

    # --- Priority 45: AI / LLM Platform ---
    (45, "AI / LLM Platform", "AI / LLM", "Open WebUI", r"\bopen[-_ ]?web[-_ ]?ui\b|\bopenwebui\b"),
    (45, "AI / LLM Platform", "AI / LLM", "Ollama", r"\bollama\b"),
    (45, "AI / LLM Platform", "AI / LLM", "ComfyUI / Stable Diffusion", r"\b(?:comfyui|automatic1111|stable[-_ ]?diffusion)\b"),
    (45, "AI / LLM Platform", "AI / LLM", "Jupyter", r"\bjupyter(?:lab|hub|[-_ ]?notebook)?\b"),
    (45, "AI / LLM Platform", "AI / LLM", "MLflow / LiteLLM", r"\b(?:mlflow|litellm)\b"),

    # --- Priority 50: File Sync / Collaboration / Remote Access ---
    (50, "File Sync / Collaboration", "File Sync / Collaboration", "Nextcloud", r"\bnextcloud\b"),
    (50, "File Sync / Collaboration", "File Sync / Collaboration", "OwnCloud / Nextcloud", r"\bowncloud\b"),
    (50, "File Sync / Collaboration", "Media / Photos", "Immich", r"\bimmich\b"),
    (50, "File Sync / Collaboration", "Media / Photos", "PhotoPrism", r"\bphotoprism\b"),
    (50, "File Sync / Collaboration", "File Sync / Collaboration", "Paperless-ngx", r"\bpaperless\b"),
    (50, "File Sync / Collaboration", "Remote Access / Mgmt", "Apache Guacamole", r"\bguacamole\b"),
    (50, "File Sync / Collaboration", "Docs / Knowledge Base", "BookStack / Wiki.js", r"\b(?:bookstack|wiki\.?js|mediawiki|confluence)\b"),
    (50, "File Sync / Collaboration", "Collaboration / Chat", "Element / Matrix", r"\b(?:element[-_ ]?web|synapse[-_ ]?matrix)\b"),

    # --- Priority 55: Media / Download Server ---
    (54, "Media / App Server", "Media / Streaming", "HDHomeRun TV Tuner", r"\b(?:hdhomerun|silicondust)\b"),
    (55, "Media / App Server", "Media / Streaming", "Plex Media Server", r"\bplex(?:[-_ ]?server|[-_ ]?media)?\b"),
    (55, "Media / App Server", "Media / Streaming", "Jellyfin", r"\bjellyfin\b"),
    (55, "Media / App Server", "Media / Streaming", "Emby", r"\bemby\b"),
    (55, "Media / App Server", "Monitoring / Analytics", "Tautulli", r"\btautulli\b"),
    (55, "Media / App Server", "Media / Downloads", "qBittorrent", r"\bqbittorrent\b"),
    (55, "Media / App Server", "Media / Downloads", "Transmission / Deluge", r"\b(?:transmission[-_ ]?web|deluge[-_ ]?web)\b"),
    (55, "Media / App Server", "Media / Automation", "*arr Media Stack", r"\b(?:sonarr|radarr|lidarr|prowlarr|overseerr|jellyseerr|bazarr)\b"),

    # --- Priority 60: Smart Home / IoT / Streaming / Utility ---
    (60, "IoT / Smart Home", "IoT / Smart Home", "Home Assistant", r"\bhome[-_ ]?assistant\b"),
    (60, "IoT / Smart Home", "IoT / Smart Home", "Apple HomeKit Bridge", r"application/hap\+json|\bhap\+json\b|\bhomekit\b"),
    (60, "IoT / Smart Home", "IoT / Smart Home", "Node-RED", r"\bnode[-_ ]?red\b"),
    (60, "IoT / Smart Home", "IoT / Smart Home", "Homebridge / Zigbee2MQTT", r"\b(?:homebridge|zigbee2mqtt|esphome|tasmota|shelly|wled)\b"),
    (60, "IoT / Smart Home", "IoT / Smart Home", "IKEA Tradfri / Zigbee Hub", r"\b(?:ikea[-_ ]?tradfri|tradfri|zigbee[-_ ]?controller)\b"),
    (60, "IoT / Smart Home", "IoT / Smart Home", "Tuya Smart Device", r"\btuya\b"),
    (60, "IoT / Smart Home", "IoT / Smart Home", "Google Nest / Chromecast", r"\b(?:chromecast|google[-_ ]?(?:home|nest|cast))\b"),
    (60, "IoT / Smart Home", "IoT / Smart Home", "OctoPrint / Klipper", r"\b(?:octoprint|mainsail|fluidd)\b"),
    (60, "IoT / Smart Home", "Media / Streaming", "Smart TV / Streaming Receiver (NRDP)", r"\bnrdp/\d|\broku\b|\bwebos\b|\btizen\b|\bchromecast\b|\bson[oy]s?\s*esdk\b|\besdk\b"),
    (60, "Apple Device / Workstation", "Media / Streaming", "Apple AirPlay / AirTunes", r"\bairtunes/\d|\bairplay\b"),
    (60, "IoT / Smart Home", "IoT / Smart Home", "Sonos Speaker", r"\bsonos\b"),
    (65, "Network Utility / App", "Networking / Utility", "OpenSpeedTest", r"\bopenspeedtest\b"),
    (65, "Dashboard / Portal", "Dashboard / Portal", "Heimdall", r"\bheimdall\b"),
    (65, "Dashboard / Portal", "Dashboard / Portal", "Homarr / Homepage / Dashy", r"\b(?:homarr|organizr|dashy)\b"),
    (70, "Web / CMS Application", "CMS / Web App", "WordPress", r"\bwordpress\b"),
    (70, "Web / CMS Application", "CMS / Web App", "Drupal / Joomla", r"\b(?:drupal|joomla)\b"),
]

_COMPILED_RULES = [(prio, role, cat, app, re.compile(pat, re.I)) for prio, role, cat, app, pat in CURATED_RULES]

# Praetorian `fingerprintx` protocol -> (priority, device_role, app_category, display_name)
FINGERPRINTX_PROTOCOLS = {
    "ipmi": (10, "Out-of-Band BMC / IPMI", "Out-of-Band Management", "IPMI BMC"),
    "modbus": (14, "OT / ICS / PLC", "OT / Industrial Control", "Modbus PLC"),
    "bacnet": (14, "OT / ICS / PLC", "OT / Industrial Control", "BACnet BMS"),
    "dnp3": (14, "OT / ICS / PLC", "OT / Industrial Control", "DNP3 SCADA"),
    "s7": (14, "OT / ICS / PLC", "OT / Industrial Control", "Siemens S7 PLC"),
    "rtsp": (30, "NVR / IP Camera", "Surveillance / NVR", "RTSP Stream"),
    "postgresql": (38, "Database Server", "Databases", "PostgreSQL"),
    "postgres": (38, "Database Server", "Databases", "PostgreSQL"),
    "mysql": (38, "Database Server", "Databases", "MySQL / MariaDB"),
    "mssql": (38, "Database Server", "Databases", "Microsoft SQL Server"),
    "redis": (38, "Database Server", "Databases", "Redis"),
    "mongodb": (38, "Database Server", "Databases", "MongoDB"),
    "memcached": (38, "Database Server", "Databases", "Memcached"),
    "elasticsearch": (35, "SIEM / Monitoring", "Search / SIEM", "Elasticsearch"),
    "oracle": (38, "Database Server", "Databases", "Oracle Database"),
    "mqtt": (58, "IoT / Smart Home", "IoT / Messaging", "MQTT Broker"),
    "amqp": (46, "Application Server", "Messaging / Queues", "AMQP / RabbitMQ"),
    "kafka": (46, "Application Server", "Messaging / Queues", "Apache Kafka"),
    "grpc": (48, "Application Server", "API / Microservices", "gRPC Service"),
    "ldap": (28, "Identity / Directory", "Identity / Auth", "LDAP Directory"),
    "ldaps": (28, "Identity / Directory", "Identity / Auth", "LDAPS Directory"),
    "kerberos": (28, "Identity / Directory", "Identity / Auth", "Kerberos KDC"),
    "smb": (62, "File / Windows Server", "File Sharing / SMB", "SMB Service"),
    "rdp": (64, "Windows Server / Workstation", "Remote Access / Mgmt", "Microsoft RDP"),
    "vnc": (64, "Remote Desktop / Workstation", "Remote Access / Mgmt", "VNC Server"),
    "snmp": (56, "Network / Managed Appliance", "Networking / SNMP", "SNMP Agent"),
    "ftp": (72, "File Transfer Server", "File Transfer", "FTP Server"),
    "smtp": (48, "Mail / Collaboration Server", "Mail / Collaboration", "SMTP Mail"),
    "imap": (48, "Mail / Collaboration Server", "Mail / Collaboration", "IMAP Mail"),
    "pop3": (48, "Mail / Collaboration Server", "Mail / Collaboration", "POP3 Mail"),
    "dns": (35, "DNS / Ad-Blocker", "DNS / Core Infra", "DNS Server"),
    "rsync": (68, "Backup / File Server", "NAS / Storage", "Rsync Daemon"),
    "ssh": (84, "Linux / Unix Server", "Remote Access / SSH", "SSH"),
    "telnet": (74, "Network / Legacy Appliance", "Remote Access / Legacy", "Telnet"),
}

# Tag-based role inference for any Nuclei template not explicitly in CURATED_RULES
NUCLEI_TAG_ROLES = [
    (12, "Out-of-Band BMC / IPMI", "Out-of-Band Management", {"bmc", "ipmi", "ilo", "idrac", "redfish"}),
    (18, "Hypervisor / Virtualization", "Virtualization", {"hypervisor", "vmware", "esxi", "proxmox", "virtualization"}),
    (22, "Firewall / Router / Proxy", "Firewall / Routing", {"firewall", "router", "vpn", "switch", "network-device", "proxy", "gateway"}),
    (26, "SIEM / Monitoring", "Monitoring / Analytics", {"siem", "monitoring", "observability", "metrics"}),
    (31, "NVR / IP Camera", "Surveillance / NVR", {"camera", "nvr", "cctv", "rtsp", "webcam"}),
    (33, "NAS / Storage", "NAS / Storage", {"nas", "storage", "backup"}),
    (35, "Printer / MFP", "Printing", {"printer", "cups", "mfp"}),
    (37, "VoIP / PBX", "VoIP / Communications", {"voip", "pbx", "sip"}),
    (42, "DevOps / Container Platform", "DevOps / CI-CD", {"devops", "kubernetes", "k8s", "docker", "ci", "cicd", "git"}),
    (58, "IoT / Smart Home", "IoT / Smart Home", {"iot", "smarthome", "scada", "ics"}),
    (68, "Admin Panel / Web App", "Admin / Control Panel", {"panel", "login"}),
]


def _extract_best_version(extracted_results, template_id=""):
    """Extract the most specific clean version string from Nuclei/fingerprintx outputs."""
    raw = (extracted_results or "").strip()
    if not raw:
        return ""
    low = raw.lower()
    if any(tok in low for tok in ("http://", "https://", "default-src", "path=", "expires=", "max-age=", "mode=block", "subject:")):
        return ""
    if re.fullmatch(r"-?\d+", raw):
        return ""
    versions = _VER_RE.findall(raw)
    if not versions:
        return ""
    if "wazuh" in (template_id or "").lower() and len(versions) >= 2:
        return versions[-1]
    return versions[0]


def _humanize_nuclei_name(template_id, template_name, matcher_name):
    """Derive a clean display app name for any Nuclei panel/favicon/fingerprinthub match."""
    tid = (template_id or "").strip()
    mname = (matcher_name or "").strip()
    tname = (template_name or "").strip()

    if tid in ("favicon-detect", "fingerprinthub-web-fingerprints", "tech-detect") and mname:
        if mname.lower() in GENERIC_TECH_MATCHERS:
            return ""
        return re.sub(r"[-_]+", " ", mname).strip().title()

    if tname:
        cleaned = re.sub(
            r"\s*[-–—]?\s*(?:Login\s+)?(?:Web\s+UI\s+)?(?:Admin\s+)?(?:Panel|Detect(?:ion)?|Status\s*Page|Exposure|Information Disclosure|Default Certificate|API Exposure|Version Detect).*$",
            "",
            tname,
            flags=re.I,
        ).strip(" -–—:")
        if cleaned and cleaned.lower() not in GENERIC_TECH_MATCHERS and len(cleaned) <= 45:
            return cleaned

    if tid:
        cleaned = re.sub(r"[-_](?:panel|detect|login|version|status[-_]?page|api[-_]?exposure|exposure)$", "", tid, flags=re.I)
        if cleaned and cleaned.lower() not in GENERIC_TECH_MATCHERS:
            return re.sub(r"[-_]+", " ", cleaned).strip().title()
    return ""


def _match_curated(blob):
    """Return all `(priority, role, app_category, app_name)` matches from `CURATED_RULES`."""
    hits = []
    for prio, role, cat, app, rx in _COMPILED_RULES:
        if rx.search(blob):
            hits.append((prio, role, cat, app))
    return hits


def classify_host_detailed(asset_row, nuclei_rows, port_rows, whatweb_rows, fingerprintx_rows=None, taxonomy=None):
    """
    Classify a single host into:
      `(device_role, detected_apps, identity_confidence, identity_source, app_records)`

    `app_records` is a list of normalized dicts for `asset_apps`:
      `{"port", "app_name", "app_category", "version", "confidence", "source", "url"}`
    """
    hostname = asset_row.get("hostname") or ""
    os_name = asset_row.get("os") or ""
    vendor = asset_row.get("vendor") or ""
    tax = taxonomy if isinstance(taxonomy, WappalyzerTaxonomy) else WappalyzerTaxonomy()

    # Track detected apps: canonical_name -> metadata
    apps = {}
    nuclei_sources = []
    fpx_sources = []
    fallback_sources = []

    def _record_app(name, prio, role, category, version="", source="", tier=1, port=0, url="", runtime_only=False):
        if not name:
            return
        if not runtime_only and name.lower() in GENERIC_TECH_MATCHERS:
            return
        existing = apps.get(name)
        conf_label = {1: "High (Nuclei)", 2: "High (Fingerprintx)", 3: "Medium (Banner/Title)"}.get(tier, "Low (OS/Port/MAC)")
        if existing is None:
            apps[name] = {
                "prio": prio,
                "role": role,
                "category": category or "Web Application",
                "version": version,
                "source": source,
                "tier": tier,
                "confidence": conf_label,
                "port": int(port or 0),
                "url": url or "",
                "runtime_only": runtime_only,
            }
        else:
            if tier < existing["tier"]:
                existing["tier"] = tier
                existing["source"] = source
                existing["confidence"] = conf_label
            if prio < existing["prio"]:
                existing["prio"] = prio
                existing["role"] = role
                if category:
                    existing["category"] = category
            if version and not existing["version"]:
                existing["version"] = version
            if port and not existing["port"]:
                existing["port"] = int(port)
            if url and not existing["url"]:
                existing["url"] = url
            if not runtime_only:
                existing["runtime_only"] = False

    # ------------------------------------------------------------------
    # TIER 1A: NUCLEI GROUND TRUTH + WAPPALYZER TAXONOMY
    # ------------------------------------------------------------------
    for row in nuclei_rows or []:
        tid = (row.get("template_id") or "").strip()
        tid_low = tid.lower()
        if not tid or tid_low in NOISE_TEMPLATES:
            continue
        tname = (row.get("template_name") or "").strip()
        mname = (row.get("matcher_name") or "").strip()
        tags_str = (row.get("tags") or "").strip()
        tag_set = {t.strip().lower() for t in tags_str.split(",") if t.strip()}
        ext = (row.get("extracted_results") or "").strip()
        nport = int(row.get("port") or 0)
        nurl = (row.get("matched_at") or "").strip()
        ver = _extract_best_version(ext, tid)

        # 1. Open-source Wappalyzer taxonomy lookup for `tech-detect` matchers!
        if tid_low == "tech-detect":
            if not mname:
                continue
            wmatch = tax.lookup(mname)
            if wmatch and not wmatch["is_runtime_only"]:
                _record_app(
                    wmatch["name"],
                    wmatch["role_priority"],
                    wmatch["device_role"],
                    wmatch["app_category"],
                    version=ver,
                    source=f"nuclei:tech-detect({mname})",
                    tier=1,
                    port=nport,
                    url=nurl,
                )
                if f"tech-detect:{mname}" not in nuclei_sources:
                    nuclei_sources.append(f"tech-detect:{mname}")
            continue

        blob = f"{tid} {tname} {mname} {tags_str}"
        curated_hits = _match_curated(blob)
        if curated_hits:
            for prio, role, cat, app_name in curated_hits:
                _record_app(app_name, prio, role, cat, version=ver, source=f"nuclei:{tid}", tier=1, port=nport, url=nurl)
            if tid not in nuclei_sources:
                nuclei_sources.append(tid)
            continue

        # 2. Try Wappalyzer taxonomy on FingerPrintHub / favicon / panel name before generic fallback
        dyn_name = _humanize_nuclei_name(tid, tname, mname)
        wmatch = tax.lookup(mname or dyn_name) if (mname or dyn_name) else None
        if wmatch and not wmatch["is_runtime_only"]:
            _record_app(
                wmatch["name"],
                wmatch["role_priority"],
                wmatch["device_role"],
                wmatch["app_category"],
                version=ver,
                source=f"nuclei:{tid}",
                tier=1,
                port=nport,
                url=nurl,
            )
            if tid not in nuclei_sources:
                nuclei_sources.append(tid)
            continue

        # 3. Dynamic fallback for ANY non-curated Nuclei panel / favicon / appliance template
        is_identity_tpl = (
            tid_low in ("favicon-detect", "fingerprinthub-web-fingerprints")
            or tid_low.endswith("-panel")
            or tid_low.endswith("-detect")
            or tid_low.endswith("-login")
            or tid_low.endswith("-version-detect")
            or tid_low.endswith("-status-page")
            or bool(tag_set & {"panel", "iot", "camera", "nvr", "router", "firewall", "printer", "nas", "bmc", "siem", "monitoring", "devops"})
        )
        if is_identity_tpl and dyn_name:
            dyn_prio, dyn_role, dyn_cat = 68, "Web / Application Server", "Web Application"
            for t_prio, t_role, t_cat, t_tags in NUCLEI_TAG_ROLES:
                if tag_set & t_tags:
                    dyn_prio, dyn_role, dyn_cat = t_prio, t_role, t_cat
                    break
            _record_app(dyn_name, dyn_prio, dyn_role, dyn_cat, version=ver, source=f"nuclei:{tid}", tier=1, port=nport, url=nurl)
            if tid not in nuclei_sources:
                nuclei_sources.append(tid)

    # ------------------------------------------------------------------
    # TIER 1B: PRAETORIAN FINGERPRINTX (HEADLESS + DEEP HTTP/TLS HEADER/CPE INTEL)
    # ------------------------------------------------------------------
    for row in fingerprintx_rows or []:
        proto = (row.get("protocol") or "").strip().lower()
        if not proto:
            continue
        fport = int(row.get("port") or 0)
        raw_ver = (row.get("version") or "").strip()
        banner = (row.get("banner") or "").strip()
        fver = _extract_best_version(raw_ver or banner, proto)
        meta_raw = row.get("metadata_json") or "{}"
        meta_obj = {}
        try:
            parsed = json.loads(meta_raw) if isinstance(meta_raw, str) else meta_raw
            if isinstance(parsed, dict):
                meta_obj = parsed
        except Exception:
            meta_obj = {}

        # Extract high-signal header values (Server, X-Powered-By, Content-Type, WWW-Authenticate)
        header_vals = []
        resp_headers = meta_obj.get("responseHeaders") or {}
        if isinstance(resp_headers, dict):
            for hk, hv in resp_headers.items():
                hk_low = str(hk).lower()
                if hk_low in ("server", "x-powered-by", "content-type", "www-authenticate", "x-generator", "x-application-context"):
                    vals = hv if isinstance(hv, list) else [hv]
                    for v in vals:
                        if v:
                            header_vals.append(str(v))
        header_blob = " ".join(header_vals)
        cpe_list = [str(c) for c in (meta_obj.get("cpes") or []) if c]
        meta_blob = f"{proto} {raw_ver} {banner} {header_blob} {' '.join(cpe_list)} {meta_raw}"

        # 1. Curated high-precision rules work across BOTH headless AND HTTP/HTTPS fingerprintx hits
        #    (e.g., OPNsense on :3443, AirTunes/1005.13.2, NRDP/2026.2.3.0, application/hap+json, EPSON_Linux UPnP)
        curated_fpx = _match_curated(f"{raw_ver} {banner} {header_blob} {' '.join(cpe_list)}")
        if not curated_fpx and proto not in ("http", "https"):
            curated_fpx = _match_curated(meta_blob)
        if curated_fpx:
            for prio, role, cat, app_name in curated_fpx:
                app_ver = fver or _extract_best_version(header_blob, app_name)
                _record_app(app_name, prio, role, cat, version=app_ver, source=f"fingerprintx:{proto}", tier=2, port=fport)
            if proto not in fpx_sources:
                fpx_sources.append(proto)
            continue

        # 2. For HTTP/HTTPS fingerprintx rows, mine Server / X-Powered-By / CPEs via Wappalyzer taxonomy
        #    (never blindly mark bare generic 404/nginx ports as High Fingerprintx!)
        if proto in ("http", "https"):
            matched_http_fpx = False
            tokens = []
            if raw_ver:
                tokens.append(raw_ver)
            for hv in header_vals:
                tokens.extend(re.split(r"[\s,;]+", hv))
            for cpe_s in cpe_list:
                parts = cpe_s.split(":")
                if len(parts) >= 5 and parts[4] not in ("*", "-", ""):
                    tokens.append(parts[4].replace("_", " "))
            for tok in tokens:
                base_tok = tok.split("/", 1)[0].strip()
                if not base_tok or len(base_tok) < 3:
                    continue
                wmatch = tax.lookup(base_tok)
                if wmatch and not wmatch["is_runtime_only"]:
                    tver = _extract_best_version(tok, base_tok)
                    _record_app(
                        wmatch["name"],
                        wmatch["role_priority"],
                        wmatch["device_role"],
                        wmatch["app_category"],
                        version=tver,
                        source=f"fingerprintx:{proto}",
                        tier=2,
                        port=fport,
                    )
                    matched_http_fpx = True
            if matched_http_fpx and proto not in fpx_sources:
                fpx_sources.append(proto)
            continue

        if proto in FINGERPRINTX_PROTOCOLS:
            prio, role, cat, disp = FINGERPRINTX_PROTOCOLS[proto]
            # Refine SSH/SMB display name from banner if present
            if proto == "ssh" and "openssh" in banner.lower():
                disp = "OpenSSH"
            elif proto == "smb" and "windows" in meta_blob.lower():
                role = "Windows / AD Server"
                disp = "Windows SMB"
            elif proto == "smb" and "samba" in meta_blob.lower():
                disp = "Samba SMB"
            _record_app(
                disp, prio, role, cat,
                version=fver,
                source=f"fingerprintx:{proto}",
                tier=2,
                port=fport,
                runtime_only=(proto == "ssh"),
            )
            if proto not in fpx_sources:
                fpx_sources.append(proto)

    # ------------------------------------------------------------------
    # TIER 2: NMAP HTTP TITLES, SERVICE BANNERS, WHATWEB (+ WAPPALYZER) & HOSTNAME
    # ------------------------------------------------------------------
    tier2_blobs = []
    if hostname:
        tier2_blobs.append(("hostname", hostname, 0, ""))
    for pr in port_rows or []:
        svc = (pr.get("service_info") or "").strip()
        title = (pr.get("http_title") or "").strip()
        pnum = int(pr.get("port") or 0)
        if title and title.lower() not in ("site doesn't have a title.", "404 not found", "403 forbidden", "400 bad request", "welcome to nginx!"):
            tier2_blobs.append(("nmap:http-title", title, pnum, ""))
        if svc:
            tier2_blobs.append(("nmap:service", svc, pnum, ""))
    for wr in whatweb_rows or []:
        wtitle = (wr.get("title") or "").strip()
        wtech = (wr.get("technologies") or "").strip()
        wport = int(wr.get("port") or 0)
        wurl = (wr.get("url") or "").strip()
        if wtitle:
            tier2_blobs.append(("whatweb:title", wtitle, wport, wurl))
        if wtech:
            tier2_blobs.append(("whatweb:tech", wtech, wport, wurl))
            # Also enrich every individual WhatWeb technology via Wappalyzer taxonomy
            for tok in re.split(r"[,;]", wtech):
                tclean = tok.strip()
                if not tclean:
                    continue
                tname_only = re.split(r"[\s(\[]", tclean, maxsplit=1)[0].strip()
                tver = _extract_best_version(tclean)
                wmatch = tax.lookup(tname_only)
                if wmatch and not wmatch["is_runtime_only"]:
                    _record_app(
                        wmatch["name"],
                        wmatch["role_priority"],
                        wmatch["device_role"],
                        wmatch["app_category"],
                        version=tver,
                        source="whatweb+wappalyzer",
                        tier=3,
                        port=wport,
                        url=wurl,
                    )
                    if "whatweb+wappalyzer" not in fallback_sources:
                        fallback_sources.append("whatweb+wappalyzer")

    for src_label, blob, pnum, url in tier2_blobs:
        for prio, role, cat, app_name in _match_curated(blob):
            _record_app(app_name, prio, role, cat, version="", source=src_label, tier=3, port=pnum, url=url)
            if src_label not in fallback_sources:
                fallback_sources.append(src_label)

    # Build final host identity & normalized `app_records` if Tier 1 or Tier 2 matched
    meaningful_apps = {k: v for k, v in apps.items() if not v["runtime_only"]}
    active_apps = meaningful_apps if meaningful_apps else apps

    if active_apps:
        ordered = sorted(active_apps.items(), key=lambda kv: (kv[1]["tier"], kv[1]["prio"], kv[0]))
        nuclei_items = [kv for kv in ordered if kv[1]["tier"] == 1]
        fpx_items = [kv for kv in ordered if kv[1]["tier"] == 2]

        # Multi-App / Container Host detection when 4+ distinct non-runtime apps span 3+ categories
        distinct_cats = {v["category"] for v in meaningful_apps.values()}
        if len(meaningful_apps) >= 4 and len(distinct_cats) >= 3:
            best_role = "Multi-App / Container Host"
        elif nuclei_items:
            best_role = min(nuclei_items, key=lambda kv: kv[1]["prio"])[1]["role"]
        elif fpx_items:
            best_role = min(fpx_items, key=lambda kv: kv[1]["prio"])[1]["role"]
        else:
            best_role = min(ordered, key=lambda kv: kv[1]["prio"])[1]["role"]

        if nuclei_items and fpx_items:
            confidence = "High (Nuclei+Fingerprintx)"
            source = "nuclei:" + ", ".join(nuclei_sources[:3]) + "; fpx:" + ", ".join(fpx_sources[:2])
        elif nuclei_items:
            confidence = "High (Nuclei)"
            source = "nuclei:" + ", ".join(nuclei_sources[:4])
        elif fpx_items:
            confidence = "High (Fingerprintx)"
            source = "fingerprintx:" + ", ".join(fpx_sources[:4])
        else:
            confidence = "Medium (Banner/Title)"
            source = ", ".join(fallback_sources[:3])

        app_labels = []
        app_records = []
        for name, meta in ordered:
            label = f"{name} {meta['version']}".strip() if meta["version"] else name
            if len(app_labels) < 8:
                app_labels.append(label)
            app_records.append({
                "port": meta["port"],
                "app_name": name,
                "app_category": meta["category"],
                "version": meta["version"],
                "confidence": meta["confidence"],
                "source": meta["source"],
                "url": meta["url"],
            })
        return best_role, ", ".join(app_labels), confidence, source, app_records

    # ------------------------------------------------------------------
    # TIER 3: FALLBACK (MAC OUI + OPEN PORT PROFILE + NMAP OS)
    # ------------------------------------------------------------------
    open_ports = {int(pr["port"]) for pr in (port_rows or []) if str(pr.get("port", "")).isdigit()}
    os_low = os_name.lower()
    vend_low = vendor.lower()
    svc_all = " ".join((pr.get("service_info") or "").lower() for pr in (port_rows or []))

    if 554 in open_ports or 8554 in open_ports:
        return "NVR / IP Camera", "RTSP Stream", "Low (OS/Port/MAC)", "port:rtsp", []
    if 9100 in open_ports or 515 in open_ports or (631 in open_ports and "cups" in svc_all):
        return "Printer / MFP", f"{vendor} Printer".strip() if vendor else "Network Printer", "Low (OS/Port/MAC)", "port:printer", []
    if 5060 in open_ports or 5061 in open_ports:
        return "VoIP / PBX", "SIP / VoIP Device", "Low (OS/Port/MAC)", "port:sip", []
    if 62078 in open_ports:
        return "Apple Device / Workstation", "Apple iOS Device", "Low (OS/Port/MAC)", "port:iphone-sync", []
    if 11095 in open_ports or ({8008, 8009}.issubset(open_ports)):
        return "IoT / Smart Home", "Google Nest / Chromecast", "Low (OS/Port/MAC)", "port:google-cast", []
    if open_ports == {6668} or (6668 in open_ports and "tuya" in svc_all):
        return "IoT / Smart Home", "Tuya Smart Device", "Low (OS/Port/MAC)", "port:tuya", []
    if open_ports == {2189}:
        return "Firewall / Router / Proxy", "Router / UPnP Gateway", "Low (OS/Port/MAC)", "port:upnp-gw", []
    if any(k in vend_low for k in ("cisco", "juniper", "aruba", "ubiquiti", "mikrotik", "netgear", "tp-link", "fortinet", "palo alto", "sonicwall", "arista")):
        return "Firewall / Router / Proxy", vendor, "Low (OS/Port/MAC)", "mac-oui", []
    if "proxmox" in vend_low:
        return "Linux Server / VM", "Proxmox Guest VM", "Low (OS/Port/MAC)", "mac-oui", []
    if "raspberry pi" in vend_low:
        return "IoT / Embedded Linux", "Raspberry Pi", "Low (OS/Port/MAC)", "mac-oui", []
    if "espressif" in vend_low or "microchip" in vend_low or "tuya" in vend_low or "shelly" in vend_low:
        return "IoT / Smart Home", vendor, "Low (OS/Port/MAC)", "mac-oui", []
    if "apple" in vend_low or "ios" in os_low or "mac os" in os_low or "macos" in os_low:
        return "Apple Device / Workstation", vendor or "Apple", "Low (OS/Port/MAC)", "os/mac", []
    if "windows" in os_low or (445 in open_ports and (3389 in open_ports or 135 in open_ports)):
        return "Windows Server / Workstation", "Windows", "Low (OS/Port/MAC)", "os/port", []
    if "openwrt" in os_low or "router" in os_low or "firewall" in os_low:
        return "Firewall / Router / Proxy", os_name.split("(")[0].strip(), "Low (OS/Port/MAC)", "nmap:os", []
    if any(p in open_ports for p in (80, 443, 8080, 8443)) or "http" in svc_all:
        return "Web / Application Server", "", "Low (OS/Port/MAC)", "port:http", []
    if "linux" in os_low or "freebsd" in os_low or 22 in open_ports:
        return "Linux / Unix Server", "", "Low (OS/Port/MAC)", "os/port", []
    if vendor:
        return "Network Device", vendor, "Low (OS/Port/MAC)", "mac-oui", []
    return "Unclassified", "", "Low (OS/Port/MAC)", "none", []


def classify_host(asset_row, nuclei_rows, port_rows, whatweb_rows, fingerprintx_rows=None, taxonomy=None):
    """Backward-compatible 4-tuple wrapper around `classify_host_detailed()`."""
    role, apps_str, conf, src, _ = classify_host_detailed(
        asset_row, nuclei_rows, port_rows, whatweb_rows,
        fingerprintx_rows=fingerprintx_rows,
        taxonomy=taxonomy,
    )
    return role, apps_str, conf, src


def refresh_device_identities(
    db_path="nmap_results.db",
    conn=None,
    cache_dir=None,
    local_wappalyzer_dir=None,
    sync_wappalyzer=False,
):
    """Recompute `assets` identity fields AND rebuild the normalized `asset_apps` catalog."""
    from UnifiedSecurityImporter import init_database  # local import avoids circular startup

    own_conn = conn is None
    if own_conn:
        conn = sqlite3.connect(db_path, timeout=30.0)
        init_database(db_path, conn=conn)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    tax = load_taxonomy(
        cache_dir=cache_dir or (Path(db_path).resolve().parent / "cve_cache"),
        local_dir=local_wappalyzer_dir,
        offline=not sync_wappalyzer,
        refresh=sync_wappalyzer,
    )

    assets = cur.execute(
        "SELECT ip, ip_int, subnet, hostname, os, vendor, latest_host_id FROM assets ORDER BY ip_int ASC"
    ).fetchall()

    nuclei_by_ip = {}
    for row in cur.execute(
        """
        SELECT ip, port, template_id, template_name, matcher_name, tags, matched_at, extracted_results
        FROM nuclei_results
        WHERE ip IS NOT NULL AND ip != ''
        """
    ).fetchall():
        nuclei_by_ip.setdefault(row["ip"], []).append(dict(row))

    fpx_by_ip = {}
    try:
        for row in cur.execute(
            """
            SELECT ip, port, transport, protocol, version, tls, banner, metadata_json
            FROM fingerprintx_results
            WHERE ip IS NOT NULL AND ip != ''
            """
        ).fetchall():
            fpx_by_ip.setdefault(row["ip"], []).append(dict(row))
    except sqlite3.OperationalError:
        pass

    ports_by_host_id = {}
    for row in cur.execute(
        "SELECT host_id, port, service_info, http_title FROM ports WHERE state = 'open'"
    ).fetchall():
        ports_by_host_id.setdefault(row["host_id"], []).append(dict(row))

    whatweb_by_ip = {}
    for row in cur.execute(
        "SELECT ip, port, url, title, technologies FROM whatweb_results WHERE ip IS NOT NULL AND ip != ''"
    ).fetchall():
        whatweb_by_ip.setdefault(row["ip"], []).append(dict(row))

    cur.execute("DELETE FROM asset_apps")
    now_ms = int(time.time() * 1000)

    stats = {"total": 0, "nuclei_high": 0, "fpx_high": 0, "banner_medium": 0, "fallback_low": 0, "apps_recorded": 0}
    for asset in assets:
        adict = dict(asset)
        ip = adict["ip"]
        role, apps_str, conf, src, app_records = classify_host_detailed(
            adict,
            nuclei_by_ip.get(ip, []),
            ports_by_host_id.get(adict.get("latest_host_id"), []),
            whatweb_by_ip.get(ip, []),
            fingerprintx_rows=fpx_by_ip.get(ip, []),
            taxonomy=tax,
        )
        cur.execute(
            """
            UPDATE assets
               SET device_role = ?,
                   detected_apps = ?,
                   identity_confidence = ?,
                   identity_source = ?
             WHERE ip = ?
            """,
            (role, apps_str, conf, src, ip),
        )
        for rec in app_records:
            cur.execute(
                """
                INSERT INTO asset_apps
                    (ip, ip_int, subnet, port, app_name, app_category, version, confidence, source, url, updated_ts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ip,
                    adict.get("ip_int") or 0,
                    adict.get("subnet") or "",
                    rec["port"],
                    rec["app_name"],
                    rec["app_category"],
                    rec["version"],
                    rec["confidence"],
                    rec["source"],
                    rec["url"],
                    now_ms,
                ),
            )
            stats["apps_recorded"] += 1

        if adict.get("latest_host_id") and (role or apps_str):
            cur.execute(
                "INSERT INTO v_search (host_id, content) VALUES (?, ?)",
                (adict["latest_host_id"], f"role {role} {apps_str} {conf}".strip()),
            )
        stats["total"] += 1
        if "Nuclei" in conf:
            stats["nuclei_high"] += 1
        elif "Fingerprintx" in conf:
            stats["fpx_high"] += 1
        elif conf.startswith("Medium"):
            stats["banner_medium"] += 1
        else:
            stats["fallback_low"] += 1

    if own_conn:
        conn.commit()
        conn.close()
    return stats


def main():
    parser = argparse.ArgumentParser(
        description="Nuclei + Wappalyzer Taxonomy + Fingerprintx Device & App Catalog Engine for nmap_results.db",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--db", default="nmap_results.db", help="Path to SQLite database.")
    parser.add_argument("--sync-wappalyzer", action="store_true",
                        help="Fetch/refresh the full ~4,000-app open-source Wappalyzer taxonomy from GitHub (cached locally).")
    parser.add_argument("--local-wappalyzer-dir", default=None,
                        help="Build Wappalyzer taxonomy cache from a local enthec/webappanalyzer checkout (air-gapped).")
    args = parser.parse_args()
    stats = refresh_device_identities(
        db_path=args.db,
        local_wappalyzer_dir=args.local_wappalyzer_dir,
        sync_wappalyzer=args.sync_wappalyzer,
    )
    print(
        f"[+] Identified {stats['total']} asset(s) ({stats['apps_recorded']} categorized app/service entry(s)): "
        f"High (Nuclei)={stats['nuclei_high']}, "
        f"High (Fingerprintx)={stats['fpx_high']}, "
        f"Medium (Banner/Title)={stats['banner_medium']}, "
        f"Low (OS/Port/MAC)={stats['fallback_low']}."
    )


if __name__ == "__main__":
    main()
