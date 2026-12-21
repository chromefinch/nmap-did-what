#!/usr/bin/env python3
"""
materialize_views.py — Pre-compute indexed SQLite summary tables (`exposed_mgmt`,
`quick_wins`, and deduplicated FTS5 `v_search`) for sub-second Grafana dashboards at
5,000+ asset scale.

Replaces expensive per-panel correlated subqueries and 11-way UNION ALL CTEs on:
  - Dashboard 5 (Exposed Management Interfaces, Printers, VoIP & RTSP Streams)
  - Dashboard 2 (Quick-Win Remediations & Security Posture)
  - Dashboard 4 (Host Deep-Dive Quick Wins)

Pure Python 3 stdlib — zero external dependencies, 100% offline.
"""

import argparse
import sqlite3
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from UnifiedSecurityImporter import init_database, rebuild_fts_index  # noqa: E402

# Standard management / web / remote-admin ports eligible to inherit host-level
# `device_role`, `detected_apps`, vendor, hostname, and OS clues (ephemeral ports are excluded).
ADMIN_PORTS = {
    22, 23, 80, 161, 443, 3128, 3389, 5000, 5001, 5900, 5901,
    8000, 8006, 8080, 8081, 8443, 8888, 9090, 10000,
}

# Maps our enterprise `assets.device_role` taxonomy -> Dashboard 5 Exposed Management category
DEVICE_ROLE_TO_MGMT_CATEGORY = {
    "Out-of-Band BMC / IPMI": "OOB / BMC (iLO/iDRAC/IPMI)",
    "Hypervisor / Virtualization": "Virtualization (vSphere/Proxmox)",
    "NVR / IP Camera": "RTSP / Cameras / NVR",
    "VoIP / PBX": "VoIP / Avaya / PBX",
    "Printer / MFP": "Printers / MFPs",
    "Firewall / Router / Proxy": "Network Gear / Firewalls",
    "NAS / Storage": "NAS / Storage / UPS",
    "OT / ICS / PLC": "NAS / Storage / UPS",
}

CATEGORY_META = {
    "OOB / BMC (iLO/iDRAC/IPMI)": (
        1,
        "Isolate BMC/iLO/iDRAC to out-of-band Management VLAN; block access from user/LAN subnets",
    ),
    "Virtualization (vSphere/Proxmox)": (
        2,
        "Restrict hypervisor management UI/API to dedicated Management VLAN/jump box",
    ),
    "RTSP / Cameras / NVR": (
        3,
        "Isolate cameras/RTSP (554/8554) to dedicated Camera/IoT VLAN; require RTSP auth & NVR-only access",
    ),
    "Network Gear / Firewalls": (
        4,
        "Restrict router/switch/AP admin UI & SSH to dedicated Management VLAN only",
    ),
    "VoIP / Avaya / PBX": (
        5,
        "Isolate phones on Voice VLAN and block Web/Telnet admin UIs from user subnets",
    ),
    "Printers / MFPs": (
        6,
        "Isolate printers on Printer VLAN, disable unused JetDirect/LPD/HTTP EWS, or print via print server only",
    ),
    "NAS / Storage / UPS": (
        7,
        "Restrict NAS/UPS/OT admin ports to Management VLAN; separate data & mgmt interfaces",
    ),
    "Admin / DevOps UI": (
        8,
        "Restrict admin/orchestration UI to Management VLAN or reverse proxy with MFA",
    ),
}

_OOB_KWS = (
    "integrated lights-out", "hp ilo", "hpe ilo", "idrac", "dell remote", "ipmi",
    "supermicro", "redfish", "xclarity", "cimc", "bmc", "kvm over ip", "pikvm",
)
_VIRT_KWS = (
    "vmware", "esxi", "vsphere", "vcenter", "proxmox", "xcp-ng", "xenserver", "nutanix",
)
_CAM_KWS = (
    "rtsp", "onvif", "hikvision", "dahua", "reolink", "amcrest", "axis communications",
    "unifi protect", "ipcam", "ip camera", "blue iris", "zoneminder", "frigate", "avigilon",
)
_CAM_EXCLUDE_KWS = ("airtunes", "airplay", "hdhomerun", "silicondust")
_VOIP_KWS = (
    "avaya", "polycom", "yealink", "grandstream", "mitel", "snom", "freepbx",
    "asterisk", "3cx", "cisco ip phone", "sccp", "sip/", "voip",
)
_PRINTER_KWS = (
    "jetdirect", "pjl-ready-message", "cups-info", "laserjet", "officejet", "printer",
    "xerox", "ricoh", "brother industries", "konica", "kyocera", "lexmark", "zebra",
)
_NET_KWS = (
    "opnsense", "pfsense", "unifi", "ubiquiti", "edgeos", "mikrotik", "routeros",
    "fortigate", "fortios", "palo alto", "pan-os", "sonicwall", "aruba", "juniper",
    "junos", "cisco ios", "cisco asa", "arista", "f5 big-ip", "netscaler", "check point",
    "openwrt", "dd-wrt", "meraki",
)
_NAS_UPS_KWS = (
    "synology", "diskstation", "qnap", "truenas", "freenas", "apc ", "american power conversion",
    "eaton", "vertiv", "cyberpower", "raritan", "netapp", "bacnet", "modbus", "siemens s7",
)
_ADMIN_UI_KWS = (
    "portainer", "kubernetes", "rancher", "cockpit", "webmin", "phpmyadmin", "jenkins",
    "gitlab", "kibana", "wazuh", "opensearch", "grafana", "pi-hole", "pihole", "adguard",
    "traefik", "argocd", "guacamole",
)


def _classify_exposed_port(port, blob, is_admin_port, device_role):
    """Classify one open port into a Dashboard 5 Exposed Management category (or None).
    Uses port-specific signals first, then `assets.device_role` on confirmed admin/web ports."""
    if port in (623, 17988) or any(k in blob for k in _OOB_KWS):
        return "OOB / BMC (iLO/iDRAC/IPMI)"
    if port in (902, 5480, 8006) or any(k in blob for k in _VIRT_KWS):
        return "Virtualization (vSphere/Proxmox)"
    if (port in (554, 8554, 1935, 37777) or any(k in blob for k in _CAM_KWS)) and not any(
        ex in blob for ex in _CAM_EXCLUDE_KWS
    ):
        return "RTSP / Cameras / NVR"
    if port in (5060, 5061, 4569) or any(k in blob for k in _VOIP_KWS):
        return "VoIP / Avaya / PBX"
    if port in (9100, 515) or any(k in blob for k in _PRINTER_KWS):
        return "Printers / MFPs"
    if port in (8291,) or any(k in blob for k in _NET_KWS):
        return "Network Gear / Firewalls"
    if port in (102, 502, 4840, 20000, 44818, 47808) or any(k in blob for k in _NAS_UPS_KWS):
        return "NAS / Storage / UPS"
    if port in (2375, 2376, 6443, 9090, 10000) or any(k in blob for k in _ADMIN_UI_KWS):
        return "Admin / DevOps UI"
    # Key directly off enterprise `assets.device_role` for admin/web/SSH ports
    if is_admin_port and device_role in DEVICE_ROLE_TO_MGMT_CATEGORY:
        cat = DEVICE_ROLE_TO_MGMT_CATEGORY[device_role]
        if cat == "RTSP / Cameras / NVR" and any(ex in blob for ex in _CAM_EXCLUDE_KWS):
            return None
        return cat
    return None


def materialize_exposed_mgmt(conn):
    """Materialize Dashboard 5 (`exposed_mgmt`) in a single O(N) linear pass (zero correlated SQL subqueries)."""
    cur = conn.cursor()

    # 1. Preload side tables into O(1) dicts keyed by port_id or (ip, port)
    ww_by_key = {}
    for ip, port, title, tech in cur.execute(
        "SELECT ip, CAST(COALESCE(port, 0) AS INTEGER), COALESCE(title, ''), COALESCE(technologies, '') FROM whatweb_results"
    ).fetchall():
        ww_by_key[(ip, port)] = (title, tech)

    nse_by_port_id = {}
    for pid, sid, out in cur.execute(
        """
        SELECT sr.port_id, COALESCE(sr.script_id, ''), COALESCE(sr.output, '')
        FROM script_results sr
        JOIN ports p ON sr.port_id = p.id
        JOIN assets a ON p.host_id = a.latest_host_id
        WHERE p.state = 'open'
        """
    ).fetchall():
        nse_by_port_id.setdefault(pid, []).append(f"{sid} {out}")

    nuclei_by_key = {}
    for ip, port, tid, tname, mname, tags in cur.execute(
        """
        SELECT ip, CAST(COALESCE(port, 0) AS INTEGER),
               COALESCE(template_id, ''), COALESCE(template_name, ''),
               COALESCE(matcher_name, ''), COALESCE(tags, '')
        FROM nuclei_results
        WHERE template_id != 'http-missing-security-headers'
        """
    ).fetchall():
        nuclei_by_key.setdefault((ip, port), []).append(f"{tid} {tname} {mname} {tags}")

    fpx_by_key = {}
    try:
        for ip, port, proto, ver, banner in cur.execute(
            """
            SELECT ip, CAST(COALESCE(port, 0) AS INTEGER),
                   COALESCE(protocol, ''), COALESCE(version, ''), COALESCE(banner, '')
            FROM fingerprintx_results
            """
        ).fetchall():
            fpx_by_key.setdefault((ip, port), []).append((proto.lower(), f"{proto} {ver} {banner}"))
    except sqlite3.OperationalError:
        pass

    # 2. Single linear scan of latest open ports joined with assets
    port_rows = cur.execute(
        """
        SELECT
            a.ip, COALESCE(a.ip_int, 0), COALESCE(a.subnet, ''),
            COALESCE(a.hostname, ''), COALESCE(a.vendor, ''), COALESCE(a.os, ''),
            COALESCE(a.device_role, ''), COALESCE(a.detected_apps, ''),
            COALESCE(a.last_seen, 0),
            p.id, CAST(p.port AS INTEGER), COALESCE(p.protocol, 'tcp'),
            COALESCE(p.service_info, ''), COALESCE(p.cpe, ''),
            COALESCE(p.http_title, ''), COALESCE(p.ssl_common_name, ''), COALESCE(p.ssl_issuer, '')
        FROM ports p
        JOIN assets a ON p.host_id = a.latest_host_id
        WHERE p.state = 'open'
        """
    ).fetchall()

    out_rows = []
    for (
        ip, ip_int, subnet, hostname, vendor, os_name, dev_role, det_apps, last_seen,
        port_id, port, proto, svc_info, cpe, http_title, ssl_cn, ssl_iss,
    ) in port_rows:
        key = (ip, port)
        ww_title, ww_tech = ww_by_key.get(key, ("", ""))
        nse_list = nse_by_port_id.get(port_id)
        nuc_list = nuclei_by_key.get(key)
        fpx_list = fpx_by_key.get(key)

        svc_low = svc_info.lower()
        is_admin_port = (
            port in ADMIN_PORTS
            or "http" in svc_low
            or "ssh" in svc_low
            or "telnet" in svc_low
            or bool(http_title)
            or (key in ww_by_key)
            or bool(nuc_list)
            or bool(fpx_list and any(fp in ("http", "https", "ssh", "telnet", "snmp", "rdp", "vnc", "ipmi") for fp, _ in fpx_list))
        )

        port_parts = [svc_info, cpe, http_title, ssl_cn, ssl_iss, ww_title, ww_tech]
        if nse_list:
            port_parts.extend(nse_list)
        if nuc_list:
            port_parts.extend(nuc_list)
        if fpx_list:
            port_parts.extend(txt for _, txt in fpx_list)

        if is_admin_port:
            port_parts.extend((hostname, vendor, os_name, det_apps))

        blob = " ".join(p for p in port_parts if p).lower()
        category = _classify_exposed_port(port, blob, is_admin_port, dev_role)
        if not category:
            continue

        cat_rank, remediation = CATEGORY_META[category]
        evidence = ww_title or http_title or ssl_cn or ww_tech or det_apps or svc_info
        out_rows.append((
            category, cat_rank, ip, ip_int, subnet, hostname, vendor, dev_role,
            port, proto, svc_info, evidence, remediation, last_seen,
        ))

    cur.execute("DELETE FROM exposed_mgmt")
    if out_rows:
        cur.executemany(
            """
            INSERT INTO exposed_mgmt (
                category, cat_rank, ip, ip_int, subnet, hostname, vendor, device_role,
                port, protocol, service_info, title_or_evidence, remediation, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            out_rows,
        )
    return len(out_rows)


_QUICK_WINS_INSERT_SQL = """
INSERT INTO quick_wins (
    sev_rank, severity, category, ip, ip_int, subnet, hostname, device_role,
    port, finding, remediation, seen_ts
)
-- 1. CRITICAL: Unauthenticated / Anonymous / Open-Relay / Empty-Password Access
SELECT
  1 AS sev_rank, 'CRITICAL' AS severity, 'Anonymous / Open Access' AS category,
  a.ip, a.ip_int, a.subnet, a.hostname, COALESCE(a.device_role, '') AS device_role,
  CAST(p.port AS INTEGER) AS port,
  CASE
    WHEN sr.script_id = 'ftp-anon' THEN 'Anonymous FTP login allowed'
    WHEN sr.script_id = 'mysql-empty-password' THEN 'MySQL root/user allows empty password'
    WHEN sr.script_id = 'smtp-open-relay' THEN 'SMTP server appears to be an open relay'
    WHEN sr.script_id = 'smb-enum-shares' THEN 'SMB anonymous/guest share access exposed'
    WHEN sr.script_id = 'nfs-showmount' THEN 'NFS exports exposed to network'
    WHEN sr.script_id = 'rsync-list-modules' THEN 'Unauthenticated Rsync modules exposed'
    ELSE sr.script_id || ' exposed'
  END AS finding,
  CASE
    WHEN sr.script_id = 'ftp-anon' THEN 'Disable anonymous FTP or replace FTP with SFTP'
    WHEN sr.script_id = 'mysql-empty-password' THEN 'Set strong DB passwords & bind MySQL to localhost/VLAN'
    WHEN sr.script_id = 'smtp-open-relay' THEN 'Restrict SMTP relay to authenticated/trusted hosts only'
    WHEN sr.script_id = 'smb-enum-shares' THEN 'Disable guest/anonymous SMB access and restrict share ACLs'
    WHEN sr.script_id = 'nfs-showmount' THEN 'Restrict /etc/exports to explicit client IPs/subnets'
    WHEN sr.script_id = 'rsync-list-modules' THEN 'Require auth/SSH tunnel or restrict hosts allow in rsyncd.conf'
    ELSE 'Restrict access or require authentication'
  END AS remediation,
  a.last_seen AS seen_ts
FROM script_results sr
JOIN ports p ON sr.port_id = p.id
JOIN assets a ON p.host_id = a.latest_host_id
WHERE p.state = 'open'
  AND (
    (sr.script_id = 'ftp-anon' AND lower(sr.output) LIKE '%anonymous ftp login allowed%')
    OR (sr.script_id = 'mysql-empty-password' AND lower(sr.output) LIKE '%account has empty password%')
    OR (sr.script_id = 'smtp-open-relay' AND lower(sr.output) LIKE '%open relay%')
    OR (sr.script_id = 'smb-enum-shares' AND (lower(sr.output) LIKE '%anonymous access: read%' OR lower(sr.output) LIKE '%anonymous access: write%'))
    OR (sr.script_id = 'nfs-showmount' AND trim(sr.output) != '')
    OR (sr.script_id = 'rsync-list-modules' AND trim(sr.output) != '')
  )

UNION ALL

-- 2. CRITICAL: Cleartext / Legacy Remote Admin (Telnet, rsh/rlogin, unencrypted Docker API)
SELECT
  1 AS sev_rank, 'CRITICAL' AS severity, 'Cleartext / Legacy Admin' AS category,
  a.ip, a.ip_int, a.subnet, a.hostname, COALESCE(a.device_role, '') AS device_role,
  CAST(p.port AS INTEGER) AS port,
  CASE
    WHEN CAST(p.port AS INTEGER) = 23 OR lower(p.service_info) LIKE '%telnet%' THEN 'Cleartext Telnet service exposed (' || p.service_info || ')'
    WHEN CAST(p.port AS INTEGER) IN (512, 513, 514) THEN 'Legacy r-services (rexec/rlogin/rsh) exposed'
    WHEN CAST(p.port AS INTEGER) = 2375 THEN 'Unencrypted Docker daemon API exposed (port 2375)'
    ELSE 'Unencrypted legacy service exposed'
  END AS finding,
  CASE
    WHEN CAST(p.port AS INTEGER) = 23 OR lower(p.service_info) LIKE '%telnet%' THEN 'Disable Telnet immediately and migrate administration to SSH'
    WHEN CAST(p.port AS INTEGER) = 2375 THEN 'Bind Docker daemon to unix socket or enforce mutual TLS (2376)'
    ELSE 'Disable legacy cleartext r-services and use SSH'
  END AS remediation,
  a.last_seen AS seen_ts
FROM ports p
JOIN assets a ON p.host_id = a.latest_host_id
WHERE p.state = 'open'
  AND (
    CAST(p.port AS INTEGER) IN (23, 512, 513, 514, 2375)
    OR lower(p.service_info) LIKE '%telnet%'
  )

UNION ALL

-- 3. CRITICAL / HIGH: SMBv1 enabled or SMB Signing disabled/not required
SELECT
  CASE WHEN sr.script_id = 'smb-protocols' THEN 1 ELSE 2 END AS sev_rank,
  CASE WHEN sr.script_id = 'smb-protocols' THEN 'CRITICAL' ELSE 'HIGH' END AS severity,
  'SMB Hardening' AS category,
  a.ip, a.ip_int, a.subnet, a.hostname, COALESCE(a.device_role, '') AS device_role,
  CAST(p.port AS INTEGER) AS port,
  CASE
    WHEN sr.script_id = 'smb-protocols' THEN 'Deprecated SMBv1 (NT LM 0.12) protocol enabled'
    ELSE 'SMB message signing disabled or not required'
  END AS finding,
  CASE
    WHEN sr.script_id = 'smb-protocols' THEN 'Disable SMBv1 (NT LM 0.12) and enforce SMBv2/v3'
    ELSE 'Enforce SMB signing (server signing = mandatory / GPO)'
  END AS remediation,
  a.last_seen AS seen_ts
FROM script_results sr
JOIN ports p ON sr.port_id = p.id
JOIN assets a ON p.host_id = a.latest_host_id
WHERE p.state = 'open'
  AND (
    (sr.script_id = 'smb-protocols' AND (lower(sr.output) LIKE '%nt lm 0.12%' OR lower(sr.output) LIKE '%smbv1%'))
    OR (sr.script_id = 'smb-security-mode' AND (lower(sr.output) LIKE '%disabled%' OR lower(sr.output) LIKE '%not required%'))
  )

UNION ALL

-- 4. HIGH: Weak TLS/SSL Protocols or Weak Cipher Suites
SELECT
  2 AS sev_rank, 'HIGH' AS severity, 'Weak Crypto / TLS' AS category,
  a.ip, a.ip_int, a.subnet, a.hostname, COALESCE(a.device_role, '') AS device_role,
  CAST(p.port AS INTEGER) AS port,
  'Deprecated TLS/SSL protocol or weak cipher suite detected' AS finding,
  'Disable SSLv2/SSLv3/TLS 1.0/TLS 1.1 and RC4/3DES/CBC ciphers; enforce TLS 1.2+' AS remediation,
  a.last_seen AS seen_ts
FROM script_results sr
JOIN ports p ON sr.port_id = p.id
JOIN assets a ON p.host_id = a.latest_host_id
WHERE p.state = 'open'
  AND sr.script_id = 'ssl-enum-ciphers'
  AND (
    sr.output LIKE '%SSLv2%' OR sr.output LIKE '%SSLv3%'
    OR sr.output LIKE '%TLSv1.0%' OR sr.output LIKE '%TLSv1.1%'
    OR sr.output LIKE '%RC4%' OR sr.output LIKE '%3DES%'
    OR sr.output LIKE '%least strength: D%' OR sr.output LIKE '%least strength: E%' OR sr.output LIKE '%least strength: F%'
  )

UNION ALL

-- 5. HIGH: Exposed Databases, Caches, & Unencrypted Remote Access
SELECT
  2 AS sev_rank, 'HIGH' AS severity, 'Exposed Service / DB' AS category,
  a.ip, a.ip_int, a.subnet, a.hostname, COALESCE(a.device_role, '') AS device_role,
  CAST(p.port AS INTEGER) AS port,
  'High-risk service reachable over network: ' || COALESCE(NULLIF(p.service_info, ''), 'port ' || p.port) AS finding,
  CASE
    WHEN CAST(p.port AS INTEGER) = 21 THEN 'Disable cleartext FTP or switch to SFTP/FTPS'
    WHEN CAST(p.port AS INTEGER) IN (5900, 5901) THEN 'Tunnel VNC over SSH/VPN or disable if unused'
    WHEN CAST(p.port AS INTEGER) = 3389 THEN 'Restrict RDP to management VLAN/VPN and enforce NLA'
    WHEN CAST(p.port AS INTEGER) IN (6379, 11211, 27017, 9200) THEN 'Bind cache/NoSQL service to 127.0.0.1 and enable auth/firewall rules'
    ELSE 'Firewall database/storage port to authorized app servers only'
  END AS remediation,
  a.last_seen AS seen_ts
FROM ports p
JOIN assets a ON p.host_id = a.latest_host_id
WHERE p.state = 'open'
  AND CAST(p.port AS INTEGER) IN (21, 1433, 3306, 3389, 5432, 5900, 5901, 6379, 9200, 11211, 27017)

UNION ALL

-- 6. MEDIUM: SSH Password Auth or Weak SSH Algorithms
SELECT
  3 AS sev_rank, 'MEDIUM' AS severity, 'SSH Hardening' AS category,
  a.ip, a.ip_int, a.subnet, a.hostname, COALESCE(a.device_role, '') AS device_role,
  CAST(p.port AS INTEGER) AS port,
  CASE
    WHEN sr.script_id = 'ssh-auth-methods' THEN 'SSH allows password authentication'
    ELSE 'SSH offers legacy/weak algorithms (CBC / SHA1 / group1)'
  END AS finding,
  CASE
    WHEN sr.script_id = 'ssh-auth-methods' THEN 'Disable PasswordAuthentication in sshd_config and use SSH keys'
    ELSE 'Restrict sshd_config Ciphers/KexAlgorithms/MACs to modern AEAD/SHA2 suites'
  END AS remediation,
  a.last_seen AS seen_ts
FROM script_results sr
JOIN ports p ON sr.port_id = p.id
JOIN assets a ON p.host_id = a.latest_host_id
WHERE p.state = 'open'
  AND (
    (sr.script_id = 'ssh-auth-methods' AND lower(sr.output) LIKE '%password%')
    OR (sr.script_id = 'ssh2-enum-algos' AND (lower(sr.output) LIKE '%-cbc%' OR lower(sr.output) LIKE '%diffie-hellman-group1%' OR lower(sr.output) LIKE '%hmac-md5%'))
  )

UNION ALL

-- 7. MEDIUM: Dangerous HTTP Methods / Open DNS Recursion / SNMP
SELECT
  3 AS sev_rank, 'MEDIUM' AS severity, 'Web / Service Hygiene' AS category,
  a.ip, a.ip_int, a.subnet, a.hostname, COALESCE(a.device_role, '') AS device_role,
  CAST(p.port AS INTEGER) AS port,
  CASE
    WHEN sr.script_id = 'http-methods' THEN 'Potentially risky HTTP methods enabled (PUT/DELETE/TRACE)'
    WHEN sr.script_id = 'dns-recursion' THEN 'DNS server allows recursive queries'
    ELSE 'SNMP service exposed on network'
  END AS finding,
  CASE
    WHEN sr.script_id = 'http-methods' THEN 'Disable unused HTTP methods (TRACE/PUT/DELETE) in web server config'
    WHEN sr.script_id = 'dns-recursion' THEN 'Restrict DNS recursion to internal authorized subnets only'
    ELSE 'Migrate SNMP to v3 with authPriv or restrict SNMP ACLs to monitoring host'
  END AS remediation,
  a.last_seen AS seen_ts
FROM script_results sr
JOIN ports p ON sr.port_id = p.id
JOIN assets a ON p.host_id = a.latest_host_id
WHERE p.state = 'open'
  AND (
    (sr.script_id = 'http-methods' AND (sr.output LIKE '%TRACE%' OR sr.output LIKE '%PUT%' OR sr.output LIKE '%DELETE%'))
    OR (sr.script_id = 'dns-recursion' AND lower(sr.output) LIKE '%recursion appears to be enabled%')
    OR sr.script_id = 'snmp-info'
  )

UNION ALL

-- 8. MEDIUM: Self-Signed TLS Certificate
SELECT
  3 AS sev_rank, 'MEDIUM' AS severity, 'Weak Crypto / TLS' AS category,
  a.ip, a.ip_int, a.subnet, a.hostname, COALESCE(a.device_role, '') AS device_role,
  CAST(p.port AS INTEGER) AS port,
  'Self-signed TLS certificate (' || p.ssl_common_name || ')' AS finding,
  'Issue trusted internal CA or ACME/Let''s Encrypt certificate for management UI' AS remediation,
  a.last_seen AS seen_ts
FROM ports p
JOIN assets a ON p.host_id = a.latest_host_id
WHERE p.state = 'open'
  AND p.ssl_common_name != '' AND p.ssl_issuer != ''
  AND p.ssl_common_name = p.ssl_issuer

UNION ALL

-- 9a. CRITICAL / HIGH / MEDIUM / LOW: Nuclei Verified Web & Service Findings
SELECT
  CASE lower(nu.severity)
    WHEN 'critical' THEN 1
    WHEN 'high' THEN 2
    WHEN 'medium' THEN 3
    ELSE 4
  END AS sev_rank,
  CASE lower(nu.severity)
    WHEN 'critical' THEN 'CRITICAL'
    WHEN 'high' THEN 'HIGH'
    WHEN 'medium' THEN 'MEDIUM'
    ELSE 'LOW'
  END AS severity,
  'Web / Nuclei' AS category,
  nu.ip,
  COALESCE(NULLIF(nu.ip_int, 0), a.ip_int, 0) AS ip_int,
  COALESCE(NULLIF(nu.subnet, ''), a.subnet, '') AS subnet,
  COALESCE(a.hostname, '') AS hostname,
  COALESCE(a.device_role, '') AS device_role,
  CAST(nu.port AS INTEGER) AS port,
  '[' || nu.template_id || '] ' || nu.template_name ||
    CASE WHEN nu.extracted_results != '' THEN ' (' || substr(nu.extracted_results, 1, 80) || ')' ELSE '' END ||
    ' @ ' || nu.matched_at AS finding,
  COALESCE(
    NULLIF(nu.remediation, ''),
    CASE
      WHEN nu.template_id LIKE '%debug%' THEN 'Disable application debug mode in production (' || nu.matched_at || ')'
      WHEN nu.template_id LIKE '%metrics%' OR nu.template_id LIKE '%pprof%' THEN 'Restrict metrics/debug endpoint to localhost or internal monitoring VLAN'
      WHEN nu.template_id LIKE '%api-exposure%' OR nu.template_id LIKE '%swagger%' THEN 'Require authentication or restrict API/docs endpoint to management network'
      WHEN nu.template_id LIKE '%cors%' THEN 'Restrict Access-Control-Allow-Origin to explicit trusted origins'
      WHEN nu.template_id LIKE '%cookie%' THEN 'Set Secure, HttpOnly, and SameSite flags on session cookies'
      WHEN nu.cve_ids != '' THEN 'Patch/upgrade affected service for ' || nu.cve_ids
      ELSE 'Review and remediate Nuclei finding ' || nu.template_id || ' at ' || nu.matched_at
    END
  ) AS remediation,
  COALESCE(nu.import_ts, a.last_seen, 0) AS seen_ts
FROM nuclei_results nu
LEFT JOIN assets a ON nu.ip = a.ip
WHERE nu.template_id != 'http-missing-security-headers'
  AND (
    lower(nu.severity) IN ('critical', 'high', 'medium', 'low')
    OR nu.template_id IN (
      'cors-misconfig', 'swagger-api', 'redoc-api-docs', 'readme-md',
      'cookies-without-secure', 'cookies-without-httponly', 'weak-csp-detect', 'ssh-sha1-hmac-algo'
    )
  )

UNION ALL

-- 9b. LOW: Legacy Nikto Findings (SPA false positives & header boilerplate filtered out)
SELECT
  4 AS sev_rank,
  'LOW' AS severity,
  'Web / Nikto (Legacy)' AS category,
  n.ip, n.ip_int, n.subnet,
  COALESCE(a.hostname, n.hostname, '') AS hostname,
  COALESCE(a.device_role, '') AS device_role,
  CAST(n.port AS INTEGER) AS port,
  n.vulnerability AS finding,
  'Verify manually (legacy Nikto finding) at ' || COALESCE(NULLIF(n.uri, ''), '/') AS remediation,
  COALESCE(n.import_ts, a.last_seen, 0) AS seen_ts
FROM nikto_results n
LEFT JOIN assets a ON n.ip = a.ip
WHERE lower(n.vulnerability) NOT LIKE '%this might be interesting%'
  AND lower(n.vulnerability) NOT LIKE '%shell history was retrieved%'
  AND lower(n.vulnerability) NOT LIKE '%tomcat manager%'
  AND lower(n.vulnerability) NOT LIKE '%tomcat server status%'
  AND lower(n.vulnerability) NOT LIKE '%jamon - java application monitor%'
  AND lower(n.vulnerability) NOT LIKE '%nokia electronic documentation%'
  AND lower(n.vulnerability) NOT LIKE '%database sql?%'
  AND lower(n.vulnerability) NOT LIKE '%suggested security header missing%'
  AND lower(n.vulnerability) NOT LIKE '%x-frame-options header is deprecated%'
  AND lower(n.vulnerability) NOT LIKE '%the /doc%directory is browsable%'
  AND lower(n.vulnerability) NOT LIKE '%contains authorization information%'
  AND lower(n.vulnerability) NOT LIKE '%allowed http methods: get%'
  AND lower(n.vulnerability) NOT LIKE '%header%'
  AND lower(n.vulnerability) NOT LIKE '%cookie%'

UNION ALL

-- 10. HIGH: End-of-Life (EOL) OS or Software (high/medium confidence only)
SELECT
  2 AS sev_rank,
  'HIGH' AS severity,
  'End-of-Life Software' AS category,
  e.ip, e.ip_int, e.subnet, e.hostname,
  COALESCE(a.device_role, '') AS device_role,
  CAST(e.port AS INTEGER) AS port,
  e.product || ' ' || e.detected_version || ' reached End-of-Life' ||
    CASE WHEN e.eol_date != '' THEN ' on ' || e.eol_date ELSE '' END AS finding,
  'Upgrade ' || e.product || CASE WHEN e.latest_version != '' THEN ' to supported release (latest cycle: ' || e.latest_version || ')' ELSE ' to a vendor-supported release' END AS remediation,
  COALESCE(e.enriched_ts, 0) AS seen_ts
FROM asset_eol e
LEFT JOIN assets a ON e.ip = a.ip
WHERE COALESCE(NULLIF(e.confidence, ''), 'HIGH') IN ('HIGH', 'MEDIUM')
  AND e.eol_status = 'EOL'

UNION ALL

-- 11. CRITICAL: High-Signal Remote Exploitable CVEs (CISA KEV, Verified Remote/Webapp Exploit-DB, or EPSS >= 50%)
SELECT
  1 AS sev_rank,
  'CRITICAL' AS severity,
  'Exploitable CVE (KEV/EDB/EPSS)' AS category,
  c.ip, c.ip_int, c.subnet, c.hostname,
  COALESCE(a.device_role, '') AS device_role,
  CAST(c.port AS INTEGER) AS port,
  c.cve_id || ' [' ||
    TRIM(
      CASE WHEN c.is_kev = 1 THEN 'CISA KEV ' ELSE '' END ||
      CASE WHEN c.has_public_exploit = 1 THEN 'EDB-' || c.edb_ids || ' (' || COALESCE(NULLIF(c.exploit_type, ''), 'exploit') || ') ' ELSE '' END ||
      CASE WHEN c.epss_score >= 0.50 THEN 'EPSS ' || printf('%.1f%%', c.epss_score * 100.0) ELSE '' END
    ) || '] on ' || COALESCE(NULLIF(c.service_info, ''), c.cpe23) AS finding,
  COALESCE(NULLIF(c.kev_action, ''), 'Patch/upgrade ' || COALESCE(NULLIF(c.service_info, ''), c.cpe23) || ' immediately (' || c.reference_url || ')') AS remediation,
  COALESCE(c.enriched_ts, 0) AS seen_ts
FROM asset_cves c
LEFT JOIN assets a ON c.ip = a.ip
WHERE COALESCE(NULLIF(c.confidence, ''), 'HIGH') IN ('VERIFIED', 'HIGH')
  AND COALESCE(c.attack_vector, '') IN ('NETWORK', 'ADJACENT', '')
  AND (
    c.is_kev = 1
    OR (c.has_public_exploit = 1 AND c.exploit_verified = 1 AND c.exploit_type IN ('remote', 'webapps'))
    OR c.epss_score >= 0.50
  )
"""


def materialize_quick_wins(conn):
    """Materialize Dashboard 2 & Dashboard 4 (`quick_wins`) in one indexed bulk insert."""
    cur = conn.cursor()
    cur.execute("DELETE FROM quick_wins")
    cur.execute(_QUICK_WINS_INSERT_SQL)
    return cur.execute("SELECT COUNT(*) FROM quick_wins").fetchone()[0]


def materialize_all(db_path="nmap_results.db", conn=None, rebuild_fts=True):
    """Materialize `exposed_mgmt`, `quick_wins`, and deduplicated `v_search` for sub-second Grafana queries."""
    own_conn = conn is None
    if own_conn:
        conn = sqlite3.connect(db_path, timeout=30.0)
        init_database(db_path, conn=conn)
    t0 = time.monotonic()
    try:
        exposed_cnt = materialize_exposed_mgmt(conn)
        qw_cnt = materialize_quick_wins(conn)
        fts_cnt = rebuild_fts_index(conn) if rebuild_fts else 0
        if own_conn:
            conn.commit()
    finally:
        if own_conn:
            conn.close()
    elapsed = time.monotonic() - t0
    return {
        "exposed_mgmt": exposed_cnt,
        "quick_wins": qw_cnt,
        "fts_hosts": fts_cnt,
        "elapsed_s": round(elapsed, 3),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Materialize indexed exposed_mgmt, quick_wins, and deduplicated v_search tables for fast Grafana dashboards.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--db", default="nmap_results.db", help="Path to SQLite database.")
    parser.add_argument("--skip-fts", action="store_true", help="Skip deduplicated FTS5 v_search rebuild.")
    args = parser.parse_args()

    stats = materialize_all(db_path=args.db, rebuild_fts=not args.skip_fts)
    print(
        f"[+] Materialized dashboard views in {stats['elapsed_s']:.2f}s: "
        f"exposed_mgmt={stats['exposed_mgmt']}, quick_wins={stats['quick_wins']}, "
        f"v_search_hosts={stats['fts_hosts']}"
    )


if __name__ == "__main__":
    main()
