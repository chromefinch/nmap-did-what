#!/usr/bin/env python3
"""
UnifiedSecurityImporter.py — High-performance Nmap (+ Nuclei/Nikto) SQLite importer for Grafana.

Key improvements:
  - Asset inventory table (`assets`) with latest deduplicated state per IP, MAC, vendor, subnet, CPE, first/last seen.
  - Proper Phase 4 + Phase 5 merging: Phase 5 NSE script outputs enrich the existing Phase 4 host/port
    instead of creating duplicate `Unknown`-OS host rows or corrupting port-change deltas.
  - Fast batch directory import (`--dir`) using a single SQLite connection & transaction.
  - Safe schema migration for existing databases + proper indexes and deduplication.
"""

import argparse
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

MIN_OS_CPE_ACCURACY = 95
_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


# ==========================================
# NMAP PARSING LOGIC
# ==========================================
def _parse_table_node(table_node):
    table_content = {}
    direct_elements = {}
    unkeyed_direct_elements = []
    nested_tables_list = []

    for elem_node in table_node.findall("elem"):
        key = elem_node.get("key")
        value = elem_node.text
        if key:
            direct_elements[key] = value
        elif value:
            unkeyed_direct_elements.append(value)

    for sub_table_node in table_node.findall("table"):
        parsed_sub_table = _parse_table_node(sub_table_node)
        if parsed_sub_table:
            nested_tables_list.append(parsed_sub_table)

    table_key = table_node.get("key")

    if table_key:
        current = {}
        if direct_elements:
            current.update(direct_elements)
        if unkeyed_direct_elements:
            if current:
                current["_unkeyed_values"] = unkeyed_direct_elements
            else:
                current = {"_values": unkeyed_direct_elements}
        if nested_tables_list:
            current["tables"] = nested_tables_list
        table_content[table_key] = current
    else:
        if direct_elements:
            table_content.update(direct_elements)
        if unkeyed_direct_elements:
            if table_content:
                table_content["_unkeyed_values"] = unkeyed_direct_elements
            else:
                table_content["_values"] = unkeyed_direct_elements
        if nested_tables_list:
            table_content["tables"] = nested_tables_list

    return table_content


def _parse_script_node(script_node):
    script_info = {
        "id": script_node.get("id"),
        "output": script_node.get("output"),
    }
    direct_elements = {}
    unkeyed_direct_elements = []

    for elem_node in script_node.findall("elem"):
        key = elem_node.get("key")
        value = elem_node.text
        if key:
            direct_elements[key] = value
        elif value:
            unkeyed_direct_elements.append(value)

    if direct_elements:
        script_info["elements"] = direct_elements
        if unkeyed_direct_elements:
            script_info["elements"]["_unkeyed_values"] = unkeyed_direct_elements
    elif unkeyed_direct_elements:
        script_info["elements"] = {"_values": unkeyed_direct_elements}

    tables_data = []
    for table_node in script_node.findall("table"):
        parsed_table = _parse_table_node(table_node)
        if parsed_table:
            tables_data.append(parsed_table)
    if tables_data:
        script_info["tables"] = tables_data

    return script_info


def ip_to_int(ip_str):
    try:
        return int(ipaddress.IPv4Address(ip_str))
    except Exception:
        return 0


def ip_to_subnet24(ip_str):
    try:
        return str(ipaddress.IPv4Network(f"{ip_str}/24", strict=False))
    except Exception:
        return "Unknown"


def parse_subnets_file(filepath):
    """Parse a real VLAN/CIDR list supporting:
      - Plain CIDR:             10.138.128.0/18
      - CSV with label:         10.138.128.0/18,PIA1
      - Inline comment label:   192.168.99.0/24  # Management
    Full-line `#` comments and blank lines are skipped.
    Returns list of (canonical_cidr, label, prefix_len) tuples."""
    entries = []
    seen = set()
    for raw in Path(filepath).read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        label = ""
        if "#" in line:
            left, right = line.split("#", 1)
            line = left.strip()
            label = right.strip()
        if "," in line:
            parts = [p.strip() for p in line.split(",", 1)]
            cidr_tok = parts[0]
            if parts[1] and not label:
                label = parts[1]
        else:
            cidr_tok = line.split()[0]
        try:
            net = ipaddress.IPv4Network(cidr_tok, strict=False)
        except Exception:
            continue
        cidr_str = str(net)
        if cidr_str in seen:
            continue
        seen.add(cidr_str)
        entries.append((cidr_str, label, net.prefixlen))
    return entries


def load_subnet_map(conn):
    """Load real CIDR mappings from `subnet_map`, sorted longest-prefix-first."""
    try:
        rows = conn.execute(
            "SELECT cidr, COALESCE(label, ''), prefix_len FROM subnet_map ORDER BY prefix_len DESC, cidr ASC"
        ).fetchall()
    except sqlite3.OperationalError:
        return []
    out = []
    for cidr_str, label, _ in rows:
        try:
            net = ipaddress.IPv4Network(cidr_str, strict=False)
            display = f"{cidr_str} ({label})" if label else cidr_str
            out.append((net, display))
        except Exception:
            continue
    return out


def resolve_subnet(ip_str, subnet_entries=None):
    """Resolve an IPv4 string to its most-specific real CIDR/VLAN from `subnet_entries`,
    falling back to `/24` when no real CIDR mapping matches."""
    if subnet_entries:
        try:
            addr = ipaddress.IPv4Address(ip_str)
            for net, display in subnet_entries:
                if addr in net:
                    return display
        except Exception:
            pass
    return ip_to_subnet24(ip_str)


def recompute_all_subnets(conn, subnet_entries=None):
    """Re-bucket `subnet` across all inventory, web, CVE, and EOL tables using `subnet_map`."""
    if subnet_entries is None:
        subnet_entries = load_subnet_map(conn)
    if not subnet_entries:
        return 0
    cursor = conn.cursor()
    updated = 0
    for table in ("assets", "hosts", "whatweb_results", "whatweb_technologies", "nuclei_results", "fingerprintx_results", "asset_apps", "nikto_results", "asset_cves", "asset_eol", "exposed_mgmt", "quick_wins"):
        try:
            ips = [r[0] for r in cursor.execute(f"SELECT DISTINCT ip FROM {table} WHERE ip IS NOT NULL AND ip != ''").fetchall()]
        except sqlite3.OperationalError:
            continue
        for ip in ips:
            new_sub = resolve_subnet(ip, subnet_entries)
            cursor.execute(f"UPDATE {table} SET subnet = ? WHERE ip = ? AND COALESCE(subnet, '') != ?", (new_sub, ip, new_sub))
            updated += cursor.rowcount
    return updated


def import_subnets_file(subnets_file, db_path="nmap_results.db", conn=None, recompute=True):
    """Load real VLAN/CIDR definitions from `subnets_file` into `subnet_map` and re-bucket existing rows."""
    entries = parse_subnets_file(subnets_file)
    own_conn = conn is None
    if own_conn:
        conn = sqlite3.connect(db_path, timeout=30.0)
        init_database(db_path, conn=conn)
    try:
        cursor = conn.cursor()
        for cidr_str, label, plen in entries:
            cursor.execute(
                """
                INSERT INTO subnet_map (cidr, label, prefix_len) VALUES (?, ?, ?)
                ON CONFLICT(cidr) DO UPDATE SET label = excluded.label, prefix_len = excluded.prefix_len
                """,
                (cidr_str, label, plen),
            )
        recomputed = recompute_all_subnets(conn) if recompute else 0
        if own_conn:
            conn.commit()
        print(f"[+] Loaded {len(entries)} real CIDR/VLAN definition(s) from {subnets_file} (re-bucketed {recomputed} row(s)).")
        return len(entries)
    finally:
        if own_conn:
            conn.close()


def is_phase5_scan(xml_file=None, command_line=None):
    """Detect whether an Nmap XML is a Phase 5 targeted NSE enrichment scan."""
    name = os.path.basename(str(xml_file or "")).lower()
    if "phase5" in name or "_nse_" in name:
        return True
    cmd = (command_line or "").lower()
    if "--script" in cmd and " -a " not in f" {cmd} " and " -sv" not in f" {cmd} " and " -o " not in f" {cmd} ":
        return True
    return False


def parse_nmap_xml(xml_file):
    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
    except Exception as e:
        print(f"Error parsing Nmap XML {xml_file}: {e}")
        return None

    scan_data = {
        "source_file": str(xml_file),
        "start_time": root.get("start"),
        "command_line": root.get("args"),
        "hosts": [],
    }
    hosts_data = []

    for host_node in root.findall("host"):
        host_info = {
            "starttime": host_node.get("starttime"),
            "endtime": host_node.get("endtime"),
        }

        status_node = host_node.find("status")
        if status_node is not None:
            host_info["status"] = {
                "state": status_node.get("state"),
                "reason": status_node.get("reason"),
                "reason_ttl": status_node.get("reason_ttl"),
            }

        addresses = []
        mac_addr = ""
        vendor = ""
        for addr_node in host_node.findall("address"):
            addr_type = addr_node.get("addrtype")
            addr_val = addr_node.get("addr")
            addr_vendor = addr_node.get("vendor") or ""
            addr_info = {"address": addr_val, "type": addr_type}
            if addr_vendor:
                addr_info["vendor"] = addr_vendor
            addresses.append(addr_info)
            if addr_type == "mac":
                mac_addr = addr_val or ""
                vendor = addr_vendor
        if addresses:
            host_info["addresses"] = addresses
            primary_ip = next((a["address"] for a in addresses if a["type"] in ("ipv4", "ipv6")), None)
            if primary_ip:
                host_info["ip_address"] = primary_ip
        host_info["mac"] = mac_addr
        host_info["vendor"] = vendor

        hostnames_node = host_node.find("hostnames")
        if hostnames_node is not None and hostnames_node.findall("hostname"):
            host_info["hostnames"] = [
                {"name": hn.get("name"), "type": hn.get("type")}
                for hn in hostnames_node.findall("hostname")
            ]

        os_node = host_node.find("os")
        if os_node is not None:
            host_info["os_detection"] = {}
            osmatch_nodes = os_node.findall("osmatch")
            if osmatch_nodes:
                def _acc_int(om):
                    try:
                        return int(om.get("accuracy") or 0)
                    except Exception:
                        return 0

                osmatch_nodes_sorted = sorted(osmatch_nodes, key=_acc_int, reverse=True)
                host_info["os_detection"]["osmatches"] = [
                    {"name": om.get("name"), "accuracy": om.get("accuracy")}
                    for om in osmatch_nodes_sorted
                ]
                top_om = osmatch_nodes_sorted[0]
                top_acc = _acc_int(top_om)
                host_info["os_detection"]["accuracy"] = top_acc
                # Only record OS CPEs from the single highest-accuracy osmatch when confidence >= 95%
                # (prevents Nmap's 5-10 low-confidence OS guesses from flooding CVE/EOL dashboards).
                if top_acc >= MIN_OS_CPE_ACCURACY:
                    os_cpes = []
                    for osclass in top_om.findall("osclass"):
                        for cpe_node in osclass.findall("cpe"):
                            if cpe_node.text and cpe_node.text not in os_cpes:
                                os_cpes.append(cpe_node.text)
                    if os_cpes:
                        host_info["os_detection"]["cpes"] = os_cpes

        ports_info = []
        ports_node = host_node.find("ports")
        if ports_node is not None:
            for port_node in ports_node.findall("port"):
                port_details = {
                    "protocol": port_node.get("protocol"),
                    "portid": port_node.get("portid"),
                }
                state_node = port_node.find("state")
                if state_node is not None:
                    port_details["state"] = state_node.get("state")

                service_node = port_node.find("service")
                if service_node is not None:
                    svc = {
                        "name": service_node.get("name"),
                        "product": service_node.get("product"),
                        "version": service_node.get("version"),
                        "extrainfo": service_node.get("extrainfo"),
                    }
                    svc = {k: v for k, v in svc.items() if v is not None}
                    svc_cpes = [c.text for c in service_node.findall("cpe") if c.text]
                    if svc_cpes:
                        svc["cpes"] = svc_cpes
                    port_details["service"] = svc

                port_scripts_data = []
                for script_node in port_node.findall("script"):
                    parsed_script = _parse_script_node(script_node)
                    if parsed_script:
                        port_scripts_data.append(parsed_script)
                if port_scripts_data:
                    port_details["scripts"] = port_scripts_data
                ports_info.append(port_details)

            host_info["ports_tested"] = 0
            host_info["ports_open"] = 0
            host_info["ports_closed"] = 0
            host_info["ports_filtered"] = 0

            for extra in ports_node.findall("extraports"):
                count = int(extra.get("count", 0))
                state = extra.get("state", "")
                if state == "closed":
                    host_info["ports_closed"] += count
                elif state == "filtered":
                    host_info["ports_filtered"] += count
                host_info["ports_tested"] += count

            for p in ports_info:
                st = p.get("state", "")
                if st == "open":
                    host_info["ports_open"] += 1
                elif st == "closed":
                    host_info["ports_closed"] += 1
                elif st == "filtered":
                    host_info["ports_filtered"] += 1
                host_info["ports_tested"] += 1

        if ports_info:
            host_info["ports"] = ports_info

        hostscript_node = host_node.find("hostscript")
        if hostscript_node is not None:
            hscripts = []
            for script_node in hostscript_node.findall("script"):
                parsed_script = _parse_script_node(script_node)
                if parsed_script:
                    hscripts.append(parsed_script)
            if hscripts:
                host_info["hostscripts"] = hscripts

        if host_info.get("ip_address"):
            hosts_data.append(host_info)

    runstats = root.find("runstats")
    if runstats is not None:
        finished = runstats.find("finished")
        if finished is not None:
            scan_data["elapsed_time"] = float(finished.get("elapsed", 0))
        hosts_stat = runstats.find("hosts")
        if hosts_stat is not None:
            scan_data["total_hosts"] = int(hosts_stat.get("up", 0))

    scan_data["hosts"] = hosts_data
    return scan_data


# ==========================================
# UNIFIED DATABASE LOGIC
# ==========================================
def _ensure_column(cursor, table, column, col_def):
    existing = {row[1] for row in cursor.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in existing:
        cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")


def init_database(db_path="nmap_results.db", conn=None):
    """Initialize and migrate the SQLite database schema + indexes."""
    own_conn = conn is None
    if own_conn:
        conn = sqlite3.connect(db_path, timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    cursor = conn.cursor()
    subnet_entries = load_subnet_map(conn)

    cursor.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            start_time INTEGER,
            elapsed_time REAL,
            total_open_ports INTEGER,
            total_hosts INTEGER,
            command_line TEXT,
            scan_phase TEXT DEFAULT 'phase4',
            import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS subnet_map (
            cidr TEXT PRIMARY KEY,
            label TEXT DEFAULT '',
            prefix_len INTEGER DEFAULT 24
        );

        CREATE TABLE IF NOT EXISTS hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            ip TEXT,
            ip_int INTEGER,
            subnet TEXT,
            hostname TEXT,
            mac TEXT DEFAULT '',
            vendor TEXT DEFAULT '',
            os TEXT,
            os_cpe TEXT DEFAULT '',
            os_accuracy INTEGER DEFAULT 0,
            start_time INTEGER,
            end_time INTEGER,
            ports_tested INTEGER,
            ports_open INTEGER,
            ports_closed INTEGER,
            ports_filtered INTEGER,
            status TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id)
        );

        CREATE TABLE IF NOT EXISTS assets (
            ip TEXT PRIMARY KEY,
            ip_int INTEGER,
            subnet TEXT,
            hostname TEXT DEFAULT '',
            mac TEXT DEFAULT '',
            vendor TEXT DEFAULT '',
            os TEXT DEFAULT 'Unknown',
            os_cpe TEXT DEFAULT '',
            os_accuracy INTEGER DEFAULT 0,
            device_role TEXT DEFAULT '',
            detected_apps TEXT DEFAULT '',
            identity_confidence TEXT DEFAULT '',
            identity_source TEXT DEFAULT '',
            status TEXT DEFAULT 'up',
            latest_host_id INTEGER,
            latest_scan_id INTEGER,
            ports_tested INTEGER DEFAULT 0,
            ports_open INTEGER DEFAULT 0,
            ports_closed INTEGER DEFAULT 0,
            ports_filtered INTEGER DEFAULT 0,
            first_seen INTEGER,
            last_seen INTEGER,
            FOREIGN KEY(latest_host_id) REFERENCES hosts(id),
            FOREIGN KEY(latest_scan_id) REFERENCES scans(id)
        );

        CREATE TABLE IF NOT EXISTS ports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host_id INTEGER,
            port INTEGER,
            protocol TEXT,
            state TEXT,
            state_change TEXT,
            service_info TEXT,
            cpe TEXT DEFAULT '',
            http_title TEXT,
            ssl_common_name TEXT,
            ssl_issuer TEXT,
            FOREIGN KEY(host_id) REFERENCES hosts(id)
        );

        CREATE TABLE IF NOT EXISTS script_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            port_id INTEGER,
            script_id TEXT,
            output TEXT,
            FOREIGN KEY(port_id) REFERENCES ports(id)
        );

        CREATE TABLE IF NOT EXISTS nuclei_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT,
            ip TEXT,
            ip_int INTEGER DEFAULT 0,
            subnet TEXT DEFAULT '',
            port INTEGER DEFAULT 0,
            template_id TEXT,
            template_name TEXT,
            matcher_name TEXT DEFAULT '',
            severity TEXT,
            tags TEXT DEFAULT '',
            matched_at TEXT,
            description TEXT,
            remediation TEXT DEFAULT '',
            extracted_results TEXT DEFAULT '',
            cve_ids TEXT DEFAULT '',
            import_ts INTEGER,
            import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS nikto_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            ip_int INTEGER DEFAULT 0,
            subnet TEXT DEFAULT '',
            hostname TEXT,
            port INTEGER,
            url TEXT DEFAULT '',
            finding_id TEXT DEFAULT '',
            method TEXT DEFAULT '',
            uri TEXT DEFAULT '',
            vulnerability TEXT,
            import_ts INTEGER,
            import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS whatweb_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            ip_int INTEGER DEFAULT 0,
            subnet TEXT DEFAULT '',
            port INTEGER,
            url TEXT UNIQUE,
            http_status INTEGER DEFAULT 0,
            title TEXT DEFAULT '',
            technologies TEXT DEFAULT '',
            plugins_json TEXT DEFAULT '{}',
            import_ts INTEGER,
            import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS whatweb_technologies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            whatweb_id INTEGER,
            ip TEXT,
            subnet TEXT DEFAULT '',
            technology TEXT,
            version TEXT DEFAULT '',
            FOREIGN KEY(whatweb_id) REFERENCES whatweb_results(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS fingerprintx_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            ip_int INTEGER DEFAULT 0,
            subnet TEXT DEFAULT '',
            port INTEGER DEFAULT 0,
            transport TEXT DEFAULT 'tcp',
            protocol TEXT DEFAULT '',
            version TEXT DEFAULT '',
            tls INTEGER DEFAULT 0,
            banner TEXT DEFAULT '',
            metadata_json TEXT DEFAULT '{}',
            import_ts INTEGER,
            import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS asset_apps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            ip_int INTEGER DEFAULT 0,
            subnet TEXT DEFAULT '',
            port INTEGER DEFAULT 0,
            app_name TEXT DEFAULT '',
            app_category TEXT DEFAULT '',
            version TEXT DEFAULT '',
            confidence TEXT DEFAULT '',
            source TEXT DEFAULT '',
            url TEXT DEFAULT '',
            updated_ts INTEGER
        );

        CREATE TABLE IF NOT EXISTS gowitness_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            ip TEXT,
            response_code INTEGER,
            title TEXT,
            screenshot_file TEXT,
            import_ts INTEGER,
            import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS cisa_kev (
            cve_id TEXT PRIMARY KEY,
            vendor_project TEXT DEFAULT '',
            product TEXT DEFAULT '',
            vulnerability_name TEXT DEFAULT '',
            date_added TEXT DEFAULT '',
            due_date TEXT DEFAULT '',
            known_ransomware_use TEXT DEFAULT '',
            required_action TEXT DEFAULT '',
            short_description TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS cve_catalog (
            cve_id TEXT PRIMARY KEY,
            cvss_score REAL DEFAULT 0.0,
            cvss_version TEXT DEFAULT '',
            severity TEXT DEFAULT 'UNKNOWN',
            description TEXT DEFAULT '',
            published_date TEXT DEFAULT '',
            reference_url TEXT DEFAULT '',
            is_kev INTEGER DEFAULT 0,
            kev_ransomware TEXT DEFAULT '',
            kev_due_date TEXT DEFAULT '',
            kev_action TEXT DEFAULT '',
            epss_score REAL DEFAULT 0.0,
            epss_percentile REAL DEFAULT 0.0,
            has_public_exploit INTEGER DEFAULT 0,
            edb_ids TEXT DEFAULT '',
            exploit_type TEXT DEFAULT '',
            exploit_verified INTEGER DEFAULT 0,
            advisory_source TEXT DEFAULT 'NVD',
            attack_vector TEXT DEFAULT '',
            cvss_vector TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS cpe_cache_meta (
            cpe23 TEXT PRIMARY KEY,
            cve_count INTEGER DEFAULT 0,
            fetched_at INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS cpe_cve_map (
            cpe23 TEXT,
            cve_id TEXT,
            PRIMARY KEY(cpe23, cve_id)
        );

        CREATE TABLE IF NOT EXISTS exploitdb_catalog (
            edb_id INTEGER,
            cve_id TEXT,
            description TEXT DEFAULT '',
            exploit_type TEXT DEFAULT '',
            platform TEXT DEFAULT '',
            verified INTEGER DEFAULT 0,
            date_published TEXT DEFAULT '',
            file_path TEXT DEFAULT '',
            PRIMARY KEY(edb_id, cve_id)
        );

        CREATE TABLE IF NOT EXISTS epss_scores (
            cve_id TEXT PRIMARY KEY,
            epss_score REAL DEFAULT 0.0,
            epss_percentile REAL DEFAULT 0.0,
            score_date TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS osv_cache_meta (
            pkg_key TEXT PRIMARY KEY,
            vuln_count INTEGER DEFAULT 0,
            fetched_at INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS osv_vuln_map (
            pkg_key TEXT,
            cve_id TEXT,
            PRIMARY KEY(pkg_key, cve_id)
        );

        CREATE TABLE IF NOT EXISTS asset_cves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            ip_int INTEGER DEFAULT 0,
            subnet TEXT DEFAULT '',
            hostname TEXT DEFAULT '',
            port INTEGER DEFAULT 0,
            service_info TEXT DEFAULT '',
            cpe22 TEXT DEFAULT '',
            cpe23 TEXT DEFAULT '',
            cve_id TEXT,
            cvss_score REAL DEFAULT 0.0,
            severity TEXT DEFAULT 'UNKNOWN',
            is_kev INTEGER DEFAULT 0,
            kev_ransomware TEXT DEFAULT '',
            epss_score REAL DEFAULT 0.0,
            epss_percentile REAL DEFAULT 0.0,
            has_public_exploit INTEGER DEFAULT 0,
            edb_ids TEXT DEFAULT '',
            exploit_type TEXT DEFAULT '',
            exploit_verified INTEGER DEFAULT 0,
            advisory_source TEXT DEFAULT 'NVD',
            description TEXT DEFAULT '',
            kev_action TEXT DEFAULT '',
            reference_url TEXT DEFAULT '',
            source TEXT DEFAULT 'nmap-cpe',
            confidence TEXT DEFAULT 'HIGH',
            confidence_reason TEXT DEFAULT '',
            attack_vector TEXT DEFAULT '',
            enriched_ts INTEGER DEFAULT 0,
            UNIQUE(ip, port, cpe23, cve_id)
        );

        CREATE TABLE IF NOT EXISTS eol_cache_meta (
            product TEXT PRIMARY KEY,
            cycle_count INTEGER DEFAULT 0,
            fetched_at INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS eol_cycles (
            product TEXT,
            cycle TEXT,
            release_date TEXT DEFAULT '',
            eol_date TEXT DEFAULT '',
            is_eol_flag INTEGER DEFAULT 0,
            latest TEXT DEFAULT '',
            lts INTEGER DEFAULT 0,
            support_date TEXT DEFAULT '',
            PRIMARY KEY(product, cycle)
        );

        CREATE TABLE IF NOT EXISTS asset_eol (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            ip_int INTEGER DEFAULT 0,
            subnet TEXT DEFAULT '',
            hostname TEXT DEFAULT '',
            port INTEGER DEFAULT 0,
            source TEXT DEFAULT '',
            product TEXT,
            detected_version TEXT DEFAULT '',
            matched_cycle TEXT DEFAULT '',
            eol_status TEXT DEFAULT 'UNKNOWN',
            eol_date TEXT DEFAULT '',
            latest_version TEXT DEFAULT '',
            days_to_eol INTEGER,
            lts INTEGER DEFAULT 0,
            service_info TEXT DEFAULT '',
            confidence TEXT DEFAULT 'HIGH',
            confidence_reason TEXT DEFAULT '',
            enriched_ts INTEGER DEFAULT 0,
            UNIQUE(ip, port, product, detected_version)
        );

        CREATE TABLE IF NOT EXISTS exposed_mgmt (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            cat_rank INTEGER DEFAULT 8,
            ip TEXT NOT NULL,
            ip_int INTEGER DEFAULT 0,
            subnet TEXT DEFAULT '',
            hostname TEXT DEFAULT '',
            vendor TEXT DEFAULT '',
            device_role TEXT DEFAULT '',
            port INTEGER DEFAULT 0,
            protocol TEXT DEFAULT 'tcp',
            service_info TEXT DEFAULT '',
            title_or_evidence TEXT DEFAULT '',
            remediation TEXT DEFAULT '',
            last_seen INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS quick_wins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sev_rank INTEGER DEFAULT 4,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            ip TEXT NOT NULL,
            ip_int INTEGER DEFAULT 0,
            subnet TEXT DEFAULT '',
            hostname TEXT DEFAULT '',
            device_role TEXT DEFAULT '',
            port INTEGER DEFAULT 0,
            finding TEXT DEFAULT '',
            remediation TEXT DEFAULT '',
            seen_ts INTEGER DEFAULT 0
        );
        """
    )

    # Safe migrations for pre-existing databases
    _ensure_column(cursor, "scans", "scan_phase", "TEXT DEFAULT 'phase4'")
    _ensure_column(cursor, "hosts", "subnet", "TEXT DEFAULT ''")
    _ensure_column(cursor, "hosts", "mac", "TEXT DEFAULT ''")
    _ensure_column(cursor, "hosts", "vendor", "TEXT DEFAULT ''")
    _ensure_column(cursor, "hosts", "os_cpe", "TEXT DEFAULT ''")
    _ensure_column(cursor, "hosts", "os_accuracy", "INTEGER DEFAULT 0")
    _ensure_column(cursor, "assets", "os_accuracy", "INTEGER DEFAULT 0")
    _ensure_column(cursor, "assets", "device_role", "TEXT DEFAULT ''")
    _ensure_column(cursor, "assets", "detected_apps", "TEXT DEFAULT ''")
    _ensure_column(cursor, "assets", "identity_confidence", "TEXT DEFAULT ''")
    _ensure_column(cursor, "assets", "identity_source", "TEXT DEFAULT ''")
    _ensure_column(cursor, "ports", "cpe", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nuclei_results", "ip_int", "INTEGER DEFAULT 0")
    _ensure_column(cursor, "nuclei_results", "subnet", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nuclei_results", "port", "INTEGER DEFAULT 0")
    _ensure_column(cursor, "nuclei_results", "matcher_name", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nuclei_results", "tags", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nuclei_results", "remediation", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nuclei_results", "extracted_results", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nuclei_results", "cve_ids", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nuclei_results", "import_ts", "INTEGER")
    _ensure_column(cursor, "cve_catalog", "epss_score", "REAL DEFAULT 0.0")
    _ensure_column(cursor, "cve_catalog", "epss_percentile", "REAL DEFAULT 0.0")
    _ensure_column(cursor, "cve_catalog", "has_public_exploit", "INTEGER DEFAULT 0")
    _ensure_column(cursor, "cve_catalog", "edb_ids", "TEXT DEFAULT ''")
    _ensure_column(cursor, "cve_catalog", "exploit_type", "TEXT DEFAULT ''")
    _ensure_column(cursor, "cve_catalog", "exploit_verified", "INTEGER DEFAULT 0")
    _ensure_column(cursor, "cve_catalog", "advisory_source", "TEXT DEFAULT 'NVD'")
    _ensure_column(cursor, "cve_catalog", "attack_vector", "TEXT DEFAULT ''")
    _ensure_column(cursor, "cve_catalog", "cvss_vector", "TEXT DEFAULT ''")
    _ensure_column(cursor, "asset_cves", "source", "TEXT DEFAULT 'nmap-cpe'")
    _ensure_column(cursor, "asset_cves", "confidence", "TEXT DEFAULT 'HIGH'")
    _ensure_column(cursor, "asset_cves", "confidence_reason", "TEXT DEFAULT ''")
    _ensure_column(cursor, "asset_cves", "attack_vector", "TEXT DEFAULT ''")
    _ensure_column(cursor, "asset_eol", "confidence", "TEXT DEFAULT 'HIGH'")
    _ensure_column(cursor, "asset_eol", "confidence_reason", "TEXT DEFAULT ''")
    _ensure_column(cursor, "asset_cves", "epss_score", "REAL DEFAULT 0.0")
    _ensure_column(cursor, "asset_cves", "epss_percentile", "REAL DEFAULT 0.0")
    _ensure_column(cursor, "asset_cves", "has_public_exploit", "INTEGER DEFAULT 0")
    _ensure_column(cursor, "asset_cves", "edb_ids", "TEXT DEFAULT ''")
    _ensure_column(cursor, "asset_cves", "exploit_type", "TEXT DEFAULT ''")
    _ensure_column(cursor, "asset_cves", "exploit_verified", "INTEGER DEFAULT 0")
    _ensure_column(cursor, "asset_cves", "advisory_source", "TEXT DEFAULT 'NVD'")
    _ensure_column(cursor, "nikto_results", "ip_int", "INTEGER DEFAULT 0")
    _ensure_column(cursor, "nikto_results", "subnet", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nikto_results", "url", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nikto_results", "finding_id", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nikto_results", "method", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nikto_results", "uri", "TEXT DEFAULT ''")
    _ensure_column(cursor, "nikto_results", "import_ts", "INTEGER")
    _ensure_column(cursor, "gowitness_results", "import_ts", "INTEGER")

    # Deduplicate legacy rows ONLY when the corresponding UNIQUE index is missing or needs upgrading
    # (skips expensive full-table scans on already-migrated 5,000+ asset databases!)
    existing_indexes = {
        r[0] for r in cursor.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
    }
    if "idx_scripts_unique" not in existing_indexes:
        cursor.execute(
            "DELETE FROM script_results WHERE id NOT IN (SELECT MAX(id) FROM script_results GROUP BY port_id, script_id)"
        )

    nuc_idx_cols = [r[2] for r in cursor.execute("PRAGMA index_info(idx_nuclei_dedup)").fetchall()]
    need_nuclei_dedup = ("idx_nuclei_dedup" not in existing_indexes) or (nuc_idx_cols and "matcher_name" not in nuc_idx_cols)
    if nuc_idx_cols and "matcher_name" not in nuc_idx_cols:
        cursor.execute("DROP INDEX IF EXISTS idx_nuclei_dedup")
    if need_nuclei_dedup:
        cursor.execute(
            "DELETE FROM nuclei_results WHERE id NOT IN (SELECT MAX(id) FROM nuclei_results GROUP BY target, template_id, matched_at, COALESCE(matcher_name, ''))"
        )
    # Backfill ip_int & subnet on legacy nuclei_results rows
    for nid, nip in cursor.execute("SELECT id, ip FROM nuclei_results WHERE ip IS NOT NULL AND ip != '' AND (subnet IS NULL OR subnet = '')").fetchall():
        cursor.execute(
            "UPDATE nuclei_results SET ip_int = ?, subnet = ? WHERE id = ?",
            (ip_to_int(nip), ip_to_subnet24(nip), nid),
        )

    nk_idx_cols = [r[2] for r in cursor.execute("PRAGMA index_info(idx_nikto_dedup)").fetchall()]
    need_nikto_dedup = ("idx_nikto_dedup" not in existing_indexes) or (nk_idx_cols and "uri" not in nk_idx_cols)
    if nk_idx_cols and "uri" not in nk_idx_cols:
        cursor.execute("DROP INDEX IF EXISTS idx_nikto_dedup")
    if need_nikto_dedup:
        cursor.execute(
            "DELETE FROM nikto_results WHERE id NOT IN (SELECT MAX(id) FROM nikto_results GROUP BY ip, port, COALESCE(uri, ''), vulnerability)"
        )

    # Backfill `subnet` on legacy hosts and populate `assets` if migrating an existing pre-assets DB
    missing_subnet_rows = cursor.execute(
        "SELECT id, ip FROM hosts WHERE subnet IS NULL OR subnet = ''"
    ).fetchall()
    for hid, hip in missing_subnet_rows:
        cursor.execute("UPDATE hosts SET subnet = ? WHERE id = ?", (ip_to_subnet24(hip), hid))

    legacy_ips = cursor.execute(
        """
        SELECT h.ip, h.ip_int, h.subnet, h.hostname, h.mac, h.vendor, h.os, h.os_cpe,
               h.status, h.id,
               CASE WHEN EXISTS (SELECT 1 FROM scans s WHERE s.id = h.scan_id) THEN h.scan_id ELSE NULL END,
               h.ports_tested, h.ports_open, h.ports_closed,
               h.ports_filtered, h.start_time, h.end_time
        FROM hosts h
        WHERE h.id IN (SELECT MAX(id) FROM hosts GROUP BY ip)
          AND h.ip NOT IN (SELECT ip FROM assets)
        """
    ).fetchall()
    for row in legacy_ips:
        cursor.execute(
            """
            INSERT OR IGNORE INTO assets (
                ip, ip_int, subnet, hostname, mac, vendor, os, os_cpe, status,
                latest_host_id, latest_scan_id, ports_tested, ports_open, ports_closed, ports_filtered,
                first_seen, last_seen
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            row,
        )

    # Indexes & FTS5 search table
    cursor.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_scans_dedup ON scans(start_time, command_line);
        CREATE INDEX IF NOT EXISTS idx_hosts_ip ON hosts(ip);
        CREATE INDEX IF NOT EXISTS idx_hosts_ip_int ON hosts(ip_int);
        CREATE INDEX IF NOT EXISTS idx_hosts_scan_id ON hosts(scan_id);
        CREATE INDEX IF NOT EXISTS idx_hosts_time ON hosts(start_time, end_time);
        CREATE INDEX IF NOT EXISTS idx_hosts_subnet ON hosts(subnet);
        CREATE INDEX IF NOT EXISTS idx_assets_subnet ON assets(subnet);
        CREATE INDEX IF NOT EXISTS idx_assets_role ON assets(device_role);
        CREATE INDEX IF NOT EXISTS idx_assets_last_seen ON assets(last_seen);
        CREATE INDEX IF NOT EXISTS idx_assets_ip_int ON assets(ip_int);
        CREATE INDEX IF NOT EXISTS idx_assets_latest_host_id ON assets(latest_host_id);
        CREATE INDEX IF NOT EXISTS idx_ports_host_id ON ports(host_id);
        CREATE INDEX IF NOT EXISTS idx_ports_host_state ON ports(host_id, state);
        CREATE INDEX IF NOT EXISTS idx_ports_state ON ports(state);
        CREATE INDEX IF NOT EXISTS idx_ports_port ON ports(port);
        CREATE INDEX IF NOT EXISTS idx_scripts_port_id ON script_results(port_id);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_scripts_unique ON script_results(port_id, script_id);
        CREATE INDEX IF NOT EXISTS idx_nuclei_ip ON nuclei_results(ip);
        CREATE INDEX IF NOT EXISTS idx_nuclei_ip_port ON nuclei_results(ip, port);
        CREATE INDEX IF NOT EXISTS idx_nuclei_subnet ON nuclei_results(subnet);
        CREATE INDEX IF NOT EXISTS idx_nuclei_severity ON nuclei_results(severity);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_nuclei_dedup ON nuclei_results(target, template_id, matched_at, matcher_name);
        CREATE INDEX IF NOT EXISTS idx_fpx_ip ON fingerprintx_results(ip);
        CREATE INDEX IF NOT EXISTS idx_fpx_ip_port ON fingerprintx_results(ip, port);
        CREATE INDEX IF NOT EXISTS idx_fpx_subnet ON fingerprintx_results(subnet);
        CREATE INDEX IF NOT EXISTS idx_fpx_protocol ON fingerprintx_results(protocol);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_fpx_dedup ON fingerprintx_results(ip, port, transport, protocol);
        CREATE INDEX IF NOT EXISTS idx_asset_apps_ip ON asset_apps(ip);
        CREATE INDEX IF NOT EXISTS idx_asset_apps_subnet ON asset_apps(subnet);
        CREATE INDEX IF NOT EXISTS idx_asset_apps_cat ON asset_apps(app_category);
        CREATE INDEX IF NOT EXISTS idx_asset_apps_name ON asset_apps(app_name);
        CREATE INDEX IF NOT EXISTS idx_nikto_ip ON nikto_results(ip);
        CREATE INDEX IF NOT EXISTS idx_nikto_subnet ON nikto_results(subnet);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_nikto_dedup ON nikto_results(ip, port, uri, vulnerability);
        CREATE INDEX IF NOT EXISTS idx_whatweb_ip ON whatweb_results(ip);
        CREATE INDEX IF NOT EXISTS idx_whatweb_ip_port ON whatweb_results(ip, port);
        CREATE INDEX IF NOT EXISTS idx_whatweb_subnet ON whatweb_results(subnet);
        CREATE INDEX IF NOT EXISTS idx_whatweb_last ON whatweb_results(import_ts);
        CREATE INDEX IF NOT EXISTS idx_wwtech_whatweb_id ON whatweb_technologies(whatweb_id);
        CREATE INDEX IF NOT EXISTS idx_wwtech_tech ON whatweb_technologies(technology);
        CREATE INDEX IF NOT EXISTS idx_wwtech_subnet ON whatweb_technologies(subnet);
        CREATE INDEX IF NOT EXISTS idx_asset_cves_ip ON asset_cves(ip);
        CREATE INDEX IF NOT EXISTS idx_asset_cves_subnet ON asset_cves(subnet);
        CREATE INDEX IF NOT EXISTS idx_asset_cves_severity ON asset_cves(severity);
        CREATE INDEX IF NOT EXISTS idx_asset_cves_kev ON asset_cves(is_kev);
        CREATE INDEX IF NOT EXISTS idx_asset_cves_cvss ON asset_cves(cvss_score);
        CREATE INDEX IF NOT EXISTS idx_asset_cves_cve ON asset_cves(cve_id);
        CREATE INDEX IF NOT EXISTS idx_asset_cves_exploit ON asset_cves(has_public_exploit);
        CREATE INDEX IF NOT EXISTS idx_asset_cves_epss ON asset_cves(epss_score);
        CREATE INDEX IF NOT EXISTS idx_asset_cves_conf_av ON asset_cves(confidence, attack_vector);
        CREATE INDEX IF NOT EXISTS idx_exploitdb_cve ON exploitdb_catalog(cve_id);
        CREATE INDEX IF NOT EXISTS idx_cpe_map_cpe ON cpe_cve_map(cpe23);
        CREATE INDEX IF NOT EXISTS idx_osv_map_pkg ON osv_vuln_map(pkg_key);
        CREATE INDEX IF NOT EXISTS idx_eol_cycles_product ON eol_cycles(product);
        CREATE INDEX IF NOT EXISTS idx_asset_eol_ip ON asset_eol(ip);
        CREATE INDEX IF NOT EXISTS idx_asset_eol_subnet ON asset_eol(subnet);
        CREATE INDEX IF NOT EXISTS idx_asset_eol_status ON asset_eol(eol_status);
        CREATE INDEX IF NOT EXISTS idx_asset_eol_status_conf ON asset_eol(eol_status, confidence);
        CREATE INDEX IF NOT EXISTS idx_asset_eol_product ON asset_eol(product);
        CREATE INDEX IF NOT EXISTS idx_exposed_mgmt_subnet_cat ON exposed_mgmt(subnet, category);
        CREATE INDEX IF NOT EXISTS idx_exposed_mgmt_cat_rank ON exposed_mgmt(category, cat_rank);
        CREATE INDEX IF NOT EXISTS idx_exposed_mgmt_ip ON exposed_mgmt(ip);
        CREATE INDEX IF NOT EXISTS idx_exposed_mgmt_port ON exposed_mgmt(port);
        CREATE INDEX IF NOT EXISTS idx_exposed_mgmt_seen ON exposed_mgmt(last_seen);
        CREATE INDEX IF NOT EXISTS idx_quick_wins_ip_sev ON quick_wins(ip, sev_rank);
        CREATE INDEX IF NOT EXISTS idx_quick_wins_subnet_sev ON quick_wins(subnet, severity);
        CREATE INDEX IF NOT EXISTS idx_quick_wins_sev ON quick_wins(severity, sev_rank);
        CREATE INDEX IF NOT EXISTS idx_quick_wins_cat ON quick_wins(category);
        CREATE INDEX IF NOT EXISTS idx_quick_wins_seen ON quick_wins(seen_ts);
        CREATE VIRTUAL TABLE IF NOT EXISTS v_search USING fts5(host_id UNINDEXED, content);
        """
    )

    if own_conn:
        conn.commit()
        conn.close()


def rebuild_fts_index(conn):
    """Rebuild FTS5 `v_search` cleanly with exactly ONE deduplicated document per asset.
    Eliminates unbounded FTS5 bloat across repeated enrichment/identification runs."""
    cur = conn.cursor()
    docs_by_host = {}  # host_id -> list[str]
    host_id_by_ip = {}

    for hid, ip, subnet, hostname, mac, vendor, os_name, role, apps, conf in cur.execute(
        """
        SELECT latest_host_id, COALESCE(ip, ''), COALESCE(subnet, ''), COALESCE(hostname, ''),
               COALESCE(mac, ''), COALESCE(vendor, ''), COALESCE(os, ''),
               COALESCE(device_role, ''), COALESCE(detected_apps, ''), COALESCE(identity_confidence, '')
        FROM assets
        WHERE latest_host_id IS NOT NULL
        """
    ).fetchall():
        host_id_by_ip[ip] = hid
        parts = [p for p in (ip, subnet, hostname, mac, vendor, os_name, role, apps, conf) if p]
        docs_by_host[hid] = parts

    for hid, port, svc, cpe, title, cn, iss in cur.execute(
        """
        SELECT p.host_id, p.port, COALESCE(p.service_info, ''), COALESCE(p.cpe, ''),
               COALESCE(p.http_title, ''), COALESCE(p.ssl_common_name, ''), COALESCE(p.ssl_issuer, '')
        FROM ports p
        JOIN assets a ON p.host_id = a.latest_host_id
        WHERE p.state = 'open'
        """
    ).fetchall():
        bucket = docs_by_host.get(hid)
        if bucket is not None:
            bucket.extend(x for x in (str(port), svc, cpe, title, cn, iss) if x)

    for hid, sid, out in cur.execute(
        """
        SELECT p.host_id, COALESCE(sr.script_id, ''), substr(COALESCE(sr.output, ''), 1, 512)
        FROM script_results sr
        JOIN ports p ON sr.port_id = p.id
        JOIN assets a ON p.host_id = a.latest_host_id
        WHERE p.state = 'open'
        """
    ).fetchall():
        bucket = docs_by_host.get(hid)
        if bucket is not None:
            if sid:
                bucket.append(sid)
            if out:
                bucket.append(out)

    for tbl_sql in (
        "SELECT ip, COALESCE(title, '') || ' ' || COALESCE(technologies, '') FROM whatweb_results",
        "SELECT ip, COALESCE(template_id, '') || ' ' || COALESCE(template_name, '') || ' ' || COALESCE(matcher_name, '') FROM nuclei_results WHERE template_id != 'http-missing-security-headers'",
        "SELECT ip, COALESCE(protocol, '') || ' ' || COALESCE(version, '') || ' ' || substr(COALESCE(banner, ''), 1, 200) FROM fingerprintx_results",
        "SELECT ip, COALESCE(app_name, '') || ' ' || COALESCE(app_category, '') || ' ' || COALESCE(version, '') FROM asset_apps",
        "SELECT ip, COALESCE(cve_id, '') FROM asset_cves",
    ):
        try:
            for ip, tok in cur.execute(tbl_sql).fetchall():
                hid = host_id_by_ip.get(ip)
                if hid is not None and tok and tok.strip():
                    docs_by_host[hid].append(tok.strip())
        except sqlite3.OperationalError:
            pass

    cur.execute("DELETE FROM v_search")
    batch = [(hid, " ".join(parts)) for hid, parts in docs_by_host.items() if parts]
    if batch:
        cur.executemany("INSERT INTO v_search (host_id, content) VALUES (?, ?)", batch)
    return len(batch)


def _extract_script_metadata(scripts):
    """Extract (http_title, ssl_common_name, ssl_issuer, [(sid, out), ...]) from parsed scripts."""
    http_title = ""
    ssl_common_name = ""
    ssl_issuer = ""
    rows = []
    for script in scripts or []:
        sid = script.get("id") or ""
        out = script.get("output") or ""
        if sid and out:
            rows.append((sid, out))
        if sid == "http-title":
            elems = script.get("elements", {})
            http_title = elems["title"] if isinstance(elems, dict) and "title" in elems else out
        elif sid == "ssl-cert":
            for t in script.get("tables", []) if isinstance(script.get("tables"), list) else []:
                if "subject" in t and isinstance(t["subject"], dict):
                    ssl_common_name = t["subject"].get("commonName", "") or ssl_common_name
                if "issuer" in t and isinstance(t["issuer"], dict):
                    ssl_issuer = t["issuer"].get("commonName", "") or ssl_issuer
    return http_title, ssl_common_name, ssl_issuer, rows


def _attach_hostscripts(cursor, host_id, hostscripts):
    """Attach Nmap <hostscript> outputs (e.g., smb-os-discovery, smb-protocols, smb-security-mode)
    onto the host's matching open SMB/NetBIOS port (445/139) or first open port so Dashboard 2/4
    and enrichers see them without creating fake ports."""
    if not hostscripts:
        return []
    fts_tokens = []
    # Pick target port_id for SMB/NetBIOS scripts (prefer 445, then 139, then first open port)
    smb_port = cursor.execute(
        "SELECT id FROM ports WHERE host_id = ? AND state = 'open' AND CAST(port AS INTEGER) IN (445, 139) "
        "ORDER BY CASE CAST(port AS INTEGER) WHEN 445 THEN 0 ELSE 1 END LIMIT 1",
        (host_id,),
    ).fetchone()
    any_port = smb_port or cursor.execute(
        "SELECT id FROM ports WHERE host_id = ? AND state = 'open' ORDER BY CAST(port AS INTEGER) ASC LIMIT 1",
        (host_id,),
    ).fetchone()
    if not any_port:
        return []

    for script in hostscripts:
        sid = script.get("id") or ""
        out = script.get("output") or ""
        if not sid or not out:
            continue
        target_port_id = smb_port[0] if (smb_port and (sid.startswith("smb") or sid.startswith("nbstat"))) else any_port[0]
        cursor.execute(
            """
            INSERT INTO script_results (port_id, script_id, output) VALUES (?, ?, ?)
            ON CONFLICT(port_id, script_id) DO UPDATE SET output = excluded.output
            """,
            (target_port_id, sid, out),
        )
        fts_tokens.append(f"{sid} {out}")
    return fts_tokens


def _upsert_asset(cursor, host_row):
    """Upsert deduplicated current asset inventory row, preserving first_seen & non-empty fields."""
    existing = cursor.execute(
        "SELECT hostname, mac, vendor, os, os_cpe, os_accuracy, first_seen, last_seen FROM assets WHERE ip = ?",
        (host_row["ip"],),
    ).fetchone()

    hostname = host_row["hostname"]
    mac = host_row["mac"]
    vendor = host_row["vendor"]
    os_name = host_row["os"]
    os_cpe = host_row["os_cpe"]
    os_accuracy = int(host_row.get("os_accuracy") or 0)
    first_seen = host_row["start_time"]
    last_seen = host_row["end_time"]

    if existing:
        ex_host, ex_mac, ex_vendor, ex_os, ex_cpe, ex_acc, ex_first, ex_last = existing
        ex_acc = int(ex_acc or 0)
        hostname = hostname or ex_host or ""
        mac = mac or ex_mac or ""
        vendor = vendor or ex_vendor or ""
        if (not os_name or os_name == "Unknown") and ex_os and ex_os != "Unknown":
            os_name = ex_os
            os_accuracy = ex_acc
        if not os_cpe and ex_cpe and ex_acc >= MIN_OS_CPE_ACCURACY:
            os_cpe = ex_cpe
        if ex_first and (not first_seen or ex_first < first_seen):
            first_seen = ex_first
        if ex_last and (not last_seen or ex_last > last_seen):
            last_seen = ex_last

    cursor.execute(
        """
        INSERT INTO assets (
            ip, ip_int, subnet, hostname, mac, vendor, os, os_cpe, os_accuracy, status,
            latest_host_id, latest_scan_id, ports_tested, ports_open, ports_closed, ports_filtered,
            first_seen, last_seen
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(ip) DO UPDATE SET
            ip_int = excluded.ip_int,
            subnet = excluded.subnet,
            hostname = excluded.hostname,
            mac = excluded.mac,
            vendor = excluded.vendor,
            os = excluded.os,
            os_cpe = excluded.os_cpe,
            os_accuracy = excluded.os_accuracy,
            status = excluded.status,
            latest_host_id = excluded.latest_host_id,
            latest_scan_id = excluded.latest_scan_id,
            ports_tested = excluded.ports_tested,
            ports_open = excluded.ports_open,
            ports_closed = excluded.ports_closed,
            ports_filtered = excluded.ports_filtered,
            first_seen = excluded.first_seen,
            last_seen = excluded.last_seen
        """,
        (
            host_row["ip"],
            host_row["ip_int"],
            host_row["subnet"],
            hostname,
            mac,
            vendor,
            os_name or "Unknown",
            os_cpe,
            os_accuracy,
            host_row["status"],
            host_row["host_id"],
            host_row["scan_id"],
            host_row["ports_tested"],
            host_row["ports_open"],
            host_row["ports_closed"],
            host_row["ports_filtered"],
            first_seen,
            last_seen,
        ),
    )


def _merge_phase5_host(cursor, host, scan_start_time):
    """Attach Phase 5 NSE script results onto the host's latest Phase 4 record without duplicating the host."""
    ip = host.get("ip_address")
    if not ip:
        return False

    row = cursor.execute("SELECT latest_host_id FROM assets WHERE ip = ?", (ip,)).fetchone()
    host_id = row[0] if row and row[0] else None
    if host_id is None:
        hrow = cursor.execute(
            "SELECT id FROM hosts WHERE ip = ? ORDER BY scan_id DESC, id DESC LIMIT 1",
            (ip,),
        ).fetchone()
        host_id = hrow[0] if hrow else None

    if host_id is None:
        return False

    fts_tokens = []
    for port in host.get("ports", []):
        try:
            port_num = int(port.get("portid"))
        except Exception:
            continue
        proto = port.get("protocol") or "tcp"
        http_title, ssl_cn, ssl_issuer, scripts_rows = _extract_script_metadata(port.get("scripts"))

        prow = cursor.execute(
            "SELECT id, http_title, ssl_common_name, ssl_issuer FROM ports WHERE host_id = ? AND CAST(port AS INTEGER) = ? AND protocol = ? LIMIT 1",
            (host_id, port_num, proto),
        ).fetchone()

        if prow:
            port_id, old_title, old_cn, old_issuer = prow
            new_title = http_title or old_title or ""
            new_cn = ssl_cn or old_cn or ""
            new_issuer = ssl_issuer or old_issuer or ""
            if (new_title, new_cn, new_issuer) != (old_title, old_cn, old_issuer):
                cursor.execute(
                    "UPDATE ports SET http_title = ?, ssl_common_name = ?, ssl_issuer = ? WHERE id = ?",
                    (new_title, new_cn, new_issuer, port_id),
                )
        else:
            srv = port.get("service", {})
            service_info = (
                " ".join(p for p in (srv.get("name", ""), srv.get("product", ""), srv.get("version", "")) if p).strip()
                or "Unknown"
            )
            cpe = ", ".join(srv.get("cpes", []))
            cursor.execute(
                """
                INSERT INTO ports (host_id, port, protocol, state, state_change, service_info, cpe, http_title, ssl_common_name, ssl_issuer)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (host_id, port_num, proto, port.get("state", "open"), "unchanged", service_info, cpe, http_title, ssl_cn, ssl_issuer),
            )
            port_id = cursor.lastrowid

        for sid, out in scripts_rows:
            cursor.execute(
                """
                INSERT INTO script_results (port_id, script_id, output) VALUES (?, ?, ?)
                ON CONFLICT(port_id, script_id) DO UPDATE SET output = excluded.output
                """,
                (port_id, sid, out),
            )
            fts_tokens.append(f"{sid} {out}")
        fts_tokens.extend([http_title, ssl_cn, ssl_issuer])

    fts_tokens.extend(_attach_hostscripts(cursor, host_id, host.get("hostscripts")))
    content = " ".join(filter(None, fts_tokens))
    if content:
        cursor.execute("INSERT INTO v_search (host_id, content) VALUES (?, ?)", (host_id, content))
    return True


def import_nmap(parsed_data, db_path="nmap_results.db", conn=None, force_phase5=False):
    if not parsed_data:
        return "invalid"
    start_time = parsed_data.get("start_time")
    command_line = parsed_data.get("command_line")
    source_file = parsed_data.get("source_file", "")
    phase5 = force_phase5 or is_phase5_scan(source_file, command_line)

    own_conn = conn is None
    if own_conn:
        conn = sqlite3.connect(db_path, timeout=30.0)
    cursor = conn.cursor()
    subnet_entries = load_subnet_map(conn)

    try:
        scan_start_time = int(start_time)
    except Exception:
        scan_start_time = int(time.time())

    cursor.execute(
        "SELECT id FROM scans WHERE start_time = ? AND command_line = ?",
        (scan_start_time, command_line),
    )
    if cursor.fetchone():
        if own_conn:
            conn.close()
        return "duplicate"

    cursor.execute(
        "INSERT INTO scans (start_time, elapsed_time, total_open_ports, total_hosts, command_line, scan_phase) VALUES (?, ?, ?, ?, ?, ?)",
        (
            scan_start_time,
            parsed_data.get("elapsed_time", 0.0),
            sum(h.get("ports_open", 0) for h in parsed_data.get("hosts", [])),
            parsed_data.get("total_hosts", len(parsed_data.get("hosts", []))),
            command_line,
            "phase5" if phase5 else "phase4",
        ),
    )
    scan_id = cursor.lastrowid

    for host in parsed_data.get("hosts", []):
        if phase5 and _merge_phase5_host(cursor, host, scan_start_time):
            continue

        ip = host.get("ip_address", "Unknown")
        ip_int = ip_to_int(ip)
        subnet = resolve_subnet(ip, subnet_entries)
        hostname = host["hostnames"][0].get("name", "") if host.get("hostnames") else ""
        mac = host.get("mac", "")
        vendor = host.get("vendor", "")
        os_det = host.get("os_detection") or {}
        os_name = os_det["osmatches"][0].get("name", "Unknown") if os_det.get("osmatches") else "Unknown"
        os_cpe = ", ".join(os_det.get("cpes", []))
        os_accuracy = int(os_det.get("accuracy") or 0)

        try:
            h_start = int(host.get("starttime") or scan_start_time) * 1000
        except Exception:
            h_start = scan_start_time * 1000
        try:
            h_end = int(host.get("endtime") or (h_start // 1000)) * 1000
        except Exception:
            h_end = h_start

        # Fetch previous scan's port states for delta tracking
        cursor.execute(
            """
            SELECT CAST(p.port AS INTEGER), p.state
            FROM hosts h
            JOIN ports p ON h.id = p.host_id
            WHERE h.ip = ?
              AND h.scan_id = (
                  SELECT MAX(h2.scan_id) FROM hosts h2
                  JOIN scans s2 ON s2.id = h2.scan_id
                  WHERE h2.ip = ? AND h2.scan_id < ? AND COALESCE(s2.scan_phase, 'phase4') != 'phase5'
              )
            """,
            (ip, ip, scan_id),
        )
        prev_ports = {int(row[0]): row[1] for row in cursor.fetchall() if row[0] is not None}

        status_state = host.get("status", {}).get("state", "Unknown")
        cursor.execute(
            """
            INSERT INTO hosts (
                scan_id, ip, ip_int, subnet, hostname, mac, vendor, os, os_cpe, os_accuracy,
                start_time, end_time, ports_tested, ports_open, ports_closed, ports_filtered, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                ip,
                ip_int,
                subnet,
                hostname,
                mac,
                vendor,
                os_name,
                os_cpe,
                os_accuracy,
                h_start,
                h_end,
                host.get("ports_tested", 0),
                host.get("ports_open", 0),
                host.get("ports_closed", 0),
                host.get("ports_filtered", 0),
                status_state,
            ),
        )
        host_id = cursor.lastrowid

        current_ports_seen = set()
        for port in host.get("ports", []):
            try:
                port_num = int(port.get("portid"))
            except Exception:
                continue
            current_ports_seen.add(port_num)
            p_state = port.get("state", "")

            if not prev_ports:
                state_change = "new_host"
            elif port_num in prev_ports:
                state_change = "unchanged" if prev_ports[port_num] == p_state else f"{prev_ports[port_num]} -> {p_state}"
            else:
                state_change = "newly_opened"

            srv = port.get("service", {})
            service_info = (
                " ".join(p for p in (srv.get("name", ""), srv.get("product", ""), srv.get("version", "")) if p).strip()
                or "Unknown"
            )
            cpe = ", ".join(srv.get("cpes", []))
            http_title, ssl_cn, ssl_issuer, scripts_rows = _extract_script_metadata(port.get("scripts"))

            cursor.execute(
                """
                INSERT INTO ports (
                    host_id, port, protocol, state, state_change, service_info, cpe,
                    http_title, ssl_common_name, ssl_issuer
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    host_id,
                    port_num,
                    port.get("protocol", "tcp"),
                    p_state,
                    state_change,
                    service_info,
                    cpe,
                    http_title,
                    ssl_cn,
                    ssl_issuer,
                ),
            )
            port_id = cursor.lastrowid

            fts_content_list = [ip, subnet, hostname, mac, vendor, os_name, str(port_num), service_info, cpe]
            for sid, out in scripts_rows:
                cursor.execute(
                    """
                    INSERT INTO script_results (port_id, script_id, output) VALUES (?, ?, ?)
                    ON CONFLICT(port_id, script_id) DO UPDATE SET output = excluded.output
                    """,
                    (port_id, sid, out),
                )
                fts_content_list.append(out)
            fts_content_list.extend([http_title, ssl_cn, ssl_issuer])

            cursor.execute(
                "INSERT INTO v_search (host_id, content) VALUES (?, ?)",
                (host_id, " ".join(filter(None, fts_content_list))),
            )

        # Record ports that were open previously but disappeared in this scan
        if prev_ports:
            for old_port, old_state in prev_ports.items():
                if old_state == "open" and old_port not in current_ports_seen:
                    cursor.execute(
                        """
                        INSERT INTO ports (
                            host_id, port, protocol, state, state_change, service_info, cpe,
                            http_title, ssl_common_name, ssl_issuer
                        ) VALUES (?, ?, 'tcp', 'closed', 'open -> closed', '', '', '', '', '')
                        """,
                        (host_id, old_port),
                    )

        hscript_fts = _attach_hostscripts(cursor, host_id, host.get("hostscripts"))
        if hscript_fts:
            cursor.execute(
                "INSERT INTO v_search (host_id, content) VALUES (?, ?)",
                (host_id, " ".join(hscript_fts)),
            )

        _upsert_asset(
            cursor,
            {
                "ip": ip,
                "ip_int": ip_int,
                "subnet": subnet,
                "hostname": hostname,
                "mac": mac,
                "vendor": vendor,
                "os": os_name,
                "os_cpe": os_cpe,
                "os_accuracy": os_accuracy,
                "status": status_state,
                "host_id": host_id,
                "scan_id": scan_id,
                "ports_tested": host.get("ports_tested", 0),
                "ports_open": host.get("ports_open", 0),
                "ports_closed": host.get("ports_closed", 0),
                "ports_filtered": host.get("ports_filtered", 0),
                "start_time": h_start,
                "end_time": h_end,
            },
        )

    if own_conn:
        conn.commit()
        conn.close()
    return "merged_phase5" if phase5 else "imported"


def import_directory(folder, db_path="nmap_results.db", include_all_xml=False, subnets_file=None):
    """Batch-import all Nmap XML files in `folder` inside a single SQLite connection.
    Phase 4 files are imported before Phase 5 files so NSE results attach cleanly."""
    folder_path = Path(folder)
    if not folder_path.is_dir():
        raise FileNotFoundError(f"Directory not found: {folder}")

    xml_files = sorted(folder_path.rglob("*.xml"))
    if not include_all_xml:
        xml_files = [
            f for f in xml_files
            if ("phase4" in f.name.lower() or "phase5" in f.name.lower())
        ]

    phase4_files = [f for f in xml_files if not is_phase5_scan(f)]
    phase5_files = [f for f in xml_files if is_phase5_scan(f)]
    ordered = phase4_files + phase5_files

    whatweb_files = sorted(f for f in folder_path.rglob("*.json") if "whatweb" in f.name.lower())
    nikto_files = sorted(f for f in folder_path.rglob("*.json") if "nikto" in f.name.lower())
    nuclei_files = sorted(
        f for f in list(folder_path.rglob("*.jsonl")) + list(folder_path.rglob("*.json"))
        if "nuclei" in f.name.lower()
    )
    fpx_files = sorted(
        f for f in list(folder_path.rglob("*.jsonl")) + list(folder_path.rglob("*.json"))
        if "fingerprintx" in f.name.lower()
    )

    counts = {
        "imported": 0,
        "merged_phase5": 0,
        "duplicate": 0,
        "invalid": 0,
        "whatweb": 0,
        "nikto": 0,
        "nuclei": 0,
        "fingerprintx": 0,
    }
    conn = sqlite3.connect(db_path, timeout=30.0)
    try:
        init_database(db_path, conn=conn)
        if subnets_file:
            import_subnets_file(subnets_file, db_path=db_path, conn=conn, recompute=True)
        for idx, xml_file in enumerate(ordered, 1):
            parsed = parse_nmap_xml(str(xml_file))
            status = import_nmap(parsed, db_path=db_path, conn=conn)
            counts[status] = counts.get(status, 0) + 1
            if idx % 50 == 0:
                conn.commit()
        for ww_file in whatweb_files:
            counts["whatweb"] += import_whatweb(str(ww_file), db_path=db_path, conn=conn)
        for nk_file in nikto_files:
            counts["nikto"] += import_nikto(str(nk_file), db_path=db_path, conn=conn)
        for nu_file in nuclei_files:
            counts["nuclei"] += import_nuclei(str(nu_file), db_path=db_path, conn=conn)
        for fpx_file in fpx_files:
            counts["fingerprintx"] += import_fingerprintx(str(fpx_file), db_path=db_path, conn=conn)
        from device_identifier import refresh_device_identities
        from materialize_views import materialize_all
        id_stats = refresh_device_identities(db_path=db_path, conn=conn)
        counts["identified_nuclei"] = id_stats["nuclei_high"]
        counts["asset_apps"] = id_stats["apps_recorded"]
        mat_stats = materialize_all(db_path=db_path, conn=conn, rebuild_fts=False)
        counts["exposed_mgmt"] = mat_stats["exposed_mgmt"]
        counts["quick_wins"] = mat_stats["quick_wins"]
        conn.commit()
    finally:
        conn.close()

    nuclei_part = f", {counts['nuclei']} Nuclei finding(s)" if counts["nuclei"] else ""
    fpx_part = f", {counts['fingerprintx']} fingerprintx service(s)" if counts["fingerprintx"] else ""
    print(
        f"[SUCCESS] Batch import from {folder}: "
        f"{counts['imported']} Phase 4 imported, "
        f"{counts['merged_phase5']} Phase 5 merged, "
        f"{counts['whatweb']} WhatWeb target(s), "
        f"{counts['nikto']} Nikto finding(s){nuclei_part}{fpx_part}, "
        f"{counts['duplicate']} duplicates skipped, "
        f"{counts['invalid']} invalid."
    )
    return counts


def import_nuclei(jsonl_file, db_path="nmap_results.db", conn=None):
    """Parses Nuclei JSONL/JSON output and imports into SQLite with deduplication,
    preserving `port`, `extracted-results` (software versions), and `cve-id` classifications."""
    own_conn = conn is None
    if own_conn:
        print(f"[*] Importing Nuclei scan from {jsonl_file}...")
        conn = sqlite3.connect(db_path, timeout=30.0)
        init_database(db_path, conn=conn)
    cursor = conn.cursor()
    subnet_entries = load_subnet_map(conn)
    now_ms = int(time.time() * 1000)
    count = 0
    try:
        records = _load_json_records(jsonl_file)
        for data in records:
            try:
                target = str(data.get("host") or "").strip()
                ip = str(data.get("ip") or "").strip()
                info = data.get("info") or {}
                template_id = str(data.get("template-id") or "").strip()
                template_name = str(info.get("name") or "").strip()
                matcher_name = str(data.get("matcher-name") or "").strip()
                severity = str(info.get("severity") or "info").strip().lower()
                raw_tags = info.get("tags") or []
                if isinstance(raw_tags, str):
                    raw_tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
                tags_str = ", ".join(str(t).strip() for t in raw_tags if str(t).strip())
                desc = str(info.get("description") or "").strip()
                remediation = str(info.get("remediation") or "").strip()
                matched_at = str(data.get("matched-at") or target).strip()

                # Derive port from Nuclei's explicit `port` field first, then matched_at/target URL
                port = 0
                raw_port = str(data.get("port") or "").strip()
                if raw_port.isdigit():
                    port = int(raw_port)
                if not port:
                    for candidate_url in (matched_at, target):
                        if not candidate_url:
                            continue
                        parsed_u = urlparse(candidate_url if "://" in candidate_url else f"http://{candidate_url}")
                        if parsed_u.port:
                            port = int(parsed_u.port)
                            break
                        if parsed_u.scheme == "https":
                            port = 443
                            break
                        if parsed_u.scheme == "http":
                            port = 80
                            break
                if not ip and target:
                    parsed_t = urlparse(target if "://" in target else f"http://{target}")
                    host_cand = parsed_t.hostname or ""
                    if ip_to_int(host_cand):
                        ip = host_cand
                ip_int_val = ip_to_int(ip)
                subnet_val = resolve_subnet(ip, subnet_entries) if ip else ""

                extracted = data.get("extracted-results") or []
                if isinstance(extracted, str):
                    extracted = [extracted]
                extracted_str = ", ".join(str(x).strip() for x in extracted if str(x).strip())

                # Collect CVE IDs from info.classification.cve-id + template_id
                cves = []
                classification = info.get("classification") or {}
                raw_cves = classification.get("cve-id") or []
                if isinstance(raw_cves, str):
                    raw_cves = [raw_cves]
                for item in list(raw_cves) + _CVE_ID_RE.findall(template_id):
                    cid = str(item).strip().upper()
                    if cid.startswith("CVE-") and cid not in cves:
                        cves.append(cid)
                cve_str = ", ".join(cves)

                cursor.execute(
                    """
                    INSERT OR IGNORE INTO nuclei_results
                        (target, ip, ip_int, subnet, port, template_id, template_name, matcher_name,
                         severity, tags, matched_at, description, remediation, extracted_results,
                         cve_ids, import_ts)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (target, ip, ip_int_val, subnet_val, port, template_id, template_name, matcher_name,
                     severity, tags_str, matched_at, desc, remediation, extracted_str, cve_str, now_ms),
                )
                if cursor.rowcount:
                    count += 1
                    if template_id != "http-missing-security-headers" and ip:
                        asset_row = cursor.execute("SELECT latest_host_id FROM assets WHERE ip = ?", (ip,)).fetchone()
                        if asset_row and asset_row[0]:
                            cursor.execute(
                                "INSERT INTO v_search (host_id, content) VALUES (?, ?)",
                                (asset_row[0], f"nuclei {template_id} {template_name} {matcher_name} {extracted_str} {cve_str}".strip()),
                            )
            except Exception as e:
                print(f"  [!] Skipped invalid Nuclei record: {e}")
        if own_conn:
            from device_identifier import refresh_device_identities
            refresh_device_identities(db_path=db_path, conn=conn)
            conn.commit()
            print(f"[SUCCESS] Imported {count} new Nuclei findings.")
    except Exception as e:
        print(f"[ERROR] Failed to process Nuclei file: {e}")
    finally:
        if own_conn:
            conn.close()
    return count


_WHATWEB_IGNORED_PLUGINS = {
    "IP",
    "Country",
    "Title",
    "RedirectLocation",
    "Meta-Refresh-Redirect",
}


def _load_json_records(filepath):
    """Load JSON array, single JSON object, or NDJSON lines cleanly."""
    raw = Path(filepath).read_text(encoding="utf-8", errors="ignore").strip()
    if not raw:
        return []
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)]
        if isinstance(data, dict):
            return [data]
        return []
    except json.JSONDecodeError:
        records = []
        for line in raw.splitlines():
            line = line.strip().rstrip(",")
            if not line or line in ("[", "]"):
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except Exception:
                continue
        return records


def import_whatweb(json_file, db_path="nmap_results.db", conn=None):
    """Parse WhatWeb --log-json output (JSON array or NDJSON) and upsert into SQLite."""
    own_conn = conn is None
    if own_conn:
        conn = sqlite3.connect(db_path, timeout=30.0)
    cursor = conn.cursor()
    subnet_entries = load_subnet_map(conn)
    now_ms = int(time.time() * 1000)
    count = 0
    try:
        records = _load_json_records(json_file)
        for rec in records:
            target = (rec.get("target") or "").strip()
            if not target:
                continue
            parsed_url = urlparse(target)
            scheme = (parsed_url.scheme or "http").lower()
            host = parsed_url.hostname or ""
            port = parsed_url.port or (443 if scheme == "https" else 80)
            http_status = int(rec.get("http_status") or 0)
            plugins = rec.get("plugins") or {}

            ip = ""
            if isinstance(plugins.get("IP"), dict):
                ip_vals = plugins["IP"].get("string") or []
                if ip_vals:
                    ip = str(ip_vals[0])
            if not ip:
                try:
                    ipaddress.IPv4Address(host)
                    ip = host
                except Exception:
                    ip = host

            title = ""
            if isinstance(plugins.get("Title"), dict):
                t_vals = plugins["Title"].get("string") or []
                if t_vals:
                    title = str(t_vals[0]).strip()

            tech_pairs = []
            tech_labels = []
            for pname, pdata in sorted(plugins.items()):
                if pname in _WHATWEB_IGNORED_PLUGINS:
                    continue
                ver = ""
                if isinstance(pdata, dict):
                    versions = pdata.get("version") or []
                    strings = pdata.get("string") or []
                    if versions:
                        ver = str(versions[0]).strip()
                    elif pname == "HTTPServer" and strings:
                        ver = str(strings[0]).strip()
                label = f"{pname} {ver}".strip() if ver else pname
                tech_pairs.append((pname, ver))
                tech_labels.append(label)

            tech_str = ", ".join(tech_labels)
            ip_int = ip_to_int(ip)
            subnet = resolve_subnet(ip, subnet_entries)

            cursor.execute(
                """
                INSERT INTO whatweb_results (
                    ip, ip_int, subnet, port, url, http_status, title, technologies, plugins_json, import_ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(url) DO UPDATE SET
                    ip = excluded.ip,
                    ip_int = excluded.ip_int,
                    subnet = excluded.subnet,
                    port = excluded.port,
                    http_status = excluded.http_status,
                    title = excluded.title,
                    technologies = excluded.technologies,
                    plugins_json = excluded.plugins_json,
                    import_ts = excluded.import_ts,
                    import_date = CURRENT_TIMESTAMP
                """,
                (ip, ip_int, subnet, port, target, http_status, title, tech_str, json.dumps(plugins), now_ms),
            )
            ww_row = cursor.execute("SELECT id FROM whatweb_results WHERE url = ?", (target,)).fetchone()
            if ww_row:
                ww_id = ww_row[0]
                cursor.execute("DELETE FROM whatweb_technologies WHERE whatweb_id = ?", (ww_id,))
                for pname, ver in tech_pairs:
                    cursor.execute(
                        "INSERT INTO whatweb_technologies (whatweb_id, ip, subnet, technology, version) VALUES (?, ?, ?, ?, ?)",
                        (ww_id, ip, subnet, pname, ver),
                    )
            # Also enrich FTS5 v_search for the matching asset if present
            asset_row = cursor.execute("SELECT latest_host_id FROM assets WHERE ip = ?", (ip,)).fetchone()
            if asset_row and asset_row[0] and (tech_str or title):
                cursor.execute(
                    "INSERT INTO v_search (host_id, content) VALUES (?, ?)",
                    (asset_row[0], f"{target} {title} {tech_str}"),
                )
            count += 1
        if own_conn:
            conn.commit()
            print(f"[SUCCESS] Imported {count} WhatWeb target(s) from {json_file}.")
    except Exception as e:
        print(f"[ERROR] Failed to process WhatWeb file {json_file}: {e}")
    finally:
        if own_conn:
            conn.close()
    return count


def import_nikto(json_file, db_path="nmap_results.db", conn=None):
    """Parse Nikto JSON output (Nikto 2.1.x & 2.5.x array/object/NDJSON) into SQLite."""
    own_conn = conn is None
    if own_conn:
        conn = sqlite3.connect(db_path, timeout=30.0)
    cursor = conn.cursor()
    subnet_entries = load_subnet_map(conn)
    now_ms = int(time.time() * 1000)
    count = 0
    try:
        host_records = _load_json_records(json_file)
        for host_obj in host_records:
            outer_ip = str(host_obj.get("ip") or "")
            outer_host = str(host_obj.get("host") or "")
            outer_port = host_obj.get("port")
            vulns = host_obj.get("vulnerabilities")
            if vulns is None and "msg" in host_obj:
                vulns = [host_obj]
            for v in vulns or []:
                ip = str(v.get("ip") or outer_ip or outer_host or "").strip()
                hostname = str(v.get("hostname") or outer_host or "").strip()
                raw_port = v.get("port") if v.get("port") not in (None, "") else outer_port
                try:
                    port_int = int(raw_port)
                except Exception:
                    port_int = 0
                uri = str(v.get("url") or v.get("uri") or "").strip()
                method = str(v.get("method") or "").strip()
                finding_id = str(v.get("id") or v.get("OSVDB") or "").strip()
                msg = str(v.get("msg") or "").strip()
                if not msg:
                    continue
                scheme = "https" if port_int in (443, 8443, 4443, 9443) else "http"
                base_url = f"{scheme}://{ip}:{port_int}" if ip and port_int else (ip or hostname)
                ip_int = ip_to_int(ip)
                subnet = resolve_subnet(ip, subnet_entries)

                cursor.execute(
                    """
                    INSERT OR IGNORE INTO nikto_results (
                        ip, ip_int, subnet, hostname, port, url, finding_id, method, uri, vulnerability, import_ts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ip, ip_int, subnet, hostname, port_int, base_url, finding_id, method, uri, msg, now_ms),
                )
                if cursor.rowcount:
                    count += 1
                    asset_row = cursor.execute("SELECT latest_host_id FROM assets WHERE ip = ?", (ip,)).fetchone()
                    if asset_row and asset_row[0]:
                        cursor.execute(
                            "INSERT INTO v_search (host_id, content) VALUES (?, ?)",
                            (asset_row[0], f"nikto {uri} {msg}"),
                        )
        if own_conn:
            conn.commit()
            print(f"[SUCCESS] Imported {count} new Nikto finding(s) from {json_file}.")
    except Exception as e:
        print(f"[ERROR] Failed to process Nikto file {json_file}: {e}")
    finally:
        if own_conn:
            conn.close()
    return count


def import_fingerprintx(jsonl_file, db_path="nmap_results.db", conn=None):
    """Parses Praetorian `fingerprintx --json` JSONL output into `fingerprintx_results`."""
    own_conn = conn is None
    if own_conn:
        print(f"[*] Importing fingerprintx results from {jsonl_file}...")
        conn = sqlite3.connect(db_path, timeout=30.0)
        init_database(db_path, conn=conn)
    cursor = conn.cursor()
    subnet_entries = load_subnet_map(conn)
    now_ms = int(time.time() * 1000)
    count = 0
    try:
        records = _load_json_records(jsonl_file)
        for data in records:
            try:
                ip = str(data.get("ip") or "").strip()
                if not ip:
                    host_cand = str(data.get("host") or "").strip()
                    if ip_to_int(host_cand):
                        ip = host_cand
                if not ip:
                    continue
                port = int(data.get("port") or 0)
                transport = str(data.get("transport") or "tcp").strip().lower()
                protocol = str(data.get("protocol") or data.get("service") or "").strip().lower()
                if not protocol:
                    continue
                meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
                version = str(data.get("version") or meta.get("version") or meta.get("osVersion") or "").strip()
                tls = 1 if (data.get("tls") or protocol in ("https", "ldaps", "smtps", "imaps", "pop3s")) else 0

                # Build concise human-readable banner from payload / metadata
                banner_parts = []
                for key in ("payload", "banner", "server", "product", "dnsComputerName", "domainName", "osVersion"):
                    val = data.get(key) if key in data else meta.get(key)
                    if val and str(val).strip():
                        banner_parts.append(str(val).strip())
                banner = " | ".join(dict.fromkeys(banner_parts))[:300]
                meta_json = json.dumps(meta, sort_keys=True) if meta else "{}"
                ip_int_val = ip_to_int(ip)
                subnet_val = resolve_subnet(ip, subnet_entries)

                cursor.execute(
                    """
                    INSERT INTO fingerprintx_results
                        (ip, ip_int, subnet, port, transport, protocol, version, tls, banner, metadata_json, import_ts)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ip, port, transport, protocol) DO UPDATE SET
                        version = CASE WHEN excluded.version != '' THEN excluded.version ELSE fingerprintx_results.version END,
                        banner = CASE WHEN excluded.banner != '' THEN excluded.banner ELSE fingerprintx_results.banner END,
                        metadata_json = CASE WHEN excluded.metadata_json != '{}' THEN excluded.metadata_json ELSE fingerprintx_results.metadata_json END,
                        import_ts = excluded.import_ts
                    """,
                    (ip, ip_int_val, subnet_val, port, transport, protocol, version, tls, banner, meta_json, now_ms),
                )
                count += 1
                asset_row = cursor.execute("SELECT latest_host_id FROM assets WHERE ip = ?", (ip,)).fetchone()
                if asset_row and asset_row[0]:
                    cursor.execute(
                        "INSERT INTO v_search (host_id, content) VALUES (?, ?)",
                        (asset_row[0], f"fingerprintx {protocol} {version} {banner}".strip()),
                    )
            except Exception as e:
                print(f"  [!] Skipped invalid fingerprintx record: {e}")
        if own_conn:
            from device_identifier import refresh_device_identities
            refresh_device_identities(db_path=db_path, conn=conn)
            conn.commit()
            print(f"[SUCCESS] Imported {count} fingerprintx service(s).")
    except Exception as e:
        print(f"[ERROR] Failed to process fingerprintx file {jsonl_file}: {e}")
    finally:
        if own_conn:
            conn.close()
    return count


# ==========================================
# MAIN EXECUTION ROUTER
# ==========================================
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Unified Security Importer to SQLite for Grafana")
    parser.add_argument("--db", default="nmap_results.db", help="Path to SQLite database file.")
    parser.add_argument("--init", action="store_true", help="Initialize/migrate the database tables.")
    parser.add_argument("--nmap", type=str, metavar="FILE.xml", help="Path to a single Nmap XML output.")
    parser.add_argument("--dir", type=str, metavar="FOLDER", help="Batch-import all Phase 4 & Phase 5 XMLs in a folder.")
    parser.add_argument("--all-xml", action="store_true", help="With --dir, import all *.xml files (not just phase4/phase5).")
    parser.add_argument("--nuclei", type=str, metavar="FILE.jsonl", help="Path to Nuclei JSONL output.")
    parser.add_argument("--fingerprintx", type=str, metavar="FILE.jsonl", help="Path to Praetorian fingerprintx --json JSONL output.")
    parser.add_argument("--whatweb", type=str, metavar="FILE.json", help="Path to WhatWeb --log-json output.")
    parser.add_argument("--nikto", type=str, metavar="FILE.json", help="Path to Nikto JSON output.")
    parser.add_argument("--subnets-file", type=str, metavar="FILE.txt", help="Real VLAN/CIDR list (supports plain CIDRs, `cidr,label` CSV, or `cidr # label`) to bucket IPs accurately instead of assuming /24.")

    args = parser.parse_args()
    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(1)

    init_database(args.db)

    if args.subnets_file and not args.dir:
        import_subnets_file(args.subnets_file, db_path=args.db, recompute=True)

    if args.init:
        print(f"[*] Database initialized/migrated: {args.db}")
        sys.exit(0)

    if args.dir:
        import_directory(args.dir, db_path=args.db, include_all_xml=args.all_xml, subnets_file=args.subnets_file)

    if args.nmap:
        parsed_nmap = parse_nmap_xml(args.nmap)
        status = import_nmap(parsed_nmap, db_path=args.db)
        print(f"[{status.upper()}] {args.nmap}")

    if args.nuclei:
        import_nuclei(args.nuclei, args.db)

    if args.fingerprintx:
        import_fingerprintx(args.fingerprintx, args.db)

    if args.whatweb:
        import_whatweb(args.whatweb, args.db)

    if args.nikto:
        import_nikto(args.nikto, args.db)
