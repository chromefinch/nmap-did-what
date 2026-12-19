#!/usr/bin/env python3
"""Unit tests for UnifiedSecurityImporter.py (Phase 4/5 merging, assets, deltas, batch import)."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

import UnifiedSecurityImporter as imp


PHASE4_XML_SCAN1 = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -A -p 22,80,443 192.168.99.10" start="1700000000">
  <host starttime="1700000001" endtime="1700000010">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.99.10" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Ubiquiti Networks"/>
    <hostnames><hostname name="gw.home.arpa" type="PTR"/></hostnames>
    <ports>
      <extraports state="closed" count="997"/>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.6"><cpe>cpe:/a:openbsd:openssh:9.6</cpe></service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.24"><cpe>cpe:/a:igor_sysoev:nginx:1.24</cpe></service>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.24"/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 5.15" accuracy="98">
        <osclass><cpe>cpe:/o:linux:linux_kernel:5.15</cpe></osclass>
      </osmatch>
    </os>
  </host>
  <runstats>
    <finished elapsed="9.5"/>
    <hosts up="1" down="0" total="1"/>
  </runstats>
</nmaprun>
"""

PHASE5_XML_SCAN1 = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -n -p 80,443 --script http-title,ssl-cert 192.168.99.10" start="1700000020">
  <host starttime="1700000021" endtime="1700000025">
    <status state="up" reason="user-set"/>
    <address addr="192.168.99.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http"/>
        <script id="http-title" output="Router Admin"><elem key="title">Router Admin</elem></script>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https"/>
        <script id="ssl-cert" output="Subject: commonName=gw.home.arpa">
          <table key="subject"><elem key="commonName">gw.home.arpa</elem></table>
          <table key="issuer"><elem key="commonName">Home CA</elem></table>
        </script>
      </port>
    </ports>
  </host>
  <runstats>
    <finished elapsed="4.0"/>
    <hosts up="1" down="0" total="1"/>
  </runstats>
</nmaprun>
"""

PHASE4_XML_SCAN2 = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -A -p 22,443,8443 192.168.99.10" start="1700086400">
  <host starttime="1700086401" endtime="1700086411">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.99.10" addrtype="ipv4"/>
    <hostnames><hostname name="gw.home.arpa" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port>
      <port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt" product="UniFi"/></port>
    </ports>
    <os><osmatch name="Linux 5.15" accuracy="98"/></os>
  </host>
  <runstats>
    <finished elapsed="10.0"/>
    <hosts up="1" down="0" total="1"/>
  </runstats>
</nmaprun>
"""


class TestUnifiedImporter(unittest.TestCase):
    def test_batch_import_merges_phase5_and_preserves_assets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "home_phase4_DeepScan_HOST_192-168-99-10.xml").write_text(PHASE4_XML_SCAN1)
            (tmp / "home_phase5_NSE_HOST_192-168-99-10.xml").write_text(PHASE5_XML_SCAN1)
            db_path = str(tmp / "test.db")

            counts = imp.import_directory(str(tmp), db_path=db_path)
            self.assertEqual(counts["imported"], 1)
            self.assertEqual(counts["merged_phase5"], 1)

            conn = sqlite3.connect(db_path)
            # Only ONE hosts row (Phase 5 did NOT insert a duplicate Unknown-OS host!)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0], 1)

            asset = conn.execute(
                "SELECT ip, subnet, hostname, mac, vendor, os, os_cpe, ports_open FROM assets WHERE ip = '192.168.99.10'"
            ).fetchone()
            self.assertEqual(
                asset,
                (
                    "192.168.99.10",
                    "192.168.99.0/24",
                    "gw.home.arpa",
                    "AA:BB:CC:DD:EE:FF",
                    "Ubiquiti Networks",
                    "Linux 5.15",
                    "cpe:/o:linux:linux_kernel:5.15",
                    3,
                ),
            )

            # Phase 5 enriched ports 80 and 443 with http_title and ssl cert fields
            p80 = conn.execute("SELECT http_title, cpe FROM ports WHERE port = 80").fetchone()
            self.assertEqual(p80, ("Router Admin", "cpe:/a:igor_sysoev:nginx:1.24"))
            p443 = conn.execute("SELECT ssl_common_name, ssl_issuer FROM ports WHERE port = 443").fetchone()
            self.assertEqual(p443, ("gw.home.arpa", "Home CA"))

            # Script results stored and deduplicated
            scripts = conn.execute("SELECT script_id FROM script_results ORDER BY script_id").fetchall()
            self.assertEqual(scripts, [("http-title",), ("ssl-cert",)])

            # Re-importing the same directory skips duplicates cleanly
            counts2 = imp.import_directory(str(tmp), db_path=db_path)
            self.assertEqual(counts2["duplicate"], 2)
            conn.close()

    def test_port_deltas_and_asset_preservation_across_scans(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            f1 = tmp / "scan1_phase4.xml"
            f2 = tmp / "scan2_phase4.xml"
            f1.write_text(PHASE4_XML_SCAN1)
            f2.write_text(PHASE4_XML_SCAN2)
            db_path = str(tmp / "test.db")

            imp.init_database(db_path)
            imp.import_nmap(imp.parse_nmap_xml(str(f1)), db_path=db_path)
            imp.import_nmap(imp.parse_nmap_xml(str(f2)), db_path=db_path)

            conn = sqlite3.connect(db_path)
            # Still 1 deduplicated asset row, preserving MAC/vendor from scan 1 + earliest first_seen
            asset = conn.execute(
                "SELECT mac, vendor, first_seen, last_seen, latest_host_id FROM assets WHERE ip = '192.168.99.10'"
            ).fetchone()
            self.assertEqual(asset[0], "AA:BB:CC:DD:EE:FF")
            self.assertEqual(asset[1], "Ubiquiti Networks")
            self.assertEqual(asset[2], 1700000001000)
            self.assertEqual(asset[3], 1700086411000)

            latest_host_id = asset[4]
            deltas = dict(
                conn.execute(
                    "SELECT port, state_change FROM ports WHERE host_id = ?", (latest_host_id,)
                ).fetchall()
            )
            self.assertEqual(deltas[22], "unchanged")
            self.assertEqual(deltas[443], "unchanged")
            self.assertEqual(deltas[8443], "newly_opened")
            self.assertEqual(deltas[80], "open -> closed")
            conn.close()

    def test_whatweb_and_nikto_batch_import_and_dedup(self):
        whatweb_json = """[
            {
                "target": "https://192.168.99.10:443",
                "http_status": 200,
                "plugins": {
                    "IP": {"string": ["192.168.99.10"]},
                    "Title": {"string": ["Router Admin"]},
                    "nginx": {"version": ["1.24.0"]},
                    "Bootstrap": {}
                }
            }
        ]"""
        nikto_array_json = """[
            {
                "host": "192.168.99.10",
                "ip": "192.168.99.10",
                "port": "443",
                "vulnerabilities": [
                    {
                        "id": "999990",
                        "method": "GET",
                        "url": "/",
                        "msg": "X-Frame-Options header is not present."
                    }
                ]
            }
        ]"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "lab_phase4_HOST_192-168-99-10.xml").write_text(PHASE4_XML_SCAN1)
            (tmp / "lab_phase6_whatweb_HOST_192-168-99-10_Port443.json").write_text(whatweb_json)
            (tmp / "lab_phase6_nikto_HOST_192-168-99-10_Port443.json").write_text(nikto_array_json)
            db_path = str(tmp / "test.db")

            counts = imp.import_directory(str(tmp), db_path=db_path)
            self.assertEqual(counts["whatweb"], 1)
            self.assertEqual(counts["nikto"], 1)

            conn = sqlite3.connect(db_path)
            ww = conn.execute(
                "SELECT ip, subnet, port, http_status, title, technologies FROM whatweb_results"
            ).fetchone()
            self.assertEqual(
                ww,
                ("192.168.99.10", "192.168.99.0/24", 443, 200, "Router Admin", "Bootstrap, nginx 1.24.0"),
            )
            techs = [r[0] for r in conn.execute("SELECT technology FROM whatweb_technologies ORDER BY technology").fetchall()]
            self.assertEqual(techs, ["Bootstrap", "nginx"])

            nk = conn.execute(
                "SELECT ip, subnet, port, method, uri, finding_id, vulnerability FROM nikto_results"
            ).fetchone()
            self.assertEqual(
                nk,
                ("192.168.99.10", "192.168.99.0/24", 443, "GET", "/", "999990", "X-Frame-Options header is not present."),
            )

            # Re-importing the same folder deduplicates cleanly
            counts2 = imp.import_directory(str(tmp), db_path=db_path)
            self.assertEqual(counts2["nikto"], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM whatweb_results").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM nikto_results").fetchone()[0], 1)
            conn.close()

    def test_legacy_db_migration_dedups_and_backfills_assets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "legacy.db")
            conn = sqlite3.connect(db_path)
            # Simulate an old schema before our refactor (no assets table, duplicate rows)
            conn.executescript(
                """
                CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, start_time INTEGER, elapsed_time REAL, total_open_ports INTEGER, total_hosts INTEGER, command_line TEXT, import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
                CREATE TABLE hosts (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, ip TEXT, ip_int INTEGER, hostname TEXT, os TEXT, start_time INTEGER, end_time INTEGER, ports_tested INTEGER, ports_open INTEGER, ports_closed INTEGER, ports_filtered INTEGER, status TEXT);
                CREATE TABLE ports (id INTEGER PRIMARY KEY AUTOINCREMENT, host_id INTEGER, port TEXT, protocol TEXT, state TEXT, state_change TEXT, service_info TEXT, http_title TEXT, ssl_common_name TEXT, ssl_issuer TEXT);
                CREATE TABLE script_results (id INTEGER PRIMARY KEY AUTOINCREMENT, port_id INTEGER, script_id TEXT, output TEXT);
                CREATE TABLE nuclei_results (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, ip TEXT, template_id TEXT, template_name TEXT, severity TEXT, matched_at TEXT, description TEXT, import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
                CREATE TABLE nikto_results (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT, hostname TEXT, port TEXT, vulnerability TEXT, import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
                CREATE TABLE gowitness_results (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT, ip TEXT, response_code INTEGER, title TEXT, screenshot_file TEXT, import_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
                INSERT INTO scans (start_time, elapsed_time, total_open_ports, total_hosts, command_line) VALUES (1700000000, 5.0, 1, 1, 'nmap -A 192.168.99.5');
                INSERT INTO hosts (scan_id, ip, ip_int, hostname, os, start_time, end_time, ports_tested, ports_open, ports_closed, ports_filtered, status) VALUES (1, '192.168.99.5', 3232260869, 'nas.local', 'Linux 5.x', 1700000000000, 1700000005000, 1000, 1, 999, 0, 'up');
                INSERT INTO ports (host_id, port, protocol, state, state_change, service_info, http_title, ssl_common_name, ssl_issuer) VALUES (1, '80', 'tcp', 'open', 'new_host', 'http nginx', '', '', '');
                INSERT INTO script_results (port_id, script_id, output) VALUES (1, 'http-title', 'NAS'), (1, 'http-title', 'NAS');
                INSERT INTO nikto_results (ip, hostname, port, vulnerability) VALUES ('192.168.99.5', 'nas.local', '80', 'Missing header'), ('192.168.99.5', 'nas.local', '80', 'Missing header');
                """
            )
            conn.commit()
            conn.close()

            # Migrating must succeed without IntegrityError, dedup rows, and backfill assets + subnet
            imp.init_database(db_path)
            conn = sqlite3.connect(db_path)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM script_results").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM nikto_results").fetchone()[0], 1)
            asset = conn.execute("SELECT ip, subnet, hostname FROM assets WHERE ip = '192.168.99.5'").fetchone()
            self.assertEqual(asset, ("192.168.99.5", "192.168.99.0/24", "nas.local"))
            conn.close()

    def test_import_directory_finds_nested_subdirectories(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            nested = Path(tmpdir) / "home_lab"
            nested.mkdir()
            (nested / "home_lab_phase4_HOST_192-168-99-10.xml").write_text(PHASE4_XML_SCAN1)
            db_path = str(Path(tmpdir) / "nested.db")
            counts = imp.import_directory(tmpdir, db_path=db_path)
            self.assertEqual(counts["imported"], 1)

    def test_real_cidr_subnet_map_longest_prefix_and_backfill(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = str(tmp / "cidr.db")
            (tmp / "lab_phase4_HOST_192-168-99-10.xml").write_text(PHASE4_XML_SCAN1)
            imp.import_directory(str(tmp), db_path=db_path)

            conn = sqlite3.connect(db_path)
            self.assertEqual(
                conn.execute("SELECT subnet FROM assets WHERE ip = '192.168.99.10'").fetchone()[0],
                "192.168.99.0/24",
            )
            conn.close()

            subnets_txt = tmp / "vlans.txt"
            subnets_txt.write_text(
                "# Corporate VLAN definitions\n"
                "192.168.96.0/22,Corp-Core\n"
                "192.168.99.0/26  # Management-Small\n"
                "10.138.128.0/18\n"
            )
            imp.import_subnets_file(str(subnets_txt), db_path=db_path, recompute=True)

            conn = sqlite3.connect(db_path)
            self.assertEqual(
                conn.execute("SELECT subnet FROM assets WHERE ip = '192.168.99.10'").fetchone()[0],
                "192.168.99.0/26 (Management-Small)",
            )
            entries = imp.load_subnet_map(conn)
            self.assertEqual(imp.resolve_subnet("192.168.97.5", entries), "192.168.96.0/22 (Corp-Core)")
            self.assertEqual(imp.resolve_subnet("10.138.140.5", entries), "10.138.128.0/18")
            self.assertEqual(imp.resolve_subnet("172.16.5.9", entries), "172.16.5.0/24")
            conn.close()


if __name__ == "__main__":
    unittest.main()
