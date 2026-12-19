#!/usr/bin/env python3
"""Offline unit tests for eol_enricher.py (CPE/WhatWeb/banner extraction, cycle matching, EOL math, caching)."""

import datetime
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import UnifiedSecurityImporter as imp
import eol_enricher as eol
import test_UnifiedSecurityImporter as imp_tests


SAMPLE_NGINX_EOL = [
    {"cycle": "1.26", "releaseDate": "2024-04-23", "eol": "2026-04-23", "latest": "1.26.2", "lts": False},
    {"cycle": "1.24", "releaseDate": "2023-04-11", "eol": "2024-05-29", "latest": "1.24.0", "lts": False},
    {"cycle": "1.18", "releaseDate": "2020-04-21", "eol": "2021-04-20", "latest": "1.18.0", "lts": False},
]

SAMPLE_UBUNTU_EOL = [
    {"cycle": "24.04", "releaseDate": "2024-04-25", "eol": "2029-05-31", "latest": "24.04.1", "lts": True},
    {"cycle": "22.04", "releaseDate": "2022-04-21", "eol": "2027-04-01", "latest": "22.04.5", "lts": True},
    {"cycle": "20.04", "releaseDate": "2020-04-23", "eol": "2025-05-31", "latest": "20.04.6", "lts": True},
    {"cycle": "18.04", "releaseDate": "2018-04-26", "eol": "2023-05-31", "latest": "18.04.6", "lts": True},
]

SAMPLE_PHP_EOL = [
    {"cycle": "8.3", "releaseDate": "2023-11-23", "eol": "2027-12-31", "latest": "8.3.14", "lts": False},
    {"cycle": "7.4", "releaseDate": "2019-11-28", "eol": "2022-11-28", "latest": "7.4.33", "lts": False},
]

SAMPLE_WIN_SERVER_EOL = [
    {"cycle": "2022", "releaseDate": "2021-08-18", "eol": "2031-10-14", "latest": "2022", "lts": True},
    {"cycle": "2012-r2", "releaseDate": "2013-10-18", "eol": "2023-10-10", "latest": "2012-r2", "lts": False},
    {"cycle": "2012", "releaseDate": "2012-09-04", "eol": "2023-10-10", "latest": "2012", "lts": False},
]

SAMPLE_LINUX_EOL = [
    {"cycle": "5.15", "releaseDate": "2021-10-31", "eol": "2026-12-31", "latest": "5.15.173", "lts": True},
]


class TestEolEnricher(unittest.TestCase):
    def test_cpe_and_banner_extraction(self):
        self.assertEqual(
            eol.cpe23_to_eol_candidate("cpe:2.3:a:igor_sysoev:nginx:1.24.0:*:*:*:*:*:*:*"),
            ("nginx", "1.24.0"),
        )
        self.assertEqual(
            eol.cpe23_to_eol_candidate("cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*"),
            ("windows-server", "2012-r2"),
        )
        self.assertIsNone(eol.cpe23_to_eol_candidate("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"))

        self.assertEqual(eol.whatweb_to_eol_candidate("PHP", "7.4.3"), ("php", "7.4.3"))
        self.assertIsNone(eol.whatweb_to_eol_candidate("UnknownCustomCMS", "1.0"))

        banners = eol.extract_banner_eol_candidates("Microsoft Windows Server 2012 R2 Standard")
        self.assertEqual(banners, [("windows-server", "2012-r2")])

        banners2 = eol.extract_banner_eol_candidates("Ubuntu Linux 20.04.6 LTS / Apache httpd 2.4.41")
        self.assertIn(("ubuntu", "20.04.6"), banners2)
        self.assertIn(("apache", "2.4.41"), banners2)

    def test_cycle_matching_and_date_math(self):
        win_cycles = [eol.parse_eol_cycle_item("windows-server", x) for x in SAMPLE_WIN_SERVER_EOL]
        m_r2 = eol.match_version_to_cycle("2012-r2", win_cycles)
        self.assertIsNotNone(m_r2)
        self.assertEqual(m_r2["cycle"], "2012-r2")

        # Boundary safety: "10.0" must NOT match cycle "1"
        dummy_cycles = [
            eol.parse_eol_cycle_item("demo", {"cycle": "1", "eol": True, "latest": "1.9"}),
            eol.parse_eol_cycle_item("demo", {"cycle": "10", "eol": False, "latest": "10.2"}),
        ]
        m10 = eol.match_version_to_cycle("10.0", dummy_cycles)
        self.assertEqual(m10["cycle"], "10")

        # Date math: EOL vs EOL_SOON vs SUPPORTED
        ub_cycles = [eol.parse_eol_cycle_item("ubuntu", x) for x in SAMPLE_UBUNTU_EOL]
        ref = datetime.date(2025, 2, 1)

        s_old, d_old, days_old = eol.evaluate_eol_status(eol.match_version_to_cycle("18.04.6", ub_cycles), ref, 180)
        self.assertEqual(s_old, "EOL")
        self.assertEqual(d_old, "2023-05-31")
        self.assertLess(days_old, 0)

        s_soon, d_soon, days_soon = eol.evaluate_eol_status(eol.match_version_to_cycle("20.04.3", ub_cycles), ref, 180)
        self.assertEqual(s_soon, "EOL_SOON")
        self.assertEqual(d_soon, "2025-05-31")
        self.assertGreaterEqual(days_soon, 0)
        self.assertLessEqual(days_soon, 180)

        s_ok, d_ok, days_ok = eol.evaluate_eol_status(eol.match_version_to_cycle("24.04.1", ub_cycles), ref, 180)
        self.assertEqual(s_ok, "SUPPORTED")
        self.assertEqual(d_ok, "2029-05-31")
        self.assertGreater(days_ok, 180)

    def test_end_to_end_offline_enrichment_and_cache_reuse(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = str(tmp / "test.db")

            # Seed Nmap XML (has nginx 1.24 CPE) + WhatWeb JSON (has PHP 7.4.3) + manual Windows Server 2012 R2 asset
            (tmp / "lab_phase4_HOST_192-168-99-10.xml").write_text(imp_tests.PHASE4_XML_SCAN1)
            (tmp / "lab_phase6_whatweb.json").write_text(
                json.dumps([
                    {
                        "target": "http://192.168.99.10:80",
                        "http_status": 200,
                        "plugins": {
                            "PHP": {"version": ["7.4.3"]},
                            "nginx": {"version": ["1.24.0"]},
                            "Title": {"string": ["Home Lab"]},
                        },
                    }
                ])
            )
            imp.import_directory(str(tmp), db_path=db_path)

            # Also insert a second host running Ubuntu 20.04 (EOL_SOON on 2025-02-01) and Windows Server 2012 R2 (EOL)
            conn = sqlite3.connect(db_path)
            conn.execute(
                """
                INSERT INTO assets (ip, ip_int, subnet, hostname, os, os_cpe, status, latest_host_id)
                VALUES ('192.168.99.20', 3232260884, '192.168.99.0/24', 'legacy-dc',
                        'Microsoft Windows Server 2012 R2', 'cpe:/o:microsoft:windows_server_2012:r2', 'up', 999)
                """
            )
            conn.execute(
                """
                INSERT INTO assets (ip, ip_int, subnet, hostname, os, os_cpe, status, latest_host_id)
                VALUES ('192.168.99.30', 3232260894, '192.168.99.0/24', 'app-srv',
                        'Ubuntu Linux 20.04.6', '', 'up', 1000)
                """
            )
            conn.commit()
            conn.close()

            # Write local offline endoflife.date JSON fixtures
            eol_dir = tmp / "eol_feeds"
            eol_dir.mkdir()
            (eol_dir / "nginx.json").write_text(json.dumps(SAMPLE_NGINX_EOL))
            (eol_dir / "php.json").write_text(json.dumps(SAMPLE_PHP_EOL))
            (eol_dir / "ubuntu.json").write_text(json.dumps(SAMPLE_UBUNTU_EOL))
            (eol_dir / "windows-server.json").write_text(json.dumps(SAMPLE_WIN_SERVER_EOL))
            (eol_dir / "linux.json").write_text(json.dumps(SAMPLE_LINUX_EOL))

            stats = eol.enrich_eol_database(
                db_path=db_path,
                cache_dir=str(tmp / "eol_cache"),
                local_eol_dir=str(eol_dir),
                offline=True,
                reference_date="2025-02-01",
                soon_days=180,
            )
            # Expect 6 matched instances:
            # - 192.168.99.10:80 nginx 1.24 (CPE; EOL) — deduplicated with WhatWeb nginx 1.24.0
            # - 192.168.99.10:443 nginx 1.24 (banner fallback; EOL)
            # - 192.168.99.10:80 php 7.4.3 (WhatWeb; EOL)
            # - 192.168.99.10:0 linux 5.15 (OS CPE; SUPPORTED LTS)
            # - 192.168.99.20:0 windows-server 2012-r2 (OS CPE; EOL)
            # - 192.168.99.30:0 ubuntu 20.04.6 (OS banner; EOL_SOON on 2025-02-01)
            self.assertEqual(stats["matched"], 6)
            self.assertEqual(stats["eol"], 4)
            self.assertEqual(stats["eol_soon"], 1)
            self.assertEqual(stats["supported"], 1)
            self.assertEqual(stats["eol_hosts"], 2)  # 192.168.99.10 and 192.168.99.20

            # Second pure-offline run WITHOUT local_eol_dir must reuse SQLite eol_cycles cache cleanly
            stats2 = eol.enrich_eol_database(
                db_path=db_path,
                cache_dir=str(tmp / "eol_cache"),
                offline=True,
                reference_date="2025-07-01",  # After Ubuntu 20.04 EOL (2025-05-31) -> now EOL!
                soon_days=180,
            )
            self.assertEqual(stats2["matched"], 6)
            self.assertEqual(stats2["eol"], 5)
            self.assertEqual(stats2["eol_soon"], 0)
            self.assertEqual(stats2["supported"], 1)
            self.assertEqual(stats2["eol_hosts"], 3)

    def test_proxmox_30_suppressed_and_real_version_extracted_from_whatweb_and_nse(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = str(tmp / "pve.db")
            xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -A 192.168.99.60" start="1700000600">
  <host starttime="1700000601" endtime="1700000610">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.99.60" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="8006"><state state="open"/>
        <service name="https" product="Proxmox Virtual Environment" version="3.0">
          <cpe>cpe:/a:proxmox:proxmox_virtual_environment:3.0</cpe>
        </service>
        <script id="http-headers" output="Server: pve-api-daemon/3.0&#10;X-Powered-By: PHP/7.4.3"/>
      </port>
    </ports>
  </host>
  <runstats><finished elapsed="3.0"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""
            (tmp / "lab_phase4_HOST_192-168-99-60.xml").write_text(xml)
            (tmp / "lab_phase6_whatweb.json").write_text(json.dumps([{
                "target": "https://192.168.99.60:8006",
                "http_status": 200,
                "plugins": {
                    "Script": {"string": ["/pve2/js/pvemanagerlib.js?ver=9.2"]},
                },
            }]))
            imp.import_directory(str(tmp), db_path=db_path)

            eol_dir = tmp / "eol"
            eol_dir.mkdir()
            (eol_dir / "proxmox-ve.json").write_text(json.dumps([
                {"cycle": "9", "releaseDate": "2025-08-01", "eol": "2028-08-31", "latest": "9.2", "lts": False},
                {"cycle": "3", "releaseDate": "2013-05-20", "eol": "2016-12-31", "latest": "3.4", "lts": False},
            ]))
            (eol_dir / "php.json").write_text(json.dumps(SAMPLE_PHP_EOL))

            stats = eol.enrich_eol_database(
                db_path=db_path,
                cache_dir=str(tmp / "cache"),
                local_eol_dir=str(eol_dir),
                offline=True,
                reference_date="2026-01-01",
            )
            # Proxmox 3.0 must NOT show up as EOL; real Proxmox 9.2 from WhatWeb JS is SUPPORTED; PHP 7.4.3 from http-headers is EOL!
            self.assertEqual(stats["matched"], 2)
            self.assertEqual(stats["eol"], 1)
            self.assertEqual(stats["supported"], 1)

            conn = sqlite3.connect(db_path)
            rows = dict(conn.execute("SELECT product, detected_version || ':' || eol_status FROM asset_eol").fetchall())
            self.assertEqual(rows["proxmox-ve"], "9.2:SUPPORTED")
            self.assertEqual(rows["php"], "7.4.3:EOL")
            conn.close()


if __name__ == "__main__":
    unittest.main()
