#!/usr/bin/env python3
"""Offline unit tests for wappalyzer_taxonomy.py, fingerprintx import, and asset_apps catalog."""

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wappalyzer_taxonomy as wt
import device_identifier as di
import UnifiedSecurityImporter as imp


class TestWappalyzerAndFingerprintx(unittest.TestCase):
    def test_build_wappalyzer_catalog_from_local_dir_and_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            (src / "technologies").mkdir(parents=True)
            (src / "categories.json").write_text(json.dumps({
                "1": {"name": "CMS"},
                "10": {"name": "Analytics"},
                "59": {"name": "Font scripts"},
                "64": {"name": "Reverse proxies"},
            }))
            (src / "technologies" / "m.json").write_text(json.dumps({
                "Matomo": {"cats": [10], "cpe": "cpe:2.3:a:matomo:matomo"},
                "MyFakeFont": {"cats": [59]},
            }))
            (src / "technologies" / "e.json").write_text(json.dumps({
                "Envoy": {"cats": [64], "cpe": "cpe:2.3:a:envoyproxy:envoy"},
            }))

            tax = wt.load_taxonomy(cache_dir=Path(tmp) / "cache", local_dir=src, offline=True)
            matomo = tax.lookup("matomo")
            self.assertIsNotNone(matomo)
            self.assertEqual(matomo["name"], "Matomo")
            self.assertEqual(matomo["app_category"], "Monitoring / Analytics")
            self.assertEqual(matomo["device_role"], "SIEM / Monitoring")
            self.assertEqual(matomo["cpe"], "cpe:2.3:a:matomo:matomo")

            envoy = tax.lookup("envoy")
            self.assertEqual(envoy["app_category"], "Reverse Proxy / Networking")
            self.assertEqual(envoy["device_role"], "Firewall / Router / Proxy")

            # Cosmetic font script should be filtered out (returns None)
            self.assertIsNone(tax.lookup("MyFakeFont"))

    def test_wappalyzer_categorizes_unknown_nuclei_tech_detect_automatically(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            (src / "technologies").mkdir(parents=True)
            (src / "categories.json").write_text(json.dumps({"13": {"name": "Issue trackers"}}))
            (src / "technologies" / "r.json").write_text(json.dumps({
                "Redmine": {"cats": [13], "cpe": "cpe:2.3:a:redmine:redmine"},
            }))
            tax = wt.load_taxonomy(cache_dir=Path(tmp) / "cache", local_dir=src, offline=True)
            role, apps, conf, src_str, recs = di.classify_host_detailed(
                {"ip": "10.0.1.5", "hostname": "", "os": "Linux", "vendor": ""},
                [{"template_id": "tech-detect", "template_name": "Wappalyzer", "matcher_name": "redmine", "tags": "tech", "port": 3000, "matched_at": "http://10.0.1.5:3000"}],
                [], [], taxonomy=tax,
            )
            self.assertEqual(role, "DevOps / Container Platform")
            self.assertEqual(apps, "Redmine")
            self.assertEqual(conf, "High (Nuclei)")
            self.assertEqual(recs[0]["app_category"], "DevOps / Collaboration")

    def test_fingerprintx_identifies_headless_devices_and_populates_asset_apps(self):
        xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -A 10.0.5.10" start="1700000000">
  <host starttime="1700000000" endtime="1700000010">
    <status state="up"/>
    <address addr="10.0.5.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port>
      <port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>
    </ports>
    <os><osmatch name="Linux 5.15" accuracy="96"/></os>
  </host>
  <host starttime="1700000000" endtime="1700000010">
    <status state="up"/>
    <address addr="10.0.5.20" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="502"><state state="open"/><service name="mbap"/></port>
    </ports>
  </host>
  <runstats><finished time="1700000010" elapsed="10"/></runstats>
</nmaprun>
"""
        fpx_jsonl = "\n".join([
            json.dumps({"ip": "10.0.5.10", "port": 5432, "protocol": "postgresql", "transport": "tcp", "version": "16.2", "metadata": {"version": "16.2"}}),
            json.dumps({"ip": "10.0.5.10", "port": 6379, "protocol": "redis", "transport": "tcp", "version": "7.2.4"}),
            json.dumps({"ip": "10.0.5.20", "port": 502, "protocol": "modbus", "transport": "tcp", "metadata": {"product": "PLC"}}),
        ]) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "lab_phase4_HOST_10-0-5.xml").write_text(xml)
            (t / "lab_phase6_fingerprintx_HOST_10-0-5.jsonl").write_text(fpx_jsonl)
            db = str(t / "test.db")
            counts = imp.import_directory(str(t), db_path=db)
            self.assertEqual(counts["fingerprintx"], 3)
            self.assertGreaterEqual(counts["asset_apps"], 3)

            conn = sqlite3.connect(db)
            db_host = conn.execute(
                "SELECT device_role, detected_apps, identity_confidence FROM assets WHERE ip = '10.0.5.10'"
            ).fetchone()
            self.assertEqual(db_host[0], "Database Server")
            self.assertIn("PostgreSQL 16.2", db_host[1])
            self.assertIn("Redis 7.2.4", db_host[1])
            self.assertEqual(db_host[2], "High (Fingerprintx)")

            plc_host = conn.execute(
                "SELECT device_role, detected_apps, identity_confidence FROM assets WHERE ip = '10.0.5.20'"
            ).fetchone()
            self.assertEqual(plc_host, ("OT / ICS / PLC", "Modbus PLC", "High (Fingerprintx)"))

            apps_rows = conn.execute("SELECT app_name, app_category, version FROM asset_apps WHERE ip = '10.0.5.10' ORDER BY app_name").fetchall()
            self.assertEqual(apps_rows, [("PostgreSQL", "Databases", "16.2"), ("Redis", "Databases", "7.2.4")])
            conn.close()

    def test_multi_app_container_host_detection(self):
        nuclei = [
            {"template_id": "grafana-detect", "template_name": "Grafana", "matcher_name": "", "tags": "panel,grafana", "port": 3333},
            {"template_id": "frigate-api-exposure", "template_name": "Frigate NVR", "matcher_name": "", "tags": "frigate,nvr", "port": 5000},
            {"template_id": "openwebui-panel", "template_name": "Open WebUI", "matcher_name": "", "tags": "panel,openwebui", "port": 3000},
            {"template_id": "favicon-detect", "template_name": "favicon", "matcher_name": "plex-server", "tags": "tech,favicon", "port": 32400},
        ]
        role, apps, conf, _, recs = di.classify_host_detailed(
            {"ip": "172.16.0.8", "hostname": "", "os": "Linux", "vendor": ""},
            nuclei, [], [],
        )
        self.assertEqual(role, "Multi-App / Container Host")
        self.assertEqual(conf, "High (Nuclei)")
        self.assertEqual(len(recs), 4)
        self.assertEqual({r["app_category"] for r in recs}, {"Monitoring / Analytics", "Surveillance / NVR", "AI / LLM", "Media / Streaming"})

    def test_fingerprintx_http_headers_and_iot_metadata_identification(self):
        # OPNsense on non-standard HTTPS :3443
        role, apps, conf, src, _ = di.classify_host_detailed(
            {"ip": "172.16.8.8", "hostname": "", "os": "", "vendor": ""},
            [], [], [],
            fingerprintx_rows=[{
                "port": 3443, "protocol": "https", "version": "OPNsense", "banner": "",
                "metadata_json": json.dumps({"cpes": ["cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"]}),
            }],
        )
        self.assertEqual(role, "Firewall / Router / Proxy")
        self.assertIn("OPNsense", apps)
        self.assertEqual(conf, "High (Fingerprintx)")

        # Smart TV / Streaming Receiver (NRDP) + AirPlay + HomeKit bridge
        role_tv, apps_tv, conf_tv, _, _ = di.classify_host_detailed(
            {"ip": "192.168.32.150", "hostname": "", "os": "", "vendor": ""},
            [], [], [],
            fingerprintx_rows=[{
                "port": 9080, "protocol": "http", "version": "NRDP/2026.2.3.0-abc", "banner": "",
                "metadata_json": json.dumps({"responseHeaders": {"Server": ["NRDP/2026.2.3.0-abc"]}}),
            }],
        )
        self.assertEqual(role_tv, "IoT / Smart Home")
        self.assertIn("NRDP", apps_tv)
        self.assertEqual(conf_tv, "High (Fingerprintx)")

        role_hk, apps_hk, conf_hk, _, _ = di.classify_host_detailed(
            {"ip": "192.168.32.7", "hostname": "", "os": "", "vendor": ""},
            [], [], [],
            fingerprintx_rows=[{
                "port": 21064, "protocol": "http", "version": "", "banner": "",
                "metadata_json": json.dumps({"responseHeaders": {"Content-Type": ["application/hap+json"]}}),
            }],
        )
        self.assertEqual(role_hk, "IoT / Smart Home")
        self.assertIn("Apple HomeKit Bridge", apps_hk)
        self.assertEqual(conf_hk, "High (Fingerprintx)")

        # Bare generic HTTP 404 with no product info must NOT falsely elevate to High (Fingerprintx)
        _, _, conf_404, _, _ = di.classify_host_detailed(
            {"ip": "192.168.32.32", "hostname": "", "os": "", "vendor": ""},
            [], [{"port": 5556, "service_info": "http", "http_title": ""}], [],
            fingerprintx_rows=[{
                "port": 5556, "protocol": "http", "version": "", "banner": "",
                "metadata_json": json.dumps({"status": "404 Not Found", "responseHeaders": {}}),
            }],
        )
        self.assertNotEqual(conf_404, "High (Fingerprintx)")

    def test_fingerprintx_cpes_and_headers_feed_cve_enricher(self):
        import cve_enricher
        import intel_extractors

        direct_cpes, slug_items = intel_extractors.extract_fingerprintx_intel(
            protocol="https",
            version="nginx/1.24.0",
            banner="",
            metadata_json=json.dumps({
                "cpes": [
                    "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*",        # wildcard -> must skip
                    "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*",   # versioned -> keep & normalize
                ],
                "responseHeaders": {"Server": ["nginx/1.24.0"]},
            }),
        )
        self.assertEqual(len(direct_cpes), 1)
        self.assertIn("openssh:9.6:p1", direct_cpes[0][0])
        self.assertTrue(any(s == "nginx" and v == "1.24.0" for s, v, _ in slug_items))

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "fpx_cve.db"
            conn = sqlite3.connect(str(db))
            imp.init_database(str(db), conn=conn)
            conn.execute(
                """
                INSERT INTO fingerprintx_results (ip, ip_int, subnet, port, protocol, version, banner, metadata_json)
                VALUES ('10.1.2.3', 167838211, '10.1.2.0/24', 443, 'https', 'nginx/1.24.0', '', ?)
                """,
                (json.dumps({"cpes": ["cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"]}),),
            )
            conn.commit()
            rows, _ = cve_enricher.collect_asset_cpes(conn, services_only=True)
            conn.close()
            found_cpes = {r[8] for r in rows}
            self.assertIn("cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*", found_cpes)
            self.assertIn("cpe:2.3:a:openbsd:openssh:9.6:p1:*:*:*:*:*:*", found_cpes)


if __name__ == "__main__":
    unittest.main()
