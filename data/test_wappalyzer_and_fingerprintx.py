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


if __name__ == "__main__":
    unittest.main()
