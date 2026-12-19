#!/usr/bin/env python3
"""Offline unit tests for Nuclei-first device_identifier.py."""

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import device_identifier as di
import UnifiedSecurityImporter as imp


class TestDeviceIdentifier(unittest.TestCase):
    def test_nuclei_overrides_misguessed_os_and_suppresses_noise(self):
        asset = {"ip": "172.16.8.107", "hostname": "", "os": "Apple iOS 17", "vendor": ""}
        nuclei = [
            {"template_id": "http-missing-security-headers", "template_name": "HTTP Missing Security Headers", "matcher_name": "csp", "tags": "misconfig,headers", "extracted_results": ""},
            {"template_id": "tech-detect", "template_name": "Wappalyzer", "matcher_name": "uvicorn", "tags": "tech", "extracted_results": ""},
            {"template_id": "openwebui-panel", "template_name": "Openweb UI Panel - Detect", "matcher_name": "", "tags": "panel,openwebui,login", "extracted_results": ""},
            {"template_id": "cors-misconfig", "template_name": "CORS Misconfiguration", "matcher_name": "", "tags": "cors,misconfig", "extracted_results": ""},
        ]
        role, apps, conf, src = di.classify_host(asset, nuclei, [], [])
        self.assertEqual(role, "AI / LLM Platform")
        self.assertEqual(apps, "Open WebUI")
        self.assertEqual(conf, "High (Nuclei)")
        self.assertIn("openwebui-panel", src)

    def test_nuclei_version_extraction_and_grafana_metrics_false_positive_filtering(self):
        asset = {"ip": "172.16.0.8", "hostname": "", "os": "Linux 4.15 - 5.19", "vendor": ""}
        nuclei = [
            {"template_id": "grafana-detect", "template_name": "Grafana Login Panel - Detect", "matcher_name": "", "tags": "panel,grafana", "extracted_results": ""},
            {"template_id": "grafana-metrics-exposure", "template_name": "Grafana Metrics Endpoint", "matcher_name": "", "tags": "grafana,exposure,metrics", "extracted_results": "13.0.2"},
            # These falsely trigger on Grafana /metrics and must NOT label the host as Kubernetes/Postgres/WordPress
            {"template_id": "kubernetes-metrics", "template_name": "Detect Kubernetes Exposed Metrics", "matcher_name": "", "tags": "kubernetes,exposure", "extracted_results": ""},
            {"template_id": "postgres-exporter-metrics", "template_name": "Postgres Exporter Metrics", "matcher_name": "", "tags": "postgres,exposure", "extracted_results": ""},
            {"template_id": "wordpress-plugin-detect", "template_name": "Wordpress Plugin Detection", "matcher_name": "canvas", "tags": "tech,wp,wordpress", "extracted_results": ""},
            {"template_id": "frigate-api-exposure", "template_name": "Frigate NVR - API Exposure", "matcher_name": "", "tags": "frigate,nvr,iot,camera", "extracted_results": ""},
            {"template_id": "favicon-detect", "template_name": "favicon-detection", "matcher_name": "plex-server", "tags": "tech,favicon", "extracted_results": "-895890586"},
        ]
        role, apps, conf, _ = di.classify_host(asset, nuclei, [], [])
        self.assertEqual(role, "SIEM / Monitoring")  # Grafana (prio 25) beats Frigate (30)
        self.assertIn("Grafana 13.0.2", apps)
        self.assertIn("Frigate NVR", apps)
        self.assertIn("Plex Media Server", apps)
        self.assertNotIn("Kubernetes", apps)
        self.assertNotIn("Postgres", apps)
        self.assertNotIn("WordPress", apps)
        self.assertNotIn("-895890586", apps)
        self.assertEqual(conf, "High (Nuclei)")

    def test_wazuh_multi_version_extraction(self):
        asset = {"ip": "172.16.8.18", "hostname": "Wazuh.chromenet", "os": "Linux", "vendor": "Proxmox"}
        nuclei = [
            {"template_id": "wazuh-panel", "template_name": "Wazuh Login Panel", "matcher_name": "", "tags": "panel,wazuh,login", "extracted_results": "2.19.6, 4.14.9"},
            {"template_id": "opensearch-dashboard-panel", "template_name": "OpenSearch Dashboard Panel - Detect", "matcher_name": "", "tags": "opensearch,panel", "extracted_results": ""},
        ]
        role, apps, conf, _ = di.classify_host(asset, nuclei, [], [])
        self.assertEqual(role, "SIEM / Monitoring")
        self.assertIn("Wazuh 4.14.9", apps)
        self.assertIn("OpenSearch Dashboard", apps)
        self.assertEqual(conf, "High (Nuclei)")

    def test_dynamic_unknown_nuclei_panel_fallback(self):
        asset = {"ip": "10.0.0.50", "hostname": "", "os": "Linux", "vendor": ""}
        nuclei = [
            {"template_id": "acme-vault-backup-panel", "template_name": "Acme Vault Backup Login Panel", "matcher_name": "", "tags": "panel,backup,login", "extracted_results": "v3.2.1"},
        ]
        role, apps, conf, src = di.classify_host(asset, nuclei, [], [])
        self.assertEqual(role, "NAS / Storage")
        self.assertEqual(apps, "Acme Vault Backup 3.2.1")
        self.assertEqual(conf, "High (Nuclei)")
        self.assertIn("acme-vault-backup-panel", src)

    def test_banner_and_port_mac_fallbacks_when_no_nuclei(self):
        # Tier 2: Nmap HTTP title fallback
        r2, a2, c2, _ = di.classify_host(
            {"ip": "192.168.99.1", "hostname": "", "os": "FreeBSD", "vendor": ""},
            [],
            [{"port": 443, "service_info": "https nginx", "http_title": "OPNsense Login"}],
            [],
        )
        self.assertEqual(r2, "Firewall / Router / Proxy")
        self.assertEqual(a2, "OPNsense")
        self.assertEqual(c2, "Medium (Banner/Title)")

        # Tier 3: Headless printer fallback
        r3, a3, c3, _ = di.classify_host(
            {"ip": "192.168.32.20", "hostname": "", "os": "Unknown", "vendor": "Brother Industries"},
            [],
            [{"port": 9100, "service_info": "jetdirect", "http_title": ""}],
            [],
        )
        self.assertEqual(r3, "Printer / MFP")
        self.assertIn("Brother", a3)
        self.assertEqual(c3, "Low (OS/Port/MAC)")

    def test_end_to_end_import_directory_populates_assets_and_fts(self):
        xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -A 172.16.8.35" start="1700000000">
  <host starttime="1700000000" endtime="1700000010">
    <status state="up"/>
    <address addr="172.16.8.35" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="lighttpd"/></port>
    </ports>
    <os><osmatch name="Linux 5.15" accuracy="98"/></os>
  </host>
  <runstats><finished time="1700000010" elapsed="10"/></runstats>
</nmaprun>
"""
        nuc = json.dumps({
            "template-id": "pi-hole-panel",
            "host": "http://172.16.8.35:80",
            "ip": "172.16.8.35",
            "port": "80",
            "matched-at": "http://172.16.8.35:80/admin",
            "info": {"name": "Pi-hole Login Panel - Detect", "severity": "info", "tags": ["tech", "pihole", "panel"]},
        }) + "\n"

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "lab_phase4_HOST_172-16-8-35.xml").write_text(xml)
            (t / "lab_phase6_nuclei_HOST_172-16-8-35_Port80.jsonl").write_text(nuc)
            db = str(t / "test.db")
            counts = imp.import_directory(str(t), db_path=db)
            self.assertEqual(counts["identified_nuclei"], 1)

            conn = sqlite3.connect(db)
            row = conn.execute(
                "SELECT device_role, detected_apps, identity_confidence, identity_source FROM assets WHERE ip = '172.16.8.35'"
            ).fetchone()
            self.assertEqual(row, ("DNS / Ad-Blocker", "Pi-hole", "High (Nuclei)", "nuclei:pi-hole-panel"))
            fts_hits = conn.execute("SELECT COUNT(*) FROM v_search WHERE content MATCH '\"Pi-hole\"'").fetchone()[0]
            self.assertGreaterEqual(fts_hits, 1)
            conn.close()


if __name__ == "__main__":
    unittest.main()
