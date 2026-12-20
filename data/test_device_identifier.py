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

    def test_enterprise_cpe_tls_nse_archetypes_and_oui_generalization(self):
        # 1. Hardware CPE (cpe:/h:*) + App CPE (cpe:/a:*)
        role_sw, apps_sw, conf_sw, src_sw = di.classify_host(
            {"ip": "10.10.1.2", "hostname": "", "os": "", "os_cpe": "cpe:/h:cisco:catalyst_2960", "vendor": ""},
            [], [], [],
        )
        self.assertEqual(role_sw, "Firewall / Router / Proxy")
        self.assertIn("Cisco Catalyst 2960", apps_sw)
        self.assertIn("nmap:hw-cpe", src_sw)

        role_cam, apps_cam, _, _ = di.classify_host(
            {"ip": "10.10.2.5", "hostname": "", "os": "", "vendor": ""},
            [], [{"port": 80, "service_info": "http", "http_title": "", "cpe": "cpe:2.3:h:axis:m3046-v:*:*:*:*:*:*:*:*"}], [],
        )
        self.assertEqual(role_cam, "NVR / IP Camera")
        self.assertIn("Axis", apps_cam)

        # 2. TLS certificate vendor/product mining (and public CA Let's Encrypt ignored!)
        role_fw, apps_fw, conf_fw, src_fw = di.classify_host(
            {"ip": "10.10.1.1", "hostname": "", "os": "", "vendor": ""},
            [], [{"port": 443, "service_info": "https", "http_title": "", "ssl_common_name": "pa-fw01.corp", "ssl_issuer": "O=Palo Alto Networks, CN=PA-3220"}], [],
        )
        self.assertEqual(role_fw, "Firewall / Router / Proxy")
        self.assertIn("Palo Alto", apps_fw)
        self.assertEqual(src_fw, "tls-cert")

        role_le, _, _, src_le = di.classify_host(
            {"ip": "10.10.5.5", "hostname": "", "os": "", "vendor": ""},
            [], [{"port": 443, "service_info": "https", "http_title": "", "ssl_common_name": "app.example.com", "ssl_issuer": "O=Let's Encrypt, CN=R3"}], [],
        )
        self.assertNotIn("tls-cert", src_le)
        self.assertEqual(role_le, "Web / Application Server")

        # 3. Phase 5 NSE script mining (smb-os-discovery + snmp-sysdescr)
        role_win, apps_win, _, src_win = di.classify_host(
            {"ip": "10.10.3.10", "hostname": "", "os": "", "vendor": ""},
            [], [{"port": 445, "service_info": "microsoft-ds", "http_title": ""}], [],
            script_rows=[{"port": 445, "script_id": "smb-os-discovery", "output": "OS: Windows Server 2022 Datacenter 20348"}],
        )
        self.assertEqual(role_win, "Windows / AD Server")
        self.assertIn("Windows Server 2022", apps_win)
        self.assertIn("nse:smb-os-discovery", src_win)

        role_ups, apps_ups, _, src_ups = di.classify_host(
            {"ip": "10.10.9.4", "hostname": "", "os": "", "vendor": ""},
            [], [{"port": 161, "service_info": "snmp", "http_title": ""}], [],
            script_rows=[{"port": 161, "script_id": "snmp-sysdescr", "output": "APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.9.6)"}],
        )
        self.assertEqual(role_ups, "OT / ICS / PLC")
        self.assertIn("APC", apps_ups)
        self.assertIn("nse:snmp-sysdescr", src_ups)

        # 4. Multi-port behavioral archetypes (zero banners needed!)
        role_dc, _, conf_dc, src_dc = di.classify_host(
            {"ip": "10.10.0.10", "hostname": "", "os": "", "vendor": ""},
            [], [{"port": p, "service_info": "", "http_title": ""} for p in (53, 88, 135, 389, 445)], [],
        )
        self.assertEqual(role_dc, "Identity / Active Directory DC")
        self.assertEqual(src_dc, "archetype:ad-dc")
        self.assertEqual(conf_dc, "Medium (Port Archetype)")

        role_k8s, _, _, src_k8s = di.classify_host(
            {"ip": "10.10.4.20", "hostname": "", "os": "", "vendor": ""},
            [], [{"port": 6443, "service_info": "", "http_title": ""}, {"port": 10250, "service_info": "", "http_title": ""}], [],
        )
        self.assertEqual(role_k8s, "DevOps / Container Platform")
        self.assertEqual(src_k8s, "archetype:container")

        role_ot, _, _, src_ot = di.classify_host(
            {"ip": "10.10.8.50", "hostname": "", "os": "", "vendor": ""},
            [], [{"port": 502, "service_info": "", "http_title": ""}], [],
        )
        self.assertEqual(role_ot, "OT / ICS / PLC")
        self.assertEqual(src_ot, "archetype:ot-ics")

        # 5. Expanded enterprise MAC OUI vendor families
        self.assertEqual(di.classify_host({"ip": "10.10.6.1", "hostname": "", "os": "", "vendor": "Zebra Technologies"}, [], [], [])[0], "Printer / MFP")
        self.assertEqual(di.classify_host({"ip": "10.10.6.2", "hostname": "", "os": "", "vendor": "Avigilon Corporation"}, [], [], [])[0], "NVR / IP Camera")
        self.assertEqual(di.classify_host({"ip": "10.10.6.3", "hostname": "", "os": "", "vendor": "Eaton Corporation"}, [], [], [])[0], "OT / ICS / PLC")
        self.assertEqual(di.classify_host({"ip": "10.10.6.4", "hostname": "", "os": "", "vendor": "Polycom"}, [], [], [])[0], "VoIP / PBX")


if __name__ == "__main__":
    unittest.main()
