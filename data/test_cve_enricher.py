#!/usr/bin/env python3
"""Offline unit tests for cve_enricher.py (CPE 2.2->2.3, CVSS parsing, CISA KEV, local NVD JSON, caching)."""

import gzip
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import UnifiedSecurityImporter as imp
import cve_enricher as enr
import test_UnifiedSecurityImporter as imp_tests


SAMPLE_KEV = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-6387",
            "vendorProject": "OpenBSD",
            "product": "OpenSSH",
            "vulnerabilityName": "OpenSSH RegreSSHion",
            "dateAdded": "2024-07-02",
            "dueDate": "2024-07-23",
            "knownRansomwareCampaignUse": "Known",
            "requiredAction": "Upgrade OpenSSH to 9.8p1+.",
            "shortDescription": "Race condition in sshd.",
        }
    ]
}

SAMPLE_NVD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-6387",
                "published": "2024-07-01T12:00:00.000",
                "descriptions": [{"lang": "en", "value": "OpenSSH sshd signal handler race condition."}],
                "metrics": {
                    "cvssMetricV31": [
                        {"type": "Secondary", "cvssData": {"baseScore": 7.0, "baseSeverity": "HIGH"}},
                        {"type": "Primary", "cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}},
                    ]
                },
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"}],
                "configurations": [
                    {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*"}]}]}
                ],
            }
        },
        {
            "cve": {
                "id": "CVE-2023-0001",
                "published": "2023-01-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "Low severity nginx info leak."}],
                "metrics": {
                    "cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": 3.5}, "baseSeverity": "LOW"}]
                },
                "configurations": [
                    {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:igor_sysoev:nginx:1.24:*:*:*:*:*:*:*"}]}]}
                ],
            }
        },
    ]
}


class TestCveEnricher(unittest.TestCase):
    def test_cpe_22_to_23_and_version_check(self):
        c1 = enr.cpe_22_to_23("cpe:/a:openbsd:openssh:9.6")
        self.assertEqual(c1, "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*")
        self.assertTrue(enr.cpe23_has_version(c1))

        c_nover = enr.cpe_22_to_23("cpe:/o:linux:linux_kernel")
        self.assertEqual(c_nover, "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*")
        self.assertFalse(enr.cpe23_has_version(c_nover))

        c23 = enr.cpe_22_to_23("cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*")
        self.assertEqual(c23, "cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*")
        self.assertIsNone(enr.cpe_22_to_23("invalid"))

    def test_extract_cvss_prefers_primary_v31_and_falls_back_to_v2(self):
        p0 = enr.parse_nvd_cve_item(SAMPLE_NVD["vulnerabilities"][0])
        self.assertEqual(p0["cvss_score"], 8.1)
        self.assertEqual(p0["cvss_version"], "3.1")
        self.assertEqual(p0["severity"], "HIGH")

        p1 = enr.parse_nvd_cve_item(SAMPLE_NVD["vulnerabilities"][1])
        self.assertEqual(p1["cvss_score"], 3.5)
        self.assertEqual(p1["cvss_version"], "2.0")
        self.assertEqual(p1["severity"], "LOW")

    def test_offline_enrichment_with_gzip_nvd_and_kev_and_cache_reuse(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = str(tmp / "test.db")
            (tmp / "lab_phase4_HOST_192-168-99-10.xml").write_text(imp_tests.PHASE4_XML_SCAN1)
            imp.import_directory(str(tmp), db_path=db_path)

            kev_file = tmp / "kev.json"
            kev_file.write_text(json.dumps(SAMPLE_KEV))
            nvd_gz = tmp / "nvd_feed.json.gz"
            nvd_gz.write_bytes(gzip.compress(json.dumps(SAMPLE_NVD).encode("utf-8")))

            stats = enr.enrich_database(
                db_path=db_path,
                cache_dir=str(tmp / "cache"),
                offline=True,
                kev_file=str(kev_file),
                local_nvd_json=str(nvd_gz),
            )
            self.assertEqual(stats["findings"], 2)
            self.assertEqual(stats["kev_hits"], 1)
            self.assertEqual(stats["high"], 1)
            self.assertEqual(stats["low"], 1)

            conn = sqlite3.connect(db_path)
            kev_row = conn.execute(
                "SELECT ip, port, cve_id, is_kev, kev_ransomware, kev_action FROM asset_cves WHERE is_kev = 1"
            ).fetchone()
            self.assertEqual(
                kev_row,
                ("192.168.99.10", 22, "CVE-2024-6387", 1, "Known", "Upgrade OpenSSH to 9.8p1+."),
            )
            # Verify FTS5 search indexes the CVE ID
            fts = conn.execute(
                "SELECT host_id FROM v_search WHERE content MATCH '\"CVE-2024-6387\"'"
            ).fetchall()
            self.assertTrue(len(fts) >= 1)
            conn.close()

            # Second pure-offline run with --min-cvss 7.0 reuses SQLite cache and filters out the 3.5 LOW CVE
            stats2 = enr.enrich_database(
                db_path=db_path,
                cache_dir=str(tmp / "cache"),
                offline=True,
                kev_file=str(kev_file),
                min_cvss=7.0,
            )
            self.assertEqual(stats2["findings"], 1)
            self.assertEqual(stats2["kev_hits"], 1)

    def test_false_positive_filters_and_openssh_and_nvd_isvulnerable(self):
        from unittest.mock import patch

        # 1. OpenSSH portable CPE splits p-release into CPE 2.3 update field
        self.assertEqual(
            enr.cpe_22_to_23("cpe:/a:openbsd:openssh:10.0p2"),
            "cpe:2.3:a:openbsd:openssh:10.0:p2:*:*:*:*:*:*",
        )

        # 2. Rejected & Disputed NVD entries are dropped by default
        disputed = {
            "cve": {
                "id": "CVE-2025-9999",
                "vulnStatus": "Disputed",
                "descriptions": [{"lang": "en", "value": "** DISPUTED ** Something."}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 5.3, "baseSeverity": "MEDIUM"}}]},
            }
        }
        rejected = {
            "cve": {
                "id": "CVE-2025-8888",
                "vulnStatus": "Rejected",
                "descriptions": [{"lang": "en", "value": "** REJECT ** Duplicate."}],
            }
        }
        self.assertIsNone(enr.parse_nvd_cve_item(rejected))
        self.assertIsNone(enr.parse_nvd_cve_item(disputed))
        self.assertIsNotNone(enr.parse_nvd_cve_item(disputed, include_disputed=True))

        # 3. NVD query includes valueless `&isVulnerable` flag
        captured_urls = []

        def fake_get(url, headers=None, timeout=30):
            captured_urls.append(url)
            return {"totalResults": 0, "vulnerabilities": []}

        with patch.object(enr, "_http_get_json", side_effect=fake_get):
            enr.fetch_nvd_cves_for_cpe("cpe:2.3:a:openbsd:openssh:10.0:p2:*:*:*:*:*:*")
        self.assertEqual(len(captured_urls), 1)
        self.assertTrue(captured_urls[0].endswith("&isVulnerable"), captured_urls[0])

    def test_multi_source_http_smb_whatweb_nuclei_and_bogus_suppression(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = str(tmp / "intel.db")
            # XML with bogus Proxmox 3.0 CPE, broad samba:4, low-confidence 88% OS guesses, AND real HTTP/SMB NSE scripts
            xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -A 192.168.99.50" start="1700000500">
  <host starttime="1700000501" endtime="1700000510">
    <status state="up" reason="arp-response"/>
    <address addr="192.168.99.50" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="8006"><state state="open"/>
        <service name="http" product="Proxmox Virtual Environment" version="3.0">
          <cpe>cpe:/a:proxmox:proxmox_virtual_environment:3.0</cpe>
        </service>
        <script id="http-headers" output="Server: pve-api-daemon/3.0&#10;X-Jenkins: 2.440.1&#10;X-Powered-By: PHP/8.2.12"/>
      </port>
      <port protocol="tcp" portid="445"><state state="open"/>
        <service name="microsoft-ds" product="Samba" version="4">
          <cpe>cpe:/a:samba:samba:4</cpe>
        </service>
      </port>
    </ports>
    <hostscript>
      <script id="smb-os-discovery" output="OS: Windows 6.1 (Samba 4.19.5-Ubuntu)"/>
    </hostscript>
    <os>
      <osmatch name="Cisco IOS 12.2" accuracy="88"><osclass><cpe>cpe:/o:cisco:ios:12.2</cpe></osclass></osmatch>
      <osmatch name="Google Android 10" accuracy="86"><osclass><cpe>cpe:/o:google:android:10</cpe></osclass></osmatch>
    </os>
  </host>
  <runstats><finished elapsed="5.0"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""
            (tmp / "lab_phase4_HOST_192-168-99-50.xml").write_text(xml)
            # WhatWeb leaks the real Proxmox VE 9.2.1 JS asset version!
            (tmp / "lab_phase6_whatweb.json").write_text(json.dumps([{
                "target": "https://192.168.99.50:8006",
                "http_status": 200,
                "plugins": {
                    "Script": {"string": ["/pve2/js/pvemanagerlib.js?ver=9.2.1"]},
                    "Title": {"string": ["Proxmox Virtual Environment"]},
                },
            }]))
            # Nuclei confirms a real CVE directly + extracts Grafana 10.4.1
            (tmp / "lab_nuclei.jsonl").write_text(
                json.dumps({
                    "template-id": "CVE-2024-6387",
                    "host": "https://192.168.99.50:8006",
                    "matched-at": "https://192.168.99.50:8006",
                    "ip": "192.168.99.50",
                    "info": {"name": "Verified CVE Test", "severity": "high", "classification": {"cve-id": ["CVE-2024-6387"]}},
                }) + "\n" +
                json.dumps({
                    "template-id": "grafana-detect",
                    "host": "http://192.168.99.50:3000",
                    "matched-at": "http://192.168.99.50:3000/login",
                    "ip": "192.168.99.50",
                    "extracted-results": ["10.4.1"],
                    "info": {"name": "Grafana Panel Detect", "severity": "info"},
                }) + "\n"
            )
            imp.import_directory(str(tmp), db_path=db_path)

            conn = sqlite3.connect(db_path)
            cpes, skipped = enr.collect_asset_cpes(conn)
            cpe_set = {r[8] for r in cpes}
            # Bogus proxmox:3.0, broad samba:4, and low-accuracy 88% Cisco/Android OS guesses must ALL be excluded!
            self.assertNotIn("cpe:2.3:a:proxmox:proxmox_virtual_environment:3.0:*:*:*:*:*:*:*", cpe_set)
            self.assertNotIn("cpe:2.3:a:samba:samba:4:*:*:*:*:*:*:*", cpe_set)
            self.assertNotIn("cpe:2.3:o:cisco:ios:12.2:*:*:*:*:*:*:*", cpe_set)
            self.assertGreaterEqual(skipped["bogus"], 1)
            self.assertGreaterEqual(skipped["broad"], 1)

            # High-precision HTTP NSE, SMB NSE, WhatWeb JS, and Nuclei versions MUST be discovered!
            self.assertIn("cpe:2.3:a:proxmox:proxmox_virtual_environment:9.2.1:*:*:*:*:*:*:*", cpe_set)
            self.assertIn("cpe:2.3:a:jenkins:jenkins:2.440.1:*:*:*:*:*:*:*", cpe_set)
            self.assertIn("cpe:2.3:a:php:php:8.2.12:*:*:*:*:*:*:*", cpe_set)
            self.assertIn("cpe:2.3:a:samba:samba:4.19.5:*:*:*:*:*:*:*", cpe_set)
            self.assertIn("cpe:2.3:a:grafana:grafana:10.4.1:*:*:*:*:*:*:*", cpe_set)
            conn.close()

            # Direct Nuclei CVE lands in asset_cves with source='nuclei-verified' and KEV flag!
            kev_file = tmp / "kev.json"
            kev_file.write_text(json.dumps(SAMPLE_KEV))
            stats = enr.enrich_database(
                db_path=db_path, cache_dir=str(tmp / "c"), offline=True,
                kev_file=str(kev_file), skip_epss=True, skip_osv=True, skip_exploitdb=True,
            )
            self.assertEqual(stats["kev_hits"], 1)
            conn = sqlite3.connect(db_path)
            row = conn.execute("SELECT cve_id, source, is_kev FROM asset_cves WHERE cve_id = 'CVE-2024-6387'").fetchone()
            self.assertEqual(row, ("CVE-2024-6387", "nuclei-verified", 1))
            conn.close()

    def test_epss_gzip_streaming_and_osv_ghsa_offline_enrichment(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            db_path = str(tmp / "epss_osv.db")
            (tmp / "lab_phase4_HOST_192-168-99-10.xml").write_text(imp_tests.PHASE4_XML_SCAN1)
            (tmp / "lab_phase6_whatweb.json").write_text(json.dumps([{
                "target": "http://192.168.99.10:80",
                "http_status": 200,
                "plugins": {
                    "jQuery": {"version": ["3.4.1"]},
                    "Grafana": {"version": ["10.2.0"]},
                },
            }]))
            imp.import_directory(str(tmp), db_path=db_path)

            kev_file = tmp / "kev.json"
            nvd_file = tmp / "nvd.json"
            osv_file = tmp / "osv.json"
            epss_gz = tmp / "epss_scores.csv.gz"

            kev_file.write_text(json.dumps(SAMPLE_KEV))
            nvd_file.write_text(json.dumps(SAMPLE_NVD))
            osv_file.write_text(json.dumps({
                "npm:jquery:3.4.1": {
                    "vulns": [{
                        "id": "GHSA-gxr4-xjj5-5px2",
                        "aliases": ["CVE-2020-11022"],
                        "summary": "jQuery XSS in htmlPrefilter.",
                        "database_specific": {"severity": "MODERATE", "cvss_score": 6.1},
                        "references": [{"url": "https://github.com/advisories/GHSA-gxr4-xjj5-5px2"}],
                    }]
                },
                "Go:github.com/grafana/grafana:10.2.0": {
                    "vulns": [{
                        "id": "GHSA-graf-9999-test",
                        "summary": "Grafana auth bypass advisory (GHSA-only, no CVE yet).",
                        "database_specific": {"severity": "CRITICAL"},
                    }]
                },
            }))
            # Gzipped EPSS feed containing 1 irrelevant CVE (must NOT bloat DB) + 2 relevant CVEs
            epss_csv = (
                "#model_version:v2025.03.14,score_date:2026-12-18\n"
                "cve,epss,percentile\n"
                "CVE-1999-9999,0.001,0.05\n"
                "CVE-2024-6387,0.942,0.999\n"
                "CVE-2020-11022,0.725,0.981\n"
            )
            epss_gz.write_bytes(gzip.compress(epss_csv.encode("utf-8")))

            stats = enr.enrich_database(
                db_path=db_path,
                cache_dir=str(tmp / "cache"),
                offline=True,
                kev_file=str(kev_file),
                local_nvd_json=str(nvd_file),
                local_osv_json=str(osv_file),
                epss_file=str(epss_gz),
                skip_exploitdb=True,
            )
            # 2 NVD CVEs + 2 OSV/GHSA advisories (CVE-2020-11022 + GHSA-graf-9999-test) = 4 total
            self.assertEqual(stats["findings"], 4)
            self.assertEqual(stats["high_epss"], 2)

            conn = sqlite3.connect(db_path)
            # Verify EPSS streaming ONLY stored relevant CVEs (NOT CVE-1999-9999!)
            stored_epss = {r[0] for r in conn.execute("SELECT cve_id FROM epss_scores").fetchall()}
            self.assertEqual(stored_epss, {"CVE-2024-6387", "CVE-2020-11022"})

            # Verify OSV/GHSA advisories landed with advisory_source='OSV/GHSA' and EPSS applied
            jq = conn.execute(
                "SELECT cve_id, advisory_source, epss_score, severity FROM asset_cves WHERE cve_id = 'CVE-2020-11022'"
            ).fetchone()
            self.assertEqual(jq, ("CVE-2020-11022", "OSV/GHSA", 0.725, "MEDIUM"))
            gh = conn.execute(
                "SELECT cve_id, advisory_source, cvss_score, severity FROM asset_cves WHERE cve_id = 'GHSA-graf-9999-test'"
            ).fetchone()
            self.assertEqual(gh, ("GHSA-graf-9999-test", "OSV/GHSA", 9.5, "CRITICAL"))
            conn.close()


if __name__ == "__main__":
    unittest.main()
