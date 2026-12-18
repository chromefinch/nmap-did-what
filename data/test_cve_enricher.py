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


if __name__ == "__main__":
    unittest.main()
