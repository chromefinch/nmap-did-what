#!/usr/bin/env python3
"""Offline unit tests for false-positive reduction (#1-#5):
  - Distro backport parsing (Debian 7+deb13u4 -> Debian 13, Ubuntu 3ubuntu13.20 -> Ubuntu 24.04)
  - dpkg_version_compare & Debian Security Tracker backport verification
  - Platform/libc applicability (CVE-2026-123158 musl-only dropped on Ubuntu/Debian, kept on bare/Alpine)
  - Bogus service CPE suppression (aiohttp -> python)
  - Attack vector (LOCAL downgraded to LOW) & 4-tier confidence rating
  - Appliance Nmap -O kernel EOL suppression (Reolink/PiKVM confirmed via Nuclei)
"""

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import UnifiedSecurityImporter as imp
import cve_enricher as ce
import eol_enricher as ee
import intel_extractors as ie


class TestFalsePositiveReduction(unittest.TestCase):
    def test_distro_banner_parsing_and_dpkg_compare(self):
        d13 = ie.parse_distro_package_banner("ssh OpenSSH 10.0p2 Debian 7+deb13u4")
        self.assertEqual(d13["distro"], "debian")
        self.assertEqual(d13["release"], "13")
        self.assertEqual(d13["codename"], "trixie")
        self.assertEqual(d13["pkg_version"], "1:10.0p2-7+deb13u4")
        self.assertEqual(d13["libc"], "glibc")

        d12 = ie.parse_distro_package_banner("ssh OpenSSH 9.2p1 Debian 2+deb12u10")
        self.assertEqual(d12["release"], "12")
        self.assertEqual(d12["codename"], "bookworm")

        u24 = ie.parse_distro_package_banner("ssh OpenSSH 9.6p1 Ubuntu 3ubuntu13.20")
        self.assertEqual(u24["distro"], "ubuntu")
        self.assertEqual(u24["release"], "24.04")
        self.assertEqual(u24["osv_ecosystem"], "Ubuntu:24.04:LTS")
        self.assertEqual(u24["libc"], "glibc")

        # dpkg version compare handles Debian backport increments accurately
        self.assertGreater(ie.dpkg_version_compare("1:9.2p1-2+deb12u10", "1:9.2p1-2+deb12u3"), 0)
        self.assertLess(ie.dpkg_version_compare("1:9.2p1-2+deb12u2", "1:9.2p1-2+deb12u3"), 0)
        self.assertEqual(ie.dpkg_version_compare("1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u3"), 0)

    def test_eol_debian13_banner_and_appliance_kernel_suppression(self):
        # Must extract debian 13 (NOT debian 7!) from "OpenSSH 10.0p2 Debian 7+deb13u4"
        cands = ee.extract_banner_eol_candidates("ssh OpenSSH 10.0p2 Debian 7+deb13u4")
        self.assertIn(("debian", "13"), cands)
        self.assertNotIn(("debian", "7"), cands)

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "eol_fp.db"
            conn = sqlite3.connect(str(db))
            imp.init_database(str(db), conn=conn)
            # Host 1: Reolink camera confirmed High (Nuclei) with Nmap -O guessed linux 5.4 -> must suppress linux 5.4!
            conn.execute("INSERT INTO hosts (id, ip, hostname, os, os_cpe, os_accuracy) VALUES (1, '192.168.99.14', '', 'Linux 5.4', 'cpe:/o:linux:linux_kernel:5.4', 96)")
            conn.execute(
                """INSERT INTO assets (ip, ip_int, subnet, hostname, os, os_cpe, os_accuracy, latest_host_id, device_role, identity_confidence)
                   VALUES ('192.168.99.14', 3232260878, '192.168.99.0/24', '', 'Linux 5.4', 'cpe:/o:linux:linux_kernel:5.4', 96, 1, 'NVR / IP Camera', 'High (Nuclei)')"""
            )
            # Host 2: Proxmox/Debian 13 node with SSH banner + aiohttp bogus python CPE
            conn.execute("INSERT INTO hosts (id, ip, hostname, os, os_cpe, os_accuracy) VALUES (2, '192.168.99.7', 'pve1', '', '', 0)")
            conn.execute(
                """INSERT INTO assets (ip, ip_int, subnet, hostname, os, os_cpe, os_accuracy, latest_host_id, device_role, identity_confidence)
                   VALUES ('192.168.99.7', 3232260871, '192.168.99.0/24', 'pve1', '', '', 0, 2, 'Hypervisor / Virtualization', 'Medium (Banner/Title)')"""
            )
            conn.execute("INSERT INTO ports (host_id, port, protocol, state, service_info, cpe) VALUES (2, 22, 'tcp', 'open', 'ssh OpenSSH 10.0p2 Debian 7+deb13u4', '')")
            conn.execute("INSERT INTO ports (host_id, port, protocol, state, service_info, cpe) VALUES (2, 8123, 'tcp', 'open', 'http aiohttp 3.14.5', 'cpe:/a:python:python:3.14')")
            conn.commit()

            items = ee.collect_asset_software(conn)
            conn.close()

            by_host = {(x["ip"], x["product"]): x for x in items}
            self.assertNotIn(("192.168.99.14", "linux"), by_host)   # appliance -O guess suppressed
            self.assertNotIn(("192.168.99.7", "python"), by_host)   # aiohttp -> python bogus CPE suppressed
            self.assertIn(("192.168.99.7", "debian"), by_host)
            self.assertEqual(by_host[("192.168.99.7", "debian")]["detected_version"], "13")
            self.assertEqual(by_host[("192.168.99.7", "debian")]["confidence"], "HIGH")

    def test_cve_backport_musl_attack_vector_and_confidence_pipeline(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            db = td / "cve_fp.db"
            conn = sqlite3.connect(str(db))
            imp.init_database(str(db), conn=conn)

            # Host A: Debian 12 with patched 2+deb12u10 (glibc)
            conn.execute("INSERT INTO hosts (id, ip, hostname) VALUES (1, '172.16.8.17', 'pihole')")
            conn.execute("INSERT INTO assets (ip, ip_int, subnet, hostname, latest_host_id) VALUES ('172.16.8.17', 2886731793, '172.16.8.0/24', 'pihole', 1)")
            conn.execute("INSERT INTO ports (host_id, port, protocol, state, service_info, cpe) VALUES (1, 22, 'tcp', 'open', 'ssh OpenSSH 9.2p1 Debian 2+deb12u10', 'cpe:/a:openbsd:openssh:9.2p1')")

            # Host B: Ubuntu 26.04 / interim with unverified backport (glibc)
            conn.execute("INSERT INTO hosts (id, ip, hostname) VALUES (2, '172.16.8.23', 'plex')")
            conn.execute("INSERT INTO assets (ip, ip_int, subnet, hostname, latest_host_id) VALUES ('172.16.8.23', 2886731799, '172.16.8.0/24', 'plex', 2)")
            conn.execute("INSERT INTO ports (host_id, port, protocol, state, service_info, cpe) VALUES (2, 22, 'tcp', 'open', 'ssh OpenSSH 10.2p1 Ubuntu 2ubuntu3.8', 'cpe:/a:openbsd:openssh:10.2p1')")

            # Host C: Bare OpenSSH 10.4 (OpenWrt/unknown -> musl-possible!)
            conn.execute("INSERT INTO hosts (id, ip, hostname) VALUES (3, '172.16.8.29', 'raspap')")
            conn.execute("INSERT INTO assets (ip, ip_int, subnet, hostname, latest_host_id) VALUES ('172.16.8.29', 2886731805, '172.16.8.0/24', 'raspap', 3)")
            conn.execute("INSERT INTO ports (host_id, port, protocol, state, service_info, cpe) VALUES (3, 22, 'tcp', 'open', 'ssh OpenSSH 10.4', 'cpe:/a:openbsd:openssh:10.4')")
            conn.commit()
            conn.close()

            # Offline NVD feed containing:
            #  1. CVE-2026-123158 (musl-only, AV:N) -> MUST drop on Debian/Ubuntu, KEEP on bare 172.16.8.29!
            #  2. CVE-2024-6387 (patched in Debian 2+deb12u3, AV:N) -> MUST drop on 172.16.8.17 via Debian tracker!
            #  3. CVE-2025-99999 (unpatched in Debian 2+deb12u10, AV:N) -> MUST keep HIGH on 172.16.8.17!
            #  4. CVE-2025-88888 (AV:L local-only on OpenSSH 10.4) -> MUST downgrade to LOW!
            nvd_file = td / "nvd.json"
            nvd_file.write_text(json.dumps({
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2026-123158", "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, allows auth bypass (Alpine Linux)."}],
                            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH", "attackVector": "NETWORK", "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
                            "configurations": [{"nodes": [{"cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"},
                                {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:10.2:p1:*:*:*:*:*:*"},
                                {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:10.4:*:*:*:*:*:*:*"},
                            ]}]}],
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2024-6387", "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "RegreSSHion remote race condition in OpenSSH sshd."}],
                            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH", "attackVector": "NETWORK", "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
                            "configurations": [{"nodes": [{"cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"},
                                {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:10.2:p1:*:*:*:*:*:*"},
                            ]}]}],
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2025-99999", "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "Remote OpenSSH vulnerability still unpatched in bookworm."}],
                            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "attackVector": "NETWORK", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]},
                            "configurations": [{"nodes": [{"cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:9.2:p1:*:*:*:*:*:*"},
                            ]}]}],
                        }
                    },
                    {
                        "cve": {
                            "id": "CVE-2025-88888", "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "Local privilege escalation in ssh-agent."}],
                            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 6.5, "baseSeverity": "MEDIUM", "attackVector": "LOCAL", "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}}]},
                            "configurations": [{"nodes": [{"cpeMatch": [
                                {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:10.4:*:*:*:*:*:*:*"},
                            ]}]}],
                        }
                    },
                ]
            }))

            kev_file = td / "kev.json"
            kev_file.write_text(json.dumps({"vulnerabilities": []}))

            tracker_file = td / "debian_tracker.json"
            tracker_file.write_text(json.dumps({
                "openssh": {
                    "CVE-2024-6387": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "1:9.2p1-2+deb12u3"}}},
                    "CVE-2025-99999": {"releases": {"bookworm": {"status": "open"}}},
                }
            }))

            ce.enrich_database(
                db_path=str(db),
                cache_dir=str(td / "cache"),
                offline=True,
                kev_file=str(kev_file),
                local_nvd_json=str(nvd_file),
                debian_tracker_file=str(tracker_file),
                skip_epss=True,
                skip_osv=True,
                skip_exploitdb=True,
            )

            conn = sqlite3.connect(str(db))
            rows = conn.execute("SELECT ip, cve_id, confidence, attack_vector FROM asset_cves ORDER BY ip, cve_id").fetchall()
            conn.close()
            by_key = {(ip, cid): (conf, av) for ip, cid, conf, av in rows}

            # 1. CVE-2026-123158 (musl-only) DROPPED on Debian (172.16.8.17) and Ubuntu (172.16.8.23), KEPT HIGH on bare 172.16.8.29!
            self.assertNotIn(("172.16.8.17", "CVE-2026-123158"), by_key)
            self.assertNotIn(("172.16.8.23", "CVE-2026-123158"), by_key)
            self.assertEqual(by_key[("172.16.8.29", "CVE-2026-123158")], ("HIGH", "NETWORK"))

            # 2. CVE-2024-6387 DROPPED on Debian 12 (patched in 2+deb12u3 <= 2+deb12u10)
            self.assertNotIn(("172.16.8.17", "CVE-2024-6387"), by_key)
            # 3. CVE-2025-99999 KEPT HIGH on Debian 12 (confirmed open in bookworm)
            self.assertEqual(by_key[("172.16.8.17", "CVE-2025-99999")], ("HIGH", "NETWORK"))
            # 4. CVE-2024-6387 on Ubuntu (no OSV offline cache) downgraded to LOW (unverified distro backport)
            self.assertEqual(by_key[("172.16.8.23", "CVE-2024-6387")], ("LOW", "NETWORK"))
            # 5. CVE-2025-88888 (AV:L) downgraded to LOW on network scan
            self.assertEqual(by_key[("172.16.8.29", "CVE-2025-88888")], ("LOW", "LOCAL"))


if __name__ == "__main__":
    unittest.main()
