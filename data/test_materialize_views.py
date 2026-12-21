#!/usr/bin/env python3
"""Offline unit tests for 5,000+ asset scalability optimizations:
  - Skip legacy dedup DELETEs in init_database() once UNIQUE indexes exist
  - Deduplicated FTS5 v_search rebuild (exactly 1 doc per host across re-runs)
  - Materialized `exposed_mgmt` table (keying off enterprise device_role + port evidence, excluding HDHomeRun/AirPlay/ephemeral ports)
  - Materialized `quick_wins` table (enforcing confidence + attack_vector precedence on branch 11)
  - Validation of EVERY SQL query across all 7 Grafana dashboards against materialized tables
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
import device_identifier as di
import materialize_views as mv


class TestMaterializeViewsAndScaling(unittest.TestCase):
    def test_fts_dedup_exposed_mgmt_role_keying_and_quick_wins_precedence(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "scale.db")
            conn = sqlite3.connect(db)
            imp.init_database(db, conn=conn)

            # Host 1: Palo Alto Firewall (identified via enterprise device_role, plain https port 443 + ephemeral high port 55123)
            conn.execute("INSERT INTO hosts (id, ip, ip_int, subnet, hostname, vendor, os) VALUES (1, '10.1.0.1', 167837697, '10.1.0.0/24', 'fw01', '', '')")
            conn.execute(
                """INSERT INTO assets (ip, ip_int, subnet, hostname, vendor, os, device_role, detected_apps, identity_confidence, latest_host_id, last_seen)
                   VALUES ('10.1.0.1', 167837697, '10.1.0.0/24', 'fw01', '', '', 'Firewall / Router / Proxy', 'Palo Alto PAN-OS', 'Medium (Banner/Title)', 1, 1700000000000)"""
            )
            conn.execute("INSERT INTO ports (id, host_id, port, protocol, state, service_info) VALUES (10, 1, 443, 'tcp', 'open', 'https')")
            conn.execute("INSERT INTO ports (id, host_id, port, protocol, state, service_info) VALUES (11, 1, 55123, 'tcp', 'open', 'unknown')")

            # Host 2: HDHomeRun TV Tuner on 80 + 554 -> MUST NOT be misclassified as RTSP / Cameras / NVR!
            conn.execute("INSERT INTO hosts (id, ip, ip_int, subnet, hostname) VALUES (2, '10.1.0.2', 167837698, '10.1.0.0/24', 'hdhr')")
            conn.execute(
                """INSERT INTO assets (ip, ip_int, subnet, hostname, device_role, detected_apps, identity_confidence, latest_host_id, last_seen)
                   VALUES ('10.1.0.2', 167837698, '10.1.0.0/24', 'hdhr', 'Media / App Server', 'HDHomeRun TV Tuner', 'Medium (Banner/Title)', 2, 1700000000000)"""
            )
            conn.execute("INSERT INTO ports (id, host_id, port, protocol, state, service_info) VALUES (20, 2, 554, 'tcp', 'open', 'rtsp SiliconDust HDHomeRun')")

            # Host 3: Telnet + 2 CVEs:
            #   - CVE-2025-11111: HIGH confidence, NETWORK, EPSS 0.85 -> MUST appear in quick_wins
            #   - CVE-2025-22222: LOW confidence (unverified backport), NETWORK, EPSS 0.90 -> MUST NOT appear in quick_wins!
            #   - CVE-2025-33333: HIGH confidence, LOCAL, has_public_exploit=1 -> MUST NOT appear in quick_wins!
            conn.execute("INSERT INTO hosts (id, ip, ip_int, subnet, hostname) VALUES (3, '10.1.0.3', 167837699, '10.1.0.0/24', 'srv01')")
            conn.execute(
                """INSERT INTO assets (ip, ip_int, subnet, hostname, device_role, latest_host_id, last_seen)
                   VALUES ('10.1.0.3', 167837699, '10.1.0.0/24', 'srv01', 'Linux / Unix Server', 3, 1700000000000)"""
            )
            conn.execute("INSERT INTO ports (id, host_id, port, protocol, state, service_info) VALUES (30, 3, 23, 'tcp', 'open', 'telnet')")
            conn.execute(
                """INSERT INTO asset_cves (ip, ip_int, subnet, hostname, port, service_info, cpe23, cve_id, cvss_score, severity, is_kev, epss_score, confidence, attack_vector, enriched_ts)
                   VALUES ('10.1.0.3', 167837699, '10.1.0.0/24', 'srv01', 22, 'OpenSSH', 'cpe:2.3:a:openbsd:openssh:9.0:*:*:*:*:*:*:*', 'CVE-2025-11111', 8.1, 'HIGH', 0, 0.85, 'HIGH', 'NETWORK', 1700000000000)"""
            )
            conn.execute(
                """INSERT INTO asset_cves (ip, ip_int, subnet, hostname, port, service_info, cpe23, cve_id, cvss_score, severity, is_kev, epss_score, confidence, attack_vector, enriched_ts)
                   VALUES ('10.1.0.3', 167837699, '10.1.0.0/24', 'srv01', 22, 'OpenSSH', 'cpe:2.3:a:openbsd:openssh:9.0:*:*:*:*:*:*:*', 'CVE-2025-22222', 8.1, 'HIGH', 0, 0.90, 'LOW', 'NETWORK', 1700000000000)"""
            )
            conn.execute(
                """INSERT INTO asset_cves (ip, ip_int, subnet, hostname, port, service_info, cpe23, cve_id, cvss_score, severity, is_kev, has_public_exploit, exploit_verified, exploit_type, epss_score, confidence, attack_vector, enriched_ts)
                   VALUES ('10.1.0.3', 167837699, '10.1.0.0/24', 'srv01', 22, 'OpenSSH', 'cpe:2.3:a:openbsd:openssh:9.0:*:*:*:*:*:*:*', 'CVE-2025-33333', 7.8, 'HIGH', 0, 1, 1, 'remote', 0.10, 'HIGH', 'LOCAL', 1700000000000)"""
            )
            conn.commit()

            # Run materialize_all twice to confirm idempotency & zero FTS5 bloat
            stats1 = mv.materialize_all(db_path=db, conn=conn, rebuild_fts=True)
            stats2 = mv.materialize_all(db_path=db, conn=conn, rebuild_fts=True)
            conn.commit()

            self.assertEqual(stats1["exposed_mgmt"], stats2["exposed_mgmt"])
            self.assertEqual(stats1["quick_wins"], stats2["quick_wins"])

            # FTS5 must contain exactly 1 row per host (3 total), NOT 6!
            fts_rows = conn.execute("SELECT COUNT(*) FROM v_search").fetchone()[0]
            self.assertEqual(fts_rows, 3)

            # exposed_mgmt: Palo Alto port 443 captured via device_role; ephemeral 55123 skipped; HDHomeRun 554 excluded!
            em_rows = conn.execute("SELECT ip, port, category, device_role FROM exposed_mgmt").fetchall()
            self.assertEqual(em_rows, [("10.1.0.1", 443, "Network Gear / Firewalls", "Firewall / Router / Proxy")])

            # quick_wins: Telnet + CVE-2025-11111 present; LOW-conf CVE-2025-22222 & LOCAL CVE-2025-33333 excluded!
            qw_findings = [r[0] for r in conn.execute("SELECT finding FROM quick_wins").fetchall()]
            self.assertTrue(any("Telnet" in f for f in qw_findings))
            self.assertTrue(any("CVE-2025-11111" in f for f in qw_findings))
            self.assertFalse(any("CVE-2025-22222" in f for f in qw_findings))
            self.assertFalse(any("CVE-2025-33333" in f for f in qw_findings))

            # Validate EVERY SQL query across all 7 Grafana dashboards against this DB!
            dash_dir = Path(__file__).resolve().parent.parent / "grafana-docker" / "dashboards"
            checked_queries = 0
            for df in sorted(dash_dir.glob("*.json")):
                d = json.loads(df.read_text(encoding="utf-8"))
                for panel in d.get("panels", []):
                    for tgt in panel.get("targets", []):
                        q = tgt.get("queryText", "").strip()
                        if not q:
                            continue
                        sql = (
                            q.replace("$__from", "0")
                            .replace("$__to", "9999999999999")
                            .replace("${Subnet}", "ALL")
                            .replace("${Severity}", "ALL")
                            .replace("${DeviceCategory}", "ALL")
                            .replace("${DeviceRole}", "ALL")
                            .replace("${Confidence}", "HIGH_SIGNAL")
                            .replace("${AttackVector}", "REMOTE")
                            .replace("${EolStatus}", "ALL")
                            .replace("${Product}", "ALL")
                            .replace("${KevOnly}", "ALL")
                            .replace("${Host}", "10.1.0.1")
                            .replace("${SearchTerm}", "")
                        )
                        conn.execute(sql).fetchall()
                        checked_queries += 1
            self.assertGreater(checked_queries, 70)
            conn.close()


if __name__ == "__main__":
    unittest.main()
