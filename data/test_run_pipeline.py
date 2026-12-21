import tempfile
import unittest
from pathlib import Path
from unittest import mock

import run_pipeline


class TestRunPipeline(unittest.TestCase):
    def test_default_five_steps_and_wappalyzer_cache_behavior(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            res_dir = td / "results"
            res_dir.mkdir()
            db = td / "nmap_results.db"
            fake_csv = td / "files_exploits.csv"
            fake_csv.write_text("id,file,description,date,author,type,platform,port,codes\n")

            # First run: no wappalyzer cache yet -> auto passes --sync-wappalyzer
            args = run_pipeline.parse_args([
                str(res_dir), "--db", str(db), "--exploitdb-csv", str(fake_csv),
            ])
            steps = run_pipeline.build_pipeline_steps(args)
            self.assertEqual(len(steps), 6)
            self.assertIn("UnifiedSecurityImporter.py", steps[0][1][1])
            self.assertIn("--dir", steps[0][1])
            self.assertIn("device_identifier.py", steps[1][1][1])
            self.assertIn("--sync-wappalyzer", steps[1][1])
            self.assertIn("cve_enricher.py", steps[2][1][1])
            self.assertIn("--services-only", steps[2][1])
            self.assertIn("4.0", steps[2][1])
            self.assertIn("exploitdb_enricher.py", steps[3][1][1])
            self.assertIn("--offline", steps[3][1])
            self.assertIn(str(fake_csv.resolve()), steps[3][1])
            self.assertIn("eol_enricher.py", steps[4][1][1])
            self.assertIn("materialize_views.py", steps[5][1][1])

            # Second run: wappalyzer cache exists -> skips redundant GitHub refresh
            cache_dir = td / "cve_cache"
            cache_dir.mkdir()
            (cache_dir / "wappalyzer_catalog.json").write_text("{}")
            steps2 = run_pipeline.build_pipeline_steps(args)
            self.assertNotIn("--sync-wappalyzer", steps2[1][1])

            # Explicit --sync-wappalyzer still forces refresh
            args_force = run_pipeline.parse_args([
                str(res_dir), "--db", str(db), "--sync-wappalyzer",
            ])
            steps3 = run_pipeline.build_pipeline_steps(args_force)
            self.assertIn("--sync-wappalyzer", steps3[1][1])

    def test_offline_and_skip_flags_and_re_enrich_only(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            db = td / "nmap_results.db"
            db.write_text("")
            args = run_pipeline.parse_args([
                "--db", str(db), "--offline", "--include-os-cpes", "--skip-eol",
            ])
            steps = run_pipeline.build_pipeline_steps(args)
            # No --dir -> Step 1 skipped; --skip-eol -> Step 5 skipped -> 4 steps left (incl. materialize_views)
            self.assertEqual(len(steps), 4)
            self.assertIn("device_identifier.py", steps[0][1][1])
            self.assertNotIn("--sync-wappalyzer", steps[0][1])
            self.assertIn("cve_enricher.py", steps[1][1][1])
            self.assertNotIn("--services-only", steps[1][1])
            self.assertIn("--offline", steps[1][1])
            self.assertIn("exploitdb_enricher.py", steps[2][1][1])
            self.assertIn("--offline", steps[2][1])
            self.assertIn("materialize_views.py", steps[3][1][1])

    def test_run_pipeline_executes_and_respects_fail_fast(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            res_dir = td / "results"
            res_dir.mkdir()
            db = td / "nmap_results.db"

            args = run_pipeline.parse_args([str(res_dir), "--db", str(db), "--offline"])
            calls = []

            def fake_run(cmd, check=False):
                calls.append(Path(cmd[1]).name)
                m = mock.Mock()
                m.returncode = 1 if len(calls) == 2 else 0
                return m

            with mock.patch.object(run_pipeline.subprocess, "run", side_effect=fake_run):
                rc = run_pipeline.run_pipeline(args)
            self.assertEqual(rc, 1)
            self.assertEqual(calls, ["UnifiedSecurityImporter.py", "device_identifier.py"])

            calls.clear()
            args_cont = run_pipeline.parse_args([
                str(res_dir), "--db", str(db), "--offline", "--continue-on-error",
            ])
            with mock.patch.object(run_pipeline.subprocess, "run", side_effect=fake_run):
                rc2 = run_pipeline.run_pipeline(args_cont)
            self.assertEqual(rc2, 1)
            self.assertEqual(len(calls), 6)


if __name__ == "__main__":
    unittest.main()
