#!/usr/bin/env python3
"""Offline unit tests for organicScan.py."""

import ipaddress
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import organicScan
import VibeScan


class TestPortAndEdgeHelpers(unittest.TestCase):
    def test_shlex_ports_returns_ints(self):
        self.assertEqual(organicScan.shlex_ports("22, 80,443, 8080"), [22, 80, 443, 8080])
        self.assertTrue(all(isinstance(p, int) for p in organicScan.shlex_ports("22,80")))

    def test_shlex_ports_rejects_invalid(self):
        with self.assertRaises(ValueError):
            organicScan.shlex_ports("0")
        with self.assertRaises(ValueError):
            organicScan.shlex_ports("70000")
        with self.assertRaises(ValueError):
            organicScan.shlex_ports("abc")

    def test_edge_ips_returns_strings_without_network_or_broadcast(self):
        edges = organicScan._edge_ips(ipaddress.IPv4Network("192.168.99.0/24"))
        self.assertEqual(
            edges,
            [
                "192.168.99.1",
                "192.168.99.2",
                "192.168.99.3",
                "192.168.99.4",
                "192.168.99.253",
                "192.168.99.254",
            ],
        )
        self.assertTrue(all(isinstance(ip, str) for ip in edges))

    def test_edge_ips_accepts_string_input(self):
        edges = organicScan._edge_ips("10.2.12.1/24")
        self.assertIn("10.2.12.1", edges)
        self.assertIn("10.2.12.254", edges)
        self.assertNotIn("10.2.12.0", edges)
        self.assertNotIn("10.2.12.255", edges)


class TestTcpScan(unittest.TestCase):
    def _mock_socket(self, return_code):
        recorded = []

        class FakeSocket:
            def __init__(self, *args, **kwargs):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def settimeout(self, t):
                pass
            def connect_ex(self, addr):
                # Enforce exact (str, int) contract just like real socket.connect_ex
                ip, port = addr
                if not isinstance(ip, str):
                    raise TypeError(f"ip must be str, got {type(ip)}")
                if not isinstance(port, int):
                    raise TypeError(f"port must be int, got {type(port)}")
                recorded.append(addr)
                return return_code

        return FakeSocket, recorded

    def test_tcp_scan_detects_open_port(self):
        fake_cls, recorded = self._mock_socket(0)
        with mock.patch.object(organicScan.socket, "socket", fake_cls):
            hits = organicScan._tcp_scan(["192.168.99.1"], [22, 80], timeout=0.5)
        self.assertEqual(hits, ["192.168.99.1"])
        self.assertEqual(recorded, [("192.168.99.1", 22)])

    def test_tcp_scan_detects_closed_port_rst_macos_and_linux(self):
        for rst_code in (organicScan.errno.ECONNREFUSED, 61, 111):
            fake_cls, _ = self._mock_socket(rst_code)
            with mock.patch.object(organicScan.socket, "socket", fake_cls):
                hits = organicScan._tcp_scan(["192.168.99.1"], [22], timeout=0.5)
            self.assertEqual(hits, ["192.168.99.1"])

    def test_tcp_scan_ignores_timeouts_and_coerces_str_ports(self):
        fake_cls, recorded = self._mock_socket(organicScan.errno.ETIMEDOUT)
        with mock.patch.object(organicScan.socket, "socket", fake_cls):
            hits = organicScan._tcp_scan(["192.168.99.1"], ["22", "80"], timeout=0.1)
        self.assertEqual(hits, [])
        self.assertEqual(recorded, [("192.168.99.1", 22), ("192.168.99.1", 80)])


class TestSubnetLoadingAndRFC1918(unittest.TestCase):
    def test_is_rfc1918(self):
        self.assertTrue(organicScan.is_rfc1918(ipaddress.IPv4Network("10.0.0.0/8")))
        self.assertTrue(organicScan.is_rfc1918(ipaddress.IPv4Network("172.16.8.0/24")))
        self.assertTrue(organicScan.is_rfc1918(ipaddress.IPv4Network("192.168.99.0/24")))
        self.assertFalse(organicScan.is_rfc1918(ipaddress.IPv4Network("198.51.100.0/24")))
        self.assertFalse(organicScan.is_rfc1918(ipaddress.IPv4Network("8.8.8.0/24")))

    def test_load_subnet_list_filters_public_dedups_and_expands(self):
        sample = "\n".join([
            "# Home lab networks",
            "management",
            "192.168.99.1/24",
            "192.168.99.50/32",
            "public_range",
            "198.51.100.0/24",
            "large_private",
            "10.138.128.14/22",
        ])
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write(sample)
            path = tf.name
        try:
            stats = organicScan.RunStats(mode="list")
            nets = organicScan.load_subnet_list(path, stats=stats, allow_public=False)
            # 192.168.99.0/24 (deduped) + 4 /24s from /22 = 5 distinct /24s
            self.assertEqual(len(nets), 5)
            self.assertIn("192.168.99.0/24", nets)
            self.assertNotIn("198.51.100.0/24", nets)
            self.assertEqual(stats.lines_public_skipped, 1)
            self.assertEqual(stats.lines_malformed, 3)  # label lines
            self.assertEqual(stats.distinct_24s, 5)
        finally:
            Path(path).unlink(missing_ok=True)


class TestMacOSDiscovery(unittest.TestCase):
    def test_discover_macos_context_parses_route_ifconfig_scutil(self):
        def fake_run(cmd, timeout=5):
            if cmd[:2] == ["scutil", "--dns"]:
                return "  nameserver[0] : 192.168.99.1\n  nameserver[1] : 127.0.0.1\n"
            if cmd[:3] == ["route", "-n", "get"]:
                return "   gateway: 192.168.99.1\n interface: en0\n"
            if cmd[:2] == ["ifconfig", "en0"]:
                return "\tinet 192.168.99.42 netmask 0xffffff00 broadcast 192.168.99.255\n"
            return ""

        info = {"local_ip": None, "gateway": None, "subnet": None, "dns_servers": []}
        with mock.patch.object(organicScan.shutil, "which", return_value="/usr/sbin/fake"), \
             mock.patch.object(organicScan, "_run", side_effect=fake_run):
            organicScan._discover_macos_context(info)

        self.assertEqual(info["local_ip"], "192.168.99.42")
        self.assertEqual(info["gateway"], "192.168.99.1")
        self.assertEqual(info["subnet"], ipaddress.IPv4Network("192.168.99.0/24"))
        self.assertEqual(info["dns_servers"], ["192.168.99.1"])


class TestPhase2ParsersAndEngines(unittest.TestCase):
    def test_parse_masscan_discovery_gnmap_tcp_and_icmp(self):
        sample = "\n".join([
            "# Masscan 1.3.2 scan initiated",
            "Timestamp: 1700000001\tHost: 192.168.99.1 ()\tPorts: 22/open/tcp//ssh//",
            "Timestamp: 1700000002\tHost: 192.168.99.42 ()\tStatus: Up",
            "Timestamp: 1700000003\tHost: 192.168.99.43 ()\tPorts: 0/open/icmp//echo//",
            "Host: 10.2.12.5 ()\tPorts: 80/open/tcp//http//, 443/open/tcp//https//",
            "# end",
        ])
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write(sample)
            path = tf.name
        try:
            by_net = organicScan.parse_masscan_discovery_gnmap(path)
            self.assertEqual(by_net["192.168.99.0/24"], {"192.168.99.1", "192.168.99.42", "192.168.99.43"})
            self.assertEqual(by_net["10.2.12.0/24"], {"10.2.12.5"})

            host_ports = VibeScan.parse_masscan_gnmap(path)
            self.assertEqual(host_ports["192.168.99.1"], [22])
            self.assertEqual(host_ports["10.2.12.5"], [80, 443])
        finally:
            Path(path).unlink(missing_ok=True)

    def test_parse_rustscan_greppable(self):
        out = "\n".join([
            "192.168.99.1 -> [443,22,80]",
            "10.2.12.5 -> [8080, 22]",
            "noise line ignored",
        ])
        parsed = VibeScan.parse_rustscan_greppable(out)
        self.assertEqual(parsed, {"192.168.99.1": [22, 80, 443], "10.2.12.5": [22, 8080]})

    def test_resolve_engines_respects_privileges(self):
        with mock.patch.object(organicScan.shutil, "which", side_effect=lambda x: f"/usr/bin/{x}"), \
             mock.patch.object(organicScan, "is_root", return_value=True):
            self.assertEqual(organicScan.resolve_discovery_engine("auto"), "masscan")
        with mock.patch.object(organicScan.shutil, "which", side_effect=lambda x: f"/usr/bin/{x}"), \
             mock.patch.object(organicScan, "is_root", return_value=False):
            self.assertEqual(organicScan.resolve_discovery_engine("auto"), "nmap")

        with mock.patch.object(VibeScan.shutil, "which", side_effect=lambda x: f"/usr/bin/{x}"), \
             mock.patch.object(VibeScan, "is_root", return_value=True):
            # Default (not firewall-friendly): rustscan (never masscan auto-DoS)
            self.assertEqual(VibeScan.resolve_port_scanner(), "rustscan")
            self.assertEqual(VibeScan.resolve_port_scanner("auto", firewall_friendly=False), "rustscan")
            # Firewall-friendly: adaptive nmap (even if auto or masscan requested)
            self.assertEqual(VibeScan.resolve_port_scanner("auto", firewall_friendly=True), "nmap")
            self.assertEqual(VibeScan.resolve_port_scanner("masscan", firewall_friendly=True), "nmap")
            # Explicit opt-in masscan still works when not firewall-friendly
            self.assertEqual(VibeScan.resolve_port_scanner("masscan", firewall_friendly=False), "masscan")
        # Fallback to nmap when rustscan is not installed
        with mock.patch.object(VibeScan.shutil, "which", side_effect=lambda x: "/usr/bin/nmap" if x == "nmap" else None), \
             mock.patch.object(VibeScan, "is_root", return_value=True):
            self.assertEqual(VibeScan.resolve_port_scanner("auto", firewall_friendly=False), "nmap")
        # Non-root explicit masscan falls back to nmap; rustscan still works unprivileged
        with mock.patch.object(VibeScan.shutil, "which", side_effect=lambda x: f"/usr/bin/{x}"), \
             mock.patch.object(VibeScan, "is_root", return_value=False):
            self.assertEqual(VibeScan.resolve_port_scanner("masscan", firewall_friendly=False), "nmap")
            self.assertEqual(VibeScan.resolve_port_scanner("auto", firewall_friendly=False), "rustscan")

    def test_calc_safe_masscan_rate_caps_small_host_batches(self):
        # 2 hosts @ requested 5000 pps -> capped at 300 pps (2 * 150)
        self.assertEqual(VibeScan.calc_safe_masscan_rate(2, 5000), 300)
        # 1 host -> 200 pps floor
        self.assertEqual(VibeScan.calc_safe_masscan_rate(1, 5000), 200)
        # 50 hosts @ requested 2000 pps -> stays at requested 2000 pps
        self.assertEqual(VibeScan.calc_safe_masscan_rate(50, 2000), 2000)

    def test_phase1_runs_and_unions_prediscovered_hosts_by_default(self):
        import argparse
        import logging

        commands_seen = []

        def fake_run(cmd, label="", cwd=None, **kwargs):
            commands_seen.append(cmd)
            # Simulate Phase 1 writing a gnmap with an odd-port host (.42) that Masscan didn't see
            if "-oA" in cmd:
                prefix = cmd[cmd.index("-oA") + 1]
                Path(f"{prefix}.gnmap").write_text(
                    "Host: 192.168.99.42 ()\tPorts: 9100/open/tcp//jetdirect///\n"
                )
                Path(f"{prefix}.xml").write_text("<nmaprun></nmaprun>")
            return "", 0

        cli = argparse.Namespace(
            scan_title="acc_test",
            top_ports=1000,
            ignore_port=None,
            skip_ping_sweep=True,
            phase3="skip",
            port_scanner="nmap",
            scan_rate=2000,
            fast_skip_p1=False,
            parallel_scans=2,
            force_overwrite=False,
        )
        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch.object(VibeScan, "run_command_live", side_effect=fake_run), \
             mock.patch.object(VibeScan, "run_deep_scan", return_value=("192.168.99.42", "skipped_no_ports", "", None)):
            res = VibeScan.process_single_target(
                "192.168.99.0/24", cli, Path(tmpdir), logging.getLogger("test"), {},
                pre_discovered_hosts={"192.168.99.1"},
            )
        # Phase 1 MUST have run even though pre_discovered_hosts was provided
        self.assertEqual(len(commands_seen), 1)
        self.assertIn("--top-ports", commands_seen[0])
        # Both Masscan's .1 AND Phase 1's odd-port .42 are preserved in Phase 3 targets!
        self.assertEqual(res["phase3_target_ips"], ["192.168.99.1", "192.168.99.42"])

    def test_reverse_sweep_zone_prune_skips_empty_zone(self):
        fake_resolver = mock.MagicMock()
        fake_resolver.reverse_zone_status.return_value = "empty"
        hits, pruned = organicScan._reverse_sweep(
            ipaddress.IPv4Network("10.99.99.0/24"), fake_resolver, dns_mode="zone-prune"
        )
        self.assertEqual(hits, {})
        self.assertTrue(pruned)
        fake_resolver.reverse.assert_not_called()

    def test_batched_phase5_selects_deduped_scripts(self):
        services = [
            {"ip": "192.168.99.10", "port": "80", "service": "http"},
            {"ip": "192.168.99.10", "port": "443", "service": "ssl/https"},
            {"ip": "192.168.99.10", "port": "22", "service": "ssh"},
        ]
        captured_cmds = []

        def fake_run(cmd, **kwargs):
            captured_cmds.append(cmd)
            return "", ""

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch.object(VibeScan, "run_command", side_effect=fake_run):
            ip, status, msg = VibeScan.run_host_targeted_nse(
                "192.168.99.10", services, Path(tmpdir), "test", {}
            )
        self.assertEqual(ip, "192.168.99.10")
        self.assertEqual(status, "success")
        self.assertEqual(len(captured_cmds), 1)
        cmd = captured_cmds[0]
        self.assertIn("22,80,443", cmd)
        script_arg = cmd[cmd.index("--script") + 1]
        self.assertIn("http-title", script_arg)
        self.assertIn("ssl-cert", script_arg)
        self.assertIn("ssh-hostkey", script_arg)

    def test_extract_web_targets_filters_non_http_ssl(self):
        services = [
            {"ip": "192.168.99.10", "port": "80", "service": "http"},
            {"ip": "192.168.99.10", "port": "443", "service": "ssl/http"},
            {"ip": "192.168.99.10", "port": "8443", "service": "https-alt"},
            {"ip": "192.168.99.10", "port": "636", "service": "ssl/ldap"},
            {"ip": "192.168.99.10", "port": "993", "service": "ssl/imap"},
            {"ip": "192.168.99.10", "port": "22", "service": "ssh"},
            {"ip": "192.168.99.10", "port": "8080", "service": "http-proxy"},
        ]
        targets = VibeScan.extract_web_targets(services)
        urls = [t["url"] for t in targets]
        self.assertEqual(
            urls,
            [
                "http://192.168.99.10",
                "https://192.168.99.10",
                "http://192.168.99.10:8080",
                "https://192.168.99.10:8443",
            ],
        )

    def test_phase6_whatweb_and_nikto_command_construction(self):
        captured = []

        def fake_run(cmd, **kwargs):
            captured.append(cmd)
            for i, tok in enumerate(cmd):
                if tok.startswith("--log-json="):
                    Path(tok.split("=", 1)[1]).write_text("[]")
                elif tok == "-output" and i + 1 < len(cmd):
                    Path(cmd[i + 1]).write_text("{}")
            return "", ""

        wt = {"ip": "192.168.99.10", "port": 8443, "scheme": "https", "url": "https://192.168.99.10:8443"}
        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch.object(VibeScan, "run_command", side_effect=fake_run):
            _, ww_status, _ = VibeScan.run_whatweb(wt, Path(tmpdir), "lab")
            _, nk_status, _ = VibeScan.run_nikto(wt, Path(tmpdir), "lab", maxtime="2m")
        self.assertEqual(ww_status, "success")
        self.assertEqual(nk_status, "success")
        self.assertEqual(Path(captured[0][0]).name, "whatweb")
        self.assertIn("--aggression", captured[0])
        self.assertEqual(Path(captured[1][0]).name, "nikto")
        self.assertIn("2m", captured[1])
        self.assertIn("-Tuning", captured[1])
        self.assertIn("123b", captured[1])
        self.assertIn("-timeout", captured[1])

    def test_progress_line_parsers_and_elapsed_formatting(self):
        self.assertEqual(VibeScan.format_elapsed(65), "01:05")
        self.assertEqual(VibeScan.format_elapsed(3661), "01:01:01")

        ms = VibeScan.parse_progress_line("rate:  2.00-kpps, 34.50% done,  0:02:15 remaining, found=12")
        self.assertIn("34.5%", ms)
        self.assertIn("2.00-kpps", ms)
        self.assertIn("ETA 0:02:15", ms)
        self.assertIn("found=12", ms)

        ms_wait = VibeScan.parse_progress_line("rate:  0.00-kpps, 100.00% done, waiting 4-secs, found=14")
        self.assertIn("found=14", ms_wait)

        nm = VibeScan.parse_progress_line("SYN Stealth Scan Timing: About 62.40% done; ETC: 10:44 (0:00:32 remaining)")
        self.assertIn("62.4%", nm)
        self.assertIn("0:00:32 remaining", nm)

    def test_firewall_friendly_runs_host_discovery_first_and_paces_phase3(self):
        import argparse
        import logging

        commands_seen = []

        def fake_run(cmd, label="", cwd=None, **kwargs):
            commands_seen.append(cmd)
            if "-oA" in cmd:
                prefix = cmd[cmd.index("-oA") + 1]
                if "-sn" in cmd:
                    Path(f"{prefix}.gnmap").write_text("Host: 192.168.99.20 ()\tStatus: Up\n")
                    Path(f"{prefix}.xml").write_text(
                        '<nmaprun><host><status state="up" reason="echo-reply"/>'
                        '<address addr="192.168.99.20" addrtype="ipv4"/></host></nmaprun>'
                    )
                else:
                    Path(f"{prefix}.gnmap").write_text(
                        "Host: 192.168.99.20 ()\tPorts: 22/open/tcp//ssh///\n"
                    )
                    Path(f"{prefix}.xml").write_text("<nmaprun></nmaprun>")
            return "", 0

        cli = argparse.Namespace(
            scan_title="fw_test",
            top_ports=1000,
            ignore_port=None,
            skip_ping_sweep=False,
            phase3="-p-",
            port_scanner="nmap",
            scan_rate=1000,
            fast_skip_p1=False,
            firewall_friendly=True,
            max_rate=None,
            max_hostgroup=None,
            parallel_scans=2,
            force_overwrite=False,
        )
        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch.object(VibeScan, "run_command_live", side_effect=fake_run), \
             mock.patch.object(VibeScan, "run_deep_scan", return_value=("192.168.99.20", "skipped_no_ports", "", None)):
            res = VibeScan.process_single_target(
                "192.168.99.0/24", cli, Path(tmpdir), logging.getLogger("test"), {},
                pre_discovered_hosts={"192.168.99.1"},
            )

        # Command 1: lightweight -sn host discovery without artificial --max-rate (NO blind -Pn --top-ports 1000!)
        self.assertEqual(len(commands_seen), 2)
        self.assertIn("-sn", commands_seen[0])
        self.assertNotIn("--top-ports", commands_seen[0])
        self.assertNotIn("--max-rate", commands_seen[0])

        # Command 2: Phase 3 -p- runs unthrottled Nmap adaptive speed (no Masscan, no artificial cap unless explicitly passed)
        self.assertIn("-p-", commands_seen[1])
        self.assertEqual(commands_seen[1][0], "nmap")
        self.assertNotIn("--max-hostgroup", commands_seen[1])
        self.assertNotIn("--max-rate", commands_seen[1])
        self.assertIn("--initial-rtt-timeout", commands_seen[1])
        self.assertIn("--max-rtt-timeout", commands_seen[1])
        self.assertEqual(res["phase3_target_ips"], ["192.168.99.1", "192.168.99.20"])

    def test_process_subnet_batch_pools_phase4_across_batch(self):
        import argparse
        import logging

        deep_calls = []

        def fake_single(net, *args, defer_deep_phases=False, **kwargs):
            self.assertTrue(defer_deep_phases)
            prefix = net.rsplit(".", 1)[0]
            return {"hosts_ports_map": {f"{prefix}.10": [22, 80]}}

        def fake_deep(ip, *args, **kwargs):
            deep_calls.append(ip)
            return ip, "skipped_no_ports", "", None

        cli = argparse.Namespace(
            scan_title="batch_test",
            parallel_scans=4,
            force_overwrite=False,
        )
        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch.object(VibeScan, "process_single_target", side_effect=fake_single), \
             mock.patch.object(VibeScan, "run_deep_scan", side_effect=fake_deep):
            VibeScan.process_subnet_batch(
                ["192.168.1.0/24", "192.168.2.0/24", "192.168.3.0/24"],
                cli, Path(tmpdir), logging.getLogger("test"), {},
            )
        self.assertEqual(sorted(deep_calls), ["192.168.1.10", "192.168.2.10", "192.168.3.10"])

    def test_rst_storm_detection_filters_256_firewall_reject_ghosts(self):
        # Simulate OPNsense Reject/Proxy-RST returning all 256 IPs as "up" on 10.2.12.0/24,
        # where only .1 (echo-reply) and .15 (syn-ack) are actually real hosts.
        hosts_xml = []
        for i in range(256):
            ip = f"10.2.12.{i}"
            if i == 1:
                reason = "echo-reply"
            elif i == 15:
                reason = "syn-ack"
            else:
                reason = "reset"
            hosts_xml.append(
                f'<host><status state="up" reason="{reason}" reason_ttl="64"/>'
                f'<address addr="{ip}" addrtype="ipv4"/></host>'
            )
        xml_content = "<nmaprun>" + "".join(hosts_xml) + "</nmaprun>"
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as tf:
            tf.write(xml_content)
            path = tf.name
        try:
            live, storm, stats = VibeScan.parse_xml_live_hosts_smart(path, "10.2.12.0/24")
            self.assertTrue(storm)
            self.assertEqual(live, {"10.2.12.1", "10.2.12.15"})
            self.assertEqual(stats["strong"], 2)
            self.assertEqual(stats["reset"], 252)  # 254 minus .0/.255 and .1/.15
        finally:
            Path(path).unlink(missing_ok=True)

    def test_run_command_live_handles_non_utf8_and_cr_progress(self):
        import sys
        py_snippet = (
            "import sys; "
            "sys.stdout.buffer.write(b'rate: 1.50-kpps, 50.00% done, 0:00:10 remaining, found=3\\r\\xff\\xfe\\n'); "
            "sys.stdout.buffer.flush()"
        )
        tail, rc = VibeScan.run_command_live([sys.executable, "-c", py_snippet], label="utf8-test")
        self.assertEqual(rc, 0)
        self.assertIn("50.00% done", tail)

    def test_organic_cli_force_overwrite_flag(self):
        args = organicScan.build_arg_parser().parse_args([
            "-L", "foo.txt", "-f", "--firewall-friendly", "--subnet-batch", "4",
            "--nuclei", "--nuclei-tags", "tech,panel", "--nuclei-rate-limit", "15",
        ])
        self.assertTrue(args.force_overwrite)
        self.assertTrue(args.firewall_friendly)
        self.assertEqual(args.subnet_batch, 4)
        self.assertTrue(args.nuclei)
        self.assertEqual(args.nuclei_tags, "tech,panel")
        self.assertEqual(args.nuclei_rate_limit, 15)
        self.assertTrue(args.phase6_tmux)
        self.assertTrue(args.web_enum)
        self.assertTrue(args.fingerprintx)
        args_optout = organicScan.build_arg_parser().parse_args([
            "--no-phase6-tmux", "--no-web-enum", "--no-fingerprintx",
        ])
        self.assertFalse(args_optout.phase6_tmux)
        self.assertFalse(args_optout.web_enum)
        self.assertFalse(args_optout.fingerprintx)

    def test_phase6c_nuclei_command_construction_and_safety_flags(self):
        recorded = []
        recorded_envs = []

        def fake_run(cmd, cwd=None, check=False, description="", capture_output=True, env=None):
            recorded.append(cmd)
            recorded_envs.append(env or {})
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_text('{"template-id":"proxmox-detect","extracted-results":["9.2"]}\n')
            return ""

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch.object(VibeScan, "run_command", side_effect=fake_run):
            wt = {"ip": "192.168.99.10", "port": 8006, "scheme": "https", "url": "https://192.168.99.10:8006"}
            url, status, fname = VibeScan.run_nuclei(
                wt, Path(tmpdir), "lab",
                tags="tech,panel,misconfig,exposure",
                severity="info,low,medium,high,critical",
                rate_limit=20,
            )
            self.assertEqual(status, "success")
            self.assertEqual(url, "https://192.168.99.10:8006")
            self.assertIn("phase6_nuclei_HOST_192-168-99-10_Port8006.jsonl", fname)
            cmd = recorded[0]
            self.assertEqual(cmd[0], "nuclei")
            self.assertIn("-no-interactsh", cmd)
            self.assertIn("-jsonl", cmd)
            self.assertIn("-etags", cmd)
            self.assertIn("dos,fuzz,intrusive,brute-force", cmd)
            self.assertIn("20", cmd)
            self.assertIn("-c", cmd)
            self.assertEqual(cmd[cmd.index("-c") + 1], "8")
            self.assertIn("-mhe", cmd)
            self.assertIn("tlsrsakex=1", recorded_envs[0].get("GODEBUG", ""))
            self.assertIn("x509sha1=1", recorded_envs[0].get("GODEBUG", ""))

            # Second run without force_overwrite skips cleanly (no retry triggered on Pass 1 success)
            _, status2, _ = VibeScan.run_nuclei(wt, Path(tmpdir), "lab")
            self.assertEqual(status2, "skipped_exists")
            self.assertEqual(len(recorded), 1)

    def test_phase6c_nuclei_gentle_retry_rescues_embedded_device(self):
        recorded = []

        def fake_run(cmd, cwd=None, check=False, description="", capture_output=True, env=None):
            recorded.append(cmd)
            out_idx = cmd.index("-o") + 1
            # Pass 1 simulates fragile Hikvision App-webs/ camera tripping -mhe with 0 output;
            # Pass 2 (gentle -c 2 -rl 5) succeeds and dumps findings!
            if len(recorded) == 2:
                Path(cmd[out_idx]).write_text('{"template-id":"hikvision-detect","info":{"name":"Hikvision"}}\n')
            return ""

        with tempfile.TemporaryDirectory() as tmpdir, \
             mock.patch.object(VibeScan, "run_command", side_effect=fake_run):
            wt = {"ip": "192.168.99.34", "port": 80, "scheme": "http", "url": "http://192.168.99.34"}
            _, status, fname = VibeScan.run_nuclei(wt, Path(tmpdir), "lab")
            self.assertEqual(status, "success")
            self.assertEqual(len(recorded), 2)
            # Pass 1: embedded-friendly defaults (-c 8 -rl 15 -mhe 60)
            self.assertEqual(recorded[0][recorded[0].index("-c") + 1], "8")
            self.assertEqual(recorded[0][recorded[0].index("-rl") + 1], "15")
            # Pass 2: gentle embedded rescue (-c 2 -rl 5 -mhe 120)
            self.assertEqual(recorded[1][recorded[1].index("-c") + 1], "2")
            self.assertEqual(recorded[1][recorded[1].index("-rl") + 1], "5")
            self.assertEqual(recorded[1][recorded[1].index("-mhe") + 1], "120")

    def test_edge_octets_auto_includes_local_gateway_and_custom_list(self):
        octs = organicScan.parse_edge_octets("1,2,250,254", gateway_ip="172.16.8.8")
        self.assertEqual(octs, (1, 2, 250, 254, 8))
        ips = organicScan._edge_ips("10.20.30.0/24", octets=octs)
        self.assertEqual(ips, ["10.20.30.1", "10.20.30.2", "10.20.30.250", "10.20.30.254", "10.20.30.8"])
        with self.assertRaises(ValueError):
            organicScan.parse_edge_octets("0,255")

    def test_latency_profile_and_max_rtt_timeout_override(self):
        lan = VibeScan.resolve_rtt_profile("lan")
        vpn = VibeScan.resolve_rtt_profile("vpn")
        wan = VibeScan.resolve_rtt_profile("wan")
        self.assertEqual(lan["p3_max"], "400ms")
        self.assertEqual(vpn["p3_max"], "1000ms")
        self.assertEqual(wan["p3_max"], "2000ms")
        custom = VibeScan.resolve_rtt_profile("lan", max_rtt_override="1250ms")
        self.assertEqual(custom["p1_max"], "1250ms")
        self.assertEqual(custom["p3_max"], "1250ms")
        self.assertEqual(custom["p4_max"], "1250ms")
        self.assertEqual(custom["edge_max"], "1250ms")

    def test_tmux_cmd_pins_socket_when_inside_tmux(self):
        with mock.patch.dict(VibeScan.os.environ, {"TMUX": "/tmp/tmux-501/default,12345,0"}, clear=False):
            self.assertEqual(
                VibeScan.tmux_cmd("new-session", "-d", "-s", "p6_lab"),
                ["tmux", "-S", "/tmp/tmux-501/default", "new-session", "-d", "-s", "p6_lab"],
            )
        env_no_tmux = {k: v for k, v in VibeScan.os.environ.items() if k != "TMUX"}
        with mock.patch.dict(VibeScan.os.environ, env_no_tmux, clear=True):
            self.assertEqual(
                VibeScan.tmux_cmd("list-windows", "-t", "p6_lab"),
                ["tmux", "list-windows", "-t", "p6_lab"],
            )

    def test_phase6_tmux_enqueue_and_worker_drain(self):
        import argparse
        import json
        tmux_calls = []

        def fake_subproc(cmd, *args, **kwargs):
            tmux_calls.append(cmd)
            res = mock.MagicMock()
            res.returncode = 0
            res.stdout = ""
            return res

        def fake_which(name):
            return f"/usr/bin/{name}" if name in ("nikto", "nuclei") else None

        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir)
            cli = argparse.Namespace(
                web_enum=True, whatweb=False, nikto=False, nuclei=False,
                phase6_tmux=True, force_overwrite=False, parallel_scans=10,
                nikto_maxtime="2m", nikto_tuning="123b", nikto_workers=2,
                nuclei_tags="tech,panel", nuclei_severity="info,high",
                nuclei_rate_limit=20, nuclei_workers=2,
            )
            wt1 = [{"ip": "192.168.99.10", "port": 443, "scheme": "https", "url": "https://192.168.99.10"}]
            wt2 = [
                {"ip": "192.168.99.10", "port": 443, "scheme": "https", "url": "https://192.168.99.10"},  # duplicate
                {"ip": "192.168.99.20", "port": 8006, "scheme": "https", "url": "https://192.168.99.20:8006"},
            ]

            with mock.patch.object(VibeScan, "tmux_available", return_value=True), \
                 mock.patch.object(VibeScan, "find_phase6_binary", side_effect=fake_which), \
                 mock.patch.object(VibeScan.subprocess, "run", side_effect=fake_subproc):
                s1 = VibeScan.enqueue_phase6_tmux(wt1, out_dir, "home_lab", cli)
                s2 = VibeScan.enqueue_phase6_tmux(wt2, out_dir, "home_lab", cli)

            self.assertEqual(s1, "p6_home_lab")
            self.assertEqual(s2, "p6_home_lab")
            # Session must be created only ONCE across both subnets (second subnet reuses running session!)
            new_sessions = [c for c in tmux_calls if "new-session" in c]
            new_windows = [c for c in tmux_calls if "new-window" in c]
            send_keys = [c for c in tmux_calls if "send-keys" in c]
            remain_opts = [c for c in tmux_calls if "remain-on-exit" in c]
            self.assertEqual(len(new_sessions), 1)
            self.assertEqual(len(new_windows), 0)  # --web-enum runs nuclei + whatweb (whatweb missing -> skipped; nikto opt-in!)
            self.assertEqual(len(send_keys), 0)    # Direct command launch — zero send-keys race!
            self.assertEqual(len(remain_opts), 1)
            self.assertIn("--phase6-worker nuclei", " ".join(new_sessions[0]))

            # Verify config.json pinned resolved binary paths + PATH
            qdir = out_dir / ".phase6_queue"
            cfg = json.loads((qdir / "config.json").read_text())
            self.assertEqual(cfg["tool_bins"], {"nuclei": "/usr/bin/nuclei"})

            # Drop DONE sentinel and run the nuclei worker directly to verify dedup, bin_path, & log file
            (qdir / "DONE").write_text("done\n")
            processed = []
            seen_bins = []

            def fake_nuclei(wt, *args, **kwargs):
                processed.append(wt["url"])
                seen_bins.append(kwargs.get("bin_path"))
                return wt["url"], "success", "out.jsonl"

            with mock.patch.object(VibeScan, "run_nuclei", side_effect=fake_nuclei):
                VibeScan.run_phase6_queue_worker("nuclei", str(qdir))

            self.assertEqual(sorted(processed), ["https://192.168.99.10", "https://192.168.99.20:8006"])
            self.assertEqual(seen_bins, ["/usr/bin/nuclei", "/usr/bin/nuclei"])
            worker_log = qdir / "worker_nuclei.log"
            self.assertTrue(worker_log.is_file())
            self.assertIn("worker complete: success=2", worker_log.read_text())

    def test_find_phase6_binary_sudo_user_and_replay_queue(self):
        import argparse
        import json as _json
        with tempfile.TemporaryDirectory() as tmpdir:
            fake_home = Path(tmpdir) / "fake_learner"
            go_bin = fake_home / "go" / "bin"
            go_bin.mkdir(parents=True)
            fake_fpx = go_bin / "fingerprintx"
            fake_fpx.write_text("#!/bin/sh\nexit 0\n")
            fake_fpx.chmod(0o755)

            with mock.patch.object(VibeScan.shutil, "which", return_value=None), \
                 mock.patch.object(VibeScan, "_sudo_user_home", return_value=fake_home):
                resolved = VibeScan.find_phase6_binary("fingerprintx")
            self.assertEqual(resolved, str(fake_fpx))

            # Build a saved .phase6_queue (mimicking a moved results folder) and replay inline
            res_dir = Path(tmpdir) / "results_moved"
            qdir = res_dir / ".phase6_queue"
            qdir.mkdir(parents=True)
            (qdir / "config.json").write_text(_json.dumps({
                "scan_title": "home_lab",
                "output_dir": "/old/path/results",
                "force_overwrite": False,
                "parallel_scans": 4,
                "nuclei_workers": 2,
                "fingerprintx_timeout": 1500,
            }))
            (qdir / "batch_0001.json").write_text(_json.dumps([
                {"ip": "10.0.0.5", "port": 80, "scheme": "http", "url": "http://10.0.0.5"},
            ]))
            (qdir / "fpx_batch_0001.json").write_text(_json.dumps([
                {"ip": "10.0.0.5", "ports": [22], "targets": ["10.0.0.5:22"]},
            ]))

            ran = []
            def fake_which(name):
                return f"/opt/bin/{name}" if name in ("whatweb", "fingerprintx") else None
            def fake_ww(wt, out_dir, title, **kw):
                ran.append(("whatweb", wt["url"], str(out_dir), kw.get("bin_path")))
                return wt["url"], "success", "ww.json"
            def fake_fpx_run(ht, out_dir, title, **kw):
                ran.append(("fingerprintx", ht["ip"], str(out_dir), kw.get("bin_path")))
                return ht["ip"], "success", "fpx.jsonl"

            cli = argparse.Namespace(
                web_enum=True, whatweb=False, nuclei=False, nikto=False,
                fingerprintx=True, phase6_tmux=False, phase6_tmux_wait=False,
                force_overwrite=False,
            )
            with mock.patch.object(VibeScan, "find_phase6_binary", side_effect=fake_which), \
                 mock.patch.object(VibeScan, "run_whatweb", side_effect=fake_ww), \
                 mock.patch.object(VibeScan, "run_fingerprintx", side_effect=fake_fpx_run):
                ok = VibeScan.replay_phase6_queue(str(res_dir), cli)

            self.assertTrue(ok)
            self.assertEqual(len(ran), 2)
            self.assertIn(("whatweb", "http://10.0.0.5", str(res_dir.resolve()), "/opt/bin/whatweb"), ran)
            self.assertIn(("fingerprintx", "10.0.0.5", str(res_dir.resolve()), "/opt/bin/fingerprintx"), ran)

    def test_phase6d_fingerprintx_non_web_extraction_and_command(self):
        svcs = [
            {"ip": "10.0.5.10", "port": 80, "service": "http"},
            {"ip": "10.0.5.10", "port": 443, "service": "ssl/http"},
            {"ip": "10.0.5.10", "port": 22, "service": "ssh"},
            {"ip": "10.0.5.10", "port": 5432, "service": "postgresql"},
            {"ip": "10.0.5.10", "port": 5432, "service": "postgresql"},  # duplicate
        ]
        non_web = VibeScan.extract_non_web_targets(svcs)
        self.assertEqual(len(non_web), 1)
        self.assertEqual(non_web[0]["ip"], "10.0.5.10")
        self.assertEqual(non_web[0]["ports"], [22, 5432])

        captured = {}
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir)
            def fake_run(cmd, cwd=None, check=False, description="", capture_output=True):
                captured["cmd"] = list(cmd)
                l_idx = cmd.index("-l") + 1
                captured["targets"] = Path(cmd[l_idx]).read_text().strip().splitlines()
                o_idx = cmd.index("-o") + 1
                Path(cmd[o_idx]).write_text('{"ip":"10.0.5.10","port":5432,"protocol":"postgresql"}\n')
                return mock.Mock(returncode=0, stdout="", stderr="")

            with mock.patch.object(VibeScan, "run_command", side_effect=fake_run):
                host, status, _ = VibeScan.run_fingerprintx(non_web[0], out_dir, "lab", timeout_ms=1500)
            self.assertEqual((host, status), ("10.0.5.10", "success"))
            self.assertIn("--json", captured["cmd"])
            self.assertIn("-w", captured["cmd"])
            self.assertNotIn("-t", captured["cmd"])  # -t is --targets in fingerprintx, never timeout!
            self.assertIn("1500", captured["cmd"])
            self.assertEqual(captured["targets"], ["10.0.5.10:22", "10.0.5.10:5432"])

    def test_phase6_tmux_dispatches_right_after_phase4_before_phase5_in_reverse_order(self):
        import argparse
        import logging

        order = []
        queued_ips = []

        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir)
            cli = argparse.Namespace(
                scan_title="early_p6",
                parallel_scans=2,
                web_enum=True, whatweb=False, nikto=False, nuclei=False,
                fingerprintx=False, phase6_tmux=True,
                latency_profile="lan", max_rtt_timeout=None, force_overwrite=False,
            )
            xml_a = out_dir / "a.xml"
            xml_b = out_dir / "b.xml"
            xml_a.write_text("<nmaprun/>")
            xml_b.write_text("<nmaprun/>")

            def fake_p4(ip, *_a, **_kw):
                order.append(f"p4:{ip}")
                return ip, "success", "ok", str(xml_a if ip.endswith(".10") else xml_b)

            def fake_parse(xml_path):
                ip = "192.168.1.10" if xml_path.endswith("a.xml") else "192.168.1.20"
                return [{"ip": ip, "port": 80, "service": "http"}]

            def fake_enqueue(web_targets, *_a, **_kw):
                order.append("p6_enqueue")
                queued_ips.extend(wt["ip"] for wt in web_targets)
                return "p6_early_p6"

            def fake_p5(ip, *_a, **_kw):
                order.append(f"p5:{ip}")
                return ip, "success", "ok"

            with mock.patch.object(VibeScan, "run_deep_scan", side_effect=fake_p4), \
                 mock.patch.object(VibeScan, "parse_xml_services", side_effect=fake_parse), \
                 mock.patch.object(VibeScan, "enqueue_phase6_tmux", side_effect=fake_enqueue), \
                 mock.patch.object(VibeScan, "run_host_targeted_nse", side_effect=fake_p5):
                res = VibeScan.run_phases_4_to_6(
                    {"192.168.1.10": [80], "192.168.1.20": [80]},
                    ["192.168.1.10", "192.168.1.20"],
                    cli, out_dir, "early_p6", {}, source_name="test",
                )

            self.assertEqual(res["phase6_tmux_session"], "p6_early_p6")
            # Phase 6 tmux MUST be enqueued AFTER Phase 4 and BEFORE Phase 5 starts
            self.assertLess(order.index("p6_enqueue"), min(i for i, x in enumerate(order) if x.startswith("p5:")))
            # Queued in reverse IP order (high -> low) while Phase 5 runs ascending
            self.assertEqual(queued_ips, ["192.168.1.20", "192.168.1.10"])


if __name__ == "__main__":
    unittest.main()
