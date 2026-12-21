#!/usr/bin/env python3
# Robust Network Scanner with Phases 1-5
# Memory Optimized for Massive Network Sweeps (/8 scopes)

import ipaddress
import argparse
import json
import os
import shutil
import subprocess
import sys
import re
import gc
import threading
from collections import defaultdict
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import partial
import logging
import shlex
import time
import xml.etree.ElementTree as ET


def format_elapsed(seconds):
    """Format elapsed seconds as MM:SS or HH:MM:SS."""
    secs = max(0, int(seconds))
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def render_bar(pct, width=20):
    """Render a compact ASCII progress bar for 0..100 percentage."""
    pct = max(0.0, min(100.0, float(pct)))
    filled = int(round(width * pct / 100.0))
    return "[" + ("#" * filled) + ("-" * (width - filled)) + "]"


_MASSCAN_PROGRESS_RE = re.compile(
    r"rate:\s*([\d.]+-\w+),\s*([\d.]+)%\s*done,\s*([\d:]+)\s*remaining,\s*found=(\d+)"
)
_MASSCAN_WAIT_RE = re.compile(r"waiting\s+([\d-]+)-secs.*found=(\d+)")
_NMAP_PROGRESS_RE = re.compile(
    r"About\s+([\d.]+)%\s+done(?:.*?\(([\d:]+\s+remaining)\))?"
)


def parse_progress_line(line):
    """Parse a live Masscan or Nmap status line into a short formatted status string, or None."""
    m = _MASSCAN_PROGRESS_RE.search(line)
    if m:
        rate_s, pct_s, eta_s, found_s = m.groups()
        pct = float(pct_s)
        return f"{render_bar(pct)} {pct:5.1f}% | {rate_s} | ETA {eta_s} | found={found_s}"
    m = _MASSCAN_WAIT_RE.search(line)
    if m:
        wait_s, found_s = m.groups()
        return f"draining responses ({wait_s}s left) | found={found_s}"
    m = _NMAP_PROGRESS_RE.search(line)
    if m:
        pct = float(m.group(1))
        eta = f" | {m.group(2)}" if m.group(2) else ""
        return f"{render_bar(pct)} {pct:5.1f}%{eta}"
    return None


_STDOUT_LOCK = threading.Lock()


def _write_status_line(text, final=False):
    """Write a single updating terminal status line (thread-safe; newline on final)."""
    with _STDOUT_LOCK:
        if sys.stdout.isatty():
            # Clear to end of line with ANSI \033[K
            end = "\n" if final else ""
            sys.stdout.write(f"\r{text}\033[K{end}")
        else:
            sys.stdout.write(f"{text}\n")
        sys.stdout.flush()


class PhaseHeartbeat:
    """Background heartbeat that keeps the terminal updated while worker threads run."""

    def __init__(self, label, total, interval=5.0):
        self.label = label
        self.total = max(1, int(total))
        self.interval = float(interval)
        self.completed = 0
        self.active = set()
        self.start = time.monotonic()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

    def mark_active(self, item):
        with self._lock:
            self.active.add(str(item))

    def mark_done(self, item=None, count=1):
        with self._lock:
            if item is not None:
                self.active.discard(str(item))
            self.completed = min(self.total, self.completed + int(count))
            self._render_locked(final=False)

    def _render_locked(self, final=False):
        pct = (self.completed / self.total) * 100.0
        elapsed = format_elapsed(time.monotonic() - self.start)
        active_list = sorted(self.active)
        if active_list and not final:
            shown = ", ".join(active_list[:2])
            if len(active_list) > 2:
                shown += f" +{len(active_list) - 2} more"
            active_txt = f" | active({len(active_list)}): {shown}"
        else:
            active_txt = ""
        _write_status_line(
            f"    [{elapsed}] {self.label}: {render_bar(pct)} {self.completed}/{self.total} ({pct:5.1f}%){active_txt}",
            final=final,
        )

    def _loop(self):
        while not self._stop.wait(self.interval):
            with self._lock:
                self._render_locked(final=False)

    def __enter__(self):
        with self._lock:
            self._render_locked(final=False)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1.0)
        with self._lock:
            self._render_locked(final=True)


def run_command_live(cmd_list, label, cwd=None, check=True, heartbeat_secs=5.0):
    """Run a long-running scanner command (masscan/nmap) while rendering live progress + elapsed heartbeat."""
    global log
    cmd_str = shlex.join(cmd_list)
    effective_cwd = str(Path(cwd).resolve()) if cwd else str(Path.cwd())
    if log:
        log.info(f"EXEC (live): {cmd_str} (in {effective_cwd})")

    start = time.monotonic()
    state = {"status": "starting...", "lock": threading.Lock(), "stop": threading.Event()}
    tail_lines = []

    def heartbeat():
        while not state["stop"].wait(heartbeat_secs):
            with state["lock"]:
                msg = state["status"]
            _write_status_line(f"    [{format_elapsed(time.monotonic() - start)}] {label}: {msg}")

    _write_status_line(f"    [00:00] {label}: starting...")
    hb_thread = threading.Thread(target=heartbeat, daemon=True)
    hb_thread.start()

    try:
        with subprocess.Popen(
            cmd_list,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=effective_cwd,
        ) as proc:
            try:
                if proc.stdout is not None:
                    fd = proc.stdout.fileno()
                    buf = ""
                    while True:
                        raw = os.read(fd, 512)
                        if not raw:
                            break
                        buf += raw.decode("utf-8", errors="replace")
                        while "\n" in buf or "\r" in buf:
                            nl = buf.find("\n")
                            cr = buf.find("\r")
                            if nl == -1 or (cr != -1 and cr < nl):
                                idx = cr
                            else:
                                idx = nl
                            line = buf[:idx].strip()
                            buf = buf[idx + 1:]
                            if not line:
                                continue
                            tail_lines.append(line)
                            if len(tail_lines) > 40:
                                tail_lines.pop(0)
                            parsed = parse_progress_line(line)
                            if parsed:
                                with state["lock"]:
                                    state["status"] = parsed
                                _write_status_line(
                                    f"    [{format_elapsed(time.monotonic() - start)}] {label}: {parsed}"
                                )
                rc = proc.wait()
            except KeyboardInterrupt:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
                _write_status_line(f"    [{format_elapsed(time.monotonic() - start)}] {label}: interrupted", final=True)
                raise
    finally:
        state["stop"].set()
        hb_thread.join(timeout=1.0)

    elapsed = format_elapsed(time.monotonic() - start)
    tail_text = "\n".join(tail_lines)
    if rc != 0:
        _write_status_line(f"    [{elapsed}] {label}: exited with code {rc}", final=True)
        if log:
            log.error(f"Command failed (Exit: {rc}): {cmd_str}\n{tail_text}")
        if check:
            raise subprocess.CalledProcessError(rc, cmd_list, output=tail_text)
    else:
        with state["lock"]:
            final_msg = state["status"]
        suffix = f" ({final_msg})" if final_msg and final_msg != "starting..." else ""
        _write_status_line(f"    [{elapsed}] {label}: done{suffix}", final=True)
    return tail_text, rc


def is_root():
    """Return True if running with root/raw-socket privileges."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


def resolve_port_scanner(preferred="auto", firewall_friendly=False):
    """Select Phase 3 port scanner:
      - With `firewall_friendly=True`: defaults to 'nmap' (blocks 'masscan' to prevent router state DoS).
      - Without `firewall_friendly`: defaults to 'rustscan' (falls back to 'nmap' if missing; never
        auto-picks 'masscan' for full-port sweeps unless explicitly passed `--port-scanner masscan`).
    """
    pref = (preferred or "auto").lower()
    if firewall_friendly and pref in ("auto", "masscan"):
        return "nmap"
    if pref == "masscan":
        if shutil.which("masscan") and is_root():
            return "masscan"
        return "nmap"
    if pref == "rustscan":
        if shutil.which("rustscan"):
            return "rustscan"
        return "nmap"
    if pref == "nmap":
        return "nmap"
    # Default 'auto' (non-firewall-friendly): prefer rustscan, fallback to nmap (no masscan port DoS)
    if shutil.which("rustscan"):
        return "rustscan"
    return "nmap"


def calc_safe_masscan_rate(num_hosts, requested_rate, max_pps_per_host=150):
    """Cap Masscan Phase 3 rate based on live host count so small batches (e.g. 2-5 IoT
    devices) aren't flooded beyond embedded TCP stack / firewall limits."""
    host_cap = max(200, max(1, int(num_hosts)) * int(max_pps_per_host))
    return max(100, min(int(requested_rate), host_cap))


def parse_masscan_gnmap(filepath):
    """Parse masscan -oG output (which prefixes lines with 'Timestamp: <ts>\\tHost: ...') into {ip: sorted_unique_ports}."""
    host_ports = defaultdict(set)
    if not filepath or not os.path.exists(filepath):
        return {}
    port_re = re.compile(r"(\d+)/open/tcp")
    host_re = re.compile(r"\bHost:\s+([\d.:a-fA-F]+)")
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if line.startswith("#") or "Ports:" not in line:
                continue
            hm = host_re.search(line)
            if not hm:
                continue
            ip = hm.group(1)
            for p in port_re.findall(line):
                host_ports[ip].add(int(p))
    return {ip: sorted(ports) for ip, ports in host_ports.items() if ports}


def parse_rustscan_greppable(stdout_text):
    """Parse `rustscan -g` output (`IP -> [22,80,443]`) into {ip: sorted_unique_ports}."""
    host_ports = defaultdict(set)
    line_re = re.compile(r"^\s*([\d.:a-fA-F]+)\s*->\s*\[([^\]]*)\]")
    for line in (stdout_text or "").splitlines():
        m = line_re.match(line.strip())
        if not m:
            continue
        ip, ports_str = m.group(1), m.group(2)
        for tok in ports_str.split(","):
            tok = tok.strip()
            if tok.isdigit():
                host_ports[ip].add(int(tok))
    return {ip: sorted(ports) for ip, ports in host_ports.items() if ports}


def write_synthetic_gnmap(host_ports, filepath):
    """Write a minimal Nmap-compatible .gnmap file from {ip: [ports]} for caching/resume."""
    lines = ["# Generated from fast port scan"]
    for ip in sorted(host_ports):
        ports = host_ports[ip]
        if not ports:
            continue
        port_entries = ", ".join(f"{p}/open/tcp////" for p in ports)
        lines.append(f"Host: {ip} ()\tPorts: {port_entries}")
    Path(filepath).write_text("\n".join(lines) + "\n", encoding="utf-8")


def _extract_port_spec_for_fast_scanner(phase3_spec):
    """Translate Nmap --phase3 spec into masscan/rustscan range/list, or None if unsupported."""
    spec = (phase3_spec or "-p-").strip()
    if spec == "-p-" or spec == "-p 1-65535":
        return ("range", "1-65535")
    m = re.fullmatch(r"-p\s*(\d+-\d+)", spec)
    if m:
        return ("range", m.group(1))
    m = re.fullmatch(r"-p\s*([\d,]+)", spec)
    if m:
        return ("ports", m.group(1))
    return None


def run_fast_port_scan(ips, engine, rate, output_dir_path, basename, phase3_spec="-p-"):
    """Run Phase 3 TCP port discovery via masscan or rustscan. Returns {ip: [ports]} or None on fallback."""
    global log
    parsed_spec = _extract_port_spec_for_fast_scanner(phase3_spec)
    if not parsed_spec or not ips:
        return None
    spec_kind, spec_val = parsed_spec
    targets_file = output_dir_path / f"{basename}_targets.tmp"
    gnmap_out = output_dir_path / f"{basename}.gnmap"
    try:
        targets_file.write_text("\n".join(ips) + "\n", encoding="utf-8")
        if engine == "masscan":
            raw_gnmap = output_dir_path / f"{basename}_masscan.gnmap"
            safe_rate = calc_safe_masscan_rate(len(ips), rate)
            cmd = [
                "masscan",
                "-p", spec_val,
                "-iL", str(targets_file),
                "--rate", str(safe_rate),
                "--retries", "2",
                "--wait", "8",
                "-oG", str(raw_gnmap),
            ]
            run_command_live(cmd, label=f"Phase 3 Port Disco (masscan, {len(ips)} IPs @ {safe_rate} pps)", cwd=str(output_dir_path))
            host_ports = parse_masscan_gnmap(str(raw_gnmap))
            write_synthetic_gnmap(host_ports, gnmap_out)
            return host_ports

        if engine == "rustscan":
            # Chunk into batches of 64 hosts to avoid ulimit/socket saturation
            combined = defaultdict(set)
            chunk_size = 64
            with PhaseHeartbeat("Phase 3 Port Disco (rustscan)", len(ips)) as hb:
                for i in range(0, len(ips), chunk_size):
                    chunk = ips[i:i + chunk_size]
                    chunk_file = output_dir_path / f"{basename}_rs_{i}.tmp"
                    chunk_label = f"{chunk[0]}..{chunk[-1]}" if len(chunk) > 1 else chunk[0]
                    hb.mark_active(chunk_label)
                    try:
                        chunk_file.write_text("\n".join(chunk) + "\n", encoding="utf-8")
                        cmd = [
                            "rustscan",
                            "-a", str(chunk_file),
                            "-g",
                            "--no-banner",
                            "-n",
                            "-u", "5000",
                            "-b", "1000",
                            "-t", "2000",
                            "--tries", "2",
                            "--scan-order", "random",
                        ]
                        if spec_kind == "range":
                            cmd.extend(["-r", spec_val])
                        else:
                            cmd.extend(["-p", spec_val])
                        stdout, _ = run_command(
                            cmd,
                            cwd=str(output_dir_path),
                            check=False,
                            description=f"Phase 3 Port Disco (rustscan): {len(chunk)} IPs",
                            capture_output=True,
                        )
                        for ip, ports in parse_rustscan_greppable(stdout).items():
                            combined[ip].update(ports)
                    finally:
                        hb.mark_done(chunk_label, count=len(chunk))
                        if chunk_file.exists():
                            chunk_file.unlink()
            host_ports = {ip: sorted(ports) for ip, ports in combined.items() if ports}
            write_synthetic_gnmap(host_ports, gnmap_out)
            return host_ports
    except Exception as exc:
        if log:
            log.warning(f"Fast port scanner '{engine}' failed ({exc}); falling back to Nmap.")
        return None
    finally:
        if targets_file.exists():
            targets_file.unlink()
    return None

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError:
    if sys.stdout.isatty():
        class Fore:
            GREEN = "\033[32m"
            YELLOW = "\033[33m"
            RED = "\033[31m"
            BLUE = "\033[34m"
            MAGENTA = "\033[35m"

        class Style:
            BRIGHT = "\033[1m"
            RESET_ALL = "\033[0m"
    else:
        class DummyColor:
            def __getattr__(self, name):
                return ""
        Fore = DummyColor()
        Style = DummyColor()

log = None # Global logger instance

# --- Color Print Functions ---
def print_color(color, text):
    print(f"{color}{text}{Style.RESET_ALL}", flush=True)

def print_green(text): print_color(Fore.GREEN, text)
def print_yellow(text): print_color(Fore.YELLOW, text)
def print_red(text): print_color(Fore.RED, text)
def print_blue(text): print_color(Fore.BLUE, text)
def print_purple(text): print_color(Fore.MAGENTA, text)

def prompt_user(prompt_text, default=None, validation_func=None, error_msg="Invalid input."):
    prompt_suffix = f" [{default}]" if default is not None else ""
    while True:
        user_input = input(f"{Style.BRIGHT}{prompt_text}{Style.RESET_ALL}{prompt_suffix}: ").strip()
        if not user_input and default is not None:
            value = default
            print(f"Using default: {value}")
            break
        elif user_input:
            value = user_input
            if validation_func:
                if validation_func(value): break
                else: print_red(error_msg)
            else: break
        elif default is None:
            print_red("This field cannot be empty.")
    
    if isinstance(default, int):
        try: return int(value)
        except ValueError: return default
    return value

def is_valid_path(path_str): return Path(path_str).is_file() and os.access(Path(path_str), os.R_OK)
def is_not_empty(value): return bool(value)

def run_command(cmd_list, cwd=None, check=True, description="Running command", capture_output=True, env=None):
    """
    Executes a shell command. 
    capture_output=False prevents Nmap's massive stdout from filling system RAM during bulk scans.
    """
    global log
    cmd_str = shlex.join(cmd_list)
    effective_cwd_path = Path(cwd).resolve() if cwd else Path.cwd()
    
    log.info(f"EXEC: {cmd_str} (in {effective_cwd_path})")

    try:
        # Use DEVNULL for stdout on massive scans to prevent memory leaks in the PIPE buffer
        stdout_target = subprocess.PIPE if capture_output else subprocess.DEVNULL
        
        with subprocess.Popen(
            cmd_list, 
            stdout=stdout_target, 
            stderr=subprocess.PIPE, 
            text=True, 
            errors="replace",
            cwd=str(effective_cwd_path),
            env=env,
        ) as process:
            stdout, stderr = process.communicate()

            if capture_output and stdout: 
                # Log only the first 2000 chars to prevent string bloat in memory
                log.debug(f"STDOUT ({cmd_str}):\n{stdout.strip()[:2000]}")
            if stderr:
                if process.returncode != 0:
                    log.error(f"STDERR ({cmd_str}):\n{stderr.strip()}")
                else:
                    log.info(f"STDERR ({cmd_str} - RC0):\n{stderr.strip()}")

            if check and process.returncode != 0:
                log.error(f"Command failed (Exit: {process.returncode}): {cmd_str}")
                raise subprocess.CalledProcessError(process.returncode, cmd_list, output=stdout, stderr=stderr)

            return stdout if stdout else "", stderr
    except Exception as e:
        log.exception(f"Exception running command: {cmd_str}")
        raise

def parse_xml_live_hosts_smart(xml_filepath, target_subnet_or_ip=None):
    """Parse Nmap -sn XML inspecting <status reason=...>.
    Filters out /24 network/broadcast addresses (.0/.255) and detects firewall Reject/Proxy-RST
    storms where a router replies with TCP RST on behalf of every dead IP in the subnet.
    Returns (live_ips_set, rst_storm_detected_bool, stats_dict)."""
    strong_reasons = {"arp-response", "nd-response", "echo-reply", "timestamp-reply", "syn-ack"}
    strong_ips = set()
    rst_ips = set()
    other_ips = set()
    excluded_addrs = set()

    if target_subnet_or_ip:
        try:
            net = ipaddress.ip_network(target_subnet_or_ip, strict=False)
            if net.version == 4 and net.prefixlen <= 30:
                excluded_addrs.add(str(net.network_address))
                excluded_addrs.add(str(net.broadcast_address))
        except Exception:
            pass

    if not xml_filepath or not os.path.exists(xml_filepath):
        return set(), False, {"strong": 0, "reset": 0, "other": 0}

    saw_net_or_bcast_rst = False
    try:
        with open(xml_filepath, "rb") as fh:
            context = ET.iterparse(fh, events=("end",))
            for _, elem in context:
                if elem.tag == "host":
                    status = elem.find("status")
                    if status is not None and status.get("state") == "up":
                        reason = (status.get("reason") or "").lower()
                        addr_ip = None
                        for addr in elem.findall("address"):
                            if addr.get("addrtype") in ("ipv4", "ipv6"):
                                addr_ip = addr.get("addr")
                                break
                        if addr_ip:
                            if addr_ip in excluded_addrs:
                                if "reset" in reason:
                                    saw_net_or_bcast_rst = True
                            elif reason in strong_reasons:
                                strong_ips.add(addr_ip)
                            elif "reset" in reason:
                                rst_ips.add(addr_ip)
                            else:
                                other_ips.add(addr_ip)
                    elem.clear()
    except Exception as exc:
        if log:
            log.error(f"Error parsing host-discovery XML {xml_filepath}: {exc}")

    # Detect firewall Reject / Proxy-RST storm:
    # - Network (.0) or broadcast (.255) replied with TCP RST, OR
    # - >= 128 IPs in a single target answered ONLY with TCP RST.
    rst_storm = saw_net_or_bcast_rst or (len(rst_ips) >= 128)
    if rst_storm:
        live = strong_ips | other_ips
    else:
        live = strong_ips | rst_ips | other_ips
    return live, rst_storm, {"strong": len(strong_ips), "reset": len(rst_ips), "other": len(other_ips)}
def parse_gnmap_live_hosts(gnmap_filepath):
    """Streams file line-by-line to prevent memory spiking on large files."""
    live_hosts = set()
    with open(gnmap_filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if "Status: Up" in line:
                match = re.search(r"^Host:\s+([\d.:a-fA-F]+)", line)
                if match: live_hosts.add(match.group(1))
    return live_hosts

def parse_gnmap_all_hosts_ports(gnmap_filepath):
    """Reads gnmap ONCE and creates a small mapping dictionary of {IP: [ports]}."""
    host_ports = {}
    port_pattern = re.compile(r"(\d+)/(?:open|open\|filtered)")
    
    if not gnmap_filepath or not os.path.exists(gnmap_filepath):
        return host_ports

    with open(gnmap_filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if "Ports: " in line:
                match = re.search(r"^Host:\s+([\d.:a-fA-F]+)", line)
                if match:
                    ip = match.group(1)
                    ports = port_pattern.findall(line)
                    if ports:
                        host_ports[ip] = sorted([int(p) for p in ports])
    return host_ports

def parse_gnmap_filter_no_open(gnmap_filepath, ignore_port=None):
    """Streams gnmap line-by-line, applying port filters without storing file string."""
    potentially_live_hosts = set()
    port_pattern = re.compile(r"(\d+)/(?:open|open\|filtered)")
    
    if not gnmap_filepath or not os.path.exists(gnmap_filepath):
        return potentially_live_hosts

    with open(gnmap_filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if "Ports: " in line:
                match = re.search(r"^Host:\s+([\d.:a-fA-F]+)", line)
                if match:
                    ip = match.group(1)
                    ports = port_pattern.findall(line)
                    if not ports: continue
                    
                    if ignore_port is not None:
                        try: ignore_port_int = int(ignore_port)
                        except ValueError: ignore_port_int = -1 
                        if len(ports) == 1 and int(ports[0]) == ignore_port_int: 
                            continue
                            
                    potentially_live_hosts.add(ip)
    return potentially_live_hosts

def parse_gnmap_all_open_ports(gnmap_filepath):
    """Collects an aggregate set of all open ports line-by-line."""
    ports = set()
    port_pattern = re.compile(r"(\d+)/(?:open|open\|filtered)")
    
    if not gnmap_filepath or not os.path.exists(gnmap_filepath):
        return []

    with open(gnmap_filepath, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            if "Ports: " in line:
                ports.update(port_pattern.findall(line))
    return sorted([int(p) for p in ports])

def parse_xml_services(xml_file_path):
    """
    Parses Nmap XML utilizing ElementTree.iterparse. 
    Nodes are cleared immediately after processing, mitigating memory leaks on huge XMLs.
    """
    detected_services = []
    if not xml_file_path or not os.path.exists(xml_file_path):
        return detected_services

    try:
        context = ET.iterparse(xml_file_path, events=('end',))
        for event, elem in context:
            if elem.tag == 'host':
                status = elem.find('status')
                if status is not None and status.get('state') == 'up':
                    address = elem.find('address')
                    if address is not None:
                        ip_addr = address.get('addr')
                        ports = elem.find('ports')
                        if ports is not None:
                            for port in ports.findall('port'):
                                state = port.find('state')
                                if state is not None and state.get('state') == 'open':
                                    service = port.find('service')
                                    port_id = port.get('portid')
                                    
                                    service_name = "unknown"
                                    if service is not None:
                                        service_name = service.get('name', 'unknown')
                                        if service.get('tunnel') == 'ssl':
                                            service_name = f"ssl/{service_name}"

                                    detected_services.append({
                                        'ip': ip_addr,
                                        'port': port_id,
                                        'service': service_name.lower()
                                    })
                # Critical memory release
                elem.clear()
    except ET.ParseError as e:
        log.error(f"XML Parse Error in {xml_file_path}: {e}")
    except Exception as e:
        log.error(f"General error parsing XML {xml_file_path}: {e}")
    
    return detected_services

RTT_PROFILES = {
    "lan": {"p1_max": "500ms", "p3_init": "150ms", "p3_max": "400ms", "p4_max": "300ms", "edge_max": "300ms"},
    "vpn": {"p1_max": "800ms", "p3_init": "300ms", "p3_max": "1000ms", "p4_max": "800ms", "edge_max": "800ms"},
    "wan": {"p1_max": "1500ms", "p3_init": "500ms", "p3_max": "2000ms", "p4_max": "1500ms", "edge_max": "1500ms"},
}


def resolve_rtt_profile(latency_profile="lan", max_rtt_override=None):
    """Return Nmap RTT timeout settings for the requested network latency profile (`lan`, `vpn`, `wan`),
    optionally overriding all max-rtt timeouts with `max_rtt_override` (e.g. '1200ms')."""
    prof = dict(RTT_PROFILES.get((latency_profile or "lan").lower(), RTT_PROFILES["lan"]))
    if max_rtt_override:
        val = str(max_rtt_override).strip()
        if val.isdigit():
            val = f"{val}ms"
        prof["p1_max"] = val
        prof["p3_max"] = val
        prof["p4_max"] = val
        prof["edge_max"] = val
    return prof


def run_deep_scan(ip_to_scan, output_dir_path, sanitized_scan_title_as_prefix, ports_to_scan, max_rtt_timeout="300ms"):
    """Runs a deep scan. Receives exact port list to avoid redundant file I/O."""
    global log
    ip_sanitized_for_filename = ip_to_scan.replace(':', '_').replace('.', '-') 
    file_basename = f"{sanitized_scan_title_as_prefix}_phase4_DeepScan_HOST_{ip_sanitized_for_filename}"
    nmap_output_prefix_abs = output_dir_path / file_basename 
    xml_file_abs = nmap_output_prefix_abs.with_suffix(".xml")

    if xml_file_abs.exists(): 
        return ip_to_scan, "skipped_exists", f"Output exists ({xml_file_abs.name})", xml_file_abs

    if not ports_to_scan:
        return ip_to_scan, "skipped_no_ports", "No open ports found", None

    port_str = ",".join(map(str, ports_to_scan))
    
    # Nmap -A requires root for OS detection (-O); degrade gracefully to -sV -sC unprivileged
    deep_flags = ["-A"] if is_root() else ["-sV", "-sC"]
    nmap_cmd_base = ["nmap"] + deep_flags + ["-T4", "--max-retries", "3", "--max-rtt-timeout", str(max_rtt_timeout), "--host-timeout", "15m", "-Pn", "-p", port_str, ip_to_scan, "-oA", str(nmap_output_prefix_abs)]
    nmap_cmd = ["nmap", "-6"] + nmap_cmd_base[1:] if ':' in ip_to_scan else nmap_cmd_base

    try:
        # We can capture output here since it's a single host and text footprint is small
        stdout, stderr = run_command(nmap_cmd, cwd=str(output_dir_path), check=True, description=f"Phase 4: Deep Scan {ip_to_scan}", capture_output=True)
        if "Note: Host seems down" in stdout:
            return ip_to_scan, "warning_down", "Host seems down during scan", xml_file_abs
        return ip_to_scan, "success", "Scan completed", xml_file_abs
    except Exception as e:
        return ip_to_scan, "failed", str(e), None

def select_nse_scripts(service_name, smb_creds=None):
    """Map a detected Nmap service name to (scripts_list, script_args_list, label)."""
    service_name = (service_name or "").lower()
    script_args = []
    if 'http' in service_name or 'https' in service_name or 'ssl' in service_name:
        scripts = ["http-title", "http-headers", "http-methods", "http-robots.txt", "http-server-header"]
        if 'https' in service_name or 'ssl' in service_name:
            scripts.extend(["ssl-enum-ciphers", "ssl-cert", "ssl-date"])
            return scripts, script_args, "https-enum"
        return scripts, script_args, "http-enum"
    if 'ssh' in service_name:
        return ["ssh-auth-methods", "ssh2-enum-algos", "ssh-hostkey"], script_args, "ssh-enum"
    if 'ms-wbt-server' in service_name or 'rdp' in service_name:
        return ["rdp-enum-encryption", "rdp-ntlm-info"], script_args, "rdp-enum"
    if 'microsoft-ds' in service_name or 'netbios-ssn' in service_name or 'smb' in service_name:
        if smb_creds and smb_creds.get('username'):
            auth_args = f"smbusername={smb_creds['username']},smbpassword={smb_creds['password']}"
            if smb_creds.get('domain'):
                auth_args += f",smbdomain={smb_creds['domain']}"
            script_args.append(auth_args)
        return ["smb-enum-shares", "smb-ls", "smb-os-discovery", "smb-security-mode", "smb-protocols"], script_args, "smb-enum"
    if 'ftp' in service_name:
        return ["ftp-anon", "ftp-syst"], script_args, "ftp-enum"
    if 'smtp' in service_name:
        return ["smtp-commands", "smtp-open-relay"], script_args, "smtp-relay"
    if 'domain' in service_name or 'dns' in service_name:
        return ["dns-recursion", "dns-service-discovery"], script_args, "dns-enum"
    if any(x in service_name for x in ['printer', 'jetdirect', 'hp', 'xerox', 'zebra']):
        return ["pjl-ready-message"], script_args, "pjl-info"
    if 'ipp' in service_name or 'cups' in service_name:
        return ["cups-info"], script_args, "cups-info"
    if 'snmp' in service_name:
        return ["snmp-info", "snmp-sysdescr", "snmp-processes"], script_args, "snmp-info"
    if 'ldap' in service_name:
        return ["ldap-rootdse"], script_args, "ldap-info"
    if 'memcached' in service_name:
        return ["memcached-info"], script_args, "memcached-info"
    if 'elasticsearch' in service_name:
        return ["elasticsearch-info"], script_args, "elasticsearch-info"
    if 'rsync' in service_name:
        return ["rsync-list-modules"], script_args, "rsync-modules"
    if 'ajp' in service_name:
        return ["ajp-methods", "ajp-headers"], script_args, "ajp-info"
    if 'mysql' in service_name:
        return ["mysql-info", "mysql-empty-password"], script_args, "mysql-info"
    if 'postgresql' in service_name or 'pgsql' in service_name:
        return ["pgsql-info"], script_args, "pgsql-info"
    if 'ms-sql-s' in service_name or 'ms-sql' in service_name:
        if smb_creds and smb_creds.get('username'):
            auth_args = f"mssql.username={smb_creds['username']},mssql.password={smb_creds['password']}"
            if smb_creds.get('domain'):
                auth_args += f",mssql.domain={smb_creds['domain']}"
            script_args.append(auth_args)
        return ["ms-sql-info", "ms-sql-ntlm-info"], script_args, "mssql-info"
    if 'mongodb' in service_name:
        return ["mongodb-info", "mongodb-databases"], script_args, "mongodb-info"
    if 'redis' in service_name:
        return ["redis-info"], script_args, "redis-info"
    if 'nfs' in service_name:
        return ["nfs-showmount", "nfs-ls", "nfs-statfs"], script_args, "nfs-enum"
    if 'vnc' in service_name:
        return ["vnc-info", "vnc-title"], script_args, "vnc-info"
    if 'telnet' in service_name:
        return ["telnet-encryption", "banner"], script_args, "telnet-info"
    return [], [], None


def run_host_targeted_nse(ip_to_scan, services_list, output_dir_path, sanitized_scan_title_as_prefix, smb_creds):
    """Run all matched Phase 5 NSE scripts for a single host in ONE Nmap invocation."""
    global log
    ports = []
    scripts = []
    script_args = []
    for svc in services_list:
        svc_scripts, svc_args, _ = select_nse_scripts(svc.get('service', ''), smb_creds)
        if svc_scripts:
            ports.append(str(svc['port']))
            for sc in svc_scripts:
                if sc not in scripts:
                    scripts.append(sc)
            for sa in svc_args:
                if sa not in script_args:
                    script_args.append(sa)

    if not scripts or not ports:
        return ip_to_scan, "skipped_no_script", "No targeted scripts matched host services"

    unique_ports = sorted(set(ports), key=int)
    ip_sanitized = ip_to_scan.replace(':', '_').replace('.', '-')
    file_basename = f"{sanitized_scan_title_as_prefix}_phase5_NSE_HOST_{ip_sanitized}"
    output_prefix = output_dir_path / file_basename

    if output_prefix.with_suffix(".xml").exists():
        return ip_to_scan, "skipped_exists", "Output exists"

    nmap_base = [
        "nmap", "-Pn", "-n",
        "-p", ",".join(unique_ports),
        "--script", ",".join(scripts),
        "--script-timeout", "2m",
        "--host-timeout", "8m",
    ]
    if script_args:
        nmap_base.extend(["--script-args", ",".join(script_args)])
    nmap_base.append(ip_to_scan)
    nmap_base.extend(["-oA", str(output_prefix)])

    full_cmd = ["nmap", "-6"] + nmap_base[1:] if ':' in ip_to_scan else nmap_base
    try:
        run_command(
            full_cmd,
            cwd=str(output_dir_path),
            check=True,
            description=f"Phase 5 (batched): {len(scripts)} scripts on {ip_to_scan} ({len(unique_ports)} ports)",
            capture_output=True,
        )
        return ip_to_scan, "success", f"Ran {len(scripts)} scripts across {len(unique_ports)} port(s)"
    except Exception as e:
        return ip_to_scan, "failed", str(e)


def run_targeted_nse(target_info, output_dir_path, sanitized_scan_title_as_prefix, smb_creds):
    global log
    ip_to_scan = target_info['ip']
    port_to_scan = target_info['port']
    service_name = target_info['service']

    scripts, script_args, script_name_for_file = select_nse_scripts(service_name, smb_creds)
    if not scripts:
        return ip_to_scan, port_to_scan, "skipped_no_script", f"No script for service '{service_name}'"

    script_cmd = ["--script", ",".join(scripts)]
    if script_args:
        script_cmd.extend(["--script-args", ",".join(script_args)])

    ip_sanitized = ip_to_scan.replace(':', '_').replace('.', '-')
    file_basename = f"{sanitized_scan_title_as_prefix}_phase5_NSE_{script_name_for_file}_HOST_{ip_sanitized}_Port{port_to_scan}"
    output_prefix = output_dir_path / file_basename
    
    if output_prefix.with_suffix(".xml").exists():
        return ip_to_scan, port_to_scan, "skipped_exists", "Output exists"

    nmap_base = ["nmap", "-Pn", "-n", "-p", str(port_to_scan), "--script-timeout", "2m", "--host-timeout", "5m"]
    nmap_base.extend(script_cmd)
    nmap_base.append(ip_to_scan)
    nmap_base.extend(["-oA", str(output_prefix)])
    
    full_cmd = ["nmap", "-6"] + nmap_base[1:] if ':' in ip_to_scan else nmap_base

    try:
        run_command(full_cmd, cwd=str(output_dir_path), check=True, description=f"Phase 5: {script_name_for_file} on {ip_to_scan}:{port_to_scan}", capture_output=True)
        return ip_to_scan, port_to_scan, "success", f"Ran {script_name_for_file}"
    except Exception as e:
        return ip_to_scan, port_to_scan, "failed", str(e)


def is_web_service(service_name, port):
    """Return (is_web, scheme) for a Phase 4 detected service.
    Avoids pointing web tools at non-HTTP TLS ports (e.g. ssl/imap, ssl/ldap, ssl/smtp)."""
    svc = (service_name or "").lower().strip()
    try:
        port_int = int(port)
    except Exception:
        port_int = 0

    non_http_ssl = (
        "imap", "pop3", "smtp", "ldap", "ms-wbt", "rdp", "postgres", "mysql",
        "mssql", "ms-sql", "ftp", "vnc", "ssh", "sip", "xmpp", "irc", "redis",
        "mongodb", "syslog", "mqtt", "amqp", "smb", "netbios",
    )
    if any(tok in svc for tok in non_http_ssl):
        return False, None

    is_http = any(tok in svc for tok in ("http", "www", "soap", "webdav", "caldav"))
    is_https_port = port_int in (443, 8443, 4443, 9443)
    if not is_http and not (svc in ("ssl/unknown", "ssl") and is_https_port):
        return False, None

    scheme = "https" if ("https" in svc or "ssl/" in svc or svc == "ssl" or is_https_port) else "http"
    return True, scheme


def extract_web_targets(services_list):
    """Extract deduplicated web target dicts ({ip, port, scheme, url}) from Phase 4 services."""
    seen = set()
    targets = []
    for svc in services_list or []:
        ip = svc.get("ip")
        port = svc.get("port")
        if not ip or not port:
            continue
        ok, scheme = is_web_service(svc.get("service", ""), port)
        if not ok:
            continue
        port_int = int(port)
        key = (ip, port_int)
        if key in seen:
            continue
        seen.add(key)
        host_part = f"[{ip}]" if ":" in ip else ip
        if (scheme == "http" and port_int == 80) or (scheme == "https" and port_int == 443):
            url = f"{scheme}://{host_part}"
        else:
            url = f"{scheme}://{host_part}:{port_int}"
        targets.append({"ip": ip, "port": port_int, "scheme": scheme, "url": url})
    return sorted(targets, key=lambda t: (t["ip"], t["port"]))


def extract_non_web_targets(services_list):
    """Extract deduplicated non-HTTP/headless TCP targets grouped per IP for Phase 6d (fingerprintx).
    Returns list of dicts: `{"ip": ip, "ports": [22, 445, ...], "targets": ["ip:22", ...]}`."""
    by_ip = {}
    for svc in services_list or []:
        ip = svc.get("ip")
        port = svc.get("port")
        if not ip or not port:
            continue
        ok_web, _ = is_web_service(svc.get("service", ""), port)
        if ok_web:
            continue
        port_int = int(port)
        by_ip.setdefault(ip, set()).add(port_int)
    result = []
    for ip in sorted(by_ip):
        ports = sorted(by_ip[ip])
        host_part = f"[{ip}]" if ":" in ip else ip
        result.append({
            "ip": ip,
            "ports": ports,
            "targets": [f"{host_part}:{p}" for p in ports],
        })
    return result


def _sudo_user_home():
    """Return the invoking SUDO_USER's home Path when running under sudo, else None."""
    sudo_user = os.environ.get("SUDO_USER")
    if not sudo_user or sudo_user == "root":
        return None
    try:
        import pwd
        return Path(pwd.getpwnam(sudo_user).pw_dir)
    except Exception:
        candidate = Path("/home") / sudo_user
        return candidate if candidate.is_dir() else None


def find_phase6_binary(tool_name):
    """Resolve a Phase 6 tool binary even when sudo's secure_path strips Go/user bin dirs."""
    found = shutil.which(tool_name)
    if found:
        return found

    search_dirs = [
        Path("/usr/local/bin"),
        Path("/usr/bin"),
        Path("/root/go/bin"),
        Path("/root/.pdtm/go/bin"),
        Path("/root/.local/bin"),
        Path.home() / "go" / "bin",
        Path.home() / ".pdtm" / "go" / "bin",
        Path.home() / ".local" / "bin",
    ]
    sudo_home = _sudo_user_home()
    if sudo_home:
        search_dirs = [
            sudo_home / "go" / "bin",
            sudo_home / ".pdtm" / "go" / "bin",
            sudo_home / ".local" / "bin",
            sudo_home / "bin",
        ] + search_dirs

    seen = set()
    for d in search_dirs:
        key = str(d)
        if key in seen:
            continue
        seen.add(key)
        cand = d / tool_name
        try:
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        except OSError:
            continue
    return None


def run_fingerprintx(
    host_target,
    output_dir_path,
    sanitized_scan_title_as_prefix,
    timeout_ms=2000,
    force_overwrite=False,
    bin_path=None,
):
    """Run Praetorian `fingerprintx` (JSONL) against all non-web open ports on one host."""
    ip = host_target["ip"]
    targets = host_target.get("targets") or []
    if not targets:
        return ip, "empty", "No non-web ports"
    ip_sanitized = ip.replace(":", "_").replace(".", "-")
    out_file = output_dir_path / f"{sanitized_scan_title_as_prefix}_phase6_fingerprintx_HOST_{ip_sanitized}.jsonl"
    list_file = output_dir_path / f".{sanitized_scan_title_as_prefix}_fpx_{ip_sanitized}.targets"

    if not force_overwrite and out_file.exists() and out_file.stat().st_size > 0:
        return ip, "skipped_exists", "Output exists"
    if force_overwrite and out_file.exists():
        out_file.unlink()

    list_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
    exe = bin_path or find_phase6_binary("fingerprintx") or "fingerprintx"
    cmd = [
        exe,
        "-l", str(list_file),
        "--json",
        "-w", str(max(200, int(timeout_ms))),
        "-o", str(out_file),
    ]
    try:
        run_command(cmd, cwd=str(output_dir_path), check=False, description=f"Phase 6d (fingerprintx): {ip}", capture_output=True)
        if out_file.exists() and out_file.stat().st_size > 0:
            return ip, "success", out_file.name
        return ip, "empty", "No JSONL services fingerprinted"
    except Exception as exc:
        return ip, "failed", str(exc)
    finally:
        list_file.unlink(missing_ok=True)


def run_whatweb(web_target, output_dir_path, sanitized_scan_title_as_prefix, force_overwrite=False, bin_path=None):
    """Run WhatWeb (aggression 1, gentle single-request fingerprinting) against one web target."""
    ip = web_target["ip"]
    port = web_target["port"]
    url = web_target["url"]
    ip_sanitized = ip.replace(":", "_").replace(".", "-")
    out_file = output_dir_path / f"{sanitized_scan_title_as_prefix}_phase6_whatweb_HOST_{ip_sanitized}_Port{port}.json"

    if not force_overwrite and out_file.exists() and out_file.stat().st_size > 0:
        return url, "skipped_exists", "Output exists"
    if force_overwrite and out_file.exists():
        out_file.unlink()

    exe = bin_path or find_phase6_binary("whatweb") or "whatweb"
    cmd = [
        exe,
        "--aggression", "1",
        "--open-timeout", "10",
        "--read-timeout", "15",
        "--no-errors",
        f"--log-json={out_file}",
        url,
    ]
    try:
        run_command(cmd, cwd=str(output_dir_path), check=False, description=f"Phase 6a (WhatWeb): {url}", capture_output=True)
        if out_file.exists() and out_file.stat().st_size > 0:
            return url, "success", out_file.name
        return url, "empty", "No JSON output written"
    except Exception as exc:
        return url, "failed", str(exc)


def run_nikto(web_target, output_dir_path, sanitized_scan_title_as_prefix, maxtime="3m", force_overwrite=False, tuning="123b", bin_path=None):
    """Run Nikto web configuration checks against one web target with bounded maxtime & tuning.
    Default tuning '123b' covers Interesting Files (1), Misconfiguration (2), Info Disclosure (3),
    and Software Identification (b) — skipping noisy DoS/brute checks. Pass tuning='all' for everything."""
    ip = web_target["ip"]
    port = web_target["port"]
    url = web_target["url"]
    ip_sanitized = ip.replace(":", "_").replace(".", "-")
    out_file = output_dir_path / f"{sanitized_scan_title_as_prefix}_phase6_nikto_HOST_{ip_sanitized}_Port{port}.json"

    if not force_overwrite and out_file.exists() and out_file.stat().st_size > 0:
        return url, "skipped_exists", "Output exists"
    if force_overwrite and out_file.exists():
        out_file.unlink()

    exe = bin_path or find_phase6_binary("nikto") or "nikto"
    cmd = [
        exe,
        "-h", url,
        "-Format", "json",
        "-output", str(out_file),
        "-maxtime", str(maxtime),
        "-timeout", "5",
        "-nointeractive",
    ]
    if tuning and str(tuning).lower() != "all":
        cmd.extend(["-Tuning", str(tuning)])
    try:
        run_command(cmd, cwd=str(output_dir_path), check=False, description=f"Phase 6b (Nikto): {url}", capture_output=True)
        if out_file.exists() and out_file.stat().st_size > 0:
            return url, "success", out_file.name
        return url, "empty", "No JSON output written"
    except Exception as exc:
        return url, "failed", str(exc)


def _nuclei_legacy_tls_env():
    """Build subprocess env enabling legacy RSA KEX / SHA-1 cert compatibility for Go's crypto/tls
    so Nuclei can negotiate with older iLO/iDRAC/Cisco/Hikvision TLS 1.0-1.2 appliances."""
    env = os.environ.copy()
    compat_flags = ("tlsrsakex=1", "x509sha1=1", "tlsunsafeekm=1")
    existing = [tok.strip() for tok in env.get("GODEBUG", "").split(",") if tok.strip()]
    for flag in compat_flags:
        if flag not in existing:
            existing.append(flag)
    env["GODEBUG"] = ",".join(existing)
    return env


def run_nuclei(
    web_target,
    output_dir_path,
    sanitized_scan_title_as_prefix,
    tags="tech,panel,misconfig,exposure,iot",
    severity="info,low,medium,high,critical",
    rate_limit=15,
    concurrency=8,
    max_host_error=60,
    timeout=10,
    force_overwrite=False,
    bin_path=None,
    gentle_retry=True,
):
    """Run Nuclei (non-destructive tech/panel/misconfig/exposure/iot templates, no OOB interactsh)
    against one web target, outputting JSONL for UnifiedSecurityImporter.py.

    Uses embedded-friendly concurrency (`-c 8 -rl 15 -mhe 60`) plus legacy Go TLS compatibility
    (`GODEBUG=tlsrsakex=1,x509sha1=1,tlsunsafeekm=1`). If Pass 1 returns 0 findings (e.g. a fragile
    single-threaded camera/printer/IoT httpd tripping `-mhe`), automatically retries once in gentle
    mode (`-c 2 -rl 5 -mhe 120 -timeout 15 -retries 2`)."""
    ip = web_target["ip"]
    port = web_target["port"]
    url = web_target["url"]
    scheme = (web_target.get("scheme") or ("https" if str(url).startswith("https://") else "http")).lower()
    ip_sanitized = ip.replace(":", "_").replace(".", "-")
    out_file = output_dir_path / f"{sanitized_scan_title_as_prefix}_phase6_nuclei_HOST_{ip_sanitized}_Port{port}.jsonl"

    if not force_overwrite and out_file.exists() and out_file.stat().st_size > 0:
        return url, "skipped_exists", "Output exists"
    if force_overwrite and out_file.exists():
        out_file.unlink()

    exe = bin_path or find_phase6_binary("nuclei") or "nuclei"
    sudo_templates_dir = None
    # Under sudo, root often has no /root/nuclei-templates while SUDO_USER already ran `nuclei -ut`.
    if is_root() and not (Path.home() / "nuclei-templates").is_dir():
        sudo_home = _sudo_user_home()
        if sudo_home and (sudo_home / "nuclei-templates").is_dir():
            sudo_templates_dir = str(sudo_home / "nuclei-templates")

    def _build_cmd(rl_val, conc_val, mhe_val, to_val, retries_val):
        c = [
            exe,
            "-u", url,
            "-etags", "dos,fuzz,intrusive,brute-force",
            "-rl", str(max(1, int(rl_val))),
            "-c", str(max(1, int(conc_val))),
            "-mhe", str(max(10, int(mhe_val))),
            "-timeout", str(max(1, int(to_val))),
            "-retries", str(max(0, int(retries_val))),
            "-jsonl",
            "-o", str(out_file),
            "-silent",
            "-no-color",
            "-no-interactsh",
        ]
        if sudo_templates_dir:
            c.extend(["-t", sudo_templates_dir])
        if tags and str(tags).lower() != "all":
            c.extend(["-tags", str(tags)])
        if severity and str(severity).lower() != "all":
            c.extend(["-severity", str(severity)])
        return c

    nu_env = _nuclei_legacy_tls_env()
    try:
        t0 = time.monotonic()
        cmd = _build_cmd(rate_limit, concurrency, max_host_error, timeout, 1)
        run_command(cmd, cwd=str(output_dir_path), check=False, description=f"Phase 6c (Nuclei): {url}", capture_output=True, env=nu_env)
        elapsed_p1 = time.monotonic() - t0
        if out_file.exists() and out_file.stat().st_size > 0:
            return url, "success", out_file.name

        # Auto-rescue fragile embedded HTTP servers (Hikvision App-webs/, printers, IoT, older BMCs)
        # that drop bursts and trip -mhe fast. Skip retry on long HTTPS SSLv3-only stalls (>=45s).
        should_retry = (
            gentle_retry
            and (int(concurrency) > 2 or int(rate_limit) > 5)
            and not (scheme == "https" and elapsed_p1 >= 45.0)
        )
        if should_retry:
            if out_file.exists():
                out_file.unlink(missing_ok=True)
            gentle_cmd = _build_cmd(min(5, int(rate_limit)), min(2, int(concurrency)), max(120, int(max_host_error)), max(15, int(timeout)), 2)
            run_command(gentle_cmd, cwd=str(output_dir_path), check=False, description=f"Phase 6c (Nuclei gentle retry): {url}", capture_output=True, env=nu_env)
            if out_file.exists() and out_file.stat().st_size > 0:
                return url, "success", out_file.name

        return url, "empty", "No JSONL findings written"
    except Exception as exc:
        return url, "failed", str(exc)


# =============================================================================
# Phase 6 Non-Blocking tmux Breakout (PortCartographer-inspired)
# =============================================================================
def tmux_available():
    """Return True if the tmux binary is on PATH."""
    try:
        subprocess.run(["tmux", "-V"], capture_output=True, check=True)
        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        return False


def tmux_cmd(*args):
    """Build a tmux argv pinned to $TMUX's socket when already running inside tmux.
    Avoids silently spawning a second unreachable tmux server."""
    tmux_env = os.environ.get("TMUX")
    if tmux_env:
        sock = tmux_env.split(",", 1)[0]
        return ["tmux", "-S", sock, *args]
    return ["tmux", *args]


def phase6_tmux_session_name(sanitized_scan_title):
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(sanitized_scan_title or "scan"))[:36]
    return f"p6_{safe}"


def _tmux_session_exists(session):
    res = subprocess.run(tmux_cmd("has-session", "-t", session), capture_output=True, check=False)
    return res.returncode == 0


def _pane_is_idle(pane_pid):
    """Return True if the tmux pane's shell has no active child process."""
    try:
        children = subprocess.run(
            ["pgrep", "-P", str(pane_pid)], capture_output=True, text=True, check=False
        )
        return children.stdout.strip() == ""
    except Exception:
        return False


def wait_for_tmux_session(session, poll_interval=5, timeout=14400):
    """Wait until every window in `session` has finished its foreground worker (or session exits)."""
    deadline = time.time() + timeout
    interactive_shells = {"sh", "bash", "zsh", "fish", "dash", "ksh"}
    while time.time() < deadline:
        if not _tmux_session_exists(session):
            return True
        windows = subprocess.run(
            tmux_cmd("list-windows", "-t", session, "-F", "#{window_index}"),
            capture_output=True, text=True, check=False,
        )
        all_done = True
        for line in windows.stdout.splitlines():
            widx = line.strip().split()[0] if line.strip() else ""
            if not widx:
                continue
            ppid_res = subprocess.run(
                tmux_cmd("list-panes", "-t", f"{session}:{widx}", "-F", "#{pane_dead} #{pane_pid} #{pane_current_command}"),
                capture_output=True, text=True, check=False,
            )
            for pline in ppid_res.stdout.splitlines():
                parts = pline.strip().split()
                if not parts:
                    continue
                pane_dead = parts[0] == "1"
                if pane_dead:
                    continue
                pid_s = parts[1] if len(parts) > 1 else ""
                cmd_name = parts[2] if len(parts) > 2 else ""
                if cmd_name not in interactive_shells:
                    # Direct worker command is still running (pane_dead == 0)
                    all_done = False
                    break
                if pid_s.isdigit() and not _pane_is_idle(int(pid_s)):
                    all_done = False
                    break
            if not all_done:
                break
        if all_done:
            return True
        time.sleep(poll_interval)
    return False


def print_tmux_hints(session, include_kill=False):
    """Print copy-paste tmux attach command and navigation shortcuts (prefix is Ctrl-b)."""
    sudo_prefix = "sudo " if is_root() else ""
    print_blue(
        f"    Attach with : {sudo_prefix}tmux attach -t {session}\n"
        "      Ctrl-b w  : window list (pick a Phase 6 tool: nuclei / whatweb / fingerprintx / nikto)\n"
        "      Ctrl-b n  : next window\n"
        "      Ctrl-b p  : previous window\n"
        "      Ctrl-b d  : detach (leave the session running in the background)\n"
        "      Ctrl-b [  : scroll / copy mode (arrows or PgUp/PgDn, q to exit)"
    )
    if include_kill:
        print_blue(f"    Kill session: {sudo_prefix}tmux kill-session -t {session}")


def enqueue_phase6_tmux(web_targets, main_output_dir_path, sanitized_scan_title, cli_args, non_web_targets=None):
    """
    Queue Phase 6 web & non-web targets into `<output_dir>/.phase6_queue/` and ensure a detached
    campaign tmux session (`p6_<title>`) with one bounded-concurrency worker window per
    enabled tool (`nuclei`, `whatweb`, `fingerprintx`, `nikto`) is running.

    Returns the tmux session name on success, or None if tmux is unavailable (caller
    falls back gracefully to inline Phase 6).
    """
    if not tmux_available():
        if not getattr(cli_args, "_warned_missing_tmux", False):
            print_yellow("    [!] tmux not found on PATH; falling back to inline Phase 6.")
            setattr(cli_args, "_warned_missing_tmux", True)
        return None

    want_nuclei = bool(getattr(cli_args, "web_enum", False) or getattr(cli_args, "nuclei", False))
    want_whatweb = bool(getattr(cli_args, "web_enum", False) or getattr(cli_args, "whatweb", False))
    want_fpx = bool(getattr(cli_args, "fingerprintx", False))
    want_nikto = bool(getattr(cli_args, "nikto", False))

    active_tools = []
    tool_bins = {}
    for flag, tool_name, warn_attr in (
        (want_nuclei, "nuclei", "_warned_missing_nuclei"),
        (want_whatweb, "whatweb", "_warned_missing_whatweb"),
        (want_fpx, "fingerprintx", "_warned_missing_fingerprintx"),
        (want_nikto, "nikto", "_warned_missing_nikto"),
    ):
        if not flag:
            continue
        resolved_bin = find_phase6_binary(tool_name)
        if not resolved_bin:
            if not getattr(cli_args, warn_attr, False):
                print_yellow(f"    [!] {tool_name} not found on PATH; skipping Phase 6 ({tool_name}).")
                setattr(cli_args, warn_attr, True)
            continue
        active_tools.append(tool_name)
        tool_bins[tool_name] = resolved_bin

    if not active_tools:
        return "none"

    queue_dir = Path(main_output_dir_path).resolve() / ".phase6_queue"
    queue_dir.mkdir(parents=True, exist_ok=True)
    done_sentinel = queue_dir / "DONE"
    if done_sentinel.exists() and not getattr(cli_args, "_tmux_session_started", False):
        done_sentinel.unlink(missing_ok=True)

    # Persist worker configuration atomically (including pinned binary paths + caller PATH)
    cfg = {
        "scan_title": sanitized_scan_title,
        "output_dir": str(Path(main_output_dir_path).resolve()),
        "force_overwrite": bool(getattr(cli_args, "force_overwrite", False)),
        "parallel_scans": int(getattr(cli_args, "parallel_scans", 20)),
        "nikto_maxtime": str(getattr(cli_args, "nikto_maxtime", "3m")),
        "nikto_tuning": str(getattr(cli_args, "nikto_tuning", "123b")),
        "nikto_workers": int(getattr(cli_args, "nikto_workers", 4)),
        "nuclei_tags": str(getattr(cli_args, "nuclei_tags", "tech,panel,misconfig,exposure,iot")),
        "nuclei_severity": str(getattr(cli_args, "nuclei_severity", "info,low,medium,high,critical")),
        "nuclei_rate_limit": int(getattr(cli_args, "nuclei_rate_limit", 15)),
        "nuclei_concurrency": int(getattr(cli_args, "nuclei_concurrency", 8)),
        "nuclei_workers": int(getattr(cli_args, "nuclei_workers", 4)),
        "fingerprintx_timeout": int(getattr(cli_args, "fingerprintx_timeout", 2000)),
        "tool_bins": tool_bins,
        "env_path": os.environ.get("PATH", ""),
    }
    cfg_tmp = queue_dir / "config.json.tmp"
    cfg_tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    cfg_tmp.replace(queue_dir / "config.json")

    # Atomically drop this subnet/batch's web & non-web targets into the queue
    seq = int(getattr(cli_args, "_phase6_batch_seq", 0)) + 1
    setattr(cli_args, "_phase6_batch_seq", seq)
    if web_targets:
        batch_file = queue_dir / f"batch_{int(time.time())}_{seq:04d}.json"
        batch_tmp = queue_dir / f".batch_{seq:04d}.tmp"
        batch_tmp.write_text(json.dumps(web_targets, indent=2), encoding="utf-8")
        batch_tmp.replace(batch_file)
    if non_web_targets:
        fpx_file = queue_dir / f"fpx_batch_{int(time.time())}_{seq:04d}.json"
        fpx_tmp = queue_dir / f".fpx_batch_{seq:04d}.tmp"
        fpx_tmp.write_text(json.dumps(non_web_targets, indent=2), encoding="utf-8")
        fpx_tmp.replace(fpx_file)

    session = phase6_tmux_session_name(sanitized_scan_title)
    already_started = bool(getattr(cli_args, "_tmux_session_started", False)) and _tmux_session_exists(session)
    if not already_started:
        # Kill any stale leftover session from a prior aborted run of the exact same title
        subprocess.run(tmux_cmd("kill-session", "-t", session), capture_output=True, check=False)
        vibescan_path = Path(__file__).resolve()
        py_exe = sys.executable or "python3"

        try:
            for idx, tool_name in enumerate(active_tools):
                # Launch worker directly as the tmux pane command (no interactive zsh/send-keys race!)
                worker_cmd = (
                    f"{shlex.quote(py_exe)} -u {shlex.quote(str(vibescan_path))} "
                    f"--phase6-worker {shlex.quote(tool_name)} "
                    f"--phase6-queue-dir {shlex.quote(str(queue_dir))}"
                )
                if idx == 0:
                    subprocess.run(
                        tmux_cmd("new-session", "-d", "-s", session, "-n", tool_name, worker_cmd),
                        check=True,
                    )
                    # Keep panes readable after completion or error so `tmux attach` always shows status
                    subprocess.run(
                        tmux_cmd("set-option", "-t", session, "remain-on-exit", "on"),
                        capture_output=True, check=False,
                    )
                else:
                    subprocess.run(
                        tmux_cmd("new-window", "-t", f"{session}:", "-n", tool_name, worker_cmd),
                        check=True,
                    )
        except Exception as exc:
            print_yellow(f"    [!] Failed to launch Phase 6 tmux session '{session}' ({exc}); falling back to inline Phase 6.")
            return None

        if not _tmux_session_exists(session):
            print_yellow(f"    [!] Phase 6 tmux session '{session}' exited immediately after launch; falling back to inline Phase 6.")
            return None

        setattr(cli_args, "_tmux_session_started", True)
        print_green(f"    [+] Launched Phase 6 ({', '.join(active_tools)}) in detached tmux session '{session}'")
        print_blue(f"    Worker logs : {queue_dir}/worker_<tool>.log")
        print_tmux_hints(session)

    print_green(
        f"    [+] Queued {len(web_targets or [])} web URL(s), {len(non_web_targets or [])} headless host(s) "
        f"to tmux session '{session}' — continuing asset discovery immediately."
    )
    return session


def finalize_phase6_tmux(main_output_dir_path, sanitized_scan_title, wait=False):
    """Signal Phase 6 tmux workers that no more subnets will be queued (writes DONE sentinel).
    If `wait=True`, blocks until all tmux worker windows finish draining."""
    queue_dir = Path(main_output_dir_path).resolve() / ".phase6_queue"
    if not queue_dir.is_dir():
        return
    (queue_dir / "DONE").write_text(f"done {int(time.time())}\n", encoding="utf-8")
    session = phase6_tmux_session_name(sanitized_scan_title)
    if not tmux_available() or not _tmux_session_exists(session):
        return
    if wait:
        print_blue(f"[*] Waiting for Phase 6 tmux session '{session}' to finish draining queued URLs...")
        print_tmux_hints(session)
        wait_for_tmux_session(session)
        print_green(f"[+] Phase 6 tmux session '{session}' finished all queued web checks.")
    else:
        print_yellow(f"[*] Phase 6 tmux session '{session}' is draining remaining web URLs in the background.")
        print_tmux_hints(session, include_kill=True)


def run_phase6_queue_worker(tool_name, queue_dir):
    """Bounded-concurrency Phase 6 worker executed inside a detached tmux window."""
    global log
    qdir = Path(queue_dir).resolve()
    worker_log_path = qdir / f"worker_{tool_name}.log"
    handlers = [logging.StreamHandler(sys.stdout)]
    try:
        qdir.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(worker_log_path, mode="a", encoding="utf-8"))
    except OSError:
        pass
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
        handlers=handlers,
        force=True,
    )
    log = logging.getLogger(f"Phase6-{tool_name}")

    def _emit(msg, printer=print):
        printer(msg, flush=True) if printer is print else printer(msg)
        try:
            with open(worker_log_path, "a", encoding="utf-8") as lf:
                lf.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}\n")
        except OSError:
            pass

    try:
        cfg_path = qdir / "config.json"
        # Wait briefly for config.json if worker started concurrently
        for _ in range(30):
            if cfg_path.is_file():
                break
            time.sleep(0.2)
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        out_dir = Path(cfg["output_dir"]).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        scan_title = cfg["scan_title"]
        force_overwrite = bool(cfg.get("force_overwrite", False))

        # Restore caller PATH so tmux's server environment never loses Go/local binaries
        caller_path = cfg.get("env_path") or ""
        if caller_path:
            cur_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{caller_path}:{cur_path}" if cur_path else caller_path

        tool_bins = cfg.get("tool_bins") or {}
        resolved_bin = tool_bins.get(tool_name) or find_phase6_binary(tool_name)

        if tool_name == "whatweb":
            max_workers = max(1, min(int(cfg.get("parallel_scans", 20)), 8))
        elif tool_name == "nikto":
            max_workers = max(1, int(cfg.get("nikto_workers", 4)))
        elif tool_name == "fingerprintx":
            max_workers = max(1, min(int(cfg.get("parallel_scans", 20)), 8))
        else:
            max_workers = max(1, int(cfg.get("nuclei_workers", 4)))

        _emit(f"=== Phase 6 tmux worker: {tool_name} (bin={resolved_bin or tool_name}, workers={max_workers}, out={out_dir}) ===", print_blue)
        _emit("    tmux shortcuts: Ctrl-b w (windows) | Ctrl-b n/p (next/prev) | Ctrl-b d (detach) | Ctrl-b [ (scroll, q exit)", print_blue)
        seen_targets = set()
        counts = {"success": 0, "skipped_exists": 0, "empty": 0, "failed": 0}
        in_flight = {}
        done_sentinel = qdir / "DONE"
        batch_glob = "fpx_batch_*.json" if tool_name == "fingerprintx" else "batch_*.json"

        def _run_one(wt):
            if tool_name == "whatweb":
                return run_whatweb(wt, out_dir, scan_title, force_overwrite=force_overwrite, bin_path=resolved_bin)
            if tool_name == "fingerprintx":
                return run_fingerprintx(
                    wt, out_dir, scan_title,
                    timeout_ms=int(cfg.get("fingerprintx_timeout", 2000)),
                    force_overwrite=force_overwrite,
                    bin_path=resolved_bin,
                )
            if tool_name == "nikto":
                return run_nikto(
                    wt, out_dir, scan_title,
                    maxtime=cfg.get("nikto_maxtime", "3m"),
                    force_overwrite=force_overwrite,
                    tuning=cfg.get("nikto_tuning", "123b"),
                    bin_path=resolved_bin,
                )
            return run_nuclei(
                wt, out_dir, scan_title,
                tags=cfg.get("nuclei_tags", "tech,panel,misconfig,exposure,iot"),
                severity=cfg.get("nuclei_severity", "info,low,medium,high,critical"),
                rate_limit=int(cfg.get("nuclei_rate_limit", 15)),
                concurrency=int(cfg.get("nuclei_concurrency", 8)),
                force_overwrite=force_overwrite,
                bin_path=resolved_bin,
            )

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            while True:
                # 1. Discover any new batch files dropped by main campaign
                for bfile in sorted(qdir.glob(batch_glob)):
                    try:
                        batch_targets = json.loads(bfile.read_text(encoding="utf-8"))
                    except Exception:
                        continue
                    for wt in batch_targets or []:
                        if tool_name == "fingerprintx":
                            key = (wt.get("ip"), tuple(wt.get("ports") or []))
                            label = f"{wt.get('ip')} ({len(wt.get('ports') or [])} ports)"
                        else:
                            key = (wt.get("ip"), int(wt.get("port") or 0))
                            label = wt.get("url", f"{key[0]}:{key[1]}")
                        if key in seen_targets:
                            continue
                        seen_targets.add(key)
                        fut = executor.submit(_run_one, wt)
                        in_flight[fut] = label

                # 2. Collect completed futures
                completed = [f for f in list(in_flight) if f.done()]
                for fut in completed:
                    url = in_flight.pop(fut)
                    try:
                        _, status, detail = fut.result()
                        counts[status] = counts.get(status, 0) + 1
                        tag = {"success": "[OK]", "skipped_exists": "[SKIP]", "empty": "[EMPTY]"}.get(status, "[FAIL]")
                        _emit(f"  {tag} {tool_name} {url} ({detail})")
                    except Exception as exc:
                        counts["failed"] += 1
                        _emit(f"  [FAIL] {tool_name} {url} ({exc})")

                # 3. Exit cleanly once campaign signaled DONE and queue is completely drained
                if done_sentinel.exists() and not in_flight:
                    # Final sweep check in case a batch file arrived just before DONE
                    pending_new = False
                    for bfile in sorted(qdir.glob(batch_glob)):
                        try:
                            for wt in json.loads(bfile.read_text(encoding="utf-8")) or []:
                                k = (wt.get("ip"), tuple(wt.get("ports") or [])) if tool_name == "fingerprintx" else (wt.get("ip"), int(wt.get("port") or 0))
                                if k not in seen_targets:
                                    pending_new = True
                                    break
                        except Exception:
                            continue
                    if not pending_new:
                        break

                time.sleep(1.0)

        _emit(
            f"=== Phase 6 {tool_name} worker complete: "
            + ", ".join(f"{k}={v}" for k, v in counts.items() if v > 0 or k == "success")
            + " ===",
            print_green,
        )
    except Exception:
        log.exception(f"Phase 6 worker '{tool_name}' crashed")
        raise


def replay_phase6_queue(results_or_queue_dir, cli_args):
    """Replay an existing `<results_dir>/.phase6_queue` without re-running Nmap Phases 1-5."""
    target = Path(results_or_queue_dir).resolve()
    qdir = target if target.name == ".phase6_queue" else target / ".phase6_queue"
    cfg_path = qdir / "config.json"
    if not cfg_path.is_file():
        print_red(f"[!] No .phase6_queue/config.json found under {target}")
        return False

    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    out_dir = qdir.parent.resolve()
    cfg["output_dir"] = str(out_dir)
    if getattr(cli_args, "force_overwrite", False):
        cfg["force_overwrite"] = True

    want_nuclei = bool(getattr(cli_args, "web_enum", True) or getattr(cli_args, "nuclei", False))
    want_whatweb = bool(getattr(cli_args, "web_enum", True) or getattr(cli_args, "whatweb", False))
    want_fpx = bool(getattr(cli_args, "fingerprintx", True))
    want_nikto = bool(getattr(cli_args, "nikto", False))

    web_batches = sorted(qdir.glob("batch_*.json"))
    fpx_batches = sorted(qdir.glob("fpx_batch_*.json"))
    web_count = sum(len(json.loads(f.read_text(encoding="utf-8")) or []) for f in web_batches)
    fpx_count = sum(len(json.loads(f.read_text(encoding="utf-8")) or []) for f in fpx_batches)

    active_tools = []
    tool_bins = {}
    for flag, tool_name, has_work in (
        (want_nuclei, "nuclei", web_count > 0),
        (want_whatweb, "whatweb", web_count > 0),
        (want_fpx, "fingerprintx", fpx_count > 0),
        (want_nikto, "nikto", web_count > 0),
    ):
        if not flag or not has_work:
            continue
        resolved = find_phase6_binary(tool_name)
        if not resolved:
            print_yellow(f"    [!] {tool_name} not found on PATH; skipping.")
            continue
        active_tools.append(tool_name)
        tool_bins[tool_name] = resolved

    if not active_tools:
        print_yellow("[!] No runnable Phase 6 tools or queued targets found.")
        return False

    cfg["tool_bins"] = tool_bins
    cfg["env_path"] = os.environ.get("PATH", "")
    cfg_tmp = qdir / "config.json.tmp"
    cfg_tmp.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    cfg_tmp.replace(cfg_path)
    (qdir / "DONE").write_text(f"done {int(time.time())}\n", encoding="utf-8")

    print_blue(
        f"[*] Replaying Phase 6 queue ({web_count} web URL(s), {fpx_count} headless host(s)) "
        f"-> {out_dir} using: {', '.join(active_tools)}"
    )

    if getattr(cli_args, "phase6_tmux", True) and tmux_available():
        sanitized_title = re.sub(r"[^\w\-.]", "_", str(cfg.get("scan_title") or "replay"))
        session = phase6_tmux_session_name(sanitized_title)
        subprocess.run(tmux_cmd("kill-session", "-t", session), capture_output=True, check=False)
        vibescan_path = Path(__file__).resolve()
        py_exe = sys.executable or "python3"
        for idx, tool_name in enumerate(active_tools):
            worker_cmd = (
                f"{shlex.quote(py_exe)} -u {shlex.quote(str(vibescan_path))} "
                f"--phase6-worker {shlex.quote(tool_name)} "
                f"--phase6-queue-dir {shlex.quote(str(qdir))}"
            )
            if idx == 0:
                subprocess.run(tmux_cmd("new-session", "-d", "-s", session, "-n", tool_name, worker_cmd), check=True)
                subprocess.run(tmux_cmd("set-option", "-t", session, "remain-on-exit", "on"), capture_output=True, check=False)
            else:
                subprocess.run(tmux_cmd("new-window", "-t", f"{session}:", "-n", tool_name, worker_cmd), check=True)
        print_green(f"[+] Launched Phase 6 replay in tmux session '{session}'")
        print_blue(f"    Worker logs : {qdir}/worker_<tool>.log")
        print_tmux_hints(session, include_kill=True)
        if getattr(cli_args, "phase6_tmux_wait", False):
            wait_for_tmux_session(session)
            print_green(f"[+] Phase 6 replay session '{session}' finished.")
        return True

    # Inline sequential replay (--no-phase6-tmux or no tmux)
    for tool_name in active_tools:
        run_phase6_queue_worker(tool_name, str(qdir))
    return True


def run_phases_4_to_6(all_hosts_ports_dict, ips_for_p4, cli_args, main_output_dir_path, sanitized_scan_title, smb_creds, source_name="Phase 3"):
    """Execute Phase 4 (DeepScan), Phase 5 (Batched NSE), and Phase 6 (WhatWeb/Nikto/Nuclei) over a set of live IPs."""
    summary = {
        "phase4_summary": {'success': 0, 'skipped_exists': 0, 'skipped_no_ports': 0, 'warning_down': 0, 'failed': 0},
        "phase5_summary": {'success': 0, 'skipped_exists': 0, 'skipped_no_script': 0, 'failed': 0},
        "phase6_whatweb_summary": {'success': 0, 'skipped_exists': 0, 'empty': 0, 'failed': 0},
        "phase6_nikto_summary": {'success': 0, 'skipped_exists': 0, 'empty': 0, 'failed': 0},
        "phase6_nuclei_summary": {'success': 0, 'skipped_exists': 0, 'empty': 0, 'failed': 0},
    }

    # --- Phase 4: Deep Service Scan ---
    phase4_xml_files = []
    if ips_for_p4:
        print_blue(f"\n[+] Phase 4: Deep Service Scan on {len(ips_for_p4)} IPs ({source_name} results)")

        rtt = resolve_rtt_profile(
            getattr(cli_args, "latency_profile", "lan"),
            getattr(cli_args, "max_rtt_timeout", None),
        )
        with PhaseHeartbeat("Phase 4 Deep Service/OS Scan", len(ips_for_p4)) as hb, \
             ThreadPoolExecutor(max_workers=cli_args.parallel_scans) as executor:
            def _p4_task(target_ip):
                hb.mark_active(target_ip)
                return run_deep_scan(
                    target_ip, main_output_dir_path, sanitized_scan_title,
                    all_hosts_ports_dict.get(target_ip, []),
                    max_rtt_timeout=rtt["p4_max"],
                )

            futures = {executor.submit(_p4_task, ip): ip for ip in ips_for_p4}
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    res_ip, status, msg, xml_path = future.result()
                    summary["phase4_summary"][status] = summary["phase4_summary"].get(status, 0) + 1
                    if xml_path and (status == "success" or status == "skipped_exists"):
                        phase4_xml_files.append(xml_path)
                except Exception as e:
                    log.error(f"Phase 4 Future Err {ip}: {e}")
                    summary["phase4_summary"]['failed'] += 1
                finally:
                    hb.mark_done(ip)
            del futures
    else:
        print_yellow("    Skipping Phase 4: No IPs with open ports.")

    # Parse Phase 4 XMLs once — both Phase 5 (NSE) and Phase 6 (Web/Headless) depend ONLY on Phase 4!
    all_detected_services = []
    nse_by_host = defaultdict(list)
    for xml_f in phase4_xml_files:
        for svc in parse_xml_services(xml_f):
            all_detected_services.append(svc)
            nse_by_host[svc['ip']].append(svc)

    want_nuclei = bool(getattr(cli_args, "web_enum", False) or getattr(cli_args, "nuclei", False))
    want_whatweb = bool(getattr(cli_args, "web_enum", False) or getattr(cli_args, "whatweb", False))
    want_fpx = bool(getattr(cli_args, "fingerprintx", False))
    want_nikto = bool(getattr(cli_args, "nikto", False))
    want_phase6 = want_whatweb or want_nikto or want_nuclei or want_fpx
    phase6_dispatched_early = False

    # With --phase6-tmux, enqueue Phase 6 IMMEDIATELY after Phase 4 (before Phase 5 starts)
    # in reverse IP order so Phase 5 (ascending) and Phase 6 (descending) run in parallel from
    # opposite ends of the subnet without colliding on fragile embedded web UIs.
    if want_phase6 and getattr(cli_args, "phase6_tmux", True):
        early_web = list(reversed(extract_web_targets(all_detected_services))) if (want_whatweb or want_nikto or want_nuclei) else []
        early_non_web = list(reversed(extract_non_web_targets(all_detected_services))) if want_fpx else []
        if early_web or early_non_web:
            print_blue(
                f"\n[+] Phase 6 (early tmux breakout after Phase 4): Queuing {len(early_web)} web URL(s), "
                f"{len(early_non_web)} headless host(s) to run concurrently with Phase 5 NSE..."
            )
            session = enqueue_phase6_tmux(
                early_web, main_output_dir_path, sanitized_scan_title, cli_args,
                non_web_targets=early_non_web,
            )
            if session is not None:
                summary["phase6_tmux_session"] = session
                phase6_dispatched_early = True
        else:
            print_yellow("\n[+] Phase 6: No eligible web or headless services found.")
            phase6_dispatched_early = True

    # --- Phase 5: Targeted NSE Scans (batched per host, ascending IP order) ---
    print_blue("\n[+] Phase 5: Identifying Targeted NSE Candidates...")
    if nse_by_host:
        ordered_nse_hosts = sorted(nse_by_host.items(), key=lambda kv: kv[0])
        total_services = sum(len(v) for _, v in ordered_nse_hosts)
        print_green(f"    Found {total_services} service(s) across {len(ordered_nse_hosts)} host(s) for batched NSE.")
        print_blue(f"    Running Phase 5 Batched Host Scans ({cli_args.parallel_scans} threads)...")

        with PhaseHeartbeat("Phase 5 Targeted NSE", len(ordered_nse_hosts)) as hb, \
             ThreadPoolExecutor(max_workers=cli_args.parallel_scans) as executor:
            def _p5_task(target_ip, svcs):
                hb.mark_active(target_ip)
                return run_host_targeted_nse(
                    target_ip, svcs, main_output_dir_path, sanitized_scan_title, smb_creds
                )

            futures = {executor.submit(_p5_task, ip, svcs): ip for ip, svcs in ordered_nse_hosts}
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    res_ip, status, msg = future.result()
                    summary["phase5_summary"][status] = summary["phase5_summary"].get(status, 0) + 1
                    if status == "success":
                        log.info(f"P5 Success: {res_ip} -> {msg}")
                    elif status == "failed":
                        log.error(f"P5 Fail: {res_ip} - {msg}")
                except Exception as e:
                    log.error(f"Phase 5 Future Err {ip}: {e}")
                    summary["phase5_summary"]["failed"] += 1
                finally:
                    hb.mark_done(ip)
            del futures

        print_blue("    Phase 5 Summary:")
        for k, v in summary["phase5_summary"].items():
            if v > 0:
                print(f"      {k}: {v}")
    else:
        print_yellow("    Skipping Phase 5: No services identified from Phase 4.")

    # --- Phase 6 (inline fallback / non-tmux mode): runs sequentially after Phase 5 ---
    if want_phase6 and not phase6_dispatched_early:
        web_targets = extract_web_targets(all_detected_services) if (want_whatweb or want_nikto or want_nuclei) else []
        non_web_targets = extract_non_web_targets(all_detected_services) if want_fpx else []
        if not web_targets and not non_web_targets:
            print_yellow("\n[+] Phase 6: No eligible web or headless services found.")
        else:
            print_blue(f"\n[+] Phase 6: Found {len(web_targets)} web service(s), {len(non_web_targets)} headless host(s).")

        if web_targets:

            if want_whatweb:
                ww_bin = find_phase6_binary("whatweb")
                if not ww_bin:
                    if not getattr(cli_args, "_warned_missing_whatweb", False):
                        print_yellow("    [!] WhatWeb not found on PATH; gracefully skipping Phase 6a (other enabled Phase 6 tools will still run).")
                        setattr(cli_args, "_warned_missing_whatweb", True)
                else:
                    ww_workers = min(cli_args.parallel_scans, len(web_targets))
                    print_blue(f"    Phase 6a (WhatWeb): fingerprinting {len(web_targets)} URL(s) ({ww_workers} threads)...")
                    with PhaseHeartbeat("Phase 6a WhatWeb Fingerprint", len(web_targets)) as hb, \
                         ThreadPoolExecutor(max_workers=ww_workers) as executor:
                        def _ww_task(wt):
                            hb.mark_active(wt["url"])
                            return run_whatweb(wt, main_output_dir_path, sanitized_scan_title, cli_args.force_overwrite, bin_path=ww_bin)

                        futs = {executor.submit(_ww_task, wt): wt["url"] for wt in web_targets}
                        for fut in as_completed(futs):
                            url = futs[fut]
                            try:
                                _, status, _ = fut.result()
                                summary["phase6_whatweb_summary"][status] = summary["phase6_whatweb_summary"].get(status, 0) + 1
                            except Exception as e:
                                log.error(f"Phase 6a WhatWeb err ({url}): {e}")
                                summary["phase6_whatweb_summary"]["failed"] += 1
                            finally:
                                hb.mark_done(url)
                    print_blue("    Phase 6a (WhatWeb) Summary: " + ", ".join(
                        f"{k}={v}" for k, v in summary["phase6_whatweb_summary"].items() if v > 0
                    ))

            if want_nikto:
                nk_bin = find_phase6_binary("nikto")
                if not nk_bin:
                    if not getattr(cli_args, "_warned_missing_nikto", False):
                        print_yellow("    [!] Nikto not found on PATH; gracefully skipping Phase 6b.")
                        setattr(cli_args, "_warned_missing_nikto", True)
                else:
                    nikto_maxtime = getattr(cli_args, "nikto_maxtime", "3m")
                    nikto_tuning = getattr(cli_args, "nikto_tuning", "123b")
                    nikto_workers = min(max(1, int(getattr(cli_args, "nikto_workers", 4))), len(web_targets))
                    print_blue(f"    Phase 6b (Nikto): scanning {len(web_targets)} URL(s) ({nikto_workers} threads, maxtime={nikto_maxtime}, tuning={nikto_tuning})...")
                    with PhaseHeartbeat("Phase 6b Nikto Web Scan", len(web_targets)) as hb, \
                         ThreadPoolExecutor(max_workers=nikto_workers) as executor:
                        def _nk_task(wt):
                            hb.mark_active(wt["url"])
                            return run_nikto(
                                wt, main_output_dir_path, sanitized_scan_title,
                                maxtime=nikto_maxtime,
                                force_overwrite=cli_args.force_overwrite,
                                tuning=nikto_tuning,
                                bin_path=nk_bin,
                            )

                        futs = {executor.submit(_nk_task, wt): wt["url"] for wt in web_targets}
                        for fut in as_completed(futs):
                            url = futs[fut]
                            try:
                                _, status, _ = fut.result()
                                summary["phase6_nikto_summary"][status] = summary["phase6_nikto_summary"].get(status, 0) + 1
                            except Exception as e:
                                log.error(f"Phase 6b Nikto err ({url}): {e}")
                                summary["phase6_nikto_summary"]["failed"] += 1
                            finally:
                                hb.mark_done(url)
                    print_blue("    Phase 6b (Nikto) Summary: " + ", ".join(
                        f"{k}={v}" for k, v in summary["phase6_nikto_summary"].items() if v > 0
                    ))

            if want_nuclei:
                nu_bin = find_phase6_binary("nuclei")
                if not nu_bin:
                    if not getattr(cli_args, "_warned_missing_nuclei", False):
                        print_yellow("    [!] Nuclei not found on PATH; gracefully skipping Phase 6c.")
                        setattr(cli_args, "_warned_missing_nuclei", True)
                else:
                    nuclei_tags = getattr(cli_args, "nuclei_tags", "tech,panel,misconfig,exposure,iot")
                    nuclei_sev = getattr(cli_args, "nuclei_severity", "info,low,medium,high,critical")
                    nuclei_rl = int(getattr(cli_args, "nuclei_rate_limit", 15))
                    nuclei_conc = int(getattr(cli_args, "nuclei_concurrency", 8))
                    nuclei_workers = min(max(1, int(getattr(cli_args, "nuclei_workers", 4))), len(web_targets))
                    print_blue(
                        f"    Phase 6c (Nuclei): scanning {len(web_targets)} URL(s) "
                        f"({nuclei_workers} threads, tags={nuclei_tags}, rl={nuclei_rl}/s, c={nuclei_conc})..."
                    )
                    with PhaseHeartbeat("Phase 6c Nuclei Web Scan", len(web_targets)) as hb, \
                         ThreadPoolExecutor(max_workers=nuclei_workers) as executor:
                        def _nu_task(wt):
                            hb.mark_active(wt["url"])
                            return run_nuclei(
                                wt, main_output_dir_path, sanitized_scan_title,
                                tags=nuclei_tags,
                                severity=nuclei_sev,
                                rate_limit=nuclei_rl,
                                concurrency=nuclei_conc,
                                force_overwrite=cli_args.force_overwrite,
                                bin_path=nu_bin,
                            )

                        futs = {executor.submit(_nu_task, wt): wt["url"] for wt in web_targets}
                        for fut in as_completed(futs):
                            url = futs[fut]
                            try:
                                _, status, _ = fut.result()
                                summary["phase6_nuclei_summary"][status] = summary["phase6_nuclei_summary"].get(status, 0) + 1
                            except Exception as e:
                                log.error(f"Phase 6c Nuclei err ({url}): {e}")
                                summary["phase6_nuclei_summary"]["failed"] += 1
                            finally:
                                hb.mark_done(url)
                    print_blue("    Phase 6c (Nuclei) Summary: " + ", ".join(
                        f"{k}={v}" for k, v in summary["phase6_nuclei_summary"].items() if v > 0
                    ))

        if want_fpx and non_web_targets:
            fpx_bin = find_phase6_binary("fingerprintx")
            if not fpx_bin:
                if not getattr(cli_args, "_warned_missing_fingerprintx", False):
                    print_yellow("    [!] fingerprintx not found on PATH; gracefully skipping Phase 6d.")
                    setattr(cli_args, "_warned_missing_fingerprintx", True)
            else:
                fpx_timeout = int(getattr(cli_args, "fingerprintx_timeout", 2000))
                fpx_workers = min(max(1, min(cli_args.parallel_scans, 8)), len(non_web_targets))
                fpx_summary = {"success": 0, "skipped_exists": 0, "empty": 0, "failed": 0}
                print_blue(f"    Phase 6d (fingerprintx): fingerprinting non-web services on {len(non_web_targets)} host(s) ({fpx_workers} threads, timeout={fpx_timeout}ms)...")
                with PhaseHeartbeat("Phase 6d Fingerprintx Non-Web", len(non_web_targets)) as hb, \
                     ThreadPoolExecutor(max_workers=fpx_workers) as executor:
                    def _fpx_task(ht):
                        hb.mark_active(ht["ip"])
                        return run_fingerprintx(
                            ht, main_output_dir_path, sanitized_scan_title,
                            timeout_ms=fpx_timeout,
                            force_overwrite=cli_args.force_overwrite,
                            bin_path=fpx_bin,
                        )

                    futs = {executor.submit(_fpx_task, ht): ht["ip"] for ht in non_web_targets}
                    for fut in as_completed(futs):
                        hip = futs[fut]
                        try:
                            _, status, _ = fut.result()
                            fpx_summary[status] = fpx_summary.get(status, 0) + 1
                        except Exception as e:
                            log.error(f"Phase 6d fingerprintx err ({hip}): {e}")
                            fpx_summary["failed"] += 1
                        finally:
                            hb.mark_done(hip)
                summary["phase6_fingerprintx_summary"] = fpx_summary
                print_blue("    Phase 6d (fingerprintx) Summary: " + ", ".join(
                    f"{k}={v}" for k, v in fpx_summary.items() if v > 0
                ))

    return summary


def process_single_target(target_subnet_or_ip, cli_args, main_output_dir_path, current_log_instance, smb_creds, pre_discovered_hosts=None, defer_deep_phases=False):
    global log
    log = current_log_instance 
    main_output_dir_path = Path(main_output_dir_path).resolve()
    main_output_dir_path.mkdir(parents=True, exist_ok=True)

    sanitized_target_name = re.sub(r'[^\w\-.]', '_', target_subnet_or_ip) 
    sanitized_scan_title = re.sub(r'[^\w\-.]', '_', cli_args.scan_title)
    scan_type_flag = "-sS" if is_root() else "-sT"
    scan_rate = getattr(cli_args, "scan_rate", 2000)
    port_scanner_pref = getattr(cli_args, "port_scanner", "auto")
    fast_skip_p1 = getattr(cli_args, "fast_skip_p1", False)
    firewall_friendly = bool(getattr(cli_args, "firewall_friendly", False))
    max_rate = getattr(cli_args, "max_rate", None)
    max_hostgroup = getattr(cli_args, "max_hostgroup", None)
    rtt = resolve_rtt_profile(
        getattr(cli_args, "latency_profile", "lan"),
        getattr(cli_args, "max_rtt_timeout", None),
    )
    if firewall_friendly:
        # In firewall-friendly mode, default Phase 3 to adaptive Nmap (never Masscan port DoS);
        # let Nmap run at full adaptive -T4 speed unless --max-rate / --max-hostgroup is set.
        if port_scanner_pref in ("masscan", "auto"):
            port_scanner_pref = "nmap"

    pacing_flags = []
    if max_rate:
        pacing_flags.extend(["--max-rate", str(int(max_rate))])
    if max_hostgroup:
        pacing_flags.extend(["--max-hostgroup", str(int(max_hostgroup))])
    
    print_blue(f"\n--- Starting Analysis of {target_subnet_or_ip} ---")
    if firewall_friendly:
        cap_note = (
            f", max-hostgroup={max_hostgroup or 'adaptive'}, max-rate={max_rate or 'adaptive'}"
            if (max_rate or max_hostgroup) else ", Phase 3 = Nmap adaptive speed"
        )
        print_purple(f"[*] Firewall-friendly mode: host-discovery-first + RST-storm filter{cap_note}")
    log.info(f"Target Start: {target_subnet_or_ip}")

    results_agg = {
        "phase3_target_ips": [], "open_ports_found": set(), "phase4_target_ips": [],
        "phase4_summary": {'success': 0, 'skipped_exists': 0, 'skipped_no_ports': 0, 'warning_down': 0, 'failed': 0},
        "phase5_summary": {'success': 0, 'skipped_exists': 0, 'skipped_no_script': 0, 'failed': 0},
        "phase6_whatweb_summary": {'success': 0, 'skipped_exists': 0, 'empty': 0, 'failed': 0},
        "phase6_nikto_summary": {'success': 0, 'skipped_exists': 0, 'empty': 0, 'failed': 0},
    }

    # --- Phase 1 & Phase 2: Host Discovery ---
    phase1_basename = f"{sanitized_scan_title}_{sanitized_target_name}_phase1_Top{cli_args.top_ports}Ports"
    phase1_xml = main_output_dir_path / f"{phase1_basename}.xml"
    phase1_gnmap = main_output_dir_path / f"{phase1_basename}.gnmap"
    phase1_gnmap_path = None
    phase1_filtered_ips = set()
    phase2_live_ips = set()

    if firewall_friendly:
        # Firewall-friendly path: run lightweight multi-probe host discovery FIRST (~14 probes/IP
        # instead of 1,000 -Pn SYNs per dead IP) to cut stateful firewall table usage by ~75x.
        # Note: deliberately omit -PA (TCP ACK ping), which triggers spoofed RSTs from stateful
        # firewalls / Reject rules on dead IPs.
        p2_basename = f"{sanitized_scan_title}_{sanitized_target_name}_phase2_PingSweep"
        p2_xml = main_output_dir_path / f"{p2_basename}.xml"
        p2_gnmap = main_output_dir_path / f"{p2_basename}.gnmap"
        rst_storm = False
        p2_stats = {"strong": 0, "reset": 0, "other": 0}

        if not cli_args.force_overwrite and p2_xml.exists():
            print_purple(f"[*] Host Discovery Skipped: {p2_xml.name} exists.")
            phase2_live_ips, rst_storm, p2_stats = parse_xml_live_hosts_smart(str(p2_xml), target_subnet_or_ip)
            if not phase2_live_ips and not rst_storm and p2_gnmap.exists():
                phase2_live_ips = parse_gnmap_live_hosts(str(p2_gnmap))
        else:
            fw_probes = ["-PS22,53,80,135,139,389,443,445,3389,5000,8080,8443,9100"]
            if is_root():
                fw_probes = ["-PE", "-PP"] + fw_probes
            p2_cmd = (
                ["nmap", "-sn", "-T4", "-n", "--max-retries", "2", "--stats-every", "5s"]
                + fw_probes
                + (["--max-rate", str(int(max_rate))] if max_rate else [])
                + [target_subnet_or_ip, "-oA", str(main_output_dir_path / p2_basename)]
            )
            try:
                run_command_live(p2_cmd, label=f"Phase 1 Host Disco -sn ({target_subnet_or_ip})", cwd=str(main_output_dir_path))
                if p2_xml.exists():
                    phase2_live_ips, rst_storm, p2_stats = parse_xml_live_hosts_smart(str(p2_xml), target_subnet_or_ip)
                elif p2_gnmap.exists():
                    phase2_live_ips = parse_gnmap_live_hosts(str(p2_gnmap))
            except Exception as e:
                print_red(f"[!] Host discovery failed for {target_subnet_or_ip}: {e}")
                log.error(f"Host discovery failed: {e}")

        if rst_storm:
            print_yellow(
                f"[!] Firewall Reject / Proxy-RST storm detected on {target_subnet_or_ip} "
                f"({p2_stats['reset']} RST-only ghosts discarded; {p2_stats['strong']} genuine replies kept)."
            )
            print_blue(f"    Verifying real open ports (--open --top-ports 100) to ignore spoofed RSTs...")
            verify_basename = f"{sanitized_scan_title}_{sanitized_target_name}_phase1_RSTVerify"
            verify_gnmap = main_output_dir_path / f"{verify_basename}.gnmap"
            if not cli_args.force_overwrite and verify_gnmap.exists():
                phase1_gnmap_path = str(verify_gnmap)
                phase1_filtered_ips.update(parse_gnmap_filter_no_open(str(verify_gnmap), cli_args.ignore_port))
            else:
                v_cmd = (
                    [
                        "nmap", scan_type_flag, "-Pn", "-n", "-T4", "--open",
                        "--max-retries", "1", "--initial-rtt-timeout", rtt["p3_init"], "--max-rtt-timeout", rtt["p3_max"],
                        "--stats-every", "5s",
                    ]
                    + (["--defeat-rst-ratelimit"] if scan_type_flag == "-sS" else [])
                    + (["--max-rate", str(int(max_rate))] if max_rate else [])
                    + [target_subnet_or_ip, "--top-ports", "100", "-oA", str(main_output_dir_path / verify_basename)]
                )
                try:
                    run_command_live(v_cmd, label=f"Phase 1 RST-Verify ({target_subnet_or_ip})", cwd=str(main_output_dir_path))
                    if verify_gnmap.exists():
                        phase1_gnmap_path = str(verify_gnmap)
                        phase1_filtered_ips.update(parse_gnmap_filter_no_open(str(verify_gnmap), cli_args.ignore_port))
                except Exception as e:
                    log.error(f"RST-storm verification failed: {e}")

        if pre_discovered_hosts:
            phase1_filtered_ips.update(pre_discovered_hosts)
        print_green(f"    Host discovery: {len(phase2_live_ips)} up (+ {len(phase1_filtered_ips)} open-port/Masscan).")

        # If Phase 3 is skipped, still run Phase 1 top-ports ONLY against the confirmed-live IPs
        live_union = sorted(phase1_filtered_ips.union(phase2_live_ips))
        if cli_args.phase3.lower() == "skip" and live_union:
            if not cli_args.force_overwrite and phase1_xml.exists():
                phase1_gnmap_path = str(phase1_gnmap) if phase1_gnmap.exists() else None
            else:
                p1_targets = main_output_dir_path / f"{phase1_basename}_targets.tmp"
                p1_targets.write_text("\n".join(live_union) + "\n", encoding="utf-8")
                p1_cmd = (
                    ["nmap", scan_type_flag, "-T4", "--max-retries", "2", "--max-rtt-timeout", rtt["p1_max"],
                     "--host-timeout", "5m", "--stats-every", "5s", "-n", "-Pn"]
                    + pacing_flags
                    + ["-iL", str(p1_targets), "--top-ports", str(cli_args.top_ports),
                       "-oA", str(main_output_dir_path / phase1_basename)]
                )
                try:
                    run_command_live(p1_cmd, label=f"Phase 1 Host Disco live-only ({len(live_union)} IPs)", cwd=str(main_output_dir_path))
                    if phase1_gnmap.exists():
                        phase1_gnmap_path = str(phase1_gnmap)
                except Exception as e:
                    print_red(f"[!] Phase 1 failed for {target_subnet_or_ip}: {e}")
                    log.error(f"Phase 1 failed: {e}")
                finally:
                    if p1_targets.exists():
                        p1_targets.unlink()
    else:
        if fast_skip_p1 and pre_discovered_hosts:
            phase1_filtered_ips = set(pre_discovered_hosts)
            print_purple(f"[*] Phase 1 Fast-Skip (--fast-skip-p1): using {len(phase1_filtered_ips)} pre-discovered host(s).")
        elif not cli_args.force_overwrite and phase1_xml.exists():
            print_purple(f"[*] Phase 1 Skipped: {phase1_xml.name} exists.")
            phase1_gnmap_path = str(phase1_gnmap) if phase1_gnmap.exists() else None
            phase1_filtered_ips = parse_gnmap_filter_no_open(phase1_gnmap_path, cli_args.ignore_port)
            if pre_discovered_hosts:
                phase1_filtered_ips.update(pre_discovered_hosts)
            print_green(f"    Phase 1: {len(phase1_filtered_ips)} hosts active (filtered).")
        else:
            # Adaptive -T4 with --max-retries 2 so Nmap backs off cleanly on IoT/firewalls
            p1_cmd = (
                [
                    "nmap", scan_type_flag, "-T4", "--max-retries", "2",
                    "--max-rtt-timeout", rtt["p1_max"], "--host-timeout", "5m",
                    "--stats-every", "5s",
                    "-n", "-Pn",
                ]
                + pacing_flags
                + [
                    target_subnet_or_ip,
                    "--top-ports", str(cli_args.top_ports),
                    "-oA", str(main_output_dir_path / phase1_basename),
                ]
            )
            try:
                run_command_live(p1_cmd, label=f"Phase 1 Host Disco ({target_subnet_or_ip})", cwd=str(main_output_dir_path))
                if phase1_gnmap.exists(): phase1_gnmap_path = str(phase1_gnmap)
                else:
                    print_red(f"[!] Phase 1 output missing for {target_subnet_or_ip}")
                    log.error("Phase 1 output missing")
                    return None
            except Exception as e:
                print_red(f"[!] Phase 1 failed for {target_subnet_or_ip}: {e}")
                log.error(f"Phase 1 failed: {e}")
                return None
            phase1_filtered_ips = parse_gnmap_filter_no_open(phase1_gnmap_path, cli_args.ignore_port)
            if pre_discovered_hosts:
                phase1_filtered_ips.update(pre_discovered_hosts)
            print_green(f"    Phase 1: {len(phase1_filtered_ips)} hosts active (filtered).")

        # --- Phase 2: Ping Sweep (Optional) ---
        if not cli_args.skip_ping_sweep:
            p2_basename = f"{sanitized_scan_title}_{sanitized_target_name}_phase2_PingSweep"
            p2_xml = main_output_dir_path / f"{p2_basename}.xml"
            p2_gnmap = main_output_dir_path / f"{p2_basename}.gnmap"
            
            if not cli_args.force_overwrite and p2_xml.exists():
                print_purple(f"[*] Phase 2 Skipped: {p2_xml.name} exists.")
                phase2_live_ips, rst_storm, _ = parse_xml_live_hosts_smart(str(p2_xml), target_subnet_or_ip)
                if not phase2_live_ips and not rst_storm and p2_gnmap.exists():
                    phase2_live_ips = parse_gnmap_live_hosts(str(p2_gnmap))
            else:
                p2_cmd = (
                    ["nmap", "-sn", "-T4", "-n", "--stats-every", "5s"]
                    + (["--max-rate", str(int(max_rate))] if max_rate else [])
                    + [target_subnet_or_ip, "-oA", str(main_output_dir_path / p2_basename)]
                )
                try:
                    run_command_live(p2_cmd, label=f"Phase 2 Ping Sweep ({target_subnet_or_ip})", cwd=str(main_output_dir_path))
                    if p2_xml.exists():
                        phase2_live_ips, rst_storm, p2_stats = parse_xml_live_hosts_smart(str(p2_xml), target_subnet_or_ip)
                        if rst_storm:
                            print_yellow(
                                f"    [!] Firewall Reject/RST storm in Phase 2 on {target_subnet_or_ip}: "
                                f"discarded {p2_stats['reset']} RST-only ghosts."
                            )
                    elif p2_gnmap.exists():
                        phase2_live_ips = parse_gnmap_live_hosts(str(p2_gnmap))
                except Exception as e: log.error(f"Phase 2 failed: {e}")
            print_green(f"    Phase 2: {len(phase2_live_ips)} hosts up.")

    # --- Combine Targets for Phase 3 ---
    ips_for_phase3 = sorted(list(phase1_filtered_ips.union(phase2_live_ips)))
    results_agg["phase3_target_ips"].extend(ips_for_phase3)
    if not ips_for_phase3:
        print_red("[!] No live IPs found. Skipping subsequent phases.")
        return results_agg

    # --- Phase 3: Port Discovery ---
    phase3_gnmap_path = None
    fast_host_ports = None
    if cli_args.phase3.lower() != 'skip':
        p3_basename = f"{sanitized_scan_title}_{sanitized_target_name}_phase3_PortDisco"
        p3_xml = main_output_dir_path / f"{p3_basename}.xml"
        p3_gnmap = main_output_dir_path / f"{p3_basename}.gnmap"

        if not cli_args.force_overwrite and (p3_xml.exists() or p3_gnmap.exists()):
            print_purple(f"[*] Phase 3 Skipped: {p3_gnmap.name} exists.")
            if p3_gnmap.exists(): phase3_gnmap_path = str(p3_gnmap)
        else:
            p3_engine = resolve_port_scanner(port_scanner_pref, firewall_friendly=firewall_friendly)
            if p3_engine in ("masscan", "rustscan"):
                print_blue(f"    Phase 3 Port Disco ({p3_engine}): scanning {len(ips_for_phase3)} live IP(s)...")
                fast_host_ports = run_fast_port_scan(
                    ips_for_phase3, p3_engine, scan_rate, main_output_dir_path, p3_basename, cli_args.phase3
                )
                if fast_host_ports is not None and p3_gnmap.exists():
                    phase3_gnmap_path = str(p3_gnmap)

            if phase3_gnmap_path is None:
                p3_targets_file = main_output_dir_path / f"{p3_basename}_targets.tmp"
                with open(p3_targets_file, 'w') as f: f.write("\n".join(ips_for_phase3))
                
                p3_args = shlex.split(cli_args.phase3) if cli_args.phase3 != "-p-" else ["-p-"]
                # Accuracy-first Nmap Phase 3: adaptive -T4 + 2 retries + LAN-tuned RTTs;
                # --defeat-rst-ratelimit on -sS only affects closed vs filtered (zero missed open ports)
                rst_flags = ["--defeat-rst-ratelimit"] if scan_type_flag == "-sS" else []
                p3_cmd = (
                    [
                        "nmap", scan_type_flag, "-Pn", "-n", "-T4",
                        "--max-retries", "2",
                        "--initial-rtt-timeout", rtt["p3_init"],
                        "--max-rtt-timeout", rtt["p3_max"],
                        "--stats-every", "5s",
                    ]
                    + rst_flags
                    + pacing_flags
                    + ["-iL", str(p3_targets_file)]
                    + p3_args
                    + ["-oA", str(main_output_dir_path / p3_basename)]
                )
                
                try:
                    run_command_live(p3_cmd, label=f"Phase 3 Port Disco (nmap, {len(ips_for_phase3)} IPs)", cwd=str(main_output_dir_path))
                    if p3_gnmap.exists(): phase3_gnmap_path = str(p3_gnmap)
                except Exception as e: log.error(f"Phase 3 failed: {e}")
                finally: 
                    if p3_targets_file.exists(): p3_targets_file.unlink()

    # --- Phase 4 Prep ---
    source_gnmap_path = phase3_gnmap_path if phase3_gnmap_path else phase1_gnmap_path
    source_name = "Phase 3" if phase3_gnmap_path else "Phase 1"
    
    if not source_gnmap_path:
        print_red("[!] No GNMAP data available for Phase 4.")
        return results_agg

    results_agg["open_ports_found"].update(parse_gnmap_all_open_ports(source_gnmap_path))
    
    # Pre-parse GNMAP file into a dict to eliminate massive O(n^2) disk I/O on large subnets
    all_hosts_ports_dict = parse_gnmap_all_hosts_ports(source_gnmap_path)
    
    ips_for_p4 = [ip for ip in ips_for_phase3 if all_hosts_ports_dict.get(ip)]
    results_agg["phase4_target_ips"].extend(ips_for_p4)
    results_agg["hosts_ports_map"] = {ip: all_hosts_ports_dict[ip] for ip in ips_for_p4}

    if defer_deep_phases:
        return results_agg

    deep_summary = run_phases_4_to_6(
        all_hosts_ports_dict,
        ips_for_p4,
        cli_args,
        main_output_dir_path,
        sanitized_scan_title,
        smb_creds,
        source_name=source_name,
    )
    results_agg.update(deep_summary)
    return results_agg


def process_subnet_batch(subnet_batch, cli_args, main_output_dir_path, current_log_instance, smb_creds, discovered_hosts=None):
    """Process a bounded batch of N subnets: Phases 1-3 per subnet, then unified Phases 4-6 pool
    across the batch. Keeps results fresh (bounded window) while maximizing Phase 4-6 worker utilization."""
    global log
    log = current_log_instance
    discovered_hosts = discovered_hosts or {}
    main_output_dir_path = Path(main_output_dir_path).resolve()
    main_output_dir_path.mkdir(parents=True, exist_ok=True)
    sanitized_scan_title = re.sub(r'[^\w\-.]', '_', cli_args.scan_title)

    merged_hosts_ports = {}
    for net in subnet_batch:
        res = process_single_target(
            net,
            cli_args,
            main_output_dir_path,
            current_log_instance,
            smb_creds,
            pre_discovered_hosts=discovered_hosts.get(str(net)),
            defer_deep_phases=True,
        )
        if res and res.get("hosts_ports_map"):
            for ip, ports in res["hosts_ports_map"].items():
                existing = set(merged_hosts_ports.get(ip, []))
                existing.update(ports)
                merged_hosts_ports[ip] = sorted(existing)

    ips_for_p4 = sorted(merged_hosts_ports.keys())
    if ips_for_p4:
        print_blue(
            f"\n[*] Batch DeepScan/NSE/Web pool across {len(subnet_batch)} subnet(s): "
            f"{len(ips_for_p4)} live host(s) with open ports"
        )
        return run_phases_4_to_6(
            merged_hosts_ports,
            ips_for_p4,
            cli_args,
            main_output_dir_path,
            sanitized_scan_title,
            smb_creds,
            source_name=f"Batch ({len(subnet_batch)} subnets)",
        )
    return None

def main():
    global log 

    parser = argparse.ArgumentParser(formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("-s", "--scan-title", help="Unique name for this scan.")
    parser.add_argument("-L", "--host-list", help="File with target subnets/IPs.")
    parser.add_argument("-t", "--top-ports", type=int, default=1000, help="Top ports for Phase 1.")
    parser.add_argument("-i", "--ignore-port", type=int, default=None, help="Ignore host if only this port is open (P1).")
    parser.add_argument("--skip-ping-sweep", action="store_true", help="Skip Phase 2.")
    parser.add_argument("--phase3", default="-p-", help="Phase 3 port spec or 'skip'.")
    parser.add_argument("--port-scanner", choices=["auto", "rustscan", "nmap", "masscan"], default="auto",
                        help="Phase 3 port discovery engine (default auto: rustscan normally, nmap under --firewall-friendly; masscan is opt-in only).")
    parser.add_argument("--scan-rate", type=int, default=2000,
                        help="Packet rate ceiling (pps) for opt-in masscan Phase 3 (auto-capped per host).")
    parser.add_argument("--fast-skip-p1", action="store_true",
                        help="Skip Phase 1 top-ports discovery when pre-discovered hosts exist (faster, may miss odd-port hosts).")
    parser.add_argument("--firewall-friendly", action="store_true",
                        help="Protect stateful firewalls (OPNsense/pfSense/etc.): runs host-discovery-first + RST-storm filter and uses adaptive Nmap (not RustScan/Masscan) for Phase 3 port discovery.")
    parser.add_argument("--max-rate", type=int, default=None,
                        help="Hard packet-rate ceiling (pps) passed to Nmap --max-rate.")
    parser.add_argument("--max-hostgroup", type=int, default=None,
                        help="Max hosts scanned simultaneously per Nmap batch (--max-hostgroup).")
    parser.add_argument("--latency-profile", choices=["lan", "vpn", "wan"], default="lan",
                        help="Nmap RTT timeout profile: lan (default, 150-500ms), vpn (300-1000ms), or wan (500-2000ms).")
    parser.add_argument("--max-rtt-timeout", default=None,
                        help="Explicit override for Nmap --max-rtt-timeout across Phases 1/3/4 (e.g. 1200ms).")
    parser.add_argument("-j", "--parallel-scans", type=int, default=20, help="Parallel threads for P4/P5.")
    parser.add_argument("-o", "--output-dir", default=".", help="Base output directory.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging.")
    parser.add_argument("-f", "--force-overwrite", action="store_true", help="Force overwrite existing files.")
    
    parser.add_argument("--smb-user", help="Username for SMB/MSSQL NSE scripts.")
    parser.add_argument("--smb-pass", help="Password for SMB/MSSQL NSE scripts.")
    parser.add_argument("--smb-domain", help="Domain for SMB/MSSQL NSE scripts.")
    parser.add_argument("--web-enum", action=argparse.BooleanOptionalAction, default=True,
                        help="Phase 6: run Nuclei + WhatWeb (gracefully skips any missing binary) against discovered HTTP/HTTPS services (default: on; pass --no-web-enum to disable). Add --nikto separately if legacy Nikto is also desired.")
    parser.add_argument("--whatweb", action="store_true",
                        help="Phase 6a: run WhatWeb (aggression 1) against discovered HTTP/HTTPS services.")
    parser.add_argument("--nikto", action="store_true",
                        help="Phase 6b (opt-in legacy): run Nikto against discovered HTTP/HTTPS services (not included in --web-enum due to SPA false positives).")
    parser.add_argument("--nikto-maxtime", default="3m",
                        help="Max scan duration per target for Nikto (e.g. 2m, 5m).")
    parser.add_argument("--nikto-tuning", default="123b",
                        help="Nikto -Tuning categories (default: 123b = files/misconfig/info/software; 'all' for full).")
    parser.add_argument("--nikto-workers", type=int, default=4,
                        help="Max concurrent Nikto workers (kept conservative for routers/embedded devices).")
    parser.add_argument("--nuclei", action="store_true",
                        help="Phase 6c: run Nuclei (safe non-destructive tech/panel/misconfig/exposure templates) against discovered HTTP/HTTPS services.")
    parser.add_argument("--nuclei-tags", default="tech,panel,misconfig,exposure,iot",
                        help="Nuclei -tags filter (default: tech,panel,misconfig,exposure,iot; dos/fuzz/intrusive/brute-force always excluded).")
    parser.add_argument("--nuclei-severity", default="info,low,medium,high,critical",
                        help="Nuclei -severity filter (includes 'info' so tech/panel version detections are captured).")
    parser.add_argument("--nuclei-rate-limit", type=int, default=15,
                        help="Max requests/sec per Nuclei worker (default 15; gentle auto-retry at 5 req/s on empty embedded targets).")
    parser.add_argument("--nuclei-concurrency", type=int, default=8,
                        help="Concurrent templates per Nuclei worker (default 8; gentle auto-retry at 2 on empty embedded targets).")
    parser.add_argument("--nuclei-workers", type=int, default=4,
                        help="Max concurrent Nuclei workers (default 4).")
    parser.add_argument("--fingerprintx", action=argparse.BooleanOptionalAction, default=True,
                        help="Phase 6d: run Praetorian fingerprintx (--json) on non-web/headless open ports (default: on, gracefully skipped if not installed; pass --no-fingerprintx to disable).")
    parser.add_argument("--fingerprintx-timeout", type=int, default=2000,
                        help="Per-target probe timeout in milliseconds for fingerprintx (default 2000).")
    parser.add_argument("--phase6-tmux", action=argparse.BooleanOptionalAction, default=True,
                        help="Break Phase 6 (Nuclei/WhatWeb/fingerprintx/Nikto) out into a detached tmux session right after Phase 4 (default: on; pass --no-phase6-tmux to run inline).")
    parser.add_argument("--phase6-tmux-wait", action="store_true",
                        help="Wait at the end of the campaign until all queued Phase 6 tmux workers finish.")
    parser.add_argument("--phase6-worker", choices=["whatweb", "nikto", "nuclei", "fingerprintx"], default=None,
                        help=argparse.SUPPRESS)
    parser.add_argument("--phase6-queue-dir", default=None,
                        help=argparse.SUPPRESS)
    parser.add_argument("--replay-phase6", default=None, metavar="RESULTS_DIR",
                        help="Replay an existing <RESULTS_DIR>/.phase6_queue (Nuclei/WhatWeb/fingerprintx) without re-running Nmap Phases 1-5.")
    parser.add_argument("--subnet-batch", type=int, default=1,
                        help="Number of /24s pooled together for Phases 4-6 (default 1 = strict per-/24 freshness).")

    args = parser.parse_args()

    if args.phase6_worker and args.phase6_queue_dir:
        run_phase6_queue_worker(args.phase6_worker, args.phase6_queue_dir)
        return

    if args.replay_phase6:
        ok = replay_phase6_queue(args.replay_phase6, args)
        sys.exit(0 if ok else 1)

    if args.scan_title is None: args.scan_title = prompt_user("Scan Title", validation_func=is_not_empty)
    if args.host_list is None: args.host_list = prompt_user("Host List File", validation_func=is_valid_path)
    
    smb_creds = {
        'username': args.smb_user,
        'password': args.smb_pass,
        'domain': args.smb_domain
    }

    main_scan_output_dir = Path(args.output_dir).resolve() / args.scan_title
    try:
        main_scan_output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        print_red(f"Error creating dir {main_scan_output_dir}: {e}"); sys.exit(1)

    log_file_path = main_scan_output_dir / f"{args.scan_title}_main_scan.log"
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format='%(asctime)s - %(levelname)s - [%(funcName)s] - %(message)s',
        filename=log_file_path, filemode='a', force=True
    )
    log = logging.getLogger("Scanner")
    
    print_blue(f"--- Scan: {args.scan_title} ---")
    print_blue(f"--- Output: {main_scan_output_dir} ---")
    print_blue(f"--- Log: {log_file_path} ---")

    targets = []
    try:
        with open(args.host_list, "r", encoding='utf-8') as f:
            targets = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except Exception as e:
        log.critical(f"Cannot read host list: {e}"); sys.exit(1)

    # --- Main Loop with Aggressive Garbage Collection ---
    batch_size = max(1, int(args.subnet_batch))
    sanitized_title = re.sub(r'[^\w\-.]', '_', args.scan_title)
    try:
        if batch_size == 1:
            for i, target in enumerate(targets):
                process_single_target(target, args, main_scan_output_dir, log, smb_creds)
                gc.collect()
        else:
            for start_i in range(0, len(targets), batch_size):
                chunk = targets[start_i:start_i + batch_size]
                process_subnet_batch(chunk, args, main_scan_output_dir, log, smb_creds)
                gc.collect()
    finally:
        if getattr(args, "phase6_tmux", True):
            finalize_phase6_tmux(main_scan_output_dir, sanitized_title, wait=getattr(args, "phase6_tmux_wait", False)) 
        
    print_green("\n--- ALL TASKS COMPLETE ---")
    log.info("Campaign Complete")
    logging.shutdown()

if __name__ == "__main__":
    main()