#!/usr/bin/env python3
"""
organicScan.py — Organic network spread front-end for VibeScan.py

Goal: instead of blindly port-scanning an entire /8 (16.7M addresses, mostly empty),
*naturally* grow the target list outward from the current subnet:

    1. Discover the local context: our IP, gateway, DNS servers, internal domain(s).
    2. Enumerate via DNS (the cheap, high-yield path):
         - Rate-limited reverse-DNS (PTR) sweeps over candidate /24s.
       Every resolved hostname proves its subnet is live and hands us more subnets.
    3. Verify via gateway TCP state (the doc's "Closed Port" inference):
         - A fast socket probe of the .1/.2/.3/.254 edge of each /24.
         - An RST or SYN-ACK proves the subnet is *routed* even when ICMP/DNS are silent.
    4. Classify every /24 into Hot / Warm / Cold.
    5. Hand the Hot + Warm subnets to VibeScan's 5-phase pipeline; Cold goes to a side file
       for a later, low-priority exhaustive sweep.

Safety: a /8 PTR sweep can crash an internal DNS server (see the companion doc). This tool
rate-limits every DNS query through a single token-bucket and caps concurrency. It never
sprays DNS unthrottled.

Handoff to VibeScan is done by importing process_single_target (VibeScan.py is NOT modified).
"""

import argparse
import errno
import ipaddress
import logging
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_RST_ERRNOS = {errno.ECONNREFUSED, 61, 111, 10061}


def is_rfc1918(net):
    """Return True if IPv4 network lies completely within RFC1918 private space."""
    if not isinstance(net, ipaddress.IPv4Network):
        return False
    return any(net.subnet_of(priv) for priv in RFC1918_NETWORKS)

# --- VibeScan handoff (unmodified import) ---------------------------------------
try:
    from VibeScan import (
        finalize_phase6_tmux,
        process_single_target,
        process_subnet_batch,
        resolve_rtt_profile,
        run_command,
        run_command_live,
        PhaseHeartbeat,
        format_elapsed,
        is_root,
        print_blue,
        print_green,
        print_yellow,
        print_red,
    )
except Exception as exc:  # pragma: no cover - import guard
    print_red(f"Cannot import helpers from VibeScan.py: {exc}")
    print_yellow("Put organicScan.py in the same directory as VibeScan.py.")
    raise

log = None  # module-global logger, set by main()

# Optional dnspython for batched, rate-limited queries. Falls back to `dig`.
try:
    import dns.resolver
    import dns.query
    import dns.exception
    _HAVE_DNSPYTHON = True
except Exception:
    _HAVE_DNSPYTHON = False


# =============================================================================
# Rate limiter — a token bucket shared by every DNS query.
# =============================================================================
class RateLimiter:
    """Token-bucket: at most `rate` tokens/sec, bucket holds `burst` tokens."""

    def __init__(self, rate, burst=None):
        import time
        self.rate = float(rate)
        self.burst = float(burst or max(rate, 1))
        self._time = time.monotonic
        self._tokens = self.burst
        self._last = self._time()
        self._lock = threading.Lock()

    def acquire(self):
        import time
        with self._lock:
            now = self._time()
            # refill based on elapsed wall time (thread-safe single bucket)
            self._tokens = min(self.burst, self._tokens + (now - self._last) * self.rate)
            self._last = now
            if self._tokens < 1.0:
                sleep_for = (1.0 - self._tokens) / self.rate
            else:
                sleep_for = 0.0
            self._tokens -= 1.0
        if sleep_for > 0:
            time.sleep(sleep_for)


# =============================================================================
# DNS resolution — dnspython if present, else `dig`, all via the RateLimiter.
# =============================================================================
class DNSResolver:
    def __init__(self, servers, rate, timeout=5.0):
        self.servers = list(servers)
        self.timeout = timeout
        self.limiter = RateLimiter(rate)
        self.use_dnspython = _HAVE_DNSPYTHON and bool(servers)
        if self.use_dnspython:
            try:
                self._resolver = dns.resolver.Resolver()
                self._resolver.nameservers = servers
                self._resolver.timeout = timeout
                self._resolver.lifetime = timeout * 4
            except Exception:
                self.use_dnspython = False

    def reverse(self, ip):
        """Return PTR hostname for ip, or None. Rate-limited."""
        if not ip:
            return None
        self.limiter.acquire()
        try:
            if self.use_dnspython:
                # dns.resolver has no direct PTR helper; use the reverse name
                from dns.reversename import from_address
                answers = self._resolver.resolve(from_address(ip), "PTR")
                return str(answers[0]).rstrip(".")
            else:
                out = _run(["dig", "+short", "-p", "53", "@%s" % self.servers[0],
                            "-x", ip], self.timeout)
                lines = [l.strip() for l in out.splitlines() if l.strip()]
                return lines[0].rstrip(".") if lines else None
        except Exception:
            return None

    def forward(self, name):
        """Return first A record for name, or None. Rate-limited."""
        self.limiter.acquire()
        try:
            if self.use_dnspython:
                ans = self._resolver.resolve(name, "A")
                return str(ans[0])
            else:
                out = _run(["dig", "+short", "-p", "53", "@%s" % self.servers[0], name, "A"],
                           self.timeout)
                for l in out.splitlines():
                    l = l.strip()
                    if _is_ipv4(l):
                        return l
                return None
        except Exception:
            return None

    def reverse_zone_status(self, network):
        """Check if a /24 reverse zone (<c>.<b>.<a>.in-addr.arpa) exists.
        Returns 'empty' on NXDOMAIN (whole /24 subtree empty), 'active' on NOERROR/NODATA,
        or 'unknown' on error/fallback."""
        if not self.servers:
            return "unknown"
        if isinstance(network, str):
            network = ipaddress.IPv4Network(network, strict=False)
        octets = str(network.network_address).split(".")
        zone = f"{octets[2]}.{octets[1]}.{octets[0]}.in-addr.arpa"
        self.limiter.acquire()
        if self.use_dnspython:
            try:
                self._resolver.resolve(zone, "SOA")
                return "active"
            except dns.resolver.NXDOMAIN:
                return "empty"
            except dns.resolver.NoAnswer:
                # Empty non-terminal (e.g. delegated at /16): PTRs may still exist inside
                return "active"
            except Exception:
                return "unknown"
        out = _run(["dig", "+noall", "+comments", "@%s" % self.servers[0], zone, "SOA"], self.timeout)
        if "status: NXDOMAIN" in out:
            return "empty"
        if "status: NOERROR" in out:
            return "active"
        return "unknown"


def _run(cmd, timeout):
    """Run a small CLI helper (dig/host), return stdout or ''. Never raises."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout or ""
    except Exception:
        return ""


def _is_ipv4(s):
    try:
        ipaddress.IPv4Address(s)
        return True
    except Exception:
        return False


# =============================================================================
# Local context discovery (Linux + macOS)
# =============================================================================
def _discover_macos_context(info):
    """Populate local_ip, gateway, subnet, dns_servers on macOS."""
    # DNS servers via scutil --dns (macOS often leaves /etc/resolv.conf incomplete)
    if shutil.which("scutil"):
        out = _run(["scutil", "--dns"], timeout=5)
        for line in out.splitlines():
            m = re.search(r"nameserver\[\d+\]\s*:\s*(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                ip = m.group(1)
                if ip != "127.0.0.1" and _is_ipv4(ip) and ip not in info["dns_servers"]:
                    info["dns_servers"].append(ip)

    # Default route via `route -n get default`
    if shutil.which("route"):
        out = _run(["route", "-n", "get", "default"], timeout=5)
        gw = re.search(r"gateway:\s+(\d+\.\d+\.\d+\.\d+)", out)
        iface = re.search(r"interface:\s+(\S+)", out)
        if gw and not info["gateway"]:
            info["gateway"] = gw.group(1)
        if iface and shutil.which("ifconfig"):
            if_out = _run(["ifconfig", iface.group(1)], timeout=5)
            am = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]+)", if_out)
            if am:
                ip_str, hex_mask = am.group(1), am.group(2)
                info["local_ip"] = ip_str
                try:
                    mask_ip = str(ipaddress.IPv4Address(int(hex_mask, 16)))
                    info["subnet"] = ipaddress.IPv4Network(f"{ip_str}/{mask_ip}", strict=False)
                except Exception:
                    pass


def discover_local_context():
    """Return dict: local_ip, gateway, subnet (IPv4Network), dns_servers (list)."""
    info = {"local_ip": None, "gateway": None, "subnet": None, "dns_servers": []}

    # Read /etc/resolv.conf for configured DNS servers.
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if parts and parts[0] in ("nameserver", "server"):
                    ip = parts[1] if len(parts) > 1 else None
                    if ip and ip != "127.0.0.1" and _is_ipv4(ip) and ip not in info["dns_servers"]:
                        info["dns_servers"].append(ip)
    except Exception:
        pass

    # Linux: `ip route` gives the default route, gateway, interface, and local IP.
    if shutil.which("ip"):
        try:
            out = subprocess.run(["ip", "-o", "route", "show", "default"],
                                 capture_output=True, text=True, timeout=10).stdout
            m = re.search(r"dev\s+(\S+)", out)
            gw = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", out)
            src = re.search(r"src\s+(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                src_ip = src.group(1) if src else None
                if src_ip:
                    info["local_ip"] = src_ip
                for line in subprocess.run(["ip", "-o", "addr", "show", "dev", m.group(1)],
                                           capture_output=True, text=True, timeout=10).stdout.splitlines():
                    am = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
                    if am:
                        if not info["local_ip"]:
                            info["local_ip"] = am.group(1)
                        info["subnet"] = ipaddress.IPv4Network(
                            f"{am.group(1)}/{am.group(2)}", strict=False)
                        break
            if gw:
                info["gateway"] = gw.group(1)
        except Exception:
            pass
    elif platform.system() == "Darwin":
        _discover_macos_context(info)

    # Fallback: if we couldn't get a subnet, use the local IP's /24.
    if info["subnet"] is None and info["local_ip"]:
        info["subnet"] = ipaddress.IPv4Network(f"{info['local_ip']}/24", strict=False)
    return info


# =============================================================================
# DNS-server + domain discovery
# =============================================================================
def find_dns_servers(ctx):
    """Confirm which DNS servers actually answer on :53. Seeds from resolv.conf, gateway,
    and a quick port-53 probe of the local subnet edges."""
    candidates = set(ctx["dns_servers"])
    if ctx["gateway"]:
        candidates.add(ctx["gateway"])

    # Probe local-subnet edges for an open / DNS-responding port 53.
    if ctx.get("subnet") is not None:
        edges = _edge_ips(ctx["subnet"])
        open_ = _tcp_scan(edges, ports=[53], timeout=1.0)
        for ip in open_:
            candidates.add(ip)

    # A server that answers a SOA query for the local domain is real.
    local_dom = infer_domain(ctx, None)
    confirmed = set()
    for srv in candidates:
        probe = DNSResolver([srv], rate=1000)
        if (local_dom and _soa_ok(probe, local_dom)) or _soa_ok(probe, "local"):
            confirmed.add(srv)
    return sorted(confirmed) if confirmed else sorted(candidates)


def infer_domain(ctx, resolver):
    """Guess the internal domain from the gateway's PTR record or local hostname."""
    dom = None
    for ip in [ctx["gateway"], ctx["local_ip"]]:
        if not ip or resolver is None:
            continue
        h = resolver.reverse(ip)
        if h and ("." in h):
            dom = ".".join(h.split(".")[-2:])
            if dom and dom not in ("local", "lan", "home", "corp", "internal"):
                return dom
    # Fallback: hostname suffix.
    try:
        host = socket.gethostname()
        if "." in host:
            return ".".join(host.split(".")[-2:])
    except Exception:
        pass
    return dom


def _soa_ok(probe, domain):
    try:
        if probe.use_dnspython:
            probe._resolver.resolve(domain, "SOA")
            return True
        out = _run(["dig", "+short", "SOA", "@%s" % probe.servers[0], domain], probe.timeout)
        return bool([l for l in out.splitlines() if l.strip()])
    except Exception:
        return False


# =============================================================================
# Gateway / edge probing (fast socket TCP state check)
# =============================================================================
DEFAULT_EDGE_OCTETS = (1, 2, 3, 4, 253, 254)
CLI_DEFAULT_EDGE_OCTETS = "1,2,3,4,10,100,250,253,254"


def parse_edge_octets(spec, gateway_ip=None):
    """Parse a comma-separated list of last-octet integers (1..254) for /24 edge probing,
    automatically including the detected local gateway's last octet when available."""
    octets = []
    for tok in str(spec or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        val = int(tok)
        if not (1 <= val <= 254):
            raise ValueError(f"Edge octet out of range (1-254): {val}")
        if val not in octets:
            octets.append(val)
    if not octets:
        octets = list(DEFAULT_EDGE_OCTETS)
    if gateway_ip:
        try:
            gw_last = int(str(gateway_ip).strip().split(".")[-1])
            if 1 <= gw_last <= 254 and gw_last not in octets:
                octets.append(gw_last)
        except Exception:
            pass
    return tuple(octets)


def _edge_ips(network, octets=None):
    """Return usable edge host IPs of a /24 as strings (default .1-.4, .253-.254; customizable via `octets`)."""
    if isinstance(network, str):
        network = ipaddress.IPv4Network(network, strict=False)
    if network.prefixlen != 24:
        first_ip = next(network.hosts(), network.network_address)
        network = ipaddress.IPv4Network(f"{first_ip}/24", strict=False)
    prefix = str(network.network_address).rsplit(".", 1)[0]
    chosen = DEFAULT_EDGE_OCTETS if octets is None else octets
    out = []
    for o in chosen:
        try:
            oi = int(o)
        except Exception:
            continue
        if 1 <= oi <= 254:
            ip_s = f"{prefix}.{oi}"
            if ip_s not in out:
                out.append(ip_s)
    return out


def _tcp_scan(ips, ports, timeout=1.0, max_workers=100):
    """Return list of IP strings where *any* of `ports` responded (RST or SYN-ACK)."""
    int_ports = [int(p) for p in ports]
    if not ips or not int_ports:
        return []
    hits = []
    lock = threading.Lock()

    def probe(ip):
        ip_str = str(ip)
        for port in int_ports:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(timeout)
                    result = s.connect_ex((ip_str, port))
                # 0 = SYN-ACK (open); ECONNREFUSED = RST (closed); both prove the host is UP.
                if result == 0 or result in _RST_ERRNOS:
                    with lock:
                        hits.append(ip_str)
                    return
            except OSError as exc:
                if log:
                    log.debug(f"TCP probe error {ip_str}:{port}: {exc}")

    with ThreadPoolExecutor(max_workers=min(max_workers, len(ips) or 1)) as ex:
        list(ex.map(probe, ips))
    return hits


def _gateway_probe(subnets, ports, timeout, max_workers=200, edge_octets=None):
    """Return {subnet_str: gateway_ip} for /24s whose edge responded (routed)."""
    result = {}
    tasks = {}
    for net in subnets:
        if not isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            try:
                net = ipaddress.ip_network(net, strict=False)
            except Exception:
                continue
        tasks[str(net)] = _edge_ips(net, octets=edge_octets)
    flat = {ip: net for net, ips in tasks.items() for ip in ips}
    hits = set(_tcp_scan(list(flat.keys()), ports, timeout, max_workers=max_workers))
    for ip in hits:
        result.setdefault(flat[ip], ip)
    return result


# =============================================================================
# Fast Pluggable Discovery Engines (masscan / nmap / socket)
# =============================================================================
def resolve_discovery_engine(preferred="auto"):
    """Select the fastest usable discovery engine given installed binaries & privileges."""
    pref = (preferred or "auto").lower()
    has_masscan = bool(shutil.which("masscan"))
    has_nmap = bool(shutil.which("nmap"))
    root = is_root()

    if pref == "masscan":
        if has_masscan and root:
            return "masscan"
        print_yellow("[!] --discovery-engine masscan requires masscan on PATH and root privileges; falling back.")
        return "nmap" if has_nmap else "socket"
    if pref == "nmap":
        return "nmap" if has_nmap else "socket"
    if pref == "socket":
        return "socket"
    # auto
    if has_masscan and root:
        return "masscan"
    if has_nmap:
        return "nmap"
    return "socket"


def parse_masscan_discovery_gnmap(filepath):
    """Parse masscan -oG output (which prefixes lines with 'Timestamp: <ts>\\tHost: ...'),
    including --ping ICMP and open TCP ports. Returns {subnet_24_str: set(live_ip_strs)}."""
    by_subnet = defaultdict(set)
    if not filepath or not os.path.exists(filepath):
        return {}
    host_re = re.compile(r"\bHost:\s+(\d+\.\d+\.\d+\.\d+)")
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if line.startswith("#"):
                continue
            m = host_re.search(line)
            if not m:
                continue
            if "Status: Up" in line or "/open/" in line:
                ip = m.group(1)
                net = str(ipaddress.IPv4Network(f"{ip}/24", strict=False))
                by_subnet[net].add(ip)
    return dict(by_subnet)


def parse_nmap_discovery_gnmap(filepath):
    """Parse nmap -sn -oG output into set of live IP strings."""
    live = set()
    if not filepath or not os.path.exists(filepath):
        return live
    host_re = re.compile(r"^Host:\s+(\d+\.\d+\.\d+\.\d+)")
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if "Status: Up" in line:
                m = host_re.search(line)
                if m:
                    live.add(m.group(1))
    return live


def masscan_discover_subnets(subnets, ports, rate=2000, wait=5, retries=1):
    """Sweep all IPs across candidate subnets with masscan (TCP SYN + ICMP --ping).
    Returns {subnet_str: set(live_ips)}."""
    net_objs = []
    allowed_24s = set()
    for net in subnets:
        try:
            n = net if isinstance(net, ipaddress.IPv4Network) else ipaddress.IPv4Network(net, strict=False)
            net_objs.append(n)
            allowed_24s.add(str(n))
        except Exception:
            continue
    if not net_objs:
        return {}

    collapsed = list(ipaddress.collapse_addresses(net_objs))
    port_spec = ",".join(str(int(p)) for p in ports)
    with tempfile.TemporaryDirectory(prefix="organic_masscan_") as tmpdir:
        targets_file = Path(tmpdir) / "targets.txt"
        out_gnmap = Path(tmpdir) / "masscan.gnmap"
        targets_file.write_text("\n".join(str(c) for c in collapsed) + "\n", encoding="utf-8")
        cmd = [
            "masscan",
            "-iL", str(targets_file),
            "-p", port_spec,
            "--ping",
            "--rate", str(max(100, int(rate))),
            "--retries", str(max(0, int(retries))),
            "--wait", str(max(1, int(wait))),
            "-oG", str(out_gnmap),
        ]
        try:
            if log:
                log.info(f"EXEC masscan discovery: {' '.join(cmd)}")
            run_command_live(cmd, label=f"Phase 0 Subnet Disco (masscan, {len(net_objs)} /24s @ {rate} pps)", check=False)
            found = parse_masscan_discovery_gnmap(str(out_gnmap))
            return {net: ips for net, ips in found.items() if net in allowed_24s}
        except Exception as exc:
            if log:
                log.warning(f"masscan discovery failed: {exc}")
            return {}


def nmap_edge_discover(subnets, ports, rate=2000, edge_octets=None, max_rtt_timeout="300ms"):
    """Fast RST/SYN-ACK/ICMP discovery against /24 edge IPs via `nmap -sn`.
    Returns {subnet_str: responding_edge_ip}."""
    tasks = {}
    for net in subnets:
        try:
            n = net if isinstance(net, ipaddress.IPv4Network) else ipaddress.IPv4Network(net, strict=False)
            tasks[str(n)] = _edge_ips(n, octets=edge_octets)
        except Exception:
            continue
    flat = {ip: net for net, ips in tasks.items() for ip in ips}
    if not flat:
        return {}

    port_spec = ",".join(str(int(p)) for p in ports[:8])  # keep probe list lean for speed
    with tempfile.TemporaryDirectory(prefix="organic_nmap_") as tmpdir:
        targets_file = Path(tmpdir) / "edges.txt"
        out_gnmap = Path(tmpdir) / "edges.gnmap"
        targets_file.write_text("\n".join(flat.keys()) + "\n", encoding="utf-8")
        cmd = [
            "nmap", "-sn", "-n", "-T4",
            "--max-retries", "1",
            "--max-rtt-timeout", str(max_rtt_timeout),
            "--min-rate", str(max(500, int(rate))),
            "--stats-every", "5s",
            f"-PS{port_spec}",
            "-iL", str(targets_file),
            "-oG", str(out_gnmap),
        ]
        if is_root():
            cmd.insert(2, "-PE")
        try:
            if log:
                log.info(f"EXEC nmap edge discovery ({len(flat)} IPs)")
            run_command_live(cmd, label=f"Phase 0 Subnet Disco (nmap edge check, {len(flat)} IPs)", check=False)
            live = parse_nmap_discovery_gnmap(str(out_gnmap))
        except Exception as exc:
            if log:
                log.warning(f"nmap edge discovery failed ({exc}); falling back to socket probe.")
            return _gateway_probe(subnets, ports, timeout=0.5, edge_octets=edge_octets)

    result = {}
    for ip in live:
        if ip in flat:
            result.setdefault(flat[ip], ip)
    return result


def discover_routed_subnets(subnets, ports, timeout, engine="auto", rate=2000, edge_octets=None, max_rtt_timeout="300ms"):
    """Run active subnet discovery using the selected engine.
    Returns (routed_map, full_discovered_hosts_by_subnet, actual_engine)."""
    actual = resolve_discovery_engine(engine)
    routed = {}
    discovered_hosts = {}

    if actual == "masscan":
        print_blue(f"[*] Active discovery (masscan full-scope @ {rate} pps) over {len(subnets)} /24(s) ...")
        discovered_hosts = masscan_discover_subnets(subnets, ports, rate=rate)
        for net_str, ips in discovered_hosts.items():
            routed[net_str] = sorted(ips)[0]
        # RST-aware fallback on remaining Cold /24s so silent/RST-only edges aren't missed
        remaining = [n for n in subnets if str(n) not in routed]
        if remaining:
            fallback = "nmap" if shutil.which("nmap") else "socket"
            print_blue(f"[*] RST-aware edge check ({fallback}) on {len(remaining)} remaining /24(s) ...")
            extra = (
                nmap_edge_discover(remaining, ports, rate=rate, edge_octets=edge_octets, max_rtt_timeout=max_rtt_timeout)
                if fallback == "nmap"
                else _gateway_probe(remaining, ports, timeout, edge_octets=edge_octets)
            )
            routed.update(extra)
        return routed, discovered_hosts, "masscan+rst-edge"

    if actual == "nmap":
        print_blue(f"[*] Active edge discovery (nmap -sn @ min-rate {rate}) over {len(subnets)} /24(s) ...")
        routed = nmap_edge_discover(subnets, ports, rate=rate, edge_octets=edge_octets, max_rtt_timeout=max_rtt_timeout)
        return routed, {}, "nmap"

    print_blue(f"[*] Active edge discovery (socket probe) over {len(subnets)} /24(s) ...")
    routed = _gateway_probe(subnets, ports, timeout, edge_octets=edge_octets)
    return routed, {}, "socket"

# =============================================================================
# TTL / route-inference check (the doc's third verification)
# =============================================================================
#
# Per "Optimizing Nmap Network Scanning Speeds.md" (last section, Option 1): trace a
# known-live host to get the hop count to the core (H), then probe a random IP in an
# unknown /24 with TTL = H+1. If the subnet is routed, its edge router answers the
# over-TTL packet with ICMP Time Exceeded; if unrouted, the core blackholes it. This
# proves routability without ever touching a live host -- the "accelerated" leftover
# method, cheap enough to run per-/24 on cold leftovers after the organic pass.
#
# Empirically on this network, non-privileged nmap returns nothing (ICMP filtered) and
# raw ICMP sockets need root, so this is implemented with the unprivileged `traceroute`
# CLI, which performs exactly the per-TTL walk and reports each responding hop. The
# discriminator: does the trace get real (IPv4) hops BEYOND our local gateway within
# the budget? Yes -> routed. Only the local gateway, then `*` -> unrouted.
IPV4_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def traceroute(target, maxh=8):
    """Ordered list of real (IPv4) hop addresses responding for `target` within `maxh`
    hops. Empty list on failure / unroutable path."""
    try:
        out = subprocess.run(
            ["traceroute", "-n", "-m", str(maxh), "-q", "1", "-w", "2", target],
            capture_output=True, text=True, timeout=maxh * 4 + 12,
        ).stdout
    except Exception:
        out = ""
    hops = []
    for line in out.splitlines():
        m = re.match(r"\s*\d+\s+(.*)", line)
        if not m:
            continue
        for tok in m.group(1).split():
            if IPV4_RE.fullmatch(tok):
                hops.append(tok)
    return hops


def _pick_known_live(ctx, routed, dns_servers):
    """Pick a known-live host at least a couple hops away (so its hop count approximates
    the distance to the core) to size the TTL budget."""
    local_gw = ctx.get("gateway") or ""
    for gw_ip in routed.values():
        if gw_ip and gw_ip != local_gw:
            return gw_ip
    for srv in (dns_servers or []):
        return srv
    return None


def calc_hop_count(known_live, cap=16):
    """Number of real responding hops to a known-live host, or None if unreachable."""
    if not known_live:
        return None
    hops = traceroute(known_live, maxh=cap)
    return len(hops) if hops else None


def calc_ttl_budget(known_live, ttl_max_hops, floor=4, cap=16):
    """TTL budget = (real hop count to a known-live host) + 1 (one past the core),
    floored and capped. Falls back to ttl_max_hops when the core distance is unknown."""
    if known_live:
        h = calc_hop_count(known_live, cap=cap)
        if h and h >= 2:
            return max(floor, min(h + 1, cap))
    return max(floor, min(ttl_max_hops, cap))


def ttl_sweep(cold_subnets, budget, local_gw, max_workers=50):
    """Return the set of cold /24 strings (str) confirmed ROUTED via TTL/route
    inference. A /24 is routed if traceroute to its .1 edge gets real hops BEYOND the
    local gateway within `budget` (its edge router answered the over-TTL probe)."""
    gw = local_gw or ""
    hits = set()

    def probe(net_str):
        prefix = net_str.rsplit(".", 1)[0]  # '10.99.250' from '10.99.250.0/24'
        host = f"{prefix}.1"
        hops = traceroute(host, maxh=budget)
        if any(h != gw for h in hops):
            return net_str
        return None

    with PhaseHeartbeat("Phase 0 TTL Route Inference", len(cold_subnets)) as hb, \
         ThreadPoolExecutor(max_workers=min(max_workers, len(cold_subnets) or 1)) as ex:
        futs = {ex.submit(probe, net_str): net_str for net_str in cold_subnets}
        for fut in as_completed(futs):
            net_str = futs[fut]
            try:
                res = fut.result()
                if res:
                    hits.add(res)
            finally:
                hb.mark_done(net_str)
    return hits


# =============================================================================
# The organic spread itself
# =============================================================================
def organic_spread(ctx, scope, dns_rate, gateway_ports, gw_timeout,
                   preset_subnets=None, use_ttl=False, max_unknowns=2000, ttl_max_hops=12,
                   stats=None, discovery_engine="auto", scan_rate=2000, dns_mode="zone-prune",
                   edge_octets=None, max_rtt_timeout="300ms"):
    """Run discovery + enumeration. Returns a SubnetClassifications object.

    preset_subnets: a list of /24 strings. When given (list mode), DNS discovery and
    reverse sweeps are skipped — we go straight to active subnet discovery over those
    subnets. When None (organic mode), we discover DNS servers/domains, run rate-limited
    reverse-DNS (with zone-pruning by default), and run active subnet discovery.
    stats: a RunStats object. When provided, discovery/reclassification counters are
    populated for the final tracking report."""
    classes = SubnetClassifications()
    if stats is None:
        stats = RunStats(mode="list" if preset_subnets else "organic",
                         scope=scope, local_subnet=ctx.get("subnet"),
                         gateway=ctx.get("gateway"))
    stats.dns_mode = dns_mode
    print_blue(f"[*] Local subnet : {ctx['subnet']}")
    print_blue(f"[*] Gateway      : {ctx['gateway']}")

    if preset_subnets:
        # ---- LIST MODE: prune exactly these subnets via fast active discovery ----
        print_blue(f"[*] LIST mode: {len(preset_subnets)} subnet(s) to verify")
        nets = set(preset_subnets)
        classes.subnets = set(nets)
        routed, discovered_hosts, actual_engine = discover_routed_subnets(
            classes.subnets, gateway_ports, gw_timeout, engine=discovery_engine, rate=scan_rate,
            edge_octets=edge_octets, max_rtt_timeout=max_rtt_timeout,
        )
        classes.discovered_hosts = discovered_hosts
        stats.discovery_engine = actual_engine
        stats.hosts_discovered_fast = sum(len(v) for v in discovered_hosts.values())
        stats.gateways_routed = len(routed)
        for net in sorted(classes.subnets, key=lambda n: str(n)):
            classes.mark(net, dns=False, gateway=routed.get(str(net)))
        stats.finalize(classes, len(classes.hot) + len(classes.warm))
        print_yellow(f"[*] Classified: {len(classes.hot)} hot, "
                     f"{len(classes.warm)} warm, {len(classes.cold)} cold")
        return classes

    # ---- ORGANIC MODE ----
    # --- DNS servers ---
    servers = find_dns_servers(ctx)
    stats.dns_servers = list(servers)
    print_green(f"[*] DNS servers  : {', '.join(servers) if servers else 'none found'}")
    if not servers:
        print_yellow("[!] No DNS servers confirmed; relying on active discovery only.")
    resolver = DNSResolver(servers, rate=dns_rate)

    # --- Domains ---
    domain = infer_domain(ctx, resolver)
    stats.domain = domain
    print_blue(f"[*] Inferred dom : {domain or 'unknown'}")
    if not domain:
        print_yellow("[*] No domain inferred; relying on PTR + active discovery only.")

    # --- Reverse DNS sweep over candidate /24s ---
    classes.subnets = set(subnets_for_hosts(ctx, scope))
    confirmed = {}
    pruned_zones = 0
    to_reverse = [n for n in classes.subnets if n not in confirmed] if (servers and dns_mode != "off") else []
    if to_reverse:
        print_blue(f"[*] Reverse-DNS sweep ({dns_mode}) over {len(to_reverse)} /24(s) (rate {dns_rate}/s) ...")
        with PhaseHeartbeat(f"Phase 0 Reverse-DNS ({dns_mode})", len(to_reverse)) as hb, \
             ThreadPoolExecutor(max_workers=min(50, len(to_reverse) or 1)) as ex:
            futs = {ex.submit(_reverse_sweep, n, resolver, dns_mode, edge_octets): n for n in to_reverse}
            for fut in as_completed(futs):
                n = futs[fut]
                try:
                    hits_map, was_pruned = fut.result()
                    if was_pruned:
                        pruned_zones += 1
                    for ip, host in hits_map.items():
                        confirmed.setdefault(net_of(n, 24), set()).add(ip)
                except Exception as e:
                    if log:
                        log.debug(f"reverse sweep {n} failed: {e}")
                finally:
                    hb.mark_done(n)

    # --- Active subnet / edge discovery ---
    stats.reverse_swept = len(to_reverse)
    stats.dns_zones_pruned = pruned_zones
    stats.hosts_via_ptr = sum(len(ips) for ips in confirmed.values())
    routed, discovered_hosts, actual_engine = discover_routed_subnets(
        classes.subnets, gateway_ports, gw_timeout, engine=discovery_engine, rate=scan_rate,
        edge_octets=edge_octets, max_rtt_timeout=max_rtt_timeout,
    )
    classes.discovered_hosts = discovered_hosts
    stats.discovery_engine = actual_engine
    stats.hosts_discovered_fast = sum(len(v) for v in discovered_hosts.values())
    stats.gateways_routed = len(routed)

    # --- Classify: Hot (DNS + gateway), Warm (one), Cold (neither) ---
    for net in sorted(classes.subnets, key=lambda n: str(n)):
        has_dns = net in confirmed
        gw = routed.get(str(net))
        classes.mark(net, dns=has_dns, gateway=gw)

    print_yellow(f"[*] After organic pass: {len(classes.hot)} hot, "
                 f"{len(classes.warm)} warm, {len(classes.cold)} cold")

    # --- Phase 2 (optional, scope mode only): TTL / route-inference over leftovers ---
    # The doc's third check: for the still-cold subnets, trace their .1 edge with a TTL
    # budget sized from the distance to a known-live host (H+1). A subnet whose edge
    # router answers within budget is ROUTED even though DNS + gateway TCP saw nothing
    # (heavily filtered / silent edge). This is the "accelerated" leftover method —
    # one cheap traceroute per cold /24 instead of a full port scan.
    if use_ttl and classes.cold:
        local_gw = ctx.get("gateway") or ""
        known_live = _pick_known_live(ctx, routed, servers)
        budget = calc_ttl_budget(known_live, ttl_max_hops)
        print_blue(f"[*] TTL route-inference sweep: known-live={known_live} "
                   f"hop_budget={budget}, scanning up to {max_unknowns} cold /24s ...")
        cold_strs = [net for net in sorted(classes.cold, key=lambda n: str(n))][:max_unknowns]
        routed_cold = ttl_sweep(cold_strs, budget, local_gw)
        revived = 0
        for net_str in routed_cold:
            # promote: a cold subnet with a reachable edge now counts as warm
            classes.cold.pop(net_str, None)
            classes.warm[net_str] = {"dns": False, "gateway": None}
            revived += 1
        stats.ttl_probed = len(cold_strs)
        stats.ttl_hop_budget = budget
        stats.ttl_revived = sorted(routed_cold)
        print_yellow(f"[*] TTL check: {revived} previously-cold /24 confirmed routed "
                     f"(now Warm); remaining cold={len(classes.cold)}")

    print_yellow(f"[*] Final: {len(classes.hot)} hot, {len(classes.warm)} warm, "
                 f"{len(classes.cold)} cold")
    stats.finalize(classes, len(classes.hot) + len(classes.warm))
    return classes

def subnets_for_hosts(ctx, scope):
    """/24s derived from: the local subnet, plus (if scope is /8, /16, ...) the full
    enumeration of the scope for gateway probing. Reverse-DNS results are layered on
    top at call time; this function only seeds the candidate /24s."""
    nets = set()
    nets.add(net_of(ctx["subnet"].network_address, 24))
    # If the scope is large, enumerate all /24s so gateway probing can find sibling subnets.
    if scope and scope.prefixlen < 24:
        nets.update(subnet for subnet in scope.subnets(prefixlen_diff=24 - scope.prefixlen))
    return nets


def _reverse_sweep(network, resolver, dns_mode="zone-prune", edge_octets=None):
    """Rate-limited PTR sweep of one /24. Returns ({ip: hostname}, zone_pruned_bool)."""
    if dns_mode == "off":
        return {}, False
    if dns_mode == "zone-prune":
        if resolver.reverse_zone_status(network) == "empty":
            return {}, True
    targets = _edge_ips(network, octets=edge_octets) if dns_mode == "edge-only" else [str(h) for h in network.hosts()]
    out = {}
    for ip in targets:
        h = resolver.reverse(ip)
        if h:
            out[ip] = h
    return out, False


def net_of(ip_or_net, prefix=24):
    try:
        if isinstance(ip_or_net, (str, ipaddress.IPv4Address, ipaddress.IPv6Address)):
            return ipaddress.ip_network(f"{ip_or_net}/{prefix}", strict=False)
        return ip_or_net
    except Exception:
        return None


# =============================================================================
# Classification container
# =============================================================================
class SubnetClassifications:
    def __init__(self):
        self.subnets = set()          # all /24s considered (IPv4Network)
        self.hot = {}                 # subnet_str -> info
        self.warm = {}
        self.cold = {}
        self.discovered_hosts = {}    # subnet_str -> set(live_ip_strs) when full-subnet discovery ran

    def mark(self, network, dns=False, gateway=None):
        net_str = str(network)
        info = {"dns": dns, "gateway": gateway}
        if dns and gateway:
            self.hot[net_str] = info
        elif dns or gateway:
            self.warm[net_str] = info
        else:
            self.cold[net_str] = info
        return info

# =============================================================================
# Run tracking / final report
# =============================================================================
class RunStats:
    """Central record of what the run did — the input-file status and every
    newly-discovered / reclassified subnet — rendered as a final tracking report."""

    def __init__(self, mode="organic", scope=None, local_subnet=None, gateway=None):
        self.mode = mode                       # "list" | "organic"
        self.scope = scope
        self.local_subnet = local_subnet
        self.gateway = gateway

        # --- input file (list mode) ---
        self.input_file = None
        self.lines_read = 0        # non-comment, non-blank lines
        self.lines_valid = 0       # lines that parsed as a valid IPv4 network
        self.lines_ipv6 = 0        # valid but v6 (not probed)
        self.lines_public_skipped = 0  # non-RFC1918 skipped by safety guard
        self.lines_malformed = 0   # skipped (unparseable)
        self.legacy_24s = 0        # /24s after block expansion (with dupes)
        self.distinct_24s = 0      # distinct /24s after expansion

        # --- discovery (organic mode) ---
        self.dns_servers = []
        self.domain = None
        self.dns_mode = "zone-prune"
        self.discovery_engine = "auto"
        self.reverse_swept = 0     # /24s PTR-swept
        self.dns_zones_pruned = 0  # /24s skipped via NXDOMAIN zone check
        self.hosts_via_ptr = 0     # distinct IPs with a PTR record
        self.hosts_discovered_fast = 0  # live hosts found by full-scope masscan
        self.gateways_routed = 0   # /24s whose edge/hosts answered active discovery
        self.ttl_probed = 0        # cold /24s TTL/route-inference probed
        self.ttl_hop_budget = None
        self.ttl_revived = []      # cold /24s promoted to warm via TTL (newly confirmed)

    def finalize(self, classes, refined_count):
        """Stamp the final classification + VibeScan handoff counts."""
        self.final_hot = len(classes.hot)
        self.final_warm = len(classes.warm)
        self.final_cold = len(classes.cold)
        self.scanned = refined_count          # Hot + Warm handed to VibeScan
        self.parked = self.final_cold         # Cold parked for a later sweep

    def render(self):
        """Build the final tracking report text."""
        L = []
        bar = "=" * 60
        sub = "-" * 60
        L.append(bar)
        L.append("       ORGANIC SPREAD — FINAL TRACKING REPORT")
        L.append(bar)
        L.append(f"Run mode        : {self.mode}")
        L.append(f"Scope           : {self.scope}")
        L.append(f"Local subnet    : {self.local_subnet}   (gateway {self.gateway or 'n/a'})")
        L.append("")

        if self.mode == "list":
            L.append(sub)
            L.append("INPUT FILE (list mode)")
            L.append(f"  file              : {self.input_file or 'n/a'}")
            L.append(f"  lines read        : {self.lines_read}")
            L.append(f"  valid blocks      : {self.lines_valid}")
            L.append(f"  IPv6 (skipped)    : {self.lines_ipv6}")
            if self.lines_public_skipped:
                L.append(f"  public (skipped)  : {self.lines_public_skipped} (non-RFC1918)")
            L.append(f"  malformed (skip)  : {self.lines_malformed}")
            L.append(f"  /24s expanded     : {self.legacy_24s} ({self.distinct_24s} distinct)")
            L.append(f"  discovery engine  : {self.discovery_engine}")
            L.append(f"  subnets routed    : {self.gateways_routed}")
            if self.hosts_discovered_fast:
                L.append(f"  live hosts (fast) : {self.hosts_discovered_fast}")
        else:
            L.append(sub)
            L.append("DISCOVERY (organic mode)")
            L.append(f"  DNS servers       : {', '.join(self.dns_servers) if self.dns_servers else 'none'}")
            L.append(f"  domain inferred   : {self.domain or 'none'}")
            L.append(f"  DNS mode          : {self.dns_mode} (pruned empty zones: {self.dns_zones_pruned})")
            L.append(f"  /24s reverse-swept: {self.reverse_swept}")
            L.append(f"  hosts via PTR     : {self.hosts_via_ptr}")
            L.append(f"  discovery engine  : {self.discovery_engine}")
            L.append(f"  gateways routed   : {self.gateways_routed}")
            if self.hosts_discovered_fast:
                L.append(f"  live hosts (fast) : {self.hosts_discovered_fast}")
            if self.ttl_probed:
                L.append(f"  TTL probed        : {self.ttl_probed}  (hop budget H={self.ttl_hop_budget})")
                L.append(f"  TTL revived       : {len(self.ttl_revived)} cold→warm (newly confirmed routed)")
        L.append("")
        L.append(sub)
        L.append("RESULT")
        L.append(f"  Hot   (DNS + gateway) : {self.final_hot}")
        L.append(f"  Warm  (one signal)    : {self.final_warm}")
        L.append(f"  Cold  (none)          : {self.final_cold}")
        L.append("  ---")
        L.append(f"  Scanned by VibeScan   : {self.scanned}   (Hot + Warm)")
        L.append(f"  Parked for later      : {self.parked}   (Cold)")
        L.append(bar)
        return "\n".join(L)


# =============================================================================
# Handoff to VibeScan's 5-phase pipeline
# =============================================================================
def run_vibescan(subnet_list, cli_args, discovered_hosts=None):
    """Feed the refined subnet list into VibeScan.
    When subnet_batch == 1 (default), processes one /24 end-to-end (Phases 1-6) for maximum
    freshness on massive /8 campaigns. When subnet_batch > 1, runs bounded batches of N /24s
    through Phases 1-3 and pools Phases 4-6 across those N /24s to eliminate idle workers."""
    import time
    out_dir = Path(cli_args.output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    total = len(subnet_list)
    batch_size = max(1, int(getattr(cli_args, "subnet_batch", 1)))
    campaign_start = time.monotonic()
    print_blue(
        f"[*] Running VibeScan pipeline on {total} refined subnet(s) "
        f"(batch={batch_size}, output={out_dir}) ..."
    )
    discovered_hosts = discovered_hosts or {}

    sanitized_title = re.sub(r"[^\w\-.]", "_", cli_args.scan_title)
    try:
        if batch_size == 1:
            for idx, net in enumerate(subnet_list, 1):
                elapsed = format_elapsed(time.monotonic() - campaign_start)
                print_green(f"\n=== [Subnet {idx}/{total} | Campaign Elapsed {elapsed}] {net} ===")
                pre_hosts = discovered_hosts.get(str(net))
                process_single_target(
                    net, cli_args, out_dir,
                    log, {}, pre_discovered_hosts=pre_hosts,
                )
                gc_collect()
        else:
            for start_i in range(0, total, batch_size):
                chunk = subnet_list[start_i:start_i + batch_size]
                end_i = min(total, start_i + len(chunk))
                elapsed = format_elapsed(time.monotonic() - campaign_start)
                print_green(
                    f"\n=== [Batch {start_i + 1}-{end_i}/{total} | Campaign Elapsed {elapsed}] "
                    f"{', '.join(str(c) for c in chunk)} ==="
                )
                process_subnet_batch(
                    chunk, cli_args, out_dir,
                    log, {}, discovered_hosts=discovered_hosts,
                )
                gc_collect()
    finally:
        if getattr(cli_args, "phase6_tmux", True):
            finalize_phase6_tmux(out_dir, sanitized_title, wait=getattr(cli_args, "phase6_tmux_wait", False))

    print_green(f"\n[*] All {total} subnet(s) completed in {format_elapsed(time.monotonic() - campaign_start)}.")


def gc_collect():
    import gc
    gc.collect()


# =============================================================================
# CLI
# =============================================================================
def build_arg_parser():
    p = argparse.ArgumentParser(
        description="Organic network spread front-end for VibeScan.py",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    p.add_argument("-s", "--scope", help="Target supernet to spread across (e.g. 10.0.0.0/8). "
                   "Defaults to the local subnet's /16.")
    p.add_argument("-o", "--output-dir", default=".", help="Base output directory for VibeScan.")
    p.add_argument("-r", "--dns-rate", type=int, default=200,
                   help="Max DNS queries/sec (protect the DNS server; see companion doc).")
    p.add_argument("--dns-mode", choices=["zone-prune", "edge-only", "full", "off"], default="zone-prune",
                   help="Reverse-DNS strategy in organic mode (zone-prune skips NXDOMAIN /24s).")
    p.add_argument("--discovery-engine", choices=["auto", "masscan", "nmap", "socket"], default="auto",
                   help="Active subnet discovery backend (auto: masscan across the board when root, with RST edge fallback > nmap > socket).")
    p.add_argument("--port-scanner", choices=["auto", "rustscan", "nmap", "masscan"], default="auto",
                   help="Phase 3 all-port scanner passed to VibeScan (default auto: rustscan normally, adaptive nmap under --firewall-friendly; masscan opt-in only).")
    p.add_argument("--scan-rate", type=int, default=2000,
                   help="Packet rate (pps) for masscan discovery / nmap discovery --min-rate.")
    p.add_argument("--fast-skip-p1", action="store_true",
                   help="Skip VibeScan Phase 1 on subnets with Masscan hits (faster, may miss odd-port hosts).")
    p.add_argument("--firewall-friendly", action="store_true",
                   help="Stateful-firewall safe mode (OPNsense/pfSense/VPNs): keeps Masscan for fast subnet discovery, runs host-discovery-first + RST-storm filter (~75x fewer dead-IP states), and uses adaptive Nmap for Phase 3 port discovery.")
    p.add_argument("--max-rate", type=int, default=None,
                   help="Hard packet-rate ceiling (pps) for Nmap --max-rate and discovery.")
    p.add_argument("--max-hostgroup", type=int, default=None,
                   help="Max concurrent hosts per Nmap Phase 1/3 batch (--max-hostgroup).")
    p.add_argument("--latency-profile", choices=["lan", "vpn", "wan"], default="lan",
                   help="Nmap RTT timeout profile: lan (default, 150-500ms), vpn (300-1000ms), or wan (500-2000ms).")
    p.add_argument("--max-rtt-timeout", default=None,
                   help="Explicit override for Nmap --max-rtt-timeout across discovery and Phases 1/3/4 (e.g. 1200ms).")
    p.add_argument("--edge-octets", default=CLI_DEFAULT_EDGE_OCTETS,
                   help="Comma-separated last octets (1-254) probed per /24 during edge discovery (local gateway octet is also auto-included).")
    p.add_argument("--web-enum", action=argparse.BooleanOptionalAction, default=True,
                   help="Phase 6: run Nuclei + WhatWeb (default: on; pass --no-web-enum to skip; gracefully skips any missing binary) against discovered HTTP/HTTPS services. Add --nikto separately if legacy Nikto is desired.")
    p.add_argument("--whatweb", action="store_true",
                   help="Phase 6a: run WhatWeb (aggression 1) against discovered HTTP/HTTPS services.")
    p.add_argument("--nikto", action="store_true",
                   help="Phase 6b (opt-in legacy): run Nikto against discovered HTTP/HTTPS services (not included in --web-enum due to SPA false positives).")
    p.add_argument("--nikto-maxtime", default="3m",
                   help="Max duration per target for Nikto (default 3m).")
    p.add_argument("--nikto-tuning", default="123b",
                   help="Nikto -Tuning categories (default 123b; pass 'all' for every category).")
    p.add_argument("--nikto-workers", type=int, default=4,
                   help="Max concurrent Nikto workers (default 4).")
    p.add_argument("--nuclei", action="store_true",
                   help="Phase 6c: run Nuclei (safe non-destructive tech/panel/misconfig/exposure templates) against discovered HTTP/HTTPS services.")
    p.add_argument("--nuclei-tags", default="tech,panel,misconfig,exposure,iot",
                   help="Nuclei -tags filter (default: tech,panel,misconfig,exposure,iot).")
    p.add_argument("--nuclei-severity", default="info,low,medium,high,critical",
                   help="Nuclei -severity filter (includes 'info' for version detection).")
    p.add_argument("--nuclei-rate-limit", type=int, default=15,
                   help="Max requests/sec per Nuclei worker (default 15; gentle auto-retry at 5 req/s on empty embedded targets).")
    p.add_argument("--nuclei-concurrency", type=int, default=8,
                   help="Concurrent templates per Nuclei worker (default 8; gentle auto-retry at 2 on empty embedded targets).")
    p.add_argument("--nuclei-workers", type=int, default=4,
                   help="Max concurrent Nuclei workers (default 4).")
    p.add_argument("--fingerprintx", action=argparse.BooleanOptionalAction, default=True,
                   help="Phase 6d: run Praetorian fingerprintx (--json) on non-web/headless open ports (default: on; pass --no-fingerprintx to skip; gracefully skips if missing).")
    p.add_argument("--fingerprintx-timeout", type=int, default=2000,
                   help="Per-target probe timeout in ms for fingerprintx (default 2000).")
    p.add_argument("--phase6-tmux", action=argparse.BooleanOptionalAction, default=True,
                   help="Break Phase 6 (Nuclei/WhatWeb/fingerprintx/Nikto) out into a detached tmux session right after Phase 4 (default: on; pass --no-phase6-tmux to run inline).")
    p.add_argument("--phase6-tmux-wait", action="store_true",
                   help="Wait at the end of the campaign until all queued Phase 6 tmux workers finish draining.")
    p.add_argument("--subnet-batch", type=int, default=1,
                   help="Number of /24s pooled together for Phases 4-6 (default 1 = strict per-/24 freshness; 3-6 fills idle threads on sparse VLANs).")
    p.add_argument("--gw-ports", default="22,80,443,135,139,389,445,3389,8000,8080",
                   help="Comma list of gateway/edge ports to probe for TCP state.")
    p.add_argument("--gw-timeout", type=float, default=1.0,
                   help="Per-socket timeout (s) for the gateway edge probe.")
    p.add_argument("--top-ports", type=int, default=1000, help="Passed through to VibeScan P1.")
    p.add_argument("-j", "--parallel-scans", type=int, default=20,
                   help="Passed through to VibeScan P4/P5 worker threads.")
    p.add_argument("--skip-ping-sweep", action="store_true", help="Passed through to VibeScan P2.")
    p.add_argument("--phase3", default="-p-", help="Passed through to VibeScan P3 port spec.")
    p.add_argument("-L", "--list", default=None,
                   help="List-mode: file of subnets/IPs to verify (bypasses DNS discovery). "
                        "Fast gateway/edge probe prunes empty subnets, then hands survivors "
                        "to VibeScan.")
    p.add_argument("--scan-title", default=None, help="Scan title for VibeScan output folder.")
    p.add_argument("--ttl", action="store_true",
                   help="Scope mode: after the organic DNS+gateway pass, run the TTL/"
                        "route-inference check over cold leftovers to resurrect routed subnets.")
    p.add_argument("--max-unknowns", type=int, default=2000,
                   help="Cap on cold /24s the TTL sweep probes (default 2000).")
    p.add_argument("--ttl-max-hops", type=int, default=12,
                   help="Max hop-count budget for TTL probes (also bounds traceroute).")
    p.add_argument("--write-subnets", action="store_true",
                   help="Write hot+warm subnets to hot_warm_subnets.txt and cold to cold_subnets.txt.")
    p.add_argument("--discover-only", action="store_true",
                   help="Run discovery and classification only; do not launch VibeScan.")
    p.add_argument("--allow-public", action="store_true",
                   help="Allow non-RFC1918 (public) IPv4 ranges instead of skipping them.")
    p.add_argument("-f", "--force-overwrite", action="store_true",
                   help="Force VibeScan to re-run phases even if cached output files exist.")
    p.add_argument("-v", "--verbose", action="store_true", help="Verbose logging.")
    p.add_argument("--report-file", default=None,
                   help="Also write the final tracking report to this file (default: printed only).")
    return p


def parse_scope(arg, local_subnet):
    if not arg:
        # Default spread: the /16 the local subnet lives in.
        net = ipaddress.ip_network(f"{local_subnet.network_address}/16", strict=False)
        return net
    return ipaddress.ip_network(arg, strict=False)


def load_subnet_list(path, stats=None, allow_public=False):
    """Read a file of subnets/IPs (one per line, # comments).
    Returns deduplicated /24 strings to consider: any block wider than /24 is expanded
    to its constituent /24s, and any block smaller than /24 collapses to its containing /24.
    Non-RFC1918 ranges are skipped unless allow_public=True."""
    out = []
    if stats is not None:
        stats.input_file = path
        stats.lines_read = 0
        stats.lines_valid = 0
        stats.lines_ipv6 = 0
        stats.lines_public_skipped = 0
        stats.lines_malformed = 0
        stats.legacy_24s = 0
    for raw in Path(path).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if stats is not None:
            stats.lines_read += 1
        try:
            n = ipaddress.ip_network(line, strict=False)
        except Exception:
            if log:
                log.warning(f"Skipping malformed line in {path}: {line!r}")
            if stats is not None:
                stats.lines_malformed += 1
            continue
        if n.version != 4:
            if stats is not None:
                stats.lines_ipv6 += 1
            continue
        if not allow_public and not is_rfc1918(n):
            if log:
                log.warning(f"Skipping non-RFC1918 range in {path}: {n} (pass --allow-public to override)")
            print_yellow(f"[!] Skipping non-RFC1918 range: {n} (use --allow-public if authorized)")
            if stats is not None:
                stats.lines_public_skipped += 1
            continue
        if stats is not None:
            stats.lines_valid += 1
        if n.prefixlen <= 24:
            # /24 or wider → enumerate the /24s inside it.
            subnets = list(n.subnets(prefixlen_diff=24 - n.prefixlen))
            for s in subnets:
                out.append(str(s))
            if stats is not None:
                stats.legacy_24s += len(subnets)
        else:
            # /25.. /32 → collapse to the containing /24 (edge probe works on /24s).
            out.append(str(ipaddress.ip_network(f"{n.network_address}/24", strict=False)))
            if stats is not None:
                stats.legacy_24s += 1
    deduped = list(dict.fromkeys(out))
    if stats is not None:
        stats.distinct_24s = len(deduped)
    return deduped

def main():
    global log
    args = build_arg_parser().parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s - %(levelname)s - [%(funcName)s] - %(message)s",
        filename=None if args.verbose else "organicScan.log", filemode="a", force=True)
    log = logging.getLogger("Organic")

    print_blue("--- Organic Network Spread ---")

    # 1. Local context (needed in organic mode; list mode still probes gateways).
    ctx = discover_local_context()
    if ctx["subnet"] is None and not args.list:
        print_red("[!] Could not determine local subnet and no --list given.")
        sys.exit(1)
    subnet = ctx["subnet"] if ctx["subnet"] else ipaddress.ip_network("0.0.0.0/24")

    scope = parse_scope(args.scope, subnet)
    if not args.list and not args.allow_public and not is_rfc1918(scope):
        print_red(f"[!] Refusing non-RFC1918 scope {scope}. Use --allow-public if authorized.")
        sys.exit(1)
    print_blue(f"[*] Scope        : {scope}")

    effective_discovery_rate = args.scan_rate
    effective_discovery_engine = args.discovery_engine
    effective_port_scanner = args.port_scanner
    if args.firewall_friendly:
        # Keep Masscan for fast subnet discovery (low state impact); use adaptive Nmap for Phase 3 port discovery.
        if effective_port_scanner in ("auto", "masscan"):
            effective_port_scanner = "nmap"
        if args.max_rate:
            effective_discovery_rate = min(effective_discovery_rate, args.max_rate)
        cap_parts = []
        if args.max_hostgroup:
            cap_parts.append(f"max-hostgroup={args.max_hostgroup}")
        if args.max_rate:
            cap_parts.append(f"max-rate={args.max_rate} pps")
        cap_str = ", ".join(cap_parts) if cap_parts else "Nmap adaptive speed"
        print_yellow(
            f"[*] Firewall-friendly mode: subnet discovery={effective_discovery_engine}, "
            f"host-discovery-first + RST-storm filter, Phase 3={effective_port_scanner} ({cap_str})"
        )
    elif args.max_rate:
        effective_discovery_rate = min(effective_discovery_rate, args.max_rate)

    edge_octets = parse_edge_octets(args.edge_octets, gateway_ip=ctx.get("gateway"))
    rtt_profile = resolve_rtt_profile(args.latency_profile, args.max_rtt_timeout)

    # Build a VibeScan-compatible args namespace for the handoff.
    vibe_args = argparse.Namespace(
        scan_title=args.scan_title or f"organic_{subnet.network_address}",
        top_ports=args.top_ports,
        ignore_port=None,
        skip_ping_sweep=args.skip_ping_sweep,
        phase3=args.phase3,
        port_scanner=effective_port_scanner,
        scan_rate=effective_discovery_rate,
        fast_skip_p1=args.fast_skip_p1,
        firewall_friendly=args.firewall_friendly,
        max_rate=args.max_rate,
        max_hostgroup=args.max_hostgroup,
        latency_profile=args.latency_profile,
        max_rtt_timeout=args.max_rtt_timeout,
        web_enum=args.web_enum,
        whatweb=args.whatweb,
        nikto=args.nikto,
        nikto_maxtime=args.nikto_maxtime,
        nikto_tuning=args.nikto_tuning,
        nikto_workers=args.nikto_workers,
        nuclei=args.nuclei,
        nuclei_tags=args.nuclei_tags,
        nuclei_severity=args.nuclei_severity,
        nuclei_rate_limit=args.nuclei_rate_limit,
        nuclei_concurrency=args.nuclei_concurrency,
        nuclei_workers=args.nuclei_workers,
        fingerprintx=args.fingerprintx,
        fingerprintx_timeout=args.fingerprintx_timeout,
        phase6_tmux=args.phase6_tmux,
        phase6_tmux_wait=args.phase6_tmux_wait,
        subnet_batch=args.subnet_batch,
        parallel_scans=args.parallel_scans,
        output_dir=str(Path(args.output_dir).resolve()),
        force_overwrite=args.force_overwrite,
        smb_user=None, smb_pass=None, smb_domain=None,
    )

    # 2. Discover + enumerate (organic) or verify a preset list (list mode).
    stats = RunStats(mode="list" if args.list else "organic")
    stats.scope = scope
    stats.local_subnet = subnet
    stats.gateway = ctx.get("gateway")
    preset = load_subnet_list(args.list, stats=stats, allow_public=args.allow_public) if args.list else None
    classes = organic_spread(
        ctx, scope,
        dns_rate=args.dns_rate,
        gateway_ports=shlex_ports(args.gw_ports),
        gw_timeout=args.gw_timeout,
        preset_subnets=preset,
        use_ttl=args.ttl,
        max_unknowns=args.max_unknowns,
        ttl_max_hops=args.ttl_max_hops,
        stats=stats,
        discovery_engine=effective_discovery_engine,
        scan_rate=effective_discovery_rate,
        dns_mode=args.dns_mode,
        edge_octets=edge_octets,
        max_rtt_timeout=rtt_profile["edge_max"],
    )
    # 3. Write subnet lists (optional).
    if args.write_subnets:
        out = Path(args.output_dir).resolve()
        out.mkdir(parents=True, exist_ok=True)
        (out / "hot_warm_subnets.txt").write_text(
            "\n".join(sorted(classes.hot) + sorted(classes.warm)) + "\n")
        (out / "cold_subnets.txt").write_text("\n".join(sorted(classes.cold)) + "\n")
        print_yellow(f"[*] Wrote hot_warm_subnets.txt ({len(classes.hot)+len(classes.warm)}) "
                     f"and cold_subnets.txt ({len(classes.cold)})")
    # 4. Hand Hot + Warm to VibeScan; Cold is parked for a later sweep.
    # --- Final tracking report (always printed; file if --report-file given) ---
    print(stats.render())
    if args.report_file:
        Path(args.report_file).write_text(stats.render() + "\n")
        print_yellow(f"[*] Wrote tracking report to {args.report_file}")
    refined = sorted(classes.hot) + sorted(classes.warm)
    if not refined:
        print_red("[!] No hot/warm subnets — nothing to scan. "
                  "Try a lower --dns-rate or different --scope.")
        return
    if args.discover_only:
        print_green(f"[*] --discover-only set: skipping VibeScan ({len(refined)} hot/warm subnet(s) ready).")
        return
    run_vibescan(refined, vibe_args, discovered_hosts=classes.discovered_hosts)
    print_green("--- ORGANIC SPREAD COMPLETE ---")


def shlex_ports(spec):
    ports = []
    for tok in spec.split(","):
        tok = tok.strip()
        if not tok:
            continue
        port = int(tok)
        if not (1 <= port <= 65535):
            raise ValueError(f"Port out of range (1-65535): {port}")
        ports.append(port)
    return ports


if __name__ == "__main__":
    main()
