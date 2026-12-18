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
import ipaddress
import logging
import re
import socket
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# --- VibeScan handoff (unmodified import) ---------------------------------------
try:
    from VibeScan import (
        process_single_target,
        run_command,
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
# Local context discovery
# =============================================================================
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
                    if ip and ip != "127.0.0.1" and _is_ipv4(ip):
                        info["dns_servers"].append(ip)
    except Exception:
        pass

    # `ip route` gives the default route: our subnet, gateway (.1 usually), our IP.
    try:
        out = subprocess.run(["ip", "-o", "route", "show", "default"],
                             capture_output=True, text=True, timeout=10).stdout
        m = re.search(r"dev\s+(\S+)", out)
        gw = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", out)
        src = re.search(r"src\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            # Pull the subnet for this interface.
            src_ip = src.group(1) if src else None
            if src_ip:
                info["local_ip"] = src_ip
                for line in subprocess.run(["ip", "-o", "addr", "show", "dev", m.group(1)],
                                           capture_output=True, text=True, timeout=10).stdout.splitlines():
                    am = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", line)
                    if am:
                        info["subnet"] = ipaddress.IPv4Network(
                            f"{am.group(1)}/{am.group(2)}", strict=False)
                        break
        if gw:
            info["gateway"] = gw.group(1)
    except Exception:
        pass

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
    edges = _edge_ips(ctx["subnet"])
    open_ = _tcp_scan(edges, ports=[53], timeout=1.0)
    for ip in open_:
        candidates.add(ip)

    # A server that answers a SOA query for the local domain is real.
    local_dom = infer_domain(ctx, None)
    confirmed = set()
    for srv in candidates:
        probe = DNSResolver([srv], rate=1000)
        if _soa_ok(probe, local_dom) or _soa_ok(probe, "local"):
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
def _edge_ips(network):
    """First 4 + last 2 usable IPs of a /24: the doc's boundary-edge sweep set.
    (.1, .2, .3 gateways/HSRP-VRRP, .253/.254 edge, plus .0/.255 broadcast.)"""
    if network.prefixlen != 24:
        network = ipaddress.IPv4Network(f"{list(network.hosts())[0] if network.num_addresses > 2 else network.network_address}/24", strict=False)
    hosts = list(network.hosts())
    if not hosts:
        return []
    first4 = hosts[:4]
    last2 = hosts[-2:]
    # include network + broadcast for the doc's directed-broadcast probe intent
    return list(dict.fromkeys([str(network.network_address)] + first4 + last2 + [str(network.broadcast_address)]))


def _tcp_scan(ips, ports, timeout=1.0):
    """Return list of ips where *any* of `ports` responded (RST or SYN-ACK)."""
    hits = []
    lock = threading.Lock()

    def probe(ip):
        for port in ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout)
                result = s.connect_ex((ip, port))
                s.close()
                # 0 = SYN-ACK (open); ECONNREFUSED(111) = RST (closed); both prove the host is UP.
                if result == 0 or result in (111, 10061):
                    with lock:
                        hits.append(ip)
                    return
            except Exception:
                pass

    with ThreadPoolExecutor(max_workers=min(100, len(ips) or 1)) as ex:
        list(ex.map(probe, ips))
    return hits


def _gateway_probe(subnets, ports, timeout):
    """Return {subnet_str: gateway_ip} for /24s whose edge responded (routed)."""
    result = {}
    tasks = {}
    for net in subnets:
        if not isinstance(net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            try:
                net = ipaddress.ip_network(net, strict=False)
            except Exception:
                continue
        tasks[str(net)] = _edge_ips(net)
    flat = {ip: net for net, ips in tasks.items() for ip in ips}
    hits = set(_tcp_scan(list(flat.keys()), ports, timeout))
    for ip in hits:
        result.setdefault(flat[ip], ip)
    return result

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

    with ThreadPoolExecutor(max_workers=min(max_workers, len(cold_subnets) or 1)) as ex:
        for net_str in filter(None, ex.map(probe, cold_subnets)):
            hits.add(net_str)
    return hits


# =============================================================================
# The organic spread itself
# =============================================================================
def organic_spread(ctx, scope, dns_rate, gateway_ports, gw_timeout,
                   preset_subnets=None, use_ttl=False, max_unknowns=2000, ttl_max_hops=12,
                   stats=None):
    """Run discovery + enumeration. Returns a SubnetClassifications object.

    preset_subnets: a list of /24 strings. When given (list mode), DNS discovery and
    reverse sweeps are skipped — we go straight to the fast gateway/edge TCP-state probe
    over exactly those subnets. When None (organic mode), we discover DNS servers/domains,
    reverse-sweep, and gateway-probe to grow the target set outward from the local subnet.
    stats: a RunStats object. When provided, discovery/reclassification counters are
    populated for the final tracking report."""
    classes = SubnetClassifications()
    if stats is None:
        stats = RunStats(mode="list" if preset_subnets else "organic",
                         scope=scope, local_subnet=ctx.get("subnet"),
                         gateway=ctx.get("gateway"))
    print_blue(f"[*] Local subnet : {ctx['subnet']}")
    print_blue(f"[*] Gateway      : {ctx['gateway']}")

    if preset_subnets:
        # ---- LIST MODE: prune exactly these subnets via fast gateway probe ----
        print_blue(f"[*] LIST mode: {len(preset_subnets)} subnet(s) to verify via gateway probe")
        nets = set(preset_subnets)
        classes.subnets = set(nets)
        routed = _gateway_probe(classes.subnets, gateway_ports, gw_timeout)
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
        print_yellow("[!] No DNS servers confirmed; relying on gateway probing only.")
    resolver = DNSResolver(servers, rate=dns_rate)

    # --- Domains ---
    domain = infer_domain(ctx, resolver)
    stats.domain = domain
    print_blue(f"[*] Inferred dom : {domain or 'unknown'}")
    # Domain is recorded for the report + gateway probe. Hosts are no longer bulk-loaded
    # from a zone transfer; the reverse sweep below discovers them live instead.
    if not domain:
        print_yellow("[*] No domain inferred; relying on PTR + gateway probe only.")

    # --- Reverse DNS sweep over candidate /24s, discovering subnets from resolved hosts ---
    print_blue(f"[*] Reverse-DNS sweep over scope {scope} (rate {dns_rate}/s) ...")
    classes.subnets = set(subnets_for_hosts(ctx, scope))
    confirmed = {}
    # Add a bounded reverse sweep of the /24s we don't yet know about.
    to_reverse = [n for n in classes.subnets if n not in confirmed]
    with ThreadPoolExecutor(max_workers=min(50, len(to_reverse) or 1)) as ex:
        futs = {ex.submit(_reverse_sweep, n, resolver): n for n in to_reverse}
        for fut in as_completed(futs):
            n = futs[fut]
            try:
                for ip, host in fut.result().items():
                    confirmed.setdefault(net_of(n, 24), set()).add(ip)
            except Exception as e:
                log.debug(f"reverse sweep {n} failed: {e}")
    # --- Gateway/edge TCP state probe (the doc's first two checks: TCP state + DNS) ---
    print_blue(f"[*] Gateway probe of {len(classes.subnets)} /24 edges ...")
    stats.reverse_swept = len(to_reverse)
    stats.hosts_via_ptr = len(confirmed)
    routed = _gateway_probe(classes.subnets, gateway_ports, gw_timeout)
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


def _reverse_sweep(network, resolver):
    """Rate-limited PTR sweep of one /24. Returns {ip: hostname} for live/registered hosts."""
    out = {}
    for host in network.hosts():
        ip = str(host)
        h = resolver.reverse(ip)
        if h:
            out[ip] = h
    return out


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
        self.lines_malformed = 0   # skipped (unparseable)
        self.legacy_24s = 0        # /24s after block expansion (with dupes)
        self.distinct_24s = 0      # distinct /24s after expansion

        # --- discovery (organic mode) ---
        self.dns_servers = []
        self.domain = None
        # AXFR zone transfers are no longer attempted (refused by modern resolvers, too noisy).
        self.reverse_swept = 0     # /24s PTR-swept
        self.hosts_via_ptr = 0     # distinct IPs with a PTR record
        self.gateways_routed = 0   # /24s whose edge answered TCP state probe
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
            L.append(f"  malformed (skip)  : {self.lines_malformed}")
            L.append(f"  /24s expanded     : {self.legacy_24s} ({self.distinct_24s} distinct)")
        else:
            L.append(sub)
            L.append("DISCOVERY (organic mode)")
            L.append(f"  DNS servers       : {', '.join(self.dns_servers) if self.dns_servers else 'none'}")
            L.append(f"  domain inferred   : {self.domain or 'none'}")
            L.append(f"  /24s reverse-swept: {self.reverse_swept}")
            L.append(f"  hosts via PTR     : {self.hosts_via_ptr}")
            L.append(f"  gateways routed   : {self.gateways_routed}")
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
def run_vibescan(subnet_list, cli_args):
    """Feed the refined subnet list into VibeScan's process_single_target pipeline."""
    print_blue(f"[*] Running VibeScan pipeline on {len(subnet_list)} refined subnet(s) ...")
    for net in subnet_list:
        process_single_target(net, cli_args, Path(cli_args.output_dir).resolve(),
                              log, {})
        gc_collect()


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


def load_subnet_list(path, stats=None):
    """Read a file of subnets/IPs (one per line, # comments).
    Returns the /24s to consider: any block wider than /24 is expanded to its
    constituent /24s (so a /16 in the file yields all 256 of its /24s), and any
    block smaller than /24 collapses to its containing /24.
    If a RunStats is passed, input-file counters are populated for the final report."""
    out = []
    if stats is not None:
        stats.input_file = path
        stats.lines_read = 0
        stats.lines_valid = 0
        stats.lines_ipv6 = 0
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
    if stats is not None:
        stats.distinct_24s = len(set(out))
    return out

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
    print_blue(f"[*] Scope        : {scope}")

    # Build a VibeScan-compatible args namespace for the handoff.
    vibe_args = argparse.Namespace(
        scan_title=args.scan_title or f"organic_{subnet.network_address}",
        top_ports=args.top_ports,
        ignore_port=None,
        skip_ping_sweep=args.skip_ping_sweep,
        phase3=args.phase3,
        parallel_scans=args.parallel_scans,
        output_dir=str(Path(args.output_dir).resolve()),
        force_overwrite=False,
        smb_user=None, smb_pass=None, smb_domain=None,
    )

    # 2. Discover + enumerate (organic) or verify a preset list (list mode).
    stats = RunStats(mode="list" if args.list else "organic")
    stats.scope = scope
    stats.local_subnet = subnet
    stats.gateway = ctx.get("gateway")
    preset = load_subnet_list(args.list, stats=stats) if args.list else None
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
    run_vibescan(refined, vibe_args)
    print_green("--- ORGANIC SPREAD COMPLETE ---")


def shlex_ports(spec):
    return [p.strip() for p in spec.split(",") if p.strip()]


if __name__ == "__main__":
    main()
