#!/usr/bin/env python3
# Robust Network Scanner with Phases 1-5
# Memory Optimized for Massive Network Sweeps (/8 scopes)

import argparse
import os
import subprocess
import sys
import re
import gc
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import partial
import logging
import shlex
import time
import xml.etree.ElementTree as ET

try:
    from colorama import init, Fore, Style
    init(autoreset=True) 
except ImportError:
    print("Warning: colorama library not found. Colors will not be displayed.")
    print("Install it using: pip install colorama")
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

def run_command(cmd_list, cwd=None, check=True, description="Running command", capture_output=True):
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
            cwd=str(effective_cwd_path)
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

def run_deep_scan(ip_to_scan, output_dir_path, sanitized_scan_title_as_prefix, ports_to_scan):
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
    
    # Nmap -A on targeted ports is highly efficient
    nmap_cmd_base = ["nmap", "-A", "-T4", "--max-retries", "3", "--max-rtt-timeout", "300ms", "--host-timeout", "15m", "-Pn", "-p", port_str, ip_to_scan, "-oA", str(nmap_output_prefix_abs)]
    nmap_cmd = ["nmap", "-6"] + nmap_cmd_base[1:] if ':' in ip_to_scan else nmap_cmd_base

    try:
        # We can capture output here since it's a single host and text footprint is small
        stdout, stderr = run_command(nmap_cmd, cwd=str(output_dir_path), check=True, description=f"Phase 4: Deep Scan {ip_to_scan}", capture_output=True)
        if "Note: Host seems down" in stdout:
            return ip_to_scan, "warning_down", "Host seems down during scan", xml_file_abs
        return ip_to_scan, "success", "Scan completed", xml_file_abs
    except Exception as e:
        return ip_to_scan, "failed", str(e), None

def run_targeted_nse(target_info, output_dir_path, sanitized_scan_title_as_prefix, smb_creds):
    global log
    ip_to_scan = target_info['ip']
    port_to_scan = target_info['port']
    service_name = target_info['service']

    script_cmd = []
    script_name_for_file = "generic-service"
    
    # Logic remains untouched as requested
    if 'http' in service_name or 'https' in service_name or 'ssl' in service_name:
        base_http_scripts = "http-title,http-headers,http-methods,http-robots.txt,http-server-header"
        if 'https' in service_name or 'ssl' in service_name:
            script_cmd = ["--script", f"{base_http_scripts},ssl-enum-ciphers,ssl-cert,ssl-date"]
            script_name_for_file = "https-enum"
        else:
            script_cmd = ["--script", base_http_scripts]
            script_name_for_file = "http-enum"
    elif 'ssh' in service_name:
        script_cmd = ["--script", "ssh-auth-methods,ssh2-enum-algos,ssh-hostkey"]
        script_name_for_file = "ssh-enum"
    elif 'ms-wbt-server' in service_name or 'rdp' in service_name:
        script_cmd = ["--script", "rdp-enum-encryption,rdp-ntlm-info"]
        script_name_for_file = "rdp-enum"
    elif 'microsoft-ds' in service_name or 'netbios-ssn' in service_name or 'smb' in service_name:
        script_cmd = ["--script", "smb-enum-shares,smb-ls,smb-os-discovery,smb-security-mode,smb-protocols"]
        script_name_for_file = "smb-enum"
        if smb_creds and smb_creds.get('username'):
            auth_args = f"smbusername={smb_creds['username']},smbpassword={smb_creds['password']}"
            if smb_creds.get('domain'): auth_args += f",smbdomain={smb_creds['domain']}"
            script_cmd.extend(["--script-args", auth_args])
    elif 'ftp' in service_name:
        script_cmd = ["--script", "ftp-anon,ftp-syst"]
        script_name_for_file = "ftp-enum"
    elif 'smtp' in service_name:
        script_cmd = ["--script", "smtp-commands,smtp-open-relay"]
        script_name_for_file = "smtp-relay"
    elif 'domain' in service_name or 'dns' in service_name:
        script_cmd = ["--script", "dns-recursion,dns-service-discovery"]
        script_name_for_file = "dns-enum"
    elif any(x in service_name for x in ['printer', 'jetdirect', 'hp', 'xerox', 'zebra']):
        script_cmd = ["--script", "pjl-ready-message"]
        script_name_for_file = "pjl-info"
    elif 'ipp' in service_name or 'cups' in service_name:
        script_cmd = ["--script", "cups-info"] 
        script_name_for_file = "cups-info"
    elif 'snmp' in service_name:
        script_cmd = ["--script", "snmp-info,snmp-sysdescr,snmp-processes"]
        script_name_for_file = "snmp-info"
    elif 'ldap' in service_name:
        script_cmd = ["--script", "ldap-rootdse"]
        script_name_for_file = "ldap-info"
    elif 'memcached' in service_name:
        script_cmd = ["--script", "memcached-info"]
        script_name_for_file = "memcached-info"
    elif 'elasticsearch' in service_name:
        script_cmd = ["--script", "elasticsearch-info"]
        script_name_for_file = "elasticsearch-info"
    elif 'rsync' in service_name:
        script_cmd = ["--script", "rsync-list-modules"]
        script_name_for_file = "rsync-modules"
    elif 'ajp' in service_name:
        script_cmd = ["--script", "ajp-methods,ajp-headers"]
        script_name_for_file = "ajp-info"
    elif 'mysql' in service_name:
        script_cmd = ["--script", "mysql-info,mysql-empty-password"]
        script_name_for_file = "mysql-info"
    elif 'postgresql' in service_name or 'pgsql' in service_name:
        script_cmd = ["--script", "pgsql-info"]
        script_name_for_file = "pgsql-info"
    elif 'ms-sql-s' in service_name or 'ms-sql' in service_name:
        script_cmd = ["--script", "ms-sql-info,ms-sql-ntlm-info"]
        script_name_for_file = "mssql-info"
        if smb_creds and smb_creds.get('username'):
            auth_args = f"mssql.username={smb_creds['username']},mssql.password={smb_creds['password']}"
            if smb_creds.get('domain'): auth_args += f",mssql.domain={smb_creds['domain']}"
            script_cmd.extend(["--script-args", auth_args])
    elif 'mongodb' in service_name:
        script_cmd = ["--script", "mongodb-info,mongodb-databases"]
        script_name_for_file = "mongodb-info"
    elif 'redis' in service_name:
        script_cmd = ["--script", "redis-info"]
        script_name_for_file = "redis-info"
    elif 'nfs' in service_name:
        script_cmd = ["--script", "nfs-showmount,nfs-ls,nfs-statfs"]
        script_name_for_file = "nfs-enum"
    elif 'vnc' in service_name:
        script_cmd = ["--script", "vnc-info,vnc-title"]
        script_name_for_file = "vnc-info"
    elif 'telnet' in service_name:
        script_cmd = ["--script", "telnet-encryption,banner"]
        script_name_for_file = "telnet-info"
    else:
        return ip_to_scan, port_to_scan, "skipped_no_script", f"No script for service '{service_name}'"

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


def process_single_target(target_subnet_or_ip, cli_args, main_output_dir_path, current_log_instance, smb_creds):
    global log
    log = current_log_instance 

    sanitized_target_name = re.sub(r'[^\w\-.]', '_', target_subnet_or_ip) 
    sanitized_scan_title = re.sub(r'[^\w\-.]', '_', cli_args.scan_title)
    
    print_blue(f"\n--- Starting Analysis of {target_subnet_or_ip} ---")
    log.info(f"Target Start: {target_subnet_or_ip}")

    results_agg = {
        "phase3_target_ips": [], "open_ports_found": set(), "phase4_target_ips": [],
        "phase4_summary": {'success': 0, 'skipped_exists': 0, 'skipped_no_ports': 0, 'warning_down': 0, 'failed': 0},
        "phase5_summary": {'success': 0, 'skipped_exists': 0, 'skipped_no_script': 0, 'failed': 0}
    }

    # --- Phase 1: Discovery ---
    phase1_basename = f"{sanitized_scan_title}_{sanitized_target_name}_phase1_Top{cli_args.top_ports}Ports"
    phase1_xml = main_output_dir_path / f"{phase1_basename}.xml"
    phase1_gnmap = main_output_dir_path / f"{phase1_basename}.gnmap"
    phase1_gnmap_path = None

    if not cli_args.force_overwrite and phase1_xml.exists():
        print_purple(f"[*] Phase 1 Skipped: {phase1_xml.name} exists.")
        phase1_gnmap_path = str(phase1_gnmap) if phase1_gnmap.exists() else None
    else:
        # Removed --max-hostgroup to allow Nmap to dynamically scale for speed
        p1_cmd = ["nmap", "-sS", "-T4", "--max-retries", "1", "--max-rtt-timeout", "300ms", "--host-timeout", "3m", "-n", "-Pn", target_subnet_or_ip, "--top-ports", str(cli_args.top_ports), "-oA", str(main_output_dir_path / phase1_basename)]
        try:
            # capture_output=False is crucial here to prevent STDOUT buffering large subnets
            run_command(p1_cmd, cwd=str(main_output_dir_path), description=f"Phase 1: Discovery {target_subnet_or_ip}", capture_output=False)
            if phase1_gnmap.exists(): phase1_gnmap_path = str(phase1_gnmap)
            else: log.error("Phase 1 output missing"); return None
        except Exception as e: log.error(f"Phase 1 failed: {e}"); return None

    # Passed as file path to prevent strings from living in RAM
    phase1_filtered_ips = parse_gnmap_filter_no_open(phase1_gnmap_path, cli_args.ignore_port)
    print_green(f"    Phase 1: {len(phase1_filtered_ips)} hosts active (filtered).")

    # --- Phase 2: Ping Sweep (Optional) ---
    phase2_live_ips = set()
    if not cli_args.skip_ping_sweep:
        p2_basename = f"{sanitized_scan_title}_{sanitized_target_name}_phase2_PingSweep"
        p2_xml = main_output_dir_path / f"{p2_basename}.xml"
        p2_gnmap = main_output_dir_path / f"{p2_basename}.gnmap"
        
        if not cli_args.force_overwrite and p2_xml.exists():
            print_purple(f"[*] Phase 2 Skipped: {p2_xml.name} exists.")
            if p2_gnmap.exists(): phase2_live_ips = parse_gnmap_live_hosts(str(p2_gnmap))
        else:
            p2_cmd = ["nmap", "-sn", "-T4", "-n", target_subnet_or_ip, "-oA", str(main_output_dir_path / p2_basename)]
            try:
                run_command(p2_cmd, cwd=str(main_output_dir_path), description=f"Phase 2: Ping Sweep {target_subnet_or_ip}", capture_output=False)
                if p2_gnmap.exists(): phase2_live_ips = parse_gnmap_live_hosts(str(p2_gnmap))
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
    if cli_args.phase3.lower() != 'skip':
        p3_basename = f"{sanitized_scan_title}_{sanitized_target_name}_phase3_PortDisco"
        p3_xml = main_output_dir_path / f"{p3_basename}.xml"
        p3_gnmap = main_output_dir_path / f"{p3_basename}.gnmap"

        if not cli_args.force_overwrite and p3_xml.exists():
            print_purple(f"[*] Phase 3 Skipped: {p3_xml.name} exists.")
            if p3_gnmap.exists(): phase3_gnmap_path = str(p3_gnmap)
        else:
            p3_targets_file = main_output_dir_path / f"{p3_basename}_targets.tmp"
            with open(p3_targets_file, 'w') as f: f.write("\n".join(ips_for_phase3))
            
            p3_args = shlex.split(cli_args.phase3) if cli_args.phase3 != "-p-" else ["-p-"]
            # Removed --max-hostgroup to allow Nmap to dynamically scale for speed
            p3_cmd = ["nmap", "-sS", "-Pn", "-n", "-T4", "--min-rate", "800", "-iL", str(p3_targets_file)] + p3_args + ["-oA", str(main_output_dir_path / p3_basename)]
            
            try:
                run_command(p3_cmd, cwd=str(main_output_dir_path), description=f"Phase 3: Port Scan on {len(ips_for_phase3)} IPs", capture_output=False)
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
    
    # --- Phase 4: Deep Service Scan ---
    phase4_xml_files = [] 
    if ips_for_p4:
        print_blue(f"\n[+] Phase 4: Deep Service Scan on {len(ips_for_p4)} IPs ({source_name} results)")
        
        # We now pass exact target port list via closure rather than forcing run_deep_scan to do I/O
        completed = 0
        total = len(ips_for_p4)
        
        with ThreadPoolExecutor(max_workers=cli_args.parallel_scans) as executor:
            # Yield approach rather than dict comprehension to save overhead
            futures = {
                executor.submit(run_deep_scan, ip, main_output_dir_path, sanitized_scan_title, all_hosts_ports_dict.get(ip, [])): ip 
                for ip in ips_for_p4
            }
            for future in as_completed(futures):
                completed += 1
                ip = futures[future]
                try:
                    res_ip, status, msg, xml_path = future.result()
                    results_agg["phase4_summary"][status] = results_agg["phase4_summary"].get(status, 0) + 1
                    
                    if xml_path and (status == "success" or status == "skipped_exists"):
                        phase4_xml_files.append(xml_path)

                    if completed % 5 == 0 or completed == total:
                        print(f"\r    Progress: {completed}/{total} ({int(completed/total*100)}%)", end="")
                        sys.stdout.flush()
                except Exception as e:
                    log.error(f"Phase 4 Future Err {ip}: {e}")
                    results_agg["phase4_summary"]['failed'] += 1
            
            # Explicit delete of futures map
            del futures
        print() 
    else:
        print_yellow("    Skipping Phase 4: No IPs with open ports.")

    # --- Phase 5: Targeted NSE Scans ---
    nse_targets = []
    print_blue("\n[+] Phase 5: Identifying Targeted NSE Candidates...")
    for xml_f in phase4_xml_files:
        services = parse_xml_services(xml_f)
        nse_targets.extend(services)
    
    if nse_targets:
        print_green(f"    Found {len(nse_targets)} service/port combinations to check with NSE.")
        print_blue(f"    Running Phase 5 Targeted Scans ({cli_args.parallel_scans} threads)...")
        
        nse_func = partial(run_targeted_nse, 
                           output_dir_path=main_output_dir_path,
                           sanitized_scan_title_as_prefix=sanitized_scan_title,
                           smb_creds=smb_creds)
        
        completed_nse = 0
        total_nse = len(nse_targets)
        
        with ThreadPoolExecutor(max_workers=cli_args.parallel_scans) as executor:
            futures = {executor.submit(nse_func, tgt): tgt for tgt in nse_targets}
            for future in as_completed(futures):
                completed_nse += 1
                try:
                    ip, port, status, msg = future.result()
                    results_agg["phase5_summary"][status] = results_agg["phase5_summary"].get(status, 0) + 1
                    
                    if status == "success":
                        log.info(f"P5 Success: {ip}:{port} -> {msg}")
                    elif status == "failed":
                        print_red(f"    P5 Fail: {ip}:{port} - {msg}")

                    if completed_nse % 5 == 0 or completed_nse == total_nse:
                         print(f"\r    NSE Progress: {completed_nse}/{total_nse} ({int(completed_nse/total_nse*100)}%)", end="")
                         sys.stdout.flush()
                except Exception as e:
                    log.error(f"Phase 5 Future Err: {e}")
            del futures
        print()
        
        print_blue("    Phase 5 Summary:")
        for k, v in results_agg["phase5_summary"].items():
            if v > 0: print(f"      {k}: {v}")
    else:
        print_yellow("    Skipping Phase 5: No services identified from Phase 4.")

    return results_agg

def main():
    global log 

    parser = argparse.ArgumentParser(formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("-s", "--scan-title", help="Unique name for this scan.")
    parser.add_argument("-L", "--host-list", help="File with target subnets/IPs.")
    parser.add_argument("-t", "--top-ports", type=int, default=1000, help="Top ports for Phase 1.")
    parser.add_argument("-i", "--ignore-port", type=int, default=None, help="Ignore host if only this port is open (P1).")
    parser.add_argument("--skip-ping-sweep", action="store_true", help="Skip Phase 2.")
    parser.add_argument("--phase3", default="-p-", help="Phase 3 port spec or 'skip'.")
    parser.add_argument("-j", "--parallel-scans", type=int, default=20, help="Parallel threads for P4/P5.")
    parser.add_argument("-o", "--output-dir", default=".", help="Base output directory.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging.")
    parser.add_argument("-f", "--force-overwrite", action="store_true", help="Force overwrite existing files.")
    
    parser.add_argument("--smb-user", help="Username for SMB/MSSQL NSE scripts.")
    parser.add_argument("--smb-pass", help="Password for SMB/MSSQL NSE scripts.")
    parser.add_argument("--smb-domain", help="Domain for SMB/MSSQL NSE scripts.")

    args = parser.parse_args()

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
    for i, target in enumerate(targets):
        process_single_target(target, args, main_scan_output_dir, log, smb_creds)
        
        # Explicit garbage collection mitigates Python's delayed cleanup on long-running loops
        # This acts as a firewall against memory creep when scanning 65,000+ subnets
        gc.collect() 
        
    print_green("\n--- ALL TASKS COMPLETE ---")
    log.info("Campaign Complete")
    logging.shutdown()

if __name__ == "__main__":
    main()
