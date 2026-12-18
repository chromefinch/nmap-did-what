# VibeScan.py — Architecture & Theory

`VibeScan.py` is a 5-phase reconnaissance pipeline backed entirely by `nmap`. It reads a
host-list file (individual IPs, subnets, or CIDR blocks, one per line) and runs the **same**
5-phase pipeline once per line. Nothing is shared between targets — each target is a
self-contained run, and the loop in `main()` (`process_single_target`, line 370) drives them
sequentially, calling `gc.collect()` after each (line 622).

```
Phase 1            Phase 2            Phase 3            Phase 4            Phase 5
top-ports SYN   →  ping sweep    →   port scan     →   deep -A scan  →   targeted NSE
(gnmap)            (gnmap)            (gnmap)            (per-host xml)   (per-service xml)
   │                 │                 │                   │                 │
   └──── live/filtered hosts ─────────┴────────────────────► shared set ─────┘
```

Everything below is derived from the current source. The dominant cost is Nmap invocations;
`organicScan.py` (the companion front-end) exists to prune the *target list* before Phase 1,
so empty subnets never reach the expensive phases.

---

## 1. Command-line interface (`main`, line 561)

`main()` is the entry point. It uses argparse with
`argparse.ArgumentDefaultsHelpFormatter`, so every default shows in `--help`.

| Flag | Long form | Default | Meaning |
|------|-----------|---------|---------|
| Scan title | `-s`, `--scan-title` | `None` → prompt | Name of the scan; also the output folder. |
| Host list | `-L`, `--host-list` | `None` → prompt | File of hosts/subnets (one per line). |
| Top ports | `-t`, `--top-ports` | `1000` | Number of common ports for Phase 1. |
| Ignore port | `-i`, `--ignore-port` | `None` | Drop a host from P1 if its only open port is this. |
| Skip ping | `--skip-ping-sweep` | `False` | Skip Phase 2 liveness sweep. |
| Phase 3 ports | `--phase3` | `"-p-"` | Phase 3 port spec (`-p-` = top ports); or `skip`. |
| Parallel | `-j`, `--parallel-scans` | `20` | Concurrent worker threads for Phase 4 & 5. |
| Output dir | `-o`, `--output-dir` | `"."` | Root directory for results. |
| Verbose | `-v`, `--verbose` | `False` | DEBUG-level logging. |
| Force | `-f`, `--force-overwrite` | `False` | Re-run phases even if output exists. |
| SMB creds | `--smb-user` / `--smb-pass` / `--smb-domain` | — | Credentials threaded into Phase 5 SMB/MSSQL NSE. |

If `-s` or `-L` are not supplied, `main()` prompts interactively
(`prompt_user`, line 43, with `is_not_empty` / `is_valid_path` validation).

Output root: `Path(output_dir).resolve() / scan_title` (line 591). The scan title and target
names are sanitised with `re.sub(r'[^\w\-.]', '_', …)` (lines 374-375) so they are safe as
filenames.

---

## 2. Global state

```python
log = None   # module-global logger, assigned per target in process_single_target (line 372)
```

`log` is set at the top of `process_single_target` (`log = current_log_instance`) and read by
`run_command`, the parse helpers, and the phase runners. This avoids threading the logger
through every call. Color console output (`print_green`/`print_yellow`/`print_red`/`print_blue`/
`print_purple`, lines 37-41) goes straight to stdout, not the logger.

---

## 3. Output & logging

- **Console** (human-facing): `print_color` (line 34) + the `print_*` shorthands, using
  `colorama` (`Fore`/`Style`) with an inline `DummyColor` fallback if colorama is missing
  (lines 19-29). Progress bars use `\r` carriage returns (lines 501, 546).
- **Logger** (record of events): `logging` to `"{scan_title}_main_scan.log"` inside the output
  dir (lines 597-603). `run_command` (line 68) logs every `nmap` invocation (`EXEC:`), and caps
  captured stdout to 2000 chars to avoid memory bloat (line 94).

---

## 4. Helper layer (lines 68-223)

### Command execution — `run_command` (line 68)
`subprocess.Popen` wrapper. `capture_output=False` routes Nmap's massive stdout to
`DEVNULL` for bulk sweeps (prevents RAM filling); `True` keeps output for single-host scans.
Raises `subprocess.CalledProcessError` when `check=True` and the process fails.

### GNMAP parsers (lines 110-177) — all stream the file line-by-line
`nmap -oG` (grepable) output is the intermediate representation. A `Host: <ip>` line is matched
with `^Host:\s+([\d.:a-fA-F]+)`; ports are matched with
`(\d+)/(?:open|open\|filtered)`.

- `parse_gnmap_live_hosts` — IPs whose status is `Up`.
- `parse_gnmap_all_hosts_ports` — `{ip: sorted[ports]}` dict (built once; feeds Phase 4).
- `parse_gnmap_filter_no_open(host, ignore_port)` — IPs with open ports, minus the
  `ignore_port` single-port case. **This is the working set after Phase 1.**
- `parse_gnmap_all_open_ports` — aggregated sorted open ports across the whole file.

### XML parser — `parse_xml_services` (line 179)
`ET.iterparse` over Phase 4 XML, `elem.clear()` after each `host` (line 217) to hold memory
down on huge trees. Yields `{ip, port, service}` for every **open** port, prefixing `ssl/` when
`service tunnel="ssl"`.

---

## 5. The 5 phases — `process_single_target` (line 370)

Runs once per target. All phase outputs live under the scan output dir, named
`{scan_title}_{target}_phase{N}_…`. Each phase checks for existing output and skips on
re-run unless `--force-overwrite` (this is what makes long campaigns resumable).

### Phase 1 — Top-ports SYN discovery (line 397)
`nmap -sS -T4 --max-retries 1 --max-rtt-timeout 300ms --host-timeout 3m -Pn -n <target>
--top-ports <N> -oA …`. `-Pn` skips host discovery (treats everything as up), so this is a
fast port surface scan of the whole target. Result: `phase1_filtered_ips` = hosts with open
ports (via `parse_gnmap_filter_no_open`, with `--ignore-port`).

### Phase 2 — Ping sweep (line 420, optional)
`nmap -sn -T4 -n <target> -oA …`. Only runs unless `--skip-ping-sweep`. Result:
`phase2_live_ips` (hosts marked `Up`). Skipped / cached the same way as Phase 1.

### Merge for Phase 3 (line 428)
`ips_for_phase3 = sorted(phase1_filtered_ips ∪ phase2_live_ips)`. If empty, the run stops here
("No live IPs found").

### Phase 3 — Port scan (line 450)
Builds a temp `-iL` targets file of `ips_for_phase3`, then
`nmap -sS -Pn -n -T4 --min-rate 800 -iL <file> <phase3 args> -oA …` (default `phase3` = `-p-`,
i.e. the top ports). Temp file is unlinked in a `finally`. Result: `phase3_gnmap` (falls back to
`phase1_gnmap` if Phase 3 is `skip`).

### Phase 4 — Deep service scan (line 484)
Uses `all_hosts_ports_dict` to pick only IPs that actually have open ports (`ips_for_p4`), then
fans out `run_deep_scan` across a `ThreadPoolExecutor(max_workers=parallel_scans)`.

`run_deep_scan` (line 225): `nmap -A -T4 --max-retries 3 --max-rtt-timeout 300ms
--host-timeout 15m -Pn -p <exact ports> <ip> -oA …`. `-A` gives OS/version/script/aggressive
detection on the *specific* open ports. Skips if output already exists. Returns
`(ip, status, msg, xml_path)`; statuses: `success` / `skipped_exists` / `skipped_no_ports` /
`warning_down` / `failed`.

### Phase 5 — Targeted NSE (line 513)
Parses each Phase 4 XML (`parse_xml_services`) → a list of `{ip, port, service}` targets.
`run_targeted_nse` (line 254) picks an NSE script bundle by service name
(http/https, ssh, rdp, smb, ftp, smtp, dns, snmp, mysql, mssql, redis, vnc, …) and runs
`nmap -Pn -n -p <port> --script <bundle> --script-timeout 2m --host-timeout 5m <ip> -oA …`,
again via a thread pool. SMB/MSSQL bundles accept `--smb-user`/`--pass`/`--domain` script args.

---

## 6. Parallelism & orchestration

- Phases 4 and 5 use a `ThreadPoolExecutor` of `-j` (default 20) workers — each worker is a
  separate blocking `nmap` process, so threads (not `multiprocessing`) are the right tool for
  I/O-bound subprocess launches.
- Phases 1-3 are **sequential** Nmap invocations over the whole target (Nmap itself parallelises
  internally via rate/timeout flags), so they don't use the thread pool.
- Strict ordering: 1 → 2 → (merge) → 3 → 4 → 5, each consuming the previous phase's set.
- The top-level loop in `main` (line 617) is **sequential per target** with an explicit
  `gc.collect()` between targets (line 622) to counter memory creep over 65k+ subnets.

---

## 7. Design observations (relevant to `organicScan.py`)

- **Reuse surface** (stable helpers worth importing / mirroring):
  - `run_command(...)` — Nmap invocation wrapper (output-capture semantics).
  - `parse_gnmap_*` — the GNMAP parsing helpers and `{ip: ports}` builder.
  - `parse_xml_services(...)` — streaming service extraction.
  - `process_single_target(...)` — the full 5-phase run.
  - `main()` / `prompt_user()` — argparse + interactive prompts.

- **Cost profile**: the pipeline treats every target identically. On a `/8` the target list is
  ~16.7M addresses, almost all empty — so the bottleneck is *scanning dead space*, not the
  scan logic. Nmap cost scales with `#targets × #phases × #concurrent-ports`. An upstream
  filter that removes empty subnets is the single biggest win.

- **What `organicScan.py` adds**: a DNS/topology discovery front-end that runs *before* Phase 1.
  It starts at the current subnet, finds DNS servers, dumps their zones for hostnames and other
  subnets, probes gateways/edge IPs, and builds a **refined subnet list** — only then handing
  that list to the VibeScan 5-phase pipeline. Empty subnets are never scanned.

- **Safety boundary**: VibeScan never rate-limits DNS and trusts Nmap's output. A DNS-driven
  front-end must add rate-limiting (a /8 PTR sweep can crush a DNS server — see the companion
  doc) and throttle concurrency.

- **Final tracking report** (`organicScan.py`): every run stamps a `RunStats` container —
  `load_subnet_list(..., stats=…)` records the input-file status (lines read / valid / IPv6 /
  malformed / `/24`s expanded, list mode), and `organic_spread(..., stats=…)` records the
  discovery activity (DNS servers, inferred domain, reverse-swept `/24`s, PTR hits,
  gateway-routed, and the optional TTL probed + hop budget + revived counts) plus a
  `finalize()` of the Hot/Warm/Cold classification and how many subnets were handed to VibeScan.
  `RunStats.render()` prints the report at the end of `main()` (always to console; `--report-file`
  also writes it), giving an auditable trail of what the run found and what it scanned.
