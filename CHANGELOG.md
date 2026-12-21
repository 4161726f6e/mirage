## [Unreleased]

### Added
- `mirage validate RUN...`: checks that every generated Suricata and Sigma rule loads in its
  engine and fires on the run's own capture and logs, per rule and per ATT&CK technique,
  using the PCAPNG and log labels as ground truth. Reports false positives, fields a rule
  uses that the log lacks, and missing engines (as SKIPPED, never passed). Optional extra
  `pip install ".[validate]"` adds pySigma. See docs/detection_outputs.md.
- GitHub Actions CI (`.github/workflows/ci.yml`): tests on Python 3.10–3.13 with Suricata
  installed, and a `validate-rules` job that generates an APT29 run and a generic run and
  runs `mirage validate --require suricata,sigma` on them.

### Fixed
- Generated `.sigma.yml` files are now valid YAML and load in pySigma. Multi-line
  detection selections were indented inconsistently, which made every rule with
  more than one field fail to parse.
- SPECIFIC and GENERIC rules for a TTP are now separate YAML documents; they
  previously shared one document, so the GENERIC rule overwrote the SPECIFIC one.
- Threshold rules (T1110.001, T1558.003, T1621) use Sigma correlation rules
  (`event_count`) instead of the deprecated `|count() by` syntax inside the selection.
- Raw-IP and DNS-tunnel regexes now emit `\d` / `\.` instead of a doubled backslash,
  which matched a literal backslash instead of a digit or dot.
- README and quickstart no longer say `pip install mirage`, which installs an
  unrelated PyPI package; they install from the GitHub repository instead.

## [1.2.2] — 2026-06-11

### Added
- `--output-dir DIR` flag: all output files (PCAPNG, JSON, PDF, Sigma, Suricata,
  Zeek logs, Windows events) are written to `DIR/<basename>` instead of the
  current working directory.  The directory is created automatically, including
  any parent directories.  Works with both the standard and `--blend-pcap` paths.

### Examples
```bash
# All outputs land in ./results/
mirage --mode both --users 100 --threat-actor APT29 \
       --output exercise.pcapng --output-dir results/

# Nested directory created automatically
mirage --mode both --output run1.pcapng --output-dir /mnt/share/exercises/week12/
```

## [1.2.1] — 2026-06-11

### Fixed
- All output file writes now specify `encoding='utf-8'` explicitly.
  On Windows, Python defaults to the system code page (e.g. cp1252) which
  cannot encode the box-drawing characters (═, —) used in Sigma rule file
  headers, causing `UnicodeEncodeError` when generating detection outputs.

## [1.2.0] — 2026-06-11

### Performance
- **35–40% overall speedup** for typical runs (40 users, 1800s: 30s → 8s;
  100 users, 1800s: 48s → 18s).  No change to output quality or packet count.
- Replaced `PcapNgWriter` with `_write_pcapng_fast`: a direct `struct.pack`
  PCAPNG writer that accepts pre-serialised raw bytes, making the file-write
  step essentially free (0.002s vs 0.29s per 100 packets).
- Added `_eth_ip_tcp()` and `_eth_ip_udp()` fast raw-byte packet builders that
  construct correct Ethernet/IP/TCP(UDP) frames at ~0.005ms/pkt vs scapy's
  ~0.4ms/pkt (80× faster).
- Added `raw_bytes` slot to `LabeledPacket` and `_cached_raw` attribute on
  scapy packet objects.  `write_pcapng` uses whichever is available, calling
  `bytes(pkt)` only as a fallback for complex protocol packets.
- Patched `_tcp_fin`, `gen_tls`, `gen_http`, `gen_ssh`, `gen_smb`, `gen_http2`,
  `gen_tls_resumed`, `gen_ldap`, `gen_kerberos`, and related benign generators
  to build PSH-ACK and FIN/ACK data packets via the raw-byte path.
- Attack generators (Nmap, EternalBlue, Mimikatz, etc.) remain on the scapy
  path — their protocol-specific field values and checksums benefit from
  scapy's high-level API.

## [1.1.1] — 2026-06-11

### Fixed
- Switched build backend from `setuptools` to `hatchling`. On Python 3.14
  (and some minimal Python 3.12+ environments), `setuptools` is no longer
  bundled by default, causing `pip install` to fail with
  `BackendUnavailable: Cannot import 'setuptools.build_meta'`. `hatchling`
  ships as part of pip itself and requires no separate pre-install step.
- CI matrix extended to Python 3.13 and 3.14.

# Changelog

## [1.1.0] — 2026-06-10

### Added
- **Windows Event Log + Sysmon generation** (`_events.json`, `_sysmon.json`): correlated endpoint
  events for 13 TTPs, with timestamps aligned to network events and `correlation_id` cross-reference
  fields for Splunk/Elastic/Sentinel pivot workflows
- **Sigma rule generation** (`generate_sigma_rules`): two variants per TTP — SPECIFIC (capture IPs)
  and GENERIC (TTP-class, production-ready), with accurate logsource mapping and false-positive guidance
- **Suricata rule generation** (`generate_suricata_rules`): protocol-accurate byte-pattern rules,
  SIDs 9000000+ (specific) and 9000100+ (generic)
- **Zeek log export** (`export_zeek_logs`): five TSV files (conn, dns, http, ssl, notice) with
  non-standard `label`/`mitre_phase`/`mitre_ttp` columns for SIEM training
- **Named threat actor profiles**: APT29, Lazarus, FIN7, VoltTyphoon, LAPSUS$ with CTI-grounded
  TTP chains, beacon intervals, and C2 domain patterns
- **YAML playbook system** (`load_playbook`, `load_all_playbooks`, `execute_playbook_chain`):
  external actors via `--playbooks-dir`; zero Python required for new actors
- **`--list-actors`** flag: enumerate all available profiles (built-in + external)
- **`--no-detections`** flag: skip detection artifact generation for faster runs
- New generators: `gen_ldap_recon`, `gen_dcsync`, `gen_wmi_exec`, `gen_mfa_fatigue`,
  `gen_slow_dns_c2`, `gen_c2_https_slow`
- Threat actor name now visible on PDF cover page, Simulation Overview table,
  Key Attack Actors table, and reproducibility command

### Fixed
- All `pcap_generator_v2.py` stale references replaced with `v4`
- Deprecated `datetime.utcnow()` / `utcfromtimestamp()` → timezone-aware equivalents
- `PcapNgWriter` wrapped in `try/finally` to prevent partial-write on exception
- `T1210`, `T1563.002`, `T1557.001` added to Windows event dispatch table
- Module-level stdlib imports (`re`, `datetime`, `uuid`, `hashlib`) prevent per-call overhead
- `inject_retransmissions` / `inject_delayed_acks` `PcapNgWriter` bare except → `except Exception`

## [1.0.0] — 2025-12-01

Initial release with 49 protocol generators, 5-subnet enterprise topology,
session chain model, diurnal traffic shaping, and blend mode.
