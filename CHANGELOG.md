## [1.5.0] — 2026-12-23

How robust are your rules? `mirage evade` disguises each attack step the way operators do
(31 network evasion forms) and scores which of your Suricata and Sigma rules still catch it.
Kerberos, SMB2, DCE/RPC and TLS packets are now built to their specifications, so Zeek,
Suricata and Wireshark decode them the way they decode real traffic.

### Added
- **Network evasion forms** (`mirage/evasion.py`): 31 disguises of attack steps that public
  tooling and reported intrusions use — a beacon on a new server name, with no SNI, on port
  8443, or from a Go TLS client; HTTP C2 with a domain Host header, POST check-ins, a long
  sleep or port 8080; DNS tunnelling in hex, short labels, CNAME records or low-and-slow;
  HTTPS exfil in small chunks, on 8443 or with server replies; AES, slow or TCP Kerberoasting;
  the LSA pipe reached as `\PIPE\lsass`; a renamed PsExec service or service control over RPC
  on a dynamic TCP port; polite or connect() scans; a slow ping sweep; cookieless or slow RDP;
  brand-subdomain, typosquat or other-brand phishing lookalikes; slow MFA push bombing; and
  LDAP enumeration over LDAPS. Each decodes cleanly in Zeek, Suricata and Wireshark.
- **`mirage --evasion FORM`** and **`--list-evasions`**: generate a disguised run (repeatable /
  comma-separated), with each disguised step labelled `evasion=<form>` in its PCAPNG comment and
  recorded on the run manifest.
- **`mirage evade`**: score Suricata and Sigma rules — a run's own, or yours via `--rules` —
  against every form that applies to a run, reporting per-rule and per-technique robustness and
  any blind spot (a form after which no rule catches the technique). Output: text, JSON, CSV,
  Markdown and JUnit; `--fail-under` and `--fail-on-blind-spots` for CI. Reuses `mirage test`'s
  rule loading and `mirage validate`'s matchers. See `docs/network-evasion.md`.
- The Zeek log export now recognises HTTP and TLS by their payload on any TCP port, not only
  80 and 443, so rules that read `http.log`/`ssl.log` are scored fairly when a form moves a port.

### Changed
- New `mirage/wire.py` builds the protocols to their specifications: Kerberos in DER
  (AS-REQ, pre-auth KRB-ERROR, AS-REP, TGS-REQ/REP, AP-REQ/REP), SPNEGO with Kerberos or
  NTLMSSP (NTLMv2, with MIC), SMB 3.1.1 (negotiate contexts, session setup, tree connect,
  create, read, write, IOCTL, close, logoff), DCE/RPC with NDR stubs, TLS 1.2 and 1.3
  (Chromium and SChannel ClientHellos, certificate chains, PSK resumption, 0-RTT) and
  X.509 certificates with fictional issuers. TCP conversations have ordered timestamps,
  consistent sequence and ACK numbers, MSS-sized segments and a clean close.
- Benign traffic: a Windows logon is AS-REQ, KDC_ERR_PREAUTH_REQUIRED, AS-REQ with
  PA-ENC-TIMESTAMP, AS-REP and two service tickets; file access is SMB 3.1.1 with Kerberos
  authentication that opens and reads or saves a file; HTTPS, HTTP/2 and IMAPS do full TLS
  handshakes (TLS 1.3 mostly, TLS 1.2 with certificates for internal servers).
- Attack steps: Kerberoasting asks only for RC4 tickets and gets RC4 service tickets;
  pass-the-hash is a full NTLMSSP exchange as the pivot's user from its workstation, then
  an ADMIN$ connect; the lsarpc step opens the pipe, binds and calls LsarOpenPolicy2 and
  LsarEnumerateAccounts; PsExec writes a PE service binary to ADMIN$ and calls
  OpenSCManagerW, CreateServiceW and StartServiceW over svcctl; DCSync asks the endpoint
  mapper on TCP 135 for DRSUAPI and runs a Kerberos-sealed DRSBind/DRSGetNCChanges on the
  port it returns (it was raw DCE/RPC on port 445); C2 beacons use TLS 1.2 with a
  self-signed certificate; exfiltration uploads resume the C2's TLS 1.3 session.
- TCP: a SYN-ACK carries timestamps only when the SYN did; delayed ACKs no longer move
  past the sender's next segment; the duplicate ACKs before an injected retransmission
  carry the receiver's own sequence number and window (they were random).
- The C2 IOC rules (Suricata and Sigma) also match the beacon's server name, since
  phishing and exfiltration reach the same address over TLS.
- Two builds with one seed in one process now give the same capture (per-run caches are
  cleared when a build starts).
- Results on seed 42 (generic chain and five actors): `mirage validate` still passes all
  195 rules; the GENERIC one-way upload rule no longer matches benign uploads (a real TLS
  server sends its certificate, so the connection is not one-way).
- The same seed gives different output than 1.4.0 (new random draws). Captures are about
  twice as large (the README APT29 run: 2.7 MB to 6.2 MB) and generation is about 50% slower
  (7.6 s to 11.4 s), from real file reads, certificates and handshakes.

### Tests
- `tests/test_wire.py`: structure tests for every message type, TCP consistency tests for
  every rebuilt generator, and decoding tests that run TShark, Suricata and Zeek (each
  skipped when missing; Zeek can run from Docker with `MIRAGE_ZEEK_IMAGE`).
- CI job that installs TShark and Suricata and runs Zeek from its Docker image to decode a
  generated capture.
- `tests/test_evasion.py`: catalog checks, each form changes its traffic and is recorded,
  evaded captures decode in TShark with no malformed packet, and `mirage evade` finds the
  AES Kerberoast blind spot. A CI job runs `mirage evade` on the generic chain and APT29.

## [1.4.0] — 2026-12-21

Test your own detection rules against Mirage. `mirage test` runs your Suricata and Sigma
rules on labelled runs and reports what each rule catches, where it is noisy and which
techniques nothing catches, locally or as a GitHub Action.

### Added
- `mirage test --rules PATH ...`: runs your own Suricata and Sigma rules against Mirage
  runs (generated from built-in actors or your playbooks with a fixed seed, or read from
  disk) and reports, per rule and per ATT&CK technique, what each rule caught, its hits on
  benign traffic, and the executed techniques nothing caught. Prints a technique-by-rule
  matrix; writes JSON, CSV, Markdown (job summary), JUnit and SARIF 2.1.0. An expectations
  file (`--expect`) pins what each rule must catch or must not fire on, and `must_catch`
  techniques. Lists the log sources and log fields your rules need that Mirage does not
  produce, so a miss Mirage can't show is not mistaken for a broken rule. See
  docs/test-your-rules.md.
- `action.yml`: a GitHub Action that installs Suricata and Mirage and runs `mirage test`.
- `examples/test-rules/`: example team rules (some catch, one noisy, one that misses
  although its technique runs, two that should miss) with an expectations file. CI runs
  the action on them.

### Packaging
- `.github/workflows/publish.yml`: publishing a GitHub release uploads the sdist and wheel
  to PyPI with trusted publishing (no API token stored). It can also be run by hand from
  the Actions tab.

### Changed
- `mirage validate`: Sigma rules with the `windash` modifier (and other value expansions)
  are evaluated instead of reported as unsupported; Sigma's generic Windows log
  categories (`process_creation`, `process_access`, `network_connection`, ...) map to the
  matching Sysmon events; Suricata rules tagged `mitre_technique_id` (ET style) get their
  technique; each rule result records its hits per technique (`hits_by_ttp` in the JSON).

## [1.3.0] — 2026-12-21

The first release on PyPI, as `mirage-pcap`. On the generic chain and all five built-in
actors, every rule Mirage writes now loads and fires on its own run, and `mirage validate`
checks that for any run.

### Packaging and getting started
- Published on PyPI as `mirage-pcap` (the name `mirage` belongs to an unrelated JWST
  simulator). The command and the import name stay `mirage`.
- `pyproject.toml`: project links point to github.com/4161726f6e/mirage (they said
  YOUR_ORG), and the description says what a run contains.
- The wheel contains only the `mirage` package. Before, it also put a top-level
  `playbooks/` folder into site-packages and copied the playbooks under the install
  prefix; neither copy was read by Mirage. The sdist still ships `playbooks/`, `docs/`,
  `examples/` and `tests/`.
- `Dockerfile`: an image with Mirage, pySigma, Zeek 9, Suricata and TShark, running as
  an unprivileged user, so one `docker run` can generate a run, validate it and read it
  with real Zeek. CI builds it and runs those commands on every commit.
- CI also builds the sdist and wheel, runs `twine check`, and installs the wheel in a
  clean environment.
- README leads with a 60-second demo, a table of what fires per actor, badges, and
  PyPI and Docker install steps. The raw-socket (`setcap`) step is gone: Mirage only
  writes files and runs as an ordinary user.
- New pages: `docs/load-into-splunk.md` and `docs/load-into-elastic-security-onion.md`,
  with `examples/to_ndjson.py` (turns a run's Zeek logs and Windows events into NDJSON
  with Sigma-ready field names) and `examples/elastic_index_template.json`.
- `examples/demo.sh` runs the README demo.

### Added
- `mirage validate RUN...`: checks that every generated Suricata and Sigma rule loads in its
  engine and fires on the run's own capture and logs, per rule and per ATT&CK technique,
  using the PCAPNG and log labels as ground truth. Reports false positives, fields a rule
  uses that the log lacks, and missing engines (as SKIPPED, never passed). Optional extra
  `pip install ".[validate]"` adds pySigma. See docs/detection_outputs.md.
- GitHub Actions CI (`.github/workflows/ci.yml`): tests on Python 3.10–3.13 with Suricata
  installed, and a `validate-rules` job that generates runs and runs
  `mirage validate --require suricata,sigma` on them.

### Changed
- Detection rules are built from what each run generated (new `mirage/detections.py`).
  Each attack step records which generator made it and what its packets contain
  (endpoints, DNS names, TLS server names, HTTP hosts); rules are chosen by generator,
  not by a fixed list per ATT&CK ID. GENERIC rules describe the behavior and contain no
  value picked for the run; SPECIFIC rules narrow the same logic to the run's hosts and
  names. A behavior that leaves nothing an engine could see gets no rule for that engine,
  and the rule file says why (LDAP enumeration and EternalBlue have no Sigma rule; a
  long-interval HTTPS beacon has no GENERIC rule; a lone TLS download has no rule).
  On the generic chain and all five built-in actors (seed 42, 40 users, 30 minutes),
  every rule now loads and fires on its own run: Suricata 96 of 96 (was 0 of 96 loading),
  Sigma 99 of 99 (was 46 of 104 firing).
- Built-in actor chains now label each step by what it generates: APT29/LAPSUS/
  VoltTyphoon LDAP enumeration is T1069.002 (was T1046), spear-phishing is T1566.002 /
  T1566.001 (was T1110.001), MFA push-bombing is T1621 (was T1110.001), DCSync is T1003.006
  (was T1003.001), trojanized update / exploit is T1195.002 / T1190 (was T1210). YAML
  playbooks use each step's own `ttp:`. Windows events follow the generator too, so the
  APT29 run no longer contains RDP brute-force 4625 events for a phishing step.
- CI's `validate-rules` job checks the generic chain and every built-in actor.

### Fixed
- Suricata rules are written one per line; Suricata rejected every rule because each was
  split over several lines. Rule bodies fixed too: sticky buffers before their content
  (`tls.sni`, `http.host`, `dns.query`), no `offset` mixed with `within`, no trailing
  space in `http_method`, real byte patterns for the DRSUAPI, SVCCTL and DCOM activation
  interfaces, RC4 Kerberos tickets matched on the etype field.
- Sigma rules use the fields Mirage's logs have: SMB/LSASS/WMI rules on Sysmon and
  Security events as written, exfil on conn.log bytes (ssl.log has none), PsExec on 7045's
  `ImagePath`, DCSync on 4662 `Properties`, HTTP C2 on the `host` header, not on
  `id.resp_h` (always an IP). Threshold correlations for ICMP sweep, port scan, RDP brute
  force, Kerberoasting, MFA flooding and HTTP beaconing.
- Zeek conn.log: the originator is the side that opened the connection (it was the
  lower IP address, so about half the rows had their sides swapped), and `conn_state`
  includes REJ, S0, RSTOS0 and SH like Zeek's. ssl.log fills `server_name` by parsing the
  ClientHello (it was empty for every TLS session).
- Packet accuracy where rules depend on it: the DCSync bind carries the real DRSUAPI
  UUID bytes; the lsarpc pipe name is UTF-16LE as in SMB2; the WMI step binds to
  IRemoteSCMActivator; `gen_tls`, `gen_c2_https_slow` and `gen_mfa_fatigue` write
  well-formed ClientHellos (wrong cipher-list and handshake lengths before, so no parser
  could read the server name). PsExec's service is `PSEXESVC`, its real name.
- 4769 events give `IpAddress` as `::ffff:a.b.c.d` like Windows; RDP brute-force 4625
  and sweep 5156 events name the attacker (they named a target before).
- VoltTyphoon runs with `--mode both` crashed while writing Windows events (`string`
  was not imported).
- `mirage validate` matches Suricata alerts raised without a packet number (stream and
  flow-end alerts) to the run's labels by conversation; they were counted as benign.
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
  unrelated PyPI package.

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
