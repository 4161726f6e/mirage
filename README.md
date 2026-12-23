# Mirage

[![CI](https://github.com/4161726f6e/mirage/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/4161726f6e/mirage/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mirage-pcap.svg)](https://pypi.org/project/mirage-pcap/)
[![Python](https://img.shields.io/pypi/pyversions/mirage-pcap.svg)](https://pypi.org/project/mirage-pcap/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/4161726f6e/mirage/blob/main/LICENSE)

Labelled enterprise network captures, with the logs and detection rules that go with them,
for blue team training, detection engineering and tabletop exercises.

One command writes a PCAPNG of a simulated company network with an attack in it, the matching
Zeek logs and Windows/Sysmon events, and Suricata and Sigma rules for each attack step. Every
malicious packet and log record carries its MITRE ATT&CK label, and `mirage validate` proves
that each rule loads in its engine and fires on the run it came from. CI checks that on every
commit.

## Try it in 60 seconds

```bash
pip install "mirage-pcap[validate]"      # Python 3.8+; add Suricata for the Suricata half
mirage --mode both --users 40 --duration 1800 --seed 42 --threat-actor APT29 \
       --output-dir runs --output apt29.pcapng
```

Or with nothing installed but Docker (the image has Zeek, Suricata and TShark):

```bash
git clone https://github.com/4161726f6e/mirage.git && docker build -t mirage-pcap mirage/
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" mirage-pcap \
       mirage --mode both --users 40 --duration 1800 --seed 42 --threat-actor APT29 \
              --output-dir runs --output apt29.pcapng
```

That takes about 10 seconds and writes 13 files to `runs/`: 16,305 packets, Zeek logs,
216 Windows and Sysmon events, 15 Suricata rules, 13 Sigma rules and a PDF report.
Every malicious frame is labelled in its PCAPNG comment:

```console
$ tshark -r runs/apt29.pcapng -Y frame.comment -T fields -e frame.number -e frame.comment
1       label=malicious|phase=command_and_control|ttp=T1071.001
257     label=malicious|phase=recon|ttp=T1069.002
801     label=malicious|phase=initial_access|ttp=T1566.002
3019    label=malicious|phase=credential_access|ttp=T1003.006
4937    label=malicious|phase=lateral_movement|ttp=T1550.002
...
```

Run Suricata with the generated rules on the generated capture, and every rule fires:

```console
$ suricata -r runs/apt29.pcapng -S runs/apt29.rules -k none -l /tmp/suricata \
           --set "vars.address-groups.HOME_NET=[10.0.0.0/8]"
$ sed -E 's/^.*\[\*\*\] \[[0-9:]+\] (.*) \[\*\*\].*$/\1/' /tmp/suricata/fast.log | sort | uniq -c | sort -rn | head -5
      6 MITRE T1566.002 Initial Access [GENERIC] TLS to a 'sharepoint-' lookalike server name
      6 APT29 T1566.002 Initial Access [SPECIFIC] TLS to this run's lookalike server name docs.sharepoint-oihttd.com
      5 APT29 T1071.001 Command And Control [SPECIFIC] TLS session from this run's pivot to its C2 address (telemetry.microsoft.com)
      2 MITRE T1041 Exfiltration [GENERIC] One-way HTTPS upload: over 10 kB sent, under 1 kB received
      2 APT29 T1041 Exfiltration [SPECIFIC] One-way upload from this run's pivot to its C2
```

Then let Mirage check every Suricata and Sigma rule against its own labels:

```console
$ mirage validate runs/
Mirage validate: apt29
  suricata : 15/15 rules load, 15/15 fire on their own technique  (This is Suricata version 7.0.3 RELEASE)
  sigma    : 13/13 rules load, 13/13 fire on their own technique  (pySigma 2.5.0)

  By technique (in run = executed by this run's attack chain):
    technique   in run       suricata          sigma
    T1069.002   yes          2/2 pass        no rule
    T1566.002   yes          4/4 pass       4/4 pass
    T1071.001   yes          1/1 pass       1/1 pass
    T1003.006   yes          2/2 pass       2/2 pass
    T1550.002   yes          2/2 pass       2/2 pass
    T1569.002   yes          2/2 pass       2/2 pass
    T1041       yes          2/2 pass       2/2 pass
    Techniques caught by at least one rule: 7 of 7
...
Result: PASS — 28 rules checked
```

[`examples/demo.sh`](https://github.com/4161726f6e/mirage/blob/main/examples/demo.sh) runs these
steps. Prefer to look before installing anything? The
[GitHub release](https://github.com/4161726f6e/mirage/releases) has this APT29 run attached.

## What fires

`mirage validate` on the generic chain and each built-in actor (seed 42, 40 users, 30 minutes,
Suricata 7.0.3, pySigma 2.5.0). CI runs the same check on every commit.

| Run | Suricata rules load and fire | Sigma rules fire | ATT&CK techniques caught | Rules that also matched benign traffic |
|-----|------------------------------|------------------|--------------------------|----------------------------------------|
| Generic 9-phase chain | 22 of 22 | 25 of 25 | 11 of 11 | 1 |
| APT29 | 15 of 15 | 13 of 13 | 7 of 7 | 0 |
| FIN7 | 19 of 19 | 22 of 22 | 9 of 9 | 1 |
| LAPSUS$ | 13 of 13 | 13 of 13 | 7 of 7 | 0 |
| Lazarus | 17 of 17 | 18 of 18 | 9 of 10 | 1 |
| Volt Typhoon | 10 of 10 | 8 of 8 | 4 of 5 | 0 |

The two techniques without a rule are a trojanized update (Lazarus, T1195.002) and a
web exploit (Volt Typhoon, T1190): their packets carry nothing a network rule could tell
from normal traffic, and the rule file says so. The benign match is the Sigma ICMP
building block, which matches all ICMP by design (the threshold rule built on it, which is
the alert, has no benign matches).

## What real tools see

Kerberos, SMB2, DCE/RPC and TLS are built to their specifications, so Zeek, Suricata and
Wireshark/TShark decode them the way they decode real traffic. On 12 runs (the generic
chain and the five actors, seeds 42 and 7) TShark reports no malformed Kerberos, SMB2,
DCE/RPC or TLS packet, Suricata no parser error or anomaly on them (apart from its
`weak_encryption` notice on the RC4 tickets that Kerberoasting asks for), and Zeek no
`weird` or analyzer failure on ports 88, 135, 443, 445 or 993. Zeek fills:

- `kerberos.log`: AS and TGS requests with client, service, cipher and the pre-auth error a
  Windows logon starts with; Kerberoasting shows as `rc4-hmac` service tickets.
- `smb_mapping.log`, `smb_files.log`, `files.log` and `pe.log`: share connects (ADMIN$,
  IPC$, SYSVOL...), the files users open and save, and the PsExec service binary.
- `dce_rpc.log`: `svcctl` CreateServiceW/StartServiceW (PsExec), `lsarpc` calls, `epmapper`
  and `drsuapi` DRSGetNCChanges (DCSync, Kerberos-sealed on its own TCP port).
- `ntlm.log`: the pass-the-hash logons, with user, domain and workstation.
- `ssl.log` and `x509.log`: TLS 1.2 and 1.3 with version, cipher, curve, server name and
  ALPN. ClientHellos look like Chromium's (with GREASE) or Windows SChannel's, so JA3 and
  JA4 fingerprints vary as they do on a real network. TLS 1.2 servers send certificate
  chains and the C2 a self-signed certificate; the certificate authorities are fictional.

`tests/test_wire.py` checks all of this with whichever of the three tools is installed.

## What's in a run

| File | Description |
|------|-------------|
| `exercise.pcapng` | PCAPNG with EPB frame comments encoding MITRE labels |
| `exercise.json` | Manifest: topology, packet counts, full attack event log |
| `exercise_report.pdf` | Analytical report |
| `exercise.sigma.yml` | Sigma rules — SPECIFIC + GENERIC per attack step, built from what the run generated |
| `exercise.rules` | Suricata IDS rules (SIDs 9000000+), one per line |
| `exercise_rules.md` | Analyst guide with false-positive notes |
| `exercise_conn.log` | Zeek conn.log (with `label`/`mitre_phase`/`mitre_ttp` columns) |
| `exercise_dns.log` | Zeek dns.log |
| `exercise_http.log` | Zeek http.log |
| `exercise_ssl.log` | Zeek ssl.log |
| `exercise_notice.log` | Zeek notice.log (one entry per attack phase) |
| `exercise_events.json` | Windows Security + System events (NDJSON) |
| `exercise_sysmon.json` | Sysmon Operational events (NDJSON) |

To load a run into a SIEM, see
[Load into Splunk](https://github.com/4161726f6e/mirage/blob/main/docs/load-into-splunk.md) and
[Load into Security Onion or Elastic](https://github.com/4161726f6e/mirage/blob/main/docs/load-into-elastic-security-onion.md).

## Installation

**From PyPI**

```bash
pip install mirage-pcap                 # the generator
pip install "mirage-pcap[validate]"     # plus pySigma for `mirage validate`
```

The package is `mirage-pcap`; the command and the Python module are `mirage`.
`pip install mirage` installs an unrelated project (a JWST telescope data simulator) that
uses the same import name, so don't install both in one environment.
Suricata for `mirage validate` comes from your system: `apt install suricata`,
`brew install suricata`, or the Docker image.

**With Docker**

```bash
docker build -t mirage-pcap https://github.com/4161726f6e/mirage.git
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" mirage-pcap mirage --help
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" mirage-pcap zeek -C -r runs/apt29.pcapng
```

The image holds Mirage, pySigma, Zeek 9, Suricata and TShark, and runs as an unprivileged
user. Files go to the folder you mount at `/work`. Mirage needs no network access, so
`--network none` works.

**From GitHub or a clone**

```bash
pip install "git+https://github.com/4161726f6e/mirage.git"
# or
git clone https://github.com/4161726f6e/mirage.git && pip install ./mirage
```

**From source, no install**

From inside a clone or an unzipped release archive:

```bash
pip install scapy reportlab PyYAML
python3 run.py --mode both --users 100 --output exercise.pcapng    # works from any directory via its full path
python3 -m mirage --mode both --users 100 --output exercise.pcapng # from the repository root only
```

**Requirements**: Python 3.8 or later, scapy ≥ 2.5.0, reportlab ≥ 4.0.0, PyYAML ≥ 6.0.
Mirage builds packets in memory and only writes files, so it needs no root, no raw-socket
capability and no network access.

## Quick start

```bash
# Benign enterprise traffic only — for SIEM baseline training
mirage --mode benign --users 200 --duration 28800 --output monday.pcapng

# Full attack chain — generic 9-phase intrusion
mirage --mode both --users 100 --seed 42 --output exercise.pcapng

# Named threat actor profile
mirage --mode both --users 100 --threat-actor APT29 --output apt29.pcapng

# Inject an attack into an existing real capture
mirage --blend-pcap monday.pcapng --blend-attack \
            --threat-actor Lazarus --output monday_plus_lazarus.pcapng

# List all available threat actor profiles
mirage --list-actors

# Skip detection outputs (faster, PCAP + PDF only)
mirage --mode both --no-detections --output quick.pcapng
```

## Threat actor profiles

Five built-in profiles model real threat actor tradecraft:

| Actor | Origin | Defining TTP | Beacon |
|-------|--------|--------------|--------|
| APT29 | Russia SVR | Passive LDAP recon, DCSync, no port scans | HTTPS 60 min ±30% |
| Lazarus | DPRK RGB | EternalBlue worm, fast C2, bulk exfil | HTTPS 5 min ±15% |
| FIN7 | Russia/UA | Cobalt Strike, Kerberoasting, POS targeting | HTTPS 60 s ±15% |
| VoltTyphoon | China MSS | LOLBin-only, WMI exec, 2-hour DNS C2 | DNS 2 h ±50% |
| LAPSUS$ | SA/UK | MFA push-bomb, OAuth theft, no malware | HTTPS 30 s ±5% |

### Custom playbooks

Add new threat actors without touching Python. Drop a YAML file into a `playbooks/` directory:

```yaml
name: BlackCat
aliases: [ALPHV, Noberus]
origin: "Russia (criminal)"
motivation: "Ransomware-as-a-service"
description: "RaaS group using Rust-based ransomware..."
mitre_group_id: G1016
references:
  - https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a

beacon_protocol: https
beacon_interval_s: 45
beacon_jitter_pct: 0.20
c2_domains: ["{rand}.onion-proxy.net"]
c2_user_agents: ["Mozilla/5.0 ...Chrome/121..."]
persistence_mech: "Scheduled task + registry run key"

phase_offsets:
  recon: 0.03
  initial_access: 0.06
  command_and_control: 0.10
  credential_access: 0.25
  lateral_movement: 0.40
  exfiltration: 0.70

chain:
  - phase: recon
    ttp: T1046
    mitre_key: nmap_syn
    note: "SYN scan targeting RDP and SMB"
    wireshark_filter: "tcp.flags.syn==1 and ip.src=={attacker_ip}"
    analyst_note: "Nmap-style scan. Look for SYN-only from single source."
    steps:
      - generator: gen_nmap_syn
        src: attacker
        dst: targets
        target_count: 4
  - phase: exfiltration
    ttp: T1041
    mitre_key: exfil_https
    note: "Pre-encryption exfil for double-extortion"
    wireshark_filter: "ssl and ip.src=={pivot_ip} and ip.dst=={c2_ip}"
    analyst_note: "High-volume outbound HTTPS to raw IP."
    steps:
      - generator: gen_exfil_https
        src: pivot
        dst: c2
```

```bash
mirage --threat-actor BlackCat --playbooks-dir ./my_playbooks/ --output blackcat.pcapng
```

See [docs/playbook_authoring.md](https://github.com/4161726f6e/mirage/blob/main/docs/playbook_authoring.md) for the full YAML schema and generator reference.

## Detection engineering outputs

### Sigma rules

Rules are built from what the run generated: each attack step records which generator
made it and what its packets contain, and every rule uses the field names of the logs
Mirage writes next to it. Each step gets:

- **GENERIC**: the behavior itself, with no value picked for the run — production-ready for your SIEM
- **SPECIFIC**: the same logic narrowed to this run's hosts, names or accounts — a regression test against the generated PCAP

Behaviors that need a count (sweeps, scans, brute force, Kerberoasting, MFA flooding,
HTTP beaconing) have a GENERIC building block plus a
[Sigma correlation rule](https://github.com/SigmaHQ/sigma-specification) that counts it.
`mirage validate` checks that every rule loads and fires on its own run.

```yaml
# GENERIC — CREDENTIAL_ACCESS: T1558.003 (kerberoast)
title: MITRE T1558.003 RC4 service ticket requested (building block) — Generic
name: mirage_t1558_003_kerberoast_generic
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
    filter_machine:
        ServiceName|endswith: $
    condition: selection and not filter_machine
level: low
---
# GENERIC THRESHOLD — more than 3 per IpAddress in 1m
title: MITRE T1558.003 RC4 service ticket requested — Threshold
correlation:
    type: event_count
    rules:
        - mirage_t1558_003_kerberoast_generic
    group-by:
        - IpAddress
    timespan: 1m
    condition:
        gt: 3
level: medium
---
# SPECIFIC — CREDENTIAL_ACCESS: T1558.003 (kerberoast)
title: Generic T1558.003 RC4 service tickets for this run's pivot — Specific
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
        IpAddress:
            - '::ffff:10.0.8.9'
            - '10.0.8.9'
    condition: selection
level: high
```

Convert to your SIEM with [pySigma](https://github.com/SigmaHQ/pySigma):

```bash
sigma convert -t splunk -p splunk_windows exercise.sigma.yml
sigma convert -t elastic -p ecs_windows exercise.sigma.yml
```

### Suricata rules

```bash
# Test rules against the generated capture
suricata -r exercise.pcapng -S exercise.rules -l /tmp/suricata_logs
cat /tmp/suricata_logs/fast.log
```

One rule per line. GENERIC rules match the behavior (an RC4-HMAC Kerberos service ticket,
a DCE/RPC bind to the DRSUAPI or SVCCTL interface, an SMBv1 negotiate, a 30+ character
base32 DNS label, a one-way HTTPS upload); SPECIFIC rules add this run's addresses or names.
See [docs/detection_outputs.md](https://github.com/4161726f6e/mirage/blob/main/docs/detection_outputs.md) for the rules each generator gets.

### Checking the rules: `mirage validate`

`mirage validate` checks that the rules a run wrote load in their engines and fire on
that run's own capture and logs, per rule and per ATT&CK technique:

```bash
pip install "mirage-pcap[validate]"  # pySigma; install Suricata separately (apt install suricata)
mirage validate exercise.pcapng      # or a directory of runs, or any file of the run
```

- **Suricata:** each rule must load (`suricata --engine-analysis`), and its alerts on the
  run's capture are matched by packet number to the label Mirage wrote in that packet's
  PCAPNG comment.
- **Sigma:** each rule must load in pySigma, and is evaluated on the run's own Windows,
  Sysmon and Zeek logs for its logsource; `event_count` correlation rules use a sliding window.

A rule passes when it loads and matches at least one malicious packet or record of its own
technique. Matches on benign traffic are listed as false positives
(`--fail-on-false-positives` makes them fail). An engine that isn't installed is reported
as SKIPPED, never as passed; `--require suricata,sigma` makes it a failure. Exit codes:
0 pass, 1 a rule failed, 2 usage error, 3 required engine missing or nothing checked.
`--json FILE` writes the full result. CI runs it on the generic chain and every built-in actor.

### Testing your own rules: `mirage test`

`mirage test` runs **your** Suricata and Sigma rules against Mirage's labelled attacks and
shows which ATT&CK techniques each rule catches, which rules are noisy, and which
techniques nothing catches:

```bash
mirage test --rules detections/ --actor APT29,FIN7 --must-catch T1558.003 \
            --junit mirage-test.xml --sarif mirage-test.sarif
```

It prints a technique-by-rule matrix, checks an optional expectations file ("sid 9100001
catches T1003.006", "this rule must not fire"), and writes JSON, CSV, Markdown, JUnit and
SARIF. A GitHub Action (`uses: 4161726f6e/mirage@v1.5.0`) runs it in CI with the job
summary and code-scanning annotations on your rule files. See
[docs/test-your-rules.md](https://github.com/4161726f6e/mirage/blob/main/docs/test-your-rules.md).

### How robust are your rules: `mirage evade`

A rule that fires on the textbook form of an attack may miss it once an operator disguises it.
`mirage evade` generates disguised forms of each attack step — a beacon on a new server name or
port, an AES Kerberoast, a hex DNS tunnel, PsExec with a renamed service, service control over
TCP — and scores which of your rules still fire:

```bash
mirage evade --actor APT29                      # score the run's own rules
mirage evade --rules detections/ --actor all --fail-on-blind-spots --markdown summary.md
```

```console
  By technique (how many disguised forms a rule still catches):
    technique    robustness       forms  blind spots
    T1558.003    ######.... 67%   2/3    kerberoast-aes
    T1071.001    ########## 100%  4/4    -
  overall rule robustness 48%; 2 technique(s) with a blind spot
```

Every form is public tradecraft and still decodes cleanly in Zeek, Suricata and Wireshark, so a
miss is the rule's blind spot, not a malformed packet. `mirage --list-evasions` lists the forms;
`mirage --evasion FORM ...` generates one disguised run. See
[docs/network-evasion.md](https://github.com/4161726f6e/mirage/blob/main/docs/network-evasion.md).

### Zeek logs

The five Zeek log files include three non-standard columns at the end of each row: `label`, `mitre_phase`, and `mitre_ttp`. These carry ground-truth annotations for SIEM training.

```splunk
# Splunk: find all malicious flows and their TTPs
index=zeek sourcetype=bro_conn label=malicious
| stats count by mitre_phase mitre_ttp id.orig_h id.resp_h

# Hunt DNS tunneling
index=zeek sourcetype=bro_dns mitre_ttp=T1071.004
| table ts id.orig_h query answers

# Zeek notice.log entries — one per attack phase
index=zeek sourcetype=bro_notice
| table ts note msg src dst
```

### Windows event logs

The `_events.json` and `_sysmon.json` files are NDJSON — one JSON object per line — compatible with Splunk Universal Forwarder, Elastic/winlogbeat, and Microsoft Sentinel.

```splunk
# Splunk: find Kerberoasting events
index=endpoint EventID=4769 TicketEncryptionType="0x17" label=malicious
| table TimeCreated Computer EventData.TargetUserName EventData.ServiceName correlation_id

# Pivot to network using correlation_id
# The correlation_id value is a Wireshark display filter:
# "kerberos and ip.src==10.2.0.7 and kerberos.msg_type==12"
```

The `correlation_id` field on every malicious endpoint event contains the Wireshark display filter from the corresponding network event, enabling direct cross-source pivot.

## Protocol coverage

49 packet generators covering:

**Enterprise baseline**: ARP, STP, LLDP, DHCP, DHCPv6, DNS (with TTL-based cache model and trimodal latency), ICMP, ICMPv6 ND, NetBIOS, LLMNR, mDNS, SSDP, IGMP, NTP, SNMP, Syslog, HTTP (with response diversity 200/304/301/206/404), HTTP/2, TLS (with session resumption/0-RTT), TLS-resumed, SMTP STARTTLS, IMAP IDLE, SMB2, SSH, Kerberos, LDAP, WinRM, OCSP, IPP

**Attack chain**: ICMP sweep, SYN scan, RDP brute force, EternalBlue (MS17-010), Kerberoasting, Mimikatz/LSASS, Pass-the-Hash, PsExec, HTTP C2, DNS tunneling, HTTPS exfil, LDAP recon (BloodHound-style), DCSync, WMI remote execution, MFA fatigue, slow DNS C2, long-interval HTTPS C2

**Packet fidelity**: Spec-conformant Kerberos (DER), SPNEGO/NTLMSSP, SMB 3.1.1, DCE/RPC with NDR stubs, TLS 1.2/1.3 and X.509 (see [What real tools see](#what-real-tools-see)), TCP conversations with ordered timestamps, consistent sequence/ACK numbers and MSS-sized segments, per-host IP.id counters with OS-differentiated step sizes, OS-accurate TCP SYN options (Linux vs Windows), DNS TTL-based cache suppression, TLS 1.3 PSK session resumption, TCP retransmission injection (0.2% default), delayed ACK coalescing (40% of pure ACKs), IP fragmentation, TTL hop decrement for external traffic

## CLI reference

```bash
# After pip install:
mirage [options]

# From source (run.py from anywhere, or -m from the mirage/ root):
python3 run.py [options]
mirage [options]

Simulation:
  --mode {benign,malicious,both,report-only}
  --users N           simulated workstation users (default: 100)
  --servers N         additional server hosts (default: 10)
  --duration S        capture duration in seconds (default: 3600)
  --day-offset H      hour of day for simulation start (default: 8)
  --subnets {1-6}     number of subnets to simulate
  --vlan              enable 802.1Q VLAN tagging
  --seed N            random seed for reproducibility
  --retrans-rate R    TCP retransmission rate (default: 0.002)

Threat actors:
  --threat-actor NAME     profile name: APT29, Lazarus, FIN7, VoltTyphoon, LAPSUS
  --playbooks-dir DIR     directory of additional .yaml playbook files
  --list-actors           list all available profiles and exit

Blend mode:
  --blend-pcap FILE   path to existing PCAP to augment
  --blend-attack      inject synthetic attack into the blend
  --blend-noise       add synthetic benign traffic to the blend

Output:
  --output FILE       output PCAPNG path (default: enterprise_output.pcapng)
  --no-report         skip PDF report generation
  --no-detections     skip Sigma/Suricata/Zeek/Windows event generation
  --evasion FORM      disguise attack steps with a network evasion form (repeatable)
  --list-evasions     list the network evasion forms and exit

Validation (subcommand):
  mirage validate RUN [RUN ...]   check a run's rules load and fire on its own output
  --engines LIST      engines to check (default: suricata,sigma)
  --require LIST      engines that must be installed (missing one = exit 3)
  --json FILE         write the full result as JSON
  --fail-on-false-positives       fail rules that also match benign traffic
  --join-multiline    diagnostic: test Suricata rules with multi-line rules joined
  --home-net NET      Suricata HOME_NET (default: [10.0.0.0/8])

Testing your rules (subcommand):
  mirage test --rules PATH [RUN ...]   run your rules against labelled runs
  --rules PATH        rule file or directory, repeatable (.rules = Suricata, .yml = Sigma)
  --actor NAMES       generate runs for these actors (default: generic + all built-in)
  --expect FILE       expectations: must_catch techniques, per-rule catches / fires
  --must-catch LIST   techniques that must be caught
  --fail-on-false-positives / --fail-on-gaps
  --json / --csv / --markdown / --junit / --sarif FILE

Network-rule robustness (subcommand):
  mirage evade [--actor NAME ...]      score rules against disguised attack forms
  --rules PATH        rules to score (default: each run's own rules)
  --forms FORM        only these evasion forms (default: every form that applies)
  --require LIST      engines that must be installed (missing one = exit 3)
  --fail-under FRACTION / --fail-on-blind-spots
  --json / --csv / --markdown / --junit FILE
```

## Programmatic API

```python
from mirage import (
    build_enterprise, write_pcapng, AttackContext,
    generate_sigma_rules, generate_suricata_rules,
    export_zeek_logs, generate_windows_events,
    load_playbook, load_all_playbooks,
)

# Build simulation
ctx = AttackContext(seed=42, mode="both", n_users=100, n_subnets=4,
                    use_vlan=False, duration_s=3600, day_offset=8,
                    output_file="exercise.pcapng", threat_actor="APT29")

labeled, topo, ctx = build_enterprise(
    n_users=100, n_servers=10, duration=3600, day_offset=8,
    n_subnets=4, use_vlan=False, seed=42, mode="both",
    attack_ctx=ctx, threat_actor="APT29",
)

# Write outputs
write_pcapng(labeled, "exercise.pcapng", topo)
generate_sigma_rules(ctx, "exercise.pcapng")
generate_suricata_rules(ctx, labeled, "exercise.pcapng")
export_zeek_logs(labeled, ctx, "exercise.pcapng")
generate_windows_events(ctx, labeled, "exercise.pcapng")

# Inspect results
malicious = [lp for lp in labeled if lp.label == "malicious"]
print(f"Attack phases: {set(lp.phase for lp in malicious)}")
print(f"TTPs: {set(lp.ttp for lp in malicious)}")

# Load a custom playbook
profile = load_playbook("my_playbooks/BlackCat.yaml")
print(f"Beacon: {profile.beacon_protocol} every {profile.beacon_interval_s}s")
```

## Development

```bash
git clone https://github.com/4161726f6e/mirage.git
cd mirage
pip install -e ".[dev,validate]"

# Verify it works
python3 run.py --list-actors

# Run tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=mirage --cov-report=term-missing

# Lint
ruff check mirage/

# Check a run's generated rules load and fire (needs suricata for the Suricata half)
python3 run.py --mode both --seed 42 --no-report --output-dir runs --output apt29.pcapng --threat-actor APT29
python3 run.py validate runs/
```

### Releasing

`.github/workflows/publish.yml` uploads `mirage-pcap` to PyPI through PyPI's trusted
publishing, so no API token is stored. It runs when a GitHub release is published, or by
hand from the Actions tab. Bump `version` in `pyproject.toml` and `mirage/__init__.py`
first, because PyPI refuses a version it already has.

### Adding a new generator

1. Add `def gen_<name>(pkts, attacker, ...) -> List[object]:` to `generator.py`
2. It's automatically available in YAML playbooks as `generator: gen_<name>`
3. Add a test to `tests/test_generators.py`

### Adding a new threat actor

Drop a YAML file in `playbooks/`. See [docs/playbook_authoring.md](https://github.com/4161726f6e/mirage/blob/main/docs/playbook_authoring.md) for the full schema.

## License

MIT — see [LICENSE](https://github.com/4161726f6e/mirage/blob/main/LICENSE).
