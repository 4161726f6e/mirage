# Detection engineering outputs

Mirage produces five categories of detection-ready output alongside every PCAP, enabling training across the full SOC analyst workflow.

---

## Sigma rules (`_rules.md` + `.sigma.yml`)

### Structure

Each TTP in the attack chain produces two Sigma rules:

```yaml
# SPECIFIC — matches only this capture (real IPs from the run)
# Use as a regression test: load into your SIEM with the PCAP and verify it fires
title: 'APT29 Credential Access (T1558.003) — Specific'
id: <uuid>
status: test
level: high
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
    IpAddress: '10.0.8.9'       # ← real IP from this run
  condition: selection

---

# GENERIC — production-ready TTP-class detection
title: 'MITRE T1558.003 — Kerberoasting Detection'
id: <uuid>
name: mirage_t1558_003_generic
status: experimental
level: medium
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
  condition: selection

---

# GENERIC THRESHOLD — Sigma correlation rule (threshold TTPs only:
# T1110.001, T1558.003, T1621). Fires on > 3 matches per IP in 10 seconds.
title: 'MITRE T1558.003 — Kerberoasting Threshold'
id: <uuid>
status: experimental
level: medium
correlation:
  type: event_count
  rules:
    - mirage_t1558_003_generic
  group-by:
    - IpAddress
  timespan: 10s
  condition:
    gt: 3
```

Correlation rules need a pySigma backend that supports them; the Splunk backend
does (`sigma convert -t splunk -p splunk_windows` turns them into `stats count ... by`
searches). Check your backend's documentation for correlation support.

### Logsource mapping

| TTP category | Sigma logsource |
|--------------|----------------|
| Network scan, C2, exfil | `zeek/conn`, `zeek/dns`, `zeek/http`, `zeek/ssl` |
| Credential access, lateral movement | `windows/security` |
| Process execution, LSASS, WMI | `windows/sysmon` |

### Converting to your SIEM

```bash
# Splunk SPL
sigma convert -t splunk -p splunk_windows exercise.sigma.yml

# Elastic EQL / Lucene
sigma convert -t elastic-lucene exercise.sigma.yml

# Microsoft Sentinel KQL
sigma convert -t sentinel exercise.sigma.yml

# Elastic Security (SIEM rules)
sigma convert -t es-ecs exercise.sigma.yml
```

---

## Suricata rules (`.rules`)

Standard Suricata rule file loadable with `-S`:

```bash
suricata -r exercise.pcapng -S exercise.rules -l /tmp/logs
cat /tmp/logs/fast.log
```

### SID allocation

| Range | Purpose |
|-------|---------|
| 9000000–9000099 | SPECIFIC rules (capture IPs in rule header) |
| 9000100–9000199 | GENERIC rules (`$HOME_NET`/`$EXTERNAL_NET`) |

### Rule accuracy

Rules use protocol-appropriate detection:

- **Kerberoasting (T1558.003):** `content:"|6c|"; content:"|17 00|"; udp dst port 88; threshold: count 3 in 10s`
- **EternalBlue (T1210):** `content:"|ff 53 4d 42|"; tcp dst port 445` (SMBv1 magic bytes)
- **PTH (T1550.002):** `content:"NTLMSSP"; tcp dst port 445`
- **DCSync (T1003.006):** `content:"|e3 51 42 e3 35 12 d1 11 f7 9f 00 c0 4f c2 dc d2|"; tcp dst port 445` (DRSUAPI UUID)
- **DNS tunnel (T1071.004):** `dsize: >80; content:"|00 10|"` (TXT query) with count threshold

---

## Checking the rules (`mirage validate`)

```bash
mirage validate exercise.pcapng --json validate.json
```

For each rule in the run's `.rules` and `.sigma.yml`, validate reports whether it loads in
its engine and whether it fires on the run's own data:

| Check | Suricata | Sigma |
|-------|----------|-------|
| Load | `suricata --engine-analysis`; errors mapped to the rule's lines | pySigma, including the parsed condition and correlation references |
| Fire | `suricata -r` on the run's capture; each alert's packet number is matched to the PCAPNG comment label | the rule is evaluated on the run's log for its logsource (`_events.json` Security/System, `_sysmon.json`, `_<category>.log` for Zeek); `event_count` correlations use a sliding window |

Verdict per rule: **PASS** when it loads and matches at least one packet or record that
Mirage labeled malicious with the rule's own technique. Otherwise **FAIL**, with the reason:
did not load (with the engine's error), did not fire (with any fields the rule uses that
the log does not have), fired only on other techniques or benign traffic, or no log for its
logsource in the run. Matches on benign traffic are shown as false positives.

Missing engines are reported as SKIPPED and never count as a pass. Exit codes: 0 every
checked rule passed, 1 a rule failed, 2 usage error, 3 a `--require`d engine was missing or
nothing could be checked. `--join-multiline` is a diagnostic that tests a copy of the
Suricata file with each multi-line rule on one line, to show what else needs fixing.

Sigma matching is done by validate itself, on pySigma's parsed form of each rule
(`contains`, `startswith`, `endswith`, wildcards, `re`, `gt/gte/lt/lte`, `cidr`, lists,
`and/or/not`). Field names are matched exactly as they appear in Mirage's logs, with no
SIEM field mapping, so it shows whether a rule fits Mirage's own output.

---

## Zeek logs

Five TSV files with standard Zeek headers plus three extension columns.

### Extension columns (on every file)

| Column | Values | Description |
|--------|--------|-------------|
| `label` | `benign`, `malicious` | Ground truth |
| `mitre_phase` | `recon`, `lateral_movement`, etc. | MITRE ATT&CK tactic |
| `mitre_ttp` | `T1046`, `T1558.003`, etc. | MITRE ATT&CK technique |

### File reference

**`_conn.log`** — one row per bidirectional TCP/UDP/ICMP flow

Key fields: `ts`, `uid`, `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, `orig_pkts`, `resp_pkts`

**`_dns.log`** — one row per DNS query/response pair

Key fields: `ts`, `query`, `qtype_name`, `rcode_name`, `answers`

**`_http.log`** — one row per HTTP request

Key fields: `ts`, `method`, `host`, `uri`, `user_agent`, `status_code`

**`_ssl.log`** — one row per TLS session

Key fields: `ts`, `version`, `server_name`, `resumed`

**`_notice.log`** — one row per attack event

`note` field format: `ATTACK::<Phase>_<TTP>` (e.g. `ATTACK::Credentialaccess_T1558_003`)

### Splunk queries

```splunk
# All malicious flows
index=zeek sourcetype=bro_conn label=malicious
| table ts id.orig_h id.resp_h service mitre_phase mitre_ttp

# Kerberoasting
index=zeek sourcetype=bro_conn mitre_ttp=T1558.003
| stats count by id.orig_h id.resp_h

# DNS tunnel queries
index=zeek sourcetype=bro_dns mitre_ttp=T1071.004
| table ts id.orig_h query

# Notice log (attack events)
index=zeek sourcetype=bro_notice
| rex field=note "ATTACK::(?<phase>\w+)_(?<ttp>[\w_]+)"
| table ts phase ttp src dst msg
```

### Elastic queries (KQL)

```
label: "malicious" AND mitre_phase: "lateral_movement"
mitre_ttp: "T1558.003"
mitre_ttp: "T1071.004" AND query.length > 40
```

---

## Windows event logs (`_events.json`, `_sysmon.json`)

NDJSON format — one JSON object per line, ready for Splunk Universal Forwarder, Elastic Winlogbeat, or Microsoft Sentinel.

### Schema

```json
{
  "TimeCreated":    "2024-01-15T09:23:45.123Z",
  "EventID":        4769,
  "Channel":        "Security",
  "Computer":       "WS-001.corp.example.local",
  "EventRecordID":  4827341,
  "EventData": {
    "TargetUserName":        "svc_mssql",
    "ServiceName":           "MSSQLSvc/sql01.corp.example.local:1433",
    "TicketEncryptionType":  "0x17",
    "IpAddress":             "::10.0.8.9"
  },
  "label":           "malicious",
  "mitre_phase":     "credential_access",
  "mitre_technique": "T1558.003",
  "correlation_id":  "kerberos and ip.src==10.0.8.9 and kerberos.msg_type==12"
}
```

### Event ID coverage

| EventID | Channel | TTP | Description |
|---------|---------|-----|-------------|
| 4624 | Security | T1550.002 | Network logon via PTH (LogonType 3, NTLM, null GUID) |
| 4625 | Security | T1110.001, T1621 | Failed logon (RDP brute, MFA push-bomb) |
| 4634 | Security | benign | Logoff |
| 4648 | Security | T1550.002 | Explicit credential logon |
| 4656 | Security | T1003.001 | Handle request on lsass.exe |
| 4662 | Security | T1003.006 | Object access — DS-Replication GUIDs |
| 4688 | Security | T1569.002, T1047 | New process created |
| 4697 | Security | T1569.002 | Service installed |
| 4740 | Security | T1110.001 | Account locked out |
| 4769 | Security | T1558.003 | Kerberos TGS request (etype 0x17) |
| 4776 | Security | benign | NTLM credential validation |
| 5156 | Security | T1018, T1071.001, T1041 | WFP connection allowed |
| 7045 | System | T1569.002 | New service installed — PSEXECSVC |
| 1 | Sysmon | T1569.002, T1047 | Process creation |
| 3 | Sysmon | T1071.001, T1041 | Network connection |
| 10 | Sysmon | T1003.001 | Process access (lsass, GrantedAccess 0x1010/0x1410) |
| 11 | Sysmon | T1041 | File creation (staging archive) |
| 22 | Sysmon | T1071.004 | DNS query (long base32 label) |

### Cross-source correlation

The `correlation_id` field on every malicious event contains the Wireshark display filter from the corresponding `AttackEvent`.  Use it to pivot:

1. Analyst spots Event 4769 (Kerberoasting) in Splunk
2. Copies `correlation_id`: `kerberos and ip.src==10.0.8.9 and kerberos.msg_type==12`
3. Pastes into Wireshark → immediately sees the corresponding Kerberos TGS-REQ packets
4. Cross-references with Zeek `_conn.log` row with matching `mitre_ttp=T1558.003`

This three-source correlation exercise — SIEM alert → network packets → flow records — is the core analyst workflow that Mirage is designed to train.

### Splunk ingest

```bash
# Add to inputs.conf
[monitor:///path/to/*_events.json]
sourcetype = WinEventLog:Security
index = endpoint

[monitor:///path/to/*_sysmon.json]
sourcetype = WinEventLog:Sysmon
index = endpoint
```

### Elastic ingest

```bash
filebeat -e -c filebeat.yml
```

```yaml
# filebeat.yml
filebeat.inputs:
  - type: filestream
    paths: ["/path/to/*_events.json", "/path/to/*_sysmon.json"]
    parsers:
      - ndjson:
          target: ""
          add_error_key: true
output.elasticsearch:
  hosts: ["localhost:9200"]
  index: "mirage-endpoint"
```
