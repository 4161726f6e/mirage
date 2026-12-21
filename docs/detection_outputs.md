# Detection engineering outputs

Mirage produces five categories of detection-ready output alongside every PCAP, enabling training across the full SOC analyst workflow.

---

## Sigma rules (`_rules.md` + `.sigma.yml`)

### How rules are chosen

Each attack step records which generator made it and what its packets contain
(client and server addresses, DNS names, TLS server names, HTTP hosts). Rules are
chosen by generator, not by the ATT&CK ID on the label, so a step always gets rules for
the traffic it actually produced. For every step:

- **GENERIC** rules describe the behavior and contain no value picked for the run
  (no run IP, account or random domain). Thresholds and protocol identifiers are the
  kind used in production rule sets.
- **SPECIFIC** rules narrow the same logic to the run's hosts, names or accounts, so they
  work as a regression test against the PCAP and its logs.
- **THRESHOLD** correlations (`event_count`) turn a GENERIC building block into an alert
  where one event is not suspicious on its own.

| Generator (behavior) | Suricata GENERIC | Sigma GENERIC (log) |
|---|---|---|
| `gen_icmp_sweep` | 20 echo requests from one source in 10 s | ICMP conn rows, >15 per `id.orig_h` in 10 s (conn) |
| `gen_nmap_syn` | 15 bare SYNs from one source in 5 s | failed/half-open TCP (`REJ`, `S0`, `RSTO`...), >10 per pair in 1 min (conn) |
| `gen_ldap_recon` | LDAP filter with `1.2.840.113556.1.4.803` (UAC bit match) | none: no LDAP log or DC event in Mirage |
| `gen_dns` + `gen_tls` (lookalike) | DNS query / TLS SNI containing a brand followed by `-` | same, on dns.log `query` / ssl.log `server_name` |
| `gen_rdp_brute` | 5 RDP connection requests from one source in 60 s | 4625 LogonType 10, >5 per `IpAddress` in 1 min (Security) |
| `gen_mfa_fatigue` | 8 TLS sessions to `login.microsoftonline.com` from one source in 10 min | 4625, >5 per `IpAddress` in 10 min (Security) |
| `gen_eternalblue` | SMBv1 negotiate to TCP/445 | none: no Windows event, conn.log has no SMB dialect |
| `gen_kerberoast` | 3 TGS-REPs with an RC4-HMAC ticket to one client in 10 s | 4769 `0x17`, not a machine account, >3 per `IpAddress` in 1 min (Security) |
| `gen_mimikatz` | SMB2 to the `lsarpc` pipe (low confidence alone) | Sysmon 10 on `lsass.exe` with an access mask that includes VM_READ (Sysmon) |
| `gen_dcsync` | DCE/RPC bind to DRSUAPI | 4662 with replication-rights GUIDs by a non-machine account (Security) |
| `gen_pth` | NTLMSSP AUTHENTICATE over SMB2, 3 in 5 min from one host | 4624 LogonType 3 `NtLmSsp`/NTLM, not anonymous (Security) |
| `gen_psexec` | DCE/RPC bind to SVCCTL over SMB | 7045 `PSEXESVC` service (System) |
| `gen_wmi_exec` | DCE/RPC bind to IRemoteSCMActivator on TCP/135 | Sysmon 1: `cmd.exe`/`powershell.exe` under `WmiPrvSE.exe` (Sysmon) |
| `gen_http_c2` | 5 HTTP requests with a bare-IP `Host` in 15 min | bare-IP `host`, >4 per pair in 15 min (http) |
| `gen_c2_https_slow` | none: SPECIFIC IOC rule only | none: SPECIFIC IOC rule only (ssl) |
| `gen_dns_tunnel` / `gen_slow_dns_c2` | DNS label of 30+ (slow: 15+) base32 characters | TXT query with such a label (dns) |
| `gen_exfil_https` | >10 kB sent, <1 kB received on TCP/443 | `orig_bytes` ≥ 10000 and `resp_bytes` < 1000 on port 443 (conn) |
| `gen_tls` alone (supply chain, public app) | none | none |

Where an engine gets no rule, the rule file says why in a comment. The judgement calls:
the lookalike rule keys on a short list of brands (`sharepoint-`, `onedrive-`, `office365-`,
`microsoftonline-`, `outlook-`, `okta-`), the one-way-upload rule also fires on backup and
sync clients, and the `lsarpc` and NTLM network rules are meant to be read together with
the host events.

### Example

```yaml
# GENERIC — CREDENTIAL_ACCESS: T1558.003 (kerberoast)
title: MITRE T1558.003 RC4 service ticket requested (building block) — Generic
id: <uuid>
name: mirage_t1558_003_kerberoast_generic
status: experimental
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
id: <uuid>
status: experimental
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
title: APT29 T1558.003 RC4 service tickets for this run's pivot — Specific
id: <uuid>
status: test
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

Rule ids are stable for a given seed and actor. Correlation rules need a pySigma backend
that supports them; the Splunk backend does (`sigma convert -t splunk -p splunk_windows`
turns them into `stats count ... by` searches). Check your backend's documentation for
correlation support.

### Logsource mapping

| Log | Sigma logsource | Mirage file |
|-----|----------------|-------------|
| Zeek | `product: zeek`, `service: conn` / `dns` / `http` / `ssl` | `_conn.log`, `_dns.log`, `_http.log`, `_ssl.log` |
| Windows Security / System | `product: windows`, `service: security` / `system` | `_events.json` |
| Sysmon | `product: windows`, `service: sysmon` | `_sysmon.json` |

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

### Format

One rule per line (Suricata does not accept a rule split over lines without `\`).
`msg` carries `[SPECIFIC]` or `[GENERIC]`, and `metadata` carries `technique Txxxx`,
which `mirage validate` uses to score each alert against the PCAP labels. Set `HOME_NET`
to the run's internal ranges (`mirage validate` uses `[10.0.0.0/8]` by default).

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
| 7045 | System | T1569.002 | New service installed — PSEXESVC |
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
