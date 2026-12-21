# Playbook authoring guide

A Mirage playbook is a YAML file that fully describes a threat actor's tradecraft.  Dropping a `.yaml` file into any directory and passing that directory with `--playbooks-dir` makes the actor immediately available — no Python changes required.

---

## Minimal viable playbook

```yaml
name: BlackCat
aliases: [ALPHV, Noberus]
origin: "Russia (criminal)"
motivation: "Ransomware-as-a-service — double extortion"
description: >
  RaaS group targeting healthcare and critical infrastructure.
  Rust-based ransomware. Fast-moving post-compromise phase.
mitre_group_id: G1016
references:
  - https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a

beacon_protocol: https
beacon_interval_s: 45
beacon_jitter_pct: 0.20
c2_domains:
  - "{rand}.onion-proxy.net"
c2_user_agents:
  - "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0.0.0"
persistence_mech: "Scheduled task + registry Run key"

phase_offsets:
  recon: 0.03
  initial_access: 0.06
  command_and_control: 0.10
  lateral_movement: 0.40
  exfiltration: 0.70

chain:
  - phase: recon
    ttp: T1046
    mitre_key: nmap_syn
    note: "SYN scan — RDP/SMB/WinRM targeting"
    wireshark_filter: "tcp.flags.syn==1 and ip.src=={attacker_ip}"
    analyst_note: "Noisy scanner. High port-to-IP ratio in 30s window."
    steps:
      - generator: gen_nmap_syn
        src: attacker
        dst: targets
        target_count: 4

  - phase: exfiltration
    ttp: T1041
    mitre_key: exfil_https
    note: "Pre-encryption double-extortion exfil"
    wireshark_filter: "ssl and ip.src=={pivot_ip} and ip.dst=={c2_ip}"
    analyst_note: "Bulk single-session exfil. >500MB outbound to raw IP."
    steps:
      - generator: gen_exfil_https
        src: pivot
        dst: c2
        params:
          chunked: false
```

---

## Top-level fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | ✓ | Actor name — must match the `--threat-actor` argument |
| `aliases` | list[str] | | Common aliases |
| `origin` | string | | Nation/group attribution |
| `motivation` | string | | Operational objective |
| `description` | string | | Multi-line tradecraft summary |
| `mitre_group_id` | string | | MITRE ATT&CK group ID (e.g. `G0016`) |
| `references` | list[str] | | CTI report URLs |
| `beacon_protocol` | `https` \| `dns` | ✓ | C2 transport |
| `beacon_interval_s` | int | ✓ | Mean beacon interval in seconds |
| `beacon_jitter_pct` | float | ✓ | Jitter fraction (0.30 = ±30%) |
| `c2_domains` | list[str] | | C2 domain templates (`{rand}` → 6 random chars) |
| `c2_user_agents` | list[str] | | HTTP User-Agent strings for C2 beacon |
| `persistence_mech` | string | | Persistence description (informational) |
| `phase_offsets` | dict | | Fraction of simulation window for each phase |
| `chain` | list | ✓ | Ordered list of attack phases |

### `phase_offsets`

Each value is a fraction of the simulation `--duration`.  With `--duration 1800` and `recon: 0.03`, the recon phase starts at second 54.  Valid keys match MITRE ATT&CK tactic names:

```yaml
phase_offsets:
  recon:               0.02
  initial_access:      0.05
  exploitation:        0.10
  credential_access:   0.20
  lateral_movement:    0.35
  execution:           0.40
  command_and_control: 0.08
  exfiltration:        0.70
```

---

## Chain phase definition

```yaml
chain:
  - phase: <phase_name>        # MITRE tactic name
    ttp: <TTP_ID>              # e.g. T1558.003 — the label every packet and event of the step gets
    mitre_key: <key>           # key in MITRE_TAGS; only used as the label when `ttp` is missing
    note: <string>             # description; supports {attacker_ip} {pivot_ip} {c2_ip} {dc_ip}
    wireshark_filter: <string> # Wireshark display filter; same token support
    analyst_note: <string>     # detection guidance — goes into Sigma rules and rules.md
    steps:
      - generator: <gen_name>  # name of any gen_* function in generator.py
        src: <src_token>
        dst: <dst_token>
        target_count: N        # for dst: targets — how many targets to iterate
        params:                # extra keyword args forwarded to the generator
          key: value
```

### How labels and detection rules are chosen

- The step's `ttp` is the ATT&CK label on its packets, Zeek rows and Windows events.
  `mitre_key` is only a fallback for playbooks written without `ttp`.
- Detection rules and Windows events follow the **generators** a step runs, not the
  label. A step that runs `gen_ldap_recon` gets LDAP-enumeration rules whatever `ttp`
  says, so a label you choose can never give the step rules for traffic it did not make.
  `docs/detection_outputs.md` lists the rules each generator gets.

### `mitre_key` values

Must match a key in the `MITRE_TAGS` dict in `generator.py`:

| Key | TTP | Description |
|-----|-----|-------------|
| `nmap_syn` | T1046 | SYN scan |
| `icmp_sweep` | T1018 | ICMP ping sweep |
| `rdp_brute` | T1110.001 | RDP credential brute force |
| `eternalblue` | T1210 | MS17-010 SMBv1 exploit |
| `kerberoast` | T1558.003 | Kerberoasting |
| `mimikatz` | T1003.001 | LSASS memory dump |
| `pth` | T1550.002 | Pass-the-Hash |
| `psexec` | T1569.002 | PsExec service execution |
| `http_c2` | T1071.001 | HTTP C2 beacon |
| `dns_tunnel` | T1071.004 | DNS tunneling |
| `exfil_https` | T1041 | HTTPS exfiltration |
| `wmi_exec` | T1047 | WMI execution |
| `ldap_recon` | T1069.002 | LDAP enumeration of domain groups and accounts |
| `dcsync` | T1003.006 | DCSync (directory replication) |
| `mfa_fatigue` | T1621 | MFA request flooding |
| `spearphish_link` | T1566.002 | Spear-phishing link |
| `spearphish_attachment` | T1566.001 | Spear-phishing attachment |
| `supply_chain` | T1195.002 | Software supply-chain compromise |
| `exploit_public` | T1190 | Exploit a public-facing application |

### `src` tokens

| Token | Resolves to |
|-------|-------------|
| `attacker` | External attacker `Host` object |
| `pivot` | Compromised internal pivot `Host` object |

### `dst` tokens

| Token | Resolves to |
|-------|-------------|
| `topo` | Full topology dict (for generators that need it: `gen_ldap_recon`, `gen_slow_dns_c2`, etc.) |
| `c2` | C2 IP string |
| `dc` | Domain controller IP string |
| `subnet_prefix` | Workstation subnet prefix string (for `gen_icmp_sweep`) |
| `targets` | Iterates over `ctx.targets[:target_count]`, one generator call per target |
| `target_0` | `ctx.targets[0]` — first target host |
| `target_1` | `ctx.targets[1]` — second target host |

### `params` — common keys

| Key | Type | Generators that use it |
|-----|------|----------------------|
| `interval_s` | int or `beacon_interval` | `gen_c2_https_slow`, `gen_slow_dns_c2` |
| `jitter_pct` | float or `beacon_jitter` | same |
| `count` | int | same — number of beacon iterations |
| `ua` | string or `c2_ua` | `gen_c2_https_slow` — User-Agent string |
| `chunked` | bool | `gen_exfil_https` — chunked vs bulk exfil |
| `t_offset` | float | all — seconds added to phase base timestamp |
| `t_spacing` | float | generators with `dst: targets` — seconds between iterations |
| `sni_template` | string | `gen_tls` — SNI hostname; `{randN}` replaced with N random chars |
| `qname_template` | string | `gen_dns` — DNS query name template |
| `suppress_cached` | bool | `gen_dns` — skip if domain in DNS cache |

Special token values for `params`:

| Token | Resolves to |
|-------|-------------|
| `beacon_interval` | `profile.beacon_interval_s` |
| `beacon_jitter` | `profile.beacon_jitter_pct` |
| `c2_ua` | `profile.c2_user_agents[0]` |

---

## Generator reference

Every top-level function in `generator.py` whose name starts with `gen_` is automatically registered and available by name in playbooks.  The most useful for custom actors:

| Generator | Typical `src` | Typical `dst` | What it generates |
|-----------|--------------|--------------|-------------------|
| `gen_icmp_sweep` | attacker | `subnet_prefix` | ICMP ping sweep across /24 |
| `gen_nmap_syn` | attacker | `targets` | TCP SYN scan of 20 common ports |
| `gen_rdp_brute` | attacker | `target_0` | 6 RDP credential attempts |
| `gen_eternalblue` | attacker | `target_1` | SMBv1 MS17-010 exploit |
| `gen_ldap_recon` | attacker | `topo` | BloodHound-style LDAP queries |
| `gen_kerberoast` | pivot | `topo` | TGS-REQ for 6 service SPNs (RC4) |
| `gen_mimikatz` | pivot | `dc` | LSASS dump via SMB named pipe |
| `gen_dcsync` | pivot | `dc` | DCSync via DRSUAPI |
| `gen_pth` | pivot | `targets` | SMB2 NTLMSSP Pass-the-Hash |
| `gen_psexec` | pivot | `dc` | PsExec ADMIN$ service install |
| `gen_wmi_exec` | pivot | `targets` | WMI remote exec via DCOM |
| `gen_mfa_fatigue` | attacker | `c2` | Repeated TLS to O365 login |
| `gen_c2_https_slow` | pivot | `c2` | Periodic HTTPS beacon |
| `gen_slow_dns_c2` | pivot | `topo` | Slow DNS TXT C2 |
| `gen_dns_tunnel` | pivot | `topo` | Base32 DNS tunnel exfil |
| `gen_http_c2` | pivot | `c2` | HTTP GET/POST beacon |
| `gen_exfil_https` | pivot | `c2` | HTTPS data exfiltration |
| `gen_tls` | pivot | `c2` | Single TLS handshake |
| `gen_dns` | pivot | `topo` | Single DNS query |

---

## Template variables in strings

The `note`, `wireshark_filter`, and `analyst_note` fields support these `{...}` substitutions:

| Token | Value |
|-------|-------|
| `{attacker_ip}` | External attacker IP |
| `{pivot_ip}` | Internal pivot IP |
| `{c2_ip}` | C2 server IP |
| `{dc_ip}` | Domain controller IP |
| `{beacon_interval_s}` | `profile.beacon_interval_s` |
| `{beacon_jitter_pct_pct}` | `int(profile.beacon_jitter_pct * 100)` |

In `sni_template` and `qname_template` params: `{rand}` or `{randN}` is replaced with N random lowercase letters (default 6).

---

## Validation

Run `mirage --list-actors --playbooks-dir .` to verify your playbook loads without errors before running a full simulation.

```bash
# Validate and preview
mirage --list-actors --playbooks-dir ./my-playbooks/

# Quick test run (no report, no detections)
mirage --mode malicious --users 10 --duration 300 \
    --threat-actor BlackCat --playbooks-dir ./my-playbooks/ \
    --no-report --no-detections --output test.pcapng
```
