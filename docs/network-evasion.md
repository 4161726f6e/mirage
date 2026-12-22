# Network evasion: how robust are your network rules?

A rule that fires on the textbook form of an attack may miss the same attack once an operator
disguises it. Mirage can generate those disguised forms and score your Suricata and Sigma
rules against them, so you learn which rules are brittle before an operator does.

This is the network counterpart to host-rule robustness testing: Mirage varies the *network*
tradecraft — the beacon's server name and port, the Kerberoast ticket type, the tunnel
encoding, the service name PsExec uses — and reports, per rule and per technique, how many
of the disguises each rule still catches.

Every evasion form is tradecraft that public tooling or reported intrusions use. None of them
breaks the protocol: Zeek, Suricata and Wireshark decode a disguised run as cleanly as a plain
one, so the misses you see are the rules' blind spots, not artefacts of malformed packets.

## Two commands

```bash
# Generate one disguised run (an AES Kerberoast on an 8443 beacon)
mirage --mode both --seed 42 --threat-actor APT29 --evasion kerberoast-aes,c2-port-8443

# Score a run's own rules against every form that applies to it
mirage evade --actor APT29

# Score YOUR rules, across every built-in actor, and write a report for CI
mirage evade --rules detections/ --actor all --markdown summary.md --junit evade.xml
```

`mirage --list-evasions` prints the catalog.

## What `mirage evade` does

1. Generates the plain run (no evasion) and builds its rules — or uses the rules you pass with
   `--rules`.
2. Works out which forms apply, from the techniques the run actually executed.
3. Generates one disguised run per form.
4. Checks the rules against the plain run and every disguised run, using the same matchers as
   `mirage validate` and `mirage test`.
5. Reports:
   - **per technique** — the share of its forms that at least one rule still catches, and any
     **blind spot** (a form after which *no* rule catches the technique);
   - **per rule** — the share of the forms that disguise a technique the rule catches on which
     the rule still fires, and the forms that defeat it.

```console
$ mirage evade --actor APT29
Mirage evade: APT29
  rules: the run's own rules
  engines: suricata 7.0.3, sigma 2.5.0

  By technique (how many disguised forms a rule still catches):
    technique    robustness       forms  blind spots
    T1558.003    ######.... 67%   2/3    kerberoast-aes
    T1041        ###....... 33%   1/3    exfil-small-chunks, exfil-port-8443
    T1071.001    ########## 100%  4/4    -
    ...

  By rule (forms that disguise a technique the rule catches):
    ..........  0%   [suricata] sid 9000002  ... lookalike server name
                     defeated by: lookalike-brand-subdomain, lookalike-typosquat, lookalike-other-brand
    ##########  100% [sigma] ... RC4 service ticket requested (building block)
    ...

  overall rule robustness 48%; 2 technique(s) with a blind spot
```

A low score is not a bug in your rules; it is the point of the exercise. An IOC rule pinned to
one server name is *supposed* to be brittle (it catches this campaign, not the next). What the
report shows is where you are relying on a brittle rule for a technique with no robust backstop —
the blind spots are the rows to act on.

### Options

```
mirage evade [--actor NAME ...] [--rules PATH ...] [--forms FORM ...]
  --actor NAME            generic (default), APT29, FIN7, LAPSUS, Lazarus, VoltTyphoon,
                          a --playbooks-dir name, or all
  --rules PATH            rule file or directory to score (default: each run's own rules)
  --forms FORM            only these forms (default: every form that applies to the run)
  --seed / --users / --duration        the runs to generate (default 42 / 40 / 1800)
  --runs-dir DIR          keep the generated runs (default: a temp dir)
  --require suricata,sigma an engine that is missing is a failure (exit 3)
  --fail-under FRACTION   fail if overall rule robustness is below this
  --fail-on-blind-spots   fail if any technique is caught by no rule under some form
  --json / --csv / --markdown / --junit FILE
```

Exit codes: `0` pass, `1` a blind spot or below `--fail-under`, `2` usage/files, `3` a required
engine is missing.

## The forms

Each form changes one kind of attack step. A form applies to a run only when the run performs
that kind of step, so `mirage evade` runs the DNS-tunnel forms only when the chain tunnels over
DNS, and so on.

| Form | Changes | Tends to defeat |
|------|---------|-----------------|
| `c2-domain-rotation` | beacon's TLS server name and cert | IOC rules pinned to a server name |
| `c2-no-sni` | beacon sends no SNI (bare-IP C2) | rules needing `tls.sni` / `ssl.log` server_name |
| `c2-port-8443` | beacon on TCP 8443 | rules pinning port 443 |
| `c2-go-tls-client` | Go `crypto/tls` ClientHello (JA3/JA4) | fingerprint allow/deny lists |
| `http-c2-domain-host` | domain in the Host header | bare-IP Host rules |
| `http-c2-post` | check-in by POST, not GET | rules pinning the method |
| `http-c2-slow` | ~5-minute sleep | request-rate thresholds |
| `http-c2-port-8080` | beacon on TCP 8080 | rules pinning port 80 |
| `dns-hex-labels` | hex, not base32 (dnscat2 default) | base32-alphabet rules |
| `dns-short-labels` | data over several short labels | long-label rules |
| `dns-cname-queries` | CNAME, not TXT | TXT-only rules |
| `dns-slow` | one query every 15–25 s | query-rate thresholds |
| `exfil-small-chunks` | 24 small uploads, not 5 large | ">10 kB in one connection" rules |
| `exfil-port-8443` | upload on TCP 8443 | rules pinning port 443 |
| `exfil-server-replies` | server returns metadata | "server sends almost nothing" rules |
| `kerberoast-aes` | asks for AES tickets (etype 0x12) | RC4 / etype 0x17 rules |
| `kerberoast-slow` | one ticket every ~2 min | ticket-rate thresholds |
| `kerberoast-tcp` | Kerberos over TCP (Impacket) | UDP-only Kerberos rules |
| `lsarpc-via-lsass-pipe` | opens `\PIPE\lsass`, not `lsarpc` | rules matching the `lsarpc` pipe name |
| `psexec-renamed-service` | renamed service and binary | rules matching `PSEXESVC` |
| `svcctl-over-tcp` | service control over RPC on a dynamic TCP port | rules expecting SVCCTL over SMB/445 |
| `scan-polite` | SYNs 0.4 s apart (nmap -T2) | SYN-per-second thresholds |
| `scan-connect` | full connect() scan | bare raw-SYN rules |
| `sweep-slow` | one ping a second | echo-per-second thresholds |
| `rdp-no-cookie` | X.224 request with no mstshash cookie | mstshash-cookie rules |
| `rdp-slow` | one attempt every 30–60 s | attempt-rate thresholds |
| `lookalike-brand-subdomain` | brand as a subdomain (`sharepoint.x.com`) | `<brand>-` rules |
| `lookalike-typosquat` | misspelled brand | exact-spelling rules |
| `lookalike-other-brand` | a brand the rule does not list | fixed brand lists |
| `mfa-slow` | push every 2–3 min | sign-in-rate thresholds |
| `ldaps` | LDAP enumeration over TLS (port 636) | rules reading LDAP filters on 389 |

No form yet: DCSync, EternalBlue, WMI exec (their only forms are the technique itself), and
pass-the-hash (SMB3 encryption and paced-logon forms are planned).

Each disguised step is still fully labelled — its PCAPNG comment carries
`evasion=<form>` beside the usual `label`/`phase`/`ttp`, and the run manifest records the form
and what it chose (the service name, the ticket type, the pacing) on each event — so you can
tell which packets belong to which disguise.

## In CI

Fail a pull request that opens a blind spot, or lets overall robustness drop:

```yaml
- run: pip install "mirage-pcap[validate]"
- run: sudo apt-get install -y suricata
- run: |
    mirage evade --rules detections/ --actor all --require suricata,sigma \
                 --fail-on-blind-spots --markdown "$GITHUB_STEP_SUMMARY" --junit evade.xml
```
