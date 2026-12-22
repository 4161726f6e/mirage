"""Detection rules built from what a Mirage run actually generated.

Each attack step records two things when it is tagged (see ``observe`` and the ``tag``
helpers in generator.py):

* ``behaviors``: which traffic generator produced it (``nmap_syn``, ``dcsync``, ...).
  Rules are chosen by behavior, not by the ATT&CK ID on the label, because one ID can be
  produced in very different ways (T1071.001 is plain HTTP in the generic chain and TLS
  in most actor chains).
* ``observed``: what the packets of that step contain: client/server endpoints, DNS
  names, TLS server names, HTTP hosts.

From those, every behavior yields up to two kinds of rule per engine:

* GENERIC: the behavior itself, written to hold in a real network (protocol fields,
  thresholds, well-known identifiers such as DCE/RPC interface UUIDs). It never contains
  a value Mirage picked at random for the run.
* SPECIFIC: the same logic narrowed to the endpoints, names or hosts seen in this run,
  i.e. an IOC rule for this capture.

A behavior that leaves no evidence a given engine could see gets no rule for that
engine; the rule files say so in a comment instead of shipping a rule that cannot fire.

Suricata rules are rendered one per line (Suricata does not accept a rule split over
lines). Sigma rules are built as dictionaries and dumped with PyYAML, so indentation can
not break the file.
"""

from __future__ import annotations

import random
import re
import uuid as _uuid_mod
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import yaml

# ════════════════════════════════════════════════════════════════════════════
# What each generator is, and a default for steps recorded without one
# ════════════════════════════════════════════════════════════════════════════

#: generator function name -> behavior key used by the rule builders below
GEN_BEHAVIOR: Dict[str, str] = {
    "gen_icmp_sweep":    "icmp_sweep",
    "gen_nmap_syn":      "nmap_syn",
    "gen_ldap_recon":    "ldap_recon",
    "gen_rdp_brute":     "rdp_brute",
    "gen_mfa_fatigue":   "mfa_fatigue",
    "gen_eternalblue":   "eternalblue",
    "gen_kerberoast":    "kerberoast",
    "gen_mimikatz":      "lsass_pipe",
    "gen_dcsync":        "dcsync",
    "gen_pth":           "pth",
    "gen_psexec":        "psexec",
    "gen_wmi_exec":      "wmi_exec",
    "gen_http_c2":       "http_c2",
    "gen_c2_https_slow": "https_c2",
    "gen_dns_tunnel":    "dns_tunnel",
    "gen_slow_dns_c2":   "slow_dns_c2",
    "gen_exfil_https":   "exfil_https",
    "gen_dns":           "dns_lookup",
    "gen_tls":           "tls_session",
}

#: MITRE_TAGS key -> behavior, for steps tagged without naming their generator
KEY_BEHAVIOR: Dict[str, str] = {
    "icmp_sweep": "icmp_sweep", "nmap_syn": "nmap_syn", "rdp_brute": "rdp_brute",
    "eternalblue": "eternalblue", "kerberoast": "kerberoast", "mimikatz": "lsass_pipe",
    "pth": "pth", "psexec": "psexec", "http_c2": "http_c2", "dns_tunnel": "dns_tunnel",
    "exfil_https": "exfil_https", "wmi_exec": "wmi_exec", "ldap_recon": "ldap_recon",
    "dcsync": "dcsync", "mfa_fatigue": "mfa_fatigue",
}

#: technique -> behavior, only for events that carry no behavior at all (old manifests)
TTP_DEFAULT_BEHAVIOR: Dict[str, str] = {
    "T1018": "icmp_sweep", "T1046": "nmap_syn", "T1110.001": "rdp_brute",
    "T1210": "eternalblue", "T1558.003": "kerberoast", "T1003.001": "lsass_pipe",
    "T1550.002": "pth", "T1569.002": "psexec", "T1071.001": "http_c2",
    "T1071.004": "dns_tunnel", "T1041": "exfil_https", "T1003.006": "dcsync",
    "T1047": "wmi_exec", "T1621": "mfa_fatigue", "T1069.002": "ldap_recon",
}


def behaviors_for_generators(names) -> List[str]:
    out: List[str] = []
    for n in names:
        b = GEN_BEHAVIOR.get(n)
        if b and b not in out:
            out.append(b)
    return out


# ════════════════════════════════════════════════════════════════════════════
# Observing a step's packets
# ════════════════════════════════════════════════════════════════════════════

def tls_sni(payload: bytes) -> str:
    """Server name from a TLS ClientHello record, or "".

    Walks the record if it is well formed; otherwise looks for a server_name extension
    whose three length fields agree with each other, which also copes with the slightly
    malformed handshake headers some generators write."""
    if len(payload) < 6 or payload[0] != 0x16 or payload[5] != 0x01:
        return ""
    try:
        i = 9 + 2 + 32                                   # record+hs header, version, random
        i += 1 + payload[i]                              # session id
        i += 2 + int.from_bytes(payload[i:i + 2], "big")   # cipher suites
        i += 1 + payload[i]                              # compression
        end = i + 2 + int.from_bytes(payload[i:i + 2], "big")
        i += 2
        while i + 4 <= min(end, len(payload)):
            etype = int.from_bytes(payload[i:i + 2], "big")
            elen = int.from_bytes(payload[i + 2:i + 4], "big")
            if etype == 0 and elen >= 5:
                nlen = int.from_bytes(payload[i + 7:i + 9], "big")
                name = payload[i + 9:i + 9 + nlen].decode("ascii")
                if "." in name:
                    return name
            i += 4 + elen
    except (IndexError, UnicodeDecodeError):
        pass
    j = payload.find(b"\x00\x00", 43)
    while j != -1 and j + 9 <= len(payload):
        el = int.from_bytes(payload[j + 2:j + 4], "big")
        ll = int.from_bytes(payload[j + 4:j + 6], "big")
        nl = int.from_bytes(payload[j + 7:j + 9], "big")
        if el == ll + 2 and ll == nl + 3 and payload[j + 6] == 0 and 0 < nl < 254:
            name = payload[j + 9:j + 9 + nl]
            if re.fullmatch(rb"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", name):
                return name.decode()
        j = payload.find(b"\x00\x00", j + 1)
    return ""


def observe(raw_pkts) -> dict:
    """Summarise what a step's packets contain. Plain lists only (goes into the manifest)."""
    flows: List[list] = []
    seen = set()
    dns: List[str] = []
    sni: List[str] = []
    http: List[list] = []

    def add(lst, v):
        if v and v not in lst:
            lst.append(v)

    # first pass: who opened each TCP conversation (pure SYN sender)
    tcp_client = {}
    for p in raw_pkts:
        if p.haslayer("IP") and p.haslayer("TCP"):
            fl = int(p["TCP"].flags)
            if fl & 0x02 and not fl & 0x10:
                tcp_client[_pair(p)] = (str(p["IP"].src), int(p["TCP"].sport))
    for p in raw_pkts:
        if not p.haslayer("IP"):
            continue
        src, dst = str(p["IP"].src), str(p["IP"].dst)
        if p.haslayer("TCP"):
            sp, dp = int(p["TCP"].sport), int(p["TCP"].dport)
            cli = tcp_client.get(_pair(p))
            if cli is None:      # no SYN in the step: the lower-numbered port is the service
                cli = (src, sp) if dp < sp else (dst, dp)
            f = (cli[0], dst if cli[0] == src else src, "tcp", dp if cli[0] == src else sp)
            payload = bytes(p["TCP"].payload) if p["TCP"].payload else b""
            if payload and cli[0] == src:
                add(sni, tls_sni(payload))
                if payload[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD"):
                    lines = payload.split(b"\r\n")
                    host = next((ln.split(b":", 1)[1].strip().decode("ascii", "replace")
                                 for ln in lines[1:] if ln.lower().startswith(b"host:")), "")
                    parts = lines[0].split(b" ")
                    add(http, [host, parts[1].decode("ascii", "replace") if len(parts) > 1 else ""])
        elif p.haslayer("UDP"):
            sp, dp = int(p["UDP"].sport), int(p["UDP"].dport)
            if p.haslayer("DNS") and int(p["DNS"].qr) == 1:
                f = (dst, src, "udp", sp)
            elif p.haslayer("DNS") or dp < sp:
                f = (src, dst, "udp", dp)
            else:
                f = (dst, src, "udp", sp)
            if p.haslayer("DNS") and int(p["DNS"].qr) == 0:
                qd = p["DNS"].qd
                q = qd[0] if isinstance(qd, list) and qd else qd
                try:
                    add(dns, q.qname.decode().rstrip("."))
                except Exception:
                    pass
        elif p.haslayer("ICMP"):
            if int(p["ICMP"].type) != 8:          # only echo requests define the direction
                continue
            f = (src, dst, "icmp", 0)
        else:
            continue
        f = (str(f[0]), str(f[1]), f[2], int(f[3]))
        if f not in seen:
            seen.add(f)
            flows.append(list(f))
    return {"flows": flows, "dns": dns, "sni": sni, "http": http}


def _pair(p) -> tuple:
    a = (str(p["IP"].src), int(p["TCP"].sport))
    b = (str(p["IP"].dst), int(p["TCP"].dport))
    return (a, b) if a <= b else (b, a)


# ════════════════════════════════════════════════════════════════════════════
# Grouping a run's events into rule groups
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class Group:
    ttp: str
    phase: str
    behavior: str
    timestamp: float
    description: str
    clients: List[str] = field(default_factory=list)
    servers: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    protos: List[str] = field(default_factory=list)
    dns: List[str] = field(default_factory=list)
    sni: List[str] = field(default_factory=list)
    http: List[list] = field(default_factory=list)


def event_behaviors(ev) -> List[str]:
    b = list(getattr(ev, "behaviors", None) or [])
    if not b and ev.ttp in TTP_DEFAULT_BEHAVIOR:
        b = [TTP_DEFAULT_BEHAVIOR[ev.ttp]]
    return b


def groups_from_events(events) -> List[Group]:
    """One group per (technique, behavior), merging what each event observed."""
    groups: Dict[Tuple[str, str], Group] = {}
    for ev in sorted(events, key=lambda e: e.timestamp):
        obs = getattr(ev, "observed", None) or {}
        for beh in event_behaviors(ev):
            g = groups.get((ev.ttp, beh))
            if g is None:
                g = groups[(ev.ttp, beh)] = Group(ev.ttp, ev.phase, beh, ev.timestamp,
                                                  ev.description or ev.ttp)
            for c, s, proto, port in obs.get("flows", []):
                for lst, v in ((g.clients, c), (g.servers, s), (g.ports, port), (g.protos, proto)):
                    _add(lst, v)
            for n in obs.get("dns", []):
                _add(g.dns, n)
            for n in obs.get("sni", []):
                _add(g.sni, n)
            for h in obs.get("http", []):
                _add(g.http, list(h))
            if not obs.get("flows"):          # old manifest: fall back to the text fields
                for ip in (ev.src_ip or "").split(","):
                    _add(g.clients, ip.strip())
                for ip in (ev.dst_ip or "").split(","):
                    _add(g.servers, ip.strip())
    return list(groups.values())


def _add(lst, v):
    if v not in (None, "") and v not in lst:
        lst.append(v)


# ════════════════════════════════════════════════════════════════════════════
# Rule representations
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class SuriRule:
    variant: str              # "specific" | "generic"
    proto: str
    src: str
    sport: str
    dst: str
    dport: str
    msg: str
    options: List[str]
    confidence: str = "medium"


@dataclass
class SigmaRule:
    variant: str              # "specific" | "generic"
    title: str
    logsource: dict
    detection: dict
    falsepositives: List[str]
    level: str
    description: str = ""
    correlation: Optional[dict] = None    # {"group_by": [...], "timespan": "1m", "gt": N}


@dataclass
class Ctx:
    attacker_ip: str = ""
    pivot_ip: str = ""
    c2_ip: str = ""
    dc_ip: str = ""
    pivot_user: str = ""
    hostnames: Dict[str, str] = field(default_factory=dict)   # ip -> FQDN
    dc_hostname: str = "DC01.corp.example.local"

    def host(self, ip: str) -> str:
        if ip == self.dc_ip:
            return self.hostnames.get(ip, self.dc_hostname)
        return self.hostnames.get(ip, "")


def _addr(ips: List[str], fallback: str, limit: int = 8) -> str:
    ips = [i for i in ips if i]
    if not ips or len(ips) > limit:
        return fallback
    return ips[0] if len(ips) == 1 else "[" + ",".join(ips) + "]"


def _ports(ports, fallback="any") -> str:
    ports = [p for p in ports if isinstance(p, int) and p > 0]
    if not ports or len(ports) > 8:
        return fallback
    return str(ports[0]) if len(ports) == 1 else "[" + ",".join(str(p) for p in ports) + "]"


def _ipval(ips: List[str]):
    ips = [i for i in ips if i]
    return ips[0] if len(ips) == 1 else ips


# Brand names that phishing lookalikes borrow. A name counts as a lookalike when the brand
# is joined to other text with a hyphen, which the brands' own domains do not do
# (contoso.sharepoint.com, contoso-my.sharepoint.com are not matched: "-my.sharepoint").
LOOKALIKE_BRANDS = ("sharepoint", "onedrive", "office365", "microsoftonline", "outlook", "okta")


def lookalike_terms(names: List[str]) -> List[str]:
    terms: List[str] = []
    for n in names:
        low = n.lower()
        for b in LOOKALIKE_BRANDS:
            if f"{b}-" in low and f"{b}-" not in terms:
                terms.append(f"{b}-")
    return terms


# ════════════════════════════════════════════════════════════════════════════
# Rule builders, one per behavior
#
# Each returns (suricata_rules, sigma_rules, notes). `notes` explains, in the rule file,
# why an engine gets no rule for this behavior.
# ════════════════════════════════════════════════════════════════════════════

ZEEK_CONN = {"product": "zeek", "service": "conn"}
ZEEK_DNS = {"product": "zeek", "service": "dns"}
ZEEK_HTTP = {"product": "zeek", "service": "http"}
ZEEK_SSL = {"product": "zeek", "service": "ssl"}
WIN_SEC = {"product": "windows", "service": "security"}
WIN_SYS = {"product": "windows", "service": "system"}
SYSMON = {"product": "windows", "service": "sysmon"}


def _icmp_sweep(g: Group, c: Ctx):
    th = "threshold: type threshold, track by_src, count 20, seconds 10"
    s = [SuriRule("generic", "icmp", "any", "any", "$HOME_NET", "any",
                  "ICMP echo sweep: 20 echo requests from one source in 10s",
                  ["itype:8", th, "classtype:attempted-recon"]),
         SuriRule("specific", "icmp", _addr(g.clients, "any"), "any", "$HOME_NET", "any",
                  "ICMP echo sweep from this run's scanner",
                  ["itype:8", th, "classtype:attempted-recon"], "high")]
    base = {"proto": "icmp"}
    sig = [SigmaRule("generic", "ICMP sweep (building block)", ZEEK_CONN,
                     {"selection": base, "condition": "selection"},
                     ["Monitoring systems and authorised audits ping many hosts"], "low",
                     correlation={"group_by": ["id.orig_h"], "timespan": "10s", "gt": 15}),
           SigmaRule("specific", "ICMP sweep from this run's scanner", ZEEK_CONN,
                     {"selection": {**base, "id.orig_h": _ipval(g.clients)},
                      "condition": "selection"}, ["None in this capture"], "high")]
    return s, sig, []


_SCAN_STATES = ["REJ", "S0", "RSTO", "RSTOS0", "SH"]


def _nmap_syn(g: Group, c: Ctx):
    th = "threshold: type threshold, track by_src, count 15, seconds 5"
    s = [SuriRule("generic", "tcp", "any", "any", "$HOME_NET", "any",
                  "TCP SYN scan: 15 bare SYNs from one source in 5s",
                  ["flags:S,12", "flow:stateless", th, "classtype:attempted-recon"]),
         SuriRule("specific", "tcp", _addr(g.clients, "any"), "any", _addr(g.servers, "$HOME_NET"), "any",
                  "TCP SYN scan from this run's scanner",
                  ["flags:S,12", "flow:stateless", th, "classtype:attempted-recon"], "high")]
    base = {"proto": "tcp", "conn_state": _SCAN_STATES, "orig_bytes": 0}
    sig = [SigmaRule("generic", "Failed or half-open TCP connection (building block)", ZEEK_CONN,
                     {"selection": base, "condition": "selection"},
                     ["Vulnerability scanners and asset inventory tools"], "low",
                     correlation={"group_by": ["id.orig_h", "id.resp_h"], "timespan": "1m", "gt": 10}),
           SigmaRule("specific", "Port scan from this run's scanner", ZEEK_CONN,
                     {"selection": {**base, "id.orig_h": _ipval(g.clients)},
                      "condition": "selection"}, ["None in this capture"], "high")]
    return s, sig, []


def _ldap_recon(g: Group, c: Ctx):
    # LDAP_MATCHING_RULE_BIT_AND, used to filter userAccountControl bits (delegation,
    # disabled accounts...). Appears as an ASCII OID inside a real BER-encoded filter.
    opts = ["flow:to_server,established", 'content:"1.2.840.113556.1.4.803"',
            "classtype:attempted-recon"]
    s = [SuriRule("generic", "tcp", "any", "any", "$HOME_NET", "389",
                  "LDAP search filtering on userAccountControl bits (delegation/AD enumeration)", opts),
         SuriRule("specific", "tcp", _addr(g.clients, "any"), "any", _addr(g.servers, "$HOME_NET"), "389",
                  "LDAP enumeration from this run's host", opts, "high")]
    notes = ["Sigma: no rule. Mirage writes no LDAP log and no DC event (1644/4662) for "
             "LDAP searches, so nothing in this run could show it."]
    return s, [], notes


def _lookalike(g: Group, c: Ctx):
    terms = lookalike_terms(g.dns + g.sni)
    if not terms:
        return [], [], ["No rule: the DNS/TLS names in this step do not look like a brand lookalike."]
    s: List[SuriRule] = []
    sig: List[SigmaRule] = []
    fp = ["Brands' own partner domains that use a hyphen after the brand name"]
    for t in terms:
        if g.dns:
            s.append(SuriRule("generic", "dns", "$HOME_NET", "any", "any", "any",
                              f"DNS query for a '{t}' lookalike domain",
                              ["dns.query", f'content:"{t}"', "nocase"]))
        if g.sni:
            s.append(SuriRule("generic", "tls", "$HOME_NET", "any", "$EXTERNAL_NET", "any",
                              f"TLS to a '{t}' lookalike server name",
                              ["tls.sni", f'content:"{t}"', "nocase"]))
    if g.dns:
        sig.append(SigmaRule("generic", "DNS query for a cloud-brand lookalike domain", ZEEK_DNS,
                             {"selection": {"query|contains": terms}, "condition": "selection"}, fp, "medium"))
    if g.sni:
        sig.append(SigmaRule("generic", "TLS to a cloud-brand lookalike server name", ZEEK_SSL,
                             {"selection": {"server_name|contains": terms}, "condition": "selection"}, fp, "medium"))
    for name in [n for n in g.dns if lookalike_terms([n])][:2]:
        s.append(SuriRule("specific", "dns", "any", "any", "any", "any",
                          f"DNS query for this run's lookalike domain {name}",
                          ["dns.query", f'content:"{name}"', "nocase", "isdataat:!1,relative"], "high"))
        sig.append(SigmaRule("specific", f"DNS query for {name}", ZEEK_DNS,
                             {"selection": {"query": name}, "condition": "selection"},
                             ["None in this capture"], "high"))
    for name in [n for n in g.sni if lookalike_terms([n])][:2]:
        s.append(SuriRule("specific", "tls", "any", "any", "any", "any",
                          f"TLS to this run's lookalike server name {name}",
                          ["tls.sni", f'content:"{name}"', "nocase", "isdataat:!1,relative"], "high"))
        sig.append(SigmaRule("specific", f"TLS to {name}", ZEEK_SSL,
                             {"selection": {"server_name": name}, "condition": "selection"},
                             ["None in this capture"], "high"))
    return s, sig, []


def _rdp_brute(g: Group, c: Ctx):
    opts = ["flow:to_server,established", 'content:"Cookie|3a| mstshash="', "depth:40",
            "threshold: type threshold, track by_src, count 5, seconds 60", "classtype:attempted-user"]
    s = [SuriRule("generic", "tcp", "any", "any", "$HOME_NET", "3389",
                  "RDP brute force: 5 RDP connection requests from one source in 60s", opts),
         SuriRule("specific", "tcp", _addr(g.clients, "any"), "any", _addr(g.servers, "$HOME_NET"), "3389",
                  "RDP brute force from this run's attacker", opts, "high")]
    base = {"EventID": 4625, "LogonType": 10}
    sig = [SigmaRule("generic", "Failed RDP logon (building block)", WIN_SEC,
                     {"selection": base, "condition": "selection"},
                     ["Users mistyping passwords; the threshold rule needs more than 5 in a minute"], "low",
                     correlation={"group_by": ["IpAddress"], "timespan": "1m", "gt": 5}),
           SigmaRule("specific", "Failed RDP logons from this run's attacker", WIN_SEC,
                     {"selection": {**base, "IpAddress": _ipval(g.clients)}, "condition": "selection"},
                     ["None in this capture"], "high")]
    return s, sig, []


def _mfa_fatigue(g: Group, c: Ctx):
    opts = ["flow:to_server,established", "tls.sni", 'content:"login.microsoftonline.com"', "nocase",
            "threshold: type threshold, track by_src, count 8, seconds 600", "classtype:attempted-user"]
    s = [SuriRule("generic", "tls", "any", "any", "any", "443",
                  "Many Azure AD sign-in sessions from one source in 10 minutes (MFA push bombing)", opts),
         SuriRule("specific", "tls", _addr(g.clients, "any"), "any", _addr(g.servers, "any"), "443",
                  "Azure AD sign-in burst from this run's attacker", opts, "high")]
    base = {"EventID": 4625}
    sig = [SigmaRule("generic", "Failed logon (building block)", WIN_SEC,
                     {"selection": base, "condition": "selection"},
                     ["Users with expired passwords; needs more than 5 from one address in 10 minutes"], "low",
                     correlation={"group_by": ["IpAddress"], "timespan": "10m", "gt": 5}),
           SigmaRule("specific", "Failed logons from this run's attacker", WIN_SEC,
                     {"selection": {**base, "IpAddress": _ipval([c.attacker_ip] if c.attacker_ip else g.clients)},
                      "condition": "selection"}, ["None in this capture"], "high")]
    return s, sig, []


def _eternalblue(g: Group, c: Ctx):
    opts = ["flow:to_server,established", 'content:"|ff|SMB|72|"', "offset:4", "depth:5",
            "classtype:attempted-admin"]
    s = [SuriRule("generic", "tcp", "any", "any", "$HOME_NET", "445",
                  "SMBv1 negotiate (EternalBlue and other SMBv1 exploits start here)", opts),
         SuriRule("specific", "tcp", _addr(g.clients, "any"), "any", _addr(g.servers, "$HOME_NET"), "445",
                  "SMBv1 negotiate from this run's attacker", opts, "high")]
    notes = ["Sigma: no rule. The exploit leaves no Windows event in Mirage, and Zeek's conn.log "
             "does not record the SMB dialect."]
    return s, [], notes


_RC4_TGS_REP = ['content:"|6d|"', "depth:1", 'content:"|a0 03 02 01 17|"', "distance:0"]


def _kerberoast(g: Group, c: Ctx):
    # The DC answers each TGS-REQ; an RC4-HMAC (etype 23) service ticket is what makes
    # Kerberoasting worthwhile, and many of them to one client in seconds is the pattern.
    th = "threshold: type threshold, track by_dst, count 3, seconds 10"
    s = [SuriRule("generic", "udp", "$HOME_NET", "88", "$HOME_NET", "any",
                  "Kerberoasting: 3 RC4-HMAC service tickets to one client in 10s",
                  _RC4_TGS_REP + [th, "classtype:attempted-recon"]),
         SuriRule("specific", "udp", _addr(g.servers, "$HOME_NET"), "88", _addr(g.clients, "$HOME_NET"), "any",
                  "Kerberoasting by this run's pivot", _RC4_TGS_REP + [th, "classtype:attempted-recon"], "high")]
    base = {"EventID": 4769, "TicketEncryptionType": "0x17"}
    flt = {"ServiceName|endswith": "$"}
    ip = _ipval([f"::ffff:{x}" for x in g.clients] + list(g.clients))
    sig = [SigmaRule("generic", "RC4 service ticket requested (building block)", WIN_SEC,
                     {"selection": base, "filter_machine": flt, "condition": "selection and not filter_machine"},
                     ["Legacy services that only support RC4"], "low",
                     correlation={"group_by": ["IpAddress"], "timespan": "1m", "gt": 3}),
           SigmaRule("specific", "RC4 service tickets for this run's pivot", WIN_SEC,
                     {"selection": {**base, "IpAddress": ip}, "condition": "selection"},
                     ["None in this capture"], "high")]
    return s, sig, []


# An access mask that includes PROCESS_VM_READ (0x0010): the 16s hex digit is odd.
# Covers 0x1010, 0x1410, 0x1418, 0x1438, 0x143a, 0x1fffff... without listing tools' masks.
_VM_READ = r"^0x[0-9a-fA-F]*[13579bdfBDF][0-9a-fA-F]$"


def _lsass_pipe(g: Group, c: Ctx):
    opts = ["flow:to_server,established", 'content:"|fe|SMB"',
            'content:"l|00|s|00|a|00|r|00|p|00|c|00|"', "nocase", "distance:0",
            "classtype:attempted-admin"]
    s = [SuriRule("generic", "tcp", "$HOME_NET", "any", "$HOME_NET", "445",
                  "SMB2 access to the lsarpc pipe (correlate with LSASS access on the source)", opts, "low"),
         SuriRule("specific", "tcp", _addr(g.clients, "$HOME_NET"), "any", _addr(g.servers, "$HOME_NET"), "445",
                  "lsarpc pipe use by this run's pivot", opts, "high")]
    base = {"EventID": 10, "TargetImage|endswith": "\\lsass.exe"}
    sig = [SigmaRule("generic", "LSASS opened with credential-read access", SYSMON,
                     {"selection": {**base, "GrantedAccess|re": _VM_READ},
                      "condition": "selection"}, ["AV/EDR and backup agents; check SourceImage"], "medium")]
    hosts = [h for h in (c.host(x) for x in g.clients) if h]
    if hosts:
        sig.append(SigmaRule("specific", "LSASS access on this run's pivot", SYSMON,
                             {"selection": {**base, "Computer": _ipval(hosts)}, "condition": "selection"},
                             ["None in this capture"], "high"))
    return s, sig, []


# DRSUAPI interface e3514235-4b06-11d1-ab04-00c04fc2dcd2, little-endian as in a DCE/RPC bind
DRSUAPI_LE = "35 42 51 e3 06 4b d1 11 ab 04 00 c0 4f c2 dc d2"
# SVCCTL interface 367abb81-9844-35f1-ad32-98f038001003
SVCCTL_LE = "81 bb 7a 36 44 98 f1 35 ad 32 98 f0 38 00 10 03"
# IRemoteSCMActivator 000001a0-0000-0000-c000-000000000046 (DCOM remote activation)
ISCMACT_LE = "a0 01 00 00 00 00 00 00 c0 00 00 00 00 00 00 46"


def _dcsync(g: Group, c: Ctx):
    opts = ["flow:to_server,established", 'content:"|05 00 0b|"', f'content:"|{DRSUAPI_LE}|"',
            "distance:0", "classtype:attempted-admin"]
    s = [SuriRule("generic", "tcp", "$HOME_NET", "any", "$HOME_NET", "any",
                  "DCE/RPC bind to DRSUAPI (directory replication); DCSync unless the source is a DC",
                  opts),
         SuriRule("specific", "tcp", _addr(g.clients, "$HOME_NET"), "any", _addr(g.servers, "$HOME_NET"), "any",
                  "DRSUAPI bind from this run's pivot", opts, "high")]
    props = ["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
             "89e95b76-444d-4c62-991a-0facbeda640c"]
    base = {"EventID": 4662, "AccessMask": "0x100", "Properties|contains": props}
    flt = {"SubjectUserName|endswith": "$"}
    sig = [SigmaRule("generic", "Directory replication rights used by a non-machine account", WIN_SEC,
                     {"selection": base, "filter_machine": flt, "condition": "selection and not filter_machine"},
                     ["Azure AD Connect and other sync accounts; allow-list them"], "high")]
    if c.pivot_user:
        sig.append(SigmaRule("specific", "Directory replication by this run's pivot account", WIN_SEC,
                             {"selection": {**base, "SubjectUserName": c.pivot_user}, "condition": "selection"},
                             ["None in this capture"], "high"))
    return s, sig, []


def _pth(g: Group, c: Ctx):
    opts = ["flow:to_server,established", 'content:"|fe|SMB"', 'content:"NTLMSSP|00 03 00 00 00|"',
            "distance:0", "threshold: type threshold, track by_src, count 3, seconds 300",
            "classtype:policy-violation"]
    s = [SuriRule("generic", "tcp", "$HOME_NET", "any", "$HOME_NET", "445",
                  "NTLM authentication over SMB from one host to others, 3 in 5 minutes", opts, "low"),
         SuriRule("specific", "tcp", _addr(g.clients, "$HOME_NET"), "any", _addr(g.servers, "$HOME_NET"), "445",
                  "NTLM over SMB from this run's pivot", opts, "high")]
    base = {"EventID": 4624, "LogonType": 3, "LogonProcessName": "NtLmSsp",
            "AuthenticationPackageName": "NTLM"}
    flt = {"TargetUserName": "ANONYMOUS LOGON"}
    sig = [SigmaRule("generic", "Network logon with NTLM (pass-the-hash candidate)", WIN_SEC,
                     {"selection": base, "filter_anonymous": flt,
                      "condition": "selection and not filter_anonymous"},
                     ["Legacy NTLM between servers; compare source and target roles"], "medium"),
           SigmaRule("specific", "NTLM network logons from this run's pivot", WIN_SEC,
                     {"selection": {**base, "IpAddress": _ipval(g.clients)}, "condition": "selection"},
                     ["None in this capture"], "high")]
    return s, sig, []


def _psexec(g: Group, c: Ctx):
    opts = ["flow:to_server,established", 'content:"|05 00 0b|"', f'content:"|{SVCCTL_LE}|"',
            "distance:0", "classtype:attempted-admin"]
    s = [SuriRule("generic", "tcp", "$HOME_NET", "any", "$HOME_NET", "445",
                  "Remote service control (SVCCTL bind over SMB): PsExec, sc.exe, remote installers", opts),
         SuriRule("specific", "tcp", _addr(g.clients, "$HOME_NET"), "any", _addr(g.servers, "$HOME_NET"), "445",
                  "Remote service control by this run's pivot", opts, "high")]
    base = {"EventID": 7045}
    sel = {"ServiceName": "PSEXESVC"}
    sel2 = {"ImagePath|endswith": "\\PSEXESVC.exe"}
    sig = [SigmaRule("generic", "PsExec service installed", WIN_SYS,
                     {"selection": base, "service_name": sel, "service_image": sel2,
                      "condition": "selection and 1 of service_*"},
                     ["Administrators using PsExec"], "medium")]
    hosts = [h for h in (c.host(x) for x in g.servers) if h]
    if hosts:
        sig.append(SigmaRule("specific", "PsExec service on this run's target", WIN_SYS,
                             {"selection": {**base, "Computer": _ipval(hosts)}, "service_name": sel,
                              "condition": "selection and service_name"},
                             ["None in this capture"], "high"))
    return s, sig, []


def _wmi_exec(g: Group, c: Ctx):
    opts = ["flow:to_server,established", 'content:"|05 00 0b|"', "depth:3",
            f'content:"|{ISCMACT_LE}|"', "distance:0", "classtype:attempted-admin"]
    srv = [x for x in g.servers]
    s = [SuriRule("generic", "tcp", "$HOME_NET", "any", "$HOME_NET", "135",
                  "DCOM remote activation (IRemoteSCMActivator bind): WMI or DCOM lateral movement", opts, "low"),
         SuriRule("specific", "tcp", _addr(g.clients, "$HOME_NET"), "any", _addr(srv, "$HOME_NET"), "135",
                  "DCOM remote activation by this run's pivot", opts, "high")]
    base = {"EventID": 1, "ParentImage|endswith": "\\WmiPrvSE.exe",
            "Image|endswith": ["\\cmd.exe", "\\powershell.exe"]}
    sig = [SigmaRule("generic", "Shell started by the WMI provider host", SYSMON,
                     {"selection": base, "condition": "selection"},
                     ["Management agents that run scripts through WMI"], "high")]
    hosts = [h for h in (c.host(x) for x in g.servers) if h]
    if hosts:
        sig.append(SigmaRule("specific", "WMI shell on this run's targets", SYSMON,
                             {"selection": {**base, "Computer": _ipval(hosts)}, "condition": "selection"},
                             ["None in this capture"], "high"))
    return s, sig, []


_RAW_IP_HOST = r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$"


def _http_c2(g: Group, c: Ctx):
    th = "threshold: type threshold, track by_src, count 5, seconds 900"
    opts = ["flow:established,to_server", "http.host", 'content:"."',
            f'pcre:"/{_RAW_IP_HOST}/"', th, "classtype:trojan-activity"]
    s = [SuriRule("generic", "http", "$HOME_NET", "any", "$EXTERNAL_NET", "any",
                  "Repeated HTTP requests to a bare IP Host header (beaconing)", opts),
         SuriRule("specific", "http", _addr(g.clients, "$HOME_NET"), "any", _addr(g.servers, "$EXTERNAL_NET"),
                  _ports(g.ports), "HTTP beacon from this run's pivot to its C2",
                  ["flow:established,to_server", "http.method", 'content:"GET"', th, "classtype:trojan-activity"],
                  "high")]
    base = {"host|re": _RAW_IP_HOST}
    sig = [SigmaRule("generic", "HTTP request with a bare IP Host header (building block)", ZEEK_HTTP,
                     {"selection": base, "condition": "selection"},
                     ["Appliances and update services addressed by IP"], "low",
                     correlation={"group_by": ["id.orig_h", "id.resp_h"], "timespan": "15m", "gt": 4}),
           SigmaRule("specific", "HTTP from this run's pivot to its C2", ZEEK_HTTP,
                     {"selection": {"id.orig_h": _ipval(g.clients), "id.resp_h": _ipval(g.servers)},
                      "condition": "selection"}, ["None in this capture"], "high")]
    return s, sig, []


def _https_c2(g: Group, c: Ctx):
    # Other steps (phishing, exfiltration) can reach the same address over TLS, so the IOC
    # rule also pins the beacon's server name when the capture shows one.
    s = []
    for name in g.sni[:2]:
        s.append(SuriRule("specific", "tls", _addr(g.clients, "$HOME_NET"), "any",
                          _addr(g.servers, "$EXTERNAL_NET"), _ports(g.ports, "443"),
                          f"TLS session from this run's pivot to its C2 address ({name})",
                          ["flow:established,to_server", "tls.sni", f'content:"{name}"', "nocase",
                           "isdataat:!1,relative", "threshold: type limit, track by_src, count 1, seconds 60",
                           "classtype:trojan-activity"], "high"))
    if not s:
        s = [SuriRule("specific", "tls", _addr(g.clients, "$HOME_NET"), "any", _addr(g.servers, "$EXTERNAL_NET"),
                      _ports(g.ports, "443"), "TLS session from this run's pivot to its C2 address",
                      ["flow:established,to_server", "threshold: type limit, track by_src, count 1, seconds 60",
                       "classtype:trojan-activity"], "high")]
    sel = {"id.orig_h": _ipval(g.clients), "id.resp_h": _ipval(g.servers)}
    if g.sni:
        sel["server_name"] = _ipval(g.sni[:2])
    sig = [SigmaRule("specific", "TLS from this run's pivot to its C2 address", ZEEK_SSL,
                     {"selection": sel, "condition": "selection"}, ["None in this capture"], "high")]
    notes = ["No GENERIC rule: a long-interval HTTPS beacon has no single-packet or single-log-line "
             "signature. Hunt it with periodicity analysis over conn.log or ssl.log; the SPECIFIC "
             "rules are IOC rules for this capture."]
    return s, sig, notes


def _dns_tunnel(g: Group, c: Ctx, min_label: int = 30, threshold: bool = True):
    pat = r"^[a-z2-7]{%d,63}\." % min_label
    opts = ["dns.query", 'content:"."', f'pcre:"/{pat}/i"']
    if threshold:
        opts.append("threshold: type threshold, track by_src, count 5, seconds 60")
    opts.append("classtype:trojan-activity")
    domains = sorted({".".join(n.split(".")[1:]) for n in g.dns if "." in n})
    s = [SuriRule("generic", "dns", "$HOME_NET", "any", "any", "any",
                  f"DNS query with a {min_label}+ character base32 label (tunnelling)", opts)]
    for d in domains[:2]:
        s.append(SuriRule("specific", "dns", "any", "any", "any", "any",
                          f"DNS tunnel to this run's domain {d}",
                          ["dns.query", f'content:".{d}"', "nocase", "endswith", "classtype:trojan-activity"],
                          "high"))
    base = {"qtype_name": "TXT", "query|re": pat}
    sig = [SigmaRule("generic", "TXT query with a long base32 label", ZEEK_DNS,
                     {"selection": base, "condition": "selection"},
                     ["Some anti-spam and CDN lookups use long labels; check the parent domain"], "medium")]
    if domains:
        sig.append(SigmaRule("specific", "DNS tunnel to this run's domain", ZEEK_DNS,
                             {"selection": {"query|endswith": ["." + d for d in domains]},
                              "condition": "selection"}, ["None in this capture"], "high"))
    return s, sig, []


def _slow_dns_c2(g: Group, c: Ctx):
    # Low-and-slow C2 sends few, shorter labels: no rate threshold, shorter minimum.
    return _dns_tunnel(g, c, min_label=15, threshold=False)


def _exfil_https(g: Group, c: Ctx):
    opts = ["flow:established,to_server", "stream_size:client,>,10000", "stream_size:server,<,1000",
            "threshold: type limit, track by_src, count 1, seconds 60", "classtype:policy-violation"]
    s = [SuriRule("generic", "tcp", "$HOME_NET", "any", "$EXTERNAL_NET", "443",
                  "One-way HTTPS upload: over 10 kB sent, under 1 kB received", opts),
         SuriRule("specific", "tcp", _addr(g.clients, "$HOME_NET"), "any", _addr(g.servers, "$EXTERNAL_NET"),
                  _ports(g.ports, "443"), "One-way upload from this run's pivot to its C2", opts, "high")]
    base = {"id.resp_p": 443, "orig_bytes|gte": 10000, "resp_bytes|lt": 1000}
    sig = [SigmaRule("generic", "HTTPS connection that uploads and receives almost nothing", ZEEK_CONN,
                     {"selection": base, "condition": "selection"},
                     ["Backup and file-sync clients; check the destination"], "medium"),
           SigmaRule("specific", "Upload from this run's pivot to its C2", ZEEK_CONN,
                     {"selection": {**base, "id.orig_h": _ipval(g.clients), "id.resp_h": _ipval(g.servers)},
                      "condition": "selection"}, ["None in this capture"], "high")]
    return s, sig, []


def _no_rule(g: Group, c: Ctx):
    return [], [], ["No rule: this step is a single ordinary-looking TLS or DNS exchange with no "
                    "signature that would separate it from normal traffic."]


BUILDERS = {
    "icmp_sweep": _icmp_sweep, "nmap_syn": _nmap_syn, "ldap_recon": _ldap_recon,
    "dns_lookup": _lookalike, "tls_session": _lookalike, "rdp_brute": _rdp_brute,
    "mfa_fatigue": _mfa_fatigue, "eternalblue": _eternalblue, "kerberoast": _kerberoast,
    "lsass_pipe": _lsass_pipe, "dcsync": _dcsync, "pth": _pth, "psexec": _psexec,
    "wmi_exec": _wmi_exec, "http_c2": _http_c2, "https_c2": _https_c2,
    "dns_tunnel": _dns_tunnel, "slow_dns_c2": _slow_dns_c2, "exfil_https": _exfil_https,
}


def merge_lookalike_groups(groups: List[Group]) -> List[Group]:
    """dns_lookup and tls_session steps of one technique are one lookalike-domain story:
    build their rules together so the generic DNS/TLS rule is written once."""
    out: List[Group] = []
    merged: Dict[str, Group] = {}
    for g in groups:
        if g.behavior in ("dns_lookup", "tls_session"):
            m = merged.get(g.ttp)
            if m is None:
                m = merged[g.ttp] = Group(g.ttp, g.phase, "lookalike", g.timestamp, g.description)
                out.append(m)
            for attr in ("clients", "servers", "ports", "protos", "dns", "sni"):
                for v in getattr(g, attr):
                    _add(getattr(m, attr), v)
        else:
            out.append(g)
    return out


def build_rules(g: Group, c: Ctx):
    fn = _lookalike if g.behavior == "lookalike" else BUILDERS.get(g.behavior, _no_rule)
    return fn(g, c)


# ════════════════════════════════════════════════════════════════════════════
# Rendering
# ════════════════════════════════════════════════════════════════════════════

def render_suricata(r: SuriRule, ttp: str, phase: str, actor: str, sid: int) -> str:
    label = "SPECIFIC" if r.variant == "specific" else "GENERIC"
    who = actor if r.variant == "specific" else "MITRE"
    msg = f"{who} {ttp} {phase.replace('_', ' ').title()} [{label}] {r.msg}".replace('"', "'").replace(";", ",")
    meta = f"tactic {phase}, technique {ttp}"
    if r.variant == "specific":
        meta += f", actor {actor.replace(' ', '_')}"
    meta += f", confidence {r.confidence}"
    opts = "; ".join([f'msg:"{msg}"'] + r.options + [f"metadata: {meta}", f"sid:{sid}", "rev:1"]) + ";"
    return f"alert {r.proto} {r.src} {r.sport} -> {r.dst} {r.dport} ({opts})"


def sigma_uid(rng: random.Random) -> str:
    return str(_uuid_mod.UUID(int=rng.getrandbits(128), version=4))


class _Dumper(yaml.SafeDumper):
    def increase_indent(self, flow=False, indentless=False):   # indent list items under their key
        return super().increase_indent(flow, False)


def _str_repr(dumper, data):
    style = "'" if (data[:1] in "%*&!@`{[|>'\"#?:-," or ": " in data or " #" in data
                    or re.fullmatch(r"[0-9.x+\-]+|true|false|null|yes|no|on|off", data, re.I)) else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_Dumper.add_representer(str, _str_repr)


def dump_yaml(doc: dict) -> str:
    return yaml.dump(doc, Dumper=_Dumper, sort_keys=False, default_flow_style=False,
                     allow_unicode=True, width=1000, indent=4)
