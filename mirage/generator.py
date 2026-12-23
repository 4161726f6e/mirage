#!/usr/bin/env python3
"""
Mirage — enterprise network traffic simulation
=============================================
Generates realistic synthetic enterprise network traffic for:
  - Blue team analyst training
  - Tabletop exercise (TTX) support
  - SIEM/IDS/EDR rule validation
  - SOC onboarding and detection engineering

Design principles:
  - Behavioral profiles: users behave differently based on role
  - Diurnal realism: traffic follows time-of-day patterns
  - Multi-subnet topology: management, servers, workstations, DMZ, branch
  - L2 fabric: ARP, gratuitous ARP, 802.1Q VLAN tags, STP
  - PCAPNG output with per-packet labels (benign/phase/TTP)
  - Scale: supports hundreds to thousands of hosts
  - Malicious activity embedded in realistic benign noise

Usage:
  mirage --mode benign    --output benign.pcapng
  mirage --mode malicious --output attack.pcapng
  mirage --mode both      --output enterprise.pcapng \\
      --users 500 --duration 28800 --subnets 4 --day-offset 8

Arguments:
  --mode        benign | malicious | both | report-only  (default: both)
                report-only: regenerate PDF from an existing .json manifest
  --output      output filename base (default: enterprise_traffic.pcapng)
  --users       number of simulated user endpoints (default: 200, min: 5 for attack modes)
  --servers     number of server endpoints (default: 20)
  --duration    simulation window in seconds (default: 28800 = 8h workday, min: 60)
  --day-offset  hour of day to start simulation, 0-23 (default: 8 = 8 AM)
  --subnets     1-6: 1=flat, 4=HQ+servers+DMZ+WS, 6=adds two branches (default: 4)
  --vlan        enable 802.1Q VLAN tagging
  --seed        random seed for reproducible output
  --no-report   skip PDF analytical report generation

Outputs (per run):
  <output>.pcapng          PCAPNG capture with labeled attack packets
  <output>.json            JSON manifest with topology, stats, and attack summary
  <output>_report.pdf      15-page analytical report (omit with --no-report)

Requires: pip install scapy reportlab

Realism enhancements in v3:
  Tier 1 — Packet fidelity:
    - Per-host IP.id monotonic counter (OS fingerprint)
    - OS-accurate TCP SYN options (Linux: +SACK+TS+NOP; Windows: +NOP+WScale+SACK)
    - DNS cache model: suppresses repeat queries within TTL; trimodal latency
    - TCP retransmission injection with duplicate-ACK triggers
  Tier 2 — Session realism:
    - TLS session resumption with PSK / 0-RTT early data
    - HTTP/2 binary framing simulation (SETTINGS + multiplexed streams)
  Tier 3 — Protocol coverage:
    - IPv6: ICMPv6 Neighbor Discovery, DHCPv6 Solicit/Advertise
    - mDNS (224.0.0.251) + SSDP/UPnP (239.255.255.250) + IGMP membership
    - OCSP certificate validation background traffic
    - SMTP STARTTLS + IMAP IDLE persistent connections
    - IPP printing (port 631)
    - TCP keepalive probes
  Tier 4 — Behavioral depth:
    - Per-user session state machine: logon → work → break → logoff chains
    - Correlated protocol sequences (DNS → TLS → HTTP/2 within same session)
    - Role-differentiated activity chains (developer ≠ finance ≠ executive)
"""

import io
import argparse, random, struct, time, base64, math, ipaddress, sys, json, os, re, datetime, uuid, hashlib, string
from datetime import datetime, timezone
from collections import defaultdict
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple
from scapy.all import (
    Ether, IP, TCP, UDP, ICMP, ARP, Dot1Q,
    DNS, DNSQR, DNSRR,
    DHCP, BOOTP,
    Raw, STP,
)
from scapy.utils import PcapNgWriter
from mirage import wire as _wire
from mirage import evasion as _ev

# ── Constants ───────────────────────────────────────────────────────────────

DOMAIN      = "corp.example.local"
NETBIOS_DOM = "CORP"
REALM       = "CORP.EXAMPLE.LOCAL"

PUBLIC_HOSTS = [
    "microsoft.com", "office.com", "outlook.office365.com", "azure.com",
    "login.microsoftonline.com", "teams.microsoft.com", "sharepoint.com",
    "google.com", "googleapis.com", "slack.com", "zoom.us",
    "github.com", "stackoverflow.com", "npm.registry.io",
    "update.microsoft.com", "windowsupdate.com",
    "cdn.cloudflare.com", "ocsp.digicert.com", "crl.microsoft.com",
    "amazon.com", "s3.amazonaws.com", "s3.us-east-1.amazonaws.com",
    "dropbox.com", "box.com", "onedrive.live.com",
]
PUBLIC_IPS = [
    "13.107.42.14", "13.107.6.152", "104.16.99.52", "52.96.0.1",
    "34.117.188.166", "172.217.5.68", "151.101.65.69",
    "140.82.112.4", "52.113.194.132", "52.114.132.73",
    "99.84.239.1", "54.230.168.1",
]

# Browser / OS user-agents by role
UA_OFFICE = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Edge/120.0.0.0",
]
UA_DEV = [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "git/2.43.0", "python-requests/2.31.0", "npm/10.2.3 node/v20.10.0",
    "curl/8.4.0", "docker/24.0.7",
]
UA_EXEC = [
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) Safari/604.1",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 Safari/605.1.15",
]

# HTTP paths by role
PATHS_OFFICE   = ["/","index.html","/api/user","/api/tasks","/favicon.ico",
                  "/assets/bundle.js","/api/notifications","/mail/inbox",
                  "/sharepoint/sites/HR/Documents","/teams/","/calendar"]
PATHS_DEV      = ["/","/repos/","/issues","/pulls","/api/v2/repos",
                  "/registry/-/v1/search","/npm/package","/-/api/npm/v1",
                  "/raw/main/README.md","/actions/runs"]
PATHS_FINANCE  = ["/","/reports/","/gl/ledger","/ap/invoices",
                  "/budget/current","/finance/dashboard","/sap/bc/ui5_ui5"]
PATHS_HELPDESK = ["/","/tickets","/kb/","/api/agents",
                  "/assets/","/admin/dashboard","/reports/open"]

# SMB shares by role
SHARES_OFFICE  = ["FileShare","Department","HomeDir","HR$","Finance$","SYSVOL","NETLOGON"]
SHARES_DEV     = ["DevShare","Repos","Build$","Deploy$","IT$","SYSVOL"]
SHARES_FINANCE = ["Finance$","Accounting","Reports","HomeDir","SYSVOL"]

# Attacker C2 domains (DNS tunnel, HTTP beacon)
C2_DOMAINS = [
    "analytics.trkdata.xyz", "cdn.update-patch.net", "api.metrics-collector.io",
    "telemetry.app-sync.com", "update.svc-monitor.net",
]

# MITRE ATT&CK technique IDs by generator
MITRE_TAGS = {
    "nmap_syn":      "T1046",    # Network Service Discovery
    "icmp_sweep":    "T1018",    # Remote System Discovery
    "rdp_brute":     "T1110.001",# Brute Force: Password Guessing
    "eternalblue":   "T1210",    # Exploitation of Remote Services
    "kerberoast":    "T1558.003",# Steal/Forge Kerberos Tickets: Kerberoasting
    "mimikatz":      "T1003.001",# Credential Dumping: LSASS Memory
    "pth":           "T1550.002",# Pass the Hash
    "psexec":        "T1569.002",# System Services: Service Execution
    "http_c2":       "T1071.001",# Application Layer Protocol: Web Protocols
    "dns_tunnel":    "T1071.004",# Application Layer Protocol: DNS
    "exfil_https":   "T1041",    # Exfiltration Over C2 Channel
    "llmnr_poison":  "T1557.001",# Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning
    "rdp_hijack":    "T1563.002",# Remote Service Session Hijacking: RDP Hijacking
    "wmi_exec":      "T1047",    # Windows Management Instrumentation
    "ldap_recon":    "T1069.002",# Permission Groups Discovery: Domain Groups (LDAP enumeration)
    "dcsync":        "T1003.006",# OS Credential Dumping: DCSync
    "mfa_fatigue":   "T1621",    # Multi-Factor Authentication Request Generation
    "spearphish_link":       "T1566.002", # Phishing: Spearphishing Link
    "spearphish_attachment": "T1566.001", # Phishing: Spearphishing Attachment
    "supply_chain":  "T1195.002",# Supply Chain Compromise: Software Supply Chain
    "exploit_public":"T1190",    # Exploit Public-Facing Application
}

# ── Dataclasses ──────────────────────────────────────────────────────────────

@dataclass
class Host:
    ip: str
    mac: str
    hostname: str
    username: str
    role: str          # office|developer|finance|helpdesk|executive|server|dc|infra
    subnet: str        # management|servers|workstations|dmz|branch1|branch2
    vlan_id: int = 0
    os_ttl: int = 128  # 128=Windows, 64=Linux

@dataclass
class Subnet:
    name: str
    network: ipaddress.IPv4Network
    gateway_ip: str
    gateway_mac: str
    vlan_id: int
    dc_ip: str = ""
    proxy_ip: str = ""

@dataclass
class Packet:
    pkt: object
    label: str = "benign"
    phase: str = ""
    ttp: str = ""
    comment: str = ""

# ── Topology builder ─────────────────────────────────────────────────────────

def _rmac(oui="00:50:56"):
    return f"{oui}:{random.randint(0,255):02x}:{random.randint(0,255):02x}:{random.randint(0,255):02x}"

def build_topology(n_subnets: int, n_users: int, n_servers: int, seed: int) -> Tuple[Dict[str,Subnet], List[Host], Dict]:
    rng = random.Random(seed)

    subnet_defs = [
        ("management",   "10.0.0.0/24",   "10.0.0.1",   10, "management"),
        ("servers",      "10.0.1.0/24",   "10.0.1.1",   20, "servers"),
        ("workstations", "10.0.8.0/22",   "10.0.8.1",  30, "workstations"),
        ("dmz",          "10.0.254.0/24", "10.0.254.1",  40, "dmz"),
        ("branch1",      "10.1.0.0/22",   "10.1.0.1",   50, "workstations"),
        ("branch2",      "10.2.0.0/22",   "10.2.0.1",   60, "workstations"),
    ][:max(1, n_subnets)]

    subnets: Dict[str,Subnet] = {}
    for name, cidr, gw_ip, vlan, role in subnet_defs:
        net = ipaddress.ip_network(cidr)
        gw_mac = _rmac("00:0c:29")
        subnets[name] = Subnet(
            name=name, network=net,
            gateway_ip=gw_ip, gateway_mac=gw_mac,
            vlan_id=vlan,
        )

    # Infrastructure IPs in management subnet
    mgmt_hosts = list(ipaddress.ip_network("10.0.0.0/24").hosts())
    dc_ip        = str(mgmt_hosts[9])   # .10
    dc2_ip       = str(mgmt_hosts[10])  # .11
    dhcp_ip      = str(mgmt_hosts[9])
    ntp_ip       = str(mgmt_hosts[9])
    syslog_ip    = str(mgmt_hosts[24])  # .25
    snmp_ip      = str(mgmt_hosts[25])  # .26
    proxy_ip     = str(mgmt_hosts[19])  # .20
    file_svr_ip  = str(mgmt_hosts[29])  # .30
    jump_svr_ip  = str(mgmt_hosts[39])  # .40

    if "management" in subnets:
        subnets["management"].dc_ip    = dc_ip
        subnets["management"].proxy_ip = proxy_ip
    for sn in subnets.values():
        sn.dc_ip    = dc_ip
        sn.proxy_ip = proxy_ip

    # Fixed infra hosts
    infra = {
        "dc1":       Host(dc_ip,       _rmac("00:50:56"), f"dc01.{DOMAIN}",    "Administrator", "dc",     "management", subnets["management"].vlan_id, 128),
        "dc2":       Host(dc2_ip,      _rmac("00:50:56"), f"dc02.{DOMAIN}",    "Administrator", "dc",     "management", subnets["management"].vlan_id, 128),
        "syslog":    Host(syslog_ip,   _rmac("00:50:56"), f"syslog.{DOMAIN}",  "svc_syslog",    "server", "management", subnets["management"].vlan_id, 64),
        "snmpmgr":   Host(snmp_ip,     _rmac("00:50:56"), f"snmpmgr.{DOMAIN}", "svc_monitoring","server", "management", subnets["management"].vlan_id, 64),
        "proxy":     Host(proxy_ip,    _rmac("00:50:56"), f"proxy.{DOMAIN}",   "svc_proxy",     "server", "management", subnets["management"].vlan_id, 64),
        "filesvr":   Host(file_svr_ip, _rmac("00:50:56"), f"filesvr.{DOMAIN}", "svc_files",     "server", "servers",    subnets.get("servers",subnets["management"]).vlan_id, 128),
        "jumpsvr":   Host(jump_svr_ip, _rmac("00:50:56"), f"jump.{DOMAIN}",    "svc_jump",      "server", "servers",    subnets.get("servers",subnets["management"]).vlan_id, 64),
    }

    # Generate user endpoints
    role_weights = [("office",0.50),("developer",0.18),("finance",0.12),
                    ("helpdesk",0.08),("executive",0.07),("infra",0.05)]
    roles_pool = []
    for role, wt in role_weights:
        roles_pool.extend([role] * int(wt * 1000))

    first_names = ["James","Mary","John","Patricia","Robert","Jennifer","Michael",
                   "Linda","William","Barbara","David","Susan","Richard","Jessica",
                   "Joseph","Sarah","Thomas","Karen","Charles","Lisa","Kevin","Amy",
                   "Mark","Angela","Steven","Melissa","Paul","Deborah","Andrew","Stephanie"]
    last_names  = ["Smith","Johnson","Williams","Brown","Jones","Garcia","Miller",
                   "Davis","Wilson","Taylor","Anderson","Thomas","Jackson","White",
                   "Harris","Martin","Thompson","Young","Walker","Hall","Allen","King"]

    user_hosts: List[Host] = []
    ws_subnet_names = [n for n in subnets if n in ("workstations","branch1","branch2")]
    if not ws_subnet_names:
        ws_subnet_names = list(subnets.keys())

    # Pool of available IPs per subnet
    avail: Dict[str,list] = {}
    for sname, sn in subnets.items():
        avail[sname] = [str(h) for h in list(sn.network.hosts())[5:]]

    used_ips = set(h.ip for h in infra.values())
    used_users = set()

    def next_ip(sname):
        while avail[sname]:
            ip = avail[sname].pop(0)
            if ip not in used_ips:
                used_ips.add(ip)
                return ip
        return None

    oui_by_role = {
        "office":    "00:1a:4b",
        "developer": "00:1c:42",
        "finance":   "00:0c:29",
        "helpdesk":  "00:50:56",
        "executive": "ac:de:48",
        "infra":     "00:25:90",
    }

    ws_idx = 0
    for i in range(n_users):
        role = rng.choice(roles_pool)
        sname = ws_subnet_names[ws_idx % len(ws_subnet_names)]
        ws_idx += 1

        ip = next_ip(sname)
        if ip is None:
            continue

        fn = rng.choice(first_names)
        ln = rng.choice(last_names)
        uname = f"{fn[0].lower()}{ln.lower()}{rng.randint(1,99):02d}"
        while uname in used_users:
            uname += str(rng.randint(0,9))
        used_users.add(uname)

        os_ttl = 64 if role == "developer" and rng.random() < 0.3 else 128
        hostname = f"{role[:3].upper()}-{rng.randint(10000,99999)}"

        user_hosts.append(Host(
            ip=ip,
            mac=_rmac(oui_by_role.get(role,"00:50:56")),
            hostname=f"{hostname}.{DOMAIN}",
            username=uname,
            role=role,
            subnet=sname,
            vlan_id=subnets[sname].vlan_id,
            os_ttl=os_ttl,
        ))

    # Generate server endpoints in servers subnet
    svr_sname = "servers" if "servers" in subnets else list(subnets.keys())[0]
    svr_roles  = ["server"] * n_servers
    svc_names  = ["sql01","sql02","app01","app02","web01","web02","exchange01",
                  "sharepoint01","backup01","monitor01","siem01","vault01","print01"]
    for i, svr_role in enumerate(svr_roles):
        ip = next_ip(svr_sname)
        if ip is None:
            break
        sname_str = svc_names[i % len(svc_names)]
        user_hosts.append(Host(
            ip=ip,
            mac=_rmac("00:50:56"),
            hostname=f"{sname_str}.{DOMAIN}",
            username=f"svc_{sname_str}",
            role="server",
            subnet=svr_sname,
            vlan_id=subnets[svr_sname].vlan_id,
            os_ttl=128,
        ))

    topo_meta = {
        "dc_ip":       dc_ip,
        "dc2_ip":      dc2_ip,
        "dhcp_ip":     dhcp_ip,
        "ntp_ip":      ntp_ip,
        "syslog_ip":   syslog_ip,
        "snmp_ip":     snmp_ip,
        "proxy_ip":    proxy_ip,
        "file_svr_ip": file_svr_ip,
        "jump_svr_ip": jump_svr_ip,
        "dc_mac":      infra["dc1"].mac,
        "gateways":    {name: sn.gateway_mac for name,sn in subnets.items()},
        "gateway_ips": {name: sn.gateway_ip  for name,sn in subnets.items()},
        "names":       {h.ip: h.hostname for h in list(infra.values()) + user_hosts},
    }
    _HOST_NAMES.clear()
    _HOST_NAMES.update(topo_meta["names"])
    return subnets, user_hosts, topo_meta

# ── Timing helpers ────────────────────────────────────────────────────────────


# ── IP.id per-host counter (realistic OS fingerprint) ────────────────────────
# Windows 8+: random per-connection (use random 16-bit)
# Windows XP/7: global monotonic counter
# Linux: random per-connection (approximated as per-host random increment)
_ip_id_counters: dict = {}

def _next_ip_id(src_ip: str, os_ttl: int = 128) -> int:
    """Per-host IP identifier. Windows = small step; Linux = large random step."""
    if src_ip not in _ip_id_counters:
        _ip_id_counters[src_ip] = random.randint(1, 65535)
    val = _ip_id_counters[src_ip]
    step = random.randint(1, 3) if os_ttl == 128 else random.randint(1, 300)
    _ip_id_counters[src_ip] = (val + step) & 0xFFFF
    return val

def _reset_ip_id_counters():
    _ip_id_counters.clear()

# ── TCP option sets by OS ─────────────────────────────────────────────────────
_tcp_ts_counters: dict = {}   # src_ip -> ts_val

def _external_ttl(base_ttl: int = 128, hops: int = None) -> int:
    """Return a TTL that looks like it transited a realistic number of hops.

    External internet traffic arrives with TTLs like 52, 55, 57, 63, 110, 113, etc.
    These are always less than the OS default (128 or 64) because of routing hops.
    """
    if hops is None:
        hops = random.randint(3, 18)   # typical internet hop count
    return max(1, base_ttl - hops)


def _tcp_opts_syn(host_ttl: int, src_ip: str = "") -> list:
    """Realistic TCP SYN options. Linux: MSS+SACK+TS+NOP+WScale. Windows: MSS+NOP+WScale+SACK."""
    if host_ttl == 64:
        if src_ip not in _tcp_ts_counters:
            _tcp_ts_counters[src_ip] = random.randint(100000, 9999999)
        ts_val = _tcp_ts_counters[src_ip]
        _tcp_ts_counters[src_ip] = (ts_val + random.randint(50, 150)) & 0xFFFFFFFF
        return [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (ts_val, 0)), ("NOP", None), ("WScale", 7)]
    return [("MSS", 1460), ("NOP", None), ("WScale", 8), ("SAckOK", b"")]

def _tcp_window(os_ttl: int, wscale: int = 8) -> int:
    """Realistic TCP advertised receive window for data packets (16-bit field).

    The ADVERTISED window in the packet is the unscaled value.
    After WScale option negotiation (wscale=8), effective window = advertised << 8.
    So advertised=64240 → effective=16MB, which is realistic for modern OS.

    Linux: typically 29200, 43690, 64240 (TCP autotuning)
    Windows: typically 8192, 16384, 32768, 65535
    """
    if os_ttl == 64:   # Linux
        return random.choice([29200, 43690, 64240, 32120, 49640])
    else:              # Windows
        return random.choice([8192, 16384, 32768, 65535, 65535])


def _tcp_ts_opts(src_ip: str, peer_ts: int = 0) -> list:
    """TCP Timestamp option for DATA packets (after negotiation).

    Returns [(Timestamp, (tsval, tsecr))] if this host uses timestamps
    (i.e., was configured with TTL 64 / Linux), else [].
    """
    if src_ip not in _tcp_ts_counters:
        return []
    ts_val = _tcp_ts_counters[src_ip]
    _tcp_ts_counters[src_ip] = (ts_val + random.randint(5, 50)) & 0xFFFFFFFF
    return [("Timestamp", (ts_val, peer_ts)), ("NOP", None), ("NOP", None)]


def _tcp_opts_synack(server_ttl: int, src_ip: str = "", client_ts: int = 0) -> list:
    """Realistic SYN-ACK options, echoing client timestamp if Linux."""
    if server_ttl == 64:
        if src_ip not in _tcp_ts_counters:
            _tcp_ts_counters[src_ip] = random.randint(100000, 9999999)
        ts_val = _tcp_ts_counters[src_ip]
        _tcp_ts_counters[src_ip] = (ts_val + random.randint(50, 150)) & 0xFFFFFFFF
        return [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (ts_val, client_ts)), ("NOP", None), ("WScale", 6)]
    return [("MSS", 1460), ("NOP", None), ("WScale", 6), ("SAckOK", b"")]

# ── DNS cache model ───────────────────────────────────────────────────────────
# Per-host dict: qname -> expiry_timestamp
_dns_cache: dict = {}   # (host_ip, qname) -> expiry_ts

def _dns_cache_hit(host_ip: str, qname: str, now: float) -> bool:
    """Return True if the DNS answer is still cached (suppress new query)."""
    key = (host_ip, qname.lower().rstrip('.'))
    return _dns_cache.get(key, 0) > now

def _dns_cache_set(host_ip: str, qname: str, now: float, ttl: int = 300):
    key = (host_ip, qname.lower().rstrip('.'))
    _dns_cache[key] = now + ttl + random.uniform(-30, 30)   # ±30s jitter

def _dns_response_latency(qname: str) -> float:
    """Realistic DNS latency: 80% cache <1ms, 15% upstream 5-50ms, 5% recursive 50-500ms."""
    r = random.random()
    if r < 0.80:    return random.uniform(0.0001, 0.001)   # cache hit
    elif r < 0.95:  return random.uniform(0.005, 0.050)    # upstream forwarder
    else:           return random.uniform(0.050, 0.500)    # cold recursive

def _reset_dns_cache():
    _dns_cache.clear()

# ── IAT burst model ───────────────────────────────────────────────────────────
def _burst_times(base_t: float, n_pkts: int, mean_gap_ms: float = 0.3) -> list:
    """Timestamps for n_pkts in a single TCP burst (deterministic sub-ms spacing)."""
    times = [base_t]
    for _ in range(n_pkts - 1):
        times.append(times[-1] + random.uniform(0.0001, mean_gap_ms / 1000.0))
    return times

def diurnal_weight(second_of_day: float) -> float:
    """Return 0–1 activity multiplier based on time of day (enterprise workday)."""
    h = second_of_day / 3600.0
    early     = 0.15 * math.exp(-0.5 * ((h -  7.0) / 0.8)**2)
    morning   = 0.80 * math.exp(-0.5 * ((h -  9.0) / 1.2)**2)
    afternoon = 0.60 * math.exp(-0.5 * ((h - 14.0) / 1.8)**2)
    eod       = 0.35 * math.exp(-0.5 * ((h - 16.5) / 0.8)**2)
    night     = 0.03
    return max(night, early + morning + afternoon + eod)

def jit(base: float, pct: float = 0.15) -> float:
    return base * (1.0 + random.uniform(-pct, pct))

# ── Role-based activity profiles ─────────────────────────────────────────────

# Each profile: dict of activity -> base probability per minute tick
# Probabilities are at peak activity; scaled by diurnal_weight at runtime

ROLE_PROFILES = {
    "office": {
        "dns":      0.90,
        "https":    0.75,
        "http":     0.45,
        "smb":      0.35,
        "netbios":  0.40,
        "ntp":      0.08,
        "icmp":     0.05,
        "ssh":      0.02,
        "kerberos": 0.15,
        "ldap":     0.10,
        "snmp":     0.00,
        "syslog":   0.20,
        "dns_dest": ["microsoft.com","office.com","outlook.office365.com",
                     "teams.microsoft.com","sharepoint.com","zoom.us"],
        "ua":       UA_OFFICE,
        "paths":    PATHS_OFFICE,
        "shares":   SHARES_OFFICE,
        "ssh_prob": 0.0,
    },
    "developer": {
        "dns":      0.95,
        "https":    0.85,
        "http":     0.40,
        "smb":      0.20,
        "netbios":  0.20,
        "ntp":      0.06,
        "icmp":     0.10,
        "ssh":      0.30,
        "kerberos": 0.10,
        "ldap":     0.05,
        "snmp":     0.00,
        "syslog":   0.10,
        "dns_dest": ["github.com","stackoverflow.com","npmjs.com",
                     "registry.npmjs.org","pypi.org","hub.docker.com",
                     "s3.amazonaws.com","api.github.com"],
        "ua":       UA_DEV,
        "paths":    PATHS_DEV,
        "shares":   SHARES_DEV,
        "ssh_dur":  (30, 600),
    },
    "finance": {
        "dns":      0.85,
        "https":    0.70,
        "http":     0.30,
        "smb":      0.50,
        "netbios":  0.35,
        "ntp":      0.08,
        "icmp":     0.03,
        "ssh":      0.00,
        "kerberos": 0.20,
        "ldap":     0.15,
        "snmp":     0.00,
        "syslog":   0.20,
        "dns_dest": ["microsoft.com","office.com","bankofamerica.com",
                     "wellsfargo.com","jpmorgan.com","federalreserve.gov"],
        "ua":       UA_OFFICE,
        "paths":    PATHS_FINANCE,
        "shares":   SHARES_FINANCE,
    },
    "helpdesk": {
        "dns":      0.85,
        "https":    0.65,
        "http":     0.35,
        "smb":      0.30,
        "netbios":  0.50,
        "ntp":      0.10,
        "icmp":     0.25,
        "ssh":      0.15,
        "kerberos": 0.20,
        "ldap":     0.25,
        "snmp":     0.15,
        "syslog":   0.30,
        "dns_dest": ["microsoft.com","support.microsoft.com","docs.microsoft.com",
                     "techcommunity.microsoft.com","azure.com"],
        "ua":       UA_OFFICE,
        "paths":    PATHS_HELPDESK,
        "shares":   SHARES_OFFICE,
        "ssh_dur":  (10, 120),
    },
    "executive": {
        "dns":      0.80,
        "https":    0.65,
        "http":     0.20,
        "smb":      0.15,
        "netbios":  0.20,
        "ntp":      0.05,
        "icmp":     0.02,
        "ssh":      0.00,
        "kerberos": 0.10,
        "ldap":     0.05,
        "snmp":     0.00,
        "syslog":   0.10,
        "dns_dest": ["microsoft.com","office.com","linkedin.com",
                     "wsj.com","bloomberg.com","cnbc.com"],
        "ua":       UA_EXEC,
        "paths":    PATHS_OFFICE,
        "shares":   SHARES_OFFICE,
    },
    "infra": {
        "dns":      0.70,
        "https":    0.50,
        "http":     0.20,
        "smb":      0.20,
        "netbios":  0.30,
        "ntp":      0.20,
        "icmp":     0.35,
        "ssh":      0.50,
        "kerberos": 0.25,
        "ldap":     0.30,
        "snmp":     0.40,
        "syslog":   0.50,
        "winrm":    0.15,
        "dns_dest": ["microsoft.com","azure.com","aws.amazon.com",
                     "monitoring.example.local","update.microsoft.com"],
        "ua":       UA_DEV,
        "paths":    PATHS_HELPDESK,
        "shares":   ["IT$","SYSVOL","NETLOGON","AdminShare$"],
        "ssh_dur":  (30, 300),
    },
    "server": {
        "dns":      0.40,
        "https":    0.30,
        "http":     0.10,
        "smb":      0.10,
        "netbios":  0.20,
        "ntp":      0.25,
        "icmp":     0.05,
        "ssh":      0.00,
        "kerberos": 0.15,
        "ldap":     0.10,
        "snmp":     0.30,
        "syslog":   0.60,
        "dns_dest": ["update.microsoft.com","ocsp.digicert.com",
                     "crl.microsoft.com","azure.com"],
        "ua":       UA_OFFICE,
        "paths":    ["/health","/api/status","/metrics","/ping"],
        "shares":   ["SYSVOL","NETLOGON"],
    },
}

# ── Packet building primitives ───────────────────────────────────────────────

def _eth(src: str, dst: str, vlan_id: int = 0) -> object:
    e = Ether(src=src, dst=dst)
    if vlan_id:
        return e / Dot1Q(vlan=vlan_id)
    return e

def _ip(src: str, dst: str, ttl: int = None, os_ttl: int = 128) -> object:
    """Build IP layer with realistic per-host IP.id counter."""
    effective_ttl = ttl if ttl is not None else (os_ttl or random.randint(55, 128))
    return IP(src=src, dst=dst, ttl=effective_ttl,
              id=_next_ip_id(src, effective_ttl))

def _tcp_hs(pkts: list, src: str, dst: str, sp: int, dp: int,
             t: float, host: 'Host', dst_mac: str, vlan: int = 0,
             server_ttl: int = None, rtt: float = None):
    """3-way handshake with OS-accurate TCP options and per-host IP.id.

    server_ttl: IP TTL of the SYN-ACK (default: 64, as before).
    rtt: when given, the SYN-ACK arrives one rtt after the SYN and the ACK just after it,
         and the SYN-ACK carries TCP timestamps only if the SYN did (RFC 7323)."""
    sc = random.randint(1_000_000, 4_000_000_000)
    ss = random.randint(1_000_000, 4_000_000_000)
    sm = host.mac; dm = dst_mac

    syn_opts  = _tcp_opts_syn(host.os_ttl, src)
    # Extract client TS value so server can echo it (Linux Timestamps option)
    cli_ts = 0
    for opt in syn_opts:
        if isinstance(opt, tuple) and opt[0] == "Timestamp":
            cli_ts = opt[1][0]; break

    syn    = _eth(sm,dm,vlan)/_ip(src,dst,host.os_ttl)/TCP(sport=sp,dport=dp,flags="S",seq=sc,options=syn_opts)
    if rtt is None:
        sa_opts = _tcp_opts_synack(64,dst,cli_ts)
    else:
        sa_opts = _tcp_opts_synack(64 if any(isinstance(o, tuple) and o[0] == "Timestamp" for o in syn_opts)
                                   else 128, dst, cli_ts)
    synack = (_eth(dm,sm,vlan)/(_ip(dst,src,os_ttl=64) if server_ttl is None else _ip(dst,src,server_ttl))/
              TCP(sport=dp,dport=sp,flags="SA",seq=ss,ack=sc+1,window=8192 if rtt is None else _tcp_window(64),
                  options=sa_opts))
    win_c = _tcp_window(host.os_ttl)
    win_s = _tcp_window(64)   # servers typically Linux
    ts_c  = _tcp_ts_opts(src) if (rtt is None or cli_ts) else []
    ts_s  = _tcp_ts_opts(dst, cli_ts)
    ack   = _eth(sm,dm,vlan)/_ip(src,dst,host.os_ttl)/TCP(sport=sp,dport=dp,flags="A",
                seq=sc+1,ack=ss+1,window=win_c,options=ts_c)
    if rtt is None:
        syn.time=t; synack.time=t+jit(.02); ack.time=t+jit(.04)
    else:
        syn.time=t; synack.time=t+rtt; ack.time=t+rtt+random.uniform(0.00003, 0.0003)
    pkts.extend([syn,synack,ack])
    return sc+1, ss+1, win_c, win_s

def _tcp_fin(pkts: list, src: str, dst: str, sp: int, dp: int,
              sc: int, ss: int, t: float, host: 'Host', dst_mac: str, vlan: int = 0):
    """TCP FIN/ACK teardown — builds raw bytes and wraps in scapy Ether for compatibility."""
    wc = _tcp_window(host.os_ttl)
    r_f  = _eth_ip_tcp(host.mac, dst_mac, src, dst, sp, dp, sc,   ss,   _TCP_FA,  wc,    vlan=vlan)
    r_fa = _eth_ip_tcp(dst_mac, host.mac, dst, src, dp, sp, ss,   sc+1, _TCP_FA,  65535, vlan=vlan)
    r_la = _eth_ip_tcp(host.mac, dst_mac, src, dst, sp, dp, sc+1, ss+1, _TCP_ACK, wc,    vlan=vlan)
    for raw, ts in ((r_f, t), (r_fa, t+.01), (r_la, t+.02)):
        pkt = Ether(raw); pkt.time = ts; pkt._cached_raw = raw
        pkts.append(pkt)

def _tcp_rst(pkts: list, src: str, dst: str, sp: int, dp: int,
              seq: int, t: float, host: 'Host', dst_mac: str, vlan: int = 0):
    rst = _eth(host.mac, dst_mac, vlan)/_ip(src,dst,host.os_ttl)/TCP(sport=sp,dport=dp,flags="R",seq=seq)
    rst.time = t
    pkts.append(rst)

# ── L2 Fabric generators ─────────────────────────────────────────────────────

def gen_arp_request(pkts: list, host: Host, target_ip: str, t: float, vlan: int = 0):
    """ARP who-has request."""
    pkt = (_eth(host.mac, "ff:ff:ff:ff:ff:ff", vlan) /
           ARP(op=1, hwsrc=host.mac, psrc=host.ip,
               hwdst="00:00:00:00:00:00", pdst=target_ip))
    pkt.time = t
    pkts.append(pkt)

def gen_arp_reply(pkts: list, host: Host, requester_ip: str, requester_mac: str,
                  t: float, vlan: int = 0):
    """ARP is-at reply."""
    pkt = (_eth(host.mac, requester_mac, vlan) /
           ARP(op=2, hwsrc=host.mac, psrc=host.ip,
               hwdst=requester_mac, pdst=requester_ip))
    pkt.time = t
    pkts.append(pkt)

def gen_gratuitous_arp(pkts: list, host: Host, t: float, vlan: int = 0):
    """Gratuitous ARP (IP conflict detection / cache update)."""
    pkt = (_eth(host.mac, "ff:ff:ff:ff:ff:ff", vlan) /
           ARP(op=2, hwsrc=host.mac, psrc=host.ip,
               hwdst="ff:ff:ff:ff:ff:ff", pdst=host.ip))
    pkt.time = t
    pkts.append(pkt)

def gen_stp_bpdu(pkts: list, gw_mac: str, t: float, vlan: int = 0):
    """STP BPDU from a switch port (background L2 noise)."""
    pkt = (Ether(src=gw_mac, dst="01:80:c2:00:00:00") /
           STP(rootid=32768, rootmac=gw_mac, bridgeid=32768,
               bridgemac=gw_mac, portid=0x8001, age=0, maxage=20,
               hellotime=2, fwddelay=15))
    pkt.time = t
    pkts.append(pkt)

def gen_llmnr(pkts: list, host: Host, query_name: str, t: float, vlan: int = 0):
    """LLMNR query (Link-Local Multicast Name Resolution). Constant Windows background."""
    txid = random.randint(1, 65535)
    pkt = (_eth(host.mac, "01:00:5e:00:00:fc", vlan) /
           _ip(host.ip, "224.0.0.252", ttl=1) /
           UDP(sport=5355, dport=5355) /
           DNS(id=txid, rd=0, qd=DNSQR(qname=query_name, qtype="A")))
    pkt.time = t
    pkts.append(pkt)

# ════════════════════════════════════════════════════════════════════════════
# ENHANCEMENT 2: PAYLOAD ENTROPY MODEL
# Real network payloads have characteristic entropy signatures:
#   - HTTP/HTML:          low entropy (~4.5 bits/byte) — human-readable text
#   - TLS application data: high entropy (~7.9 bits/byte) — encrypted
#   - DNS query names:    medium entropy, following English letter frequencies
#   - SMB path strings:   low entropy, repetitive Windows path patterns
#   - NTP/SNMP bodies:    fixed-format, low-to-medium entropy
# We replace random.randint(0,255) payloads with entropy-matched generators.
# ════════════════════════════════════════════════════════════════════════════

# English letter frequency table for DNS-label-like generation
_EN_FREQ = (
    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeee"   # ~13% e
    "ttttttttttttttttttttttttttt"       # ~9%  t
    "aaaaaaaaaaaaaaaaaaaaaaaaa"          # ~8%  a
    "ooooooooooooooooooooooooo"          # ~7.5%
    "iiiiiiiiiiiiiiiiiiiiiiii"           # ~7%  i
    "nnnnnnnnnnnnnnnnnnnnnnnn"           # ~6.7%
    "sssssssssssssssssssssss"            # ~6.3%
    "hhhhhhhhhhhhhhhhhhhhh"              # ~6%  h
    "rrrrrrrrrrrrrrrrrrrr"               # ~6%  r
    "dddddddddddddddddd"                 # ~4.3%
    "llllllllllllllll"                   # ~4%  l
    "cccccccccccccc"                     # ~2.8%
    "uuuuuuuuuuuuu"                      # ~2.8%
    "mmmmmmmmmmmm"                       # ~2.4%
    "wwwwwwwwwww"                        # ~2.3%
    "fffffffffff"                        # ~2.2%
    "gggggggg"                           # ~2%  g
    "yyyyyyy"                            # ~1.9%
    "pppppp"                             # ~1.5%
    "bbbbbb"                             # ~1.4%
    "vvvvv"                              # ~1%  v
    "kkkk"                               # ~0.7%
    "jj" "xx" "qq" "zz"                  # rare
    "-_0123456789"                        # DNS-safe punctuation
)

# Common enterprise HTTP/HTML content fragments (low entropy)
_HTTP_BODIES = [
    b"<!DOCTYPE html><html><head><title>Enterprise Portal</title></head>"
    b"<body><div id=\"app\"><h1>Welcome</h1><p>Loading application...</p></div></body></html>",

    b"<!DOCTYPE html><html><body>"
    b"<div class=\"container\"><nav class=\"navbar\"><ul><li>Home</li><li>Dashboard</li>"
    b"<li>Reports</li><li>Settings</li></ul></nav>"
    b"<main><h2>Dashboard</h2><p>No alerts at this time.</p></main></div></body></html>",

    b"{\"status\":\"ok\",\"version\":\"2.1.4\",\"timestamp\":1704067200,"
    b"\"user\":{\"id\":12345,\"role\":\"user\",\"department\":\"Engineering\"},"
    b"\"features\":[\"reports\",\"export\",\"api\"],\"quota\":{\"used\":1024,\"limit\":10240}}",

    b"{\"data\":{\"items\":[],\"total\":0,\"page\":1,\"pageSize\":25},"
    b"\"meta\":{\"requestId\":\"abc-123\",\"duration\":12}}",

    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
    b"Cache-Control: no-cache\r\n\r\n{\"pong\":true}",
]

# SMB file/path strings (realistic enterprise file server paths)
_SMB_PATHS = [
    b"\\Department\\FY2024\\Q4_Budget_Review.xlsx",
    b"\\HomeDir\\jsmith\\Documents\\project_notes.docx",
    b"\\Finance$\\Reports\\Monthly\\December_2024.xlsx",
    b"\\IT$\\Scripts\\deploy_v2.ps1",
    b"\\HR$\\Policies\\Employee_Handbook_2024.pdf",
    b"\\Department\\Marketing\\Assets\\logo_v3.png",
    b"\\SYSVOL\\corp.example.local\\Policies\\{31B2F340}\\gpt.ini",
    b"\\NETLOGON\\logon.bat",
    b"\\Repos\\internal\\app-backend\\src\\main.py",
    b"\\Build$\\artifacts\\v2.4.1\\app.jar",
]


def _entropy_bytes(n: int, entropy_bits: float = 7.9) -> bytes:
    """Generate n bytes with approximately the requested Shannon entropy.

    entropy_bits=7.9 → near-random (encrypted/compressed data)
    entropy_bits=6.5 → moderate (base64, binary protocols)
    entropy_bits=4.5 → text-like (HTML, JSON)
    entropy_bits=3.0 → repetitive (padding, protocol headers)

    Implementation: blend uniform random bytes with a low-entropy pattern
    to hit the target entropy level.
    """
    if entropy_bits >= 7.8:
        # Fully random — encrypted / compressed
        return bytes(random.randint(0, 255) for _ in range(n))

    elif entropy_bits >= 6.0:
        # Base64-range: only printable ASCII (64-character alphabet)
        alphabet = (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                    b"0123456789+/=")
        return bytes(random.choice(alphabet) for _ in range(n))

    elif entropy_bits >= 4.0:
        # Text-like: English letter distribution with HTML/JSON punctuation
        punctuation = b"<>/{}[]():,. \r\n\t\"'=-_"
        pool = _EN_FREQ.encode() + punctuation * 3
        return bytes(random.choice(pool) for _ in range(n))

    else:
        # Low entropy: repetitive protocol-like data (NULs, fixed headers)
        pattern = bytes([0x00, 0x00, random.randint(0, 255), 0x00] * ((n // 4) + 1))
        return pattern[:n]


def _dns_label(length: int = None) -> str:
    """Generate a realistic DNS label using English letter frequencies.

    Real domain names look like: 'accounts', 'cdn', 'api', 'static', 'assets'
    Not like: 'xqzfvwbmkj'  (pure random)
    """
    if length is None:
        length = random.randint(4, 12)
    pool = _EN_FREQ
    label = "".join(random.choice(pool) for _ in range(length))
    # Ensure it starts with a letter and is valid
    if label[0] in "0123456789-_":
        label = random.choice("abcdefghijklmnopqrstuvwxyz") + label[1:]
    return label


def _http_body(role: str = "office") -> bytes:
    """Return a realistic HTTP response body appropriate for the user role.

    Entropy: ~4.2–5.1 bits/byte (text/HTML/JSON)
    """
    if role in ("developer", "infra"):
        # Developers see JSON API responses more than HTML
        api_responses = [
            b'{"status":"success","data":{"build":"passing","coverage":87.3,'
            b'"tests":{"passed":312,"failed":0,"skipped":4}}}',
            b'{"repos":[{"name":"app-backend","stars":12,"language":"Python"},'
            b'{"name":"frontend","stars":8,"language":"TypeScript"}],"total":2}',
            b'{"id":"pr-4521","title":"fix: resolve memory leak in worker pool",'
            b'"state":"open","additions":34,"deletions":12,"changed_files":3}',
        ]
        return random.choice(api_responses)
    else:
        return random.choice(_HTTP_BODIES)


def _tls_app_data(size: int) -> bytes:
    """Return high-entropy bytes simulating TLS application data.

    Real TLS records: entropy ≈ 7.95 bits/byte (encrypted, indistinguishable
    from random).  Random bytes are correct here.
    """
    return _entropy_bytes(size, entropy_bits=7.9)


def _smb_filename() -> bytes:
    """Return a realistic SMB file path string."""
    return random.choice(_SMB_PATHS)


def _dns_tunnel_label(length: int = 50) -> str:
    """Generate a base32-like DNS tunnel label (high entropy, long).

    Real dnscat2/iodine labels look like base32-encoded binary data:
    long, uppercase/lowercase, sometimes padding chars.
    Entropy: ~4.7 bits/byte (base32 alphabet of 32 chars).
    """
    b32_chars = "abcdefghijklmnopqrstuvwxyz234567"
    return "".join(random.choice(b32_chars) for _ in range(length))

def _dns_hex_label(length: int = 50) -> str:
    """A hex-encoded DNS tunnel label, as dnscat2 sends by default."""
    return "".join(random.choice("0123456789abcdef") for _ in range(length))

def _dns_tunnel_qname(c2d: str):
    """(labels-before-the-domain, qtype) for a tunnel query, honouring active evasion forms.
    Returns a qname string and a qtype name."""
    qtype = "TXT"
    if _ev.on("dns-cname-queries"):
        qtype = "CNAME"; _ev.detail("qtype", "CNAME")
    if _ev.on("dns-short-labels"):
        _ev.detail("labels", "4-5 short labels")
        parts = [_dns_tunnel_label(random.randint(10, 14)) for _ in range(random.randint(4, 5))]
        return ".".join(parts) + "." + c2d, qtype
    if _ev.on("dns-hex-labels"):
        _ev.detail("encoding", "hex")
        return _dns_hex_label(random.randint(44, 55)) + "." + c2d, qtype
    return _dns_tunnel_label(random.randint(44, 55)) + "." + c2d, qtype


# ── BENIGN protocol generators ────────────────────────────────────────────────

def gen_dhcp(pkts: list, host: Host, topo: dict, off: float, vlan: int = 0):
    """Full DHCP DORA sequence."""
    xid = random.randint(0x10000000, 0xFFFFFFFF)
    t   = off
    mac_b = bytes.fromhex(host.mac.replace(":",""))
    dhcp_ip = topo["dhcp_ip"]
    gw      = topo.get("gateway_ips", topo.get("gateways", {})).get(host.subnet, "10.0.0.1")

    disc = (_eth(host.mac,"ff:ff:ff:ff:ff:ff",vlan) /
            IP(src="0.0.0.0",dst="255.255.255.255") /
            UDP(sport=68,dport=67) /
            BOOTP(op=1,chaddr=mac_b,xid=xid) /
            DHCP(options=[("message-type","discover"),
                           ("hostname",host.hostname.encode()),"end"]))
    disc.time = t;  pkts.append(disc)

    offer = (_eth(topo["dc_mac"],host.mac,vlan) /
             IP(src=dhcp_ip,dst="255.255.255.255") /
             UDP(sport=67,dport=68) /
             BOOTP(op=2,yiaddr=host.ip,chaddr=mac_b,xid=xid) /
             DHCP(options=[("message-type","offer"),("server_id",dhcp_ip),
                            ("lease_time",86400),("subnet_mask","255.255.0.0"),
                            ("router",gw),("name_server",topo["dc_ip"]),"end"]))
    offer.time = t+.05; pkts.append(offer)

    req = (_eth(host.mac,"ff:ff:ff:ff:ff:ff",vlan) /
           IP(src="0.0.0.0",dst="255.255.255.255") /
           UDP(sport=68,dport=67) /
           BOOTP(op=1,chaddr=mac_b,xid=xid) /
           DHCP(options=[("message-type","request"),("server_id",dhcp_ip),
                          ("requested_addr",host.ip),"end"]))
    req.time = t+.10; pkts.append(req)

    ack = (_eth(topo["dc_mac"],host.mac,vlan) /
           IP(src=dhcp_ip,dst="255.255.255.255") /
           UDP(sport=67,dport=68) /
           BOOTP(op=2,yiaddr=host.ip,chaddr=mac_b,xid=xid) /
           DHCP(options=[("message-type","ack"),("server_id",dhcp_ip),
                          ("lease_time",86400),("subnet_mask","255.255.0.0"),
                          ("router",gw),("name_server",topo["dc_ip"]),"end"]))
    ack.time = t+.15; pkts.append(ack)

def gen_dns(pkts: list, host: Host, qname: str, qtype: str, off: float,
            answer_ip: str = None, gw_mac: str = "", topo: dict = None, vlan: int = 0,
            suppress_cached: bool = True):
    """DNS query + response with cache suppression and realistic latency model.

    suppress_cached: if True and the host has this name cached (TTL not expired),
                     skip generating the query (mimics OS resolver cache behavior).
    """
    t    = off
    dc_ip = topo["dc_ip"] if topo else "10.0.0.10"
    gw    = gw_mac or (topo["gateways"].get(host.subnet,"") if topo else "")
    qtmap = {"A":1,"PTR":12,"MX":15,"SRV":33,"TXT":16,"AAAA":28}
    qn    = qtmap.get(qtype, 1)

    # Cache suppression: skip if we already have a valid cached answer
    if suppress_cached and qtype in ("A","AAAA") and _dns_cache_hit(host.ip, qname, t):
        return

    txid = random.randint(1, 65535)
    q = (_eth(host.mac, gw or "ff:ff:ff:ff:ff:ff", vlan) /
         _ip(host.ip, dc_ip, host.os_ttl) /
         UDP(sport=random.randint(1024,65000), dport=53) /
         DNS(id=txid, rd=1, qd=DNSQR(qname=qname, qtype=qn)))
    q.time = t; pkts.append(q)

    aip     = answer_ip or random.choice(PUBLIC_IPS)
    rec_ttl = random.randint(60, 3600)
    lat     = _dns_response_latency(qname)
    # 2% NXDOMAIN (typos, expired names, blocklist)
    is_nxdomain = (answer_ip is None and random.random() < 0.02)
    if is_nxdomain:
        r = (_eth(gw or (topo["dc_mac"] if topo else "ff:ff:ff:ff:ff:ff"), host.mac, vlan) /
             _ip(dc_ip, host.ip, 64) /
             UDP(sport=53, dport=q[UDP].sport) /
             DNS(id=txid, qr=1, rd=1, ra=1, rcode=3,
                 qd=DNSQR(qname=qname, qtype=qn)))
        r.time = t + lat; pkts.append(r)
        return   # no cache entry for NXDOMAIN
    ans = DNSRR(rrname=qname, ttl=rec_ttl, rdata=aip)
    r = (_eth(gw or (topo["dc_mac"] if topo else "ff:ff:ff:ff:ff:ff"), host.mac, vlan) /
         _ip(dc_ip, host.ip, 64) /
         UDP(sport=53, dport=q[UDP].sport) /
         DNS(id=txid, qr=1, rd=1, ra=1,
             qd=DNSQR(qname=qname, qtype=qn), an=ans))
    r.time = t + lat; pkts.append(r)
    _dns_cache_set(host.ip, qname, t, rec_ttl)

def gen_icmp(pkts: list, host: Host, dst_ip: str, count: int, off: float,
             gw_mac: str = "", vlan: int = 0):
    t = off
    for i in range(count):
        payload = bytes(random.randint(0,255) for _ in range(32))
        rq = (_eth(host.mac, gw_mac or "ff:ff:ff:ff:ff:ff", vlan) /
              _ip(host.ip, dst_ip, host.os_ttl) /
              ICMP(type=8, id=random.randint(1,65535), seq=i) / Raw(load=payload))
        rq.time = t + i*jit(1.0); pkts.append(rq)
        rp = (_eth(gw_mac or "ff:ff:ff:ff:ff:ff", host.mac, vlan) /
              _ip(dst_ip, host.ip) /
              ICMP(type=0, id=rq[ICMP].id, seq=i) / Raw(load=payload))
        rp.time = rq.time+jit(.015); pkts.append(rp)

def gen_netbios(pkts: list, host: Host, off: float, vlan: int = 0):
    t  = off
    bc = f"{host.ip.rsplit('.',1)[0]}.255"
    nb_q = (_eth(host.mac,"ff:ff:ff:ff:ff:ff",vlan) /
            _ip(host.ip, bc, 128) /
            UDP(sport=137,dport=137) /
            Raw(load=(b"\x00\x01\x01\x10\x00\x01\x00\x00\x00\x00\x00\x00"
                      b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x20\x00\x01")))
    nb_q.time = t; pkts.append(nb_q)

    nb_d = (_eth(host.mac,"ff:ff:ff:ff:ff:ff",vlan) /
            _ip(host.ip, bc, 128) /
            UDP(sport=138,dport=138) /
            Raw(load=b"\x11\x00\x00\x00" + host.ip.encode() + b"\x00"*16 + b"\x20WORKGROUP\x00"))
    nb_d.time = t+.5; pkts.append(nb_d)

def gen_http(pkts: list, host: Host, server_ip: str, hostname: str, path: str,
             off: float, gw_mac: str = "", vlan: int = 0, code: int = 200):
    sp = random.randint(49152,65535); t = off
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"
    sc, ss, _wc, _ws = _tcp_hs(pkts, host.ip, server_ip, sp, 80, t, host, dm, vlan)
    profile = ROLE_PROFILES.get(host.role, ROLE_PROFILES["office"])
    ua = random.choice(profile.get("ua", UA_OFFICE))

    req = (f"GET /{path.lstrip('/')} HTTP/1.1\r\nHost: {hostname}\r\n"
           f"User-Agent: {ua}\r\n"
           f"Accept: text/html,application/xhtml+xml,application/json\r\n"
           f"Accept-Language: en-US,en;q=0.9\r\n"
           f"Connection: keep-alive\r\n\r\n").encode()
    _r = _eth_ip_tcp(host.mac,dm,host.ip,server_ip,sp,80,sc,ss,_TCP_PA,_tcp_window(host.os_ttl),req,vlan)
    _rp = Ether(_r); _rp.time = t+.05; _rp._cached_raw = _r
    pkts.append(_rp); sc += len(req)

    # Realistic response code distribution
    if code == 200:
        roll = random.random()
        if   roll < 0.65: code = 200
        elif roll < 0.80: code = 304   # Not Modified
        elif roll < 0.88: code = 301   # Redirect
        elif roll < 0.94: code = 302   # Found
        elif roll < 0.97: code = 206   # Partial Content
        else:              code = 404  # Not Found

    srv_ttl = _external_ttl(64)   # servers look like they're through routers
    if code == 304:
        resp = (f"HTTP/1.1 304 Not Modified\r\nCache-Control: max-age=3600\r\n"
                f"ETag: \"{random.randint(0x10000,0xfffff):x}\"\r\n\r\n").encode()
        _r304 = _eth_ip_tcp(dm,host.mac,server_ip,host.ip,80,sp,ss,sc,_TCP_PA,_tcp_window(64),resp,vlan)
        rr = Ether(_r304); rr.time = t+jit(.12); rr._cached_raw = _r304
        pkts.append(rr)
        _tcp_fin(pkts,host.ip,server_ip,sp,80,sc,ss+len(resp),t+.3,host,dm,vlan)
        return

    smap = {200:"OK",206:"Partial Content",301:"Moved Permanently",302:"Found",
            404:"Not Found",403:"Forbidden",500:"Internal Server Error"}
    body = _http_body(host.role)   # role-appropriate low-entropy HTML/JSON
    resp = (f"HTTP/1.1 {code} {smap.get(code,'OK')}\r\nContent-Type: text/html\r\n"
            f"Content-Length: {len(body)}\r\nServer: Microsoft-IIS/10.0\r\n"
            f"X-Powered-By: ASP.NET\r\n\r\n").encode() + body
    _r3 = _eth_ip_tcp(dm,host.mac,server_ip,host.ip,80,sp,ss,sc,_TCP_PA,_tcp_window(64),resp,vlan)
    _rr3 = Ether(_r3); _rr3.time = t+jit(.12); _rr3._cached_raw = _r3
    pkts.append(_rr3); ss += len(resp)
    _tcp_fin(pkts,host.ip,server_ip,sp,80,sc,ss,t+.3,host,dm,vlan)


def gen_tls(pkts: list, host: Host, server_ip: str, sni: str, off: float,
            gw_mac: str = "", vlan: int = 0):
    """Full TLS session (TLS 1.3 or 1.2 with certificates) with request and response data."""
    _tls_session(pkts, host, server_ip, sni, off, gw_mac or "ff:ff:ff:ff:ff:ff", vlan,
                 up=random.randint(300, 1400), down=random.randint(500, 4096))

def gen_smb(pkts: list, host: Host, server_ip: str, share: str, off: float,
            gw_mac: str = "", vlan: int = 0):
    """SMB 3.1.1 file access: negotiate, Kerberos session setup, tree connect, open,
    read (or write), close, tree disconnect."""
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"
    server = _name_of(server_ip) or f"filesvr.{DOMAIN}"
    conv, smb = _smb_open(pkts, host, server_ip, server, off, dm, vlan)
    _smb_auth_kerberos(conv, smb, host, server)
    _smb_tree(conv, smb, f"\\\\{server}\\{share}", pipe=False)
    path = _smb_filename().decode("ascii", "replace").lstrip("\\")
    path = path.split("\\", 1)[1] if "\\" in path else path
    is_text = path.lower().endswith((".ps1", ".bat", ".ini", ".txt", ".csv"))
    size = random.randint(600, 6000) if is_text else random.randint(8000, 48000)
    writing = random.random() < 0.2
    conv.c(smb.create_req(path, access=0x0012019F if writing else 0x00120089,
                          disposition=5 if writing else 1, options=0x44 if writing else 0x40,
                          oplock=0xFF))
    resp, fid = smb.create_resp(conv.t, 0 if writing else size, created=writing)
    conv.s(resp)
    data = _file_bytes(size, is_text)
    if writing:
        conv.c(smb.write_req(fid, data), gap=random.uniform(0.0005, 0.004))
        conv.s(smb.write_resp(len(data)))
    else:
        conv.c(smb.read_req(fid, min(size, 65536)), gap=random.uniform(0.0003, 0.002))
        conv.s(smb.read_resp(data[:65536]))
    conv.c(smb.close_req(fid), gap=random.uniform(0.001, 0.05))
    conv.s(smb.close_resp())
    conv.c(smb.tree_disconnect_req(), gap=random.uniform(0.01, 0.3))
    conv.s(smb.tree_disconnect_resp())
    conv.c(smb.logoff_req(), gap=random.uniform(0.001, 0.01))
    conv.s(smb.logoff_resp())
    conv.close(gap=random.uniform(0.001, 0.02))

def gen_ssh(pkts: list, host: Host, server_ip: str, off: float,
            gw_mac: str = "", vlan: int = 0, dur: int = 30):
    sp = random.randint(49152,65535); t = off
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"
    sc, ss, _wc, _ws = _tcp_hs(pkts, host.ip, server_ip, sp, 22, t, host, dm, vlan)

    svr_banner = b"SSH-2.0-OpenSSH_9.0p1 Ubuntu-1ubuntu8.5\r\n"
    cli_banner = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
    _rsb = _eth_ip_tcp(dm,host.mac,server_ip,host.ip,22,sp,ss,sc,_TCP_PA,_tcp_window(64),svr_banner,vlan)
    sb = Ether(_rsb); sb._cached_raw = _rsb
    sb.time = t+.05; pkts.append(sb); ss += len(svr_banner)
    _rcb = _eth_ip_tcp(host.mac,dm,host.ip,server_ip,sp,22,sc,ss,_TCP_PA,_tcp_window(128),cli_banner,vlan)
    cb = Ether(_rcb); cb._cached_raw = _rcb
    cb.time = t+.06; pkts.append(cb); sc += len(cli_banner)

    kex = bytes([20]) + bytes(random.randint(0,255) for _ in range(1499))
    _rkp = _eth_ip_tcp(host.mac,dm,host.ip,server_ip,sp,22,sc,ss,_TCP_PA,_tcp_window(128),kex,vlan)
    kp = Ether(_rkp); kp._cached_raw = _rkp
    kp.time = t+jit(.1); pkts.append(kp); sc += len(kex)
    _rkr = _eth_ip_tcp(dm,host.mac,server_ip,host.ip,22,sp,ss,sc,_TCP_PA,_tcp_window(64),kex,vlan)
    kr = Ether(_rkr); kr._cached_raw = _rkr
    kr.time = t+jit(.12); pkts.append(kr); ss += len(kex)

    intervals = max(1, dur // 5)
    for i in range(intervals):
        sz = random.randint(40,400)
        p = _eth(host.mac,dm,vlan)/_ip(host.ip,server_ip,host.os_ttl)/TCP(sport=sp,dport=22,flags="PA",seq=sc,ack=ss,window=_tcp_window(128))/Raw(load=bytes(random.randint(0,255) for _ in range(sz)))
        p.time = t+(i+1)*jit(5.0); pkts.append(p); sc += sz
        rsz = random.randint(100,2000)
        r = _eth(dm,host.mac,vlan)/_ip(server_ip,host.ip,_external_ttl())/TCP(sport=22,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=bytes(random.randint(0,255) for _ in range(rsz)))
        r.time = p.time+jit(.05); pkts.append(r); ss += rsz

    _tcp_fin(pkts,host.ip,server_ip,sp,22,sc,ss,t+dur,host,dm,vlan)

def gen_kerberos(pkts: list, host: Host, off: float, topo: dict, vlan: int = 0):
    """Windows logon: AS-REQ, KRB-ERROR (pre-auth required), AS-REQ with PA-ENC-TIMESTAMP,
    AS-REP, then service tickets for the workstation itself and LDAP on the DC."""
    dc = topo["dc_ip"]; dc_mac = topo["dc_mac"]
    dcn = _name_of(dc, topo) or f"dc01.{DOMAIN}"
    user = host.username
    t = off
    req1 = _wire.krb_as_req(user, REALM, host.hostname, random.getrandbits(31), preauth=False)
    err = _wire.krb_error(_wire.KDC_ERR_PREAUTH_REQUIRED, REALM, ("krbtgt", REALM), t,
                          edata=_wire.preauth_required_edata(user, REALM))
    t = _wire.udp_exchange(_g(), pkts, host, dc, dc_mac, 88, t,
                           [(True, req1, 0.0), (False, err, random.uniform(0.0005, 0.003))], vlan)
    req2 = _wire.krb_as_req(user, REALM, host.hostname, random.getrandbits(31), preauth=True)
    rep, tgt = _wire.krb_as_rep(user, REALM, random.randint(700, 840))
    _krb_tgts[host.ip] = tgt
    t = _wire.udp_exchange(_g(), pkts, host, dc, dc_mac, 88, t,
                           [(True, req2, random.uniform(0.001, 0.004)),
                            (False, rep, random.uniform(0.002, 0.009))], vlan)
    for sname in (("host", host.hostname.lower()), ("ldap", dcn)):
        req = _wire.krb_tgs_req(tgt, REALM, sname, random.getrandbits(31))
        rep = _wire.krb_tgs_rep(user, REALM, sname, ticket_len=random.randint(780, 940))
        t = _wire.udp_exchange(_g(), pkts, host, dc, dc_mac, 88, t,
                               [(True, req, random.uniform(0.004, 0.04)),
                                (False, rep, random.uniform(0.002, 0.007))], vlan)

def gen_ldap(pkts: list, host: Host, off: float, topo: dict, vlan: int = 0):
    sp = random.randint(49152,65535); t = off
    dc = topo["dc_ip"]; dc_mac = topo["dc_mac"]
    sc, ss, _wc, _ws = _tcp_hs(pkts, host.ip, dc, sp, 389, t, host, dc_mac, vlan)
    bind = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
    _rbp = _eth_ip_tcp(host.mac,dc_mac,host.ip,dc,sp,389,sc,ss,_TCP_PA,_tcp_window(128),bind,vlan)
    bp = Ether(_rbp); bp._cached_raw = _rbp
    bp.time = t+.05; pkts.append(bp); sc += len(bind)
    br = b"\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00"
    _rbrp = _eth_ip_tcp(dc_mac,host.mac,dc,host.ip,389,sp,ss,sc,_TCP_PA,_tcp_window(64),br,vlan)
    brp = Ether(_rbrp); brp._cached_raw = _rbrp
    brp.time = t+jit(.005); pkts.append(brp); ss += len(br)
    base = f"DC={DOMAIN.replace('.', ',DC=')}".encode()
    search = (b"\x30\x40\x02\x01\x02\x63\x3b" + bytes([len(base)]) + base +
              b"\x0a\x01\x02\x0a\x01\x00\x02\x01\x00\x02\x01\x00\x01\x01\xff\x87\x0bobjectClass")
    _rsp2 = _eth_ip_tcp(host.mac,dc_mac,host.ip,dc,sp,389,sc,ss,_TCP_PA,_tcp_window(128),search,vlan)
    sp2 = Ether(_rsp2); sp2._cached_raw = _rsp2
    sp2.time = t+jit(.01); pkts.append(sp2); sc += len(search)
    sresp = b"\x30\x30\x02\x01\x02\x64\x2b" + bytes([len(base)]) + base + b"\x30\x08\x04\x02cn\x31\x02\x04\x00"
    _rsrp = _eth_ip_tcp(dc_mac,host.mac,dc,host.ip,389,sp,ss,sc,_TCP_PA,_tcp_window(64),sresp,vlan)
    srp = Ether(_rsrp); srp._cached_raw = _rsrp
    srp.time = t+jit(.025); pkts.append(srp); ss += len(sresp)
    _tcp_fin(pkts,host.ip,dc,sp,389,sc,ss,t+.2,host,dc_mac,vlan)

def gen_ntp(pkts: list, host: Host, off: float, topo: dict, vlan: int = 0):
    t   = off
    ntp_ip  = topo["ntp_ip"]
    ntp_mac = topo["dc_mac"]
    ntp = b"\x1b" + bytes(47)
    rq = (_eth(host.mac,ntp_mac,vlan)/_ip(host.ip,ntp_ip,host.os_ttl)/
          UDP(sport=random.randint(49152,65535),dport=123)/Raw(load=ntp))
    rq.time = t; pkts.append(rq)
    rp = (_eth(ntp_mac,host.mac,vlan)/_ip(ntp_ip,host.ip)/
          UDP(sport=123,dport=rq[UDP].sport)/Raw(load=b"\x1c"+bytes(47)))
    rp.time = t+jit(.003); pkts.append(rp)

def gen_snmp(pkts: list, host: Host, off: float, topo: dict, vlan: int = 0):
    t = off; comm = b"public"
    oid = b"\x2b\x06\x01\x02\x01\x01\x01\x00"
    rid = bytes(random.randint(0,255) for _ in range(4))
    snmp_ip = topo["snmp_ip"]; snmp_mac = topo["dc_mac"]
    get = (b"\x30\x26\x02\x01\x01\x04" + bytes([len(comm)]) + comm +
           b"\xa0\x19\x02\x04" + rid + b"\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06" +
           bytes([len(oid)]) + oid + b"\x05\x00")
    rq = (_eth(host.mac,snmp_mac,vlan)/_ip(host.ip,snmp_ip,host.os_ttl)/
          UDP(sport=random.randint(49152,65535),dport=161)/Raw(load=get))
    rq.time = t; pkts.append(rq)
    sysd = b"Windows Server 2022 Datacenter"
    resp = (b"\x30\x40\x02\x01\x01\x04" + bytes([len(comm)]) + comm +
            b"\xa2\x31\x02\x04\x00\x00\x00\x01\x02\x01\x00\x02\x01\x00\x30\x23\x30\x21\x06" +
            bytes([len(oid)]) + oid + b"\x04" + bytes([len(sysd)]) + sysd)
    rp = (_eth(snmp_mac,host.mac,vlan)/_ip(snmp_ip,host.ip)/
          UDP(sport=161,dport=rq[UDP].sport)/Raw(load=resp))
    rp.time = t+jit(.002); pkts.append(rp)

def gen_syslog(pkts: list, host: Host, off: float, topo: dict, vlan: int = 0):
    t   = off
    sl  = topo["syslog_ip"]; sl_mac = topo["dc_mac"]
    pri = random.choice([16,17,18])*8 + random.choice([5,6,7])
    msgs = [
        f"Successful login for user {host.username} from {host.ip}",
        "Policy applied: DefaultDomainPolicy",
        f"Service started: {random.choice(['WinRM','WSearch','wuauserv','Schedule'])}",
        f"Event ID {random.choice([4624,4625,4648,4688,4720])}: {random.choice(['Logon','Failed logon','Explicit credentials','Process created','User created'])}",
        f"Certificate renewed for {host.hostname}",
        f"Kerberos TGT requested for {host.username}@{REALM}",
    ]
    msg = (f"<{pri}>1 {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} "
           f"{host.hostname} application - - - {random.choice(msgs)}").encode()
    pkt = (_eth(host.mac,sl_mac,vlan)/_ip(host.ip,sl,host.os_ttl)/
           UDP(sport=random.randint(49152,65535),dport=514)/Raw(load=msg))
    pkt.time = t; pkts.append(pkt)

def gen_winrm(pkts: list, host: Host, server_ip: str, off: float,
              gw_mac: str = "", vlan: int = 0):
    """WinRM (HTTP/S management) — common in infra/admin traffic on port 5985."""
    sp = random.randint(49152, 65535); t = off
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"
    sc, ss, _wc, _ws = _tcp_hs(pkts, host.ip, server_ip, sp, 5985, t, host, dm, vlan)
    soap = (b"POST /wsman HTTP/1.1\r\nHost: " + server_ip.encode() +
            b"\r\nContent-Type: application/soap+xml;charset=UTF-8\r\n"
            b"User-Agent: Microsoft WinRM Client\r\nContent-Length: 64\r\n\r\n"
            b"<s:Envelope><s:Body><wsmid:Identify/></s:Body></s:Envelope>")
    rp = (_eth(host.mac,dm,vlan)/_ip(host.ip,server_ip,host.os_ttl)/
          TCP(sport=sp,dport=5985,flags="PA",seq=sc,ack=ss,window=_tcp_window(128))/Raw(load=soap))
    rp.time = t+.05; pkts.append(rp); sc += len(soap)
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml;charset=UTF-8\r\n"
            b"Server: Microsoft-HTTPAPI/2.0\r\nContent-Length: 0\r\n\r\n")
    rr = (_eth(dm,host.mac,vlan)/_ip(server_ip,host.ip,_external_ttl())/
          TCP(sport=5985,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=resp))
    rr.time = t+jit(.08); pkts.append(rr); ss += len(resp)
    _tcp_fin(pkts,host.ip,server_ip,sp,5985,sc,ss,t+.3,host,dm,vlan)


# ── IPv6 dual-stack generators ────────────────────────────────────────────────

def gen_icmpv6_nd(pkts: list, host: Host, gw_ipv6: str, off: float, vlan: int = 0):
    """ICMPv6 Neighbor Discovery: Router Solicitation + Advertisement."""
    try:
        from scapy.layers.inet6 import IPv6, ICMPv6ND_RS, ICMPv6ND_RA, ICMPv6NDOptSrcLLAddr
    except ImportError:
        return  # scapy too old
    t   = off
    # Derive link-local from MAC (EUI-64)
    mac_parts = host.mac.split(":")
    eui64 = mac_parts[:3] + ["ff","fe"] + mac_parts[3:]
    eui64[0] = format(int(eui64[0], 16) ^ 0x02, "02x")
    ll_src = "fe80::" + ":".join(
        "".join(eui64[i:i+2]) for i in range(0, 8, 2)
    )
    # Router Solicitation
    rs = (Ether(src=host.mac, dst="33:33:00:00:00:02") /
          IPv6(src=ll_src, dst="ff02::2") /
          ICMPv6ND_RS())
    rs.time = t; pkts.append(rs)
    # Router Advertisement response
    ra = (Ether(src=host.mac, dst="33:33:00:00:00:01") /
          IPv6(src=gw_ipv6, dst="ff02::1") /
          ICMPv6ND_RA(routerlifetime=1800, reachabletime=30000))
    ra.time = t + jit(0.005); pkts.append(ra)


def gen_dhcpv6(pkts: list, host: Host, off: float, vlan: int = 0):
    """DHCPv6 Solicit/Advertise exchange (stateless address config)."""
    try:
        from scapy.layers.inet6 import IPv6, UDP as UDP6
        from scapy.layers.dhcp6 import (DHCP6_Solicit, DHCP6_Advertise,
                                         DHCP6OptClientId, DHCP6OptServerId,
                                         DHCP6OptIA_NA, DHCP6OptIAAddress,
                                         DUID_LL)
    except ImportError:
        return
    t    = off
    xid  = random.randint(1, 0xFFFFFF)
    duid = DUID_LL(lladdr=host.mac)
    mac_parts = host.mac.split(":")
    eui64 = mac_parts[:3] + ["ff","fe"] + mac_parts[3:]
    eui64[0] = format(int(eui64[0], 16) ^ 0x02, "02x")
    ll_src = "fe80::" + ":".join("".join(eui64[i:i+2]) for i in range(0,8,2))

    sol = (Ether(src=host.mac, dst="33:33:00:01:00:02") /
           IPv6(src=ll_src, dst="ff02::1:2") /
           UDP6(sport=546, dport=547) /
           DHCP6_Solicit(trid=xid) /
           DHCP6OptClientId(duid=duid))
    sol.time = t; pkts.append(sol)

    adv = (Ether(src=host.mac, dst=host.mac) /
           IPv6(src="fe80::1", dst=ll_src) /
           UDP6(sport=547, dport=546) /
           DHCP6_Advertise(trid=xid) /
           DHCP6OptServerId(duid=DUID_LL(lladdr="00:50:56:aa:bb:cc")))
    adv.time = t + jit(0.008); pkts.append(adv)


# ── mDNS / SSDP / IGMP generators ─────────────────────────────────────────────

def gen_mdns(pkts: list, host: Host, off: float, vlan: int = 0):
    """mDNS query to 224.0.0.251 (Bonjour/Avahi local service discovery)."""
    t    = off
    names = [
        f"{host.hostname.split('.')[0]}.local",
        "_http._tcp.local", "_smb._tcp.local", "_ipp._tcp.local",
        "_workstation._tcp.local",
    ]
    qname = random.choice(names)
    txid  = 0   # mDNS always uses ID 0
    pkt = (_eth(host.mac, "01:00:5e:00:00:fb", vlan) /
           IP(src=host.ip, dst="224.0.0.251", ttl=1) /
           UDP(sport=5353, dport=5353) /
           DNS(id=txid, rd=0, qd=DNSQR(qname=qname, qtype="A")))
    pkt.time = t; pkts.append(pkt)


def gen_ssdp(pkts: list, host: Host, off: float, vlan: int = 0):
    """SSDP M-SEARCH to 239.255.255.250 (UPnP device discovery, Windows)."""
    t   = off
    t   = off
    st  = random.choice([b"upnp:rootdevice", b"ssdp:all",
                          b"urn:schemas-upnp-org:device:MediaServer:1",
                          b"urn:schemas-upnp-org:service:ContentDirectory:1"])
    payload = (b"M-SEARCH * HTTP/1.1\r\n"
               b"HOST: 239.255.255.250:1900\r\n"
               b"MAN: \"ssdp:discover\"\r\n"
               b"MX: 1\r\n"
               b"ST: " + st + b"\r\n\r\n")
    pkt = (_eth(host.mac, "01:00:5e:7f:ff:fa", vlan) /
           IP(src=host.ip, dst="239.255.255.250", ttl=4) /
           UDP(sport=random.randint(49152,65535), dport=1900) /
           Raw(load=payload))
    pkt.time = t; pkts.append(pkt)


def gen_igmp(pkts: list, host: Host, group_ip: str, off: float, vlan: int = 0):
    """IGMPv3 Membership Report (join multicast group)."""
    from scapy.layers.inet import IP
    t   = off
    # IGMPv3 report: type 0x22, group record type 3 (CHANGE_TO_EXCLUDE = join)
    igmp_payload = (bytes([0x22, 0x00, 0x00, 0x00,   # type, reserved, checksum placeholder
                           0x00, 0x01]) +              # reserved, num group records
                    bytes([0x03, 0x00, 0x00, 0x00]) +  # record type, aux len, num sources
                    bytes(int(o) for o in group_ip.split(".")))  # group addr
    pkt = (_eth(host.mac, "01:00:5e:00:00:16", vlan) /
           IP(src=host.ip, dst="224.0.0.22", ttl=1,
              id=_next_ip_id(host.ip, host.os_ttl),
              options=b"\x94\x04\x00\x00") /   # Router Alert option
           Raw(load=igmp_payload))
    pkt.time = t; pkts.append(pkt)


# ── OCSP / certificate validation ─────────────────────────────────────────────

def gen_ocsp(pkts: list, host: Host, off: float, topo: dict,
             gw_mac: str = "", vlan: int = 0):
    """HTTP OCSP request to certificate authority (post-TLS validation)."""
    ocsp_hosts = [
        ("ocsp.digicert.com",   "93.184.220.100"),
        ("ocsp.pki.goog",       "142.250.185.100"),
        ("crl.microsoft.com",   "23.204.67.100"),
        ("ocsp2.globalsign.com","54.192.230.100"),
    ]
    hostname, server_ip = random.choice(ocsp_hosts)
    sp  = random.randint(49152, 65535)
    t   = off
    dm  = gw_mac or "ff:ff:ff:ff:ff:ff"
    sc, ss, _wc, _ws = _tcp_hs(pkts, host.ip, server_ip, sp, 80, t, host, dm, vlan)
    # OCSP GET request (base64-encoded DER in URI, trimmed for simulation)
    uri  = "/MFEwTzBNMEswSTAJBgUrDgMCGgUABBQo%2BiyFVQAAAAAAABAAAAAAAAAAAAA%3D"
    req  = (f"GET {uri} HTTP/1.1\r\nHost: {hostname}\r\n"
            f"User-Agent: Microsoft-CryptoAPI/10.0\r\n"
            f"Connection: Keep-Alive\r\n\r\n").encode()
    rp = (_eth(host.mac,dm,vlan)/_ip(host.ip,server_ip,host.os_ttl)/
          TCP(sport=sp,dport=80,flags="PA",seq=sc,ack=ss,window=_tcp_window(128))/Raw(load=req))
    rp.time = t + 0.05; pkts.append(rp); sc += len(req)
    # OCSP response (binary DER, opaque ~1-2KB)
    body = bytes([0x30,0x82,0x01,0xd3]) + bytes(random.randint(0,255) for _ in range(460))
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\n"
            b"Cache-Control: max-age=86400\r\nContent-Length: " +
            str(len(body)).encode() + b"\r\n\r\n" + body)
    rr = (_eth(dm,host.mac,vlan)/_ip(server_ip,host.ip,64)/
          TCP(sport=80,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=resp))
    rr.time = t + jit(0.120); pkts.append(rr); ss += len(resp)
    _tcp_fin(pkts, host.ip, server_ip, sp, 80, sc, ss, t+0.3, host, dm, vlan)


# ── Email (SMTP / IMAP) ────────────────────────────────────────────────────────

def gen_smtp(pkts: list, host: Host, server_ip: str, off: float,
             gw_mac: str = "", vlan: int = 0):
    """SMTP STARTTLS AUTH session (outbound email, office workers)."""
    sp  = random.randint(49152, 65535)
    t   = off
    dm  = gw_mac or "ff:ff:ff:ff:ff:ff"
    sc, ss, _wc, _ws = _tcp_hs(pkts, host.ip, server_ip, sp, 587, t, host, dm, vlan)

    # Server banner
    banner = b"220 mail.corp.example.local ESMTP Microsoft Exchange\r\n"
    sb = (_eth(dm,host.mac,vlan)/_ip(server_ip,host.ip,128)/
          TCP(sport=587,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=banner))
    sb.time = t+0.05; pkts.append(sb); ss += len(banner)

    # EHLO
    ehlo = f"EHLO {host.hostname}\r\n".encode()
    ep = (_eth(host.mac,dm,vlan)/_ip(host.ip,server_ip,host.os_ttl)/
          TCP(sport=sp,dport=587,flags="PA",seq=sc,ack=ss,window=_tcp_window(128))/Raw(load=ehlo))
    ep.time = t+jit(0.060); pkts.append(ep); sc += len(ehlo)

    # 250 response + STARTTLS offer
    ehlo_resp = (b"250-mail.corp.example.local\r\n"
                 b"250-SIZE 52428800\r\n250-PIPELINING\r\n"
                 b"250-AUTH PLAIN LOGIN\r\n250 STARTTLS\r\n")
    er = (_eth(dm,host.mac,vlan)/_ip(server_ip,host.ip,128)/
          TCP(sport=587,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=ehlo_resp))
    er.time = t+jit(0.080); pkts.append(er); ss += len(ehlo_resp)

    # MAIL FROM / RCPT TO (cleartext phase before TLS upgrade simulation)
    mail_from = f"MAIL FROM:<{host.username}@corp.example.local>\r\n".encode()
    mf = (_eth(host.mac,dm,vlan)/_ip(host.ip,server_ip,host.os_ttl)/
          TCP(sport=sp,dport=587,flags="PA",seq=sc,ack=ss,window=_tcp_window(128))/Raw(load=mail_from))
    mf.time = t+jit(0.100); pkts.append(mf); sc += len(mail_from)

    ok = b"250 OK\r\n"
    okp = (_eth(dm,host.mac,vlan)/_ip(server_ip,host.ip,128)/
           TCP(sport=587,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=ok))
    okp.time = t+jit(0.110); pkts.append(okp); ss += len(ok)
    _tcp_fin(pkts, host.ip, server_ip, sp, 587, sc, ss, t+0.5, host, dm, vlan)


def gen_imap_idle(pkts: list, host: Host, server_ip: str, off: float,
                  dur: int = 120, gw_mac: str = "", vlan: int = 0):
    """IMAPS (TLS from the start) with IDLE keepalives every 28 minutes, as Outlook does."""
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"
    name = _name_of(server_ip) or f"mail.{DOMAIN}"
    conv = _tls_session(pkts, host, server_ip, name, off, dm, vlan, port=993, profile="schannel",
                        alpn=[], up=random.randint(60, 200), down=random.randint(200, 600), close=False)
    tls13 = conv.tls13
    idle_interval = 1680
    n_idles = max(1, dur // idle_interval)
    for _ in range(n_idles):
        conv.idle(idle_interval)
        conv.c(_wire.tls_app(random.randint(10, 30), tls13), gap=0)
        conv.s(_wire.tls_app(random.randint(8, 24), tls13))
    conv.close(gap=random.uniform(1.0, 5.0))


# ── TCP keepalive probes ────────────────────────────────────────────────────────

def gen_tcp_keepalive(pkts: list, host: Host, server_ip: str, sp: int, dp: int,
                      seq: int, ack: int, t_idle: float,
                      gw_mac: str = "", vlan: int = 0):
    """TCP keepalive probe + ACK response after an idle connection.

    Real behavior: after 120s idle, probe with seq-1, expect ACK within 75s.
    We simulate 1-3 probes then the connection continues.
    """
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"
    n_probes = random.randint(1, 3)
    t = t_idle + 120.0   # 120s idle timer before first probe

    for i in range(n_probes):
        # Probe: 1-byte seq-1 (keepalive probe pattern)
        probe = (_eth(host.mac,dm,vlan)/_ip(host.ip,server_ip,host.os_ttl)/
                 TCP(sport=sp,dport=dp,flags="A",seq=seq-1,ack=ack))
        probe.time = t + i*75.0; pkts.append(probe)

        # Server ACK (if alive)
        if random.random() > 0.05:  # 95% of probes get a response
            rack = (_eth(dm,host.mac,vlan)/_ip(server_ip,host.ip,128)/
                    TCP(sport=dp,dport=sp,flags="A",seq=ack,ack=seq))
            rack.time = probe.time + jit(0.015); pkts.append(rack)


# ── IPP (printing) ─────────────────────────────────────────────────────────────

def gen_ipp_print(pkts: list, host: Host, printer_ip: str, off: float,
                  gw_mac: str = "", vlan: int = 0):
    """IPP print job submission to a network printer (port 631)."""
    sp  = random.randint(49152, 65535)
    t   = off
    dm  = gw_mac or "ff:ff:ff:ff:ff:ff"
    sc, ss, _wc, _ws = _tcp_hs(pkts, host.ip, printer_ip, sp, 631, t, host, dm, vlan)

    doc_size = random.randint(5000, 50000)
    ipp_header = (b"\x02\x00"           # IPP version 2.0
                  b"\x00\x05"           # operation: Print-Job
                  b"\x00\x00\x00\x01"  # request-id
                  b"\x01"                # begin-attribute-group: operation-attrs
                  b"\x47\x00\x12attributes-charset\x00\x05utf-8"
                  b"\x03")               # end-of-attributes
    body = ipp_header + bytes(random.randint(0,255) for _ in range(min(1400, doc_size)))
    req  = (b"POST /ipp/print HTTP/1.1\r\nHost: " + printer_ip.encode() +
            b"\r\nContent-Type: application/ipp\r\nContent-Length: " +
            str(len(body)).encode() + b"\r\n\r\n" + body)
    rp = (_eth(host.mac,dm,vlan)/_ip(host.ip,printer_ip,host.os_ttl)/
          TCP(sport=sp,dport=631,flags="PA",seq=sc,ack=ss,window=_tcp_window(128))/Raw(load=req))
    rp.time = t+0.05; pkts.append(rp); sc += len(req)

    # Printer 200 OK response
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: 14\r\n\r\n"
    resp += b"\x02\x00\x00\x0b\x00\x00\x00\x01\x01\x0d\x00\x00\x00\x03"
    rr = (_eth(dm,host.mac,vlan)/_ip(printer_ip,host.ip,128)/
          TCP(sport=631,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=resp))
    rr.time = t+jit(2.0); pkts.append(rr); ss += len(resp)
    _tcp_fin(pkts, host.ip, printer_ip, sp, 631, sc, ss, t+3.0, host, dm, vlan)


# ── HTTP/2 simulation ──────────────────────────────────────────────────────────

def gen_http2(pkts: list, host: Host, server_ip: str, sni: str, off: float,
              gw_mac: str = "", vlan: int = 0, n_streams: int = 3):
    """HTTPS with ALPN h2: TLS handshake, then encrypted HTTP/2 preface, SETTINGS and
    n_streams multiplexed request/response exchanges."""
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"
    conv = _tls_session(pkts, host, server_ip, sni, off, dm, vlan, alpn=["h2", "http/1.1"],
                        server_alpn="h2", up=0, down=0, close=False)
    tls13 = conv.tls13
    conv.c(_wire.tls_app(24 + 9 + 18 + 13, tls13))          # preface, SETTINGS, WINDOW_UPDATE
    conv.s(_wire.tls_app(9 + 18 + 9, tls13))
    for i in range(n_streams):
        conv.c(_wire.tls_app(random.randint(40, 120), tls13), gap=random.uniform(0.005, 0.06))
        conv.s(_wire.tls_app(random.randint(120, 820), tls13))
    conv.close(gap=random.uniform(0.2, 2.0))


# ── TLS session resumption ─────────────────────────────────────────────────────
_tls_session_tickets: dict = {}  # (host_ip, server_ip) -> (ticket_bytes, expiry)

def gen_tls_resumed(pkts: list, host: Host, server_ip: str, sni: str, off: float,
                    gw_mac: str = "", vlan: int = 0):
    """TLS 1.3 session resumption with a pre-shared key (sometimes 0-RTT early data).

    If a session ticket exists for this host→server pair, use it.
    Otherwise do a full handshake; the server's NewSessionTicket is remembered."""
    key = (host.ip, server_ip)
    ticket_data = _tls_session_tickets.get(key)
    is_resumption = ticket_data is not None and ticket_data[1] > off
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"
    if not is_resumption:
        _tls_session(pkts, host, server_ip, sni, off, dm, vlan, version=13,
                     up=random.randint(300, 1400), down=random.randint(500, 4096))
        return
    _tls_session(pkts, host, server_ip, sni, off, dm, vlan, resume=ticket_data[0],
                 up=random.randint(200, 800), down=random.randint(500, 4000))


# ── MALICIOUS generators ───────────────────────────────────────────────────────

def gen_nmap_syn(pkts: list, attacker: Host, target_ip: str, off: float,
                 gw_mac: str = "", vlan: int = 0) -> List[object]:
    t   = off; dm = gw_mac or "ff:ff:ff:ff:ff:ff"
    ports = [21,22,23,25,53,80,110,135,139,143,389,443,445,1433,3306,3389,5985,5986,8080,8443]
    tagged = []
    spacing = .025
    if _ev.on("scan-polite"):
        spacing = 0.4; _ev.detail("pace", "~0.4 s between probes (nmap -T2)")
    if _ev.on("scan-connect"):
        _ev.detail("scan", "TCP connect() scan")
        for i, port in enumerate(ports):
            sp = random.randint(45000, 65000); ct = t + i * jit(spacing)
            if port in [80,443,445,3389,22,5985]:
                sc, ss, _wc, _ws = _tcp_hs(pkts, attacker.ip, target_ip, sp, port, ct, attacker, dm, vlan)
                for pk in pkts[-3:]: tagged.append(pk)
                rst = (_eth(attacker.mac,dm,vlan)/_ip(attacker.ip,target_ip,attacker.os_ttl)/
                       TCP(sport=sp,dport=port,flags="R",seq=sc,ack=ss))
                rst.time = ct + jit(.01); pkts.append(rst); tagged.append(rst)
            else:
                seq = random.randint(100000,999999)
                syn = (_eth(attacker.mac,dm,vlan)/_ip(attacker.ip,target_ip,attacker.os_ttl)/
                       TCP(sport=sp,dport=port,flags="S",seq=seq,window=_tcp_window(attacker.os_ttl),
                           options=_tcp_opts_syn(attacker.os_ttl, attacker.ip)))
                syn.time = ct; pkts.append(syn); tagged.append(syn)
                ra = (_eth(dm,attacker.mac,vlan)/_ip(target_ip,attacker.ip,_external_ttl())/
                      TCP(sport=port,dport=sp,flags="RA",seq=0,ack=seq+1))
                ra.time = ct+jit(.001); pkts.append(ra); tagged.append(ra)
        return tagged
    for i,port in enumerate(ports):
        seq = random.randint(100000,999999)
        syn = (_eth(attacker.mac,dm,vlan)/_ip(attacker.ip,target_ip,56)/
               TCP(sport=random.randint(45000,65000),dport=port,flags="S",seq=seq,window=1024,options=[("MSS",1460)]))
        syn.time = t+i*jit(spacing); tagged.append(syn); pkts.append(syn)
        if port in [80,443,445,3389,22,5985]:
            sa = (_eth(dm,attacker.mac,vlan)/_ip(target_ip,attacker.ip)/
                  TCP(sport=port,dport=syn[TCP].sport,flags="SA",seq=random.randint(100000,999999),ack=seq+1))
            sa.time = syn.time+jit(.002); pkts.append(sa); tagged.append(sa)
            rst = (_eth(attacker.mac,dm,vlan)/_ip(attacker.ip,target_ip,56)/
                   TCP(sport=syn[TCP].sport,dport=port,flags="R",seq=seq+1))
            rst.time = sa.time+.001; pkts.append(rst); tagged.append(rst)
        else:
            # ~90% RST/ACK for closed TCP, ~10% ICMP port unreachable (filtered)
            if random.random() < 0.10:
                icmp_unreach = (_eth(dm,attacker.mac,vlan)/
                               _ip(target_ip,attacker.ip,_external_ttl())/
                               ICMP(type=3,code=random.choice([1,3,10,13]))/
                               Raw(load=bytes(syn)[:28]))
                icmp_unreach.time = syn.time+jit(.005)
                pkts.append(icmp_unreach); tagged.append(icmp_unreach)
            else:
                ra = (_eth(dm,attacker.mac,vlan)/_ip(target_ip,attacker.ip,_external_ttl())/
                      TCP(sport=port,dport=syn[TCP].sport,flags="RA",seq=0,ack=seq+1))
                ra.time = syn.time+jit(.001); pkts.append(ra); tagged.append(ra)
    return tagged

def gen_icmp_sweep(pkts: list, attacker: Host, subnet_prefix: str, off: float,
                   gw_mac: str = "", vlan: int = 0) -> List[object]:
    t  = off; dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    spacing = .02
    if _ev.on("sweep-slow"):
        spacing = 1.5; _ev.detail("pace", "1-2 s between probes")
    for i in range(1, 50):
        target = f"{subnet_prefix}{i}"
        rq = (_eth(attacker.mac,dm,vlan)/_ip(attacker.ip,target,64)/
              ICMP(type=8,id=0xdead,seq=i)/Raw(load=b"\xab"*32))
        rq.time = t+i*jit(spacing); pkts.append(rq); tagged.append(rq)
        if i%3==0:
            rp = (_eth(dm,attacker.mac,vlan)/_ip(target,attacker.ip)/
                  ICMP(type=0,id=0xdead,seq=i)/Raw(load=b"\xab"*32))
            rp.time = rq.time+jit(.005); pkts.append(rp); tagged.append(rp)
    return tagged

def gen_rdp_brute(pkts: list, attacker: Host, target_ip: str, off: float,
                  gw_mac: str = "", vlan: int = 0) -> List[object]:
    t   = off; dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    creds = [("administrator","Password1"),("admin","admin"),("Administrator","Welcome1"),
             ("user","Password123"),("svc_backup","Backup2024!"),("Administrator","Summer2024")]
    spacing, cookie = 2.0, True
    if _ev.on("rdp-slow"):
        spacing = 45.0; _ev.detail("pace", "30-60 s between attempts")
    if _ev.on("rdp-no-cookie"):
        cookie = False; _ev.detail("request", "RDP negotiation request, no mstshash cookie")
    for i,(user,_) in enumerate(creds):
        sp = random.randint(49152,65535)
        ct = t + i*jit(spacing) if spacing != 2.0 else t + i*2
        sc, ss, _wc, _ws = _tcp_hs(pkts, attacker.ip, target_ip, sp, 3389, ct, attacker, dm, vlan)
        if cookie:
            x224 = (b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00" +
                    b"Cookie: mstshash=" + user.encode() + b"\r\n")
        else:
            # X.224 Connection Request with only an RDP_NEG_REQ (TLS + CredSSP), no cookie
            neg = b"\x01\x00\x08\x00\x03\x00\x00\x00"
            body = b"\xe0\x00\x00\x00\x00\x00" + neg
            x224 = b"\x03\x00" + struct.pack(">H", 4 + 1 + len(body)) + bytes([1 + len(body)]) + body
        rp = (_eth(attacker.mac,dm,vlan)/_ip(attacker.ip,target_ip,attacker.os_ttl)/
              TCP(sport=sp,dport=3389,flags="PA",seq=sc,ack=ss,window=_tcp_window(128))/Raw(load=x224))
        rp.time = ct+.05; pkts.append(rp); tagged.append(rp); sc += len(x224)
        disc = b"\x03\x00\x00\x0b\x06\xd0\x00\x00\x12\x34\x00"
        dr = (_eth(dm,attacker.mac,vlan)/_ip(target_ip,attacker.ip)/
              TCP(sport=3389,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=disc))
        dr.time = rp.time+jit(.1); pkts.append(dr); tagged.append(dr); ss += len(disc)
        _tcp_fin(pkts,attacker.ip,target_ip,sp,3389,sc,ss,dr.time+.1,attacker,dm,vlan)  # noqa
    return tagged

def gen_eternalblue(pkts: list, attacker: Host, target_ip: str, off: float,
                    gw_mac: str = "", vlan: int = 0) -> List[object]:
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    conv = _wire.TcpConv(_g(), pkts, attacker, target_ip, 445, off, dm, vlan, tagged=tagged)
    smb1 = (b"\x00\x00\x00\x54\xffSMB\x72\x00\x00\x00\x00\x18\x01\x28\x00" +
            bytes(8) + bytes(6) + b"\xff\xfe\x00\x00\x00\x00\x00\x00" +
            b"\x00\x31\x00\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00")
    conv.c(smb1, gap=0.01)
    fid = random.randint(0x4000, 0xffff)
    exploit = (b"\x00\x00\x04\xff\xffSMB\x25\x00\x00\x00\x00\x18\x07\xc0\x00" +
               bytes(12) + struct.pack("<H", fid) + bytes(8) +
               b"\x00\x26\x00" + bytes(3) + b"\x4a\x00" + bytes(2) + bytes(4) +
               b"\x4a\x00\x14\x00\x01\x00" + b"\x41" * 0x200)
    conv.c(exploit, gap=random.uniform(0.02, 0.06))
    conv.rst(client=False)
    tagged.append(pkts[-1])
    return tagged

def gen_dns_tunnel(pkts: list, attacker: Host, off: float,
                   topo: dict, vlan: int = 0) -> List[object]:
    t  = off; dc  = topo["dc_ip"]; dc_mac = topo["dc_mac"]; tagged = []
    c2d = random.choice(C2_DOMAINS)
    pace = 2.0
    if _ev.on("dns-slow"):
        pace = 20.0; _ev.detail("pace", "15-25 s between queries")
    for i in range(20):
        qname, qt = _dns_tunnel_qname(c2d)
        txid  = random.randint(1,65535)
        q = (_eth(attacker.mac,dc_mac,vlan)/_ip(attacker.ip,dc,attacker.os_ttl)/
             UDP(sport=random.randint(1024,65000),dport=53)/
             DNS(id=txid,rd=1,qd=DNSQR(qname=qname,qtype=qt)))
        q.time = t+i*jit(pace); pkts.append(q); tagged.append(q)
        if qt == "CNAME":
            ans = DNSRR(rrname=qname,type="CNAME",ttl=0,
                        rdata=(_dns_tunnel_label(random.randint(20,40))+"."+c2d).encode())
        else:
            txt = base64.b64encode(bytes(random.randint(0,255) for _ in range(50))).decode()
            ans = DNSRR(rrname=qname,type="TXT",ttl=0,rdata=txt.encode())
        r = (_eth(dc_mac,attacker.mac,vlan)/_ip(dc,attacker.ip)/
             UDP(sport=53,dport=q[UDP].sport)/
             DNS(id=txid,qr=1,ra=1,qd=DNSQR(qname=qname,qtype=qt),an=ans))
        r.time = q.time+jit(.04); pkts.append(r); tagged.append(r)
    return tagged

def gen_http_c2(pkts: list, attacker: Host, c2_ip: str, off: float,
                gw_mac: str = "", vlan: int = 0, count: int = 15) -> List[object]:
    t  = off; dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    uris = ["/jquery-3.3.1.min.js","/push","/api/v1/collect","/pixel.gif","/updates/","/api/telemetry"]
    ua   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0"
    dport, host, method, interval = 80, c2_ip, "GET", 60
    if _ev.on("http-c2-domain-host"):
        host = random.choice(["cdn.jquery-mirror.com","static.cloudmetrics.io","telemetry.app-cdn.net"])
        _ev.detail("host", host)
    if _ev.on("http-c2-post"):
        method = "POST"; _ev.detail("method", "POST")
    if _ev.on("http-c2-slow"):
        interval = 300; count = min(count, 6); _ev.detail("interval", "~300 s")
    if _ev.on("http-c2-port-8080"):
        dport = 8080; _ev.detail("port", 8080)
    for i in range(count):
        sp   = random.randint(49152,65535)
        cur_t = t + i*interval*(1+random.uniform(-.15,.15))
        sc, ss, _wc, _ws = _tcp_hs(pkts, attacker.ip, c2_ip, sp, dport, cur_t, attacker, dm, vlan)
        cookie = base64.b64encode(bytes(random.randint(0,255) for _ in range(32))).decode()
        uri    = random.choice(uris)
        if method == "POST":
            body = base64.b64encode(bytes(random.randint(0,255) for _ in range(random.randint(80,240)))).decode().encode()
            req = (f"POST {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\n"
                   f"Accept: */*\r\nContent-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n").encode() + body
        else:
            req = (f"GET {uri} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\n"
                   f"Accept: */*\r\nCookie: __utma={cookie}\r\nConnection: keep-alive\r\n\r\n").encode()
        rp = (_eth(attacker.mac,dm,vlan)/_ip(attacker.ip,c2_ip,attacker.os_ttl)/
              TCP(sport=sp,dport=dport,flags="PA",seq=sc,ack=ss,window=_tcp_window(128))/Raw(load=req))
        rp.time = cur_t+.05; pkts.append(rp); tagged.append(rp); sc += len(req)
        body = bytes(random.randint(0,255) for _ in range(random.randint(200,1024)))
        resp = (b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                b"Cache-Control: no-cache\r\nContent-Length: " +
                str(len(body)).encode() + b"\r\n\r\n" + body)
        rr = (_eth(dm,attacker.mac,vlan)/_ip(c2_ip,attacker.ip)/
              TCP(sport=dport,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=resp))
        rr.time = cur_t+jit(.12); pkts.append(rr); tagged.append(rr); ss += len(resp)
        _tcp_fin(pkts,attacker.ip,c2_ip,sp,dport,sc,ss,cur_t+.3,attacker,dm,vlan)
    return tagged

def gen_pth(pkts: list, attacker: Host, target_ip: str, off: float,
            gw_mac: str = "", vlan: int = 0) -> List[object]:
    """Pass-the-hash over SMB2: NTLMSSP NEGOTIATE/CHALLENGE/AUTHENTICATE (NTLMv2 response,
    null LM response) in SPNEGO, then a tree connect to ADMIN$."""
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    target = _name_of(target_ip) or target_ip
    conv, smb = _smb_open(pkts, attacker, target_ip, target_ip, off, dm, vlan, tagged)
    neg = _wire.spnego_init([_wire.OID_NTLMSSP], _wire.ntlm_negotiate())
    conv.c(smb.session_setup_req(neg), gap=random.uniform(0.0005, 0.003))
    smb.session = _smb_session_id()
    chal = _wire.ntlm_challenge(NETBIOS_DOM, target, DOMAIN, conv.t)
    conv.s(smb.session_setup_resp(_wire.spnego_resp(1, _wire.OID_NTLMSSP, chal),
                                  _wire.STATUS_MORE_PROCESSING))
    info = _wire.ntlm_target_info(NETBIOS_DOM, target, DOMAIN, conv.t)
    wks = attacker.hostname.split(".")[0].upper()
    auth = _wire.ntlm_authenticate(attacker.username, NETBIOS_DOM, wks, info, conv.t,
                                   f"cifs/{target_ip}")
    conv.c(smb.session_setup_req(_wire.spnego_resp(token=auth, mic=b"\x01\x00\x00\x00" + _wire.rand_bytes(12))),
           gap=random.uniform(0.0005, 0.003))
    smb.signed = True
    conv.s(smb.session_setup_resp(_wire.spnego_resp(0)))
    _smb_tree(conv, smb, f"\\\\{target_ip}\\ADMIN$", pipe=False)
    conv.c(smb.tree_disconnect_req(), gap=random.uniform(0.05, 0.2))
    conv.s(smb.tree_disconnect_resp())
    conv.close(gap=random.uniform(0.01, 0.1))
    return tagged

def gen_kerberoast(pkts: list, attacker: Host, off: float,
                   topo: dict, vlan: int = 0) -> List[object]:
    """TGS-REQs for six service accounts asking only for RC4-HMAC (etype 23), as Rubeus
    and Impacket's GetUserSPNs do; the DC answers each with an RC4 service ticket."""
    t = off; dc = topo["dc_ip"]; dc_mac = topo["dc_mac"]; tagged = []
    spns = [
        f"MSSQLSvc/sql01.{DOMAIN}:1433", f"HTTP/web01.{DOMAIN}",
        f"CIFS/filesvr.{DOMAIN}", f"HOST/dc01.{DOMAIN}",
        f"TERMSRV/rdp01.{DOMAIN}", f"SMTP/mail01.{DOMAIN}",
    ]
    etype, tkt_etype, spacing, over_tcp = _wire.KRB_RC4, _wire.KRB_RC4, .5, False
    if _ev.on("kerberoast-aes"):
        etype, tkt_etype = _wire.KRB_AES256, _wire.KRB_AES256; _ev.detail("etype", "AES256 (0x12)")
    if _ev.on("kerberoast-slow"):
        spacing = 120.0; _ev.detail("pace", "90-150 s between tickets")
    if _ev.on("kerberoast-tcp"):
        over_tcp = True; _ev.detail("transport", "TCP/88")
    etypes = [_wire.KRB_AES256, _wire.KRB_AES128] if etype != _wire.KRB_RC4 else [_wire.KRB_RC4]
    tgt = _krb_tgts.get(attacker.ip) or _wire.krb_ticket(REALM, ("krbtgt", REALM), _wire.KRB_AES256, 2, 900)
    for i, spn in enumerate(spns):
        cur = t + i * jit(spacing)
        sname = tuple(spn.split("/", 1))
        req = _wire.krb_tgs_req(tgt, REALM, sname, random.getrandbits(31), etypes=etypes,
                                options=0x40810010)
        rp = _wire.krb_tgs_rep(attacker.username, REALM, sname, tkt_etype,
                               ticket_len=random.randint(860, 980), kvno=2)
        if over_tcp:
            conv = _wire.TcpConv(_g(), pkts, attacker, dc, 88, cur, dc_mac, vlan, tagged=tagged)
            conv.c(struct.pack(">I", len(req)) + req, gap=random.uniform(0.0005, 0.003))
            conv.s(struct.pack(">I", len(rp)) + rp, gap=random.uniform(0.002, 0.02))
            conv.close(gap=random.uniform(0.01, 0.1))
        else:
            _wire.udp_exchange(_g(), pkts, attacker, dc, dc_mac, 88, cur,
                               [(True, req, 0.0), (False, rp, jit(.004))], vlan, tagged=tagged)
    return tagged

def gen_mimikatz(pkts: list, attacker: Host, target_ip: str, off: float,
                 gw_mac: str = "", vlan: int = 0) -> List[object]:
    """Remote LSA policy access over the lsarpc pipe: SMB2 CREATE lsarpc, DCE/RPC bind,
    LsarOpenPolicy2 and a large LsarEnumerateAccounts response through FSCTL_PIPE_TRANSCEIVE."""
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    server = _name_of(target_ip) or f"dc01.{DOMAIN}"
    conv, smb = _smb_open(pkts, attacker, target_ip, server, off, dm, vlan, tagged)
    _smb_auth_kerberos(conv, smb, attacker, server)
    _smb_tree(conv, smb, f"\\\\{server}\\IPC$", pipe=True)
    pipe_name = "lsass" if _ev.on("lsarpc-via-lsass-pipe") else "lsarpc"
    if pipe_name != "lsarpc": _ev.detail("pipe", "\\PIPE\\lsass")
    fid = _smb_pipe_bind(conv, smb, pipe_name, _wire.LSARPC_UUID, 0, "\\PIPE\\lsass")
    short = server.split(".")[0].upper()
    req = _wire.Ndr().ptr().wstr("\\\\" + short)
    req.u32(24).ptr(False).ptr(False).u32(0).ptr(False).ptr().u32(12).u16(2).raw(b"\x01\x00")
    req.u32(0x02000000)
    handle = _wire.rand_bytes(4) + _wire.rand_bytes(16)
    _smb_rpc_call(conv, smb, fid, 44, req.bytes(), bytes(4) + handle[4:] + bytes(4), call_id=2)
    # LsarEnumerateAccounts: every account that holds a privilege (a large response)
    dom_sid = [21, random.randint(1_000_000_000, 4_000_000_000), random.randint(1_000_000_000, 4_000_000_000),
               random.randint(1_000_000_000, 4_000_000_000)]
    sids = [(1, [0]), (5, [6]), (5, [9]), (5, [11]), (5, [19]), (5, [20]), (5, [32, 544]), (5, [32, 545]),
            (5, [32, 548]), (5, [32, 549]), (5, [32, 550]), (5, [32, 551]), (5, [32, 554]), (5, [32, 555]),
            (5, [32, 559]), (5, [32, 568]), (5, [80, 0]), (5, [90, 0]),
            (5, [80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464])]
    sids += [(5, dom_sid + [r]) for r in [500, 512, 516, 519, 553] + sorted(random.sample(range(1103, 1400), 21))]
    q = _wire.Ndr().raw(bytes(4) + handle[4:]).u32(0).u32(8192)
    rsp = _wire.Ndr().u32(len(sids)).u32(len(sids)).ptr().u32(len(sids))
    for _ in sids:
        rsp.ptr()
    for auth, subs in sids:
        rsp.sid(auth, subs)
    rsp.u32(0)
    _smb_rpc_call(conv, smb, fid, 11, q.bytes(), rsp.bytes(), call_id=3)
    _smb_rpc_call(conv, smb, fid, 0, bytes(4) + handle[4:], bytes(20) + bytes(4), call_id=4)
    conv.c(smb.close_req(fid), gap=random.uniform(0.001, 0.01))
    conv.s(smb.close_resp())
    conv.close(gap=random.uniform(0.05, 0.3))
    return tagged

def gen_psexec(pkts: list, attacker: Host, target_ip: str, off: float,
               gw_mac: str = "", vlan: int = 0) -> List[object]:
    """PsExec: write PSEXESVC.exe to ADMIN$, then over the svcctl pipe OpenSCManagerW,
    CreateServiceW, StartServiceW and CloseServiceHandle."""
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    server = _name_of(target_ip) or f"dc01.{DOMAIN}"
    short = server.split(".")[0].upper()
    svc_name = "PSEXESVC"
    if _ev.on("psexec-renamed-service"):
        svc_name = random.choice(["WinUpdateSvc", "HealthSvc", "SysMonitor", "RemComSvc"]) + \
            str(random.randint(100, 999))
        _ev.detail("service", svc_name)
    bin_name = svc_name + ".exe"
    over_tcp = _ev.on("svcctl-over-tcp")
    if over_tcp:
        _ev.detail("service_control", "MS-SCMR over RPC on a dynamic TCP port (EPM on 135)")
    conv, smb = _smb_open(pkts, attacker, target_ip, server, off, dm, vlan, tagged)
    _smb_auth_kerberos(conv, smb, attacker, server)
    _smb_tree(conv, smb, f"\\\\{server}\\ADMIN$", pipe=False)
    admin_tree = smb.tree
    conv.c(smb.create_req(bin_name, access=0x0012019F, disposition=5, options=0x44))
    resp, fid = smb.create_resp(conv.t, created=True)
    conv.s(resp)
    binary = _fake_pe(random.randint(9000, 15000))
    conv.c(smb.write_req(fid, binary), gap=random.uniform(0.001, 0.005))
    conv.s(smb.write_resp(len(binary)))
    conv.c(smb.close_req(fid), gap=random.uniform(0.001, 0.005))
    conv.s(smb.close_resp())
    scm = bytes(4) + _wire.rand_bytes(16)
    svc = bytes(4) + _wire.rand_bytes(16)
    open_scm = _wire.Ndr().ptr().wstr("\\\\" + short).ptr().wstr("ServicesActive").u32(0x000F003F)
    create = _wire.Ndr().raw(scm).wstr(svc_name).ptr().wstr(svc_name)
    create.u32(0x000F01FF).u32(0x10).u32(3).u32(1).wstr("%SystemRoot%\\" + bin_name)
    create.ptr(False).ptr(False).ptr(False).u32(0).ptr(False).ptr(False).u32(0)
    if over_tcp:
        # Service control over MS-SCMR on ncacn_ip_tcp: EPM map on 135 → dynamic port.
        port = random.randint(49664, 49690)
        epm = _wire.TcpConv(_g(), pkts, attacker, target_ip, 135, conv.t + random.uniform(0.01, 0.1),
                            dm, vlan, tagged=tagged)
        epm.c(_wire.rpc_bind(_wire.EPM_UUID, 3, call_id=2, ndr64=False), gap=random.uniform(0.0005, 0.003))
        epm.s(_wire.rpc_bind_ack("135", call_id=2, ndr64=False))
        epm.c(_wire.rpc_request(3, _wire.epm_map_req(_wire.SVCCTL_UUID, 2), call_id=2))
        epm.s(_wire.rpc_response(_wire.epm_map_resp(_wire.SVCCTL_UUID, 2, port, target_ip), call_id=2))
        epm.close(gap=random.uniform(0.001, 0.01))
        rpc = _wire.TcpConv(_g(), pkts, attacker, target_ip, port, epm.t + random.uniform(0.002, 0.02),
                            dm, vlan, tagged=tagged)
        rpc.c(_wire.rpc_bind(_wire.SVCCTL_UUID, 2, call_id=2), gap=random.uniform(0.0005, 0.003))
        rpc.s(_wire.rpc_bind_ack(str(port), call_id=2))
        rpc.c(_wire.rpc_request(15, open_scm.bytes(), call_id=3))
        rpc.s(_wire.rpc_response(scm + bytes(4), call_id=3))
        rpc.c(_wire.rpc_request(12, create.bytes(), call_id=4), gap=random.uniform(0.002, 0.02))
        rpc.s(_wire.rpc_response(bytes(4) + svc + bytes(4), call_id=4))
        rpc.c(_wire.rpc_request(19, svc + bytes(8), call_id=5))
        rpc.s(_wire.rpc_response(bytes(4), call_id=5))
        rpc.c(_wire.rpc_request(0, svc, call_id=6))
        rpc.s(_wire.rpc_response(bytes(24), call_id=6))
        rpc.close(gap=random.uniform(0.05, 0.3))
        smb.tree = admin_tree
        conv.c(smb.tree_disconnect_req(), gap=random.uniform(0.001, 0.01))
        conv.s(smb.tree_disconnect_resp())
        conv.close(gap=random.uniform(0.2, 0.8))
        return tagged
    _smb_tree(conv, smb, f"\\\\{server}\\IPC$", pipe=True)
    pfid = _smb_pipe_bind(conv, smb, "svcctl", _wire.SVCCTL_UUID, 2, "\\PIPE\\ntsvcs")
    _smb_rpc_call(conv, smb, pfid, 15, open_scm.bytes(), scm + bytes(4), call_id=2)
    _smb_rpc_call(conv, smb, pfid, 12, create.bytes(), bytes(4) + svc + bytes(4), call_id=3)
    _smb_rpc_call(conv, smb, pfid, 19, svc + bytes(4) + bytes(4), bytes(4), call_id=4)
    _smb_rpc_call(conv, smb, pfid, 0, svc, bytes(20) + bytes(4), call_id=5)
    _smb_rpc_call(conv, smb, pfid, 0, scm, bytes(20) + bytes(4), call_id=6)
    conv.c(smb.close_req(pfid), gap=random.uniform(0.001, 0.01))
    conv.s(smb.close_resp())
    conv.c(smb.tree_disconnect_req(), gap=random.uniform(0.01, 0.1))
    conv.s(smb.tree_disconnect_resp())
    smb.tree = admin_tree
    conv.c(smb.tree_disconnect_req(), gap=random.uniform(0.001, 0.01))
    conv.s(smb.tree_disconnect_resp())
    conv.close(gap=random.uniform(0.2, 0.8))
    return tagged

def gen_exfil_https(pkts: list, attacker: Host, c2_ip: str, off: float,
                    gw_mac: str = "", vlan: int = 0) -> List[object]:
    """Five HTTPS uploads of about 14 kB each. The first does a full TLS 1.3 handshake;
    the rest resume that session with its ticket, so the server sends little back."""
    t = off; dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    prev = _tls_session_tickets.get((attacker.ip, c2_ip))
    sni = prev[2] if prev and len(prev) > 2 else f"cdn-{_dns_label(6)}.net"
    n, up_sz, gap_s, port = 5, 14400, 30.0, 443
    down_lo, down_hi = 40, 90
    if _ev.on("exfil-small-chunks"):
        n, up_sz, gap_s = 24, None, 6.0; _ev.detail("uploads", "24 x 2-4 kB")
    if _ev.on("exfil-port-8443"):
        port = 8443; _ev.detail("port", 8443)
    if _ev.on("exfil-server-replies"):
        down_lo, down_hi = 1500, 3000; _ev.detail("server_reply", "1.5-3 kB per upload")
    for i in range(n):
        cur_t = t + i * jit(gap_s)
        tk = _tls_session_tickets.get((attacker.ip, c2_ip))
        conv = _tls_session(pkts, attacker, c2_ip, sni, cur_t, dm, vlan, version=13, kind="self",
                            resume=tk[0] if tk and tk[1] > cur_t else None, up=0, down=0,
                            close=False, tagged=tagged, tickets=1, port=port)
        conv.c(_wire.tls_app(up_sz if up_sz else random.randint(2000, 4000), True),
               gap=random.uniform(0.0005, 0.003))
        conv.s(_wire.tls_app(random.randint(down_lo, down_hi), True))
        conv.close(gap=random.uniform(0.01, 0.1))
    return tagged

# ── Scenario orchestrator ─────────────────────────────────────────────────────

class LabeledPacket:
    """A scapy packet with MITRE ATT&CK label metadata.

    raw_bytes: pre-serialised bytes for this packet.  When set, write_pcapng
    uses it directly instead of calling bytes(pkt), eliminating the most
    expensive per-packet cost.  Set by fast-path generators; None otherwise.
    """
    __slots__ = ("pkt","label","phase","ttp","src_ip","dst_ip","proto","note","raw_bytes","evasion")
    def __init__(self, pkt, label="benign", phase="", ttp="",
                 src_ip="", dst_ip="", proto="", note="", raw_bytes=None, evasion=""):
        self.pkt       = pkt
        self.label     = label
        self.phase     = phase
        self.ttp       = ttp
        self.src_ip    = src_ip
        self.dst_ip    = dst_ip
        self.proto     = proto
        self.note      = note
        self.raw_bytes = raw_bytes
        self.evasion   = evasion     # evasion form ids applied to this packet's step ("a+b")

@dataclass
class AttackEvent:
    """Single recorded event during the attack chain."""
    timestamp:   float
    phase:       str
    ttp:         str
    description: str
    src_ip:      str
    dst_ip:      str
    proto:       str
    pkt_count:   int
    wireshark_filter: str
    analyst_notes:    str
    # What produced the step and what its packets contain (rules are built from these)
    behaviors:        list = field(default_factory=list)
    observed:         dict = field(default_factory=dict)
    # Evasion forms that changed this step (mirage/evasion.py) and what they chose
    evasion:          list = field(default_factory=list)
    evasion_detail:   dict = field(default_factory=dict)

@dataclass
class AttackContext:
    """All attack parameters collected during build_enterprise."""
    attacker_ip:  str = ""
    pivot_ip:     str = ""
    pivot_user:   str = ""
    pivot_role:   str = ""
    c2_ip:        str = ""
    dc_ip:        str = ""
    targets:      list = field(default_factory=list)
    events:       list = field(default_factory=list)   # List[AttackEvent]
    sim_start_ts: float = 0.0
    duration_s:   int   = 0
    day_offset:   int   = 8
    seed:         int   = 0
    mode:         str   = "both"
    n_users:      int   = 0
    n_subnets:    int   = 4
    use_vlan:     bool  = False
    output_file:  str   = ""
    threat_actor: str   = ""
    hosts:        list  = field(default_factory=list)  # List[Host] — for IP→hostname resolution



# ── User session chain model (Tier 4) ────────────────────────────────────────
# Rather than independent probabilistic events each tick, model each user's
# workday as coherent activity chains: logon → task → break → task → logon
# Each chain generates a sequence of correlated protocol events.

import enum

class SessionState(enum.Enum):
    IDLE       = "idle"
    LOGON      = "logon"       # Kerberos + LDAP + initial DNS
    BROWSING   = "browsing"    # HTTP/HTTPS to external sites
    OFFICE365  = "office365"   # Teams, SharePoint, Exchange (SMTP/IMAP)
    FILEWORK   = "filework"    # SMB read/write + local DNS
    DEVWORK    = "devwork"     # SSH + git HTTPS + npm/pip DNS
    MEETING    = "meeting"     # Zoom/Teams + DNS + HTTPS
    PRINTING   = "printing"    # IPP + mDNS discovery
    LOGOFF     = "logoff"      # TCP teardowns + syslog

# Role → allowed states and transition weights
ROLE_CHAINS = {
    "office":    [SessionState.BROWSING, SessionState.OFFICE365,
                  SessionState.FILEWORK, SessionState.MEETING, SessionState.PRINTING],
    "developer": [SessionState.DEVWORK,  SessionState.BROWSING,
                  SessionState.OFFICE365, SessionState.FILEWORK],
    "finance":   [SessionState.FILEWORK, SessionState.OFFICE365,
                  SessionState.BROWSING, SessionState.PRINTING],
    "helpdesk":  [SessionState.BROWSING, SessionState.OFFICE365,
                  SessionState.FILEWORK, SessionState.MEETING],
    "executive": [SessionState.MEETING,  SessionState.OFFICE365,
                  SessionState.BROWSING],
    "infra":     [SessionState.DEVWORK,  SessionState.FILEWORK,
                  SessionState.BROWSING],
    "server":    [SessionState.IDLE],
}

def gen_session_chain(pkts: list, host: Host, state: SessionState, t_start: float,
                      topo: dict, gw_mac: str = "", vlan: int = 0,
                      rng_: random.Random = None) -> float:
    """Generate a correlated burst of packets for one user activity session.

    Returns the estimated end timestamp.
    """
    rng_ = rng_ or random
    dm   = gw_mac or "ff:ff:ff:ff:ff:ff"
    t    = t_start
    profile = ROLE_PROFILES.get(host.role, ROLE_PROFILES["office"])
    dns_dest = profile.get("dns_dest", PUBLIC_HOSTS)

    if state == SessionState.LOGON:
        # Sequential: DNS for DC → Kerberos → LDAP → DNS for apps → initial HTTPS
        gen_dns(pkts, host, f"dc01.{DOMAIN}", "A", t, topo=topo, gw_mac=dm, vlan=vlan,
                answer_ip=topo.get("dc_ip","10.0.0.10"), suppress_cached=False)
        t += jit(0.050)
        gen_kerberos(pkts, host, t, topo, vlan)
        t += jit(0.120)
        gen_ldap(pkts, host, t, topo, vlan)
        t += jit(0.200)
        # Initial DNS lookups for commonly-used apps
        for app in rng_.sample(dns_dest, min(3, len(dns_dest))):
            gen_dns(pkts, host, app, "A", t, topo=topo, gw_mac=dm, vlan=vlan)
            t += jit(0.030)
        gen_syslog(pkts, host, t, topo, vlan)
        return t + 0.5

    elif state == SessionState.BROWSING:
        # DNS → TLS (possibly resumed) → multiple page loads
        dest = rng_.choice(dns_dest)
        gen_dns(pkts, host, dest, "A", t, topo=topo, gw_mac=dm, vlan=vlan)
        t += jit(0.015)
        srv  = rng_.choice(PUBLIC_IPS)
        # 60% chance of resumed TLS if we've visited before
        gen_tls_resumed(pkts, host, srv, dest, t, gw_mac=dm, vlan=vlan)
        t += jit(0.500)
        # OCSP validation (30% of TLS connections trigger cert check)
        if rng_.random() < 0.30:
            gen_ocsp(pkts, host, t, topo, gw_mac=dm, vlan=vlan)
            t += jit(0.200)
        # Follow-on DNS + HTTP/2 loads (browser prefetch behavior)
        for _ in range(rng_.randint(1, 3)):
            subdest = rng_.choice(dns_dest)
            gen_dns(pkts, host, subdest, "A", t, topo=topo, gw_mac=dm, vlan=vlan)
            t += jit(0.020)
            gen_http2(pkts, host, rng_.choice(PUBLIC_IPS), subdest, t,
                      gw_mac=dm, vlan=vlan, n_streams=rng_.randint(2,5))
            t += jit(1.0)
        return t

    elif state == SessionState.OFFICE365:
        # Exchange (IMAP IDLE) + Teams (HTTPS) + SharePoint (SMB or HTTPS)
        gen_dns(pkts, host, "outlook.office365.com", "A", t, topo=topo, gw_mac=dm, vlan=vlan)
        t += jit(0.020)
        # IMAP IDLE to Exchange (persistent connection for push)
        gen_imap_idle(pkts, host, topo.get("proxy_ip","10.0.0.20"), t,
                      dur=rng_.randint(300, 1800), gw_mac=dm, vlan=vlan)
        t += jit(0.500)
        # Teams HTTPS beacons
        gen_dns(pkts, host, "teams.microsoft.com", "A", t, topo=topo, gw_mac=dm, vlan=vlan)
        t += jit(0.020)
        gen_http2(pkts, host, rng_.choice(PUBLIC_IPS), "teams.microsoft.com",
                  t, gw_mac=dm, vlan=vlan, n_streams=4)
        t += jit(2.0)
        # Outbound email (office workers only)
        if host.role in ("office","executive","finance") and rng_.random() < 0.4:
            gen_smtp(pkts, host, topo.get("dc_ip","10.0.0.10"), t,
                     gw_mac=dm, vlan=vlan)
            t += jit(1.0)
        return t

    elif state == SessionState.FILEWORK:
        # DNS for file server → SMB tree connect → (optionally) multiple file ops
        gen_dns(pkts, host, f"filesvr.{DOMAIN}", "A", t, topo=topo, gw_mac=dm, vlan=vlan,
                answer_ip=topo.get("file_svr_ip","10.0.1.30"))
        t += jit(0.015)
        shares = profile.get("shares", SHARES_OFFICE)
        for _ in range(rng_.randint(1, 3)):
            gen_smb(pkts, host, topo.get("file_svr_ip","10.0.1.30"),
                    rng_.choice(shares), t, gw_mac=dm, vlan=vlan)
            t += jit(0.500)
        gen_syslog(pkts, host, t, topo, vlan)
        return t

    elif state == SessionState.DEVWORK:
        # git pull (HTTPS) → SSH build → npm/pip DNS → docker registry TLS
        gen_dns(pkts, host, "github.com", "A", t, topo=topo, gw_mac=dm, vlan=vlan)
        t += jit(0.020)
        gen_http2(pkts, host, "140.82.112.4", "github.com",
                  t, gw_mac=dm, vlan=vlan, n_streams=3)
        t += jit(1.0)
        gen_ssh(pkts, host, topo.get("jump_svr_ip","10.0.1.40"), t,
                gw_mac=dm, vlan=vlan, dur=rng_.randint(30, 300))
        t += rng_.randint(30, 300)
        # Package manager DNS (npm, pypi, etc.)
        for pkg_host in rng_.sample(["registry.npmjs.org","pypi.org","hub.docker.com"], 2):
            gen_dns(pkts, host, pkg_host, "A", t, topo=topo, gw_mac=dm, vlan=vlan)
            t += jit(0.020)
            gen_tls_resumed(pkts, host, rng_.choice(PUBLIC_IPS), pkg_host,
                            t, gw_mac=dm, vlan=vlan)
            t += jit(0.500)
        return t

    elif state == SessionState.MEETING:
        # DNS + HTTPS to Zoom/Teams, sustained encrypted streams
        platform = rng_.choice(["zoom.us","teams.microsoft.com","meet.google.com"])
        gen_dns(pkts, host, platform, "A", t, topo=topo, gw_mac=dm, vlan=vlan)
        t += jit(0.020)
        meeting_dur = rng_.randint(900, 3600)  # 15–60 min meeting
        intervals   = meeting_dur // 30
        for i in range(min(intervals, 20)):  # cap for pcap size
            gen_http2(pkts, host, rng_.choice(PUBLIC_IPS), platform,
                      t + i*30, gw_mac=dm, vlan=vlan, n_streams=2)
        t += meeting_dur
        return t

    elif state == SessionState.PRINTING:
        # mDNS printer discovery → IPP print job
        gen_mdns(pkts, host, t, vlan)
        t += jit(0.500)
        # Use proxy IP as stand-in for printer (we don't model a dedicated printer host yet)
        gen_ipp_print(pkts, host, topo.get("proxy_ip","10.0.0.20"), t,
                      gw_mac=dm, vlan=vlan)
        t += jit(3.0)
        return t

    elif state == SessionState.LOGOFF:
        gen_syslog(pkts, host, t, topo, vlan)
        return t + 0.1

    return t + 0.1   # IDLE — no traffic


def build_enterprise(
    n_users:    int,
    n_servers:  int,
    duration:   int,
    day_offset: int,
    n_subnets:  int,
    use_vlan:   bool,
    seed:       int,
    mode:       str,
    attack_ctx:   "AttackContext" = None,
    threat_actor: str = "",
) -> Tuple[List[LabeledPacket], dict]:

    rng = random.Random(seed)
    random.seed(seed)  # also seed global random for gen_* protocol functions
    # Per-run state, so two builds with one seed in one process give the same capture
    _wire.CERTS.reset()
    _krb_tgts.clear()
    _tls_session_tickets.clear()
    _tcp_ts_counters.clear()
    _ip_id_counters.clear()
    _reset_dns_cache()

    # ── Topology ──────────────────────────────────────────────────────────────
    subnets, all_hosts, topo = build_topology(n_subnets, n_users, n_servers, seed)

    user_hosts   = [h for h in all_hosts if h.role not in ("dc","server")]
    server_hosts = [h for h in all_hosts if h.role == "server"]

    day_start = time.time() - duration - (3600 * day_offset)

    # Total attack window: scale phase offsets if duration < 1800s
    _attack_window = 1800.0
    _attack_scale  = min(1.0, duration / _attack_window) if mode in ("malicious","both") else 1.0

    def abs_t(offset_secs: float) -> float:
        return day_start + offset_secs * _attack_scale

    def get_vlan(host: Host) -> int:
        return host.vlan_id if use_vlan else 0

    def get_gw_mac(host: Host) -> str:
        sn = subnets.get(host.subnet)
        return sn.gateway_mac if sn else topo["dc_mac"]

    labeled: List[LabeledPacket] = []

    if attack_ctx is not None:
        attack_ctx.dc_ip      = topo["dc_ip"]
        attack_ctx.sim_start_ts = day_start
        attack_ctx.duration_s   = duration

    # ── BENIGN SCENARIO ───────────────────────────────────────────────────────
    if mode in ("benign","both"):
        benign_pkts: list = []

        print(f"[+] Building L2 fabric ({n_subnets} subnets)...")

        # STP BPDUs every 2 seconds per subnet gateway
        for sn in subnets.values():
            for t_stp in range(0, min(duration, 300), 2):
                gen_stp_bpdu(benign_pkts, sn.gateway_mac, abs_t(t_stp))

        # DHCP at staggered startup (hosts don't all wake at once)
        print(f"[+] Building DHCP boot sequence ({len(user_hosts)} hosts)...")
        for i, h in enumerate(user_hosts):
            boot_offset = rng.uniform(0, min(900, duration * 0.1))
            gen_dhcp(benign_pkts, h, topo, abs_t(boot_offset), get_vlan(h))
            gen_gratuitous_arp(benign_pkts, h, abs_t(boot_offset + 0.2), get_vlan(h))

        # Kerberos + LDAP logon authentication
        print("[+] Building Kerberos/LDAP logon traffic...")
        for i, h in enumerate(user_hosts):
            logon_off = rng.uniform(30, min(1200, duration * 0.15))
            gen_kerberos(benign_pkts, h, abs_t(logon_off), topo, get_vlan(h))
            gen_ldap(benign_pkts, h, abs_t(logon_off + 5), topo, get_vlan(h))

        # Main activity loop: tick every minute, scale by diurnal weight
        tick      = 60
        n_ticks   = duration // tick
        estimated = n_ticks * len(user_hosts) * 8  # rough packets estimate
        print(f"[+] Building {n_ticks} activity ticks × {len(user_hosts)} users (~{estimated:,} packets estimated)...")

        # ── Per-host current session state tracker ──────────────────────────
        host_session_state = {h.ip: SessionState.IDLE for h in user_hosts}
        host_session_end   = {h.ip: 0.0 for h in user_hosts}

        for tick_i in range(n_ticks):
            t_off     = tick_i * tick
            sod       = (day_offset * 3600 + t_off) % 86400
            weight    = diurnal_weight(sod)
            abs_tick  = abs_t(t_off)

            for h in user_hosts:
                profile  = ROLE_PROFILES.get(h.role, ROLE_PROFILES["office"])
                gw_mac   = get_gw_mac(h)
                vlan     = get_vlan(h)
                t_jit    = abs_tick + rng.uniform(0, tick - 1)
                cur_state = host_session_state[h.ip]

                # ── SESSION CHAIN (Tier 4): switch state every few minutes ──────
                # If current session has ended or host is idle, pick a new activity
                if t_jit >= host_session_end[h.ip] and rng.random() < weight * 0.25:
                    allowed = ROLE_CHAINS.get(h.role, [SessionState.BROWSING])
                    # Logon first thing in the morning / after overnight idle
                    if cur_state == SessionState.IDLE and weight > 0.3:
                        next_state = SessionState.LOGON
                    else:
                        next_state = rng.choice(allowed)
                    host_session_state[h.ip] = next_state
                    t_end = gen_session_chain(benign_pkts, h, next_state, t_jit,
                                              topo, gw_mac=gw_mac, vlan=vlan, rng_=rng)
                    host_session_end[h.ip] = t_end
                    # Transition: after logon, move to a work state
                    if next_state == SessionState.LOGON:
                        host_session_state[h.ip] = rng.choice(
                            ROLE_CHAINS.get(h.role, [SessionState.BROWSING]))
                    continue  # session chain covers this tick

                # ── BACKGROUND NOISE (always runs regardless of session state) ──
                # These are the low-level protocols that run continuously
                if rng.random() < 0.08 * weight:
                    gen_ntp(benign_pkts, h, t_jit, topo, vlan)

                if rng.random() < 0.40 * weight:
                    gen_netbios(benign_pkts, h, t_jit, vlan)

                if rng.random() < 0.15 * weight:
                    gen_icmp(benign_pkts, h, subnets[h.subnet].gateway_ip,
                             1, t_jit, gw_mac=gw_mac, vlan=vlan)

                if rng.random() < profile.get("snmp", 0) * weight and h.role in ("infra","helpdesk","server"):
                    gen_snmp(benign_pkts, h, t_jit, topo, vlan)

                if rng.random() < profile.get("syslog", 0) * weight:
                    gen_syslog(benign_pkts, h, t_jit, topo, vlan)

                if rng.random() < profile.get("winrm", 0) * weight:
                    gen_winrm(benign_pkts, h, topo["jump_svr_ip"],
                              t_jit + rng.uniform(0,5), gw_mac=gw_mac, vlan=vlan)

                # LLMNR background noise (Windows hosts only)
                if h.os_ttl == 128 and rng.random() < 0.05 * weight:
                    query_name = rng.choice([h.hostname.split(".")[0],
                                             "WPAD","printer01","scanner","nas01"])
                    gen_llmnr(benign_pkts, h, query_name, t_jit, vlan)

                # mDNS (macOS/Linux developer hosts)
                if h.os_ttl == 64 and rng.random() < 0.04 * weight:
                    gen_mdns(benign_pkts, h, t_jit, vlan)

                # SSDP (Windows hosts — UPnP device discovery)
                if h.os_ttl == 128 and rng.random() < 0.03 * weight:
                    gen_ssdp(benign_pkts, h, t_jit, vlan)

                # IGMP (join multicast groups — all hosts)
                if rng.random() < 0.01 * weight:
                    group = rng.choice(["239.255.255.250","224.0.0.251","224.0.0.252"])
                    gen_igmp(benign_pkts, h, group, t_jit, vlan)

                # ARP for new connections
                if rng.random() < 0.02 * weight:
                    target_ip = rng.choice([topo["file_svr_ip"],
                                            topo["dc_ip"], topo["proxy_ip"]])
                    gen_arp_request(benign_pkts, h, target_ip, t_jit, vlan)

                # IPv6 Neighbor Discovery (dual-stack hosts — Linux and modern Windows)
                if rng.random() < 0.08 * weight:   # ~8% of ticks
                    try:
                        gen_icmpv6_nd(benign_pkts, h, "fe80::1", t_jit, vlan)
                    except Exception:
                        pass
                # DHCPv6 (stateless address config on startup/periodic)
                if rng.random() < 0.02 * weight:
                    try:
                        gen_dhcpv6(benign_pkts, h, t_jit, vlan)
                    except Exception:
                        pass

        for p in benign_pkts:
            labeled.append(LabeledPacket(p, label="benign"))

        print(f"  → {len(benign_pkts):,} benign packets")

    # ── MALICIOUS SCENARIO ────────────────────────────────────────────────────
    if mode in ("malicious","both"):

        # Pick an attacker host (external or compromised internal)
        c2_ip   = f"185.{rng.randint(100,254)}.{rng.randint(1,254)}.{rng.randint(1,254)}"
        ext_ip  = f"172.16.{rng.randint(1,254)}.{rng.randint(1,254)}"
        ext_host = Host(
            ip=ext_ip, mac=_rmac("de:ad:be:ef"),
            hostname="attacker.external",
            username="attacker", role="office",
            subnet="workstations", vlan_id=0, os_ttl=64
        )

        # Compromised internal pivot (from the workstation pool)
        pivot_pool = user_hosts[:20] if user_hosts else []
        pivot = rng.choice(pivot_pool) if pivot_pool else ext_host
        targets = rng.sample([h.ip for h in user_hosts[:50]], min(8, len(user_hosts)))
        gw_ext  = list(subnets.values())[0].gateway_mac

        print(f"[+] Building attack chain: ext={ext_ip}, pivot={pivot.ip}, C2={c2_ip}")

        if attack_ctx is not None:
            attack_ctx.attacker_ip = ext_ip
            attack_ctx.pivot_ip    = pivot.ip
            attack_ctx.pivot_user  = pivot.username
            attack_ctx.pivot_role  = pivot.role
            attack_ctx.c2_ip       = c2_ip
            attack_ctx.targets     = list(targets)
        attack_ctx.hosts       = list(all_hosts)     # full host list for IP resolution

        def tag(raw_pkts: list, phase: str, ttp_key: str,
                note: str = "", ws_filter: str = "", analyst_note: str = "",
                behaviors: list = None) -> None:
            ttp = MITRE_TAGS.get(ttp_key, "")
            ev_used, ev_detail = _ev.take_step()
            srcs = set(); dsts = set(); protos = set()
            for p in raw_pkts:
                if p.haslayer("IP"):
                    srcs.add(p["IP"].src); dsts.add(p["IP"].dst)
                # Derive per-packet protocol directly
                if p.haslayer("TCP"):
                    pkt_proto = f"TCP/{min(p['TCP'].dport, p['TCP'].sport)}"
                    protos.add(pkt_proto)
                elif p.haslayer("UDP"):
                    pkt_proto = f"UDP/{min(p['UDP'].dport, p['UDP'].sport)}"
                    protos.add(pkt_proto)
                elif p.haslayer("ICMP"):
                    pkt_proto = "ICMP"
                    protos.add(pkt_proto)
                else:
                    pkt_proto = ""
                labeled.append(LabeledPacket(p, label="malicious", phase=phase, ttp=ttp,
                    src_ip=p["IP"].src if p.haslayer("IP") else "",
                    dst_ip=p["IP"].dst if p.haslayer("IP") else "",
                    proto=pkt_proto, evasion="+".join(ev_used)))
            if attack_ctx is not None and raw_pkts:
                ts = float(raw_pkts[0].time)
                attack_ctx.events.append(AttackEvent(
                    timestamp=ts, phase=phase, ttp=ttp,
                    description=note,
                    src_ip=", ".join(sorted(srcs)[:3]),
                    dst_ip=", ".join(sorted(dsts)[:4]),
                    proto=", ".join(sorted(protos)[:3]),
                    pkt_count=len(raw_pkts),
                    wireshark_filter=ws_filter,
                    analyst_notes=analyst_note,
                    behaviors=behaviors or [_det.KEY_BEHAVIOR.get(ttp_key, ttp_key)],
                    observed=_det.observe(raw_pkts),
                    evasion=ev_used, evasion_detail=ev_detail,
                ))

        mal_pkts: list = []
        t0 = abs_t(0)

        # Derive workstation subnet prefix (needed by both chains)
        ws_subnet_obj = subnets.get("workstations") or list(subnets.values())[2 if len(subnets)>2 else 0]
        ws_prefix = ".".join(str(ws_subnet_obj.network.network_address).split(".")[:3]) + "."

        # Use threat actor profile if specified — skips the generic chain
        _all_profiles = load_all_playbooks(getattr(attack_ctx,'playbooks_dir','') if attack_ctx else '')
        _use_profile = bool(threat_actor and threat_actor in _all_profiles)
        if _use_profile:
            prof = _all_profiles[threat_actor]
            print(f"[+] Using threat actor profile: {prof.name}")
            execute_playbook_chain(
                labeled=labeled, attacker=ext_host, pivot=pivot,
                targets=targets, topo=topo, attack_ctx=attack_ctx,
                profile=prof, abs_t=abs_t, get_gw_mac=get_gw_mac,
                get_vlan=get_vlan, c2_ip=c2_ip, ws_prefix=ws_prefix,
                gw_ext=gw_ext, rng=rng,
            )

        if not _use_profile:
            pass  # generic chain follows — keep at same indent level

        if not _use_profile:
                    # Phase 1: Recon (0–300s) — attacker external
                    print("  [*] Phase 1: Reconnaissance")
                    raw = []; gen_icmp_sweep(raw, ext_host, ws_prefix, abs_t(5), gw_ext)
                    tag(raw,"recon","icmp_sweep",
                        note="ICMP ping sweep across workstation subnet to discover live hosts",
                        ws_filter=f"icmp and ip.src == {ext_ip}",
                        analyst_note="Look for sequential ICMP Echo Requests from a single external IP to consecutive internal IPs within a short time window. id=0xdead is a static identifier used in the sweep.")
                    for i,tgt in enumerate(targets[:4]):
                        raw = []; gen_nmap_syn(raw, ext_host, tgt, abs_t(20+i*15), gw_ext)
                        tag(raw,"recon","nmap_syn",
                            note=f"TCP SYN scan (Nmap-style) against {tgt} — 20 common ports including SMB/RDP/WinRM",
                            ws_filter=f"tcp.flags.syn==1 and tcp.flags.ack==0 and ip.src == {ext_ip} and ip.dst == {tgt}",
                            analyst_note="Pattern: many SYN packets from one source to many ports, with RST after each SYN-ACK (scanner does not complete handshake). Window size 1024 and MSS 1460 option are Nmap fingerprints.")

                    # Phase 2: Initial Access — RDP brute force (300s)
                    print("  [*] Phase 2: Initial Access (RDP brute force)")
                    raw = []; gen_rdp_brute(raw, ext_host, targets[0], abs_t(300), gw_ext)
                    tag(raw,"initial_access","rdp_brute",
                        note=f"RDP credential brute-force against {targets[0]} — 6 attempts with common admin credentials",
                        ws_filter=f"tcp.port==3389 and ip.src=={ext_ip} and ip.dst=={targets[0]}",
                        analyst_note="Each attempt shows a TCP connection to 3389, X.224 Connection Request with mstshash cookie containing the username, followed by server disconnect. Repeated short-lived connections from the same source to RDP = brute force. Look for 4625 Event IDs in corresponding log correlation.")

                    # Phase 3: Exploitation — EternalBlue (500s)
                    print("  [*] Phase 3: Exploitation (EternalBlue)")
                    raw = []; gen_eternalblue(raw, ext_host, targets[1], abs_t(500), gw_ext)
                    tag(raw,"exploitation","eternalblue",
                        note=f"EternalBlue (MS17-010) SMB exploit attempt against {targets[1]} — SMB1 negotiate followed by malformed TRANS2 SESSION_SETUP with oversized parameter buffer",
                        ws_filter=f"smb and ip.src=={ext_ip} and ip.dst=={targets[1]}",
                        analyst_note="Key indicator: SMBv1 negotiation (\xffSMB magic) followed immediately by TRANS2 command with an anomalously large parameter count. The TRANS2 SESSION_SETUP payload contains 0x200 bytes of 'A' padding — a pool overflow trigger. Server RSTs the connection (crash or no response). Suricata SID 2024217, ET EXPLOIT MS17-010.")

                    # Phase 4: Credential Access — Kerberoasting + Mimikatz (600–650s)
                    print("  [*] Phase 4: Credential Access")
                    raw = []; gen_kerberoast(raw, pivot, abs_t(600), topo, get_vlan(pivot))
                    tag(raw,"credential_access","kerberoast",
                        note=f"Kerberoasting: rapid TGS-REQ for 6 service account SPNs from pivot {pivot.ip} — RC4-HMAC (etype 23) responses indicate crackable tickets",
                        ws_filter=f"kerberos and ip.src=={pivot.ip} and kerberos.msg_type==12",
                        analyst_note="Look for multiple TGS-REQ messages from one host to the DC in rapid succession, each for a different SPN. The TGS-REP with etype 23 (RC4-HMAC, 0x17) instead of etype 18 (AES256) indicates the ticket is susceptible to offline cracking with hashcat/john. Normal users request 1-2 TGS tickets on logon, not 6 in under 3 seconds.")
                    raw = []; gen_mimikatz(raw, pivot, topo["dc_ip"], abs_t(650), get_gw_mac(pivot), get_vlan(pivot))
                    tag(raw,"credential_access","mimikatz",
                        note=f"LSASS credential dump via SMB named pipe \\PIPE\\lsarpc from {pivot.ip} to DC {topo['dc_ip']}",
                        ws_filter=f"smb2 and ip.src=={pivot.ip} and ip.dst=={topo['dc_ip']}",
                        analyst_note="SMB2 IOCTL to \\PIPE\\lsarpc followed by a large READ response (1400+ bytes) is a network-visible artifact of Mimikatz sekurlsa::logonpasswords or similar tools accessing LSASS via the MS-LSAD/MS-SAMR named pipe interface. The CtlCode 0x0011C017 (FSCTL_PIPE_TRANSCEIVE) on the lsarpc pipe is the specific indicator.")

                    # Phase 5: Lateral Movement — Pass-the-Hash (700–830s)
                    print("  [*] Phase 5: Lateral Movement (Pass-the-Hash)")
                    for i,tgt in enumerate(targets[2:6]):
                        raw = []; gen_pth(raw, pivot, tgt, abs_t(700+i*30), get_gw_mac(pivot), get_vlan(pivot))
                        tag(raw,"lateral_movement","pth",
                            note=f"Pass-the-Hash lateral movement from {pivot.ip} to {tgt} via SMB2 NTLMSSP authentication with NT hash (null LM response)",
                            ws_filter=f"smb2 and ntlmssp and ip.src=={pivot.ip} and ip.dst=={tgt}",
                            analyst_note="The SMB2 Session Setup contains an NTLMSSP AUTHENTICATE message (Type 3) where the LmChallengeResponse is 24 null bytes — the definitive PTH indicator. A real password produces a non-null LM response. Check for SMB connections from workstations to other workstations (lateral, not server-access), particularly to admin shares (ADMIN$, C$).")

                    # Phase 6: Execution — PsExec (900s)
                    print("  [*] Phase 6: Execution (PsExec-style)")
                    raw = []; gen_psexec(raw, pivot, topo["dc_ip"], abs_t(900), get_gw_mac(pivot), get_vlan(pivot))
                    tag(raw,"execution","psexec",
                        note=f"PsExec-style remote execution from {pivot.ip} to DC {topo['dc_ip']}: ADMIN$ binary drop (SMB2 WRITE) + DCE/RPC svcctl BIND for service creation",
                        ws_filter=f"(smb2 or dcerpc) and ip.src=={pivot.ip} and ip.dst=={topo['dc_ip']}",
                        analyst_note="Sequence: (1) SMB2 TreeConnect to ADMIN$, (2) SMB2 CREATE + WRITE of a PE binary (first 2 bytes 0x4D5A/MZ header detectable in raw payload), (3) DCE/RPC BIND to svcctl interface UUID 367ABB81-9844-35F1-AD32-98F038001003, (4) CreateService + StartService RPC calls. The combination of ADMIN$ write + svcctl bind from a workstation IP is a high-confidence PsExec indicator.")

                    # Phase 7: C2 — HTTP beacon (600s onward)
                    print("  [*] Phase 7: C2 Beaconing (HTTP)")
                    raw = []; gen_http_c2(raw, pivot, c2_ip, abs_t(600), get_gw_mac(pivot), get_vlan(pivot), count=15)
                    tag(raw,"command_and_control","http_c2",
                        note=f"HTTP C2 beacon from {pivot.ip} to {c2_ip} — 15 periodic GET requests at ~60s intervals with encoded cookie (Cobalt Strike malleable profile pattern)",
                        ws_filter=f"http and ip.src=={pivot.ip} and ip.dst=={c2_ip}",
                        analyst_note="Beaconing pattern: regular GET requests at ~60 second intervals with ±15% jitter to the same external IP. User-Agent mimics legitimate browser but the URI pattern (/jquery-3.3.1.min.js, /pixel.gif, /push) is a Cobalt Strike default. The __utma cookie carries base64-encoded beacon data. Key detection: periodic outbound HTTP to a raw IP (no hostname), consistent byte counts, low-entropy URI cycling.")

                    # Phase 8: C2 — DNS tunneling (800s)
                    print("  [*] Phase 8: DNS Tunneling")
                    raw = []; gen_dns_tunnel(raw, pivot, abs_t(800), topo, get_vlan(pivot))
                    tag(raw,"command_and_control","dns_tunnel",
                        note=f"DNS tunneling C2 from {pivot.ip} — base32-encoded data in subdomain labels querying TXT records for suspicious external domain",
                        ws_filter=f"dns and ip.src=={pivot.ip} and dns.qry.type==16",
                        analyst_note="Indicators: (1) DNS TXT queries (qtype 16) — normal hosts almost never query TXT records. (2) Extremely long subdomain labels (50+ chars of base32 noise before the domain). (3) TTL=0 on TXT responses — data is ephemeral command payload, not cached. (4) High query rate to the same suspicious domain. Tools: dnscat2, iodine. Detection: dns_query_length > 100 OR dns.qry.type==TXT from workstation.")

                    # Phase 9: Exfiltration (1200s)
                    print("  [*] Phase 9: Data Exfiltration (HTTPS)")
                    raw = []; gen_exfil_https(raw, pivot, c2_ip, abs_t(1200), get_gw_mac(pivot), get_vlan(pivot))
                    tag(raw,"exfiltration","exfil_https",
                        note=f"HTTPS data exfiltration from {pivot.ip} to C2 {c2_ip} — 5 large TLS sessions, ~14KB each, sustained outbound encrypted transfer",
                        ws_filter=f"ssl and ip.src=={pivot.ip} and ip.dst=={c2_ip} and tcp.port==443",
                        analyst_note="Exfiltration over HTTPS to a raw IP address (no DNS resolution, no SNI in ClientHello matching a known host) with large sustained outbound payload. Key indicators: (1) tcp.len > 1400 sustained across multiple frames, (2) asymmetric traffic (large outbound, small ACK-only inbound), (3) TLS to raw IP with no SNI or suspicious SNI. Compare data volume against baseline for this host. Normal workstation HTTPS sessions are mostly inbound (downloads, page loads).")

                    mal_count = sum(1 for lp in labeled if lp.label == "malicious")

        mal_count = sum(1 for lp in labeled if lp.label == "malicious")
        print(f"  → {mal_count:,} malicious packets across 9 phases")

    return labeled, topo, attack_ctx

def inject_fragmentation(labeled: list, rate: float = 0.0001) -> list:
    """Inject IP fragmentation for a tiny fraction of large UDP packets.

    Real networks: ~0.01% of large UDP datagrams (DNS over TCP fallback,
    NTP amplification fragments, legacy SNMP) get fragmented.
    We fragment large UDP packets into two fragments.
    """
    if rate <= 0:
        return labeled

    candidates = [
        (i, lp) for i, lp in enumerate(labeled)
        if (lp.label == "benign"
            and lp.pkt.haslayer("UDP")
            and lp.pkt.haslayer("IP")
            and lp.pkt.haslayer("Raw")
            and len(bytes(lp.pkt["Raw"].load)) > 400)
    ]

    n_frag = max(1, int(len(candidates) * rate))
    chosen = random.sample(candidates, min(n_frag, len(candidates)))

    injected = []
    for idx, lp in chosen:
        p   = lp.pkt
        raw = bytes(p["Raw"].load)
        frag_id = random.randint(1, 65535)
        half    = len(raw) // 2
        # Fragment 1: MF=1, offset=0
        f1 = (Ether(src=p[Ether].src, dst=p[Ether].dst) /
              IP(src=p["IP"].src, dst=p["IP"].dst, ttl=p["IP"].ttl,
                 id=frag_id, flags="MF", frag=0) /
              Raw(load=raw[:half]))
        f1.time = float(p.time)
        # Fragment 2: MF=0, offset=half//8 (fragment offset in 8-byte units)
        f2 = (Ether(src=p[Ether].src, dst=p[Ether].dst) /
              IP(src=p["IP"].src, dst=p["IP"].dst, ttl=p["IP"].ttl,
                 id=frag_id, flags=0, frag=half // 8) /
              Raw(load=raw[half:]))
        f2.time = float(p.time) + 0.0001
        injected.append(LabeledPacket(f1, label="benign"))
        injected.append(LabeledPacket(f2, label="benign"))

    result = labeled + injected
    result.sort(key=lambda lp: float(lp.pkt.time))
    if injected:
        print(f"[+] Injected {len(injected)//2} fragmented packets")
    return result


# ── TCP retransmission injector ───────────────────────────────────────────────

def inject_retransmissions(labeled: list, rate: float = 0.002) -> list:
    """Inject realistic TCP retransmissions into the packet stream.

    Rate: fraction of TCP data segments to retransmit (default 0.2%).
    Each retransmit is preceded by 2–3 duplicate ACKs (fast retransmit trigger),
    then the retransmitted segment appears ~20-200ms later.

    Only operates on benign PSH segments to avoid corrupting attack sequences.
    """
    if rate <= 0:
        return labeled

    # Index TCP data segments (benign only, PSH flag, has payload)
    candidates = []
    for i, lp in enumerate(labeled):
        p = lp.pkt
        if (lp.label == "benign" and p.haslayer("TCP") and p.haslayer("IP")
                and p["TCP"].flags & 0x08     # PSH
                and p.haslayer("Raw")):
            candidates.append(i)

    n_retrans = max(1, int(len(candidates) * rate))
    chosen    = random.sample(candidates, min(n_retrans, len(candidates)))

    # Windows the receivers advertised, so a duplicate ACK repeats the receiver's window
    import bisect
    win_by_dir = defaultdict(list)
    if chosen:
        for lp in labeled:
            q = lp.pkt
            if q.haslayer("TCP") and q.haslayer("IP") and not q["TCP"].flags & 0x02:
                win_by_dir[(q["IP"].src, q["IP"].dst, q["TCP"].sport, q["TCP"].dport)].append(
                    (float(q.time), int(q["TCP"].window)))
        for v in win_by_dir.values():
            v.sort()

    def _recv_window(src, dst, sport, dport, t):
        v = win_by_dir.get((src, dst, sport, dport))
        if not v:
            return 8192
        i = bisect.bisect_right(v, (t, 1 << 20)) - 1
        return v[max(i, 0)][1]

    injected = []
    for idx in chosen:
        orig = labeled[idx]
        p    = orig.pkt
        t    = float(p.time)

        # Duplicate ACKs (2-3) from the receiver side
        n_dups = random.randint(2, 3)
        dst    = p["IP"].dst;  src    = p["IP"].src
        dport  = p["TCP"].dport; sport = p["TCP"].sport
        ack_n  = p["TCP"].seq   # receiver ACKs the seq it already has

        # Approximate receiver MAC as destination of original
        dst_mac_approx = p[Ether].dst if p.haslayer(Ether) else "ff:ff:ff:ff:ff:ff"
        src_mac_approx = p[Ether].src if p.haslayer(Ether) else "ff:ff:ff:ff:ff:ff"

        for k in range(n_dups):
            # The receiver's own sequence number is what the segment acknowledged
            l2 = Ether(src=dst_mac_approx, dst=src_mac_approx)
            if p.haslayer(Dot1Q):
                l2 = l2 / Dot1Q(vlan=p[Dot1Q].vlan)
            dup_ack = (l2 /
                       IP(src=dst, dst=src, ttl=random.randint(55,128),
                          id=_next_ip_id(dst, 64)) /
                       TCP(sport=dport, dport=sport, flags="A",
                           seq=p["TCP"].ack, window=_recv_window(dst, src, dport, sport, t),
                           ack=ack_n))
            dup_ack.time = t + (k + 1) * random.uniform(0.001, 0.005)
            injected.append((idx, LabeledPacket(dup_ack, label="benign")))

        # Retransmitted segment (copy original, ~20-200ms later)
        retrans_pkt = p.copy()
        retrans_pkt.time = t + random.uniform(0.020, 0.200)
        # Rebuild IP id for retransmit
        retrans_pkt["IP"].id = _next_ip_id(src, p["IP"].ttl)
        injected.append((idx, LabeledPacket(retrans_pkt, label="benign")))

    # Merge injected packets into labeled list
    extra = [lp for _, lp in injected]
    result = labeled + extra
    result.sort(key=lambda lp: float(lp.pkt.time))
    return result


# ════════════════════════════════════════════════════════════════════════════
# ENHANCEMENT 1: TCP DELAYED ACK
# Real TCP stacks coalesce ACKs: the receiver waits up to 200ms before
# sending a pure ACK, or ACKs immediately if a second segment arrives first.
# We implement this as a post-processing pass over all labeled packets that
# finds eligible pure-ACK candidates (flags=A, no payload) and delays
# ~40% of them by 40–200ms, merging adjacent delayed ACKs into one.
# ════════════════════════════════════════════════════════════════════════════

def inject_delayed_acks(labeled: list, delay_fraction: float = 0.40) -> list:
    """Inject TCP delayed-ACK timing into the packet stream.

    Delayed ACK (RFC 1122 §4.2.3.2): a TCP receiver SHOULD send an ACK for
    at least every second full-sized segment, and MUST NOT delay an ACK for
    more than 500ms.  In practice Linux uses 40ms, Windows uses 200ms.

    Strategy:
      1. Walk the sorted packet list and identify pure ACK packets
         (flags == A, no Raw payload) that are responses to data segments.
      2. Delay delay_fraction of them by a random 40–200ms.
      3. When two consecutive delayed ACKs from the same flow are within
         200ms of each other, merge them into one (the second absorbs both).

    Returns a new sorted list.
    """
    if delay_fraction <= 0:
        return labeled

    # Index pure ACKs (benign only, flags=0x10 exactly, no payload)
    from collections import defaultdict
    ack_candidates = []
    for i, lp in enumerate(labeled):
        p = lp.pkt
        if (lp.label == "benign"
                and p.haslayer("TCP")
                and p.haslayer("IP")
                and p["TCP"].flags == 0x10          # ACK only
                and not p.haslayer("Raw")):
            ack_candidates.append(i)

    if not ack_candidates:
        return labeled

    n_delay = int(len(ack_candidates) * delay_fraction)
    chosen  = set(random.sample(ack_candidates, min(n_delay, len(ack_candidates))))

    # A delayed ACK never passes the sender's next segment on the same flow (a real stack
    # would piggyback the ACK on that segment instead), so find each ACK's next sibling.
    next_same_dir = {}
    if chosen:
        by_dir = defaultdict(list)
        for i, lp in enumerate(labeled):
            p = lp.pkt
            if p.haslayer("TCP") and p.haslayer("IP"):
                by_dir[(p["IP"].src, p["IP"].dst, p["TCP"].sport, p["TCP"].dport)].append(
                    (float(p.time), i))
        for entries in by_dir.values():
            entries.sort()
            for (t0, i0), (t1, _i1) in zip(entries, entries[1:]):
                if i0 in chosen:
                    next_same_dir[i0] = t1

    # Apply delays
    for i in chosen:
        lp  = labeled[i]
        delay = random.uniform(0.040, 0.200)   # 40–200ms
        limit = next_same_dir.get(i)
        if limit is not None:
            delay = min(delay, max(0.0, (limit - float(lp.pkt.time)) * 0.9))
        lp.pkt.time = float(lp.pkt.time) + delay

    # Merge pass: find pairs of delayed ACKs on the same flow within 200ms
    # Group by flow key, sort by new timestamp, drop one of close pairs
    flow_acks = defaultdict(list)   # flow_key -> [(new_time, idx)]
    for i in chosen:
        p = labeled[i].pkt
        key = (p["IP"].src, p["IP"].dst, p["TCP"].sport, p["TCP"].dport)
        flow_acks[key].append((float(p.time), i))

    drop_set = set()
    for key, entries in flow_acks.items():
        entries.sort()
        for j in range(len(entries) - 1):
            t1, i1 = entries[j]
            t2, i2 = entries[j + 1]
            if t2 - t1 < 0.200:   # within 200ms → merge (drop earlier)
                drop_set.add(i1)
                # Update ACK number on kept packet to the higher one
                p_keep = labeled[i2].pkt
                p_drop = labeled[i1].pkt
                if p_keep["TCP"].ack < p_drop["TCP"].ack:
                    p_keep["TCP"].ack = p_drop["TCP"].ack

    result = [lp for i, lp in enumerate(labeled) if i not in drop_set]
    result.sort(key=lambda lp: float(lp.pkt.time))

    merged = len(drop_set)
    delayed = n_delay - merged
    if delayed > 0:
        print(f"[+] Delayed ACK: {delayed:,} ACKs delayed 40–200ms, {merged:,} merged")
    return result


# ── Writer ────────────────────────────────────────────────────────────────────

def _pcapng_pad32(n: int) -> int:
    """Round n up to the next 4-byte boundary."""
    return (n + 3) & ~3


def _write_pcapng_fast(packets_meta: list, output: str) -> None:
    """Write a PCAPNG file using struct.pack, bypassing PcapNgWriter.

    Each entry in packets_meta is (raw_bytes, ts_float, comment_str_or_None).

    Writing directly means scapy's bytes() is called exactly once per packet
    (during pre-serialisation) rather than again inside PcapNgWriter.write().
    The file write itself is a single buffered os.write — disk I/O is negligible.
    """
    BYTE_ORDER_MAGIC = 0x1A2B3C4D
    LINKTYPE_ETHERNET = 1
    TS_RES = 1_000_000  # microseconds

    buf = io.BytesIO()

    # Section Header Block (type 0x0A0D0D0A)
    shb_body = struct.pack('<IHH', BYTE_ORDER_MAGIC, 1, 0)
    shb_body += struct.pack('<q', -1)
    shb_len = 12 + len(shb_body)
    buf.write(struct.pack('<I', 0x0A0D0D0A))
    buf.write(struct.pack('<I', shb_len))
    buf.write(shb_body)
    buf.write(struct.pack('<I', shb_len))

    # Interface Description Block (type 0x00000001)
    idb_body = struct.pack('<HHI', LINKTYPE_ETHERNET, 0, 262144)
    idb_len = 12 + len(idb_body)
    buf.write(struct.pack('<I', 0x00000001))
    buf.write(struct.pack('<I', idb_len))
    buf.write(idb_body)
    buf.write(struct.pack('<I', idb_len))

    # Enhanced Packet Blocks (type 0x00000006)
    for raw, ts_float, comment in packets_meta:
        ts_us   = int(ts_float * TS_RES)
        ts_hi   = (ts_us >> 32) & 0xFFFFFFFF
        ts_lo   = ts_us & 0xFFFFFFFF
        cap_len = len(raw)
        padding = _pcapng_pad32(cap_len) - cap_len

        # EPB_COMMENT option (code 1) when comment is present
        opts = b''
        if comment:
            enc     = comment.encode('utf-8')
            opt_pad = _pcapng_pad32(len(enc)) - len(enc)
            opts    = (struct.pack('<HH', 1, len(enc)) + enc +
                       b'\x00' * opt_pad +
                       struct.pack('<HH', 0, 0))   # opt_endofopt

        epb_body = struct.pack('<IIIII', 0, ts_hi, ts_lo, cap_len, cap_len)
        epb_body += raw + b'\x00' * padding + opts
        epb_len   = 12 + len(epb_body)
        buf.write(struct.pack('<I', 0x00000006))
        buf.write(struct.pack('<I', epb_len))
        buf.write(epb_body)
        buf.write(struct.pack('<I', epb_len))

    with open(output, 'wb') as f:
        f.write(buf.getvalue())


def write_pcapng(labeled: List[LabeledPacket], output: str, topo: dict,
                 ctx: 'AttackContext' = None, retrans_rate: float = 0.002) -> None:
    """Write PCAPNG with EPB comments encoding label/phase/ttp metadata.

    retrans_rate: fraction of TCP data segments to inject as retransmissions (default 0.2%).
                  Set to 0.0 to disable.
    """
    # Inject delayed ACKs, IP fragmentation, TCP retransmissions
    labeled = inject_delayed_acks(labeled, delay_fraction=0.40)
    labeled = inject_fragmentation(labeled, rate=0.0001)
    if retrans_rate > 0:
        before = len(labeled)
        labeled = inject_retransmissions(labeled, rate=retrans_rate)
        added = len(labeled) - before
        if added:
            print(f"[+] Injected {added:,} retransmit events ({retrans_rate*100:.1f}% rate)")

    print(f"\n[+] Sorting {len(labeled):,} packets by timestamp...")
    labeled.sort(key=lambda lp: float(lp.pkt.time))

    # Build (raw_bytes, timestamp, comment) tuples — serialise each packet once.
    # Generators that pre-build raw bytes set lp.raw_bytes; for those we skip
    # the scapy bytes() call entirely, which is the dominant CPU cost (~0.4ms/pkt).
    print(f"[+] Writing {output} ...")
    packets_meta = []
    for lp in labeled:
        comment = None
        if lp.label == "malicious":
            comment = f"label={lp.label}|phase={lp.phase}|ttp={lp.ttp}"
            if getattr(lp, "evasion", ""):
                comment += f"|evasion={lp.evasion}"
        # Use pre-cached bytes if available: lp.raw_bytes (set explicitly)
        # or pkt._cached_raw (set by fast-path generators like _tcp_fin, gen_http)
        raw = lp.raw_bytes or getattr(lp.pkt, '_cached_raw', None) or bytes(lp.pkt)
        packets_meta.append((raw, float(lp.pkt.time), comment))
    _write_pcapng_fast(packets_meta, output)

    # Write companion JSON manifest
    manifest_path = output.replace(".pcapng",".json").replace(".pcap",".json")
    phases_summary: Dict[str,int] = defaultdict(int)
    ttp_summary:    Dict[str,int] = defaultdict(int)
    label_summary:  Dict[str,int] = defaultdict(int)
    for lp in labeled:
        label_summary[lp.label] += 1
        if lp.phase: phases_summary[lp.phase] += 1
        if lp.ttp:   ttp_summary[lp.ttp] += 1

    manifest = {
        "generated":    datetime.now(timezone.utc).isoformat(),
        "total_packets": len(labeled),
        "topology": {
            "dc_ip":       topo["dc_ip"],
            "proxy_ip":    topo["proxy_ip"],
            "file_server": topo["file_svr_ip"],
            "jump_server": topo["jump_svr_ip"],
        },
        "label_counts":  dict(label_summary),
        "phase_counts":  dict(phases_summary),
        "ttp_counts":    dict(ttp_summary),
        "mitre_mapping": MITRE_TAGS,
        "pcapng_comment_schema": "label=<benign|malicious>|phase=<phase>|ttp=<MITRE_ID>[|evasion=<form>[+<form>]]",
        "evasion":      list(_ev.ACTIVE),
        "note": "Malicious packets carry EPB comment metadata. Filter in tshark: tshark -r file.pcapng -T fields -e frame.comment"
    }
    if ctx is not None and ctx.events:
        manifest["attack_summary"] = {
            "attacker_ip":  ctx.attacker_ip,
            "pivot_ip":     ctx.pivot_ip,
            "pivot_user":   ctx.pivot_user,
            "c2_ip":        ctx.c2_ip,
            "targets":      ctx.targets[:8],
            "total_events": len(ctx.events),
            "events": [
                {
                    "phase": e.phase, "ttp": e.ttp,
                    "src_ip": e.src_ip, "dst_ip": e.dst_ip,
                    "pkt_count": e.pkt_count,
                    "description": e.description,
                    "wireshark_filter": e.wireshark_filter,
                    "behaviors": list(getattr(e, "behaviors", []) or []),
                    "observed": getattr(e, "observed", {}) or {},
                    "evasion": list(getattr(e, "evasion", []) or []),
                    "evasion_detail": getattr(e, "evasion_detail", {}) or {},
                }
                for e in ctx.events
            ]
        }

    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print(f"[+] Manifest written: {manifest_path}")


# ── Report generator ──────────────────────────────────────────────────────────

PHASE_DISPLAY = {
    "recon":               "Phase 1 — Reconnaissance",
    "initial_access":      "Phase 2 — Initial Access",
    "exploitation":        "Phase 3 — Exploitation",
    "credential_access":   "Phase 4 — Credential Access",
    "lateral_movement":    "Phase 5 — Lateral Movement",
    "execution":           "Phase 6 — Execution",
    "command_and_control": "Phase 7 — Command & Control",
    "exfiltration":        "Phase 9 — Exfiltration",
}

PHASE_ORDER = list(PHASE_DISPLAY.keys())

TTP_NAMES = {
    "T1046":     "Network Service Discovery",
    "T1018":     "Remote System Discovery",
    "T1110.001": "Brute Force: Password Guessing",
    "T1210":     "Exploitation of Remote Services",
    "T1558.003": "Steal/Forge Kerberos Tickets: Kerberoasting",
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1550.002": "Use Alternate Authentication Material: Pass the Hash",
    "T1569.002": "System Services: Service Execution (PsExec)",
    "T1071.001": "Application Layer Protocol: Web Protocols (HTTP C2)",
    "T1071.004": "Application Layer Protocol: DNS (DNS Tunnel)",
    "T1041":     "Exfiltration Over C2 Channel",
}


def generate_report(
    labeled:   "List[LabeledPacket]",
    topo:      dict,
    ctx:       "AttackContext",
    output:    str,
    pcap_file: str,
    args_ns,
) -> str:
    """Produce a PDF analytical report alongside the PCAP.
    Returns the path to the written PDF."""

    try:
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            HRFlowable, PageBreak, KeepTogether,
        )
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.colors import HexColor, black, white, Color
        from reportlab.lib.units import inch
        from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
    except ImportError:
        print("[!] reportlab not installed — skipping PDF report. pip install reportlab")
        return ""

    # ── Color palette ─────────────────────────────────────────────────────
    C_NAVY    = HexColor("#0d1b2a")
    C_BLUE    = HexColor("#1e3a5f")
    C_ACCENT  = HexColor("#2979ff")
    C_RED     = HexColor("#c62828")
    C_ORANGE  = HexColor("#e65100")
    C_AMBER   = HexColor("#f9a825")
    C_GREEN   = HexColor("#2e7d32")
    C_LGRAY   = HexColor("#f5f5f5")
    C_MGRAY   = HexColor("#e0e0e0")
    C_DGRAY   = HexColor("#424242")
    C_WHITE   = white

    phase_colors = {
        "recon":               C_AMBER,
        "initial_access":      C_ORANGE,
        "exploitation":        C_RED,
        "credential_access":   C_RED,
        "lateral_movement":    C_ORANGE,
        "execution":           C_ORANGE,
        "command_and_control": HexColor("#6a1b9a"),
        "exfiltration":        C_RED,
    }

    # ── Styles ─────────────────────────────────────────────────────────────
    base = getSampleStyleSheet()

    def S(name, **kw):
        s = ParagraphStyle(name, **kw)
        return s

    st_cover_title = S("CoverTitle", fontName="Helvetica-Bold", fontSize=28,
                       textColor=C_WHITE, spaceAfter=8, leading=34)
    st_cover_sub   = S("CoverSub",   fontName="Helvetica",      fontSize=14,
                       textColor=HexColor("#90caf9"), spaceAfter=6)
    st_cover_meta  = S("CoverMeta",  fontName="Helvetica",      fontSize=10,
                       textColor=HexColor("#bdbdbd"), spaceAfter=4)

    st_h1   = S("H1",   fontName="Helvetica-Bold", fontSize=16,
                textColor=C_NAVY, spaceBefore=18, spaceAfter=6, leading=20)
    st_h2   = S("H2",   fontName="Helvetica-Bold", fontSize=13,
                textColor=C_BLUE, spaceBefore=12, spaceAfter=4, leading=16)
    st_h3   = S("H3",   fontName="Helvetica-Bold", fontSize=11,
                textColor=C_DGRAY, spaceBefore=8, spaceAfter=3, leading=14)
    st_body = S("Body", fontName="Helvetica",      fontSize=10,
                textColor=C_DGRAY, spaceAfter=4, leading=14)
    st_mono = S("Mono", fontName="Courier",        fontSize=9,
                textColor=C_NAVY,  spaceAfter=3, leading=13,
                backColor=C_LGRAY, leftIndent=10, rightIndent=10,
                borderPad=4)
    st_mono_small = S("MonoSmall", fontName="Courier", fontSize=8,
                      textColor=C_DGRAY, leading=11)
    st_label = S("Label", fontName="Helvetica-Bold", fontSize=9,
                 textColor=C_DGRAY, spaceAfter=1)
    st_caption = S("Caption", fontName="Helvetica-Oblique", fontSize=9,
                   textColor=HexColor("#757575"), spaceAfter=6)
    st_warn = S("Warn", fontName="Helvetica-Bold", fontSize=10,
                textColor=C_RED, spaceAfter=3)
    st_toc = S("TOC", fontName="Helvetica", fontSize=10,
               textColor=C_BLUE, spaceAfter=3, leftIndent=10)

    # ── Helpers ────────────────────────────────────────────────────────────
    def HR(color=C_MGRAY, thickness=0.5):
        return HRFlowable(width="100%", thickness=thickness, color=color, spaceAfter=6)

    def mono_block(text, color=C_LGRAY):
        lines = text.strip().split("\n")
        rows  = [[Paragraph(line, st_mono_small)] for line in lines]
        t = Table(rows, colWidths=[6.5*inch])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0,0),(-1,-1), color),
            ("LEFTPADDING",  (0,0),(-1,-1), 8),
            ("RIGHTPADDING", (0,0),(-1,-1), 8),
            ("TOPPADDING",   (0,0),(-1,-1), 4),
            ("BOTTOMPADDING",(0,0),(-1,-1), 4),
            ("BOX",          (0,0),(-1,-1), 0.5, HexColor("#bdbdbd")),
        ]))
        return t

    def phase_badge(phase_key, text=None):
        bg = phase_colors.get(phase_key, C_BLUE)
        label = text or PHASE_DISPLAY.get(phase_key, phase_key.upper())
        t = Table([[Paragraph(f'<font color="white"><b>{label}</b></font>',
                              S("PB", fontName="Helvetica-Bold", fontSize=9,
                                textColor=C_WHITE, leading=11))]])
        t.setStyle(TableStyle([
            ("BACKGROUND",   (0,0),(0,0), bg),
            ("LEFTPADDING",  (0,0),(-1,-1), 8),
            ("RIGHTPADDING", (0,0),(-1,-1), 8),
            ("TOPPADDING",   (0,0),(-1,-1), 3),
            ("BOTTOMPADDING",(0,0),(-1,-1), 3),
            ("ROUNDEDCORNERS", [4]),
        ]))
        return t

    def kv_table(pairs, col1=2.0, col2=4.5):
        rows = []
        for k, v in pairs:
            rows.append([
                Paragraph(f"<b>{k}</b>", S("KV_K", fontName="Helvetica-Bold", fontSize=9, textColor=C_DGRAY, leading=12)),
                Paragraph(str(v),        S("KV_V", fontName="Courier",         fontSize=9, textColor=C_NAVY,  leading=12)),
            ])
        t = Table(rows, colWidths=[col1*inch, col2*inch])
        t.setStyle(TableStyle([
            ("VALIGN",       (0,0),(-1,-1), "TOP"),
            ("ROWBACKGROUNDS",(0,0),(-1,-1), [C_WHITE, C_LGRAY]),
            ("LEFTPADDING",  (0,0),(-1,-1), 6),
            ("RIGHTPADDING", (0,0),(-1,-1), 6),
            ("TOPPADDING",   (0,0),(-1,-1), 4),
            ("BOTTOMPADDING",(0,0),(-1,-1), 4),
            ("BOX",          (0,0),(-1,-1), 0.5, C_MGRAY),
            ("INNERGRID",    (0,0),(-1,-1), 0.5, C_MGRAY),
        ]))
        return t

    # ── Statistics from labeled packets ───────────────────────────────────
    total     = len(labeled)
    benign_n  = sum(1 for lp in labeled if lp.label == "benign")
    mal_n     = sum(1 for lp in labeled if lp.label == "malicious")
    phase_counts: Dict[str,int] = defaultdict(int)
    ttp_counts:   Dict[str,int] = defaultdict(int)
    proto_counts: Dict[str,int] = defaultdict(int)

    for lp in labeled:
        if lp.phase: phase_counts[lp.phase] += 1
        if lp.ttp:   ttp_counts[lp.ttp]     += 1
        if lp.pkt.haslayer("TCP"):
            p = lp.pkt
            dp = min(p["TCP"].dport, p["TCP"].sport)
            proto_counts[f"TCP/{dp}"] += 1
        elif lp.pkt.haslayer("UDP"):
            p = lp.pkt
            dp = min(p["UDP"].dport, p["UDP"].sport)
            proto_counts[f"UDP/{dp}"] += 1
        elif lp.pkt.haslayer("ICMP"):
            proto_counts["ICMP"] += 1
        elif lp.pkt.haslayer("ARP"):
            proto_counts["ARP"] += 1

    proto_label = {
        "TCP/80":"HTTP","TCP/443":"HTTPS","TCP/445":"SMB","TCP/22":"SSH",
        "TCP/389":"LDAP","TCP/3389":"RDP","TCP/5985":"WinRM",
        "UDP/53":"DNS","UDP/67":"DHCP","UDP/88":"Kerberos",
        "UDP/123":"NTP","UDP/137":"NetBIOS","UDP/138":"NetBIOS-DGM",
        "UDP/161":"SNMP","UDP/514":"Syslog","UDP/5355":"LLMNR",
    }

    # Time range
    times = sorted(float(lp.pkt.time) for lp in labeled)
    t_start = datetime.fromtimestamp(times[0], timezone.utc) if times else datetime.now(timezone.utc)
    t_end   = datetime.fromtimestamp(times[-1], timezone.utc) if times else datetime.now(timezone.utc)
    duration_str = f"{(times[-1]-times[0])/3600:.2f} hours" if len(times) > 1 else "N/A"

    # ── Build story ────────────────────────────────────────────────────────
    story = []

    # ── COVER PAGE ─────────────────────────────────────────────────────────
    story.append(Spacer(1, 1.2*inch))
    story.append(Paragraph("ENTERPRISE NETWORK TRAFFIC", st_cover_title))
    story.append(Paragraph("ANALYTICAL REPORT", st_cover_title))
    story.append(Spacer(1, 0.3*inch))
    story.append(HR(HexColor("#2979ff"), 2))
    story.append(Spacer(1, 0.2*inch))
    story.append(Paragraph(f"PCAP File: {os.path.basename(pcap_file)}", st_cover_sub))
    story.append(Paragraph(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}", st_cover_meta))
    story.append(Paragraph(f"Simulation Mode: {args_ns.mode.upper()}", st_cover_meta))
    story.append(Paragraph(f"Seed: {args_ns.seed}  |  Users: {args_ns.users}  |  Subnets: {args_ns.subnets}", st_cover_meta))
    if ctx and ctx.threat_actor:
        story.append(Paragraph(f"Threat Actor: {ctx.threat_actor}", st_cover_meta))
    story.append(Spacer(1, 0.4*inch))

    # Traffic summary boxes on cover
    summary_rows = [[
        Paragraph(f"<b>{total:,}</b><br/>Total Packets", S("SB", fontName="Helvetica-Bold", fontSize=14, textColor=C_NAVY, leading=18, alignment=TA_CENTER)),
        Paragraph(f"<b>{benign_n:,}</b><br/>Benign", S("SB", fontName="Helvetica-Bold", fontSize=14, textColor=C_GREEN, leading=18, alignment=TA_CENTER)),
        Paragraph(f"<b>{mal_n:,}</b><br/>Malicious", S("SB", fontName="Helvetica-Bold", fontSize=14, textColor=C_RED, leading=18, alignment=TA_CENTER)),
        Paragraph(f"<b>{len(phase_counts)}</b><br/>Attack Phases", S("SB", fontName="Helvetica-Bold", fontSize=14, textColor=C_ORANGE, leading=18, alignment=TA_CENTER)),
    ]]
    cov_t = Table(summary_rows, colWidths=[1.625*inch]*4)
    cov_t.setStyle(TableStyle([
        ("BOX",          (0,0),(-1,-1), 1, C_MGRAY),
        ("INNERGRID",    (0,0),(-1,-1), 0.5, C_MGRAY),
        ("VALIGN",       (0,0),(-1,-1), "MIDDLE"),
        ("TOPPADDING",   (0,0),(-1,-1), 12),
        ("BOTTOMPADDING",(0,0),(-1,-1), 12),
        ("ROWBACKGROUNDS",(0,0),(-1,-1), [C_LGRAY]),
    ]))
    story.append(cov_t)
    story.append(PageBreak())

    # ── TABLE OF CONTENTS ──────────────────────────────────────────────────
    story.append(Paragraph("Table of Contents", st_h1))
    story.append(HR())
    toc_entries = [
        ("1", "Simulation Overview"),
        ("2", "Network Topology"),
        ("3", "Traffic Profile Analysis"),
        ("4", "Benign Activity Summary"),
    ]
    if mal_n > 0:
        toc_entries += [
            ("5", "Attack Chain Overview"),
            ("6", "Attack Phase Analysis"),
            ("7", "Indicators of Compromise (IOC) Summary"),
            ("8", "Detection & Hunt Guidance"),
            ("9", "PCAP Analysis Walkthrough"),
        ]
    for num, title in toc_entries:
        story.append(Paragraph(f"{num}.  {title}", st_toc))
    story.append(PageBreak())

    # ── SECTION 1: SIMULATION OVERVIEW ─────────────────────────────────────
    story.append(Paragraph("1. Simulation Overview", st_h1))
    story.append(HR())
    story.append(Paragraph(
        "This report documents a synthetic enterprise network traffic capture generated by the "
        "Mirage — enterprise network traffic simulation. The capture is designed for blue team analyst "
        "training, tabletop exercise (TTX) support, SIEM/IDS rule validation, and SOC onboarding. "
        "All IP addresses, hostnames, credentials, and network activity are entirely synthetic.",
        st_body))
    story.append(Spacer(1, 0.1*inch))
    story.append(kv_table([
        ("PCAP file",         os.path.basename(pcap_file)),
        ("Format",            "PCAPNG (with EPB frame comments for labeled packets)"),
        ("Simulation mode",   args_ns.mode.upper()),
        ("Random seed",       str(args_ns.seed)),
        ("Capture start",     t_start.strftime("%Y-%m-%d %H:%M:%S UTC")),
        ("Capture end",       t_end.strftime("%Y-%m-%d %H:%M:%S UTC")),
        ("Duration",          duration_str),
        ("Total packets",     f"{total:,}"),
        ("Benign packets",    f"{benign_n:,}  ({benign_n/total*100:.1f}%)" if total else str(benign_n)),
        ("Malicious packets", f"{mal_n:,}  ({mal_n/total*100:.1f}%)" if mal_n and total else str(mal_n)),
        ("Simulated users",   str(args_ns.users)),
        ("Subnet count",      str(args_ns.subnets)),
        ("VLAN tagging",      "Enabled (802.1Q)" if args_ns.vlan else "Disabled"),
        ("Domain",            DOMAIN),
        ("Threat actor",       ctx.threat_actor if ctx and ctx.threat_actor else "Generic (no profile)"),
    ]))
    story.append(Spacer(1, 0.15*inch))
    story.append(Paragraph(
        "<b>Reproducibility:</b> This exact capture can be regenerated with:",
        st_body))
    _ta_flag = f" --threat-actor {ctx.threat_actor}" if ctx and ctx.threat_actor else ""
    cmd = (f"mirage --mode {args_ns.mode} "
           f"--users {args_ns.users} --servers {args_ns.servers} "
           f"--duration {args_ns.duration} --subnets {args_ns.subnets} "
           f"--seed {args_ns.seed}{_ta_flag} --output {os.path.basename(pcap_file)}")
    if args_ns.vlan:
        cmd += " --vlan"
    story.append(mono_block(cmd))

    # ── SECTION 2: NETWORK TOPOLOGY ────────────────────────────────────────
    story.append(Paragraph("2. Network Topology", st_h1))
    story.append(HR())
    story.append(Paragraph(
        "The simulated environment models a multi-subnet enterprise network with a Windows Active "
        "Directory domain, centralized DNS/DHCP/NTP infrastructure, and role-differentiated "
        "workstations distributed across subnets.",
        st_body))
    story.append(Spacer(1, 0.1*inch))

    subnet_map = {1:"10.0.0.0/24 (management)",2:"10.0.1.0/24 (servers)",
                  3:"10.0.8.0/22 (workstations)",4:"10.0.254.0/24 (DMZ)",
                  5:"10.1.0.0/22 (branch-1)",6:"10.2.0.0/22 (branch-2)"}
    infra_rows = [
        ("Domain Controller (DC1)",     topo.get("dc_ip","")),
        ("Domain Controller (DC2)",     topo.get("dc2_ip","")),
        ("DHCP / DNS / NTP",            topo.get("dc_ip","")),
        ("Proxy / Web gateway",         topo.get("proxy_ip","")),
        ("File server",                 topo.get("file_svr_ip","")),
        ("Jump server (SSH)",           topo.get("jump_svr_ip","")),
        ("Syslog collector",            topo.get("syslog_ip","")),
        ("SNMP manager",                topo.get("snmp_ip","")),
    ]
    story.append(Paragraph("Infrastructure Hosts", st_h2))
    story.append(kv_table(infra_rows))
    story.append(Spacer(1, 0.1*inch))

    story.append(Paragraph("Subnet Layout", st_h2))
    subnet_table_data = [
        [Paragraph("<b>Subnet</b>", st_label), Paragraph("<b>CIDR</b>", st_label),
         Paragraph("<b>VLAN</b>", st_label), Paragraph("<b>Description</b>", st_label)]
    ]
    subnet_rows_def = [
        ("Management", "10.0.0.0/24",   "10", "DC, DHCP, Syslog, SNMP, Proxy"),
        ("Servers",    "10.0.1.0/24",   "20", "File server, jump host, app servers"),
        ("Workstations","10.0.8.0/22",  "30", "User endpoints (all roles)"),
        ("DMZ",        "10.0.254.0/24", "40", "Internet-facing services"),
        ("Branch-1",   "10.1.0.0/22",   "50", "Remote branch workstations"),
        ("Branch-2",   "10.2.0.0/22",   "60", "Remote branch workstations"),
    ][:args_ns.subnets]
    for name, cidr, vlan, desc in subnet_rows_def:
        subnet_table_data.append([
            Paragraph(name, st_body), Paragraph(cidr, st_mono_small),
            Paragraph(vlan if args_ns.vlan else "—", st_body),
            Paragraph(desc, st_body)
        ])
    snt = Table(subnet_table_data, colWidths=[1.2*inch, 1.4*inch, 0.7*inch, 3.2*inch])
    snt.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,0), C_NAVY),
        ("TEXTCOLOR",    (0,0),(-1,0), C_WHITE),
        ("FONTNAME",     (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTSIZE",     (0,0),(-1,0), 9),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[C_WHITE,C_LGRAY]),
        ("BOX",          (0,0),(-1,-1), 0.5, C_MGRAY),
        ("INNERGRID",    (0,0),(-1,-1), 0.5, C_MGRAY),
        ("VALIGN",       (0,0),(-1,-1), "TOP"),
        ("TOPPADDING",   (0,0),(-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1), 5),
        ("LEFTPADDING",  (0,0),(-1,-1), 6),
    ]))
    story.append(snt)

    # ── SECTION 3: TRAFFIC PROFILE ─────────────────────────────────────────
    story.append(Paragraph("3. Traffic Profile Analysis", st_h1))
    story.append(HR())

    # Protocol breakdown table
    story.append(Paragraph("Protocol Distribution (top 18)", st_h2))
    proto_header = [[
        Paragraph("<b>Protocol</b>", st_label),
        Paragraph("<b>Port/Type</b>", st_label),
        Paragraph("<b>Packets</b>", st_label),
        Paragraph("<b>% of Total</b>", st_label),
    ]]
    sorted_protos = sorted(proto_counts.items(), key=lambda x:-x[1])[:18]
    proto_rows = proto_header[:]
    for key, cnt in sorted_protos:
        name  = proto_label.get(key, key)
        pct   = cnt/total*100 if total else 0
        bar   = "█" * int(pct / 2) if pct >= 1 else "▏"
        proto_rows.append([
            Paragraph(name, st_body),
            Paragraph(key,  st_mono_small),
            Paragraph(f"{cnt:,}", st_body),
            Paragraph(f"{pct:5.1f}%  {bar}", st_mono_small),
        ])
    pt = Table(proto_rows, colWidths=[1.5*inch, 1.2*inch, 1.0*inch, 2.8*inch])
    pt.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,0), C_NAVY),
        ("TEXTCOLOR",    (0,0),(-1,0), C_WHITE),
        ("FONTNAME",     (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTSIZE",     (0,0),(-1,0), 9),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[C_WHITE,C_LGRAY]),
        ("BOX",          (0,0),(-1,-1), 0.5, C_MGRAY),
        ("INNERGRID",    (0,0),(-1,-1), 0.5, C_MGRAY),
        ("TOPPADDING",   (0,0),(-1,-1), 4),
        ("BOTTOMPADDING",(0,0),(-1,-1), 4),
        ("LEFTPADDING",  (0,0),(-1,-1), 6),
        ("VALIGN",       (0,0),(-1,-1), "MIDDLE"),
    ]))
    story.append(pt)

    # ── SECTION 4: BENIGN ACTIVITY SUMMARY ─────────────────────────────────
    story.append(Paragraph("4. Benign Activity Summary", st_h1))
    story.append(HR())
    story.append(Paragraph(
        "Benign traffic was generated using role-differentiated behavioral profiles. Each user "
        "endpoint was assigned one of six roles (office, developer, finance, helpdesk, executive, "
        "infra), each with distinct protocol probabilities, destination site pools, and user-agent "
        "strings. All activity was modulated by a diurnal weight function simulating the "
        "time-of-day traffic patterns of a business workday.",
        st_body))
    story.append(Spacer(1, 0.1*inch))

    roles_desc = [
        ("office",    "50%", "Microsoft 365, SharePoint, Teams, Zoom. SMB to file server, HTTP/HTTPS."),
        ("developer", "18%", "GitHub, npm, PyPI, Docker Hub. Heavy SSH, HTTPS, DNS."),
        ("finance",   "12%", "SMB to Finance$/Accounting shares, M365, SAP. Higher LDAP."),
        ("helpdesk",  "8%",  "ICMP pings, SNMP polling, LDAP queries, syslog. SSH to jump host."),
        ("executive", "7%",  "Mobile UAs, lower overall volume, M365, news sites."),
        ("infra",     "5%",  "SNMP, NTP, SSH sessions, heavy syslog. Monitoring patterns."),
    ]
    role_hdr = [[Paragraph(h, st_label) for h in ["Role","Pop %","Traffic Characteristics"]]]
    role_rows = role_hdr + [[Paragraph(r,st_body),Paragraph(p,st_body),Paragraph(d,st_body)] for r,p,d in roles_desc]
    rt = Table(role_rows, colWidths=[1.0*inch, 0.8*inch, 4.7*inch])
    rt.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,0), C_BLUE),
        ("TEXTCOLOR",    (0,0),(-1,0), C_WHITE),
        ("FONTNAME",     (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTSIZE",     (0,0),(-1,0), 9),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[C_WHITE,C_LGRAY]),
        ("BOX",          (0,0),(-1,-1), 0.5, C_MGRAY),
        ("INNERGRID",    (0,0),(-1,-1), 0.5, C_MGRAY),
        ("TOPPADDING",   (0,0),(-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1), 5),
        ("LEFTPADDING",  (0,0),(-1,-1), 6),
        ("VALIGN",       (0,0),(-1,-1), "TOP"),
    ]))
    story.append(rt)
    story.append(Spacer(1, 0.15*inch))
    story.append(Paragraph(
        "<b>L2 Fabric:</b> The capture includes gratuitous ARP on DHCP renewal, periodic ARP "
        "requests before new connections, LLMNR multicast queries (Windows hosts), and STP BPDUs "
        "from each subnet gateway. These L2 artifacts are present in all real enterprise captures "
        "and are included to prevent statistical fingerprinting of the synthetic data.",
        st_body))
    story.append(Paragraph(
        "<b>Diurnal shaping:</b> Activity was modulated by a bimodal Gaussian peaking at 09:00 "
        "and 14:00 with a 3% overnight floor, aligned to the --day-offset parameter.",
        st_body))

    def on_page(canvas, doc):
        """Header/footer on every page after cover."""
        if doc.page <= 1:
            canvas.setFillColor(C_NAVY)
            canvas.rect(0, 0, letter[0], letter[1], fill=1, stroke=0)
            return
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(HexColor("#9e9e9e"))
        canvas.drawString(0.85*inch, 0.5*inch, f"Enterprise PCAP Analytical Report — {os.path.basename(pcap_file)}")
        canvas.drawRightString(letter[0]-0.85*inch, 0.5*inch, f"Page {doc.page}")
        canvas.setStrokeColor(C_MGRAY)
        canvas.setLineWidth(0.5)
        canvas.line(0.85*inch, 0.65*inch, letter[0]-0.85*inch, 0.65*inch)
        canvas.restoreState()

    if mal_n == 0:
        story.append(PageBreak())
        story.append(Paragraph(
            "No malicious activity is present in this capture (--mode benign). "
            "All traffic represents normal enterprise user behavior across the simulated population.",
            st_body))
        doc = SimpleDocTemplate(
            output, pagesize=letter,
            leftMargin=0.85*inch, rightMargin=0.85*inch,
            topMargin=0.85*inch, bottomMargin=0.85*inch,
            title="Enterprise PCAP Analytical Report",
            author="mirage",
        )
        doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
        return output

    # ── SECTION 5: ATTACK CHAIN OVERVIEW ───────────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph("5. Attack Chain Overview", st_h1))
    story.append(HR())
    story.append(Paragraph(
        "The malicious activity in this capture simulates a complete multi-stage intrusion "
        "lifecycle following the MITRE ATT&CK framework. An external threat actor conducts "
        "reconnaissance and gains initial access, then a compromised internal pivot executes "
        "credential theft, lateral movement, remote execution, command-and-control, and "
        "data exfiltration.",
        st_body))
    story.append(Spacer(1, 0.1*inch))

    story.append(Paragraph("Key Attack Actors", st_h2))
    if ctx:
        story.append(kv_table([
            ("External attacker IP",  ctx.attacker_ip),
            ("Compromised pivot IP",  ctx.pivot_ip),
            ("Pivot user/role",       f"{ctx.pivot_user} ({ctx.pivot_role})"),
            ("C2 server IP",          ctx.c2_ip),
            ("Primary targets",       ", ".join(ctx.targets[:6])),
            ("Domain controller",     ctx.dc_ip),
            ("Threat actor",        ctx.threat_actor if ctx.threat_actor else "Generic"),
        ]))
    story.append(Spacer(1, 0.1*inch))

    # Timeline table
    story.append(Paragraph("Attack Timeline", st_h2))
    tl_hdr = [[Paragraph(h, st_label) for h in
               ["Phase","MITRE TTP","Src → Dst","Pkts","Approx Time"]]]
    tl_rows = tl_hdr[:]
    if ctx and ctx.events:
        for ev in sorted(ctx.events, key=lambda e: e.timestamp):
            ts_str = datetime.fromtimestamp(ev.timestamp, timezone.utc).strftime("%H:%M:%S")
            tl_rows.append([
                Paragraph(PHASE_DISPLAY.get(ev.phase, ev.phase), st_body),
                Paragraph(f"{ev.ttp}\n{TTP_NAMES.get(ev.ttp,'')}", st_mono_small),
                Paragraph(f"{ev.src_ip}\n→ {ev.dst_ip}", st_mono_small),
                Paragraph(str(ev.pkt_count), st_body),
                Paragraph(ts_str, st_mono_small),
            ])
    tl_t = Table(tl_rows, colWidths=[1.5*inch, 1.6*inch, 1.5*inch, 0.5*inch, 0.9*inch])
    tl_t.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,0), C_NAVY),
        ("TEXTCOLOR",    (0,0),(-1,0), C_WHITE),
        ("FONTNAME",     (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTSIZE",     (0,0),(-1,0), 9),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[C_WHITE,C_LGRAY]),
        ("BOX",          (0,0),(-1,-1), 0.5, C_MGRAY),
        ("INNERGRID",    (0,0),(-1,-1), 0.5, C_MGRAY),
        ("TOPPADDING",   (0,0),(-1,-1), 4),
        ("BOTTOMPADDING",(0,0),(-1,-1), 4),
        ("LEFTPADDING",  (0,0),(-1,-1), 5),
        ("VALIGN",       (0,0),(-1,-1), "TOP"),
    ]))
    story.append(tl_t)

    # ── SECTION 6: ATTACK PHASE ANALYSIS ───────────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph("6. Attack Phase Analysis", st_h1))
    story.append(HR())
    story.append(Paragraph(
        "Each phase is described with the observable network behavior, the specific packets "
        "that carry the attack activity, and the Wireshark display filter that isolates it.",
        st_body))

    if ctx and ctx.events:
        seen_phases = []
        for ev in sorted(ctx.events, key=lambda e: e.timestamp):
            if ev.phase in seen_phases:
                continue
            seen_phases.append(ev.phase)
            story.append(Spacer(1, 0.15*inch))
            story.append(KeepTogether([
                phase_badge(ev.phase),
                Spacer(1, 0.06*inch),
                Paragraph(f"MITRE: {ev.ttp} — {TTP_NAMES.get(ev.ttp, ev.ttp)}", st_h3),
                Spacer(1, 0.04*inch),
                Paragraph(f"<b>What happened:</b>  {ev.description}", st_body),
                Spacer(1, 0.06*inch),
                Paragraph("Wireshark display filter:", st_label),
                mono_block(ev.wireshark_filter),
                Spacer(1, 0.06*inch),
                Paragraph("<b>Analyst notes:</b>", st_label),
                Paragraph(ev.analyst_notes, st_body),
                HR(C_MGRAY, 0.3),
            ]))

    # ── SECTION 7: IOC SUMMARY ─────────────────────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph("7. Indicators of Compromise (IOC) Summary", st_h1))
    story.append(HR())
    story.append(Paragraph(
        "The following atomic IOCs are embedded in this capture. In a real-world scenario, "
        "these would be extracted by SIEM/EDR and fed to threat intelligence platforms.",
        st_body))
    story.append(Spacer(1, 0.1*inch))

    ioc_data = [[Paragraph(h, st_label) for h in ["IOC Type","Value","Context"]]]
    if ctx:
        iocs = [
            ("IPv4 — Attacker",   ctx.attacker_ip, "External scanning/exploitation source"),
            ("IPv4 — C2 Server",  ctx.c2_ip,       "HTTP C2 beacon destination; HTTPS exfil destination"),
            ("IPv4 — Pivot",      ctx.pivot_ip,     "Compromised internal workstation used post-exploitation"),
        ]
        if ctx.events:
            for ev in ctx.events:
                if ev.ttp == MITRE_TAGS.get("dns_tunnel",""):
                    iocs.append(("DNS Tunnel Domain", "*.analytics.trkdata.xyz (or similar)", "Base32-encoded TXT queries — C2 channel"))
                if ev.ttp == MITRE_TAGS.get("http_c2",""):
                    iocs.append(("HTTP C2 URI pattern", "/jquery-3.3.1.min.js, /pixel.gif, /push", "Cobalt Strike malleable profile URIs"))
                    iocs.append(("HTTP C2 Cookie", "__utma=<base64>", "Encoded beacon data in cookie"))
        for ioc_type, val, ctx_str in iocs:
            ioc_data.append([Paragraph(ioc_type, st_body),
                             Paragraph(val, st_mono_small),
                             Paragraph(ctx_str, st_body)])
    ioc_t = Table(ioc_data, colWidths=[1.6*inch, 2.2*inch, 2.7*inch])
    ioc_t.setStyle(TableStyle([
        ("BACKGROUND",   (0,0),(-1,0), C_RED),
        ("TEXTCOLOR",    (0,0),(-1,0), C_WHITE),
        ("FONTNAME",     (0,0),(-1,0), "Helvetica-Bold"),
        ("FONTSIZE",     (0,0),(-1,0), 9),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[C_WHITE,HexColor("#fff8f8")]),
        ("BOX",          (0,0),(-1,-1), 0.5, C_MGRAY),
        ("INNERGRID",    (0,0),(-1,-1), 0.5, C_MGRAY),
        ("TOPPADDING",   (0,0),(-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1), 5),
        ("LEFTPADDING",  (0,0),(-1,-1), 6),
        ("VALIGN",       (0,0),(-1,-1), "TOP"),
    ]))
    story.append(ioc_t)

    # ── SECTION 8: DETECTION & HUNT GUIDANCE ──────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph("8. Detection & Hunt Guidance", st_h1))
    story.append(HR())
    story.append(Paragraph(
        "The following Wireshark display filters, tshark commands, and detection logic can be "
        "used to locate and analyze the attack activity within the PCAP. All commands assume "
        "the file is named as generated.",
        st_body))
    story.append(Spacer(1, 0.1*inch))

    fname = os.path.basename(pcap_file)

    hunt_blocks = []

    if ctx:
        hunt_blocks.append((
            "Isolate all malicious traffic (PCAPNG comment filter)",
            f"tshark -r {fname} -Y 'frame.comment contains \"malicious\"' \
"
            f"    -T fields -e frame.number -e ip.src -e ip.dst -e frame.comment"
        ))
        hunt_blocks.append((
            "Export each attack phase to separate files",
            "\n".join([
                f"tshark -r {fname} -Y 'frame.comment contains \"{phase}\"' "
                f"-w {phase}.pcap"
                for phase in PHASE_ORDER if phase_counts.get(phase, 0) > 0
            ])
        ))
        hunt_blocks.append((
            "Find all Wireshark-visible PCAPNG comments",
            f"tshark -r {fname} -T fields -e frame.number -e frame.comment "
            f"-Y 'frame.comment' | head -40"
        ))
        hunt_blocks.append((
            "Identify the initial recon — ICMP sweep + SYN scan",
            f"tshark -r {fname} -Y 'icmp.type==8 and ip.src=={ctx.attacker_ip}' -T fields -e ip.dst | sort -u"
        ))
        hunt_blocks.append((
            "Find RDP brute-force pattern",
            f"tshark -r {fname} "
            f"-Y 'tcp.dstport==3389 and ip.src=={ctx.attacker_ip}' "
            f"-T fields -e frame.time -e ip.src -e ip.dst -e tcp.flags"
        ))
        hunt_blocks.append((
            "Extract DNS tunneling queries (long subdomain + TXT type)",
            f"tshark -r {fname} -Y 'dns.qry.type==16 and ip.src=={ctx.pivot_ip}' "
            f"-T fields -e frame.time -e dns.qry.name | head -30"
        ))
        hunt_blocks.append((
            "Detect C2 beaconing (periodic HTTP to raw IP)",
            f"tshark -r {fname} -Y 'http and ip.src=={ctx.pivot_ip} and ip.dst=={ctx.c2_ip}' "
            f"-T fields -e frame.time -e http.request.uri -e http.cookie"
        ))
        hunt_blocks.append((
            "Measure exfiltration data volume",
            f"tshark -r {fname} -Y 'ip.src=={ctx.pivot_ip} and ip.dst=={ctx.c2_ip} and tcp.dstport==443' "
            f"-T fields -e frame.len | awk '{{sum+=$1}} END {{print \"Total bytes: \" sum}}'"
        ))
        hunt_blocks.append((
            "Find Pass-the-Hash (null LM in NTLMSSP Type 3)",
            f"tshark -r {fname} -Y 'ntlmssp.messagetype==3' "
            f"-T fields -e ip.src -e ip.dst -e ntlmssp.auth.username"
        ))
        hunt_blocks.append((
            "Find Kerberoasting (TGS-REQ type 12 rapid succession)",
            f"tshark -r {fname} "
            f"-Y 'kerberos.msg_type==12 and ip.src=={ctx.pivot_ip}' "
            f"-T fields -e frame.time -e kerberos.CNameString"
        ))

    for title, cmd in hunt_blocks:
        story.append(KeepTogether([
            Paragraph(title, st_h3),
            mono_block(cmd),
            Spacer(1, 0.06*inch),
        ]))

    # ── SECTION 9: PCAP ANALYSIS WALKTHROUGH ──────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph("9. PCAP Analysis Walkthrough", st_h1))
    story.append(HR())
    story.append(Paragraph(
        "This section provides a step-by-step guide for opening and analyzing this PCAP in "
        "Wireshark, suitable for use as a blue team training exercise or TTX scenario brief.",
        st_body))
    story.append(Spacer(1, 0.1*inch))

    steps = [
        ("Open the capture",
         f"File → Open → select {fname}. "
         "Wireshark will automatically parse PCAPNG comment metadata. "
         "To see annotations, add the 'Comment' column: right-click any column header → "
         "Column Preferences → + → Type: Custom → Fields: frame.comment."),
        ("Orient yourself with Statistics",
         "Statistics → Protocol Hierarchy — verify the protocol mix matches this report. "
         "Statistics → Conversations → IPv4 — identify the top talkers. "
         "Statistics → DNS — look for anomalous query types or long query names."),
        ("Isolate the attack timeline",
         f"Apply display filter:  frame.comment contains \"malicious\"  "
         "This shows only the labeled attack packets. The Comment column shows "
         "label|phase|ttp for each packet. Follow the phase sequence chronologically."),
        ("Phase 1 — Find the recon",
         f"Filter: ip.src == {ctx.attacker_ip if ctx else '<attacker>'} "
         "Look for the ICMP sweep (sequential ICMP Echo Requests to .1–.50). "
         "Then the SYN scan: many TCP SYN packets, each to a different port, "
         "with RSTs following the SYN-ACKs."),
        ("Phase 2 — RDP brute force",
         "Filter: tcp.dstport == 3389  "
         "Observe the repeated short TCP connections — each is one brute-force attempt. "
         "Right-click a packet → Follow → TCP Stream to see the X.224 cookie with username."),
        ("Phase 3 — EternalBlue attempt",
         "Filter: smb  "
         "Look for SMBv1 negotiate (\\xff SMB magic bytes) followed by TRANS2 with abnormally "
         "large parameter count. The server will RST the connection."),
        ("Phase 4 — Credential access",
         f"Filter: kerberos and ip.src == {ctx.pivot_ip if ctx else '<pivot>'}  "
         "Find 6 rapid TGS-REQ messages to the DC. Then filter smb2 to find the lsarpc IOCTL."),
        ("Phase 5–6 — Lateral movement and execution",
         "Filter: smb2 and tcp.dstport == 445  "
         "Look for connections from the pivot to multiple internal IPs. The NTLMSSP AUTHENTICATE "
         "messages have null LM responses (PTH). The PsExec sequence shows ADMIN$ write + DCE/RPC bind."),
        ("Phases 7–8 — C2 channels",
         f"Filter: (http and ip.dst == {ctx.c2_ip if ctx else '<c2>'}) or "
         "(dns.qry.type == 16)  "
         "HTTP beacons appear as periodic GETs with encoded cookies. "
         "DNS tunnel: TXT queries with 50+ character subdomain labels."),
        ("Phase 9 — Exfiltration",
         f"Filter: ip.src == {ctx.pivot_ip if ctx else '<pivot>'} and ip.dst == {ctx.c2_ip if ctx else '<c2>'} and tcp.dstport == 443  "
         "Statistics → Conversations to see total bytes transferred outbound vs inbound. "
         "Large, sustained outbound with near-zero inbound = data theft pattern."),
    ]
    for i, (title, body) in enumerate(steps, 1):
        story.append(KeepTogether([
            Paragraph(f"Step {i}: {title}", st_h3),
            Paragraph(body, st_body),
            Spacer(1, 0.05*inch),
        ]))

    # ── Build PDF ──────────────────────────────────────────────────────────
    doc = SimpleDocTemplate(
        output,
        pagesize=letter,
        leftMargin=0.85*inch, rightMargin=0.85*inch,
        topMargin=0.85*inch,  bottomMargin=0.85*inch,
        title="Enterprise PCAP Analytical Report",
        author="mirage",
    )

    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
    return output

# ── Entry point ───────────────────────────────────────────────────────────────


def blend_pcap(
    source_pcap:    str,
    output:         str,
    inject_attack:  bool  = True,
    inject_noise:   bool  = False,
    noise_users:    int   = 20,
    seed:           int   = None,
    vlan:           bool  = False,
    no_report:      bool  = False,
) -> None:
    """Read an existing PCAP, optionally inject synthetic content, write PCAPNG.

    Parameters
    ----------
    source_pcap   : path to the input PCAP or PCAPNG file
    output        : output PCAPNG file path
    inject_attack : embed a synthetic 9-phase attack chain timed to the
                    middle of the capture window
    inject_noise  : add synthetic benign background traffic to fill gaps
    noise_users   : number of synthetic users to generate noise for
    seed          : random seed (None = random)
    vlan          : apply 802.1Q tagging to synthetic packets
    no_report     : skip PDF report generation
    """
    import os
    from scapy.all import rdpcap

    if not os.path.exists(source_pcap):
        print(f"[!] Source PCAP not found: {source_pcap}")
        return

    seed = seed if seed is not None else random.randint(0, 2**32)
    print(f"[+] Blend mode: reading {source_pcap} (seed={seed})")

    # ── 1. Load source packets ─────────────────────────────────────────────
    try:
        real_pkts = rdpcap(source_pcap)
    except Exception as e:
        print(f"[!] Failed to read {source_pcap}: {e}")
        return

    print(f"[+] Loaded {len(real_pkts):,} real packets")

    # Determine time window of the source capture
    real_times  = sorted(float(p.time) for p in real_pkts if hasattr(p, "time"))
    if not real_times:
        print("[!] Source PCAP has no timestamps")
        return

    cap_start = real_times[0]
    cap_end   = real_times[-1]
    duration  = max(int(cap_end - cap_start), 60)
    print(f"[+] Capture window: {duration}s "
          f"({__import__('datetime').datetime.fromtimestamp(cap_start).strftime('%H:%M:%S')} – "
          f"{__import__('datetime').datetime.fromtimestamp(cap_end).strftime('%H:%M:%S')})")

    # ── 2. Wrap real packets as LabeledPackets ─────────────────────────────
    labeled: list = []
    for p in real_pkts:
        labeled.append(LabeledPacket(p, label="real"))

    # ── 3. Extract topology hints from real traffic ────────────────────────
    # Look for a DC-like host (responds to port 88 Kerberos / 53 DNS)
    from collections import Counter
    udp_53_servers  = Counter()
    udp_88_servers  = Counter()
    for p in real_pkts:
        if p.haslayer("IP") and p.haslayer("UDP"):
            if p["UDP"].sport == 53:
                udp_53_servers[p["IP"].src] += 1
            if p["UDP"].sport == 88:
                udp_88_servers[p["IP"].src] += 1

    # Guess DC IP from most common DNS/Kerberos responder
    combined = Counter()
    for ip, cnt in udp_53_servers.items(): combined[ip] += cnt * 2
    for ip, cnt in udp_88_servers.items(): combined[ip] += cnt * 3
    guessed_dc = combined.most_common(1)[0][0] if combined else "10.0.0.10"

    # Find common internal subnets
    internal_ips = [p["IP"].src for p in real_pkts
                    if p.haslayer("IP") and p["IP"].src.startswith(("10.","172.","192.168."))]
    if internal_ips:
        subnet_prefix = ".".join(internal_ips[0].split(".")[:3]) + "."
    else:
        subnet_prefix = "10.0.0."

    print(f"[+] Inferred: DC={guessed_dc}, subnet_prefix={subnet_prefix}")

    # Build a minimal topo dict for the attack generators
    mock_topo = {
        "dc_ip":       guessed_dc,
        "dc2_ip":      guessed_dc,
        "dc_mac":      "00:50:56:aa:bb:cc",
        "dhcp_ip":     guessed_dc,
        "ntp_ip":      guessed_dc,
        "syslog_ip":   guessed_dc,
        "snmp_ip":     guessed_dc,
        "proxy_ip":    guessed_dc,
        "file_svr_ip": guessed_dc,
        "jump_svr_ip": guessed_dc,
        "gateways":    {"workstations": "00:0c:29:aa:bb:cc"},
        "gateway_ips": {"workstations": subnet_prefix + "1"},
    }

    # ── 4. Inject synthetic attack chain ──────────────────────────────────
    if inject_attack:
        print("[+] Building synthetic attack chain (9 phases)...")

        rng = random.Random(seed)
        attack_offset = duration * 0.25   # start 25% into the capture

        # Build an attacker and pivot host
        ext_ip   = f"172.16.{rng.randint(1,254)}.{rng.randint(1,254)}"
        c2_ip    = f"185.{rng.randint(100,254)}.{rng.randint(1,254)}.{rng.randint(1,254)}"
        pivot_ip = f"{subnet_prefix}{rng.randint(20,200)}"
        gw_mac   = "00:0c:29:aa:bb:cc"

        attacker = Host(ip=ext_ip, mac=_rmac("de:ad:be:ef"), hostname="attacker.external",
                        username="attacker", role="office", subnet="workstations",
                        vlan_id=0, os_ttl=64)
        pivot = Host(ip=pivot_ip, mac=_rmac("00:50:56"), hostname=f"ws-compromised",
                     username="jsmith01", role="office", subnet="workstations",
                     vlan_id=0, os_ttl=128)

        def a_t(off: float) -> float:
            return cap_start + attack_offset + off

        ctx = AttackContext(
            attacker_ip=ext_ip, pivot_ip=pivot_ip, pivot_user="jsmith01",
            c2_ip=c2_ip, dc_ip=guessed_dc, seed=seed,
        )

        ws_pref = subnet_prefix
        targets = [f"{ws_pref}{i}" for i in rng.sample(range(10, 100), 6)]

        def tag_attack(raw_pkts: list, phase: str, ttp_key: str,
                       note: str = "", ws_filter: str = "", analyst_note: str = "",
                       behaviors: list = None) -> None:
            ttp = MITRE_TAGS.get(ttp_key, "")
            ev_used, ev_detail = _ev.take_step()
            srcs: set = set(); dsts: set = set(); protos: set = set()
            for p in raw_pkts:
                if p.haslayer("IP"):
                    srcs.add(p["IP"].src); dsts.add(p["IP"].dst)
                if p.haslayer("TCP"):
                    pkt_proto = f"TCP/{min(p['TCP'].dport,p['TCP'].sport)}"
                    protos.add(pkt_proto)
                elif p.haslayer("UDP"):
                    pkt_proto = f"UDP/{min(p['UDP'].dport,p['UDP'].sport)}"
                    protos.add(pkt_proto)
                elif p.haslayer("ICMP"):
                    pkt_proto = "ICMP"; protos.add(pkt_proto)
                else:
                    pkt_proto = ""
                labeled.append(LabeledPacket(
                    p, label="malicious", phase=phase, ttp=ttp,
                    src_ip=p["IP"].src if p.haslayer("IP") else "",
                    dst_ip=p["IP"].dst if p.haslayer("IP") else "",
                    proto=pkt_proto, evasion="+".join(ev_used),
                ))
            if raw_pkts:
                ts = float(raw_pkts[0].time)
                ctx.events.append(AttackEvent(
                    timestamp=ts, phase=phase, ttp=ttp,
                    description=note,
                    src_ip=", ".join(sorted(srcs)[:3]),
                    dst_ip=", ".join(sorted(dsts)[:4]),
                    proto=", ".join(sorted(protos)[:3]),
                    pkt_count=len(raw_pkts),
                    wireshark_filter=ws_filter,
                    analyst_notes=analyst_note,
                    behaviors=behaviors or [_det.KEY_BEHAVIOR.get(ttp_key, ttp_key)],
                    observed=_det.observe(raw_pkts),
                    evasion=ev_used, evasion_detail=ev_detail,
                ))

        # Scaled attack chain matching the source capture window
        scale = min(1.0, duration / 1800.0)

        raw = []; gen_icmp_sweep(raw, attacker, ws_pref, a_t(5 * scale), gw_mac)
        tag_attack(raw, "recon", "icmp_sweep",
                   note=f"ICMP ping sweep across {ws_pref}0/24 from {ext_ip}",
                   ws_filter=f"icmp and ip.src=={ext_ip}")

        for i, tgt in enumerate(targets[:3]):
            raw = []; gen_nmap_syn(raw, attacker, tgt, a_t((20 + i * 12) * scale), gw_mac)
            tag_attack(raw, "recon", "nmap_syn",
                       note=f"TCP SYN scan against {tgt}",
                       ws_filter=f"tcp.flags.syn==1 and ip.src=={ext_ip} and ip.dst=={tgt}")

        raw = []; gen_rdp_brute(raw, attacker, targets[0], a_t(300 * scale), gw_mac)
        tag_attack(raw, "initial_access", "rdp_brute",
                   note=f"RDP brute force against {targets[0]}",
                   ws_filter=f"tcp.dstport==3389 and ip.src=={ext_ip}")

        raw = []; gen_kerberoast(raw, pivot, a_t(600 * scale), mock_topo, 0)
        tag_attack(raw, "credential_access", "kerberoast",
                   note=f"Kerberoasting from pivot {pivot_ip} — 6 SPNs",
                   ws_filter=f"kerberos and ip.src=={pivot_ip}")

        raw = []; gen_mimikatz(raw, pivot, guessed_dc, a_t(650 * scale), gw_mac, 0)
        tag_attack(raw, "credential_access", "mimikatz",
                   note=f"LSASS dump via lsarpc pipe from {pivot_ip}",
                   ws_filter=f"smb2 and ip.src=={pivot_ip}")

        for i, tgt in enumerate(targets[1:4]):
            raw = []; gen_pth(raw, pivot, tgt, a_t((700 + i * 30) * scale), gw_mac, 0)
            tag_attack(raw, "lateral_movement", "pth",
                       note=f"Pass-the-Hash to {tgt}",
                       ws_filter=f"smb2 and ntlmssp and ip.src=={pivot_ip}")

        raw = []; gen_http_c2(raw, pivot, c2_ip, a_t(600 * scale), gw_mac, 0, count=12)
        tag_attack(raw, "command_and_control", "http_c2",
                   note=f"HTTP C2 beacon to {c2_ip}",
                   ws_filter=f"http and ip.src=={pivot_ip} and ip.dst=={c2_ip}")

        raw = []; gen_dns_tunnel(raw, pivot, a_t(800 * scale), mock_topo, 0)
        tag_attack(raw, "command_and_control", "dns_tunnel",
                   note=f"DNS tunneling from {pivot_ip}",
                   ws_filter=f"dns.qry.type==16 and ip.src=={pivot_ip}")

        raw = []; gen_exfil_https(raw, pivot, c2_ip, a_t(1200 * scale), gw_mac, 0)
        tag_attack(raw, "exfiltration", "exfil_https",
                   note=f"HTTPS exfiltration to {c2_ip}",
                   ws_filter=f"ssl and ip.src=={pivot_ip} and ip.dst=={c2_ip}")

        mal_count = sum(1 for lp in labeled if lp.label == "malicious")
        print(f"  → {mal_count:,} synthetic attack packets injected")

    # ── 5. Inject synthetic noise ──────────────────────────────────────────
    if inject_noise and noise_users > 0:
        print(f"[+] Generating synthetic noise ({noise_users} users)...")
        noise_pkts: list = []
        noise_rng   = random.Random(seed + 1)
        noise_hosts = []
        for i in range(noise_users):
            ip = f"{subnet_prefix}{noise_rng.randint(50, 200)}"
            h  = Host(ip=ip, mac=_rmac(), hostname=f"synthetic-{i:03d}",
                      username=f"user{i:03d}", role=noise_rng.choice(list(ROLE_PROFILES.keys())),
                      subnet="workstations", vlan_id=0, os_ttl=128)
            noise_hosts.append(h)

        tick      = 120   # 2-minute buckets (lighter than normal mode)
        n_ticks   = duration // tick
        for tick_i in range(n_ticks):
            t_off    = tick_i * tick
            sod      = (t_off % 86400)
            weight   = diurnal_weight(sod)
            abs_tick = cap_start + t_off

            for h in noise_hosts:
                profile = ROLE_PROFILES.get(h.role, ROLE_PROFILES["office"])
                t_jit   = abs_tick + noise_rng.uniform(0, tick - 1)

                if noise_rng.random() < profile.get("dns", 0) * weight * 0.5:
                    dest = noise_rng.choice(profile.get("dns_dest", PUBLIC_HOSTS))
                    gen_dns(noise_pkts, h, dest, "A", t_jit, topo=mock_topo)

                if noise_rng.random() < 0.3 * weight:
                    gen_netbios(noise_pkts, h, t_jit)

                if noise_rng.random() < 0.1 * weight:
                    gen_ntp(noise_pkts, h, t_jit, mock_topo)

        for p in noise_pkts:
            labeled.append(LabeledPacket(p, label="synthetic_noise"))
        print(f"  → {len(noise_pkts):,} synthetic noise packets added")

    # ── 6. Write output ────────────────────────────────────────────────────
    labeled.sort(key=lambda lp: float(lp.pkt.time))
    total = len(labeled)
    real_n    = sum(1 for lp in labeled if lp.label == "real")
    mal_n     = sum(1 for lp in labeled if lp.label == "malicious")
    noise_n   = sum(1 for lp in labeled if lp.label == "synthetic_noise")

    print(f"\n[+] Blend composition: {real_n:,} real  {mal_n:,} attack  {noise_n:,} noise  = {total:,} total")
    print(f"[+] Writing {output}...")

    writer = PcapNgWriter(output)
    for lp in labeled:
        p = lp.pkt
        if lp.label == "malicious":
            p.comment = f"label=malicious|phase={lp.phase}|ttp={lp.ttp}"
        elif lp.label == "synthetic_noise":
            p.comment = "label=synthetic_noise"
        writer.write(p)
    writer.close()

    # ── 7. Write manifest ─────────────────────────────────────────────────
    import json
    manifest_path = output.replace(".pcapng", ".json").replace(".pcap", ".json")
    manifest = {
        "mode":           "blend",
        "source_pcap":    source_pcap,
        "output":         output,
        "seed":           seed,
        "total_packets":  total,
        "composition": {
            "real":             real_n,
            "malicious":        mal_n,
            "synthetic_noise":  noise_n,
        },
        "inferred_topology": {
            "dc_ip":         guessed_dc,
            "subnet_prefix": subnet_prefix,
        },
    }
    if inject_attack and ctx.events:
        manifest["attack_summary"] = {
            "attacker_ip": ctx.attacker_ip,
            "pivot_ip":    ctx.pivot_ip,
            "c2_ip":       ctx.c2_ip,
            "dc_ip":       ctx.dc_ip,
            "events": [
                {"phase": e.phase, "ttp": e.ttp,
                 "src_ip": e.src_ip, "dst_ip": e.dst_ip,
                 "pkt_count": e.pkt_count,
                 "description": e.description,
                 "wireshark_filter": e.wireshark_filter,
                 "behaviors": list(getattr(e, "behaviors", []) or []),
                 "observed": getattr(e, "observed", {}) or {}}
                for e in ctx.events
            ],
        }
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print(f"[+] Manifest: {manifest_path}")

    # ── 8. Optionally generate report ─────────────────────────────────────
    if not no_report and inject_attack:
        report_path = output.replace(".pcapng", "_report.pdf").replace(".pcap", "_report.pdf")
        print(f"[+] Generating report → {report_path}")
        import argparse as _ap
        fake_args = _ap.Namespace(
            mode="both", seed=seed, users=noise_users, servers=0,
            duration=duration, day_offset=0, subnets=4,
            vlan=vlan, no_report=False,
            retrans_rate=0.0,
        )
        try:
            from scapy.all import rdpcap as _rdpcap
            topo_for_report = dict(mock_topo)
            topo_for_report.update({
                "dc2_ip": guessed_dc, "syslog_ip": guessed_dc,
                "snmp_ip": guessed_dc, "gateways": {},
                "file_svr_ip": guessed_dc, "jump_svr_ip": guessed_dc,
            })
            written = generate_report(labeled, topo_for_report, ctx,
                                      report_path, output, fake_args)
            if written:
                print(f"[✓] Report: {written}")
        except Exception as e:
            print(f"[!] Report generation failed: {e}")

    print(f"\n[✓] Done → {output}")
    print(f"    tshark (attack only): tshark -r {output} -Y 'frame.comment contains \"malicious\"'")


# ════════════════════════════════════════════════════════════════════════════
# PLAYBOOK ENGINE
# Loads threat actor profiles from YAML files in a playbooks/ directory.
# New actors can be added by dropping a .yaml file — zero Python changes needed.
#
# YAML schema (see playbooks/APT29.yaml for the canonical example):
#
#   name, aliases, origin, motivation, description, mitre_group_id, references
#   beacon_protocol, beacon_interval_s, beacon_jitter_pct
#   c2_domains, c2_user_agents, persistence_mech, phase_offsets
#
#   chain:                       # ordered list of phases
#     - phase: <name>
#       ttp: <MITRE TTP ID>
#       mitre_key: <key in MITRE_TAGS dict>
#       note: <string, may contain {attacker_ip}, {pivot_ip}, {c2_ip}, {dc_ip}>
#       wireshark_filter: <string>
#       analyst_note: <string>
#       steps:                   # ordered list of generator calls
#         - generator: <function name, e.g. gen_ldap_recon>
#           src: attacker | pivot   (which host sends packets)
#           dst: topo | c2 | dc | subnet_prefix | targets | target_N | target_1
#               targets → iterates over targets[:target_count], one call each
#               target_1 → targets[1]  (second target)
#           target_count: N      (only for dst: targets)
#           params:              (extra kwargs forwarded to the generator)
#             interval_s: beacon_interval   # special token: profile.beacon_interval_s
#             jitter_pct: beacon_jitter      # special token: profile.beacon_jitter_pct
#             ua: c2_ua                      # special token: profile.c2_user_agents[0]
#             t_offset: 0.5                  # added to the phase base timestamp
#             t_spacing: 30                  # seconds between iterations (for targets)
#             chunked: true | false          # for gen_exfil_https
#             count: 5                       # iteration count for C2 generators
#             sni_template: "cdn-{rand5}.example.com"   # {randN} → N random letters
#             qname_template: "docs.{rand6}.com"
#             suppress_cached: false
# ════════════════════════════════════════════════════════════════════════════

import yaml as _yaml
import glob as _glob
import os as _os

_BUILTIN_PLAYBOOKS_DIR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "playbooks")

# Generator registry: maps name string -> callable
# Populated after all gen_* functions are defined (see _build_generator_registry)
_GENERATOR_REGISTRY: dict = {}

def _build_generator_registry():
    """Populate the generator registry from module globals."""
    import sys
    mod = sys.modules[__name__]
    for name in dir(mod):
        if name.startswith("gen_"):
            obj = getattr(mod, name)
            if callable(obj):
                _GENERATOR_REGISTRY[name] = obj

_OTHER_BRANDS = ("docusign", "adobe", "dropbox", "zoom", "linkedin")

def _apply_lookalike_form(name: str) -> str:
    """Rewrite a lookalike domain for an active phishing-domain evasion form.
    The textbook form joins a brand to other text with a hyphen (sharepoint-abc.com)."""
    brands = _det.LOOKALIKE_BRANDS
    low = name.lower()
    brand = next((b for b in brands if f"{b}-" in low), None)
    if _ev.on("lookalike-other-brand"):
        ob = random.choice(_OTHER_BRANDS)
        _ev.detail("brand", ob)
        if brand:
            return name[:low.index(brand)] + ob + name[low.index(brand) + len(brand):]
        return f"{ob}-{_dns_label(6)}.com"
    if brand and _ev.on("lookalike-typosquat"):
        i = low.index(brand)
        typo = brand
        for j in range(len(brand) - 1):
            if brand[j] != brand[j + 1]:
                typo = brand[:j] + brand[j + 1] + brand[j] + brand[j + 2:]
                break
        _ev.detail("brand", typo)
        return name[:i] + typo + name[i + len(brand):]
    if brand and _ev.on("lookalike-brand-subdomain"):
        i = low.index(brand)
        _ev.detail("form", f"{brand} as subdomain")
        # sharepoint-abc.com -> sharepoint.abc.com (brand its own label, no hyphen)
        return name[:i] + brand + "." + name[i + len(brand) + 1:]
    return name


def _resolve_rand(template: str, n: int = 6) -> str:
    """Replace {randN} tokens with N random lowercase letters."""
    import re
    def rep(m):
        length = int(m.group(1)) if m.group(1) else n
        return "".join(random.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(length))
    return re.sub(r"\{rand(\d*)\}", rep, template)

def _resolve_param(key, val, profile, rng_):
    """Resolve special parameter tokens against the profile."""
    if val == "beacon_interval":
        return profile.beacon_interval_s
    if val == "beacon_jitter":
        return profile.beacon_jitter_pct
    if val == "c2_ua":
        return rng_.choice(profile.c2_user_agents) if profile.c2_user_agents else ""
    return val

def load_playbook(path: str) -> "ThreatActorProfile":
    """Load a YAML playbook file and return a ThreatActorProfile.

    The profile's 'extra_ttps' field stores the raw chain steps list
    so the executor can access them.  The profile is fully compatible with
    the existing hardcoded profiles — it can be used by both the old
    build_threat_actor_chain and the new execute_playbook_chain.
    """
    with open(path, encoding="utf-8") as f:
        doc = _yaml.safe_load(f)

    chain = doc.get("chain", [])
    # Derive legacy fields from chain for backward compatibility
    recon_steps = [s["steps"][0]["generator"] for s in chain if s.get("phase") == "recon"]
    recon_method = "passive_ldap" if any("ldap_recon" in g for g in recon_steps) else "active_scan"
    lat_steps = [s for s in chain if s.get("phase") == "lateral_movement"]
    lat_gen = lat_steps[0]["steps"][0]["generator"] if lat_steps else "gen_pth"
    lateral_ttp = ("wmi_lolbin" if "wmi_exec" in lat_gen
                   else "eternalblue_then_pth" if "eternalblue" in lat_gen
                   else "stolen_session_token" if "mfa_fatigue" in lat_gen
                   else "pth")
    exfil_steps = [s for s in chain if s.get("phase") == "exfiltration"]
    exfil_ttp = "dns_tunnel" if any("dns_tunnel" in s2["generator"]
                                     for s in exfil_steps
                                     for s2 in s.get("steps", []))  else "https"
    exfil_chunked = False
    if exfil_steps:
        for step in exfil_steps[0].get("steps", []):
            if step.get("params", {}).get("chunked"):
                exfil_chunked = True

    init_steps = [s for s in chain if s.get("phase") == "initial_access"]
    ia_ttp = "mfa_fatigue" if any("mfa_fatigue" in s2["generator"]
                                   for s in init_steps
                                   for s2 in s.get("steps", []))  else "spearphish"

    return ThreatActorProfile(
        name             = doc["name"],
        aliases          = doc.get("aliases", []),
        origin           = doc.get("origin", ""),
        motivation       = doc.get("motivation", ""),
        description      = doc.get("description", ""),
        references       = doc.get("references", []),
        beacon_protocol  = doc.get("beacon_protocol", "https"),
        beacon_interval_s= int(doc.get("beacon_interval_s", 300)),
        beacon_jitter_pct= float(doc.get("beacon_jitter_pct", 0.15)),
        c2_domains       = doc.get("c2_domains", []),
        c2_user_agents   = doc.get("c2_user_agents", []),
        recon_method     = recon_method,
        scan_speed       = "slow" if recon_method == "passive_ldap" else "normal",
        initial_access_ttp  = ia_ttp,
        initial_access_desc = next((s.get("note","") for s in chain
                                     if s.get("phase")=="initial_access"), ""),
        staging_protocol = doc.get("beacon_protocol", "https"),
        persistence_mech = doc.get("persistence_mech", ""),
        lateral_ttp      = lateral_ttp,
        lateral_desc     = next((s.get("note","") for s in chain
                                  if s.get("phase")=="lateral_movement"), ""),
        exfil_ttp        = exfil_ttp,
        exfil_chunked    = exfil_chunked,
        exfil_desc       = next((s.get("note","") for s in chain
                                  if s.get("phase")=="exfiltration"), ""),
        phase_offsets    = doc.get("phase_offsets", {}),
        extra_ttps       = chain,           # store raw chain for execute_playbook_chain
        mitre_group_id   = doc.get("mitre_group_id", ""),
    )


def load_all_playbooks(playbooks_dir: str = None) -> dict:
    """Load all .yaml files from playbooks_dir and return {name: profile}.

    Always loads the built-in playbooks first; external directory is merged
    on top, allowing override of built-in profiles.
    """
    profiles = dict(THREAT_ACTOR_PROFILES)   # start with hardcoded profiles

    dirs = [_BUILTIN_PLAYBOOKS_DIR]
    if playbooks_dir and _os.path.isdir(playbooks_dir):
        dirs.append(playbooks_dir)

    for d in dirs:
        if not _os.path.isdir(d):
            continue
        for path in sorted(_glob.glob(_os.path.join(d, "*.yaml")) +
                           _glob.glob(_os.path.join(d, "*.yml"))):
            try:
                p = load_playbook(path)
                profiles[p.name] = p
            except Exception as e:
                print(f"[!] Failed to load playbook {path}: {e}")

    return profiles


def execute_playbook_chain(labeled, attacker, pivot, targets, topo,
                            attack_ctx, profile, abs_t, get_gw_mac, get_vlan,
                            c2_ip, ws_prefix, gw_ext, rng):
    """Execute a YAML-defined threat actor chain.

    Interprets the chain stored in profile.extra_ttps (raw chain steps from YAML).
    Falls back to the legacy build_threat_actor_chain if no chain is defined.
    """
    chain = profile.extra_ttps
    # If extra_ttps is not a list of dicts (i.e., it's the old string list), delegate
    if not chain or not isinstance(chain[0], dict):
        build_threat_actor_chain(labeled, attacker, pivot, targets, topo,
                                  attack_ctx, profile, abs_t, get_gw_mac, get_vlan,
                                  c2_ip, ws_prefix, gw_ext, rng)
        return

    if not _GENERATOR_REGISTRY:
        _build_generator_registry()

    def tag(raw_pkts, phase, mitre_key, note="", ws_filter="", analyst_note="",
            ttp="", generators=()):
        # The step's own `ttp:` is the label; mitre_key is only a fallback for old playbooks
        ttp = ttp or MITRE_TAGS.get(mitre_key, "")
        ev_used, ev_detail = _ev.take_step()
        srcs: set = set(); dsts: set = set(); protos: set = set()
        for p in raw_pkts:
            if p.haslayer("IP"): srcs.add(p["IP"].src); dsts.add(p["IP"].dst)
            if p.haslayer("TCP"):    protos.add(f"TCP/{min(p['TCP'].dport,p['TCP'].sport)}")
            elif p.haslayer("UDP"):  protos.add(f"UDP/{min(p['UDP'].dport,p['UDP'].sport)}")
            elif p.haslayer("ICMP"): protos.add("ICMP")
            labeled.append(LabeledPacket(p, label="malicious", phase=phase, ttp=ttp,
                src_ip=p["IP"].src if p.haslayer("IP") else "",
                dst_ip=p["IP"].dst if p.haslayer("IP") else "",
                proto=next(iter(protos), ""), evasion="+".join(ev_used)))
        if attack_ctx and raw_pkts:
            attack_ctx.events.append(AttackEvent(
                timestamp=float(raw_pkts[0].time), phase=phase, ttp=ttp,
                description=note, src_ip=", ".join(sorted(srcs)[:3]),
                dst_ip=", ".join(sorted(dsts)[:4]), proto=", ".join(sorted(protos)[:3]),
                pkt_count=len(raw_pkts), wireshark_filter=ws_filter,
                analyst_notes=analyst_note,
                behaviors=(_det.behaviors_for_generators(generators)
                           or [_det.KEY_BEHAVIOR.get(mitre_key, mitre_key)]),
                observed=_det.observe(raw_pkts), evasion=ev_used, evasion_detail=ev_detail))

    offs = profile.phase_offsets
    def pt(k, fb=0.1):
        return abs_t(offs.get(k, fb) * 1800)

    if attack_ctx:
        attack_ctx.threat_actor = profile.name
    print(f"  [*] Actor: {profile.name} ({chr(44).join(profile.aliases[:2])})")
    print(f"  [*] Origin: {profile.origin}")

    for phase_def in chain:
        phase      = phase_def.get("phase", "unknown")
        mitre_key  = phase_def.get("mitre_key", "")
        note_tmpl  = phase_def.get("note", "")
        ws_filter  = phase_def.get("wireshark_filter", "")
        analyst    = phase_def.get("analyst_note", "")
        steps      = phase_def.get("steps", [])
        phase_t    = pt(phase, 0.10)

        # Resolve template variables in note and ws_filter
        fmt_vars = dict(
            attacker_ip=attacker.ip, pivot_ip=pivot.ip,
            c2_ip=c2_ip, dc_ip=topo.get("dc_ip",""),
            beacon_interval_s=profile.beacon_interval_s,
            beacon_jitter_pct_pct=int(profile.beacon_jitter_pct * 100),
        )
        try:    note = note_tmpl.format(**fmt_vars)
        except: note = note_tmpl
        try:    ws_filter = ws_filter.format(**fmt_vars)
        except: pass

        print(f"  [*] Phase: {phase} — {note[:70]}")
        raw: list = []
        used_generators: list = []

        for step in steps:
            gen_name = step.get("generator", "")
            gen_fn   = _GENERATOR_REGISTRY.get(gen_name)
            if gen_fn is None:
                print(f"  [!] Unknown generator: {gen_name} — skipping")
                continue

            src_key     = step.get("src", "pivot")
            dst_key     = step.get("dst", "c2")
            params_raw  = step.get("params", {}) or {}
            target_count= int(step.get("target_count", 3))
            t_offset    = float(params_raw.get("t_offset", 0))
            t_spacing   = float(params_raw.get("t_spacing", 30))

            # Resolve actor
            actor = attacker if src_key == "attacker" else pivot
            gw    = get_gw_mac(actor) if actor is not attacker else gw_ext
            vlan  = get_vlan(actor)

            # Resolve params
            params = {}
            for k, v in params_raw.items():
                if k in ("t_offset", "t_spacing"): continue
                params[k] = _resolve_param(k, v, profile, rng)

            # Resolve SNI / qname templates
            if "sni_template" in params:
                params["sni"] = _apply_lookalike_form(_resolve_rand(params.pop("sni_template")))
            if "qname_template" in params:
                params["qname"] = _apply_lookalike_form(_resolve_rand(params.pop("qname_template")))
                params["qtype"] = "A"

            t_call = phase_t + t_offset
            n_before = len(raw)

            # Filter params to only those accepted by the generator
            import inspect as _inspect
            try:
                _sig = _inspect.signature(gen_fn)
                _has_kwargs = any(p.kind == _inspect.Parameter.VAR_KEYWORD
                                  for p in _sig.parameters.values())
                if _has_kwargs:
                    _safe_params = params
                else:
                    _accepted = set(_sig.parameters.keys())
                    _safe_params = {k: v for k, v in params.items() if k in _accepted}
            except (ValueError, TypeError):
                _safe_params = params

            # Dispatch by dst_key
            if dst_key == "topo":
                if gen_name == "gen_dns":
                    # gen_dns has a different signature — resolve qname from params
                    qname = _safe_params.pop("qname", None) or _resolve_rand(
                        _safe_params.pop("qname_template", "{rand8}.example.com"))
                    qtype = _safe_params.pop("qtype", "A")
                    gen_fn(raw, actor, qname, qtype, t_call,
                           topo=topo, gw_mac=gw, vlan=vlan,
                           suppress_cached=_safe_params.get("suppress_cached", True))
                else:
                    gen_fn(raw, actor, t_call, topo, vlan)

            elif dst_key == "c2":
                if gen_name == "gen_tls":
                    sni = _safe_params.pop("sni", None) or _apply_lookalike_form(_resolve_rand(
                        _safe_params.pop("sni_template", "cdn-{rand6}.example.com")))
                    t_off2 = float(_safe_params.pop("t_offset", 0))
                    gen_fn(raw, actor, c2_ip, sni, t_call + t_off2,
                           gw_mac=gw, vlan=vlan)
                else:
                    gen_fn(raw, actor, c2_ip, t_call, gw_mac=gw, vlan=vlan, **_safe_params)

            elif dst_key == "dc":
                gen_fn(raw, actor, topo["dc_ip"], t_call, gw_mac=gw, vlan=vlan)

            elif dst_key == "subnet_prefix":
                gen_fn(raw, actor, ws_prefix, t_call, gw_ext)

            elif dst_key == "targets":
                for i, tgt in enumerate(targets[:target_count]):
                    gen_fn(raw, actor, tgt, t_call + i * t_spacing,
                           gw_mac=gw, vlan=vlan)

            elif dst_key.startswith("target_"):
                _idx = int(dst_key.split("_")[1])
                if _idx < len(targets):
                    gen_fn(raw, actor, targets[_idx], t_call, gw_mac=gw, vlan=vlan)

            else:
                # dst_key is a literal IP
                gen_fn(raw, actor, dst_key, t_call, gw_mac=gw, vlan=vlan, **_safe_params)

            if len(raw) > n_before and gen_name not in used_generators:
                used_generators.append(gen_name)

        if raw:
            tag(raw, phase, mitre_key, note=note, ws_filter=ws_filter,
                analyst_note=analyst, ttp=str(phase_def.get("ttp", "") or ""),
                generators=used_generators)



@dataclass
class ThreatActorProfile:
    name:str; aliases:list; origin:str; motivation:str; description:str
    references:list; beacon_protocol:str; beacon_interval_s:int
    beacon_jitter_pct:float; c2_domains:list; c2_user_agents:list
    recon_method:str; scan_speed:str; initial_access_ttp:str
    initial_access_desc:str; staging_protocol:str; persistence_mech:str
    lateral_ttp:str; lateral_desc:str; exfil_ttp:str; exfil_chunked:bool
    exfil_desc:str; phase_offsets:dict; extra_ttps:list; mitre_group_id:str

THREAT_ACTOR_PROFILES = {}

THREAT_ACTOR_PROFILES["APT29"] = ThreatActorProfile(
    name="APT29", aliases=["Cozy Bear","NOBELIUM","Midnight Blizzard"],
    origin="Russia (SVR)", motivation="Espionage — government, diplomatic, think-tank targets",
    description="SVR-linked actor. Extreme patience, LDAP recon, Golden Ticket, hour-interval HTTPS C2.",
    references=["https://www.mandiant.com/resources/apt29-domain-fronting-with-tls",
                "https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-116a"],
    beacon_protocol="https", beacon_interval_s=3600, beacon_jitter_pct=0.30,
    c2_domains=["cdn-{rand}.azureedge.net","updates.{rand}-software.com"],
    c2_user_agents=["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"],
    recon_method="passive_ldap", scan_speed="slow",
    initial_access_ttp="spearphish",
    initial_access_desc="HTML-smuggling spear-phish or Teams external invite -> Azure AD credential harvest",
    staging_protocol="https", persistence_mech="ADFS cert theft / %APPDATA% scheduled task",
    lateral_ttp="golden_ticket", lateral_desc="DCSync krbtgt hash -> Golden Ticket -> any-user impersonation",
    exfil_ttp="https", exfil_chunked=True,
    exfil_desc="Staged .zip exfil over HTTPS to cloud-provider lookalike domain in small chunks",
    phase_offsets={"recon":0.02,"initial_access":0.05,"credential_access":0.20,
                   "lateral_movement":0.35,"command_and_control":0.10,"exfiltration":0.70},
    extra_ttps=["ldap_recon","golden_ticket","dcsync"], mitre_group_id="G0016",
)
THREAT_ACTOR_PROFILES["Lazarus"] = ThreatActorProfile(
    name="Lazarus", aliases=["Hidden Cobra","ZINC","Sapphire Sleet"],
    origin="North Korea (RGB Bureau 121)",
    motivation="Financial theft + espionage. Funds regime via crypto heists.",
    description="DPRK actor combining espionage with financial crime. SMB worm propagation, SWIFT/crypto targeting.",
    references=["https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-239a"],
    beacon_protocol="https", beacon_interval_s=300, beacon_jitter_pct=0.15,
    c2_domains=["{rand}-update.com","cdn-{rand}.download"],
    c2_user_agents=["Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:68.0) Gecko/20100101 Firefox/68.0"],
    recon_method="active_scan", scan_speed="fast",
    initial_access_ttp="trojanized_update",
    initial_access_desc="Trojanized software update or job-offer spear-phish (LinkedIn -> weaponized Office doc)",
    staging_protocol="smb", persistence_mech="Registry run key + DLL sideloading",
    lateral_ttp="eternalblue_then_pth", lateral_desc="EternalBlue for unpatched hosts; PTH for patched",
    exfil_ttp="https", exfil_chunked=False,
    exfil_desc="Bulk compressed archives over HTTPS to actor-controlled IP (residential proxy)",
    phase_offsets={"recon":0.01,"initial_access":0.03,"exploitation":0.10,
                   "credential_access":0.15,"lateral_movement":0.20,"command_and_control":0.08,"exfiltration":0.50},
    extra_ttps=["smb_propagation"], mitre_group_id="G0032",
)
THREAT_ACTOR_PROFILES["FIN7"] = ThreatActorProfile(
    name="FIN7", aliases=["Carbanak","Sangria Tempest","ELBRUS"],
    origin="Russia/Ukraine (criminal)", motivation="Financial — POS theft, ransomware, bank fraud",
    description="Criminal group targeting retail/hospitality POS systems. Cobalt Strike + Carbanak RAT.",
    references=["https://www.mandiant.com/resources/fin7-shim-databases-persistence"],
    beacon_protocol="https", beacon_interval_s=60, beacon_jitter_pct=0.15,
    c2_domains=["{rand}.s3.amazonaws.com","api.{rand}-analytics.com"],
    c2_user_agents=["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"],
    recon_method="active_scan", scan_speed="normal",
    initial_access_ttp="spearphish_macro",
    initial_access_desc="Macro-enabled Word doc or JS dropper via fake invoice / job lure",
    staging_protocol="https", persistence_mech="Cobalt Strike beacon + scheduled task + DLL shim",
    lateral_ttp="pth", lateral_desc="PTH after Mimikatz -> target payment processing systems",
    exfil_ttp="https", exfil_chunked=True,
    exfil_desc="Card data via Carbanak POST; large dumps via HTTPS to S3/Azure Blob",
    phase_offsets={"recon":0.03,"initial_access":0.05,"credential_access":0.25,
                   "lateral_movement":0.35,"command_and_control":0.08,"exfiltration":0.65},
    extra_ttps=["pos_recon"], mitre_group_id="G0046",
)
THREAT_ACTOR_PROFILES["VoltTyphoon"] = ThreatActorProfile(
    name="VoltTyphoon", aliases=["Vanguard Panda","Dev-0391","Bronze Silhouette"],
    origin="China (MSS)", motivation="Critical infrastructure pre-positioning (OT/ICS)",
    description="LOLBin-only actor. No malware dropped. Routes through SOHO proxies. 2-hour DNS beacons.",
    references=["https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a"],
    beacon_protocol="dns", beacon_interval_s=7200, beacon_jitter_pct=0.50,
    c2_domains=["{rand}.{rand}.com"], c2_user_agents=[],
    recon_method="passive_ldap", scan_speed="slow",
    initial_access_ttp="vpn_exploit",
    initial_access_desc="VPN appliance exploit (Fortinet CVE-2022-40684, Cisco IOS XE) — no phishing",
    staging_protocol="smb", persistence_mech="ntdsutil Kerberos ticket + LOLBin scheduled task",
    lateral_ttp="wmi_lolbin", lateral_desc="WMI remote exec — no tools dropped, in-memory only",
    exfil_ttp="dns_tunnel", exfil_chunked=True,
    exfil_desc="Minimal slow DNS TXT tunneling routed through SOHO proxy chain",
    phase_offsets={"recon":0.01,"initial_access":0.02,"credential_access":0.15,
                   "lateral_movement":0.30,"command_and_control":0.05,"exfiltration":0.80},
    extra_ttps=["wmi_exec","lolbin_recon","dcsync"], mitre_group_id="G1017",
)
THREAT_ACTOR_PROFILES["LAPSUS"] = ThreatActorProfile(
    name="LAPSUS$", aliases=["DEV-0537","Strawberry Tempest"],
    origin="South America / UK (criminal)", motivation="Financial extortion + notoriety",
    description="MFA fatigue + insider recruitment. No malware. Targets identity providers + source code.",
    references=["https://www.microsoft.com/security/blog/2022/03/22/dev-0537-criminal-actor-targeting-organizations-for-data-exfiltration-and-destruction/"],
    beacon_protocol="https", beacon_interval_s=30, beacon_jitter_pct=0.05,
    c2_domains=["ngrok.io","{rand}.ngrok.app"],
    c2_user_agents=["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"],
    recon_method="passive_ldap", scan_speed="fast",
    initial_access_ttp="mfa_fatigue",
    initial_access_desc="MFA push-bomb: stolen credential + repeated Authenticator pushes until approved",
    staging_protocol="https", persistence_mech="OAuth app registration + device enrollment",
    lateral_ttp="stolen_session_token", lateral_desc="Stolen OAuth tokens bypass MFA across cloud services",
    exfil_ttp="https", exfil_chunked=False,
    exfil_desc="Bulk git clone + SharePoint download + Confluence export over HTTPS",
    phase_offsets={"recon":0.01,"initial_access":0.02,"credential_access":0.05,
                   "lateral_movement":0.10,"command_and_control":0.03,"exfiltration":0.20},
    extra_ttps=["mfa_push_flood","graph_api_recon"], mitre_group_id="G1004",
)


def _uuid_bytes_le(u: str) -> bytes:
    """A DCE/RPC interface UUID as it appears in a bind (first three fields little-endian)."""
    import uuid as _u
    return _u.UUID(u).bytes_le


def gen_ldap_recon(pkts, attacker, off, topo, vlan=0):
    """Quiet LDAP enumeration (APT29/VoltTyphoon — no port scan noise)."""
    t=off; dc=topo["dc_ip"]; dc_mac=topo.get("dc_mac","00:50:56:aa:bb:cc"); tagged=[]
    if _ev.on("ldaps"):
        _ev.detail("port", "636 (LDAPS)")
        for i in range(5):
            cur = t + i * random.uniform(2.0, 8.0)
            _tls_session(pkts, attacker, dc, f"{_name_of(dc, topo) or 'dc01'}", cur, dc_mac, vlan,
                         port=636, version=12, kind="internal",
                         up=random.randint(120, 260), down=random.randint(800, 2800), tagged=tagged)
        return tagged
    queries=[b"(&(objectCategory=group)(cn=Domain Admins))",
             b"(&(objectClass=user)(servicePrincipalName=*)(!(samAccountName=krbtgt)))",
             b"(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))",
             b"(objectClass=trustedDomain)", b"(&(adminCount=1)(objectClass=user))"]
    for i,filt in enumerate(queries):
        sp=random.randint(49152,65535); cur=t+i*random.uniform(2.0,8.0)
        sc,ss,_wc,_ws=_tcp_hs(pkts,attacker.ip,dc,sp,389,cur,attacker,dc_mac,vlan)
        req=(b"\x30\x84\x00\x00\x00\x60\x02\x01\x01\x63\x84\x00\x00\x00\x57"
             b"\x04\x00\x0a\x01\x02\x0a\x01\x03\x02\x02\x03\xe8\x02\x01\x00"
             b"\x01\x01\x00"+b"\xa4"+bytes([len(filt)])+filt+b"\x30\x00")
        rp=(_eth(attacker.mac,dc_mac,vlan)/_ip(attacker.ip,dc,attacker.os_ttl)/
            TCP(sport=sp,dport=389,flags="PA",seq=sc,ack=ss,window=_tcp_window(attacker.os_ttl))/Raw(load=req))
        rp.time=cur+.05; pkts.append(rp); tagged.append(rp); sc+=len(req)
        resp=bytes(random.randint(0,255) for _ in range(random.randint(800,2800)))
        rr=(_eth(dc_mac,attacker.mac,vlan)/_ip(dc,attacker.ip,_external_ttl(128,2))/
            TCP(sport=389,dport=sp,flags="PA",seq=ss,ack=sc,window=_tcp_window(64))/Raw(load=resp))
        rr.time=cur+jit(.080); pkts.append(rr); tagged.append(rr); ss+=len(resp)
        _tcp_fin(pkts,attacker.ip,dc,sp,389,sc,ss,cur+.5,attacker,dc_mac,vlan)
    return tagged


def gen_dcsync(pkts, attacker, dc_ip, off, gw_mac="", vlan=0):
    """DCSync: endpoint mapper lookup for DRSUAPI on TCP 135, then a Kerberos-authenticated,
    sealed DRSUAPI session (DRSBind, DRSGetNCChanges, DRSUnbind) on the dynamic port."""
    dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    port = random.randint(49664, 49690)
    epm = _wire.TcpConv(_g(), pkts, attacker, dc_ip, 135, off, dm, vlan, tagged=tagged)
    epm.c(_wire.rpc_bind(_wire.EPM_UUID, 3, call_id=2, ndr64=False), gap=random.uniform(0.0005, 0.003))
    epm.s(_wire.rpc_bind_ack("135", call_id=2, ndr64=False))
    epm.c(_wire.rpc_request(3, _wire.epm_map_req(_wire.DRSUAPI_UUID, 4), call_id=2))
    epm.s(_wire.rpc_response(_wire.epm_map_resp(_wire.DRSUAPI_UUID, 4, port, dc_ip), call_id=2))
    epm.close(gap=random.uniform(0.001, 0.01))
    guid = str(uuid.UUID(int=random.getrandbits(128)))
    tkt = _wire.krb_ticket(REALM, ("E3514235-4B06-11D1-AB04-00C04FC2DCD2", f"{guid}/{DOMAIN}"),
                           _wire.KRB_AES256, 7, 1050)
    ap = _wire.gss_krb5(_wire.krb_ap_req(tkt, options=0x20000000), b"\x01\x00")
    drs = _wire.TcpConv(_g(), pkts, attacker, dc_ip, port, epm.t + random.uniform(0.002, 0.02), dm,
                        vlan, tagged=tagged)
    drs.c(_wire.rpc_bind(_wire.DRSUAPI_UUID, 4, call_id=2, auth=ap), gap=random.uniform(0.0005, 0.003))
    drs.s(_wire.rpc_bind_ack(str(port), call_id=2, auth=_wire.gss_krb5(_wire.krb_ap_rep(), b"\x02\x00")))
    drs.c(_wire.rpc_request(0, _wire.rand_bytes(60), call_id=3, sealed=True))
    drs.s(_wire.rpc_response(_wire.rand_bytes(172), call_id=3, sealed=True))
    drs.c(_wire.rpc_request(3, _wire.rand_bytes(random.randint(180, 260)), call_id=4, sealed=True),
          gap=random.uniform(0.002, 0.02))
    drs.s(_wire.rpc_response(_wire.rand_bytes(random.randint(3600, 4100)), call_id=4, sealed=True),
          gap=random.uniform(0.05, 0.25))
    drs.c(_wire.rpc_request(1, _wire.rand_bytes(20), call_id=5, sealed=True))
    drs.s(_wire.rpc_response(_wire.rand_bytes(24), call_id=5, sealed=True))
    drs.close(gap=random.uniform(0.01, 0.2))
    return tagged


def gen_wmi_exec(pkts, attacker, target_ip, off, gw_mac="", vlan=0):
    """WMI remote execution (VoltTyphoon LOLBin — no files dropped)."""
    t=off; dm=gw_mac or "ff:ff:ff:ff:ff:ff"; tagged=[]
    sp1=random.randint(49152,65535)
    sc1,ss1,_wc,_ws=_tcp_hs(pkts,attacker.ip,target_ip,sp1,135,t,attacker,dm,vlan)
    # DCE/RPC bind to IRemoteSCMActivator (DCOM remote activation, how WMI starts remotely)
    ctx_item=(b"\x00\x00\x01\x00"+_uuid_bytes_le("000001a0-0000-0000-c000-000000000046")+
              b"\x00\x00\x00\x00"+_uuid_bytes_le("8a885d04-1ceb-11c9-9fe8-08002b104860")+
              b"\x02\x00\x00\x00")
    epm=(b"\x05\x00\x0b\x03\x10\x00\x00\x00"+struct.pack("<H",16+12+len(ctx_item))+
         b"\x00\x00\x01\x00\x00\x00"
         b"\xb8\x10\xb8\x10\x00\x00\x00\x00\x01\x00\x00\x00"+ctx_item)
    ep=(_eth(attacker.mac,dm,vlan)/_ip(attacker.ip,target_ip,attacker.os_ttl)/
        TCP(sport=sp1,dport=135,flags="PA",seq=sc1,ack=ss1,window=_tcp_window(attacker.os_ttl))/Raw(load=epm))
    ep.time=t+.05; pkts.append(ep); tagged.append(ep); sc1+=len(epm)
    dyn=random.randint(49152,65535)
    er=(_eth(dm,attacker.mac,vlan)/_ip(target_ip,attacker.ip,_external_ttl(128,1))/
        TCP(sport=135,dport=sp1,flags="PA",seq=ss1,ack=sc1,window=_tcp_window(64))/
        Raw(load=b"\x05\x00\x0c\x03\x10\x00\x00\x00\x3c\x00\x00\x00"
                 b"\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00"
                 +struct.pack(">H",dyn)+bytes(20)))
    er.time=t+jit(.030); pkts.append(er); tagged.append(er)
    _tcp_fin(pkts,attacker.ip,target_ip,sp1,135,sc1,ss1+28,t+.2,attacker,dm,vlan)
    sp2=random.randint(49152,65535)
    sc2,ss2,_wc,_ws=_tcp_hs(pkts,attacker.ip,target_ip,sp2,dyn,t+.3,attacker,dm,vlan)
    cmd=b"powershell.exe -NoP -NonI -W Hidden -Enc "+_entropy_bytes(88,6.5)
    wmi=(b"\x05\x00\x00\x03\x10\x00\x00\x00\x90\x00\x00\x00\x01\x00\x00\x00"
         b"\x78\x00\x00\x00\x00\x00\x06\x00"+struct.pack("<H",len(cmd))+bytes(2)+cmd+bytes(20))
    wp=(_eth(attacker.mac,dm,vlan)/_ip(attacker.ip,target_ip,attacker.os_ttl)/
        TCP(sport=sp2,dport=dyn,flags="PA",seq=sc2,ack=ss2,window=_tcp_window(attacker.os_ttl))/Raw(load=wmi))
    wp.time=t+.35; pkts.append(wp); tagged.append(wp); sc2+=len(wmi)
    wr=(_eth(dm,attacker.mac,vlan)/_ip(target_ip,attacker.ip,_external_ttl(128,1))/
        TCP(sport=dyn,dport=sp2,flags="PA",seq=ss2,ack=sc2,window=_tcp_window(64))/
        Raw(load=b"\x05\x00\x02\x03\x10\x00\x00\x00\x1c\x00\x00\x00"
                 b"\x01\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
    wr.time=t+jit(.080); pkts.append(wr); tagged.append(wr)
    _tcp_fin(pkts,attacker.ip,target_ip,sp2,dyn,sc2,ss2+28,t+.8,attacker,dm,vlan)
    return tagged


def gen_mfa_fatigue(pkts, attacker, target_ip, off, gw_mac="", vlan=0):
    """MFA push-bomb attack (LAPSUS$ signature): repeated Azure AD sign-in sessions."""
    t = off; dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    lo, hi = 3.0, 12.0
    if _ev.on("mfa-slow"):
        lo, hi = 120.0, 180.0; _ev.detail("pace", "2-3 min between pushes")
    for i in range(random.randint(8, 15)):
        cur = t + i * random.uniform(lo, hi)
        _tls_session(pkts, attacker, target_ip, "login.microsoftonline.com", cur, dm, vlan,
                     version=13, up=random.randint(600, 1600), down=random.randint(200, 600),
                     tagged=tagged)
    return tagged


def _client_hello(sni: bytes) -> bytes:
    """A well-formed TLS 1.3 ClientHello record carrying one server_name extension."""
    rand=bytes(random.randint(0,255) for _ in range(32))
    sid=bytes(random.randint(0,255) for _ in range(32))
    name=struct.pack(">BH",0,len(sni))+sni
    ext_sni=b"\x00\x00"+struct.pack(">H",len(name)+2)+struct.pack(">H",len(name))+name
    exts=ext_sni+b"\x00\x2b\x00\x03\x02\x03\x04"          # supported_versions: TLS 1.3
    body=(b"\x03\x03"+rand+b"\x20"+sid+b"\x00\x04\x13\x01\x13\x03\x01\x00"+
          struct.pack(">H",len(exts))+exts)
    hs=b"\x01"+len(body).to_bytes(3,"big")+body
    return b"\x16\x03\x01"+struct.pack(">H",len(hs))+hs


def gen_slow_dns_c2(pkts, attacker, off, topo, vlan=0,
                    interval_s=7200, jitter_pct=0.50, count=3):
    """Slow DNS TXT C2 (VoltTyphoon/APT29 low-and-slow)."""
    import base64
    tagged=[]; dc=topo["dc_ip"]
    base_dom = "telemetry.update-service.net"
    qt = "TXT"
    if _ev.on("dns-cname-queries"):
        qt = "CNAME"; _ev.detail("qtype", "CNAME")
    mode = ("short" if _ev.on("dns-short-labels") else
            "hex" if _ev.on("dns-hex-labels") else "base32")
    if mode == "short": _ev.detail("labels", "4-5 short labels")
    if mode == "hex": _ev.detail("encoding", "hex")
    for i in range(count):
        jit_s=random.uniform(-jitter_pct,jitter_pct)*interval_s
        cur=off+i*interval_s+jit_s; sp=random.randint(49152,65535)
        if mode == "short":
            pre=".".join(_dns_tunnel_label(random.randint(10,14)) for _ in range(random.randint(4,5)))
        elif mode == "hex":
            pre=_dns_hex_label(random.randint(15,25))
        else:
            pre=_dns_tunnel_label(random.randint(15,25))
        dom=f"{pre}.{base_dom}"
        q=(_eth(attacker.mac,"ff:ff:ff:ff:ff:ff",vlan)/_ip(attacker.ip,dc,attacker.os_ttl)/
           UDP(sport=sp,dport=53)/DNS(id=random.randint(1,65535),rd=1,qd=DNSQR(qname=dom,qtype=qt)))
        q.time=cur; pkts.append(q); tagged.append(q)
        if qt=="CNAME":
            ans=DNSRR(rrname=dom,type="CNAME",ttl=0,rdata=(_dns_tunnel_label(random.randint(20,40))+"."+base_dom).encode())
        else:
            txt=base64.b64encode(_entropy_bytes(random.randint(20,60),6.0)).decode()
            ans=DNSRR(rrname=dom,type="TXT",ttl=0,rdata=txt.encode())
        r=(_eth("ff:ff:ff:ff:ff:ff",attacker.mac,vlan)/_ip(dc,attacker.ip,64)/
           UDP(sport=53,dport=sp)/
           DNS(id=q[DNS].id,qr=1,rd=1,ra=1,qd=DNSQR(qname=dom,qtype=qt),an=ans))
        r.time=cur+_dns_response_latency(dom); pkts.append(r); tagged.append(r)
    return tagged


def gen_c2_https_slow(pkts, attacker, c2_ip, off, gw_mac="", vlan=0,
                      interval_s=3600, jitter_pct=0.30, count=4, ua=""):
    """Long-interval HTTPS C2 beacon (APT29/FIN7 patient variant): TLS 1.2 to a server with
    a self-signed certificate, a small check-in and a small tasking response."""
    t = off; dm = gw_mac or "ff:ff:ff:ff:ff:ff"; tagged = []
    sni = random.choice(["cdn-updates.azureedge.net", "telemetry.microsoft.com", "api.software-updates.io"])
    port = 443
    prof = None
    if _ev.on("c2-domain-rotation"):
        sni = f"cdn-{_dns_label(8)}.azureedge.net"; _ev.detail("sni", sni)
    if _ev.on("c2-no-sni"):
        sni = ""; _ev.detail("sni", "(none)")
    if _ev.on("c2-port-8443"):
        port = 8443; _ev.detail("port", 8443)
    if _ev.on("c2-go-tls-client"):
        prof = "go"; _ev.detail("ja", "Go crypto/tls ClientHello")
    for i in range(count):
        jit_s = random.uniform(-jitter_pct, jitter_pct) * interval_s
        cur = t + i * interval_s + jit_s
        _tls_session(pkts, attacker, c2_ip, sni, cur, dm, vlan, version=12, kind="self",
                     up=random.randint(220, 480), down=random.randint(180, 520), tagged=tagged,
                     alpn=["http/1.1"], port=port, profile=prof)
    return tagged


# ── Shared builders for the Kerberos, SMB2 and TLS generators ────────────────

_krb_tgts: dict = {}      # host ip -> TGT bytes from its last AS-REP
_HOST_NAMES: dict = {}    # ip -> fqdn, filled by build_topology


def _g():
    return sys.modules[__name__]


def _name_of(ip: str, topo: dict = None):
    if topo and ip in (topo.get("names") or {}):
        return topo["names"][ip]
    if ip in _HOST_NAMES:
        return _HOST_NAMES[ip]
    if topo:
        if ip == topo.get("dc_ip"):
            return f"dc01.{DOMAIN}"
        if ip == topo.get("file_svr_ip"):
            return f"filesvr.{DOMAIN}"
    return None


def _is_internal(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _file_bytes(n: int, text: bool) -> bytes:
    if not text:
        return _entropy_bytes(n, 7.6)
    words = (b"Set-Location Get-ChildItem Write-Host $env:USERNAME net use \\\\filesvr if exist "
             b"goto :eof [General] Version=12 echo off rem copy /Y Path= Value Report Total Q4 "
             b"Department Budget").split()
    out = bytearray()
    while len(out) < n:
        out += b" ".join(random.choice(words) for _ in range(random.randint(3, 9))) + b"\r\n"
    return bytes(out[:n])


def _fake_pe(n: int) -> bytes:
    """A structurally valid PE32+ executable of about n bytes (headers, three sections)."""
    dos = (b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00\xb8" + bytes(7) + b"\x40"
           + bytes(35) + struct.pack("<I", 0xF8))
    stub = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$"
    head = dos + stub
    head += bytes(0xF8 - len(head))
    body = max(0x600, (n - 0x400) // 0x200 * 0x200)
    sizes = [body // 0x200 * 0x200 * 6 // 10 // 0x200 * 0x200]
    sizes.append((body - sizes[0]) // 2 // 0x200 * 0x200)
    sizes.append(body - sizes[0] - sizes[1])
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 3, random.randint(1_400_000_000, 1_700_000_000),
                                       0, 0, 0xF0, 0x22)
    rvas, raw, rva = [], 0x400, 0x1000
    for sz in sizes:
        rvas.append((rva, raw, sz))
        rva += (sz + 0xFFF) // 0x1000 * 0x1000
        raw += sz
    opt = struct.pack("<HBBIIIII", 0x20B, 14, 0, sizes[0], sizes[1] + sizes[2], 0, 0x1000 + 0x40, 0x1000)
    opt += struct.pack("<QIIHHHHHHIIIIHHQQQQII", 0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, rva,
                       0x400, 0, 3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += bytes(16 * 8)
    secs = b""
    for name, (va, ptr, sz), ch in zip((b".text", b".rdata", b".data"), rvas,
                                       (0x60000020, 0x40000040, 0xC0000040)):
        secs += struct.pack("<8sIIIIIIHHI", name, sz, va, sz, ptr, 0, 0, 0, 0, ch)
    hdr = head + coff + opt + secs
    hdr += bytes(0x400 - len(hdr))
    return hdr + _entropy_bytes(sizes[0], 6.2) + _entropy_bytes(sizes[1], 4.8) + _entropy_bytes(sizes[2], 3.5)


def _smb_session_id() -> int:
    return (random.randint(0x1000, 0x7FFF) << 32) | random.randint(0x10, 0xFFFF)


def _smb_open(pkts, host, server_ip, server_name, t, dm, vlan, tagged=None):
    conv = _wire.TcpConv(_g(), pkts, host, server_ip, 445, t, dm, vlan, tagged=tagged)
    smb = _wire.Smb2(t)
    conv.c(smb.negotiate_req(server_name), gap=random.uniform(0.0002, 0.002))
    conv.s(smb.negotiate_resp(conv.t))
    return conv, smb


def _smb_auth_kerberos(conv, smb, host, server_name):
    tkt = _wire.krb_ticket(REALM, ("cifs", server_name), _wire.KRB_AES256, random.choice([2, 3, 5]),
                           random.randint(900, 1100))
    ap = _wire.gss_krb5(_wire.krb_ap_req(tkt, options=0x20000000), b"\x01\x00")
    tok = _wire.spnego_init([_wire.OID_MS_KRB5, _wire.OID_KRB5, _wire.OID_NEGOEX, _wire.OID_NTLMSSP], ap)
    conv.c(smb.session_setup_req(tok), gap=random.uniform(0.0005, 0.004))
    smb.session = _smb_session_id()
    rep = _wire.gss_krb5(_wire.krb_ap_rep(), b"\x02\x00")
    smb.signed = True
    conv.s(smb.session_setup_resp(_wire.spnego_resp(0, _wire.OID_MS_KRB5, rep)))


def _smb_tree(conv, smb, path, pipe):
    conv.c(smb.tree_connect_req(path), gap=random.uniform(0.0003, 0.003))
    conv.s(smb.tree_connect_resp(pipe))


def _smb_pipe_bind(conv, smb, pipe, iface, ver, sec_addr):
    conv.c(smb.create_req(pipe, access=0x0012019F, disposition=1, options=0x00400040, share=7, attrs=0))
    resp, fid = smb.create_resp(conv.t, attrs=0)
    conv.s(resp)
    bind = _wire.rpc_bind(iface, ver, call_id=1)
    conv.c(smb.write_req(fid, bind), gap=random.uniform(0.0002, 0.002))
    conv.s(smb.write_resp(len(bind)))
    ack = _wire.rpc_bind_ack(sec_addr, call_id=1)
    conv.c(smb.read_req(fid, 1024), gap=random.uniform(0.0001, 0.001))
    conv.s(smb.read_resp(ack))
    return fid


def _smb_rpc_call(conv, smb, fid, opnum, stub, resp_stub, call_id):
    req = _wire.rpc_request(opnum, stub, call_id)
    conv.c(smb.ioctl_req(fid, _wire.FSCTL_PIPE_TRANSCEIVE, req), gap=random.uniform(0.0005, 0.01))
    conv.s(smb.ioctl_resp(fid, _wire.FSCTL_PIPE_TRANSCEIVE, _wire.rpc_response(resp_stub, call_id)))


def _tls_session(pkts, host, server_ip, sni, t, dm, vlan, port=443, profile=None, version=None,
                 kind=None, alpn=None, server_alpn=None, up=0, down=0, resume=None, close=True,
                 tagged=None, tickets=2):
    """One TLS conversation. version 13 or 12 (default: by server), kind public/internal/self
    (certificate issuer), resume: a TLS 1.3 ticket for PSK resumption. Returns the TcpConv,
    with .tls13 set, so callers can add application data and close it themselves."""
    internal = _is_internal(server_ip)
    if kind is None:
        kind = "internal" if internal else "public"
    if profile is None:
        profile = "chrome" if random.random() < 0.7 else "schannel"
    if resume is not None:
        version = 13
    if version is None:
        version = 12 if (internal and random.random() < 0.6) or random.random() < 0.2 else 13
    conv = _wire.TcpConv(_g(), pkts, host, server_ip, port, t, dm, vlan,
                         server_ttl=128 if internal else _external_ttl(64),
                         rtt=random.uniform(0.0004, 0.003) if internal else random.uniform(0.008, 0.06),
                         tagged=tagged, server_os_ttl=128 if internal else 64)
    conv.tls13 = version == 13
    early = resume is not None and random.random() < 0.3
    ch, sid = _wire.client_hello(sni, profile, alpn=alpn, psk=resume, early_data=early)
    conv.c(ch, gap=random.uniform(0.0002, 0.002))
    if version == 13:
        if early:
            conv.c(_wire.CCS + _wire.tls_record(23, _wire.rand_bytes(random.randint(200, 800))))
        chain = [] if resume is not None else _wire.CERTS.chain(sni, t, kind, DOMAIN)
        flight = (_wire.server_hello_13(sid, random.choice([0x1301, 0x1302]), psk=resume is not None)
                  + _wire.CCS)
        if resume is not None:
            flight += _wire.tls_record(23, _wire.rand_bytes(random.choice([25, 41]))) + \
                _wire.tls_record(23, _wire.rand_bytes(53))
        else:
            flight += _wire.tls13_server_flight(sum(len(c) + 3 for c in chain) + 4)
        conv.s(flight, gap=conv.rtt + random.uniform(0.0005, 0.01))
        fin = (b"" if early else _wire.CCS) + _wire.tls_record(23, _wire.rand_bytes(53))
        conv.c(fin + (_wire.tls_app(up, True) if up else b""))
        if tickets and resume is None:
            conv.s(_wire.tls13_tickets(tickets) + (_wire.tls_app(down, True) if down else b""))
            _tls_session_tickets[(host.ip, server_ip)] = (_wire.rand_bytes(random.choice([192, 208, 224])),
                                                         t + random.randint(3600, 86400), sni)
        elif down:
            conv.s(_wire.tls_app(down, True))
    else:
        chain = _wire.CERTS.chain(sni, t, kind, DOMAIN)
        suite = 0xC02F if profile == "schannel" or random.random() < 0.7 else 0xC030
        offered = alpn if alpn is not None else ["h2", "http/1.1"]
        chosen = server_alpn or (random.choice(offered) if offered else None)
        flight = (_wire.server_hello_12(sid, suite, alpn=chosen)
                  + _wire.tls_certificate_12(chain) + _wire.tls_server_kx_12() + _wire.tls_server_done_12())
        conv.s(flight, gap=conv.rtt + random.uniform(0.0005, 0.01))
        conv.c(_wire.tls_client_kx_12() + _wire.CCS + _wire.tls_finished_12())
        conv.s(_wire.tls_new_ticket_12() + _wire.CCS + _wire.tls_finished_12())
        if up:
            conv.c(_wire.tls_app(up, False))
        if down:
            conv.s(_wire.tls_app(down, False))
    if close:
        conv.close(gap=random.uniform(0.05, 0.6))
    return conv


def build_threat_actor_chain(labeled, attacker, pivot, targets, topo,
                             attack_ctx, profile, abs_t, get_gw_mac, get_vlan,
                             c2_ip, ws_prefix, gw_ext, rng):
    """Execute a threat actor profile TTP chain against the topology."""

    def tag(raw_pkts, phase, ttp_key, note="", ws_filter="", analyst_note="", behaviors=None):
        ttp=MITRE_TAGS.get(ttp_key,""); srcs=set(); dsts=set(); protos=set()
        ev_used, ev_detail = _ev.take_step()
        for p in raw_pkts:
            if p.haslayer("IP"): srcs.add(p["IP"].src); dsts.add(p["IP"].dst)
            if p.haslayer("TCP"):    protos.add(f"TCP/{min(p['TCP'].dport,p['TCP'].sport)}")
            elif p.haslayer("UDP"):  protos.add(f"UDP/{min(p['UDP'].dport,p['UDP'].sport)}")
            elif p.haslayer("ICMP"): protos.add("ICMP")
            labeled.append(LabeledPacket(p,label="malicious",phase=phase,ttp=ttp,
                src_ip=p["IP"].src if p.haslayer("IP") else "",
                dst_ip=p["IP"].dst if p.haslayer("IP") else "",
                proto=next(iter(protos),""), evasion="+".join(ev_used)))
        if attack_ctx and raw_pkts:
            attack_ctx.events.append(AttackEvent(
                timestamp=float(raw_pkts[0].time),phase=phase,ttp=ttp,
                description=note,src_ip=", ".join(sorted(srcs)[:3]),
                dst_ip=", ".join(sorted(dsts)[:4]),proto=", ".join(sorted(protos)[:3]),
                pkt_count=len(raw_pkts),wireshark_filter=ws_filter,analyst_notes=analyst_note,
                behaviors=behaviors or [_det.KEY_BEHAVIOR.get(ttp_key, ttp_key)],
                observed=_det.observe(raw_pkts), evasion=ev_used, evasion_detail=ev_detail))

    offs=profile.phase_offsets
    def pt(k,fb=0.1): return abs_t(offs.get(k,fb)*1800)
    if attack_ctx: attack_ctx.threat_actor=profile.name
    print(f"  [*] Actor: {profile.name} ({', '.join(profile.aliases[:2])})")
    print(f"  [*] Origin: {profile.origin}")

    # Recon
    if profile.recon_method=="passive_ldap":
        print("  [*] Recon: Passive LDAP (quiet)")
        raw=[]; gen_ldap_recon(raw,attacker,pt("recon",0.02),topo,get_vlan(attacker))
        tag(raw,"recon","ldap_recon",
            note=f"{profile.name} LDAP recon: admin enum, Kerberoastable SPNs, domain trusts, delegation",
            ws_filter=f"ldap and ip.src=={attacker.ip}",
            analyst_note="Quiet LDAP: rapid SearchRequests for (adminCount=1), (servicePrincipalName=*) "
                         "etc from single workstation. BloodHound/SharpHound signature. No port scan.")
    else:
        print("  [*] Recon: Active scan")
        raw=[]; gen_icmp_sweep(raw,attacker,ws_prefix,pt("recon",0.02),gw_ext)
        tag(raw,"recon","icmp_sweep",note=f"{profile.name} ICMP sweep {ws_prefix}0/24",
            ws_filter=f"icmp and ip.src=={attacker.ip}")
        for i,tgt in enumerate(targets[:3]):
            raw=[]; gen_nmap_syn(raw,attacker,tgt,pt("recon",0.02)+20+i*12,gw_ext)
            tag(raw,"recon","nmap_syn",note=f"{profile.name} SYN scan {tgt}",
                ws_filter=f"tcp.flags.syn==1 and ip.src=={attacker.ip} and ip.dst=={tgt}")

    # Initial access
    print(f"  [*] Initial access: {profile.initial_access_desc[:60]}")
    if profile.initial_access_ttp in ("spearphish","spearphish_macro"):
        raw=[]
        _phish = _apply_lookalike_form(f"docs.sharepoint-{_dns_label(6)}.com")
        gen_dns(raw,pivot,_phish,"A",
                pt("initial_access",0.05),topo=topo,gw_mac=get_gw_mac(pivot),
                vlan=get_vlan(pivot),suppress_cached=False)
        gen_tls(raw,pivot,c2_ip,_phish,
                pt("initial_access",0.05)+0.5,gw_mac=get_gw_mac(pivot),vlan=get_vlan(pivot))
        tag(raw,"initial_access",
            "spearphish_attachment" if profile.initial_access_ttp=="spearphish_macro" else "spearphish_link",
            behaviors=["dns_lookup","tls_session"],
            note=f"{profile.name} spear-phish -> lookalike SharePoint domain -> HTTPS payload",
            ws_filter=f"ssl and ip.dst=={c2_ip} and ip.src=={pivot.ip}",
            analyst_note="Spear-phish: DNS for lookalike domain then immediate HTTPS. "
                         "New domain + large download from workstation.")
    elif profile.initial_access_ttp=="mfa_fatigue":
        print("  [*] Initial access: MFA push-bomb")
        raw=[]; gen_mfa_fatigue(raw,attacker,c2_ip,pt("initial_access",0.02),gw_ext,0)
        tag(raw,"initial_access","mfa_fatigue",
            note=f"{profile.name} MFA push-bomb: 8-15 auth attempts to Azure AD",
            ws_filter=f"ssl and ip.src=={attacker.ip} and ip.dst=={c2_ip}",
            analyst_note="Rapid repeated HTTPS POST to login.microsoftonline.com/okta. "
                         ">5 attempts from same IP in 10 min = alert.")
    else:
        raw=[]; gen_tls(raw,attacker,c2_ip,f"update-{_dns_label(5)}.com",
                        pt("initial_access",0.03),gw_mac=gw_ext,vlan=0)
        tag(raw,"initial_access",
            "supply_chain" if profile.initial_access_ttp=="trojanized_update" else "exploit_public",
            behaviors=["tls_session"],
            note=f"{profile.name}: {profile.initial_access_desc[:80]}",
            ws_filter=f"ssl and ip.src=={attacker.ip}")

    # C2
    print(f"  [*] C2: {profile.beacon_protocol.upper()} {profile.beacon_interval_s}s ±{int(profile.beacon_jitter_pct*100)}%")
    if profile.beacon_protocol=="dns":
        raw=[]; gen_slow_dns_c2(raw,pivot,pt("command_and_control",0.08),topo,
            vlan=get_vlan(pivot),interval_s=min(profile.beacon_interval_s,600),
            jitter_pct=profile.beacon_jitter_pct,count=4)
        tag(raw,"command_and_control","dns_tunnel",behaviors=["slow_dns_c2"],
            note=f"{profile.name} slow DNS C2: TXT at {profile.beacon_interval_s}s ±{int(profile.beacon_jitter_pct*100)}%",
            ws_filter=f"dns.qry.type==16 and ip.src=={pivot.ip}",
            analyst_note="Infrequent TXT beacons evade volumetric. "
                         "Correlate across 12+ hours. ML periodicity detection required.")
    else:
        ua=rng.choice(profile.c2_user_agents) if profile.c2_user_agents else ""
        raw=[]; gen_c2_https_slow(raw,pivot,c2_ip,pt("command_and_control",0.08),
            gw_mac=get_gw_mac(pivot),vlan=get_vlan(pivot),
            interval_s=min(profile.beacon_interval_s,900),
            jitter_pct=profile.beacon_jitter_pct,count=5,ua=ua)
        tag(raw,"command_and_control","http_c2",behaviors=["https_c2"],
            note=f"{profile.name} HTTPS beacon {profile.beacon_interval_s}s ±{int(profile.beacon_jitter_pct*100)}% to {c2_ip}",
            ws_filter=f"ssl and ip.src=={pivot.ip} and ip.dst=={c2_ip}",
            analyst_note=f"Long interval beacon. Use ML periodicity or hunt "
                         f"low-prevalence domains with regular call-home pattern.")

    # Credential access
    print("  [*] Credential access")
    if "dcsync" in profile.extra_ttps:
        print("       -> DCSync")
        raw=[]; gen_dcsync(raw,pivot,topo["dc_ip"],pt("credential_access",0.20),
                           get_gw_mac(pivot),get_vlan(pivot))
        tag(raw,"credential_access","dcsync",
            note=f"{profile.name} DCSync DRSGetNCChanges -> krbtgt hash -> Golden Ticket capability",
            ws_filter=f"dcerpc and ip.src=={pivot.ip} and ip.dst=={topo['dc_ip']}",
            analyst_note="DCSync: DRSUAPI (UUID e3514235-...) BIND from non-DC workstation. "
                         "DRSGetNCChanges opnum 3. Correlate Event 4662 on DC.")
    else:
        raw=[]; gen_kerberoast(raw,pivot,pt("credential_access",0.20),topo,get_vlan(pivot))
        tag(raw,"credential_access","kerberoast",
            note=f"{profile.name} Kerberoasting 6 SPNs RC4 downgrade",
            ws_filter=f"kerberos and ip.src=={pivot.ip}",
            analyst_note="Multiple TGS-REQ for different SPNs, etype 23 (0x17) = crackable. Event 4769.")
        raw=[]; gen_mimikatz(raw,pivot,topo["dc_ip"],pt("credential_access",0.22),
                             get_gw_mac(pivot),get_vlan(pivot))
        tag(raw,"credential_access","mimikatz",
            note=f"{profile.name} LSASS dump via lsarpc pipe",
            ws_filter=f"smb2 and ip.src=={pivot.ip}")

    # Lateral movement
    print(f"  [*] Lateral: {profile.lateral_ttp}")
    if profile.lateral_ttp in ("wmi_lolbin","wmi_exec"):
        for i,tgt in enumerate(targets[:3]):
            raw=[]; gen_wmi_exec(raw,pivot,tgt,pt("lateral_movement",0.35)+i*60,
                                 get_gw_mac(pivot),get_vlan(pivot))
            tag(raw,"lateral_movement","wmi_exec",
                note=f"{profile.name} WMI exec to {tgt} (no files dropped)",
                ws_filter=f"(tcp.port==135 or dcerpc) and ip.src=={pivot.ip} and ip.dst=={tgt}",
                analyst_note="TCP/135 EPM then dynamic port. Detect via Sysmon Event 1 from WmiPrvSE.")
    elif "eternalblue" in profile.lateral_ttp:
        raw=[]; gen_eternalblue(raw,attacker,targets[1],pt("lateral_movement",0.20),gw_ext)
        tag(raw,"lateral_movement","eternalblue",
            note=f"{profile.name} EternalBlue (MS17-010) against {targets[1]}",
            ws_filter=f"smb and ip.src=={attacker.ip}")
        for i,tgt in enumerate(targets[2:5]):
            raw=[]; gen_pth(raw,pivot,tgt,pt("lateral_movement",0.25)+i*30,
                            get_gw_mac(pivot),get_vlan(pivot))
            tag(raw,"lateral_movement","pth",
                note=f"{profile.name} PTH to {tgt}",
                ws_filter=f"smb2 and ntlmssp and ip.src=={pivot.ip}")
    else:
        for i,tgt in enumerate(targets[2:6]):
            raw=[]; gen_pth(raw,pivot,tgt,pt("lateral_movement",0.35)+i*30,
                            get_gw_mac(pivot),get_vlan(pivot))
            tag(raw,"lateral_movement","pth",
                note=f"{profile.name} PTH to {tgt}",
                ws_filter=f"smb2 and ntlmssp and ip.src=={pivot.ip} and ip.dst=={tgt}")

    # Execution
    if profile.lateral_ttp not in ("wmi_lolbin","wmi_exec","stolen_session_token"):
        raw=[]; gen_psexec(raw,pivot,topo["dc_ip"],pt("lateral_movement",0.50),
                           get_gw_mac(pivot),get_vlan(pivot))
        tag(raw,"execution","psexec",
            note=f"{profile.name} PsExec on DC",
            ws_filter=f"(smb2 or dcerpc) and ip.src=={pivot.ip} and ip.dst=={topo['dc_ip']}")

    # Exfiltration
    print(f"  [*] Exfil: {profile.exfil_ttp}")
    if profile.exfil_ttp=="dns_tunnel":
        raw=[]; gen_dns_tunnel(raw,pivot,pt("exfiltration",0.75),topo,get_vlan(pivot))
        tag(raw,"exfiltration","dns_tunnel",
            note=f"{profile.name} DNS tunnel exfil",
            ws_filter=f"dns and ip.src=={pivot.ip} and dns.qry.type==16",
            analyst_note=profile.exfil_desc)
    else:
        raw=[]; gen_exfil_https(raw,pivot,c2_ip,pt("exfiltration",0.75),
                                get_gw_mac(pivot),get_vlan(pivot))
        tag(raw,"exfiltration","exfil_https",
            note=f"{profile.name} HTTPS exfil to {c2_ip} ({'chunked' if profile.exfil_chunked else 'bulk'})",
            ws_filter=f"ssl and ip.src=={pivot.ip} and ip.dst=={c2_ip} and tcp.port==443",
            analyst_note=profile.exfil_desc)

    n_phases=len(set(e.phase for e in attack_ctx.events)) if attack_ctx else 0








# ── Detection rules: built from what the run generated (see mirage/detections.py) ─
from mirage import detections as _det

# Windows Event IDs Mirage writes for each technique (for the rules guide)
_TTP_EVENT_IDS: dict = {
    "T1110.001": [4625, 4740], "T1558.003": [4769], "T1003.001": [10, 4656],
    "T1550.002": [4624, 4648], "T1569.002": [7045, 4697, 4688], "T1003.006": [4662],
    "T1047": [1, 4688], "T1621": [4625], "T1071.001": [3, 5156], "T1071.004": [22, 3],
    "T1041": [3, 11, 5156],
}


def _det_ctx(ctx: "AttackContext") -> "_det.Ctx":
    hostnames = {h.ip: h.hostname for h in (ctx.hosts or []) if getattr(h, "ip", "")}
    return _det.Ctx(attacker_ip=ctx.attacker_ip or "", pivot_ip=ctx.pivot_ip or "",
                    c2_ip=ctx.c2_ip or "", dc_ip=ctx.dc_ip or "", pivot_user=ctx.pivot_user or "",
                    hostnames=hostnames)


def _det_groups(ctx: "AttackContext") -> list:
    """Rule groups for the run: one per (technique, behavior), in the order they happened."""
    groups = _det.merge_lookalike_groups(_det.groups_from_events(ctx.events))
    return sorted(groups, key=lambda g: g.timestamp)


def _det_rng(ctx: "AttackContext") -> random.Random:
    # A private RNG: rule ids are stable for a seed and do not shift the run's own randomness
    return random.Random(f"mirage-rules-{ctx.seed}-{ctx.threat_actor}")


def generate_sigma_rules(ctx: "AttackContext", output_base: str) -> str:
    """Generate Sigma rules from what the run generated.

    Writes two files:
      <output_base>.sigma.yml    — SPECIFIC and GENERIC rules (and threshold correlations)
      <output_base>_rules.md     — human-readable guide with analyst notes

    Rules are chosen by the behavior each attack step recorded (which generator made it)
    and use the field names of the logs Mirage writes (Zeek TSV, Windows/Sysmon NDJSON).
    Returns the path to the .sigma.yml file.
    """
    import datetime, os

    if not ctx or not ctx.events:
        return ""

    sigma_path = output_base.replace(".pcapng","").replace(".pcap","") + ".sigma.yml"
    guide_path = output_base.replace(".pcapng","").replace(".pcap","") + "_rules.md"

    dctx = _det_ctx(ctx)
    rng = _det_rng(ctx)
    generated_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    actor = ctx.threat_actor or "Generic"
    pcap_name = os.path.basename(output_base)

    out = [
        "# Sigma rules auto-generated by Mirage",
        f"# Source PCAP : {pcap_name}",
        f"# Threat actor: {actor}",
        f"# Generated   : {generated_at}",
        f"# Attacker IP : {ctx.attacker_ip or '-'}",
        f"# Pivot IP    : {ctx.pivot_ip or '-'}",
        f"# C2 IP       : {ctx.c2_ip or '-'}",
        f"# DC IP       : {ctx.dc_ip or '-'}",
        "#",
        "# Rules are built from what this run generated, per attack step:",
        "#   SPECIFIC  - the detection narrowed to this capture's hosts, names or accounts",
        "#   GENERIC   - the behavior itself, with no value picked at random for this run",
        "#   THRESHOLD - a correlation that turns a GENERIC building block into an alert",
        "# Field names follow the logs Mirage writes next to this file.",
        "",
    ]
    guide = [
        f"# Detection rules guide — {pcap_name}",
        "",
        f"Generated at: {generated_at}",
        f"Threat actor: **{actor}**",
        "",
        "| Phase | TTP | Generated by | Sigma rules |",
        "|-------|-----|--------------|-------------|",
    ]
    notes_by_ttp: dict = {}

    for g in _det_groups(ctx):
        _s, sigs, notes = _det.build_rules(g, dctx)
        tag_ttp = "attack." + g.ttp.lower().replace(".", "_")
        tags = [f"attack.{g.phase}", tag_ttp] if g.phase else [tag_ttp]
        for n in notes:
            if not n.startswith("Sigma") and "GENERIC" not in n and not n.startswith("No rule"):
                continue
            out += [f"# {g.ttp} ({g.behavior}): {n}", ""]
            notes_by_ttp.setdefault(g.ttp, []).append(n)
        for r in sigs:
            label = "SPECIFIC" if r.variant == "specific" else "GENERIC"
            name = None
            if r.correlation:
                name = f"mirage_{g.ttp.lower().replace('.', '_')}_{g.behavior}_{r.variant}"
            title_who = actor if r.variant == "specific" else "MITRE"
            doc = {
                "title": f"{title_who} {g.ttp} {r.title} — {label.title()}",
                "id": _det.sigma_uid(rng),
            }
            if name:
                doc["name"] = name
            doc.update({
                "status": "test" if r.variant == "specific" else "experimental",
                "description": ((f"{label}: {r.title}. Step in {pcap_name}: "
                                 f"{(g.description or g.ttp)[:160]}") if r.variant == "specific"
                                else f"{label}: {r.title}. Written by Mirage from {pcap_name}; "
                                     f"contains no value specific to that run.").replace("\n", " "),
                "author": "mirage",
                "date": generated_at[:10],
                "tags": tags,
                "logsource": dict(r.logsource),
                "detection": r.detection,
                "falsepositives": r.falsepositives,
                "level": "high" if r.variant == "specific" else r.level,
            })
            out += ["---", f"# {label} — {g.phase.upper()}: {g.ttp} ({g.behavior})",
                    _det.dump_yaml(doc).rstrip()]
            if r.correlation:
                c = r.correlation
                corr = {
                    "title": f"MITRE {g.ttp} {r.title.replace(' (building block)', '')} — Threshold",
                    "id": _det.sigma_uid(rng),
                    "status": "experimental",
                    "author": "mirage",
                    "date": generated_at[:10],
                    "correlation": {"type": "event_count", "rules": [name],
                                    "group-by": list(c["group_by"]), "timespan": c["timespan"],
                                    "condition": {"gt": c["gt"]}},
                    "falsepositives": r.falsepositives,
                    "level": "medium",
                }
                out += ["---", f"# GENERIC THRESHOLD — more than {c['gt']} per "
                               f"{', '.join(c['group_by'])} in {c['timespan']}",
                        _det.dump_yaml(corr).rstrip()]
        guide.append(f"| {g.phase} | {g.ttp} | {g.behavior} | "
                     f"{len(sigs)} ({sum(1 for r in sigs if r.variant == 'generic')} generic) |")

    with open(sigma_path, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")

    guide += ["", "## Analyst notes by phase", ""]
    seen = set()
    for ev in sorted(ctx.events, key=lambda e: e.timestamp):
        if ev.ttp in seen:
            continue
        seen.add(ev.ttp)
        ids = _TTP_EVENT_IDS.get(ev.ttp, [])
        guide += [
            f"### {ev.phase.replace('_',' ').title()} — {ev.ttp}",
            "",
            f"**Description**: {ev.description or ev.ttp}",
            "",
            f"**Wireshark filter**: `{ev.wireshark_filter}`",
            "",
            "**Correlated Event IDs**: "
            + (", ".join(f"Event {e}" for e in ids) if ids else "Network-only — no Windows events"),
            "",
        ]
        for n in notes_by_ttp.get(ev.ttp, []):
            guide += [f"**Note**: {n}", ""]

    with open(guide_path, "w", encoding="utf-8") as f:
        f.write("\n".join(guide))

    print(f"[+] Sigma rules  → {sigma_path}")
    print(f"[+] Rules guide  → {guide_path}")
    return sigma_path


def generate_suricata_rules(ctx: "AttackContext", labeled: list, output_base: str) -> str:
    """Generate Suricata rules from what the run generated.

    Writes <output_base>.rules, one rule per line:
      SID 9000000+ : SPECIFIC rules (the hosts this capture used)
      SID 9000100+ : GENERIC rules  (the behavior, for any network)

    Returns the path to the .rules file.
    """
    import datetime, os

    if not ctx or not ctx.events:
        return ""

    rules_path = output_base.replace(".pcapng","").replace(".pcap","") + ".rules"
    dctx = _det_ctx(ctx)
    generated_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    actor = ctx.threat_actor or "Generic"
    pcap_name = os.path.basename(output_base)

    lines = [
        "# Suricata rules auto-generated by Mirage",
        f"# Source PCAP : {pcap_name}",
        f"# Threat actor: {actor}",
        f"# Generated   : {generated_at}",
        f"# Attacker IP : {ctx.attacker_ip or '-'}  |  Pivot: {ctx.pivot_ip or '-'}  |  C2: {ctx.c2_ip or '-'}",
        "#",
        "# SIDs 9000000-9000099 : SPECIFIC rules (match only this capture)",
        "# SIDs 9000100-9000199 : GENERIC rules  (match any instance of the behavior)",
        "# Rules use $HOME_NET / $EXTERNAL_NET; set HOME_NET to the capture's internal ranges.",
        "#",
        f"# Load with: suricata -r capture.pcapng -S {os.path.basename(rules_path)} -l /tmp/logs",
        "",
    ]
    sid = {"specific": 9000000, "generic": 9000100}
    for g in _det_groups(ctx):
        rules, _sig, notes = _det.build_rules(g, dctx)
        if not rules and not notes:
            continue
        lines.append(f"# ── {g.phase.upper()}: {g.ttp} ({g.behavior}) — "
                     f"{(g.description or g.ttp)[:90]}")
        for n in notes:
            if n.startswith("Sigma"):
                continue
            lines.append(f"# {n}")
        for r in sorted(rules, key=lambda x: x.variant != "specific"):
            lines.append(_det.render_suricata(r, g.ttp, g.phase, actor, sid[r.variant]))
            sid[r.variant] += 1
        lines.append("")

    with open(rules_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[+] Suricata rules → {rules_path}")
    return rules_path


# ════════════════════════════════════════════════════════════════════════════
# DETECTION ENGINEERING: ZEEK LOG EXPORT
#
# Derives five Zeek-format TSV logs from the labeled packet list:
#   conn.log   — one row per TCP/UDP flow, with label/phase/ttp columns
#   dns.log    — one row per DNS query/response pair
#   http.log   — one row per HTTP request
#   ssl.log    — one row per TLS session
#   notice.log — one Zeek-style notice per malicious attack event
#
# The label, mitre_phase, mitre_ttp columns are non-standard extensions.
# They carry ground-truth annotations for SIEM training and query development.
# ════════════════════════════════════════════════════════════════════════════

def export_zeek_logs(labeled: list, ctx: "AttackContext", output_base: str) -> str:
    """Derive Zeek-format TSV logs from the labeled packet stream.

    Returns the base path (logs are written as <base>_conn.log etc.)
    """
    import os
    from collections import defaultdict

    base = output_base.replace(".pcapng","").replace(".pcap","")

    # ── Build flow table ──────────────────────────────────────────────────────
    flows   = {}   # key -> flow dict
    dns_qrs = {}   # txid -> (query_lp, query_time)
    dns_recs= []   # (query_lp, response_lp)
    http_sessions = []  # (req_lp, resp_or_None)
    tls_sessions  = {}  # (src,dst,sp,dp) -> lp

    PORT_SVC = {80:"http",443:"ssl",8080:"http",22:"ssh",21:"ftp",25:"smtp",
                587:"smtp",993:"imap",53:"dns",88:"kerberos",389:"ldap",
                445:"smb",3389:"rdp",5985:"winrm",631:"ipp",1900:"ssdp",
                5353:"mdns",123:"ntp",161:"snmp",514:"syslog"}

    def _uid(src, sp, dst, dp):
        import hashlib
        h = hashlib.md5(f"{src}{sp}{dst}{dp}".encode()).hexdigest()
        return "C" + h[:11].upper()

    def _ts(lp):
        return round(float(lp.pkt.time), 6)

    def _label_of(lp):
        return lp.label if hasattr(lp, "label") else "-"

    def _get_phase(lp):
        return getattr(lp, "phase", "-") or "-"

    def _get_ttp(lp):
        return getattr(lp, "ttp", "-") or "-"

    def _endpoints(p):
        src, dst = p["IP"].src, p["IP"].dst
        proto = "tcp" if p.haslayer("TCP") else "udp" if p.haslayer("UDP") else "icmp"
        sp = (p["TCP"].sport if p.haslayer("TCP") else
              p["UDP"].sport if p.haslayer("UDP") else 0)
        dp = (p["TCP"].dport if p.haslayer("TCP") else
              p["UDP"].dport if p.haslayer("UDP") else 0)
        a, b = (src, sp), (dst, dp)
        return src, dst, sp, dp, proto, ((a, b, proto) if a <= b else (b, a, proto))

    ordered = sorted((lp for lp in labeled if lp.pkt.haslayer("IP")), key=lambda lp: float(lp.pkt.time))

    # Who originated each conversation, as Zeek decides it: the sender of a bare SYN, else
    # the sender of an ICMP echo request, else whoever sent first.
    originator = {}
    for lp in ordered:
        p = lp.pkt
        src, dst, sp, dp, proto, canon = _endpoints(p)
        strong = ((p.haslayer("TCP") and int(p["TCP"].flags) & 0x12 == 0x02) or
                  (p.haslayer("ICMP") and int(p["ICMP"].type) == 8))
        if canon not in originator or (strong and not originator[canon][1]):
            originator[canon] = ((src, sp), strong)

    for lp in ordered:
        p = lp.pkt
        src, dst, sp, dp, proto, canon = _endpoints(p)
        orig = originator[canon][0]
        if orig == (src, sp):
            key = (src, sp, dst, dp, proto)
            direction = "orig"
        else:
            key = (dst, dp, src, sp, proto)
            direction = "resp"

        if key not in flows:
            svc = PORT_SVC.get(min(sp,dp), "-")
            if svc == "-" and p.haslayer("Raw") and p.haslayer("TCP"):
                pl = bytes(p["Raw"].load)
                if pl[:4] in (b"GET ", b"POST", b"PUT ", b"HEAD"):
                    svc = "http"
                elif len(pl) > 2 and pl[0] == 0x16 and pl[1] == 0x03:
                    svc = "ssl"
            flows[key] = {
                "uid": _uid(*key[:4]),
                "ts": _ts(lp), "te": _ts(lp),
                "orig_h": key[0], "orig_p": key[1],
                "resp_h": key[2], "resp_p": key[3],
                "proto": proto, "service": svc,
                "ob": 0, "rb": 0, "op": 0, "rp": 0,
                "syn": False, "synack": False, "fin": False, "rst_o": False, "rst_r": False,
                "label": "-", "phase": "-", "ttp": "-",
            }

        f = flows[key]
        f["te"] = _ts(lp)
        payload = len(bytes(p["Raw"].load)) if p.haslayer("Raw") else 0
        if direction == "orig":
            f["ob"] += payload; f["op"] += 1
        else:
            f["rb"] += payload; f["rp"] += 1

        if p.haslayer("TCP"):
            flags = int(p["TCP"].flags)
            if flags & 0x12 == 0x02 and direction == "orig":
                f["syn"] = True
            if flags & 0x12 == 0x12 and direction == "resp":
                f["synack"] = True
            if flags & 0x01:
                f["fin"] = True
            if flags & 0x04:
                f["rst_o" if direction == "orig" else "rst_r"] = True

        lbl = _label_of(lp)
        if lbl == "malicious":
            f["label"] = "malicious"
            if _get_phase(lp) != "-": f["phase"] = _get_phase(lp)
            if _get_ttp(lp)   != "-": f["ttp"]   = _get_ttp(lp)

        # ── DNS tracking ──
        if p.haslayer("DNS"):
            d = p["DNS"]
            try:
                if d.qr == 0:   # query
                    dns_qrs[d.id] = (lp, _ts(lp))
                elif d.qr == 1 and d.id in dns_qrs:
                    dns_recs.append((dns_qrs.pop(d.id)[0], lp))
            except Exception:
                pass

        # ── HTTP tracking (any TCP port, by content) ──
        if p.haslayer("Raw") and p.haslayer("TCP"):
            try:
                raw = p["Raw"].load.decode("utf-8", "ignore")
                if raw.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ")):
                    http_sessions.append((lp, None))
                elif raw.startswith("HTTP/") and http_sessions and http_sessions[-1][1] is None:
                    http_sessions[-1] = (http_sessions[-1][0], lp)
            except Exception:
                pass

        # ── TLS tracking (any TCP port, by content) ──
        if p.haslayer("Raw") and p.haslayer("TCP"):
            raw = bytes(p["Raw"].load)
            if len(raw) > 5 and raw[0] == 0x16 and raw[1] == 0x03:
                tls_key = (src, dst, sp, dp)
                if tls_key not in tls_sessions:
                    tls_sessions[tls_key] = lp

    # ── Write conn.log ────────────────────────────────────────────────────────
    conn_path = base + "_conn.log"
    conn_header = "\t".join([
        "#separator \\x09",
    ])
    conn_fields = "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\t" \
                  "proto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\t" \
                  "orig_pkts\tresp_pkts\tlabel\tmitre_phase\tmitre_ttp"
    conn_types  = "#types\ttime\tstring\taddr\tport\taddr\tport\t" \
                  "enum\tstring\tinterval\tcount\tcount\tstring\t" \
                  "count\tcount\tstring\tstring\tstring"

    def _conn_state(f):
        # Zeek conn_state values (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html)
        if f["proto"] == "icmp":
            return "OTH"
        if f["proto"] == "udp":
            return "SF" if f["rp"] else "S0"
        if not f["syn"]:
            return "OTH"
        if not f["synack"]:
            return "REJ" if f["rst_r"] else "RSTOS0" if f["rst_o"] else "SH" if f["fin"] else "S0"
        return "RSTO" if f["rst_o"] else "RSTR" if f["rst_r"] else "SF" if f["fin"] else "S1"

    with open(conn_path, "w", encoding="utf-8") as fh:
        fh.write("#separator \\x09\n")
        fh.write("#path\tconn\n")
        fh.write(conn_fields + "\n")
        fh.write(conn_types + "\n")
        for key, f in sorted(flows.items(), key=lambda x: x[1]["ts"]):
            dur = round(f["te"] - f["ts"], 6)
            row = "\t".join([
                str(f["ts"]), f["uid"],
                f["orig_h"], str(f["orig_p"]),
                f["resp_h"], str(f["resp_p"]),
                f["proto"], f["service"],
                str(dur), str(f["ob"]), str(f["rb"]),
                _conn_state(f),
                str(f["op"]), str(f["rp"]),
                f["label"], f["phase"], f["ttp"],
            ])
            fh.write(row + "\n")

    # ── Write dns.log ─────────────────────────────────────────────────────────
    dns_path = base + "_dns.log"
    with open(dns_path, "w", encoding="utf-8") as fh:
        fh.write("#separator \\x09\n#path\tdns\n")
        fh.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\t"
                 "proto\ttrans_id\tquery\tqtype_name\trcode_name\tanswers\tlabel\tmitre_phase\tmitre_ttp\n")
        fh.write("#types\ttime\tstring\taddr\tport\taddr\tport\t"
                 "enum\tcount\tstring\tstring\tstring\tvector[string]\tstring\tstring\tstring\n")
        for q_lp, r_lp in dns_recs:
            p = q_lp.pkt
            if not (p.haslayer("DNS") and p.haslayer("IP") and p.haslayer("UDP")):
                continue
            d = p["DNS"]
            try:
                qname = d.qd.qname.decode().rstrip(".") if d.qd else "-"
            except Exception:
                qname = "-"
            qtypes = {1:"A",28:"AAAA",12:"PTR",15:"MX",16:"TXT",33:"SRV",5:"CNAME"}
            try:
                qt = qtypes.get(d.qd.qtype, str(d.qd.qtype)) if d.qd else "-"
            except Exception:
                qt = "-"
            answers = "-"
            rcode   = "-"
            if r_lp:
                rp = r_lp.pkt
                if rp.haslayer("DNS"):
                    rd = rp["DNS"]
                    rcode = {0:"NOERROR",3:"NXDOMAIN",2:"SERVFAIL"}.get(rd.rcode, str(rd.rcode))
                    try:
                        ans = rd.an
                        ans_list = []
                        while ans:
                            if hasattr(ans, "rdata"):
                                ans_list.append(str(ans.rdata))
                            ans = ans.payload if hasattr(ans, "payload") else None
                            if not hasattr(ans, "rdata"):
                                break
                        answers = ",".join(ans_list) if ans_list else "-"
                    except Exception:
                        answers = "-"

            src = p["IP"].src; dst = p["IP"].dst
            lbl   = _label_of(q_lp)
            phase = _get_phase(q_lp); ttp = _get_ttp(q_lp)
            row = "\t".join([
                str(_ts(q_lp)), _uid(src, p["UDP"].sport, dst, 53),
                src, str(p["UDP"].sport), dst, "53",
                "udp", str(d.id),
                qname, qt, rcode, answers,
                lbl, phase, ttp,
            ])
            fh.write(row + "\n")

    # ── Write http.log ────────────────────────────────────────────────────────
    http_path = base + "_http.log"
    with open(http_path, "w", encoding="utf-8") as fh:
        fh.write("#separator \\x09\n#path\thttp\n")
        fh.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\t"
                 "method\thost\turi\tuser_agent\tstatus_code\tlabel\tmitre_phase\tmitre_ttp\n")
        fh.write("#types\ttime\tstring\taddr\tport\taddr\tport\t"
                 "string\tstring\tstring\tstring\tcount\tstring\tstring\tstring\n")
        for req_lp, resp_lp in http_sessions:
            p = req_lp.pkt
            if not (p.haslayer("Raw") and p.haslayer("TCP") and p.haslayer("IP")):
                continue
            try:
                raw = p["Raw"].load.decode("utf-8","ignore")
                lines_r = raw.split("\r\n")
                method_uri = lines_r[0].split(" ")
                method = method_uri[0] if len(method_uri) > 0 else "-"
                uri    = method_uri[1] if len(method_uri) > 1 else "-"
                host   = next((l.split(":",1)[1].strip() for l in lines_r[1:]
                               if l.lower().startswith("host:")), "-")
                ua     = next((l.split(":",1)[1].strip() for l in lines_r[1:]
                               if l.lower().startswith("user-agent:")), "-")
                status = "-"
                if resp_lp:
                    try:
                        rraw = resp_lp.pkt["Raw"].load.decode("utf-8","ignore")
                        status = rraw.split(" ")[1] if " " in rraw else "-"
                    except Exception:
                        pass
            except Exception:
                continue
            src = p["IP"].src; dst = p["IP"].dst
            sp2 = p["TCP"].sport; dp2 = p["TCP"].dport
            lbl = _label_of(req_lp); phase = _get_phase(req_lp); ttp = _get_ttp(req_lp)
            row = "\t".join([
                str(_ts(req_lp)), _uid(src, sp2, dst, dp2),
                src, str(sp2), dst, str(dp2),
                method, host, uri, ua[:120], str(status),
                lbl, phase, ttp,
            ])
            fh.write(row + "\n")

    # ── Write ssl.log ─────────────────────────────────────────────────────────
    ssl_path = base + "_ssl.log"
    with open(ssl_path, "w", encoding="utf-8") as fh:
        fh.write("#separator \\x09\n#path\tssl\n")
        fh.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\t"
                 "version\tserver_name\tresumed\tlabel\tmitre_phase\tmitre_ttp\n")
        fh.write("#types\ttime\tstring\taddr\tport\taddr\tport\t"
                 "string\tstring\tbool\tstring\tstring\tstring\n")
        for (src,dst,sp,dp), lp in sorted(tls_sessions.items(), key=lambda x: float(x[1].pkt.time)):
            # Try to extract SNI from ClientHello
            try:
                sni = _det.tls_sni(bytes(lp.pkt["Raw"].load)) or "-"
            except Exception:
                sni = "-"
            resumed = "false"
            version = "TLSv13"
            lbl = _label_of(lp); phase = _get_phase(lp); ttp = _get_ttp(lp)
            row = "\t".join([
                str(float(lp.pkt.time)), _uid(src,sp,dst,dp),
                src, str(sp), dst, str(dp),
                version, sni, resumed,
                lbl, phase, ttp,
            ])
            fh.write(row + "\n")

    # ── Write notice.log ──────────────────────────────────────────────────────
    notice_path = base + "_notice.log"
    with open(notice_path, "w", encoding="utf-8") as fh:
        fh.write("#separator \\x09\n#path\tnotice\n")
        fh.write("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\t"
                 "note\tmsg\tsrc\tdst\tmitre_phase\tmitre_ttp\tactions\n")
        fh.write("#types\ttime\tstring\taddr\tport\taddr\tport\t"
                 "enum\tstring\taddr\taddr\tstring\tstring\tvector[enum]\n")
        if ctx and ctx.events:
            seen_notices = set()
            for ev in ctx.events:
                notice_key = (ev.phase, ev.ttp, ev.src_ip, ev.dst_ip)
                if notice_key in seen_notices:
                    continue
                seen_notices.add(notice_key)
                src_ip = ev.src_ip.split(",")[0].strip() if ev.src_ip else "-"
                dst_ip = ev.dst_ip.split(",")[0].strip() if ev.dst_ip else "-"
                note   = f"ATTACK::{ev.phase.replace('_','').title()}_{ev.ttp.replace('.','_')}"
                msg    = (ev.description or "")[:200].replace("\t"," ")
                uid    = _uid(src_ip, 0, dst_ip, 0)
                row = "\t".join([
                    str(ev.timestamp), uid,
                    src_ip, "0", dst_ip, "0",
                    note, msg, src_ip, dst_ip,
                    ev.phase, ev.ttp,
                    "Notice::ACTION_LOG",
                ])
                fh.write(row + "\n")

    log_files = [conn_path, dns_path, http_path, ssl_path, notice_path]
    sizes = {os.path.basename(p): os.path.getsize(p) for p in log_files}
    print(f"[+] Zeek logs:")
    for name, sz in sizes.items():
        print(f"    {name:30s} {sz:8,} bytes")
    return base

def generate_windows_events(ctx: "AttackContext", labeled: list,
                              output_base: str) -> str:
    """Generate correlated Windows Security and Sysmon event logs.

    Produces two NDJSON files:
      <output_base>_events.json  — Windows Security + System events
      <output_base>_sysmon.json  — Sysmon Operational events

    Each line is a standalone JSON object. The label / mitre_phase /
    mitre_technique / correlation_id fields enable cross-source pivoting
    between PCAP, Zeek logs, and endpoint events.

    Returns the path to the security events file.
    """
    import json, os

    if not ctx:
        return ""

    base          = output_base.replace(".pcapng","").replace(".pcap","")
    sec_path      = base + "_events.json"
    sysmon_path   = base + "_sysmon.json"
    domain        = "corp.example.local"
    dom_short     = "CORP"

    # Build IP → host lookup
    ip_to_host: dict = {}
    for h in ctx.hosts:
        ip_to_host[h.ip] = h

    # Determine DC hostname
    dc_host = ip_to_host.get(ctx.dc_ip)
    dc_hostname = dc_host.hostname if dc_host else f"DC01.{domain}"

    security_events: list = []
    sysmon_events:   list = []

    # ── Phase 1: Benign background events ────────────────────────────────────
    # Generate logon/logoff + process + network events for workstation hosts
    workstation_hosts = [h for h in ctx.hosts
                         if h.subnet in ("workstations","branch1","branch2")]
    if not workstation_hosts:
        workstation_hosts = list(ctx.hosts)[:min(20, len(ctx.hosts))]

    sim_start = ctx.sim_start_ts if ctx.sim_start_ts else (
        min(float(lp.pkt.time) for lp in labeled) if labeled else 0
    )
    sim_end   = sim_start + ctx.duration_s

    # Morning logons (first 30 minutes of sim)
    for h in workstation_hosts[:20]:
        logon_t = sim_start + random.uniform(0, 1800)
        security_events.extend(_benign_logon_events(h, domain, dc_hostname, logon_t))
        sysmon_events.extend(_benign_process_events(h, logon_t, n=random.randint(2, 5)))
        sysmon_events.extend(_benign_network_events(h, "13.107.42.14", 443, logon_t + 60))

    # Scattered logoffs (last 30 minutes)
    for h in workstation_hosts[:10]:
        logoff_t = sim_end - random.uniform(0, 1800)
        security_events.extend(_benign_logoff_event(h, domain, logoff_t))

    # ── Phase 2: Attack-correlated events ────────────────────────────────────
    seen_ttps = set()
    for ev in ctx.events:
        ttp = ev.ttp
        # Host events follow what the step generated, not only its ATT&CK label
        gens = [_BEHAVIOR_EVENT_GENERATORS[b] for b in (getattr(ev, "behaviors", None) or [])
                if b in _BEHAVIOR_EVENT_GENERATORS]
        if not getattr(ev, "behaviors", None) and ttp in _TTP_EVENT_GENERATORS:
            gens = [_TTP_EVENT_GENERATORS[ttp]]
        new_evts = []
        for gen in dict.fromkeys(gens):
            new_evts += gen(ev, ctx, ip_to_host, domain, dc_hostname)
        for e in new_evts:
            if e["Channel"].startswith("Microsoft-Windows-Sysmon"):
                sysmon_events.append(e)
            else:
                security_events.append(e)
        seen_ttps.add(ttp)

    # ── Phase 3: Write NDJSON ─────────────────────────────────────────────────
    security_events.sort(key=lambda e: e["TimeCreated"])
    sysmon_events.sort(  key=lambda e: e["TimeCreated"])

    with open(sec_path, "w", encoding="utf-8") as f:
        for evt in security_events:
            f.write(json.dumps(evt) + "\n")

    with open(sysmon_path, "w", encoding="utf-8") as f:
        for evt in sysmon_events:
            f.write(json.dumps(evt) + "\n")

    sec_sz    = os.path.getsize(sec_path)
    sysmon_sz = os.path.getsize(sysmon_path)
    mal_sec   = sum(1 for e in security_events if e["label"] == "malicious")
    mal_sys   = sum(1 for e in sysmon_events   if e["label"] == "malicious")
    ben_sec   = sum(1 for e in security_events if e["label"] == "benign")

    print(f"[+] Windows event logs:")
    print(f"    {os.path.basename(sec_path):38s} {sec_sz:8,} bytes  "
          f"({len(security_events)} events: {ben_sec} benign + {mal_sec} malicious)")
    print(f"    {os.path.basename(sysmon_path):38s} {sysmon_sz:8,} bytes  "
          f"({len(sysmon_events)} events: {len(sysmon_events)-mal_sys} benign + {mal_sys} malicious)")
    return sec_path



def main():
    # Subcommand: `mirage validate RUN...` checks a run's rules against its own output.
    if len(sys.argv) > 1 and sys.argv[1] == "validate":
        from mirage.validate import main as validate_main
        sys.exit(validate_main(sys.argv[2:]))
    # Subcommand: `mirage test --rules ...` runs your own rules against labelled runs.
    if len(sys.argv) > 1 and sys.argv[1] == "test":
        from mirage.ruletest import main as test_main
        sys.exit(test_main(sys.argv[2:]))
    # Subcommand: `mirage evade` scores rules against disguised forms of each attack step.
    if len(sys.argv) > 1 and sys.argv[1] == "evade":
        from mirage.evade import main as evade_main
        sys.exit(evade_main(sys.argv[2:]))

    ap = argparse.ArgumentParser(
        description="Mirage — enterprise network traffic simulation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # 8-hour workday, 200 users, 4 subnets, both benign and attack chain
  mirage --mode both --users 200 --duration 28800

  # Large-scale benign only: 1000 users, 6 subnets, full workday
  mirage --mode benign --users 1000 --subnets 6 --duration 28800

  # Focused attack chain with minimal benign noise
  mirage --mode malicious --users 50 --duration 3600

  # Reproducible output with VLAN tagging
  mirage --mode both --seed 42 --vlan --output lab.pcapng

  # View malicious packets only (tshark):
  tshark -r enterprise.pcapng -Y 'frame.comment contains "malicious"'

  # A FIN7 run with its HTTPS beacon on port 8443 and AES Kerberoasting
  mirage --mode both --seed 42 --threat-actor FIN7 --evasion c2-port-8443,kerberoast-aes

  # View by ATT&CK phase (tshark):
  tshark -r enterprise.pcapng -T fields -e ip.src -e ip.dst -e frame.comment -Y 'frame.comment contains "lateral_movement"'
""")
    ap.add_argument("--mode",       choices=["benign","malicious","both","report-only"],
                    default="both",
                    help="traffic mode; report-only regenerates PDF from existing .json manifest")
    ap.add_argument("--output",     default="enterprise_traffic.pcapng",
                    help="output filename; .pcapng extension recommended")
    ap.add_argument("--output-dir", default="", dest="output_dir", metavar="DIR",
                    help="directory for all output files (created if absent); default: same directory as --output")
    ap.add_argument("--users",      type=int, default=200)
    ap.add_argument("--servers",    type=int, default=20)
    ap.add_argument("--duration",   type=int, default=28800, help="seconds (default 28800 = 8h)")
    ap.add_argument("--day-offset", type=int, default=8, dest="day_offset", help="start hour 0-23 (default 8)")
    ap.add_argument("--subnets",    type=int, default=4, choices=range(1,7), metavar="1-6")
    ap.add_argument("--vlan",       action="store_true", help="enable 802.1Q VLAN tagging")
    ap.add_argument("--seed",       type=int, default=None)
    ap.add_argument("--playbooks-dir", default="", dest="playbooks_dir", metavar="DIR",
                    help="directory of extra .yaml playbook files to load alongside built-ins")
    ap.add_argument("--list-actors",  action="store_true", dest="list_actors",
                    help="list all available threat actor profiles and exit")
    ap.add_argument("--threat-actor", default="", dest="threat_actor", metavar="NAME",
                    help="threat actor profile: APT29, Lazarus, FIN7, VoltTyphoon, LAPSUS")
    ap.add_argument("--blend-pcap",  default=None, dest="blend_pcap", metavar="FILE",
                    help="blend mode: path to existing PCAP/PCAPNG to augment")
    ap.add_argument("--blend-attack", action="store_true", dest="blend_attack",
                    help="inject synthetic 9-phase attack into blended capture")
    ap.add_argument("--blend-noise",  action="store_true", dest="blend_noise",
                    help="inject synthetic benign noise into blended capture")
    ap.add_argument("--retrans-rate", type=float, default=0.002, dest="retrans_rate",
                    metavar="RATE",
                    help="TCP retransmission injection rate 0.0–0.05 (default 0.002 = 0.2%%)")
    ap.add_argument("--no-report",  action="store_true", dest="no_report",
                    help="skip PDF report generation")
    ap.add_argument("--no-detections", action="store_true", dest="no_detections",
                    help="skip Sigma/Suricata rule and Zeek log generation")
    ap.add_argument("--evasion", action="append", default=[], metavar="FORM",
                    help="disguise attack steps with these network evasion forms (repeatable or "
                         "comma-separated; see --list-evasions). Score rules against every form "
                         "with `mirage evade`.")
    ap.add_argument("--list-evasions", action="store_true", dest="list_evasions",
                    help="list the network evasion forms and exit")
    args = ap.parse_args()

    if args.list_evasions:
        print(_ev.catalog_text())
        sys.exit(0)
    try:
        _evasion_ids = _ev.resolve(args.evasion)
    except ValueError as e:
        print(f"[!] --evasion: {e}"); sys.exit(1)
    _ev.activate(_evasion_ids)

    # ── BLEND MODE ───────────────────────────────────────────────────────
    if args.list_actors:
        all_p = load_all_playbooks(getattr(args, "playbooks_dir", ""))
        print(f"\nAvailable threat actor profiles ({len(all_p)} total):\n")
        for name, p in sorted(all_p.items()):
            src_tag = "built-in" if name in THREAT_ACTOR_PROFILES else "external"
            print(f"  {name:15s} [{src_tag:8s}]  {p.origin}")
            print(f"  {'':15s}             {', '.join(p.aliases[:3])}")
            print(f"  {'':15s}             {p.motivation[:70]}")
            print(f"  {'':15s}             Beacon: {p.beacon_protocol.upper()} {p.beacon_interval_s}s  MITRE:{p.mitre_group_id}")
            print()
        sys.exit(0)

    if getattr(args, "blend_pcap", None):
        seed = args.seed if args.seed is not None else random.randint(0, 2**32)
        if not (args.output.endswith(".pcapng") or args.output.endswith(".pcap")):
            args.output += ".pcapng"
        if getattr(args, "output_dir", ""):
            os.makedirs(args.output_dir, exist_ok=True)
            args.output = os.path.join(args.output_dir, os.path.basename(args.output))
        blend_pcap(
            source_pcap   = args.blend_pcap,
            output        = args.output,
            inject_attack = getattr(args, "blend_attack", False),
            inject_noise  = getattr(args, "blend_noise", False),
            noise_users   = args.users,
            seed          = seed,
            vlan          = args.vlan,
            no_report     = getattr(args, "no_report", False),
        )
        sys.exit(0)

    # Ensure output has .pcapng extension
    if args.mode != "report-only":
        if not (args.output.endswith(".pcapng") or args.output.endswith(".pcap")):
            args.output += ".pcapng"

    # Resolve --output-dir: create directory and prefix all output paths
    if getattr(args, "output_dir", ""):
        os.makedirs(args.output_dir, exist_ok=True)
        args.output = os.path.join(args.output_dir, os.path.basename(args.output))

    # Report-only mode: regenerate PDF from an existing JSON manifest
    if args.mode == "report-only":
        json_path = args.output.replace(".pcapng","").replace(".pcap","") + ".json"
        if not os.path.exists(json_path):
            # Try treating --output as the json file directly
            json_path = args.output if args.output.endswith(".json") else args.output + ".json"
        if not os.path.exists(json_path):
            print(f"[!] Cannot find manifest file: {json_path}")
            print(f"    Run with --mode both first to generate the manifest, then use --mode report-only")
            sys.exit(1)
        with open(json_path, encoding="utf-8") as f:
            manifest = json.load(f)
        print(f"[+] Loaded manifest: {json_path}")
        # Reconstruct minimal ctx from manifest
        ctx = AttackContext()
        if "attack_summary" in manifest:
            s = manifest["attack_summary"]
            ctx.attacker_ip = s.get("attacker_ip","")
            ctx.pivot_ip    = s.get("pivot_ip","")
            ctx.pivot_user  = s.get("pivot_user","")
            ctx.c2_ip       = s.get("c2_ip","")
            ctx.targets     = s.get("targets",[])
            ctx.dc_ip       = manifest.get("topology",{}).get("dc_ip","")
            for ev in s.get("events",[]):
                ctx.events.append(AttackEvent(
                    timestamp=0, phase=ev.get("phase",""),
                    ttp=ev.get("ttp",""), description=ev.get("description",""),
                    src_ip=ev.get("src_ip",""), dst_ip=ev.get("dst_ip",""),
                    proto=ev.get("proto",""), pkt_count=ev.get("pkt_count",0),
                    wireshark_filter=ev.get("wireshark_filter",""), analyst_notes="",
                    behaviors=list(ev.get("behaviors") or []),
                    observed=dict(ev.get("observed") or {}),
                    evasion=list(ev.get("evasion") or []),
                    evasion_detail=dict(ev.get("evasion_detail") or {}),
                ))
        # Reconstruct minimal topo
        topo = manifest.get("topology",{})
        topo["dc2_ip"]     = topo.get("dc2_ip","")
        topo["syslog_ip"]  = topo.get("syslog_ip","")
        topo["snmp_ip"]    = topo.get("snmp_ip","")
        # Fake args for report
        pcap_file = args.output if args.output.endswith(".pcapng") else args.output + ".pcapng"
        args.seed     = manifest.get("seed", 0)
        args.users    = manifest.get("total_packets", 0)  # close enough for display
        args.servers  = 0
        args.duration = 0
        args.vlan     = False
        args.subnets  = 4
        # Generate with empty labeled list (no packets needed for PDF)
        report_path = pcap_file.replace(".pcapng","_report.pdf").replace(".pcap","_report.pdf")
        print(f"[+] Generating report → {report_path}")
        written = generate_report([], topo, ctx, report_path, pcap_file, args)
        if written: print(f"[✓] Report: {written}")
        sys.exit(0)

    # Input validation
    if args.users < 1:
        print("[!] --users must be >= 1"); sys.exit(1)
    if args.servers < 0:
        print("[!] --servers must be >= 0"); sys.exit(1)
    if args.duration < 60:
        print("[!] --duration must be >= 60 seconds"); sys.exit(1)
    if args.mode in ("malicious","both") and args.users < 5:
        print("[!] --mode malicious/both requires --users >= 5 (need pivot candidates)"); sys.exit(1)

    seed = args.seed if args.seed is not None else random.randint(0, 2**32)
    args.seed = seed  # store back so report can reference it
    print(f"[+] Seed: {seed}  (use --seed {seed} to reproduce)")
    print(f"[+] Mode: {args.mode}  Users: {args.users}  Duration: {args.duration}s  Subnets: {args.subnets}  VLAN: {args.vlan}")
    if _ev.ACTIVE:
        print(f"[+] Evasion forms: {', '.join(_ev.ACTIVE)}")

    ctx = AttackContext(
        seed=seed, mode=args.mode, n_users=args.users,
        n_subnets=args.subnets, use_vlan=args.vlan,
        duration_s=args.duration, day_offset=args.day_offset,
        output_file=args.output,
    )
    ctx.playbooks_dir = getattr(args, "playbooks_dir", "")

    threat_actor = getattr(args, "threat_actor", "")
    _loaded_profiles = load_all_playbooks(getattr(args, "playbooks_dir", ""))
    if threat_actor and threat_actor not in _loaded_profiles:
        print(f"[!] Unknown threat actor '{threat_actor}'. Valid: {chr(44).join(sorted(_loaded_profiles.keys()))}")
        sys.exit(1)
    if threat_actor:
        p = _loaded_profiles[threat_actor]
        print(f"[+] Threat actor: {p.name} | {p.origin} | {p.motivation}")

    labeled, topo, ctx = build_enterprise(
        n_users      = args.users,
        n_servers    = args.servers,
        duration     = args.duration,
        day_offset   = args.day_offset,
        n_subnets    = args.subnets,
        use_vlan     = args.vlan,
        seed         = seed,
        mode         = args.mode,
        attack_ctx   = ctx,
        threat_actor = threat_actor,
    )

    # Reset per-run state caches (IP.id, DNS cache, TLS tickets) for clean runs
    _reset_ip_id_counters()
    _reset_dns_cache()
    _tls_session_tickets.clear()
    _tcp_ts_counters.clear()
    _ip_id_counters.clear()

    write_pcapng(labeled, args.output, topo, ctx,
                 retrans_rate=args.retrans_rate)

    # ── Generate analytical report ──────────────────────────────────────────
    report_path = args.output.replace(".pcapng", "_report.pdf").replace(".pcap", "_report.pdf")
    if not report_path.endswith(".pdf"):
        report_path += "_report.pdf"

    if args.no_report:
        print("[+] Skipping PDF report (--no-report)")
    else:
        print(f"[+] Generating analytical report → {report_path}")
        try:
            written = generate_report(labeled, topo, ctx, report_path, args.output, args)
            if written:
                print(f"[✓] Report written: {written}")
        except Exception as e:
            print(f"[!] Report generation failed: {e}")
            import traceback; traceback.print_exc()

    # ── Detection engineering outputs ─────────────────────────────────────────
    if not getattr(args, "no_detections", False) and args.mode in ("malicious","both"):
        if ctx and ctx.events:
            out_base = args.output
            generate_sigma_rules(ctx, out_base)
            generate_suricata_rules(ctx, labeled, out_base)
            export_zeek_logs(labeled, ctx, out_base)
            generate_windows_events(ctx, labeled, out_base)
            if _ev.ACTIVE:
                print("[+] Note: evasion forms are active. The generated rules describe the "
                      "undisguised technique, so some may not fire on this run. Use "
                      "`mirage evade` to score rules against every evasion form.")
        else:
            print("[+] Skipping detection engineering outputs (no attack events)")
    elif getattr(args, "no_detections", False):
        print("[+] Skipping detection engineering outputs (--no-detections)")

    print(f"\n[✓] Done → {args.output}")
    print(f"    Wireshark: wireshark {args.output}")
    print(f"    tshark (all labels): tshark -r {args.output} -T fields -e frame.comment -Y \'frame.comment\'")
    if args.mode in ("malicious","both") and not args.no_report:
        print(f"    PDF report: open {report_path}")



def _win_ts(unix_ts: float, jitter_s: float = 0.0) -> str:
    """Convert a Unix timestamp to Windows event log format with optional jitter."""
    import datetime
    t = unix_ts + jitter_s + random.uniform(-0.5, 0.5)
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def _guid() -> str:
    import uuid
    """Random GUID in Windows format."""
    return "{" + str(uuid.uuid4()).upper() + "}"

def _pid() -> int:
    return random.randint(1000, 65534)

def _luid() -> str:
    return "0x" + "".join(random.choices("0123456789abcdef", k=5))

def _sid(domain: str = "CORP", username: str = "") -> str:
    """Generate a plausible Windows SID."""
    rid = random.randint(1100, 2000)
    return f"S-1-5-21-{random.randint(1000000000,3999999999)}-{random.randint(1000000000,3999999999)}-{random.randint(1000000000,3999999999)}-{rid}"

def _hash_set(filename: str = "unknown.exe") -> str:
    """Generate a plausible hash set string for Sysmon."""
    sha1 = "".join(random.choices("0123456789ABCDEF", k=40))
    md5  = "".join(random.choices("0123456789ABCDEF", k=32))
    return f"SHA1={sha1},MD5={md5}"

def _win_event(event_id: int, channel: str, computer: str, ts: str,
               data: dict, label: str = "benign",
               phase: str = "", ttp: str = "",
               correlation_id: str = "") -> dict:
    """Construct a Windows event record in Splunk/Elastic-compatible JSON."""
    return {
        "TimeCreated":    ts,
        "EventID":        event_id,
        "Channel":        channel,
        "Computer":       computer,
        "EventRecordID":  random.randint(100000, 9999999),
        "EventData":      data,
        "label":          label,
        "mitre_phase":    phase,
        "mitre_technique": ttp,
        "correlation_id": correlation_id,
    }

def _sysmon_event(event_id: int, computer: str, ts: str,
                  data: dict, label: str = "benign",
                  phase: str = "", ttp: str = "",
                  correlation_id: str = "") -> dict:
    """Construct a Sysmon event record."""
    return {
        "TimeCreated":    ts,
        "EventID":        event_id,
        "Channel":        "Microsoft-Windows-Sysmon/Operational",
        "Computer":       computer,
        "EventRecordID":  random.randint(100000, 9999999),
        "EventData":      data,
        "label":          label,
        "mitre_phase":    phase,
        "mitre_technique": ttp,
        "correlation_id": correlation_id,
    }

# ── Benign background event generators ───────────────────────────────────────

def _benign_logon_events(host: "Host", domain: str, dc_hostname: str,
                          ts: float) -> list:
    """Simulate a normal workstation logon (interactive + network)."""
    evts = []
    computer = host.hostname
    username = host.username
    dom      = domain.split(".")[0].upper()

    # 4624 Interactive logon (morning arrival)
    evts.append(_win_event(4624, "Security", computer, _win_ts(ts),
        {"SubjectUserSid": "S-1-5-18",
         "SubjectUserName": "SYSTEM",
         "SubjectDomainName": dom,
         "TargetUserSid": _sid(dom, username),
         "TargetUserName": username,
         "TargetDomainName": dom,
         "LogonType": "2",
         "LogonProcessName": "User32",
         "AuthenticationPackageName": "Negotiate",
         "WorkstationName": computer,
         "LogonGuid": _guid(),
         "LmPackageName": "-",
         "KeyLength": "0",
         "IpAddress": "127.0.0.1",
         "IpPort": "0"}))

    # 4776 NTLM credential validation at DC
    evts.append(_win_event(4776, "Security", dc_hostname, _win_ts(ts, 0.3),
        {"PackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
         "TargetUserName": username,
         "Workstation": computer,
         "Status": "0x0"}))

    return evts

def _benign_logoff_event(host: "Host", domain: str, ts: float) -> list:
    dom = domain.split(".")[0].upper()
    return [_win_event(4634, "Security", host.hostname, _win_ts(ts),
        {"TargetUserSid": _sid(dom, host.username),
         "TargetUserName": host.username,
         "TargetDomainName": dom,
         "LogonType": "2",
         "LogonId": _luid()})]

def _benign_process_events(host: "Host", ts: float, n: int = 3) -> list:
    """Routine process creation events — Office, browser, system services."""
    benign_procs = [
        ("C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
         "C:\\Windows\\explorer.exe", "WINWORD.EXE /n"),
        ("C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
         "C:\\Windows\\explorer.exe", "msedge.exe"),
        ("C:\\Windows\\System32\\svchost.exe",
         "C:\\Windows\\System32\\services.exe", "svchost.exe -k netsvcs"),
        ("C:\\Windows\\System32\\backgroundTaskHost.exe",
         "C:\\Windows\\System32\\svchost.exe", "backgroundTaskHost.exe"),
        ("C:\\Program Files\\Windows Defender\\MpCmdRun.exe",
         "C:\\Windows\\System32\\svchost.exe", "MpCmdRun.exe -Scan -ScanType 1"),
        ("C:\\Windows\\System32\\conhost.exe",
         "C:\\Windows\\System32\\cmd.exe", "\\??\\C:\\Windows\\system32\\conhost.exe"),
    ]
    dom = "CORP"
    evts = []
    for _ in range(n):
        img, parent, cmd = random.choice(benign_procs)
        evts.append(_sysmon_event(1, host.hostname, _win_ts(ts + random.uniform(0, 120)),
            {"RuleName": "",
             "ProcessGuid": _guid(),
             "ProcessId": str(_pid()),
             "Image": img,
             "CommandLine": cmd,
             "CurrentDirectory": "C:\\Users\\" + host.username + "\\",
             "User": dom + "\\" + host.username,
             "LogonGuid": _guid(),
             "LogonId": _luid(),
             "ParentProcessGuid": _guid(),
             "ParentProcessId": str(_pid()),
             "ParentImage": parent,
             "ParentCommandLine": parent.split("\\")[-1],
             "IntegrityLevel": "Medium",
             "Hashes": _hash_set(img.split("\\")[-1]),
             "ParentUser": dom + "\\" + host.username}))
    return evts

def _benign_network_events(host: "Host", dst_ip: str, dst_port: int,
                            ts: float, n: int = 2) -> list:
    """Sysmon Event 3 (Network Connect) for routine outbound connections."""
    dom = "CORP"
    evts = []
    procs = ["C:\\Windows\\System32\\svchost.exe",
             "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
             "C:\\Windows\\System32\\SearchHost.exe"]
    for _ in range(n):
        evts.append(_sysmon_event(3, host.hostname, _win_ts(ts + random.uniform(0, 30)),
            {"RuleName": "",
             "ProcessGuid": _guid(),
             "ProcessId": str(_pid()),
             "Image": random.choice(procs),
             "User": dom + "\\" + host.username,
             "Protocol": "tcp",
             "Initiated": "true",
             "SourceIsIpv6": "false",
             "SourceIp": host.ip,
             "SourcePort": str(random.randint(49152, 65535)),
             "DestinationIsIpv6": "false",
             "DestinationIp": dst_ip,
             "DestinationPort": str(dst_port),
             "DestinationPortName": {443:"https",80:"http",53:"dns"}.get(dst_port,str(dst_port))}))
    return evts

# ── Malicious event generators — one per TTP ─────────────────────────────────

def _events_icmp_sweep(ev: "AttackEvent", ctx: "AttackContext",
                        ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1018 / T1046 — Recon. No direct Windows events for ICMP sweep.
    Generate Sysmon Event 3 (network connection) for the attacker host if known,
    and Windows Filtering Platform events (5156) on targets."""
    evts = []
    ts = ev.timestamp
    corr = ev.wireshark_filter

    # WFP audit events on several target hosts — they see the probe
    for tgt_ip in ctx.targets[:4]:
        host = ip_to_host.get(tgt_ip)
        if not host: continue
        evts.append(_win_event(5156, "Security", host.hostname, _win_ts(ts, random.uniform(0,2)),
            {"ProcessId": str(_pid()),
             "Application": "System",
             "Direction": "%%14593",   # Inbound
             "SourceAddress": _event_client(ev),
             "SourcePort": "0",
             "DestAddress": tgt_ip,
             "DestPort": "0",
             "Protocol": "1",          # ICMP
             "FilterRTID": str(random.randint(60000,70000)),
             "LayerName": "%%14610",
             "LayerRTID": "44"},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _event_client(ev: "AttackEvent") -> str:
    """The host that opened the step's connections (from what its packets showed)."""
    flows = (getattr(ev, "observed", None) or {}).get("flows") or []
    if flows:
        return flows[0][0]
    return ev.src_ip.split(",")[0].strip()


def _events_rdp_brute(ev: "AttackEvent", ctx: "AttackContext",
                       ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1110.001 — RDP brute force: multiple 4625 failures + optional 4740 lockout."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()

    tgt_ip   = ctx.targets[0] if ctx.targets else ev.dst_ip.split(",")[0].strip()
    tgt_host = ip_to_host.get(tgt_ip)
    computer = tgt_host.hostname if tgt_host else tgt_ip
    attacker = _event_client(ev)

    # 6 failed logon attempts
    usernames = ["Administrator", "admin", "administrator", "svc_rdp", ctx.pivot_user, "guest"]
    for i, uname in enumerate(usernames):
        evts.append(_win_event(4625, "Security", computer, _win_ts(ts, i * 3),
            {"SubjectUserSid": "S-1-0-0",
             "SubjectUserName": "-",
             "SubjectDomainName": "-",
             "TargetUserName": uname,
             "TargetDomainName": dom,
             "Status": "0xc000006d",
             "SubStatus": "0xc000006a",
             "FailureReason": "%%2313",
             "LogonType": "10",
             "LogonProcessName": "User32",
             "AuthenticationPackageName": "Negotiate",
             "WorkstationName": "-",
             "TransmittedServices": "-",
             "LmPackageName": "-",
             "KeyLength": "0",
             "IpAddress": attacker,
             "IpPort": str(random.randint(49152, 65535))},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

    # Account lockout if threshold exceeded
    if len(usernames) >= 5:
        evts.append(_win_event(4740, "Security", dc_hostname, _win_ts(ts, 18),
            {"TargetUserName": usernames[0],
             "SubjectUserSid": "S-1-5-18",
             "SubjectUserName": "SYSTEM",
             "SubjectDomainName": dom,
             "CallerComputer": computer},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_kerberoast(ev: "AttackEvent", ctx: "AttackContext",
                        ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1558.003 — Kerberoasting: multiple 4769 events with RC4 (0x17) encryption."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()
    pivot_host = ip_to_host.get(ctx.pivot_ip)
    pivot_computer = pivot_host.hostname if pivot_host else ctx.pivot_ip
    _evf = set(getattr(ev, "evasion", []) or [])
    enc = "0x12" if "kerberoast-aes" in _evf else "0x17"
    step = 120.0 if "kerberoast-slow" in _evf else 1.2

    spns = [
        ("svc_mssql",   f"MSSQLSvc/sql01.{domain}:1433"),
        ("svc_http",    f"HTTP/web01.{domain}"),
        ("svc_backup",  f"MSSQLSvc/backup01.{domain}:1433"),
        ("svc_exchange",f"exchangeMDB/mail01.{domain}"),
        ("svc_sccm",    f"SMSSVC/sccm01.{domain}"),
        ("svc_vmware",  f"HTTP/vcenter.{domain}:443"),
    ]
    for i, (svc_user, spn) in enumerate(spns):
        evts.append(_win_event(4769, "Security", dc_hostname, _win_ts(ts, i * step),
            {"SubjectUserSid": _sid(dom, ctx.pivot_user),
             "SubjectUserName": ctx.pivot_user,
             "SubjectDomainName": dom,
             "ServiceName": svc_user,
             "ServiceSid": _sid(dom, svc_user),
             "TicketOptions": "0x40800000",
             "TicketEncryptionType": enc,
             "IpAddress": f"::ffff:{ctx.pivot_ip}",
             "IpPort": str(random.randint(49152, 65535)),
             "Status": "0x0",
             "TransmittedServices": "-"},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_mimikatz(ev: "AttackEvent", ctx: "AttackContext",
                      ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1003.001 — LSASS dump: Sysmon Event 10 (ProcessAccess on lsass)."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()
    pivot_host = ip_to_host.get(ctx.pivot_ip)
    computer   = pivot_host.hostname if pivot_host else ctx.pivot_ip

    # 4656: Handle request to lsass.exe
    evts.append(_win_event(4656, "Security", computer, _win_ts(ts),
        {"SubjectUserSid": _sid(dom, ctx.pivot_user),
         "SubjectUserName": ctx.pivot_user,
         "SubjectDomainName": dom,
         "SubjectLogonId": _luid(),
         "ObjectServer": "Security",
         "ObjectType": "Process",
         "ObjectName": "C:\\Windows\\system32\\lsass.exe",
         "HandleId": "0x" + "".join(random.choices("0123456789abcdef", k=3)),
         "AccessList": "%%4484\n\t\t\t\t%%4485",
         "AccessMask": "0x1010"},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

    # Sysmon Event 10: ProcessAccess targeting lsass
    granted_access = random.choice(["0x1010", "0x1410", "0x1418", "0x143A"])
    calltrace = (
        "C:\\Windows\\SYSTEM32\\ntdll.dll+9d244|"
        "C:\\Windows\\System32\\KERNELBASE.dll+36b0a|"
        "C:\\Windows\\system32\\lsass.exe+1d2f5|"
        "UNKNOWN(0000000000000000)"
    )
    evts.append(_sysmon_event(10, computer, _win_ts(ts, 0.1),
        {"RuleName": "technique_id=T1003.001,technique_name=LSASS Memory",
         "UtcTime": _win_ts(ts, 0.1).replace("T", " ").replace("Z", ""),
         "SourceProcessGuid": _guid(),
         "SourceProcessId": str(_pid()),
         "SourceThreadId": str(random.randint(1000, 9999)),
         "SourceImage": random.choice([
             "C:\\Windows\\System32\\cmd.exe",
             "C:\\Windows\\Temp\\svchost.exe",
             "C:\\ProgramData\\Microsoft\\Windows\\update.exe",
         ]),
         "TargetProcessGuid": _guid(),
         "TargetProcessId": "688",
         "TargetImage": "C:\\Windows\\system32\\lsass.exe",
         "GrantedAccess": granted_access,
         "CallTrace": calltrace},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_pth(ev: "AttackEvent", ctx: "AttackContext",
                 ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1550.002 — Pass-the-Hash: 4624 (Type 3, NTLM) on target hosts."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()
    pivot_host = ip_to_host.get(ctx.pivot_ip)
    pivot_computer = pivot_host.hostname if pivot_host else ctx.pivot_ip

    for i, tgt_ip in enumerate(ctx.targets[:4]):
        tgt_host = ip_to_host.get(tgt_ip)
        computer = tgt_host.hostname if tgt_host else tgt_ip

        # 4624 on the TARGET host — network logon via PTH
        evts.append(_win_event(4624, "Security", computer, _win_ts(ts, i * 30 + 1),
            {"SubjectUserSid": "S-1-0-0",
             "SubjectUserName": "-",
             "SubjectDomainName": "-",
             "SubjectLogonId": "0x0",
             "TargetUserSid": _sid(dom, ctx.pivot_user),
             "TargetUserName": ctx.pivot_user,
             "TargetDomainName": dom,
             "LogonType": "3",
             "LogonProcessName": "NtLmSsp",
             "AuthenticationPackageName": "NTLM",
             "WorkstationName": pivot_computer,
             "LogonGuid": "{00000000-0000-0000-0000-000000000000}",
             "TransmittedServices": "-",
             "LmPackageName": "NTLM V2",
             "KeyLength": "128",
             "IpAddress": ctx.pivot_ip,
             "IpPort": str(random.randint(49152, 65535))},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

        # 4648 — explicit credentials used for outbound connection (on pivot)
        evts.append(_win_event(4648, "Security", pivot_computer, _win_ts(ts, i * 30 + 0.5),
            {"SubjectUserSid": _sid(dom, ctx.pivot_user),
             "SubjectUserName": ctx.pivot_user,
             "SubjectDomainName": dom,
             "SubjectLogonId": _luid(),
             "LogonGuid": "{00000000-0000-0000-0000-000000000000}",
             "TargetUserName": ctx.pivot_user,
             "TargetDomainName": dom,
             "TargetLogonGuid": "{00000000-0000-0000-0000-000000000000}",
             "TargetServerName": computer,
             "TargetInfo": f"cifs/{computer}",
             "ProcessId": hex(_pid()),
             "ProcessName": "C:\\Windows\\System32\\cmd.exe",
             "IpAddress": tgt_ip,
             "IpPort": "445"},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_psexec(ev: "AttackEvent", ctx: "AttackContext",
                    ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1569.002 — PsExec: 7045 (service install) + 4688 (process create) on DC."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()
    dc_host = ip_to_host.get(ctx.dc_ip)
    dc_computer = dc_host.hostname if dc_host else dc_hostname
    _svc = (getattr(ev, "evasion_detail", {}) or {}).get("service", "PSEXESVC")
    _svc_exe = _svc + ".exe"

    # 7045 on target (DC): service installed
    evts.append(_win_event(7045, "System", dc_computer, _win_ts(ts),
        {"ServiceName": _svc,
         "ImagePath": "%SystemRoot%\\" + _svc_exe,
         "ServiceType": "user mode service",
         "StartType": "demand start",
         "AccountName": "LocalSystem"},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

    # 4697 (Security): service installed
    evts.append(_win_event(4697, "Security", dc_computer, _win_ts(ts, 0.2),
        {"SubjectUserSid": _sid(dom, ctx.pivot_user),
         "SubjectUserName": ctx.pivot_user,
         "SubjectDomainName": dom,
         "SubjectLogonId": _luid(),
         "ServiceName": _svc,
         "ServiceFileName": "%SystemRoot%\\" + _svc_exe,
         "ServiceType": "0x10",
         "ServiceStartType": "3",
         "ServiceAccount": "LocalSystem"},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

    # 4688 (Security): PSEXESVC.exe process creation
    evts.append(_win_event(4688, "Security", dc_computer, _win_ts(ts, 0.5),
        {"SubjectUserSid": "S-1-5-18",
         "SubjectUserName": "SYSTEM",
         "SubjectDomainName": dom,
         "SubjectLogonId": "0x3e7",
         "NewProcessId": hex(_pid()),
         "NewProcessName": "C:\\Windows\\" + _svc_exe,
         "TokenElevationType": "%%1936",
         "ProcessId": "0x1f4",
         "CommandLine": "C:\\Windows\\PSEXESVC.exe",
         "TargetUserSid": "S-1-5-18",
         "TargetUserName": "SYSTEM",
         "TargetDomainName": dom,
         "TargetLogonId": "0x3e7",
         "ParentProcessName": "C:\\Windows\\System32\\services.exe"},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

    # Sysmon Event 1 (process create) on DC
    evts.append(_sysmon_event(1, dc_computer, _win_ts(ts, 0.5),
        {"RuleName": "technique_id=T1569.002,technique_name=Service Execution",
         "ProcessGuid": _guid(),
         "ProcessId": str(_pid()),
         "Image": "C:\\Windows\\" + _svc_exe,
         "CommandLine": "C:\\Windows\\" + _svc_exe,
         "CurrentDirectory": "C:\\Windows\\system32\\",
         "User": "NT AUTHORITY\\SYSTEM",
         "LogonGuid": _guid(),
         "LogonId": "0x3e7",
         "ParentProcessGuid": _guid(),
         "ParentProcessId": str(_pid()),
         "ParentImage": "C:\\Windows\\System32\\services.exe",
         "ParentCommandLine": "C:\\Windows\\system32\\services.exe",
         "IntegrityLevel": "System",
         "Hashes": _hash_set(_svc_exe),
         "ParentUser": "NT AUTHORITY\\SYSTEM"},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_http_c2(ev: "AttackEvent", ctx: "AttackContext",
                     ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1071.001 — HTTP C2: Sysmon Event 3 (network) + WFP 5156."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()
    pivot_host = ip_to_host.get(ctx.pivot_ip)
    computer   = pivot_host.hostname if pivot_host else ctx.pivot_ip

    beacon_procs = [
        "C:\\Windows\\System32\\svchost.exe",
        "C:\\Windows\\SysWOW64\\rundll32.exe",
        "C:\\ProgramData\\Microsoft\\Windows\\svchost.exe",
    ]
    proc = random.choice(beacon_procs)

    # Sysmon Event 3 — periodic network connections to C2
    for i in range(5):
        evts.append(_sysmon_event(3, computer, _win_ts(ts, i * 60),
            {"RuleName": "",
             "ProcessGuid": _guid(),
             "ProcessId": str(_pid()),
             "Image": proc,
             "User": dom + "\\" + ctx.pivot_user,
             "Protocol": "tcp",
             "Initiated": "true",
             "SourceIsIpv6": "false",
             "SourceIp": ctx.pivot_ip,
             "SourcePort": str(random.randint(49152, 65535)),
             "DestinationIsIpv6": "false",
             "DestinationIp": ctx.c2_ip,
             "DestinationPort": "80",
             "DestinationPortName": "http",
             "DestinationHostname": "-"},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

    # 5156 WFP allowed outbound (Security log)
    evts.append(_win_event(5156, "Security", computer, _win_ts(ts, 0.05),
        {"ProcessId": str(_pid()),
         "Application": proc,
         "Direction": "%%14592",   # Outbound
         "SourceAddress": ctx.pivot_ip,
         "SourcePort": str(random.randint(49152, 65535)),
         "DestAddress": ctx.c2_ip,
         "DestPort": "80",
         "Protocol": "6",          # TCP
         "FilterRTID": str(random.randint(60000, 70000)),
         "LayerName": "%%14610",
         "LayerRTID": "48"},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_dns_tunnel(ev: "AttackEvent", ctx: "AttackContext",
                        ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1071.004 — DNS tunneling: Sysmon Event 22 (DNS query) on pivot host."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()
    pivot_host = ip_to_host.get(ctx.pivot_ip)
    computer   = pivot_host.hostname if pivot_host else ctx.pivot_ip

    # Sysmon Event 22 (DNS query) — for each tunnel query
    tunnel_labels = [_dns_tunnel_label(random.randint(44, 55)) for _ in range(8)]
    for i, label in enumerate(tunnel_labels):
        qname = f"{label}.cdn.update-patch.net"
        evts.append(_sysmon_event(22, computer, _win_ts(ts, i * 2),
            {"RuleName": "technique_id=T1071.004,technique_name=DNS",
             "UtcTime": _win_ts(ts, i * 2).replace("T", " ").replace("Z", ""),
             "ProcessGuid": _guid(),
             "ProcessId": str(_pid()),
             "QueryName": qname,
             "QueryStatus": "0",
             "QueryResults": f"type:  16 {random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}",
             "Image": random.choice([
                 "C:\\Windows\\System32\\svchost.exe",
                 "C:\\Windows\\System32\\dllhost.exe",
             ]),
             "User": dom + "\\" + ctx.pivot_user},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

    # Sysmon Event 3 — DNS over TCP (for large tunnel transfers)
    evts.append(_sysmon_event(3, computer, _win_ts(ts, 1),
        {"Protocol": "tcp",
         "Initiated": "true",
         "SourceIp": ctx.pivot_ip,
         "SourcePort": str(random.randint(49152, 65535)),
         "DestinationIp": ctx.dc_ip,
         "DestinationPort": "53",
         "DestinationPortName": "domain",
         "Image": "C:\\Windows\\System32\\svchost.exe",
         "User": dom + "\\" + ctx.pivot_user},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_exfil(ev: "AttackEvent", ctx: "AttackContext",
                   ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1041 — Exfiltration: Sysmon Event 11 (file create) + Event 3 (outbound TLS)."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()
    pivot_host = ip_to_host.get(ctx.pivot_ip)
    computer   = pivot_host.hostname if pivot_host else ctx.pivot_ip

    # Sysmon Event 11 — staging archive created
    archive_name = random.choice(["data.zip", "backup.7z", "export.tar.gz",
                                   "files.rar", "documents.zip"])
    staging_path = f"C:\\Users\\{ctx.pivot_user}\\AppData\\Local\\Temp\\{archive_name}"
    evts.append(_sysmon_event(11, computer, _win_ts(ts, -30),
        {"RuleName": "",
         "UtcTime": _win_ts(ts, -30).replace("T", " ").replace("Z", ""),
         "ProcessGuid": _guid(),
         "ProcessId": str(_pid()),
         "Image": "C:\\Windows\\System32\\cmd.exe",
         "TargetFilename": staging_path,
         "CreationUtcTime": _win_ts(ts, -30).replace("T", " ").replace("Z", "")},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

    # Sysmon Event 3 — multiple large outbound TLS connections (chunked exfil)
    for i in range(5):
        evts.append(_sysmon_event(3, computer, _win_ts(ts, i * 12),
            {"RuleName": "",
             "Protocol": "tcp",
             "Initiated": "true",
             "SourceIp": ctx.pivot_ip,
             "SourcePort": str(random.randint(49152, 65535)),
             "DestinationIp": ctx.c2_ip,
             "DestinationPort": "443",
             "DestinationPortName": "https",
             "Image": random.choice([
                 "C:\\Windows\\System32\\certutil.exe",
                 "C:\\Windows\\System32\\curl.exe",
                 "C:\\Windows\\SysWOW64\\powershell.exe",
             ]),
             "User": dom + "\\" + ctx.pivot_user},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

    # 5156 WFP large outbound
    evts.append(_win_event(5156, "Security", computer, _win_ts(ts),
        {"ProcessId": str(_pid()),
         "Application": "C:\\Windows\\SysWOW64\\powershell.exe",
         "Direction": "%%14592",
         "SourceAddress": ctx.pivot_ip,
         "SourcePort": str(random.randint(49152, 65535)),
         "DestAddress": ctx.c2_ip,
         "DestPort": "443",
         "Protocol": "6",
         "FilterRTID": str(random.randint(60000, 70000)),
         "LayerName": "%%14610",
         "LayerRTID": "48"},
        label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_dcsync(ev: "AttackEvent", ctx: "AttackContext",
                    ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1003.006 — DCSync: 4662 (DS replication access) on DC."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()
    pivot_host = ip_to_host.get(ctx.pivot_ip)
    pivot_computer = pivot_host.hostname if pivot_host else ctx.pivot_ip

    # 4662 on DC — critical: non-DC initiating DS-Replication-Get-Changes-All
    ds_replication_guids = [
        "{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",  # DS-Replication-Get-Changes
        "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}",  # DS-Replication-Get-Changes-All
    ]
    for guid in ds_replication_guids:
        evts.append(_win_event(4662, "Security", dc_hostname, _win_ts(ts),
            {"SubjectUserSid": _sid(dom, ctx.pivot_user),
             "SubjectUserName": ctx.pivot_user,
             "SubjectDomainName": dom,
             "SubjectLogonId": _luid(),
             "ObjectServer": "DS",
             "ObjectType": "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}",   # domainDNS
             "ObjectName": f"DC={dom},DC={domain.split('.')[1]}",
             "OperationType": "Object Access",
             "HandleId": "0x0",
             "AccessList": "%%7688",
             "AccessMask": "0x100",
             "Properties": f"%%7688 {guid}",
             "AdditionalInfo": "",
             "AdditionalInfo2": ""},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_wmi_exec(ev: "AttackEvent", ctx: "AttackContext",
                      ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1047 — WMI execution: Sysmon Event 1 (WmiPrvSE spawning cmd) on target."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()

    for i, tgt_ip in enumerate(ctx.targets[:3]):
        tgt_host = ip_to_host.get(tgt_ip)
        computer = tgt_host.hostname if tgt_host else tgt_ip

        cmd_payload = (
            "cmd.exe /Q /c powershell.exe -NoP -NonI -W Hidden -Enc "
            + "".join(random.choices(string.ascii_letters + "+=", k=80))
        )

        # Sysmon Event 1 — WmiPrvSE.exe spawning cmd.exe
        evts.append(_sysmon_event(1, computer, _win_ts(ts, i * 60 + 1),
            {"RuleName": "technique_id=T1047,technique_name=WMI",
             "ProcessGuid": _guid(),
             "ProcessId": str(_pid()),
             "Image": "C:\\Windows\\System32\\cmd.exe",
             "CommandLine": cmd_payload,
             "CurrentDirectory": "C:\\Windows\\system32\\",
             "User": "NT AUTHORITY\\SYSTEM",
             "LogonGuid": _guid(),
             "LogonId": "0x3e7",
             "ParentProcessGuid": _guid(),
             "ParentProcessId": str(_pid()),
             "ParentImage": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe",
             "ParentCommandLine": "C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding",
             "IntegrityLevel": "System",
             "Hashes": _hash_set("cmd.exe"),
             "ParentUser": "NT AUTHORITY\\SYSTEM"},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))

        # 4688 on target — process creation
        evts.append(_win_event(4688, "Security", computer, _win_ts(ts, i * 60 + 1),
            {"SubjectUserSid": "S-1-5-18",
             "SubjectUserName": "SYSTEM",
             "SubjectDomainName": dom,
             "NewProcessId": hex(_pid()),
             "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
             "TokenElevationType": "%%1936",
             "ProcessId": hex(_pid()),
             "CommandLine": cmd_payload,
             "ParentProcessName": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

def _events_mfa_fatigue(ev: "AttackEvent", ctx: "AttackContext",
                         ip_to_host: dict, domain: str, dc_hostname: str) -> list:
    """T1621 — MFA push-bomb: many 4625 failures from same source IP."""
    evts = []
    ts   = ev.timestamp
    corr = ev.wireshark_filter
    dom  = domain.split(".")[0].upper()
    attacker = ctx.attacker_ip

    for i in range(12):
        evts.append(_win_event(4625, "Security", dc_hostname, _win_ts(ts, i * 8),
            {"SubjectUserSid": "S-1-0-0",
             "SubjectUserName": "-",
             "SubjectDomainName": "-",
             "TargetUserName": ctx.pivot_user,
             "TargetDomainName": dom,
             "Status": "0xc0000064",
             "SubStatus": "0xc000006a",
             "FailureReason": "%%2313",
             "LogonType": "3",
             "LogonProcessName": "Advapi",
             "AuthenticationPackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
             "WorkstationName": "-",
             "TransmittedServices": "-",
             "LmPackageName": "-",
             "KeyLength": "0",
             "IpAddress": attacker,
             "IpPort": str(random.randint(49152, 65535))},
            label="malicious", phase=ev.phase, ttp=ev.ttp, correlation_id=corr))
    return evts

# ── Dispatch table: TTP → event generator ─────────────────────────────────────
_TTP_EVENT_GENERATORS = {
    "T1018":     _events_icmp_sweep,
    "T1046":     _events_icmp_sweep,
    "T1110.001": _events_rdp_brute,
    "T1558.003": _events_kerberoast,
    "T1003.001": _events_mimikatz,
    "T1550.002": _events_pth,
    "T1569.002": _events_psexec,
    "T1071.001": _events_http_c2,
    "T1071.004": _events_dns_tunnel,
    "T1041":     _events_exfil,
    "T1003.006": _events_dcsync,
    "T1047":     _events_wmi_exec,
    "T1621":     _events_mfa_fatigue,
    "T1210":     _events_icmp_sweep,    # EternalBlue — network events only, reuse sweep
    "T1563.002": _events_rdp_brute,      # RDP hijacking — similar logon pattern
    "T1557.001": _events_icmp_sweep,     # LLMNR poisoning — network only
}

# Behavior (which generator made the step) → event generator. Steps that leave no host
# evidence (LDAP reads, a phishing lookup, a single TLS session) get no events.
_BEHAVIOR_EVENT_GENERATORS = {
    "icmp_sweep":  _events_icmp_sweep,
    "nmap_syn":    _events_icmp_sweep,
    "eternalblue": _events_icmp_sweep,
    "rdp_brute":   _events_rdp_brute,
    "kerberoast":  _events_kerberoast,
    "lsass_pipe":  _events_mimikatz,
    "pth":         _events_pth,
    "psexec":      _events_psexec,
    "http_c2":     _events_http_c2,
    "https_c2":    _events_http_c2,
    "dns_tunnel":  _events_dns_tunnel,
    "slow_dns_c2": _events_dns_tunnel,
    "exfil_https": _events_exfil,
    "dcsync":      _events_dcsync,
    "wmi_exec":    _events_wmi_exec,
    "mfa_fatigue": _events_mfa_fatigue,
}


# ── Main export function ──────────────────────────────────────────────────────

if __name__ == "__main__":
    main()
# ════════════════════════════════════════════════════════════════════════════
# FAST RAW PACKET BUILDERS
# Build TCP/UDP/ICMP packets directly from struct.pack — 100x faster than
# scapy construction.  Used by high-volume benign generators.
# Packets are also stored as LabeledPacket.raw_bytes so write_pcapng
# never calls bytes() on them a second time.
# ════════════════════════════════════════════════════════════════════════════

import socket as _socket

# Pre-computed int representations of common MAC bytes (avoid inet_aton per call)
def _mac_bytes(mac_str: str) -> bytes:
    """Convert 'aa:bb:cc:dd:ee:ff' to 6 raw bytes."""
    return bytes(int(x, 16) for x in mac_str.split(':'))

_IP_CACHE: dict = {}   # str → bytes, avoids repeated inet_aton

def _ip4(addr: str) -> bytes:
    b = _IP_CACHE.get(addr)
    if b is None:
        b = _socket.inet_aton(addr)
        _IP_CACHE[addr] = b
    return b

def _ip_chksum(hdr: bytes) -> int:
    """Fast 1s-complement checksum for a 20-byte IP header."""
    s = (struct.unpack_from('!10H', hdr, 0))
    t = sum(s)
    t = (t >> 16) + (t & 0xffff)
    t += t >> 16
    return (~t) & 0xffff

def _tcp_chksum(src_ip: bytes, dst_ip: bytes, tcp_seg: bytes) -> int:
    """TCP checksum over pseudo-header + TCP segment."""
    pseudo = src_ip + dst_ip + struct.pack('!BBH', 0, 6, len(tcp_seg))
    data   = pseudo + tcp_seg
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack_from('!%dH' % (len(data)//2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

def _udp_chksum(src_ip: bytes, dst_ip: bytes, udp_seg: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack('!BBH', 0, 17, len(udp_seg))
    data   = pseudo + udp_seg
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack_from('!%dH' % (len(data)//2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff

# Flags constants
_TCP_SYN     = 0x02
_TCP_ACK     = 0x10
_TCP_SA      = 0x12
_TCP_PA      = 0x18
_TCP_FA      = 0x11
_TCP_RA      = 0x14

def _eth_ip_tcp(src_mac: str, dst_mac: str,
                src_ip:  str, dst_ip:  str,
                sport: int,   dport: int,
                seq: int,     ack: int,
                flags: int,   window: int,
                payload: bytes = b'',
                vlan: int = 0) -> bytes:
    """Build a complete Ethernet/IP/TCP frame as raw bytes."""
    sm = _mac_bytes(src_mac); dm = _mac_bytes(dst_mac)
    si = _ip4(src_ip);        di = _ip4(dst_ip)

    tcp_seg = struct.pack('!HHIIBBH', sport, dport, seq, ack,
                          0x50, flags, window)
    tcp_seg += struct.pack('!HH', 0, 0)   # checksum placeholder + urgent
    tcp_seg += payload
    # Compute TCP checksum in-place
    chk = _tcp_chksum(si, di, tcp_seg)
    tcp_seg = tcp_seg[:16] + struct.pack('!H', chk) + tcp_seg[18:]

    total_len = 20 + len(tcp_seg)
    ip_hdr = struct.pack('!BBHHHBBH', 0x45, 0, total_len,
                         0x1234, 0x4000, 64, 6, 0)
    ip_hdr += si + di
    ip_chk = _ip_chksum(ip_hdr)
    ip_hdr = ip_hdr[:10] + struct.pack('!H', ip_chk) + ip_hdr[12:]

    if vlan:
        eth = sm + dm + struct.pack('!HHH', 0x8100, vlan, 0x0800)
    else:
        eth = sm + dm + b'\x08\x00'
    return eth + ip_hdr + tcp_seg


def _eth_ip_udp(src_mac: str, dst_mac: str,
                src_ip: str,  dst_ip: str,
                sport: int,   dport: int,
                payload: bytes,
                vlan: int = 0) -> bytes:
    """Build a complete Ethernet/IP/UDP frame as raw bytes."""
    sm = _mac_bytes(src_mac); dm = _mac_bytes(dst_mac)
    si = _ip4(src_ip);        di = _ip4(dst_ip)

    udp_len = 8 + len(payload)
    udp_seg = struct.pack('!HHH', sport, dport, udp_len) + b'\x00\x00' + payload
    chk = _udp_chksum(si, di, udp_seg)
    udp_seg = udp_seg[:6] + struct.pack('!H', chk) + udp_seg[8:]

    total_len = 20 + udp_len
    ip_hdr = struct.pack('!BBHHHBBH', 0x45, 0, total_len,
                         0x1234, 0x4000, 64, 17, 0)
    ip_hdr += si + di
    ip_chk = _ip_chksum(ip_hdr)
    ip_hdr = ip_hdr[:10] + struct.pack('!H', ip_chk) + ip_hdr[12:]

    if vlan:
        eth = sm + dm + struct.pack('!HHH', 0x8100, vlan, 0x0800)
    else:
        eth = sm + dm + b'\x08\x00'
    return eth + ip_hdr + udp_seg


def _make_lp_raw(raw: bytes, ts: float, label: str = "benign",
                 phase: str = "", ttp: str = "") -> "LabeledPacket":
    """Wrap raw bytes in a LabeledPacket with a minimal scapy stub.

    The pkt field holds a thin Scapy Ether() parsed from raw so that any code
    that reads lp.pkt still works.  The raw_bytes field holds the pre-serialised
    bytes so write_pcapng skips the bytes(pkt) call entirely.
    """
    from scapy.all import Ether as _Ether
    pkt = _Ether(raw)
    pkt.time = ts
    lp = LabeledPacket(pkt, label=label, phase=phase, ttp=ttp, raw_bytes=raw)
    return lp


