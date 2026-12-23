"""Network evasion forms: the same attack step, disguised the way real operators disguise it.

A form changes how one kind of attack step looks on the wire (and in the host events that go
with it) while the step still does the same thing: the beacon still beacons, the Kerberoast
still returns crackable tickets, the tunnel still carries data. ``mirage evade`` generates a
run per form and reports which detection rules still catch the step, so a team can see how
robust each rule is, not only whether it fires on the textbook form.

Every form is tradecraft that public tools or reported intrusions use; each entry says which.
None of them breaks the protocol: Zeek, Suricata and TShark decode every form as cleanly as
the plain one (tests/test_evasion.py checks that with whichever tools are installed).

How a form is applied: ``activate([...])`` before a run is built; the attack generators ask
``on("form-id")`` at the point the form changes. Generators that also produce benign traffic
(gen_dns, gen_tls) are never changed; the attack call sites change the values they pass.
``detail(key, value)`` records what a form chose (a service name, the times of each attempt),
and the step's ``tag()`` moves it into the step's AttackEvent so the host events can follow.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence


@dataclass(frozen=True)
class Form:
    id: str
    behaviors: tuple            # detections.py behavior keys this form changes
    title: str                  # short, plain description of the disguise
    change: str                 # what changes on the wire (and in host events)
    seen_in: str                # public tools or reporting that use it
    aims_at: str                # the kind of rule it tends to defeat


FORMS: List[Form] = [
    # ── HTTPS beacon (T1071.001 over TLS) ────────────────────────────────────
    Form("c2-domain-rotation", ("https_c2",),
         "Beacon to a new server name",
         "The beacon's TLS server name (SNI) and certificate name change to a name the run has not "
         "used before; the C2 address stays the same.",
         "C2 frameworks rotate domains per profile or per campaign (Cobalt Strike, Sliver, Mythic).",
         "IOC rules pinned to a server name"),
    Form("c2-no-sni", ("https_c2",),
         "Beacon without a server name",
         "The ClientHello carries no server_name extension, as a beacon configured with a bare IP "
         "sends; the certificate is a self-signed one for the address.",
         "Implants that call home to an IP address (Cobalt Strike, Metasploit, many commodity RATs).",
         "rules that need tls.sni or ssl.log server_name"),
    Form("c2-port-8443", ("https_c2",),
         "Beacon on TCP 8443",
         "The same TLS beacon to port 8443 instead of 443.",
         "Common alternate HTTPS listener port for C2 servers.",
         "rules that pin destination port 443"),
    Form("c2-go-tls-client", ("https_c2",),
         "Beacon from a Go TLS client",
         "The ClientHello comes from Go's crypto/tls (no GREASE, Go's cipher and extension order), "
         "so JA3/JA4 differ from browsers and Windows SChannel.",
         "Go implants such as Sliver and Merlin use Go's TLS stack.",
         "rules or allow-lists keyed on a client TLS fingerprint"),

    # ── Plain HTTP beacon (T1071.001) ────────────────────────────────────────
    Form("http-c2-domain-host", ("http_c2",),
         "HTTP beacon with a domain in the Host header",
         "Requests carry a domain name in Host instead of the bare C2 address.",
         "Most HTTP C2 profiles set a Host header that looks like a CDN or web site.",
         "rules that look for a bare-IP Host header"),
    Form("http-c2-post", ("http_c2",),
         "HTTP beacon that checks in with POST",
         "Check-ins are POST requests with a small encoded body instead of GET.",
         "Cobalt Strike malleable profiles (http-post), Empire and Mythic HTTP profiles.",
         "rules that pin the request method"),
    Form("http-c2-slow", ("http_c2",),
         "HTTP beacon that sleeps five minutes",
         "Six check-ins about five minutes apart (20% jitter) instead of fifteen a minute apart.",
         "Operators lengthen sleep times to stay under rate thresholds (sleep 300 in most frameworks).",
         "threshold rules that count requests per window"),
    Form("http-c2-port-8080", ("http_c2",),
         "HTTP beacon on TCP 8080",
         "The same HTTP beacon to port 8080.",
         "Common alternate HTTP listener port.",
         "rules that pin destination port 80"),

    # ── DNS tunnelling and slow DNS C2 (T1071.004) ───────────────────────────
    Form("dns-hex-labels", ("dns_tunnel", "slow_dns_c2"),
         "Tunnel data encoded as hex",
         "Labels carry hex (0-9, a-f) instead of base32.",
         "dnscat2 encodes its data as hex by default.",
         "rules that match a base32 alphabet"),
    Form("dns-short-labels", ("dns_tunnel", "slow_dns_c2"),
         "Tunnel data split into short labels",
         "Each query spreads its data over four or five labels of 10 to 14 characters.",
         "Tunnel tools let operators set the label size (DNSExfiltrator, dnscat2's max-length).",
         "rules that need one long label"),
    Form("dns-cname-queries", ("dns_tunnel", "slow_dns_c2"),
         "Tunnel over CNAME queries",
         "Queries ask for CNAME records and the answers come back as CNAME targets, not TXT.",
         "dnscat2 and iodine can use CNAME, MX, A and other record types.",
         "rules that only watch TXT queries"),
    Form("dns-slow", ("dns_tunnel",),
         "Tunnel that sends one query every 15 to 25 seconds",
         "The same twenty queries, paced 15 to 25 seconds apart instead of about two.",
         "Low-and-slow exfiltration settings in tunnel tools.",
         "threshold rules that count queries per minute"),

    # ── Exfiltration over HTTPS (T1041) ──────────────────────────────────────
    Form("exfil-small-chunks", ("exfil_https",),
         "Upload in many small pieces",
         "24 uploads of 2 to 4 kB, each on its own short TLS connection, instead of five of about 14 kB.",
         "Chunked exfiltration (rclone chunk sizes, Cobalt Strike and Brute Ratel download chunks).",
         "rules that need over 10 kB in one connection"),
    Form("exfil-port-8443", ("exfil_https",),
         "Upload over TCP 8443",
         "The same uploads to port 8443.",
         "Alternate HTTPS port on the C2 server.",
         "rules that pin destination port 443"),
    Form("exfil-server-replies", ("exfil_https",),
         "Upload that gets a full reply",
         "The server answers each upload with 1.5 to 3 kB, like a cloud storage API returning metadata.",
         "Exfiltration to storage APIs (S3, Mega, Dropbox) and C2 servers that pad replies.",
         "rules that require the server to send almost nothing back"),

    # ── Kerberoasting (T1558.003) ────────────────────────────────────────────
    Form("kerberoast-aes", ("kerberoast",),
         "Kerberoast asking for AES tickets",
         "TGS requests offer AES256 and AES128 only, so the DC returns AES256 service tickets "
         "(etype 18); event 4769 shows TicketEncryptionType 0x12.",
         "Rubeus kerberoast /aes and similar options, used to avoid RC4-based detections.",
         "rules that look for RC4 (etype 23 / 0x17) tickets"),
    Form("kerberoast-slow", ("kerberoast",),
         "Kerberoast one account every two minutes",
         "The six service tickets are requested 90 to 150 seconds apart instead of within seconds.",
         "Rubeus kerberoast /delay and /jitter.",
         "threshold rules that count tickets per minute"),
    Form("kerberoast-tcp", ("kerberoast",),
         "Kerberoast over TCP",
         "The TGS exchanges run over TCP port 88 (length-prefixed) instead of UDP.",
         "Impacket's GetUserSPNs.py talks to the KDC over TCP.",
         "rules written only for Kerberos over UDP"),

    # ── LSA access over SMB (T1003.001) ──────────────────────────────────────
    Form("lsarpc-via-lsass-pipe", ("lsass_pipe",),
         "Reach the LSA interface through the lsass pipe",
         "The client opens the \\PIPE\\lsass alias instead of \\PIPE\\lsarpc; the LSA RPC calls are the same.",
         "Windows registers both pipe names for the LSA RPC server; tools can open either.",
         "rules that match the lsarpc pipe name"),

    # ── Remote service execution (T1569.002) ─────────────────────────────────
    Form("psexec-renamed-service", ("psexec",),
         "PsExec with a renamed service",
         "The service and its binary get a different name than PSEXESVC; events 7045, 4697 and 4688 "
         "show that name.",
         "PsExec's -r option, and PsExec clones (Impacket psexec.py uses a random service name).",
         "rules that look for the PSEXESVC name"),
    Form("svcctl-over-tcp", ("psexec",),
         "Service control over RPC on TCP",
         "The binary is still copied to ADMIN$, but the service is created over MS-SCMR on a dynamic "
         "TCP port found through the endpoint mapper (port 135), with Kerberos packet privacy, "
         "instead of over the svcctl pipe on SMB.",
         "MS-SCMR supports ncacn_ip_tcp as well as named pipes; RPC tooling can choose the transport.",
         "rules that expect service control over SMB port 445"),

    # ── Port scan (T1046) ────────────────────────────────────────────────────
    Form("scan-polite", ("nmap_syn",),
         "SYN scan at polite speed",
         "Probes are 0.4 seconds apart (nmap -T2) instead of about 25 ms.",
         "nmap -T2/-T1 timing templates and --scan-delay.",
         "threshold rules that count SYNs in a few seconds"),
    Form("scan-connect", ("nmap_syn",),
         "TCP connect scan",
         "Probes use the operating system's own connect(): full SYN options, a completed handshake on "
         "open ports, then RST.",
         "nmap -sT (the default without raw-socket privileges), and most scanners in implants.",
         "rules that expect bare raw-socket SYNs"),

    # ── Ping sweep (T1018) ───────────────────────────────────────────────────
    Form("sweep-slow", ("icmp_sweep",),
         "Ping sweep with one probe a second",
         "Echo requests one to two seconds apart instead of 20 ms.",
         "nmap -sn --scan-delay, and slow sweeps in post-exploitation kits.",
         "threshold rules that count echo requests in seconds"),

    # ── RDP brute force (T1110.001) ──────────────────────────────────────────
    Form("rdp-no-cookie", ("rdp_brute",),
         "RDP connection requests without a cookie",
         "The X.224 connection request carries no mstshash cookie, only an RDP negotiation request "
         "for TLS and CredSSP.",
         "Brute-force and scanning tools that build the request themselves often leave the cookie out.",
         "rules that match the mstshash cookie"),
    Form("rdp-slow", ("rdp_brute",),
         "RDP password guessing once every 30 to 60 seconds",
         "The six attempts are 30 to 60 seconds apart; the 4625 events follow.",
         "Hydra -W and similar waits, password spraying at low rates.",
         "threshold rules that count attempts per minute"),

    # ── Phishing link to a lookalike domain (T1566.002) ──────────────────────
    Form("lookalike-brand-subdomain", ("lookalike",),
         "Brand name as a subdomain",
         "The lookalike puts the brand in its own label (sharepoint.<name>.com) instead of joining it "
         "with a hyphen.",
         "Phishing kits register a neutral domain and put the brand in a subdomain.",
         "rules that look for '<brand>-'"),
    Form("lookalike-typosquat", ("lookalike",),
         "Misspelled brand",
         "The brand is misspelled by swapping two letters (sharepiont-, onedirve-).",
         "Typosquatting is common in credential phishing domains.",
         "rules that match the exact brand spelling"),
    Form("lookalike-other-brand", ("lookalike",),
         "A brand the rule does not list",
         "The lookalike imitates DocuSign instead of a Microsoft or Okta brand.",
         "Document-signing lures are among the most used phishing themes.",
         "rules with a fixed list of brands"),

    # ── MFA push bombing (T1621) ─────────────────────────────────────────────
    Form("mfa-slow", ("mfa_fatigue",),
         "MFA push requests every two to three minutes",
         "Sign-in attempts are two to three minutes apart instead of 3 to 12 seconds; the 4625 events follow.",
         "Reported MFA-fatigue campaigns that spread pushes over an hour or a night.",
         "threshold rules that count sign-ins per ten minutes"),

    # ── LDAP reconnaissance (T1069.002) ──────────────────────────────────────
    Form("ldaps", ("ldap_recon",),
         "LDAP enumeration over TLS",
         "The same searches run over LDAPS on port 636, so the filters are encrypted.",
         "SharpHound --secureldap and ldapsearch -H ldaps://.",
         "rules that read LDAP filters on port 389"),
]

BY_ID: Dict[str, Form] = {f.id: f for f in FORMS}

#: behaviors that have no form in this release, with the reason the report shows
NO_FORMS: Dict[str, str] = {
    "dcsync": "no form yet (DRSUAPI only runs over RPC on TCP and its bind is always visible)",
    "eternalblue": "no form (the exploit needs SMBv1 as it is)",
    "wmi_exec": "no form yet",
    "pth": "no form yet (SMB3-encryption and paced-logon forms are planned)",
}


def forms_for(behaviors: Iterable[str]) -> List[Form]:
    """Forms that change at least one of the given behaviors, in catalog order."""
    bs = set(behaviors)
    if bs & {"dns_lookup", "tls_session"}:
        bs.add("lookalike")
    return [f for f in FORMS if bs & set(f.behaviors)]


def resolve(names: Sequence[str]) -> List[str]:
    """Form ids from user input (ids, comma lists, 'all'). Raises ValueError on an unknown id."""
    out: List[str] = []
    for n in names:
        for x in (s.strip() for s in str(n).split(",")):
            if not x:
                continue
            ids = [f.id for f in FORMS] if x.lower() == "all" else [x]
            for i in ids:
                if i not in BY_ID:
                    raise ValueError(f"unknown evasion form {i!r} (see mirage --list-evasions)")
                if i not in out:
                    out.append(i)
    return out


def catalog_text() -> str:
    lines = [f"Network evasion forms ({len(FORMS)}):", ""]
    cur = None
    for f in FORMS:
        beh = ", ".join(f.behaviors)
        if beh != cur:
            lines.append(f"  [{beh}]")
            cur = beh
        lines.append(f"    {f.id:26s} {f.title}")
        lines.append(f"    {'':26s} seen in: {f.seen_in}")
    lines += ["", "No forms yet for: DCSync (dcsync), EternalBlue (eternalblue), WMI exec (wmi_exec),",
              "                 pass-the-hash (pth).",
              "Use one with:  mirage --evasion FORM ...   or score rules with:  mirage evade"]
    return "\n".join(lines)


# ════════════════════════════════════════════════════════════════════════════
# Runtime state for the run being built
# ════════════════════════════════════════════════════════════════════════════

ACTIVE: List[str] = []                 # form ids applied to this run
_STEP: Dict[str, object] = {}          # what forms chose for the step being generated
_USED: List[str] = []                  # forms that changed something in this step


def activate(ids: Sequence[str]) -> None:
    ACTIVE[:] = list(ids)
    _STEP.clear()
    _USED.clear()


def on(form_id: str) -> bool:
    """True when the form is active for this run. Records the use for the current step."""
    if form_id in ACTIVE:
        if form_id not in _USED:
            _USED.append(form_id)
        return True
    return False


def detail(key: str, value) -> None:
    _STEP[key] = value


def take_step() -> tuple:
    """(forms used, details) for the step just generated; resets for the next step."""
    used, det = list(_USED), dict(_STEP)
    _USED.clear()
    _STEP.clear()
    return used, det


def comment_suffix(used: Optional[List[str]]) -> str:
    return "|evasion=" + "+".join(used) if used else ""
