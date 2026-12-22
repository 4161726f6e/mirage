"""
Tests for the wire formats in mirage/wire.py and the generators built on them: Kerberos,
SMB2, DCE/RPC and TLS bytes must be structurally valid, and TCP conversations must have
ordered timestamps and consistent sequence numbers.

The last group decodes a generated capture with TShark, Suricata and Zeek and checks that
none of them reports a malformed packet or a parser error on Kerberos, SMB2, DCE/RPC or
TLS. Each tool is optional and its test is skipped when it is missing. Zeek runs from the
`zeek` binary, or from Docker when MIRAGE_ZEEK_IMAGE names an image (e.g. zeek/zeek:9.0.2).
"""
import json
import os
import random
import shutil
import struct
import subprocess

import pytest

from mirage import detections as D
from mirage import wire as W
from mirage.generator import (
    Host,
    _tls_session_tickets,
    gen_c2_https_slow,
    gen_dcsync,
    gen_exfil_https,
    gen_http2,
    gen_imap_idle,
    gen_kerberoast,
    gen_kerberos,
    gen_mfa_fatigue,
    gen_mimikatz,
    gen_psexec,
    gen_pth,
    gen_smb,
    gen_tls,
    gen_tls_resumed,
)

# ── helpers ──────────────────────────────────────────────────────────────────

def der_walk(b: bytes, depth: int = 0) -> int:
    """Walk a DER blob; every constructed value must contain exactly its children.
    Returns the number of TLVs seen. Raises AssertionError on any length mismatch."""
    i, n = 0, 0
    while i < len(b):
        tag = b[i]
        i += 1
        assert i < len(b), "truncated tag"
        ln = b[i]
        i += 1
        if ln & 0x80:
            k = ln & 0x7F
            assert 0 < k <= 4
            ln = int.from_bytes(b[i:i + k], "big")
            i += k
        assert i + ln <= len(b), f"value overruns its parent (tag {tag:#x})"
        if tag & 0x20:
            n += der_walk(b[i:i + ln], depth + 1)
        n += 1
        i += ln
    assert i == len(b)
    return n


def tls_records(stream: bytes):
    """Split a byte stream into (type, version, body) records; the lengths must add up."""
    out, i = [], 0
    while i < len(stream):
        ctype, ver, ln = struct.unpack(">BHH", stream[i:i + 5])
        assert ctype in (20, 21, 22, 23), f"bad content type {ctype}"
        assert ver in (0x0301, 0x0303)
        assert i + 5 + ln <= len(stream)
        out.append((ctype, ver, stream[i + 5:i + 5 + ln]))
        i += 5 + ln
    return out


def handshake_msgs(body: bytes):
    out, i = [], 0
    while i < len(body):
        ht = body[i]
        ln = int.from_bytes(body[i + 1:i + 4], "big")
        assert i + 4 + ln <= len(body)
        out.append((ht, body[i + 4:i + 4 + ln]))
        i += 4 + ln
    return out


def hello_extensions(hello: bytes, client: bool):
    i = 2 + 32
    i += 1 + hello[i]
    if client:
        i += 2 + int.from_bytes(hello[i:i + 2], "big")
        i += 1 + hello[i]
    else:
        i += 2 + 1
    end = i + 2 + int.from_bytes(hello[i:i + 2], "big")
    assert end == len(hello), "extensions length must reach the end of the hello"
    i += 2
    exts = []
    while i < end:
        et, el = struct.unpack(">HH", hello[i:i + 4])
        exts.append((et, hello[i + 4:i + 4 + el]))
        i += 4 + el
    assert i == end
    return exts


def host(ip="10.0.8.20", name="ws-020.corp.example.local", user="jdoe", ttl=128):
    """A Windows workstation by default; ttl=64 gives a Linux host (TCP timestamps)."""
    return Host(ip=ip, mac="aa:bb:cc:dd:ee:20", hostname=name, username=user,
                role="office", subnet="workstations", os_ttl=ttl)


TOPO = {"dc_ip": "10.0.0.10", "dc_mac": "aa:bb:cc:00:00:10", "file_svr_ip": "10.0.0.30",
        "names": {"10.0.0.10": "dc01.corp.example.local", "10.0.0.30": "filesvr.corp.example.local"}}
GW = "aa:bb:cc:00:00:01"


def flows(pkts):
    """Group TCP packets by conversation, in capture order."""
    out = {}
    for p in sorted(pkts, key=lambda p: float(p.time)):
        if not p.haslayer("TCP"):
            continue
        ip, t = p["IP"], p["TCP"]
        key = tuple(sorted([(ip.src, t.sport), (ip.dst, t.dport)]))
        out.setdefault(key, []).append(p)
    return out


def check_tcp(pkts):
    """Every conversation: strictly increasing time, SYN first, frames no bigger than
    Ethernet allows, and each side's sequence numbers continue from its previous segment."""
    for p in pkts:
        assert len(bytes(p)) <= 1514, "frame larger than the Ethernet MTU"
    for key, fl in flows(pkts).items():
        times = [float(p.time) for p in fl]
        assert times == sorted(times) and len(set(times)) == len(times), f"timestamps out of order in {key}"
        assert fl[0]["TCP"].flags == "S"
        nxt = {}
        for p in fl:
            ip, t = p["IP"], p["TCP"]
            side = (ip.src, t.sport)
            ln = len(bytes(t.payload)) + (1 if t.flags & 0x03 else 0)
            if side in nxt:
                assert t.seq == nxt[side], f"sequence gap in {key}"
            nxt[side] = (t.seq + ln) & 0xFFFFFFFF
            other = [s for s in nxt if s != side]
            if other and t.flags & 0x10:
                assert t.ack == nxt[other[0]], f"ACK does not match the peer's data in {key}"


def payload_stream(pkts, sport=None, dport=None):
    return b"".join(bytes(p["TCP"].payload) for p in sorted(pkts, key=lambda p: float(p.time))
                    if p.haslayer("TCP") and (sport is None or p["TCP"].sport == sport)
                    and (dport is None or p["TCP"].dport == dport))


def nbss_msgs(stream: bytes):
    out, i = [], 0
    while i < len(stream):
        assert stream[i] == 0
        ln = int.from_bytes(stream[i + 1:i + 4], "big")
        out.append(stream[i + 4:i + 4 + ln])
        i += 4 + ln
    assert i == len(stream)
    return out


# ── DER, Kerberos, SPNEGO, NTLM ──────────────────────────────────────────────

class TestKerberos:
    def setup_method(self):
        random.seed(5)

    def test_messages_are_valid_der(self):
        rep, tgt = W.krb_as_rep("jdoe", "CORP.EXAMPLE.LOCAL")
        msgs = [W.krb_as_req("jdoe", "CORP.EXAMPLE.LOCAL", "ws-020", 1, False),
                W.krb_as_req("jdoe", "CORP.EXAMPLE.LOCAL", "ws-020", 2, True), rep,
                W.krb_tgs_req(tgt, "CORP.EXAMPLE.LOCAL", ("ldap", "dc01.corp.example.local"), 3),
                W.krb_tgs_rep("jdoe", "CORP.EXAMPLE.LOCAL", ("ldap", "dc01.corp.example.local")),
                W.krb_error(25, "CORP.EXAMPLE.LOCAL", ("krbtgt", "CORP.EXAMPLE.LOCAL"), 1.7e9,
                            edata=W.preauth_required_edata("jdoe", "CORP.EXAMPLE.LOCAL")),
                W.krb_ap_req(tgt), W.krb_ap_rep()]
        for m in msgs:
            assert der_walk(m) > 5
        assert [m[0] for m in msgs] == [0x6A, 0x6A, 0x6B, 0x6C, 0x6D, 0x7E, 0x6E, 0x6F]

    def test_negative_etype_encodes(self):
        assert W.der_int(-135) == b"\x02\x02\xff\x79"
        assert W.der_int(128) == b"\x02\x02\x00\x80"
        assert W.der_int(0) == b"\x02\x01\x00"

    def test_scapy_decodes_kerberos(self):
        kerb = pytest.importorskip("scapy.layers.kerberos")
        rep, tgt = W.krb_as_rep("jdoe", "CORP.EXAMPLE.LOCAL")
        for m, cls in ((W.krb_as_req("jdoe", "CORP.EXAMPLE.LOCAL", "ws", 7, True), "KRB_AS_REQ"),
                       (rep, "KRB_AS_REP"),
                       (W.krb_tgs_req(tgt, "CORP.EXAMPLE.LOCAL", ("cifs", "filesvr"), 8), "KRB_TGS_REQ")):
            k = kerb.Kerberos(m)
            assert type(k.root).__name__ == cls
            assert b"Raw" not in k.summary().encode()

    def test_kerberoast_reply_matches_the_rc4_rule(self):
        pkts = []
        gen_kerberoast(pkts, host(), 1000.0, TOPO)
        reps = [bytes(p["UDP"].payload) for p in pkts if p["UDP"].sport == 88]
        reqs = [bytes(p["UDP"].payload) for p in pkts if p["UDP"].dport == 88]
        assert len(reps) == len(reqs) == 6
        for r in reps:
            der_walk(r)
            assert r[0] == 0x6D and b"\xa0\x03\x02\x01\x17" in r
            assert len(r) <= 1472                       # fits one UDP datagram
        for q in reqs:
            der_walk(q)
            assert b"\xa8\x05\x30\x03\x02\x01\x17" in q  # etype list asks only for RC4

    def test_logon_sequence(self):
        pkts = []
        gen_kerberos(pkts, host(), 1000.0, TOPO)
        msgs = [bytes(p["UDP"].payload)[0] for p in sorted(pkts, key=lambda p: float(p.time))]
        assert msgs == [0x6A, 0x7E, 0x6A, 0x6B, 0x6C, 0x6D, 0x6C, 0x6D]
        assert all(len(bytes(p["UDP"].payload)) <= 1472 for p in pkts)
        times = [float(p.time) for p in pkts]
        assert times == sorted(times)


class TestNtlm:
    def test_authenticate_offsets(self):
        random.seed(1)
        info = W.ntlm_target_info("CORP", "srv01", "corp.example.local", 1.7e9)
        a = W.ntlm_authenticate("jdoe", "CORP", "WS-020", info, 1.7e9, "cifs/10.0.0.5")
        assert a[:8] == b"NTLMSSP\x00" and struct.unpack("<I", a[8:12])[0] == 3
        fields = {}
        for k, name in enumerate(("lm", "nt", "dom", "usr", "wks", "key")):
            ln, _mx, off = struct.unpack("<HHI", a[12 + 8 * k:20 + 8 * k])
            fields[name] = a[off:off + ln]
        assert fields["usr"].decode("utf-16-le") == "jdoe"
        assert fields["dom"].decode("utf-16-le") == "CORP"
        assert fields["wks"].decode("utf-16-le") == "WS-020"
        assert fields["lm"] == bytes(24)
        assert fields["nt"][16:18] == b"\x01\x01"
        assert b"NTLMSSP\x00\x03\x00\x00\x00" in a      # what the pass-the-hash rule matches

    def test_spnego_tokens_are_der(self):
        random.seed(2)
        der_walk(W.spnego_init([W.OID_NTLMSSP], W.ntlm_negotiate()))
        der_walk(W.spnego_resp(1, W.OID_NTLMSSP, W.ntlm_challenge("CORP", "srv", "corp.example.local", 1.7e9)))
        der_walk(W.spnego_init([W.OID_MS_KRB5, W.OID_KRB5], W.gss_krb5(W.krb_ap_req(
            W.krb_ticket("R", ("cifs", "s"), 18, 2, 100)), b"\x01\x00")))


# ── TLS and X.509 ────────────────────────────────────────────────────────────

class TestTls:
    @pytest.mark.parametrize("profile", ["chrome", "schannel"])
    def test_client_hello_structure(self, profile):
        random.seed(3)
        ch, sid = W.client_hello("portal.example.com", profile)
        (ctype, _v, body), = tls_records(ch)
        (ht, hello), = handshake_msgs(body)
        assert ctype == 22 and ht == 1
        exts = hello_extensions(hello, client=True)
        assert any(et == 0 for et, _ in exts)
        assert any(et == 43 and b"\x03\x04" in d for et, d in exts)
        assert D.tls_sni(ch) == "portal.example.com"

    def test_psk_is_the_last_extension(self):
        random.seed(4)
        ch, _ = W.client_hello("a.example.com", psk=b"\x01" * 200, early_data=True)
        exts = hello_extensions(handshake_msgs(tls_records(ch)[0][2])[0][1], client=True)
        assert exts[-1][0] == 41 and any(et == 42 for et, _ in exts)

    def test_server_hellos(self):
        random.seed(6)
        sh = handshake_msgs(tls_records(W.server_hello_13(b"\x00" * 32))[0][2])[0][1]
        assert dict(hello_extensions(sh, client=False))[43] == b"\x03\x04"
        sh = handshake_msgs(tls_records(W.server_hello_12(b"\x00" * 32, alpn="h2"))[0][2])[0][1]
        assert 16 in dict(hello_extensions(sh, client=False))

    def test_certificates_are_der_and_named(self):
        random.seed(7)
        store = W.CertStore()
        chain = store.chain("files.example.com", 1.7e9, "public")
        assert len(chain) == 2
        for c in chain:
            der_walk(c)
        assert b"files.example.com" in chain[0] and b"*.example.com" in chain[0]
        assert store.chain("files.example.com", 1.8e9, "public") is chain     # reused
        selfsigned = store.chain("c2.example.net", 1.7e9, "self")
        assert len(selfsigned) == 1
        crypto = pytest.importorskip("cryptography.x509")
        c = crypto.load_der_x509_certificate(selfsigned[0])
        assert c.subject == c.issuer
        msg = handshake_msgs(tls_records(W.tls_certificate_12(chain))[0][2])[0]
        assert msg[0] == 11 and len(msg[1]) == 3 + sum(3 + len(c) for c in chain)

    def test_openssl_reads_certificate(self):
        crypto = pytest.importorskip("cryptography.x509")
        random.seed(8)
        cert = crypto.load_der_x509_certificate(W.CERTS.chain("x.example.org", 1.7e9, "public")[0])
        assert "x.example.org" in cert.subject.rfc4514_string()

    @pytest.mark.parametrize("ttl", [128, 64])
    @pytest.mark.parametrize("gen", ["tls", "resumed", "http2", "imap", "mfa", "c2", "exfil"])
    def test_tls_conversations(self, gen, ttl):
        random.seed(9)
        _tls_session_tickets.clear()
        pkts, h = [], host(ttl=ttl)
        if gen == "tls":
            gen_tls(pkts, h, "203.0.113.9", "app.example.com", 1000.0, GW)
        elif gen == "resumed":
            gen_tls_resumed(pkts, h, "203.0.113.9", "app.example.com", 1000.0, GW)
            gen_tls_resumed(pkts, h, "203.0.113.9", "app.example.com", 1100.0, GW)
        elif gen == "http2":
            gen_http2(pkts, h, "203.0.113.9", "teams.example.com", 1000.0, GW)
        elif gen == "imap":
            gen_imap_idle(pkts, h, "10.0.0.20", 1000.0, dur=3600, gw_mac=GW)
        elif gen == "mfa":
            gen_mfa_fatigue(pkts, h, "203.0.113.9", 1000.0, GW)
        elif gen == "c2":
            gen_c2_https_slow(pkts, h, "203.0.113.9", 1000.0, GW, count=2)
        else:
            gen_exfil_https(pkts, h, "203.0.113.9", 1000.0, GW)
        check_tcp(pkts)
        for key, fl in flows(pkts).items():
            port = 993 if gen == "imap" else 443
            cli = payload_stream(fl, dport=port)
            srv = payload_stream(fl, sport=port)
            crec, srec = tls_records(cli), tls_records(srv)
            assert crec[0][0] == 22 and handshake_msgs(crec[0][2])[0][0] == 1
            assert srec[0][0] == 22 and handshake_msgs(srec[0][2])[0][0] == 2
            assert any(r[0] == 23 for r in crec + srec)

    def test_exfil_resumes_after_the_first_upload(self):
        random.seed(10)
        _tls_session_tickets.clear()
        pkts = []
        gen_exfil_https(pkts, host(), "203.0.113.9", 1000.0, GW)
        fls = list(flows(pkts).values())
        assert len(fls) == 5
        server_bytes = [len(payload_stream(f, sport=443)) for f in fls]
        assert all(b < 1000 for b in server_bytes[1:])                 # resumed: no certificate
        assert all(len(payload_stream(f, dport=443)) > 10000 for f in fls)


# ── SMB2 and DCE/RPC ─────────────────────────────────────────────────────────

def smb2_check(msg: bytes):
    """SMB2 header and the offset/length pairs of the commands Mirage writes."""
    assert msg[:4] == b"\xfeSMB" and struct.unpack("<H", msg[4:6])[0] == 64
    cmd = struct.unpack("<H", msg[12:14])[0]
    resp = struct.unpack("<I", msg[16:20])[0] & 1
    body = msg[64:]
    size = struct.unpack("<H", body[:2])[0]
    expected = {(0, 0): 36, (0, 1): 65, (1, 0): 25, (1, 1): 9, (2, 0): 4, (2, 1): 4, (3, 0): 9,
                (3, 1): 16, (4, 0): 4, (4, 1): 4, (5, 0): 57, (5, 1): 89, (6, 0): 24, (6, 1): 60,
                (8, 0): 49, (8, 1): 17, (9, 0): 49, (9, 1): 17, (11, 0): 57, (11, 1): 49}
    assert size == expected[(cmd, resp)], f"structure size for command {cmd}"
    if (cmd, resp) == (1, 0):
        off, ln = struct.unpack("<HH", body[12:16])
        assert off == 0x58 and off + ln == len(msg)
        der_walk(msg[off:])
    if (cmd, resp) == (1, 1):
        off, ln = struct.unpack("<HH", body[4:8])
        assert off == 0x48 and off + ln == len(msg)
    if (cmd, resp) == (3, 0):
        off, ln = struct.unpack("<HH", body[4:8])
        assert msg[off:off + ln].decode("utf-16-le").startswith("\\\\")
    if (cmd, resp) == (5, 0):
        off, ln = struct.unpack("<HH", body[44:48])
        assert off == 0x78 and off + max(ln, 1) == len(msg)
    if (cmd, resp) == (0, 0):
        ctx_off, n = struct.unpack("<IH", body[28:34])
        assert ctx_off % 8 == 0 and n == 3
    if (cmd, resp) == (0, 1):
        sec_off, sec_len, ctx_off = struct.unpack("<HHI", body[56:64])
        assert sec_off == 0x80 and ctx_off % 8 == 0 and ctx_off >= sec_off + sec_len
        der_walk(msg[sec_off:sec_off + sec_len])
    if (cmd, resp) in ((9, 0), (11, 0), (8, 1), (11, 1)):
        rpc = {(9, 0): msg[0x70:], (11, 0): msg[0x78:], (8, 1): msg[0x50:], (11, 1): msg[0x70:]}[(cmd, resp)]
        if rpc[:2] == b"\x05\x00":
            assert struct.unpack("<H", rpc[8:10])[0] == len(rpc), "DCE/RPC frag length"
    return cmd, resp


class TestSmb2:
    @pytest.mark.parametrize("ttl", [128, 64])
    @pytest.mark.parametrize("gen", ["smb", "pth", "mimikatz", "psexec"])
    def test_smb_conversations(self, gen, ttl):
        random.seed(11)
        pkts, h = [], host(ttl=ttl)
        if gen == "smb":
            gen_smb(pkts, h, "10.0.0.30", "Finance$", 1000.0, GW)
        elif gen == "pth":
            gen_pth(pkts, h, "10.0.8.31", 1000.0, GW)
        elif gen == "mimikatz":
            gen_mimikatz(pkts, h, "10.0.0.10", 1000.0, GW)
        else:
            gen_psexec(pkts, h, "10.0.0.10", 1000.0, GW)
        check_tcp(pkts)
        cli = nbss_msgs(payload_stream(pkts, dport=445))
        srv = nbss_msgs(payload_stream(pkts, sport=445))
        assert len(cli) == len(srv)
        cmds = [smb2_check(m) for m in cli + srv]
        mids_c = [struct.unpack("<Q", m[24:32])[0] for m in cli]
        mids_s = [struct.unpack("<Q", m[24:32])[0] for m in srv]
        assert mids_c == mids_s == list(range(len(cli)))       # each response answers its request
        assert cmds[0] == (0, 0)
        stream = payload_stream(pkts, dport=445)
        if gen == "pth":
            assert b"NTLMSSP\x00\x03\x00\x00\x00" in stream and "ADMIN$".encode("utf-16-le") in stream
        if gen == "mimikatz":
            assert "lsarpc".encode("utf-16-le") in stream
            big = max(len(m) for m in srv)
            assert big > 1400
        if gen == "psexec":
            assert W.uuid_le(W.SVCCTL_UUID) in stream and b"MZ" in stream
            assert "PSEXESVC".encode("utf-16-le") in stream

    def test_dcsync_over_tcp(self):
        random.seed(12)
        pkts = []
        gen_dcsync(pkts, host(), "10.0.0.10", 1000.0, GW)
        check_tcp(pkts)
        fls = list(flows(pkts).values())
        assert len(fls) == 2
        ports = sorted({p["TCP"].dport for f in fls for p in f if p["IP"].src == "10.0.8.20"})
        assert ports[0] == 135 and ports[1] >= 49152
        bind = payload_stream(fls[1], dport=ports[1])
        assert bind[:3] == b"\x05\x00\x0b" and W.uuid_le(W.DRSUAPI_UUID) in bind
        pdus, i = 0, 0
        while i < len(bind):
            ln = struct.unpack("<H", bind[i + 8:i + 10])[0]
            pdus += 1
            i += ln
        assert i == len(bind) and pdus == 4


# ── Real tools ───────────────────────────────────────────────────────────────

def _zeek_cmd(pcap_dir, pcap_name, out_dir):
    if shutil.which("zeek"):
        return ["zeek", "-C", "-r", os.path.join(pcap_dir, pcap_name), "LogAscii::use_json=T"], out_dir
    image = os.environ.get("MIRAGE_ZEEK_IMAGE")
    if image and shutil.which("docker"):
        return ["docker", "run", "--rm", "-v", f"{pcap_dir}:/in:ro", "-v", f"{out_dir}:/out", "-w", "/out",
                image, "zeek", "-C", "-r", f"/in/{pcap_name}", "LogAscii::use_json=T"], None
    return None, None


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    from mirage.generator import AttackContext, build_enterprise, write_pcapng
    tmp = str(tmp_path_factory.mktemp("wire"))
    out = os.path.join(tmp, "apt29.pcapng")
    ctx = AttackContext(seed=21, mode="both", n_users=12, n_subnets=1, use_vlan=False,
                        duration_s=300, day_offset=8, output_file=out)
    labeled, topo, ctx = build_enterprise(n_users=12, n_servers=2, duration=300, day_offset=8,
                                          n_subnets=1, use_vlan=False, seed=21, mode="both",
                                          attack_ctx=ctx, threat_actor="APT29")
    # PsExec, pass-the-hash and lsarpc come from the generic chain; add them to this capture
    from mirage import generator as G
    extra = []
    pivot = next(h for h in ctx.hosts if h.ip == ctx.pivot_ip) if ctx.hosts else host()
    t0 = float(labeled[-1].pkt.time) + 5
    gen_mimikatz(extra, pivot, topo["dc_ip"], t0, topo["gateways"][pivot.subnet])
    gen_psexec(extra, pivot, topo["dc_ip"], t0 + 10, topo["gateways"][pivot.subnet])
    gen_pth(extra, pivot, topo["dc_ip"], t0 + 20, topo["gateways"][pivot.subnet])
    gen_kerberoast(extra, pivot, t0 + 30, topo)
    labeled += [G.LabeledPacket(p, label="malicious", phase="test", ttp="T0000") for p in extra]
    write_pcapng(labeled, out, topo, ctx=ctx)
    return out


IN_SCOPE = ("kerberos", "smb2", "spnego", "ntlmssp", "dcerpc", "tls", "x509", "lsarpc", "svcctl",
            "drsuapi", "epm")


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
def test_tshark_decodes_without_errors(capture):
    out = subprocess.run(["tshark", "-n", "-r", capture, "-Y", "_ws.malformed or _ws.expert.severity == error",
                          "-T", "fields", "-e", "frame.number", "-e", "frame.protocols"],
                         capture_output=True, text=True, check=True).stdout
    bad = [ln for ln in out.splitlines() if any(p in ln.split("\t")[-1].split(":") for p in IN_SCOPE)]
    assert not bad, bad[:10]
    counts = subprocess.run(["tshark", "-n", "-r", capture, "-T", "fields", "-e", "kerberos.msg_type",
                             "-e", "smb2.cmd", "-e", "tls.handshake.type", "-e", "lsarpc.opnum",
                             "-e", "svcctl.opnum"],
                            capture_output=True, text=True, check=True).stdout
    cols = list(zip(*[(ln.split("\t") + [""] * 5)[:5] for ln in counts.splitlines()]))
    assert all(any(c for c in col) for col in cols), "every protocol must be decoded at least once"


@pytest.mark.skipif(shutil.which("suricata") is None, reason="suricata not installed")
def test_suricata_parses_without_anomalies(capture, tmp_path):
    subprocess.run(["suricata", "-r", capture, "-l", str(tmp_path), "-k", "none", "-S", "/dev/null"],
                   capture_output=True, check=True)
    anomalies, types, errors = [], set(), {}
    with open(tmp_path / "eve.json") as fh:
        for line in fh:
            e = json.loads(line)
            if e["event_type"] == "anomaly" and e["anomaly"].get("app_proto") in ("krb5", "smb", "tls", "dcerpc"):
                if e["anomaly"].get("event") != "weak_encryption":   # RC4 tickets: Kerberoasting, on purpose
                    anomalies.append(e["anomaly"])
            types.add(e["event_type"])
            if e["event_type"] == "stats":
                errors = {p: v for p, v in e["stats"]["app_layer"]["error"].items()
                          if p in ("krb5_udp", "smb", "tls", "dcerpc_tcp") and any(v.values())}
    assert not anomalies, anomalies[:5]
    assert not errors, errors
    assert {"krb5", "smb", "tls"} <= types


def test_zeek_logs_protocol_fields(capture, tmp_path):
    cmd, cwd = _zeek_cmd(os.path.dirname(capture), os.path.basename(capture), str(tmp_path))
    if cmd is None:
        pytest.skip("zeek not installed (or set MIRAGE_ZEEK_IMAGE to run it from Docker)")
    subprocess.run(cmd, capture_output=True, check=True, cwd=cwd)

    def log(name):
        p = tmp_path / f"{name}.log"
        return [json.loads(x) for x in open(p)] if p.exists() else []

    krb, ssl, smb, dce, ntlm = log("kerberos"), log("ssl"), log("smb_mapping"), log("dce_rpc"), log("ntlm")
    assert krb and all(k.get("client") for k in krb if k["request_type"] in ("AS", "TGS"))
    assert {"AS", "TGS"} <= {k["request_type"] for k in krb}
    assert any(k.get("cipher") == "rc4-hmac" for k in krb)
    assert ssl and all(s.get("version") and s.get("server_name") for s in ssl)
    assert any(s.get("cert_chain_fps") for s in ssl) and log("x509")
    assert any(m.get("path", "").endswith("ADMIN$") for m in smb)
    ops = {(d["endpoint"], d["operation"]) for d in dce}
    assert ("svcctl", "CreateServiceW") in ops and ("lsarpc", "LsarEnumerateAccounts") in ops
    assert ("drsuapi", "DRSGetNCChanges") in ops
    assert ntlm and ntlm[0].get("username")
    weird = [w for w in log("weird") if w.get("id.resp_p") in (88, 135, 443, 445, 993)]
    assert not weird, weird[:5]
    an = [a for a in log("analyzer") if a.get("id.resp_p") in (88, 135, 443, 445, 993)]
    assert not an, an[:5]
