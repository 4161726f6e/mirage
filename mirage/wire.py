"""Wire formats for Mirage's Kerberos, SMB2, DCE/RPC and TLS traffic.

Everything here builds bytes that real parsers (Zeek, Suricata, Wireshark/TShark) decode
without errors: DER-encoded Kerberos messages, SPNEGO/NTLMSSP tokens, SMB2 commands with
correct offsets and lengths, DCE/RPC PDUs with NDR stubs, TLS 1.2/1.3 handshakes and X.509
certificates. Secrets (keys, ciphertext, signatures) are random bytes of the right length,
since no tool can check them without the keys.

TcpConv drives one TCP conversation: handshake, ordered timestamps, consistent sequence
and acknowledgement numbers, MSS-sized segments and a clean close.

All randomness comes from the global `random` module, so a run's seed decides the bytes.
"""
from __future__ import annotations

import datetime as _dt
import random
import struct
import uuid as _uuid

# ════════════════════════════════════════════════════════════════════════════
# DER (ASN.1) encoding
# ════════════════════════════════════════════════════════════════════════════


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(sorted(items)))


def ctx(n: int, content: bytes) -> bytes:
    """Context-specific constructed tag [n]."""
    return tlv(0xA0 + n, content)


def app(n: int, content: bytes) -> bytes:
    """Application constructed tag [APPLICATION n] (n < 31)."""
    return tlv(0x60 + n, content)


def der_int(v: int) -> bytes:
    return tlv(0x02, v.to_bytes((v.bit_length() + 8) // 8 or 1, "big", signed=True))


def der_bool(v: bool) -> bytes:
    return tlv(0x01, b"\xff" if v else b"\x00")


def der_enum(v: int) -> bytes:
    return tlv(0x0A, v.to_bytes(1, "big"))


def der_null() -> bytes:
    return b"\x05\x00"


def octets(b: bytes) -> bytes:
    return tlv(0x04, b)


def bits(b: bytes, unused: int = 0) -> bytes:
    return tlv(0x03, bytes([unused]) + b)


def gstr(s: str) -> bytes:
    """KerberosString (GeneralString)."""
    return tlv(0x1B, s.encode())


def utf8(s: str) -> bytes:
    return tlv(0x0C, s.encode())


def printable(s: str) -> bytes:
    return tlv(0x13, s.encode())


def gtime(t: float) -> bytes:
    d = _dt.datetime.fromtimestamp(int(t), _dt.timezone.utc)
    return tlv(0x18, d.strftime("%Y%m%d%H%M%SZ").encode())


def utctime(t: float) -> bytes:
    d = _dt.datetime.fromtimestamp(int(t), _dt.timezone.utc)
    return tlv(0x17, d.strftime("%y%m%d%H%M%SZ").encode())


def oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(enc))
    return tlv(0x06, bytes(out))


def rand_bytes(n: int) -> bytes:
    return random.getrandbits(8 * n).to_bytes(n, "big") if n else b""


# ════════════════════════════════════════════════════════════════════════════
# Kerberos (RFC 4120)
# ════════════════════════════════════════════════════════════════════════════

KRB_AES256 = 18
KRB_AES128 = 17
KRB_RC4 = 23
# What a Windows 10/11 client offers, strongest first
WINDOWS_ETYPES = [KRB_AES256, KRB_AES128, KRB_RC4, 24, -135]
# Windows asks for tickets that never end; the KDC caps them by policy
KRB_FOREVER = 2136422885.0          # 2037-09-13 02:48:05 UTC
NT_PRINCIPAL = 1
NT_SRV_INST = 2
NT_ENTERPRISE = 10

KDC_ERR_PREAUTH_REQUIRED = 25


def krb_principal(ntype: int, *names: str) -> bytes:
    return seq(ctx(0, der_int(ntype)), ctx(1, seq(*[gstr(n) for n in names])))


def krb_enc(etype: int, cipher: bytes, kvno: int = None) -> bytes:
    items = [ctx(0, der_int(etype))]
    if kvno is not None:
        items.append(ctx(1, der_int(kvno)))
    items.append(ctx(2, octets(cipher)))
    return seq(*items)


def krb_cipher_len(etype: int, plain: int) -> int:
    """Ciphertext length for a plaintext of `plain` bytes."""
    if etype == KRB_RC4:
        return plain + 24                    # 16 checksum + 8 confounder
    return plain + 16 + 12                   # 16 confounder + 12 HMAC (AES-CTS)


def krb_ticket(realm: str, sname: tuple, etype: int, kvno: int, cipher_len: int) -> bytes:
    return app(1, seq(ctx(0, der_int(5)), ctx(1, gstr(realm)),
                      ctx(2, krb_principal(NT_SRV_INST, *sname)),
                      ctx(3, krb_enc(etype, rand_bytes(cipher_len), kvno))))


def krb_padata(ptype: int, value: bytes) -> bytes:
    return seq(ctx(1, der_int(ptype)), ctx(2, octets(value)))


def _netbios_addr(name: str) -> bytes:
    nb = name.split(".")[0].upper()[:15].ljust(16).encode()
    return seq(seq(ctx(0, der_int(20)), ctx(1, octets(nb))))


def krb_req_body(realm: str, sname: tuple, nonce: int, etypes: list, cname: str = None,
                 options: int = 0x40810010, addr_host: str = None, extra: bytes = b"") -> bytes:
    items = [ctx(0, bits(options.to_bytes(4, "big")))]
    if cname is not None:
        items.append(ctx(1, krb_principal(NT_PRINCIPAL, cname)))
    items.append(ctx(2, gstr(realm)))
    items.append(ctx(3, krb_principal(NT_SRV_INST, *sname)))
    items.append(ctx(5, gtime(KRB_FOREVER)))
    if cname is not None:
        items.append(ctx(6, gtime(KRB_FOREVER)))
    items.append(ctx(7, der_int(nonce)))
    items.append(ctx(8, seq(*[der_int(e) for e in etypes])))
    if addr_host:
        items.append(ctx(9, _netbios_addr(addr_host)))
    return seq(*items) + extra


def _kdc_req(app_no: int, msg_type: int, padata: list, body: bytes) -> bytes:
    items = [ctx(1, der_int(5)), ctx(2, der_int(msg_type))]
    if padata:
        items.append(ctx(3, seq(*padata)))
    items.append(ctx(4, body))
    return app(app_no, seq(*items))


def pa_pac_request(include: bool = True) -> bytes:
    return krb_padata(128, seq(ctx(0, der_bool(include))))


def pa_enc_timestamp(etype: int = KRB_AES256) -> bytes:
    return krb_padata(2, krb_enc(etype, rand_bytes(krb_cipher_len(etype, 28))))


def krb_as_req(user: str, realm: str, host: str, nonce: int, preauth: bool) -> bytes:
    pa = ([pa_enc_timestamp()] if preauth else []) + [pa_pac_request()]
    body = krb_req_body(realm, ("krbtgt", realm), nonce, WINDOWS_ETYPES, cname=user, addr_host=host)
    return _kdc_req(10, 10, pa, body)


def krb_ap_req(tgt: bytes, etype: int = KRB_AES256, options: int = 0, auth_plain: int = 120) -> bytes:
    return app(14, seq(ctx(0, der_int(5)), ctx(1, der_int(14)),
                       ctx(2, bits(options.to_bytes(4, "big"))), ctx(3, tgt),
                       ctx(4, krb_enc(etype, rand_bytes(krb_cipher_len(etype, auth_plain))))))


def krb_ap_rep(etype: int = KRB_AES256) -> bytes:
    return app(15, seq(ctx(0, der_int(5)), ctx(1, der_int(15)),
                       ctx(2, krb_enc(etype, rand_bytes(krb_cipher_len(etype, 40))))))


def krb_tgs_req(tgt: bytes, realm: str, sname: tuple, nonce: int, etypes: list = None,
                options: int = 0x40810000, session_etype: int = KRB_AES256) -> bytes:
    pa = [krb_padata(1, krb_ap_req(tgt, session_etype)),
          krb_padata(167, seq(ctx(0, bits(b"\x40\x00\x00\x00"))))]   # PA-PAC-OPTIONS: branch-aware
    body = krb_req_body(realm, sname, nonce, etypes or WINDOWS_ETYPES, options=options)
    return _kdc_req(12, 12, pa, body)


def krb_rep(app_no: int, msg_type: int, user: str, realm: str, ticket: bytes,
            etype: int, enc_plain: int, padata: list = None) -> bytes:
    items = [ctx(0, der_int(5)), ctx(1, der_int(msg_type))]
    if padata:
        items.append(ctx(2, seq(*padata)))
    items += [ctx(3, gstr(realm)), ctx(4, krb_principal(NT_PRINCIPAL, user)), ctx(5, ticket),
              ctx(6, krb_enc(etype, rand_bytes(krb_cipher_len(etype, enc_plain)),
                             None if app_no == 13 else random.choice([2, 3, 5])))]
    return app(app_no, seq(*items))


def etype_info2(user: str, realm: str) -> bytes:
    salt = realm + user
    return seq(seq(ctx(0, der_int(KRB_AES256)), ctx(1, gstr(salt))),
               seq(ctx(0, der_int(KRB_RC4))))


def krb_as_rep(user: str, realm: str, ticket_len: int = 900) -> bytes:
    tgt = krb_ticket(realm, ("krbtgt", realm), KRB_AES256, 2, ticket_len)
    return krb_rep(11, 11, user, realm, tgt, KRB_AES256, 280,
                   [krb_padata(19, seq(seq(ctx(0, der_int(KRB_AES256)),
                                           ctx(1, gstr(realm + user)))))]), tgt


def krb_tgs_rep(user: str, realm: str, sname: tuple, etype: int = KRB_AES256,
                ticket_len: int = 900, kvno: int = 3) -> bytes:
    tkt = krb_ticket(realm, sname, etype, kvno, ticket_len)
    return krb_rep(13, 13, user, realm, tkt, etype if etype == KRB_RC4 else KRB_AES256, 200)


def krb_error(code: int, realm: str, sname: tuple, stime: float, user: str = None,
              edata: bytes = None) -> bytes:
    items = [ctx(0, der_int(5)), ctx(1, der_int(30)), ctx(4, gtime(stime)),
             ctx(5, der_int(random.randint(0, 999999))), ctx(6, der_int(code))]
    if user:
        items += [ctx(7, gstr(realm)), ctx(8, krb_principal(NT_PRINCIPAL, user))]
    items += [ctx(9, gstr(realm)), ctx(10, krb_principal(NT_SRV_INST, *sname))]
    if edata is not None:
        items.append(ctx(12, octets(edata)))
    return app(30, seq(*items))


def preauth_required_edata(user: str, realm: str) -> bytes:
    return seq(krb_padata(19, etype_info2(user, realm)), krb_padata(2, b""),
               krb_padata(16, b""), krb_padata(15, b""))


# ════════════════════════════════════════════════════════════════════════════
# GSS-API / SPNEGO / NTLMSSP
# ════════════════════════════════════════════════════════════════════════════

OID_SPNEGO = "1.3.6.1.5.5.2"
OID_KRB5 = "1.2.840.113554.1.2.2"
OID_MS_KRB5 = "1.2.840.48018.1.2.2"
OID_NTLMSSP = "1.3.6.1.4.1.311.2.2.10"
OID_NEGOEX = "1.3.6.1.4.1.311.2.2.30"


def gss_krb5(token: bytes, tok_id: bytes) -> bytes:
    return app(0, oid(OID_KRB5) + tok_id + token)


def spnego_init(mechs: list, mech_token: bytes = None, hints: bool = False) -> bytes:
    inner = [ctx(0, seq(*[oid(m) for m in mechs]))]
    if mech_token is not None:
        inner.append(ctx(2, octets(mech_token)))
    if hints:
        inner.append(ctx(3, seq(ctx(0, gstr("not_defined_in_RFC4178@please_ignore")))))
    return app(0, oid(OID_SPNEGO) + ctx(0, seq(*inner)))


def spnego_resp(state: int = None, mech: str = None, token: bytes = None, mic: bytes = None) -> bytes:
    inner = []
    if state is not None:
        inner.append(ctx(0, der_enum(state)))
    if mech:
        inner.append(ctx(1, oid(mech)))
    if token is not None:
        inner.append(ctx(2, octets(token)))
    if mic is not None:
        inner.append(ctx(3, octets(mic)))
    return ctx(1, seq(*inner))


def filetime(t: float) -> int:
    return int((t + 11644473600) * 10_000_000)


NTLM_VERSION = b"\x0a\x00\x63\x45\x00\x00\x00\x0f"   # Windows 10.0 build 17763, NTLM rev 15


def ntlm_negotiate() -> bytes:
    return (b"NTLMSSP\x00" + struct.pack("<II", 1, 0xE2088297) + struct.pack("<HHI", 0, 0, 0) * 2
            + NTLM_VERSION)


def _av(av_id: int, value: bytes) -> bytes:
    return struct.pack("<HH", av_id, len(value)) + value


def ntlm_target_info(nb_domain: str, nb_host: str, dns_domain: str, t: float) -> bytes:
    host = nb_host.split(".")[0]
    return (_av(2, nb_domain.encode("utf-16-le")) + _av(1, host.upper().encode("utf-16-le"))
            + _av(4, dns_domain.encode("utf-16-le"))
            + _av(3, f"{host.lower()}.{dns_domain}".encode("utf-16-le"))
            + _av(5, dns_domain.encode("utf-16-le")) + _av(7, struct.pack("<Q", filetime(t))))


def ntlm_challenge(nb_domain: str, nb_host: str, dns_domain: str, t: float) -> bytes:
    name = nb_domain.encode("utf-16-le")
    info = ntlm_target_info(nb_domain, nb_host, dns_domain, t) + _av(0, b"")
    off = 56
    return (b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(name), len(name), off)
            + struct.pack("<I", 0xE28A8215) + rand_bytes(8) + bytes(8)
            + struct.pack("<HHI", len(info), len(info), off + len(name)) + NTLM_VERSION
            + name + info)


def ntlm_authenticate(user: str, domain: str, workstation: str, target_info: bytes, t: float,
                      spn: str, null_lm: bool = True) -> bytes:
    """NTLMv2 AUTHENTICATE with MIC. With null_lm the LM response is 24 zero bytes."""
    av = (target_info + _av(6, struct.pack("<I", 2)) + _av(10, bytes(16))
          + _av(9, spn.encode("utf-16-le")) + _av(0, b""))
    blob = (b"\x01\x01\x00\x00\x00\x00\x00\x00" + struct.pack("<Q", filetime(t)) + rand_bytes(8)
            + bytes(4) + av + bytes(4))
    nt = rand_bytes(16) + blob
    lm = bytes(24) if null_lm else rand_bytes(24)
    dom = domain.encode("utf-16-le")
    usr = user.encode("utf-16-le")
    wks = workstation.encode("utf-16-le")
    key = rand_bytes(16)
    off = 88
    fields = b""
    payload = b""
    layout = {}
    for name, val in (("dom", dom), ("usr", usr), ("wks", wks), ("lm", lm), ("nt", nt), ("key", key)):
        layout[name] = (len(val), off + len(payload))
        payload += val
    for name in ("lm", "nt", "dom", "usr", "wks", "key"):
        ln, o = layout[name]
        fields += struct.pack("<HHI", ln, ln, o)
    return (b"NTLMSSP\x00" + struct.pack("<I", 3) + fields + struct.pack("<I", 0xE2888215)
            + NTLM_VERSION + rand_bytes(16) + payload)


# ════════════════════════════════════════════════════════════════════════════
# SMB2 (MS-SMB2)
# ════════════════════════════════════════════════════════════════════════════

SMB2_NEGOTIATE, SMB2_SESSION_SETUP, SMB2_LOGOFF, SMB2_TREE_CONNECT, SMB2_TREE_DISCONNECT = 0, 1, 2, 3, 4
SMB2_CREATE, SMB2_CLOSE, SMB2_READ, SMB2_WRITE, SMB2_IOCTL = 5, 6, 8, 9, 11
STATUS_SUCCESS = 0
STATUS_MORE_PROCESSING = 0xC0000016
FSCTL_PIPE_TRANSCEIVE = 0x0011C017


def nbss(msg: bytes) -> bytes:
    return b"\x00" + len(msg).to_bytes(3, "big") + msg


def _utf16(s: str) -> bytes:
    return s.encode("utf-16-le")


class Smb2:
    """One SMB2 connection's state (message ids, session, tree, files)."""

    def __init__(self, t: float):
        self.mid = 0
        self.session = 0
        self.tree = 0
        self.signed = False
        self.t = t
        self.client_guid = rand_bytes(16)
        self.server_guid = rand_bytes(16)

    def _hdr(self, cmd: int, resp: bool, status: int = 0, credits: int = 1, mid: int = None,
             tree: int = None) -> bytes:
        flags = (1 if resp else 0) | (8 if self.signed else 0)
        sig = rand_bytes(16) if self.signed else bytes(16)
        return struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 1, status if resp else 0, cmd,
                           credits, flags, 0, self.mid if mid is None else mid, 0xFEFF,
                           self.tree if tree is None else tree, self.session, sig)

    def req(self, cmd: int, body: bytes, credits: int = 1, tree: int = None) -> bytes:
        self.mid += 1
        return nbss(self._hdr(cmd, False, credits=credits, mid=self.mid - 1, tree=tree) + body)

    def resp(self, cmd: int, body: bytes, status: int = 0, credits: int = 1) -> bytes:
        return nbss(self._hdr(cmd, True, status, credits=credits, mid=self.mid - 1) + body)

    # ── NEGOTIATE ──
    def negotiate_req(self, server_name: str) -> bytes:
        dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
        ctxs = [(1, struct.pack("<HHH", 1, 32, 1) + rand_bytes(32)),
                (2, struct.pack("<H", 4) + struct.pack("<HHHH", 2, 1, 4, 3)),
                (5, _utf16(server_name))]
        fixed = 36 + 2 * len(dialects)
        start = 64 + fixed
        pad = (-start) % 8
        ctx_off = start + pad
        body = struct.pack("<HHHHI16sIHH", 36, len(dialects), 1, 0, 0x7F, self.client_guid,
                           ctx_off, len(ctxs), 0)
        body += b"".join(struct.pack("<H", d) for d in dialects) + bytes(pad)
        body += _smb2_contexts(ctxs)
        return self.req(SMB2_NEGOTIATE, body, credits=31)

    def negotiate_resp(self, t: float) -> bytes:
        sec = spnego_init([OID_NEGOEX, OID_MS_KRB5, OID_KRB5, OID_NTLMSSP], hints=True)
        start = 64 + 64
        ctx_off = start + len(sec) + ((-(start + len(sec))) % 8)
        ctxs = [(1, struct.pack("<HHH", 1, 32, 1) + rand_bytes(32)),
                (2, struct.pack("<HH", 1, 2))]
        body = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, 0x0311, len(ctxs), self.server_guid, 0x2F,
                           8388608, 8388608, 8388608, filetime(t), 0, start, len(sec), ctx_off)
        body += sec + bytes(ctx_off - start - len(sec)) + _smb2_contexts(ctxs)
        return self.resp(SMB2_NEGOTIATE, body, credits=1)

    # ── SESSION_SETUP ──
    def session_setup_req(self, token: bytes) -> bytes:
        body = struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 0x58, len(token), 0) + token
        return self.req(SMB2_SESSION_SETUP, body, credits=33)

    def session_setup_resp(self, token: bytes, status: int = 0, flags: int = 0) -> bytes:
        body = struct.pack("<HHHH", 9, flags, 0x48, len(token)) + token
        return self.resp(SMB2_SESSION_SETUP, body, status, credits=33)

    # ── TREE_CONNECT ──
    def tree_connect_req(self, path: str) -> bytes:
        p = _utf16(path)
        return self.req(SMB2_TREE_CONNECT, struct.pack("<HHHH", 9, 0, 0x48, len(p)) + p, tree=0)

    def tree_connect_resp(self, pipe: bool, tree_id: int = None) -> bytes:
        self.tree = tree_id or random.randint(1, 0xFFFF)
        body = struct.pack("<HBBIII", 16, 2 if pipe else 1, 0, 0x30 if pipe else 0x800,
                           0, 0x001F01FF)
        return self.resp(SMB2_TREE_CONNECT, body, credits=1)

    def tree_disconnect_req(self) -> bytes:
        return self.req(SMB2_TREE_DISCONNECT, struct.pack("<HH", 4, 0))

    def tree_disconnect_resp(self) -> bytes:
        return self.resp(SMB2_TREE_DISCONNECT, struct.pack("<HH", 4, 0))

    def logoff_req(self) -> bytes:
        return self.req(SMB2_LOGOFF, struct.pack("<HH", 4, 0))

    def logoff_resp(self) -> bytes:
        return self.resp(SMB2_LOGOFF, struct.pack("<HH", 4, 0))

    # ── CREATE / CLOSE ──
    def create_req(self, name: str, access: int = 0x00120089, disposition: int = 1,
                   options: int = 0x00000040, share: int = 7, attrs: int = 0x80, oplock: int = 0) -> bytes:
        n = _utf16(name) or b"\x00"
        body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, oplock, 2, 0, 0, access, attrs, share,
                           disposition, options, 0x78, len(_utf16(name)), 0, 0) + n
        return self.req(SMB2_CREATE, body)

    def create_resp(self, t: float, size: int = 0, created: bool = False, attrs: int = 0x80) -> bytes:
        fid = rand_bytes(16)
        ft = filetime(t)
        old = filetime(t - random.randint(86400, 86400 * 400))
        body = struct.pack("<HBBIQQQQQQII16sII", 89, 0, 0, 2 if created else 1,
                           ft if created else old, ft, ft if created else old, ft if created else old,
                           (size + 4095) // 4096 * 4096, size, attrs, 0, fid, 0, 0)
        return self.resp(SMB2_CREATE, body), fid

    def close_req(self, fid: bytes) -> bytes:
        return self.req(SMB2_CLOSE, struct.pack("<HHI16s", 24, 0, 0, fid))

    def close_resp(self) -> bytes:
        return self.resp(SMB2_CLOSE, struct.pack("<HHIQQQQQQI", 60, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    # ── READ / WRITE ──
    def read_req(self, fid: bytes, length: int, offset: int = 0) -> bytes:
        body = struct.pack("<HBBIQ16sIIIHH", 49, 0x50, 0, length, offset, fid, 0, 0, 0, 0, 0) + b"\x00"
        return self.req(SMB2_READ, body)

    def read_resp(self, data: bytes) -> bytes:
        return self.resp(SMB2_READ, struct.pack("<HBBIII", 17, 0x50, 0, len(data), 0, 0) + data)

    def write_req(self, fid: bytes, data: bytes, offset: int = 0) -> bytes:
        body = struct.pack("<HHIQ16sIIHHI", 49, 0x70, len(data), offset, fid, 0, 0, 0, 0, 0) + data
        return self.req(SMB2_WRITE, body)

    def write_resp(self, count: int) -> bytes:
        return self.resp(SMB2_WRITE, struct.pack("<HHIIHH", 17, 0, count, 0, 0, 0))

    # ── IOCTL ──
    def ioctl_req(self, fid: bytes, ctl: int, data: bytes, max_out: int = 4280) -> bytes:
        body = struct.pack("<HHI16sIIIIIIII", 57, 0, ctl, fid, 0x78, len(data), 0, 0x78, 0,
                           max_out, 1, 0) + data
        return self.req(SMB2_IOCTL, body)

    def ioctl_resp(self, fid: bytes, ctl: int, data: bytes) -> bytes:
        body = struct.pack("<HHI16sIIIIII", 49, 0, ctl, fid, 0x70, 0, 0x70, len(data), 0, 0) + data
        return self.resp(SMB2_IOCTL, body)


def _smb2_contexts(ctxs: list) -> bytes:
    out = b""
    for i, (ctype, data) in enumerate(ctxs):
        c = struct.pack("<HHI", ctype, len(data), 0) + data
        if i < len(ctxs) - 1:
            c += bytes((-len(c)) % 8)
        out += c
    return out


# ════════════════════════════════════════════════════════════════════════════
# DCE/RPC (connection-oriented, C706) and NDR
# ════════════════════════════════════════════════════════════════════════════

NDR_UUID = "8a885d04-1ceb-11c9-9fe8-08002b104860"
NDR64_UUID = "71710533-beba-4937-8319-b5dbef9ccc36"
EPM_UUID = "e1af8308-5d1f-11c9-91a4-08002b14a0fa"
DRSUAPI_UUID = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"
SVCCTL_UUID = "367abb81-9844-35f1-ad32-98f038001003"
LSARPC_UUID = "12345778-1234-abcd-ef00-0123456789ab"


def uuid_le(u: str) -> bytes:
    return _uuid.UUID(u).bytes_le


def _rpc_hdr(ptype: int, body_len: int, call_id: int, auth_len: int = 0, flags: int = 3) -> bytes:
    return struct.pack("<BBBB4sHHI", 5, 0, ptype, flags, b"\x10\x00\x00\x00",
                       16 + body_len + (8 + auth_len if auth_len else 0), auth_len, call_id)


def _sec_trailer(auth_type: int, level: int, pad: int, ctx_id: int = 0) -> bytes:
    return struct.pack("<BBBBI", auth_type, level, pad, 0, ctx_id)


def rpc_bind(iface: str, ver: int, call_id: int = 1, auth: bytes = None, auth_type: int = 0x10,
             level: int = 6, ndr64: bool = True) -> bytes:
    items = struct.pack("<HBB", 0, 1, 0) + uuid_le(iface) + struct.pack("<HH", ver, 0) + \
        uuid_le(NDR_UUID) + struct.pack("<I", 2)
    n = 1
    if ndr64:
        items += struct.pack("<HBB", 1, 1, 0) + uuid_le(iface) + struct.pack("<HH", ver, 0) + \
            uuid_le(NDR64_UUID) + struct.pack("<I", 1)
        # Bind time feature negotiation (security context multiplexing, keep orphaned)
        items += struct.pack("<HBB", 2, 1, 0) + uuid_le(iface) + struct.pack("<HH", ver, 0) + \
            bytes.fromhex("2c1cb76c12984045030000000000000001000000")
        n = 3
    body = struct.pack("<HHIB3s", 4280, 4280, 0, n, b"\x00\x00\x00") + items
    if auth is None:
        return _rpc_hdr(11, len(body), call_id) + body
    return _rpc_hdr(11, len(body), call_id, len(auth)) + body + _sec_trailer(auth_type, level, 0) + auth


def rpc_bind_ack(sec_addr: str, call_id: int = 1, ndr64: bool = True, auth: bytes = None,
                 auth_type: int = 0x10, level: int = 6) -> bytes:
    sa = sec_addr.encode() + b"\x00"
    body = struct.pack("<HHIH", 4280, 4280, random.randint(0x1000, 0xFFFFF), len(sa)) + sa
    body += bytes((-(16 + len(body))) % 4)
    results = struct.pack("<HH", 0, 0) + uuid_le(NDR_UUID) + struct.pack("<I", 2)
    n = 1
    if ndr64:
        results += struct.pack("<HH", 2, 2) + bytes(20)                    # NDR64 rejected
        results += struct.pack("<HH", 3, 3) + bytes(20)                    # bind time features ack
        n = 3
    body += struct.pack("<B3s", n, b"\x00\x00\x00") + results
    if auth is None:
        return _rpc_hdr(12, len(body), call_id) + body
    return _rpc_hdr(12, len(body), call_id, len(auth)) + body + _sec_trailer(auth_type, level, 0) + auth


def rpc_request(opnum: int, stub: bytes, call_id: int, ctx_id: int = 0, sealed: bool = False) -> bytes:
    if sealed:
        pad = (-len(stub)) % 16
        stub += bytes(pad)
        auth = _krb_wrap_token()
        body = struct.pack("<IHH", len(stub), ctx_id, opnum) + stub
        return _rpc_hdr(0, len(body), call_id, len(auth)) + body + _sec_trailer(0x10, 6, pad) + auth
    body = struct.pack("<IHH", len(stub), ctx_id, opnum) + stub
    return _rpc_hdr(0, len(body), call_id) + body


def rpc_response(stub: bytes, call_id: int, ctx_id: int = 0, sealed: bool = False) -> bytes:
    if sealed:
        pad = (-len(stub)) % 16
        stub += bytes(pad)
        auth = _krb_wrap_token()
        body = struct.pack("<IHBB", len(stub), ctx_id, 0, 0) + stub
        return _rpc_hdr(2, len(body), call_id, len(auth)) + body + _sec_trailer(0x10, 6, pad) + auth
    body = struct.pack("<IHBB", len(stub), ctx_id, 0, 0) + stub
    return _rpc_hdr(2, len(body), call_id) + body


def _krb_wrap_token() -> bytes:
    """RFC 4121 wrap token header + checksum as seen in sealed RPC (AES)."""
    return b"\x05\x04\x06\xff\x00\x10\x00\x1c" + random.getrandbits(64).to_bytes(8, "big") + rand_bytes(60)


class Ndr:
    """Minimal NDR (transfer syntax 2.0) writer."""

    def __init__(self):
        self.b = bytearray()
        self.ref = 0x00020000

    def align(self, n: int):
        self.b += bytes((-len(self.b)) % n)

    def u16(self, v):
        self.align(2)
        self.b += struct.pack("<H", v)
        return self

    def u32(self, v):
        self.align(4)
        self.b += struct.pack("<I", v)
        return self

    def raw(self, data: bytes):
        self.b += data
        return self

    def ptr(self, present: bool = True):
        self.align(4)
        if not present:
            self.b += bytes(4)
        else:
            self.b += struct.pack("<I", self.ref)
            self.ref += 4
        return self

    def wstr(self, s: str):
        """Conformant varying NUL-terminated UTF-16 string."""
        n = len(s) + 1
        self.u32(n).u32(0).u32(n)
        self.b += (s + "\x00").encode("utf-16-le")
        return self

    def ustr_hdr(self, s: str):
        """RPC_UNICODE_STRING header (Length, MaximumLength, Buffer pointer)."""
        ln = 2 * len(s)
        self.u16(ln).u16(ln).ptr(True)
        return self

    def ustr_body(self, s: str):
        n = len(s)
        self.u32(n).u32(0).u32(n)
        self.b += s.encode("utf-16-le")
        return self

    def sid(self, auth: int, subs: list):
        self.u32(len(subs))
        self.b += bytes([1, len(subs)]) + auth.to_bytes(6, "big")
        for s in subs:
            self.b += struct.pack("<I", s)
        return self

    def bytes(self) -> bytes:
        return bytes(self.b)


def epm_tower(iface: str, ver: int, port: int = 0, ip: str = "0.0.0.0") -> bytes:
    def floor(lhs: bytes, rhs: bytes) -> bytes:
        return struct.pack("<H", len(lhs)) + lhs + struct.pack("<H", len(rhs)) + rhs
    return (struct.pack("<H", 5)
            + floor(b"\x0d" + uuid_le(iface) + struct.pack("<H", ver), struct.pack("<H", 0))
            + floor(b"\x0d" + uuid_le(NDR_UUID) + struct.pack("<H", 2), struct.pack("<H", 0))
            + floor(b"\x0b", struct.pack("<H", 0))
            + floor(b"\x07", struct.pack(">H", port))
            + floor(b"\x09", bytes(int(x) for x in ip.split("."))))


def epm_map_req(iface: str, ver: int) -> bytes:
    tower = epm_tower(iface, ver)
    n = Ndr()
    n.u32(1).raw(bytes(16))                          # object: unique ptr to nil uuid
    n.u32(2).u32(len(tower)).u32(len(tower)).raw(tower)
    n.align(4)
    n.raw(bytes(20)).u32(4)                          # entry handle, max towers
    return n.bytes()


def epm_map_resp(iface: str, ver: int, port: int, ip: str) -> bytes:
    tower = epm_tower(iface, ver, port, ip)
    n = Ndr()
    n.raw(bytes(20)).u32(1)                          # entry handle, num towers
    n.u32(4).u32(0).u32(1).u32(3)                    # conformant varying array of one pointer
    n.u32(len(tower)).u32(len(tower)).raw(tower)
    n.align(4)
    n.u32(0)
    return n.bytes()


# ════════════════════════════════════════════════════════════════════════════
# X.509 certificates
# ════════════════════════════════════════════════════════════════════════════

_SHA256_RSA = seq(oid("1.2.840.113549.1.1.11"), der_null())


def _x509_name(cn: str, org: str = None, country: str = "US") -> bytes:
    rdns = []
    if country:
        rdns.append(der_set(seq(oid("2.5.4.6"), printable(country))))
    if org:
        rdns.append(der_set(seq(oid("2.5.4.10"), utf8(org))))
    rdns.append(der_set(seq(oid("2.5.4.3"), utf8(cn))))
    return seq(*rdns)


def _rsa_spki() -> bytes:
    mod = random.getrandbits(2048) | (1 << 2047) | 1
    key = seq(der_int(mod), der_int(65537))
    return seq(seq(oid("1.2.840.113549.1.1.1"), der_null()), bits(key))


def _ext(o: str, value: bytes, critical: bool = False) -> bytes:
    return seq(oid(o), *( [der_bool(True)] if critical else []), octets(value))


def x509_cert(subject_cn: str, issuer_cn: str, not_before: float, days: int, sans: list = None,
              subject_org: str = None, issuer_org: str = None, ca: bool = False,
              country: str = "US") -> bytes:
    exts = []
    if ca:
        exts.append(_ext("2.5.29.19", seq(der_bool(True), der_int(0)), True))
        exts.append(_ext("2.5.29.15", bits(b"\x86", 1), True))               # certSign, cRLSign, digitalSig
    else:
        exts.append(_ext("2.5.29.15", bits(b"\xa0", 5), True))               # digitalSig, keyEnc
        exts.append(_ext("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.1"), oid("1.3.6.1.5.5.7.3.2"))))
        exts.append(_ext("2.5.29.19", seq(), True))
        if sans:
            exts.append(_ext("2.5.29.17", seq(*[tlv(0x82, s.encode()) for s in sans])))
    exts.append(_ext("2.5.29.14", octets(rand_bytes(20))))
    serial = random.getrandbits(127) | (1 << 120)
    tbs = seq(ctx(0, der_int(2)), der_int(serial), _SHA256_RSA,
              _x509_name(issuer_cn, issuer_org, country),
              seq(utctime(not_before), utctime(not_before + days * 86400)),
              _x509_name(subject_cn, subject_org, country if subject_org else None), _rsa_spki(),
              ctx(3, seq(*exts)))
    return seq(tbs, _SHA256_RSA, bits(rand_bytes(256)))


# Issuers are fictional on purpose: this is simulated traffic.
PUBLIC_CA = ("Mirage Simulated TLS RSA CA 2025", "Mirage Simulated PKI", "Mirage Simulated Root R1")


class CertStore:
    """One certificate chain per server name, reused for the whole run."""

    def __init__(self):
        self.chains = {}
        self.ca = {}

    def reset(self):
        self.chains.clear()
        self.ca.clear()

    def _ca_cert(self, key: str, cn: str, org: str, issuer: str, t: float) -> bytes:
        if key not in self.ca:
            self.ca[key] = x509_cert(cn, issuer, t - random.randint(400, 900) * 86400, 1825,
                                     subject_org=org, issuer_org=org, ca=True)
        return self.ca[key]

    def chain(self, name: str, t: float, kind: str = "public", domain: str = "") -> list:
        key = (name, kind)
        if key in self.chains:
            return self.chains[key]
        nb = t - random.randint(5, 80) * 86400
        if kind == "self":
            leaf = x509_cert(name, name, nb, 365, sans=[name], country=None)   # issuer == subject
            chain = [leaf]
        elif kind == "internal":
            org = domain.split(".")[0].upper() if domain else "CORP"
            ca_cn = f"{org}-DC01-CA"
            inter = self._ca_cert("internal", ca_cn, None, ca_cn, t)
            leaf = x509_cert(name, ca_cn, nb, 730, sans=[name], issuer_org=None)
            chain = [leaf, inter]
        else:
            parts = name.split(".")
            sans = [name] + ([f"*.{'.'.join(parts[1:])}"] if len(parts) > 2 else [f"www.{name}"])
            inter = self._ca_cert("public", PUBLIC_CA[0], PUBLIC_CA[1], PUBLIC_CA[2], t)
            leaf = x509_cert(name, PUBLIC_CA[0], nb, random.choice([90, 198, 397]), sans=sans,
                             issuer_org=PUBLIC_CA[1])
            chain = [leaf, inter]
        self.chains[key] = chain
        return chain


CERTS = CertStore()


# ════════════════════════════════════════════════════════════════════════════
# TLS (RFC 5246, RFC 8446)
# ════════════════════════════════════════════════════════════════════════════

_GREASE = [0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
           0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA]


def _ext_tls(etype: int, data: bytes) -> bytes:
    return struct.pack(">HH", etype, len(data)) + data


def _u8v(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def _u16v(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b


def _u24v(b: bytes) -> bytes:
    return len(b).to_bytes(3, "big") + b


def tls_record(ctype: int, body: bytes, version: int = 0x0303) -> bytes:
    out = b""
    for i in range(0, max(len(body), 1), 16384):
        chunk = body[i:i + 16384]
        out += struct.pack(">BHH", ctype, version, len(chunk)) + chunk
    return out


def tls_hs(htype: int, body: bytes) -> bytes:
    return bytes([htype]) + _u24v(body)


def _sni_ext(name: str) -> bytes:
    n = name.encode()
    return _ext_tls(0, _u16v(b"\x00" + _u16v(n)))


def _alpn(protos: list) -> bytes:
    return _ext_tls(16, _u16v(b"".join(_u8v(p.encode()) for p in protos)))


def client_hello(sni: str, profile: str = "chrome", alpn: list = None, psk: bytes = None,
                 early_data: bool = False) -> tuple:
    """Return (record bytes, session_id). profile: 'chrome' (GREASE, Chromium) or 'schannel'."""
    sid = rand_bytes(32)
    ks = rand_bytes(32)
    alpn = alpn if alpn is not None else ["h2", "http/1.1"]
    if profile == "chrome":
        g1, g2, g3, g4 = random.sample(_GREASE, 4)
        suites = [g1, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
                  0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
        mid = [_sni_ext(sni) if sni else b"", _ext_tls(23, b""), _ext_tls(0xFF01, b"\x00"),
               _ext_tls(10, _u16v(struct.pack(">HHHH", g2, 0x001D, 0x0017, 0x0018))),
               _ext_tls(11, b"\x01\x00"), _ext_tls(35, b""),
               _alpn(alpn) if alpn else b"",
               _ext_tls(5, b"\x01\x00\x00\x00\x00"),
               _ext_tls(13, _u16v(struct.pack(">8H", 0x0403, 0x0804, 0x0401, 0x0503, 0x0805,
                                               0x0501, 0x0806, 0x0601))),
               _ext_tls(18, b""),
               _ext_tls(51, _u16v(struct.pack(">HH", g2, 1) + b"\x00" + struct.pack(">HH", 0x001D, 32) + ks)),
               _ext_tls(45, b"\x01\x01"),
               _ext_tls(43, _u8v(struct.pack(">HHH", g3, 0x0304, 0x0303))),
               _ext_tls(27, b"\x02\x00\x02"),
               _ext_tls(17513, _u16v(_u8v(b"h2")))]
        mid = [e for e in mid if e]
        random.shuffle(mid)                     # Chromium permutes extensions per connection
        exts = [_ext_tls(g4, b"")] + mid
        if early_data:
            exts.append(_ext_tls(42, b""))
        exts.append(_ext_tls(g1 ^ 0x1010 if (g1 ^ 0x1010) != g4 else g4 ^ 0x2020, b"\x00"))
    elif profile == "go":
        # Go crypto/tls (1.21+) default ClientHello: no GREASE, Go's own cipher list and a
        # fixed extension order. Distinct JA3/JA4 from browsers and SChannel.
        suites = [0x1301, 0x1302, 0x1303, 0xC02F, 0xC02B, 0xC030, 0xC02C, 0xCCA9, 0xCCA8,
                  0xC013, 0xC009, 0xC014, 0xC00A, 0x009C, 0x009D, 0x002F, 0x0035, 0xC012, 0x000A]
        exts = [_sni_ext(sni) if sni else b"", _ext_tls(23, b""),
                _ext_tls(5, b"\x01\x00\x00\x00\x00"),
                _ext_tls(10, _u16v(struct.pack(">HHHH", 0x001D, 0x0017, 0x0018, 0x0019))),
                _ext_tls(11, b"\x01\x00"),
                _ext_tls(13, _u16v(struct.pack(">11H", 0x0403, 0x0503, 0x0603, 0x0804, 0x0805,
                                               0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201))),
                _alpn(alpn) if alpn else b"",
                _ext_tls(43, _u8v(struct.pack(">HH", 0x0304, 0x0303))),
                _ext_tls(51, _u16v(struct.pack(">HH", 0x001D, 32) + ks)),
                _ext_tls(45, b"\x01\x01")]
        exts = [e for e in exts if e]
        if early_data:
            exts.append(_ext_tls(42, b""))
    else:
        suites = [0x1302, 0x1301, 0xC02C, 0xC02B, 0xC030, 0xC02F, 0xC024, 0xC023, 0xC028, 0xC027,
                  0xC00A, 0xC009, 0xC014, 0xC013, 0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F, 0x000A]
        exts = [_sni_ext(sni) if sni else b"", _ext_tls(5, b"\x01\x00\x00\x00\x00"),
                _ext_tls(10, _u16v(struct.pack(">HHH", 0x001D, 0x0017, 0x0018))),
                _ext_tls(11, b"\x01\x00"),
                _ext_tls(13, _u16v(struct.pack(">10H", 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0201,
                                                0x0403, 0x0503, 0x0203, 0x0202))),
                _ext_tls(35, b""), _alpn(alpn) if alpn else b"", _ext_tls(23, b""),
                _ext_tls(0xFF01, b"\x00"),
                _ext_tls(43, _u8v(struct.pack(">HH", 0x0304, 0x0303))), _ext_tls(45, b"\x01\x01"),
                _ext_tls(51, _u16v(struct.pack(">HH", 0x001D, 32) + ks))]
        exts = [e for e in exts if e]
        if early_data:
            exts.append(_ext_tls(42, b""))
    if psk is not None:                       # pre_shared_key must be the last extension
        ident = _u16v(psk) + struct.pack(">I", random.getrandbits(32))
        binders = _u16v(_u8v(rand_bytes(32)))
        exts.append(_ext_tls(41, _u16v(ident) + binders))
    body = (b"\x03\x03" + rand_bytes(32) + _u8v(sid) + _u16v(b"".join(struct.pack(">H", s) for s in suites))
            + b"\x01\x00" + _u16v(b"".join(exts)))
    return tls_record(22, tls_hs(1, body), 0x0301), sid


def server_hello_13(sid: bytes, suite: int = 0x1301, psk: bool = False) -> bytes:
    exts = _ext_tls(43, b"\x03\x04") + _ext_tls(51, struct.pack(">HH", 0x001D, 32) + rand_bytes(32))
    if psk:
        exts += _ext_tls(41, b"\x00\x00")
    body = b"\x03\x03" + rand_bytes(32) + _u8v(sid) + struct.pack(">H", suite) + b"\x00" + _u16v(exts)
    return tls_record(22, tls_hs(2, body))


def server_hello_12(sid: bytes, suite: int = 0xC02F, alpn: str = None) -> bytes:
    exts = _ext_tls(0xFF01, b"\x00") + _ext_tls(11, b"\x01\x00") + _ext_tls(23, b"")
    if alpn:
        exts += _alpn([alpn])
    body = b"\x03\x03" + rand_bytes(32) + _u8v(rand_bytes(32)) + struct.pack(">H", suite) + b"\x00" + _u16v(exts)
    return tls_record(22, tls_hs(2, body))


def tls_certificate_12(chain: list) -> bytes:
    certs = b"".join(_u24v(c) for c in chain)
    return tls_record(22, tls_hs(11, _u24v(certs)))


def tls_server_kx_12() -> bytes:
    body = b"\x03\x00\x1d" + _u8v(rand_bytes(32)) + b"\x08\x04" + _u16v(rand_bytes(256))
    return tls_record(22, tls_hs(12, body))


def tls_server_done_12() -> bytes:
    return tls_record(22, tls_hs(14, b""))


def tls_client_kx_12() -> bytes:
    return tls_record(22, tls_hs(16, _u8v(rand_bytes(32))))


CCS = tls_record(20, b"\x01")


def tls_finished_12() -> bytes:
    """Encrypted Finished under AES-GCM: 8-byte explicit nonce + 16 + 16-byte tag."""
    return tls_record(22, rand_bytes(40))


def tls_new_ticket_12() -> bytes:
    return tls_record(22, tls_hs(4, struct.pack(">I", 7200) + _u16v(rand_bytes(random.choice([160, 192, 208])))))


def tls_app(n: int, tls13: bool = True) -> bytes:
    """Application data records totalling about n plaintext bytes."""
    out = b""
    overhead = 17 if tls13 else 24
    while n > 0:
        chunk = min(n, 16384 - 256)
        out += tls_record(23, rand_bytes(chunk + overhead))
        n -= chunk
    return out


def tls13_server_flight(chain_len: int) -> bytes:
    """EncryptedExtensions, Certificate, CertificateVerify, Finished, as encrypted records."""
    return tls_record(23, rand_bytes(32)) + tls_record(23, rand_bytes(chain_len + 40)) + \
        tls_record(23, rand_bytes(281)) + tls_record(23, rand_bytes(53))


def tls13_client_finished() -> bytes:
    return CCS + tls_record(23, rand_bytes(53))


def tls13_tickets(n: int = 2) -> bytes:
    return b"".join(tls_record(23, rand_bytes(random.choice([234, 250, 266]))) for _ in range(n))


# ════════════════════════════════════════════════════════════════════════════
# TCP conversation
# ════════════════════════════════════════════════════════════════════════════

class TcpConv:
    """One TCP conversation with ordered timestamps and consistent seq/ack numbers.

    hs(): handshake through the generator's _tcp_hs (keeps the OS fingerprints).
    c()/s(): client or server sends a payload, split into MSS segments; the receiver ACKs
    every second full segment. close(): FIN/ACK exchange. Every packet goes to `pkts`;
    data packets also go to `tagged` when given."""

    MSS = 1460

    def __init__(self, g, pkts: list, host, server_ip: str, dport: int, t: float, dst_mac: str,
                 vlan: int = 0, sport: int = None, server_ttl: int = None, rtt: float = None,
                 tagged: list = None, server_os_ttl: int = 128):
        self.g = g                      # the generator module (avoids an import cycle)
        self.pkts = pkts
        self.tagged = tagged
        self.host = host
        self.cip, self.sip = host.ip, server_ip
        self.sport = sport or random.randint(49152, 65535)
        self.dport = dport
        self.cmac, self.smac = host.mac, dst_mac
        self.vlan = vlan
        self.cttl = host.os_ttl
        self.sttl = server_ttl if server_ttl is not None else server_os_ttl
        self.rtt = rtt if rtt is not None else random.uniform(0.0004, 0.002)
        n0 = len(pkts)
        self.cseq, self.sseq, self.cwin, self.swin = g._tcp_hs(
            pkts, self.cip, server_ip, self.sport, dport, t, host, dst_mac, vlan,
            server_ttl=self.sttl, rtt=self.rtt)
        self.t = max(float(p.time) for p in pkts[n0:])
        syn = pkts[n0]["TCP"]
        self.ts = any(isinstance(o, tuple) and o[0] == "Timestamp" for o in syn.options)
        self.ts_last = {True: 0, False: 0}
        self.mss = self.MSS - 12 if self.ts else self.MSS     # timestamps take 12 option bytes
        self._unacked = {True: 0, False: 0}

    def _pkt(self, client: bool, flags: str, payload: bytes, t: float):
        g = self.g
        if client:
            e = g._eth(self.cmac, self.smac, self.vlan)
            ip = g._ip(self.cip, self.sip, self.cttl)
            tcp = g.TCP(sport=self.sport, dport=self.dport, flags=flags, seq=self.cseq, ack=self.sseq,
                        window=self.cwin)
        else:
            e = g._eth(self.smac, self.cmac, self.vlan)
            ip = g._ip(self.sip, self.cip, self.sttl)
            tcp = g.TCP(sport=self.dport, dport=self.sport, flags=flags, seq=self.sseq, ack=self.cseq,
                        window=self.swin)
        if self.ts:
            opts = g._tcp_ts_opts(self.cip if client else self.sip, self.ts_last[not client])
            if opts:
                tcp.options = opts
                self.ts_last[client] = opts[0][1][0]
        p = e / ip / tcp
        if payload:
            p = p / g.Raw(load=payload)
        p.time = t
        self.pkts.append(p)
        if payload and self.tagged is not None:
            self.tagged.append(p)
        return p

    def _step(self, gap: float) -> float:
        self.t += max(gap, 0.000005)
        return self.t

    def send(self, client: bool, payload: bytes, gap: float = None) -> "TcpConv":
        if gap is None:
            gap = random.uniform(0.0001, 0.003) if client else self.rtt + random.uniform(0.0002, 0.006)
        first = True
        for i in range(0, len(payload), self.mss):
            chunk = payload[i:i + self.mss]
            last = i + self.mss >= len(payload)
            t = self._step(gap if first else random.uniform(0.00002, 0.0002))
            first = False
            self._pkt(client, "PA" if last else "A", chunk, t)
            if client:
                self.cseq = (self.cseq + len(chunk)) & 0xFFFFFFFF
            else:
                self.sseq = (self.sseq + len(chunk)) & 0xFFFFFFFF
            self._unacked[client] += 1
            if self._unacked[client] >= 2 and not last:
                self.ack(not client, random.uniform(0.00005, 0.0004))
        return self

    def c(self, payload: bytes, gap: float = None) -> "TcpConv":
        return self.send(True, payload, gap)

    def s(self, payload: bytes, gap: float = None) -> "TcpConv":
        return self.send(False, payload, gap)

    def ack(self, client: bool, gap: float = None) -> "TcpConv":
        self._pkt(client, "A", b"", self._step(gap if gap is not None else random.uniform(0.0001, 0.04)))
        self._unacked[not client] = 0
        return self

    def idle(self, seconds: float) -> "TcpConv":
        self.t += seconds
        return self

    def close(self, gap: float = None, client_first: bool = True) -> "TcpConv":
        first = client_first
        self._pkt(first, "FA", b"", self._step(gap if gap is not None else random.uniform(0.005, 0.2)))
        self._bump(first)
        self._pkt(not first, "FA", b"", self._step(self.rtt + random.uniform(0.00005, 0.0005)))
        self._bump(not first)
        self._pkt(first, "A", b"", self._step(self.rtt / 2 + random.uniform(0.00002, 0.0003)))
        return self

    def rst(self, client: bool = False, gap: float = None) -> "TcpConv":
        self._pkt(client, "RA", b"", self._step(gap if gap is not None else self.rtt))
        return self

    def _bump(self, client: bool):
        if client:
            self.cseq = (self.cseq + 1) & 0xFFFFFFFF
        else:
            self.sseq = (self.sseq + 1) & 0xFFFFFFFF


def udp_exchange(g, pkts: list, host, server_ip: str, server_mac: str, dport: int, t: float,
                 messages: list, vlan: int = 0, sport: int = None, server_ttl: int = 128,
                 tagged: list = None) -> float:
    """Request/response datagrams. messages: list of (from_client, payload, gap)."""
    sport = sport or random.randint(49152, 65535)
    for client, payload, gap in messages:
        t += gap
        if client:
            p = (g._eth(host.mac, server_mac, vlan) / g._ip(host.ip, server_ip, host.os_ttl)
                 / g.UDP(sport=sport, dport=dport) / g.Raw(load=payload))
        else:
            p = (g._eth(server_mac, host.mac, vlan) / g._ip(server_ip, host.ip, server_ttl)
                 / g.UDP(sport=dport, dport=sport) / g.Raw(load=payload))
        p.time = t
        pkts.append(p)
        if tagged is not None:
            tagged.append(p)
    return t
