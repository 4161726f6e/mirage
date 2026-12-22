"""
Tests for network evasion (mirage/evasion.py, the --evasion flag and `mirage evade`).

- the form catalog is well formed;
- each generator-level form actually changes its traffic and records that it was used;
- a capture built with the new wire-level forms (Kerberos over TCP, service control over TCP,
  LDAPS, cookieless RDP, connect scan, a Go TLS client, CNAME tunnelling) still decodes in
  TShark with no malformed packet on the protocols in scope;
- `mirage evade` scores rules and finds the expected blind spot (an RC4 Kerberoast rule does
  not catch AES Kerberoasting). The scorer tests are skipped when Suricata is not installed.
"""
import json
import random
import shutil
import subprocess

import pytest

from mirage import evasion as EV
from mirage import generator as G
from mirage.generator import (
    Host,
    gen_c2_https_slow,
    gen_exfil_https,
    gen_http_c2,
    gen_icmp_sweep,
    gen_kerberoast,
    gen_nmap_syn,
    gen_psexec,
    gen_rdp_brute,
)

GW = "aa:bb:cc:00:00:01"
TOPO = {"dc_ip": "10.0.0.10", "dc_mac": "aa:bb:cc:00:00:10", "file_svr_ip": "10.0.0.30",
        "proxy_ip": "10.0.0.40", "jump_svr_ip": "10.0.0.50",
        "names": {"10.0.0.10": "dc01.corp.example.local"}}


def host(ip="10.0.8.20"):
    return Host(ip=ip, mac="aa:bb:cc:dd:ee:20", hostname="ws-020.corp.example.local",
                username="jdoe", role="office", subnet="workstations", os_ttl=128)


def _ports(pkts):
    return {p["TCP"].dport for p in pkts if p.haslayer("TCP")} | \
           {p["UDP"].dport for p in pkts if p.haslayer("UDP")}


@pytest.fixture(autouse=True)
def _clear_evasion():
    EV.activate([])
    yield
    EV.activate([])


# ── Catalog ──────────────────────────────────────────────────────────────────

class TestCatalog:
    def test_ids_unique(self):
        ids = [f.id for f in EV.FORMS]
        assert len(ids) == len(set(ids))

    def test_every_form_has_full_metadata(self):
        for f in EV.FORMS:
            assert f.id and f.title and f.change and f.seen_in and f.aims_at
            assert f.behaviors and all(isinstance(b, str) for b in f.behaviors)

    def test_resolve(self):
        assert EV.resolve(["c2-port-8443"]) == ["c2-port-8443"]
        assert EV.resolve(["c2-no-sni,c2-port-8443"]) == ["c2-no-sni", "c2-port-8443"]
        assert EV.resolve(["all"]) == [f.id for f in EV.FORMS]
        with pytest.raises(ValueError):
            EV.resolve(["not-a-form"])

    def test_forms_for_behaviors(self):
        got = {f.id for f in EV.forms_for(["https_c2"])}
        assert {"c2-domain-rotation", "c2-no-sni", "c2-port-8443", "c2-go-tls-client"} <= got
        # dns_lookup / tls_session pull in the lookalike forms
        assert any(f.behaviors == ("lookalike",) for f in EV.forms_for(["dns_lookup"]))
        assert EV.forms_for(["dcsync"]) == []

    def test_catalog_text(self):
        t = EV.catalog_text()
        assert "c2-port-8443" in t and "No forms yet" in t

    def test_runtime_state(self):
        EV.activate(["c2-no-sni"])
        assert EV.on("c2-no-sni") and not EV.on("c2-port-8443")
        EV.detail("sni", "(none)")
        used, det = EV.take_step()
        assert used == ["c2-no-sni"] and det == {"sni": "(none)"}
        assert EV.take_step() == ([], {})   # reset after reading


# ── Generator-level forms change the traffic and record their use ─────────────

class TestFormsChangeTraffic:
    def _run(self, form, fn, *a, **k):
        EV.activate([form])
        pkts = []
        fn(pkts, *a, **k)
        used, detail = EV.take_step()
        assert form in used, f"{form} did not record its use"
        return pkts, detail

    def test_c2_port(self):
        pkts, _ = self._run("c2-port-8443", gen_c2_https_slow, host(), "203.0.113.5", 1000.0, GW,
                            count=2)
        assert 8443 in _ports(pkts) and 443 not in _ports(pkts)

    def test_c2_no_sni(self):
        from mirage import detections as D
        pkts, _ = self._run("c2-no-sni", gen_c2_https_slow, host(), "203.0.113.5", 1000.0, GW, count=2)
        snis = [D.tls_sni(bytes(p["TCP"].payload)) for p in pkts
                if p.haslayer("TCP") and p.haslayer("Raw")]
        assert not any(snis), "a server name leaked into a no-SNI beacon"

    def test_c2_go_profile(self):
        pkts, det = self._run("c2-go-tls-client", gen_c2_https_slow, host(), "203.0.113.5", 1000.0,
                              GW, count=2)
        assert det.get("ja")  # recorded the fingerprint change

    def test_http_c2_domain_host(self):
        pkts, det = self._run("http-c2-domain-host", gen_http_c2, host(), "203.0.113.5", 1000.0, GW,
                              count=3)
        hosts = [ln.split(b":", 1)[1].strip() for p in pkts if p.haslayer("Raw")
                 for ln in bytes(p["Raw"].load).split(b"\r\n") if ln.lower().startswith(b"host:")]
        assert hosts and all(b"203.0.113.5" not in h for h in hosts)

    def test_http_c2_post(self):
        pkts, _ = self._run("http-c2-post", gen_http_c2, host(), "203.0.113.5", 1000.0, GW, count=3)
        assert any(bytes(p["Raw"].load).startswith(b"POST ") for p in pkts if p.haslayer("Raw"))

    def test_exfil_small_chunks(self):
        EV.activate(["exfil-small-chunks"])
        pkts = []
        gen_exfil_https(pkts, host(), "203.0.113.5", 1000.0, GW)
        used, _ = EV.take_step()
        assert "exfil-small-chunks" in used
        # many short connections rather than five big ones
        conns = {tuple(sorted([(p["IP"].src, p["TCP"].sport), (p["IP"].dst, p["TCP"].dport)]))
                 for p in pkts if p.haslayer("TCP")}
        assert len(conns) >= 12

    def test_kerberoast_aes_etypes(self):
        pkts, det = self._run("kerberoast-aes", gen_kerberoast, host(), 1000.0, TOPO)
        assert "AES" in det.get("etype", "")

    def test_kerberoast_tcp(self):
        pkts, _ = self._run("kerberoast-tcp", gen_kerberoast, host(), 1000.0, TOPO)
        assert any(p.haslayer("TCP") and p["TCP"].dport == 88 for p in pkts)
        assert not any(p.haslayer("UDP") and p["UDP"].dport == 88 for p in pkts)

    def test_psexec_renamed_service(self):
        pkts, det = self._run("psexec-renamed-service", gen_psexec, host(), "10.0.0.10", 1000.0, GW)
        name = det.get("service", "")
        assert name and name != "PSEXESVC"
        stream = b"".join(bytes(p["TCP"].payload) for p in pkts if p.haslayer("TCP"))
        assert name.encode("utf-16-le") in stream and "PSEXESVC".encode("utf-16-le") not in stream

    def test_psexec_svcctl_over_tcp(self):
        from mirage import wire as W
        pkts, _ = self._run("svcctl-over-tcp", gen_psexec, host(), "10.0.0.10", 1000.0, GW)
        # endpoint mapper on 135 and a dynamic RPC port carry the service-control UUID
        assert any(p.haslayer("TCP") and p["TCP"].dport == 135 for p in pkts)
        stream = b"".join(bytes(p["TCP"].payload) for p in pkts
                          if p.haslayer("TCP") and p["TCP"].dport not in (445,))
        assert W.uuid_le(W.SVCCTL_UUID) in stream

    def test_scan_connect_completes_handshakes(self):
        pkts, _ = self._run("scan-connect", gen_nmap_syn, host(), "10.0.8.50", 1000.0, GW)
        # a connect scan completes the handshake on open ports (an ACK from the scanner)
        assert any(p.haslayer("TCP") and p["TCP"].flags == "A" and p["IP"].src == "10.0.8.20"
                   for p in pkts)

    def test_rdp_no_cookie(self):
        pkts, _ = self._run("rdp-no-cookie", gen_rdp_brute, host(), "10.0.8.50", 1000.0, GW)
        stream = b"".join(bytes(p["TCP"].payload) for p in pkts if p.haslayer("TCP"))
        assert b"mstshash=" not in stream

    def test_sweep_slow_spacing(self):
        pkts, _ = self._run("sweep-slow", gen_icmp_sweep, host(), "10.0.8.", 1000.0, GW)
        reqs = sorted(float(p.time) for p in pkts
                      if p.haslayer("ICMP") and int(p["ICMP"].type) == 8)
        gaps = [b - a for a, b in zip(reqs, reqs[1:])]
        assert gaps and sum(gaps) / len(gaps) > 0.8   # ~1-2 s, not ~20 ms


# ── Evaded captures still decode ──────────────────────────────────────────────

@pytest.fixture(scope="module")
def evaded_capture(tmp_path_factory):
    """One capture exercising the wire-level forms, built in-process."""
    random.seed(99)
    pkts = []
    h = host()
    steps = [
        ("kerberoast-tcp", lambda: gen_kerberoast(pkts, h, 1000.0, TOPO)),
        ("svcctl-over-tcp", lambda: gen_psexec(pkts, h, "10.0.0.10", 1100.0, GW)),
        ("scan-connect", lambda: gen_nmap_syn(pkts, h, "10.0.8.50", 1200.0, GW)),
        ("rdp-no-cookie", lambda: gen_rdp_brute(pkts, h, "10.0.8.51", 1300.0, GW)),
        ("c2-go-tls-client", lambda: gen_c2_https_slow(pkts, h, "203.0.113.5", 1400.0, GW, count=2)),
    ]
    for form, fn in steps:
        EV.activate([form])
        fn()
        EV.take_step()
    EV.activate([])
    out = str(tmp_path_factory.mktemp("evasion") / "evaded.pcapng")
    lp = [G.LabeledPacket(p, label="malicious", phase="test", ttp="T0000") for p in pkts]
    ctx = G.AttackContext(seed=99, output_file=out)
    G.write_pcapng(lp, out, TOPO, ctx=ctx, retrans_rate=0)
    return out


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
def test_evaded_capture_decodes(evaded_capture):
    in_scope = ("kerberos", "smb2", "dcerpc", "tls", "svcctl", "epm", "spnego")
    out = subprocess.run(
        ["tshark", "-n", "-r", evaded_capture, "-Y", "_ws.malformed or _ws.expert.severity == error",
         "-T", "fields", "-e", "frame.number", "-e", "frame.protocols"],
        capture_output=True, text=True, check=True).stdout
    bad = [ln for ln in out.splitlines() if any(p in ln.split("\t")[-1].split(":") for p in in_scope)]
    assert not bad, bad[:10]
    # Kerberos decoded over TCP, and the service-control UUID bound over DCE/RPC
    kt = subprocess.run(["tshark", "-n", "-r", evaded_capture, "-Y", "kerberos && tcp.port==88",
                         "-T", "fields", "-e", "kerberos.msg_type"],
                        capture_output=True, text=True, check=True).stdout
    assert kt.strip(), "no Kerberos decoded over TCP"


# ── The scorer ─────────────────────────────────────────────────────────────

@pytest.mark.skipif(shutil.which("suricata") is None, reason="suricata not installed")
def test_evade_finds_kerberoast_aes_blind_spot(tmp_path):
    from mirage import evade
    jpath = tmp_path / "evade.json"
    rc = evade.main(["--actor", "generic", "--users", "12", "--duration", "300", "--seed", "42",
                     "--forms", "kerberoast-aes,kerberoast-slow,c2-port-8443",
                     "--runs-dir", str(tmp_path / "runs"), "--json", str(jpath), "-q"])
    assert rc in (0, 1)
    data = json.loads(jpath.read_text())
    techs = {t["technique"]: t for t in data["techniques"]}
    assert "T1558.003" in techs
    # The run's own Kerberoast rule keys on RC4, so AES Kerberoasting is a blind spot
    assert "kerberoast-aes" in techs["T1558.003"]["blind_spots"]
    # A rule exists that is scored and reported
    assert data["rules"] and any(r["tested"] for r in data["rules"])


def test_evade_to_json_shapes():
    """to_json / format_* work on a hand-built outcome without needing Suricata."""
    from mirage import evade
    base = evade.RunEval("baseline", "", {"suricata:1": {"T1"}, "sigma:x": {"T1"}}, ["T1"])
    f1 = evade.RunEval("f1", "formA", {"suricata:1": set(), "sigma:x": {"T1"}}, ["T1"], {"T1"})
    meta = {"suricata:1": ("[suricata] sid 1", "suricata", "T1"),
            "sigma:x": ("[sigma] rule x", "sigma", "T1")}
    oc = evade.score("generic", "the run's own rules", base, [f1], meta, {"suricata": {"version": "x"}},
                     None, False)
    assert oc.techniques[0].technique == "T1"
    assert oc.techniques[0].still_caught == ["formA"]   # sigma rule still catches it
    j = evade.to_json(oc)
    assert j["techniques"][0]["technique"] == "T1"
    assert "kind" in evade.format_csv(oc).splitlines()[0]
    assert "Mirage evade" in evade.format_markdown(oc)
    assert evade.format_junit(oc).startswith("<?xml")
