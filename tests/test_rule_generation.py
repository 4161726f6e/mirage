"""
Tests that the generated rules come from what a run actually generated, that every rule
loads and fires on its own run, and that GENERIC rules carry no value picked for the run.

The load/fire tests need Suricata and pySigma and are skipped when either is missing;
CI installs both.
"""
import os
import re
import shutil

import pytest
import yaml

from mirage import detections as D
from mirage import validate as V

try:
    import sigma  # noqa: F401
    HAVE_SIGMA = True
except ImportError:
    HAVE_SIGMA = False
HAVE_SURICATA = shutil.which("suricata") is not None

ACTORS = ["Generic", "APT29", "FIN7", "LAPSUS", "Lazarus", "VoltTyphoon"]

# Real service endpoints a generator talks to on purpose (not picked at random for the run)
FIXED_NAMES = {"login.microsoftonline.com"}


def _generate(tmp, actor, seed=3, playbooks_dir=None):
    from mirage.generator import (
        AttackContext,
        build_enterprise,
        export_zeek_logs,
        generate_sigma_rules,
        generate_suricata_rules,
        generate_windows_events,
        write_pcapng,
    )
    out = os.path.join(tmp, f"{actor.lower()}.pcapng")
    ta = None if actor == "Generic" else actor
    ctx = AttackContext(seed=seed, mode="both", n_users=12, n_subnets=1, use_vlan=False,
                        duration_s=120, day_offset=8, output_file=out)
    if playbooks_dir:
        ctx.playbooks_dir = playbooks_dir
    labeled, topo, ctx = build_enterprise(
        n_users=12, n_servers=2, duration=120, day_offset=8, n_subnets=1, use_vlan=False,
        seed=seed, mode="both", attack_ctx=ctx, threat_actor=ta)
    write_pcapng(labeled, out, topo, ctx=ctx)
    generate_sigma_rules(ctx, out)
    generate_suricata_rules(ctx, labeled, out)
    export_zeek_logs(labeled, ctx, out)
    generate_windows_events(ctx, labeled, out)
    return {"out": out, "ctx": ctx, "labeled": labeled}


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    tmp = str(tmp_path_factory.mktemp("rulegen"))
    return {a: _generate(tmp, a) for a in ACTORS}


def _rule_lines(path):
    with open(path, encoding="utf-8") as f:
        return [ln for ln in f.read().splitlines() if ln.strip() and not ln.startswith("#")]


def _sigma_docs(path):
    with open(path, encoding="utf-8") as f:
        return [d for d in yaml.safe_load_all(f) if d]


def _base(run):
    return run["out"][:-len(".pcapng")]


# ── what the rules are built from ────────────────────────────────────────────

def test_observe_finds_client_server_and_names():
    from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw

    from mirage.generator import _client_hello
    pkts = [
        Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=50000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="docs.sharepoint-abcdef.com")),
        Ether() / IP(src="10.0.0.5", dst="1.2.3.4") / TCP(sport=50001, dport=443, flags="S"),
        Ether() / IP(src="1.2.3.4", dst="10.0.0.5") / TCP(sport=443, dport=50001, flags="SA"),
        Ether() / IP(src="10.0.0.5", dst="1.2.3.4") / TCP(sport=50001, dport=443, flags="PA")
        / Raw(_client_hello(b"login.example.com")),
    ]
    obs = D.observe(pkts)
    assert ["10.0.0.5", "1.2.3.4", "tcp", 443] in obs["flows"]
    assert ["10.0.0.5", "8.8.8.8", "udp", 53] in obs["flows"]
    assert obs["dns"] == ["docs.sharepoint-abcdef.com"]
    assert obs["sni"] == ["login.example.com"]


def test_tls_sni_parses_a_real_client_hello_layout():
    from mirage.generator import _client_hello
    assert D.tls_sni(_client_hello(b"cdn.example.net")) == "cdn.example.net"
    assert D.tls_sni(b"\x17\x03\x03\x00\x10" + bytes(16)) == ""


def test_actor_steps_are_labeled_by_what_they_generate(runs):
    """The built-in actor chains used to label LDAP reads as T1046, a phishing lookup as
    RDP brute force (T1110.001) and DCSync as T1003.001, and the rules followed the label."""
    ttps = {e.ttp for e in runs["APT29"]["ctx"].events}
    assert {"T1069.002", "T1566.002", "T1003.006"} <= ttps
    assert not ttps & {"T1110.001", "T1046", "T1003.001"}
    behaviors = {b for e in runs["APT29"]["ctx"].events for b in e.behaviors}
    assert {"ldap_recon", "dcsync", "https_c2"} <= behaviors


def test_playbook_steps_use_the_playbooks_own_ttp(tmp_path):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    run = _generate(str(tmp_path), "APT29", playbooks_dir=os.path.join(root, "playbooks"))
    by_phase = {e.phase: e for e in run["ctx"].events}
    assert by_phase["recon"].ttp == "T1069.002"
    assert by_phase["recon"].behaviors == ["ldap_recon"]
    assert by_phase["credential_access"].ttp == "T1003.006"
    assert by_phase["initial_access"].behaviors == ["dns_lookup", "tls_session"]


def test_rdp_brute_events_name_the_attacker(runs):
    import json
    ctx = runs["Generic"]["ctx"]
    with open(_base(runs["Generic"]) + "_events.json", encoding="utf-8") as f:
        ev = [json.loads(ln) for ln in f]
    fails = [e for e in ev if e["EventID"] == 4625 and e["label"] == "malicious"]
    assert fails and {e["EventData"]["IpAddress"] for e in fails} == {ctx.attacker_ip}


def test_conn_log_originator_is_the_side_that_opened_it(runs):
    ctx = runs["Generic"]["ctx"]
    rows = V._load_zeek(_base(runs["Generic"]) + "_conn.log")
    sweep = [r for r in rows if r["_ttp"] == "T1018"]
    roast = [r for r in rows if r["_ttp"] == "T1558.003"]
    assert sweep and all(r["id.orig_h"] == ctx.attacker_ip for r in sweep)
    assert roast and all(r["id.orig_h"] == ctx.pivot_ip and r["id.resp_p"] == "88" for r in roast)
    states = {r["conn_state"] for r in rows if r["_ttp"] == "T1046" and r["proto"] == "tcp"}
    # closed port: REJ; open port reset by the scanner: RSTO; ICMP-unreachable reply: S0
    assert states <= {"REJ", "RSTO", "S0"} and "REJ" in states


def test_ssl_log_records_server_names(runs):
    rows = V._load_zeek(_base(runs["APT29"]) + "_ssl.log")
    names = {r["server_name"] for r in rows if r["_label"] == "malicious"}
    assert any(n and "sharepoint-" in n for n in names)


# ── what the rule files look like ────────────────────────────────────────────

@pytest.mark.parametrize("actor", ACTORS)
def test_suricata_rules_are_one_per_line(runs, actor):
    lines = _rule_lines(_base(runs[actor]) + ".rules")
    assert lines
    for ln in lines:
        assert ln.startswith("alert ") and ln.endswith(";)"), ln
        assert re.search(r"\bsid:\d+;", ln) and re.search(r"technique T\d{4}", ln)


@pytest.mark.parametrize("actor", ACTORS)
def test_generic_rules_hold_no_value_picked_for_the_run(runs, actor):
    ctx = runs[actor]["ctx"]
    run_values = {v for v in (ctx.attacker_ip, ctx.pivot_ip, ctx.c2_ip, ctx.dc_ip, ctx.pivot_user) if v}
    run_values |= {n for e in ctx.events for n in e.observed.get("dns", []) + e.observed.get("sni", [])
                   if n not in FIXED_NAMES}
    run_values |= {".".join(n.split(".")[1:]) for e in ctx.events for n in e.observed.get("dns", [])
                   if n.count(".") >= 2}
    for ln in _rule_lines(_base(runs[actor]) + ".rules"):
        if "[GENERIC]" in ln:
            assert not [v for v in run_values if v in ln], ln
    for d in _sigma_docs(_base(runs[actor]) + ".sigma.yml"):
        if d.get("status") == "experimental":     # GENERIC and threshold rules
            text = yaml.safe_dump(d)
            assert not [v for v in run_values if v in text], d["title"]


def test_rule_ids_are_stable_for_a_seed(tmp_path):
    for d in ("a", "b"):
        os.makedirs(tmp_path / d)
    a = _generate(str(tmp_path / "a"), "Generic", seed=5)
    b = _generate(str(tmp_path / "b"), "Generic", seed=5)
    ids = [[d["id"] for d in _sigma_docs(_base(r) + ".sigma.yml")] for r in (a, b)]
    assert ids[0] == ids[1]


# ── every rule loads and fires on its own run ───────────────────────────────

@pytest.mark.skipif(not (HAVE_SIGMA and HAVE_SURICATA), reason="needs pySigma and suricata")
@pytest.mark.parametrize("actor", ACTORS)
def test_every_rule_loads_and_fires_on_its_own_run(runs, actor):
    run = V.find_runs(runs[actor]["out"])[0]
    res = V.validate_run(run, suricata_bin=shutil.which("suricata"))
    failed = [(r.engine, r.rule_id, r.load_error or r.note) for e in res.engines.values()
              for r in e.rules if r.status != V.PASS]
    assert not failed
    # Every executed technique is caught, except single ordinary TLS sessions
    # (supply-chain and public-app initial access), which have no rule on purpose.
    caught = {r.technique for e in res.engines.values() for r in e.rules if r.status == V.PASS}
    assert set(res.techniques) - caught <= {"T1195.002", "T1190"}
