"""
Tests for `mirage validate` (mirage/validate.py).

The Sigma tests need pySigma and the Suricata tests need the suricata binary; each is
skipped, with a reason, when its engine is not installed. CI installs both.
"""
import json
import os
import shutil
import subprocess
import sys

import pytest

from mirage import validate as V
from mirage.generator import _write_pcapng_fast

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

try:
    import sigma  # noqa: F401
    HAVE_SIGMA = True
except ImportError:
    HAVE_SIGMA = False
HAVE_SURICATA = shutil.which("suricata") is not None

needs_sigma = pytest.mark.skipif(not HAVE_SIGMA, reason="pySigma not installed")
needs_suricata = pytest.mark.skipif(not HAVE_SURICATA, reason="suricata not installed")


# ── helpers ──────────────────────────────────────────────────────────────────

def _udp(payload: bytes, src="10.0.8.9", dst="10.0.0.10", dport=9999) -> bytes:
    from scapy.all import IP, UDP, Ether, Raw
    return bytes(Ether(src="00:50:56:00:00:01", dst="00:50:56:00:00:02")
                 / IP(src=src, dst=dst) / UDP(sport=40000, dport=dport) / Raw(payload))


def _write_events(path, events):
    with open(path, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


def _win(eid, label="benign", ttp="", ts="2026-12-21T08:00:00.000Z", channel="Security", **data):
    return {"TimeCreated": ts, "EventID": eid, "Channel": channel, "Computer": "DC01",
            "EventData": data, "label": label, "mitre_phase": "", "mitre_technique": ttp,
            "correlation_id": ""}


SIGMA_FILE = """
title: 'Test Credential Access (T1558.003) — Specific'
id: 11111111-1111-4111-8111-111111111111
status: test
tags:
    - attack.credential_access
    - attack.t1558_003
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
        IpAddress: '10.0.8.9'
    condition: selection
level: high
---
title: 'MITRE T1558.003 — Credential Access Detection'
id: 22222222-2222-4222-8222-222222222222
name: test_t1558_003_generic
status: experimental
tags:
    - attack.t1558_003
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
    condition: selection
level: medium
---
title: 'MITRE T1558.003 — Credential Access Threshold'
id: 33333333-3333-4333-8333-333333333333
status: experimental
correlation:
    type: event_count
    rules:
        - test_t1558_003_generic
    group-by:
        - IpAddress
    timespan: 10s
    condition:
        gt: 3
level: medium
---
title: 'Test Recon (T1046) — Specific'
id: 44444444-4444-4444-8444-444444444444
status: test
tags:
    - attack.t1046
logsource:
    product: zeek
    category: conn
detection:
    selection:
        orig_h: '172.16.0.5'
    condition: selection
level: high
---
title: 'MITRE T1210 — Exploitation Detection'
id: 55555555-5555-4555-8555-555555555555
status: experimental
tags:
    - attack.t1210
logsource:
    product: zeek
    category: smb_files
detection:
    selection:
        action: smb1_negotiate
    condition: selection
level: medium
---
title: 'MITRE T1041 — Exfiltration Detection'
id: 66666666-6666-4666-8666-666666666666
status: experimental
tags:
    - attack.t1041
logsource:
    product: zeek
    category: conn
detection:
    selection:
        id.resp_p: 443
        id.resp_h|re: '^(\\d{1,3}\\.){3}\\d{1,3}$'
        orig_bytes|gte: 100000
    condition: selection
level: medium
"""

ZEEK_CONN = """#separator \\x09
#path\tconn
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\tlabel\tmitre_phase\tmitre_ttp
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tstring\tstring\tstring
1797833896.8\tC1\t10.0.8.9\t51013\t185.138.179.222\t443\ttcp\t250000\tmalicious\texfiltration\tT1041
1797833897.0\tC2\t10.0.8.20\t51014\t13.107.42.14\t443\ttcp\t150000\t-\t-\t-
1797833898.0\tC3\t172.16.0.5\t51015\t10.0.0.10\t445\ttcp\t10\tmalicious\trecon\tT1046
"""


@pytest.fixture
def sigma_run(tmp_path):
    base = tmp_path / "run"
    (tmp_path / "run.sigma.yml").write_text(SIGMA_FILE, encoding="utf-8")
    events = [_win(4769, "malicious", "T1558.003", f"2026-12-21T08:00:0{i}.000Z",
                   TicketEncryptionType="0x17", IpAddress="10.0.8.9") for i in range(5)]
    events += [_win(4769, ts="2026-12-21T09:00:00.000Z",
                    TicketEncryptionType="0x17", IpAddress="10.0.8.30")]   # benign RC4 ticket
    events += [_win(4624, LogonType="2")]
    _write_events(tmp_path / "run_events.json", events)
    (tmp_path / "run_conn.log").write_text(ZEEK_CONN, encoding="utf-8")
    return str(base)


# ── run discovery and labels ─────────────────────────────────────────────────

def test_find_runs_from_any_run_file_and_directory(tmp_path):
    for suffix in (".pcapng", ".rules", ".sigma.yml", "_events.json", "_conn.log"):
        (tmp_path / ("x" + suffix)).write_text("", encoding="utf-8")
    want = str(tmp_path / "x")
    for name in ("x.pcapng", "x.sigma.yml", "x_conn.log", "x"):
        runs = V.find_runs(str(tmp_path / name))
        assert [r.base for r in runs] == [want], name
    run = V.find_runs(str(tmp_path))[0]
    assert run.suricata_rules and run.sigma_rules and run.windows_events
    assert run.zeek == {"conn": str(tmp_path / "x_conn.log")}


def test_read_pcapng_labels_maps_packet_numbers(tmp_path):
    p = str(tmp_path / "l.pcapng")
    _write_pcapng_fast([
        (_udp(b"a"), 1.0, None),
        (_udp(b"b"), 2.0, "label=malicious|phase=recon|ttp=T1046"),
        (_udp(b"c" * 7), 3.0, None),
        (_udp(b"d"), 4.0, "label=malicious|phase=exfiltration|ttp=T1041"),
    ], p)
    labels = V.read_pcapng_labels(p)
    assert labels == {2: {"label": "malicious", "phase": "recon", "ttp": "T1046"},
                      4: {"label": "malicious", "phase": "exfiltration", "ttp": "T1041"}}


def test_run_techniques_from_manifest(tmp_path):
    (tmp_path / "r.json").write_text(json.dumps({"attack_summary": {"events": [
        {"ttp": "T1046"}, {"ttp": "T1550.002"}, {"ttp": "T1550.002"}]}}), encoding="utf-8")
    (tmp_path / "r.rules").write_text("", encoding="utf-8")
    run = V.find_runs(str(tmp_path / "r"))[0]
    assert V.run_techniques(run) == ["T1046", "T1550.002"]


# ── Suricata file parsing (no engine needed) ─────────────────────────────────

RULES_MIXED = """# comment
alert udp any any -> any 9999 (msg:"Test T1046 Recon [SPECIFIC]"; content:"EVIL"; metadata: technique T1046; sid:9000001; rev:1;)

# GENERIC: T1046
alert udp $HOME_NET any -> any 9999 (
    msg:"MITRE T1046 Recon [GENERIC]";
    content:"EVIL";
    metadata: tactic recon, technique T1046, confidence medium;
    sid:9000101; rev:1;
)
alert udp any any -> any 9999 (msg:"Test T1041 Exfiltration [SPECIFIC]"; content:"BENIGN"; metadata: technique T1041; sid:9000002; rev:1;)
"""


def test_parse_suricata_file_spans_multiline_rules(tmp_path):
    p = tmp_path / "t.rules"
    p.write_text(RULES_MIXED, encoding="utf-8")
    rules = V.parse_suricata_file(str(p))
    got = [(r.sid, r.technique, r.variant, r.first_line, r.last_line) for r in rules]
    assert got == [("9000001", "T1046", "specific", 2, 2),
                   ("9000101", "T1046", "generic", 5, 10),
                   ("9000002", "T1041", "specific", 11, 11)]


def test_join_multiline_rules(tmp_path):
    src, dst = tmp_path / "t.rules", tmp_path / "j.rules"
    src.write_text(RULES_MIXED, encoding="utf-8")
    assert V.join_multiline_rules(str(src), str(dst)) == 1
    rules = V.parse_suricata_file(str(dst))
    assert all(r.first_line == r.last_line for r in rules)
    assert len(rules) == 3


# ── Sigma ────────────────────────────────────────────────────────────────────

@needs_sigma
def test_sigma_verdicts_on_own_logs(sigma_run):
    run = V.find_runs(sigma_run)[0]
    res = V.check_sigma(run)
    by = {r.rule_id: r for r in res.rules}
    spec = by["Test Credential Access (T1558.003) — Specific"]
    assert (spec.status, spec.hits_own, spec.hits_benign) == (V.PASS, 5, 0)
    gen = by["MITRE T1558.003 — Credential Access Detection"]
    assert (gen.status, gen.hits_own, gen.hits_benign) == (V.PASS, 5, 1)   # benign hit reported
    thr = by["MITRE T1558.003 — Credential Access Threshold"]
    assert (thr.status, thr.technique, thr.hits_own) == (V.PASS, "T1558.003", 1)
    recon = by["Test Recon (T1046) — Specific"]
    assert recon.status == V.FAIL and recon.fired is False
    assert "orig_h" in recon.note                                     # field the log lacks
    smb = by["MITRE T1210 — Exploitation Detection"]
    assert smb.status == V.FAIL and smb.loaded and "smb_files" in smb.note
    exfil = by["MITRE T1041 — Exfiltration Detection"]
    assert (exfil.status, exfil.hits_own, exfil.hits_benign) == (V.PASS, 1, 1)
    assert res.status == V.FAIL


@needs_sigma
def test_sigma_invalid_yaml_fails_load(tmp_path):
    (tmp_path / "bad.sigma.yml").write_text("title: x\ndetection:\n  sel:\n    a: 1\n      b: 2\n",
                                            encoding="utf-8")
    res = V.check_sigma(V.find_runs(str(tmp_path / "bad"))[0])
    assert res.status == V.FAIL
    assert res.rules and not res.rules[0].loaded


@needs_sigma
def test_event_count_window_counts_each_burst_once(sigma_run):
    from sigma.collection import SigmaCollection
    corr = [r for r in SigmaCollection.from_yaml(SIGMA_FILE).rules
            if type(r).__name__ == "SigmaCorrelationRule"][0]
    evs = [{"_ts": t, "IpAddress": "a"} for t in (0, 1, 2, 3, 4, 100, 101)]
    wins = V._event_count_windows(evs, ["IpAddress"], 10, corr.condition)
    assert [len(w) for w in wins] == [5]


@needs_sigma
def test_cli_exit_codes_and_json(sigma_run, tmp_path, capsys):
    out = tmp_path / "v.json"
    code = V.main([sigma_run + ".sigma.yml", "--engines", "sigma", "--json", str(out)])
    assert code == 1
    text = capsys.readouterr().out
    assert "Result: FAIL" in text and "T1558.003" in text
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["exit_code"] == 1
    assert data["runs"][0]["engines"]["sigma"]["status"] == "fail"


@needs_sigma
def test_cli_passes_when_every_rule_fires(tmp_path, capsys):
    first = SIGMA_FILE.split("\n---\n")[0]
    (tmp_path / "ok.sigma.yml").write_text(first, encoding="utf-8")
    _write_events(tmp_path / "ok_events.json",
                  [_win(4769, "malicious", "T1558.003", TicketEncryptionType="0x17",
                        IpAddress="10.0.8.9")])
    assert V.main([str(tmp_path / "ok"), "--engines", "sigma"]) == 0
    assert "Result: PASS" in capsys.readouterr().out


@needs_sigma
def test_fail_on_false_positives(tmp_path):
    gen = SIGMA_FILE.split("\n---\n")[1]
    (tmp_path / "fp.sigma.yml").write_text(gen, encoding="utf-8")
    _write_events(tmp_path / "fp_events.json", [
        _win(4769, "malicious", "T1558.003", TicketEncryptionType="0x17", IpAddress="1"),
        _win(4769, TicketEncryptionType="0x17", IpAddress="2")])
    assert V.main([str(tmp_path / "fp"), "--engines", "sigma"]) == 0
    assert V.main([str(tmp_path / "fp"), "--engines", "sigma", "--fail-on-false-positives"]) == 1


# ── missing engines are reported, never passed ───────────────────────────────

def test_missing_engine_is_skipped_not_passed(sigma_run, monkeypatch, capsys):
    monkeypatch.setattr(V.shutil, "which", lambda name: None)
    code = V.main([sigma_run, "--engines", "suricata"])
    out = capsys.readouterr().out
    assert code == 3
    assert "SKIPPED" in out and "NOT CHECKED" in out


def test_missing_required_engine_fails(sigma_run, monkeypatch, capsys):
    monkeypatch.setattr(V.shutil, "which", lambda name: None)
    code = V.main([sigma_run, "--require", "suricata"])
    assert code == 3
    assert "required engine(s) not available: suricata" in capsys.readouterr().out


def test_usage_errors(tmp_path):
    assert V.main([str(tmp_path / "nothing-here")]) == 2
    assert V.main([str(tmp_path), "--engines", "snort"]) == 2


def test_cli_subcommand_dispatch():
    p = subprocess.run([sys.executable, os.path.join(ROOT, "run.py"), "validate", "--help"],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0
    assert "mirage validate" in p.stdout


# ── Suricata ─────────────────────────────────────────────────────────────────

@needs_suricata
def test_suricata_load_and_fire_against_labeled_packets(tmp_path):
    base = tmp_path / "s"
    (tmp_path / "s.rules").write_text(RULES_MIXED, encoding="utf-8")
    _write_pcapng_fast([
        (_udp(b"hello"), 1.0, None),
        (_udp(b"xxEVILxx"), 2.0, "label=malicious|phase=recon|ttp=T1046"),
        (_udp(b"BENIGN traffic"), 3.0, None),
    ], str(tmp_path / "s.pcapng"))
    run = V.find_runs(str(base))[0]
    res = V.check_suricata(run, V.read_pcapng_labels(run.pcap), shutil.which("suricata"),
                           V.DEFAULT_HOME_NET)
    by = {r.rule_id: r for r in res.rules}
    assert (by["9000001"].status, by["9000001"].hits_own) == (V.PASS, 1)
    split = by["9000101"]
    assert not split.loaded and "split over lines 5-10" in split.load_error
    benign = by["9000002"]
    assert benign.loaded and benign.status == V.FAIL and benign.hits_benign == 1
    assert res.status == V.FAIL

    joined = V.check_suricata(run, V.read_pcapng_labels(run.pcap), shutil.which("suricata"),
                              V.DEFAULT_HOME_NET, join_multiline=True)
    assert {r.rule_id: r.status for r in joined.rules}["9000101"] == V.PASS
    assert "--join-multiline" in joined.reason


# ── a real Mirage run ────────────────────────────────────────────────────────

@needs_sigma
def test_validate_on_a_generated_run(tmp_path):
    """validate reads every file a real run writes and every rule the run wrote passes.

    Sigma is checked here; tests/test_rule_generation.py checks both engines for every
    built-in actor when Suricata is installed."""
    out = tmp_path / "run.pcapng"
    p = subprocess.run([sys.executable, os.path.join(ROOT, "run.py"), "--mode", "both",
                        "--users", "10", "--duration", "120", "--seed", "7", "--no-report",
                        "--output", str(out)], capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    run = V.find_runs(str(out))[0]
    assert run.pcap and run.sigma_rules and run.suricata_rules and run.windows_events
    res = V.validate_run(run, engines=("sigma",))
    sig = res.engines["sigma"]
    assert sig.rules and all(r.loaded for r in sig.rules)       # Sigma file loads since PR #1
    assert res.techniques
    assert [r.rule_id for r in sig.rules if r.status != V.PASS] == []
