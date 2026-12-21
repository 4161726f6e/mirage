"""
Tests for `mirage test` (mirage/ruletest.py): your own rules against labelled runs.

Sigma tests need pySigma and Suricata tests need the suricata binary; each is skipped,
with a reason, when its engine is missing. CI installs both.
"""
import json
import os
import shutil
import subprocess
import sys
import xml.dom.minidom

import pytest

from mirage import ruletest as T
from mirage.generator import _write_pcapng_fast

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples", "test-rules")

try:
    import sigma  # noqa: F401
    HAVE_SIGMA = True
except ImportError:
    HAVE_SIGMA = False
HAVE_SURICATA = shutil.which("suricata") is not None
needs_sigma = pytest.mark.skipif(not HAVE_SIGMA, reason="pySigma not installed")
needs_suricata = pytest.mark.skipif(not HAVE_SURICATA, reason="suricata not installed")


# ── a small hand-made run ────────────────────────────────────────────────────

def _udp(payload: bytes, src="10.0.8.9", dst="10.0.0.10", dport=9999) -> bytes:
    from scapy.all import IP, UDP, Ether, Raw
    return bytes(Ether(src="00:50:56:00:00:01", dst="00:50:56:00:00:02")
                 / IP(src=src, dst=dst) / UDP(sport=40000, dport=dport) / Raw(payload))


def _ev(eid, label="benign", ttp="", channel="Security", **data):
    return {"TimeCreated": "2026-12-21T08:00:00.000Z", "EventID": eid, "Channel": channel,
            "Computer": "WS01", "EventData": data, "label": label, "mitre_phase": "",
            "mitre_technique": ttp, "correlation_id": ""}


def _write_ndjson(path, events):
    with open(path, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e) + "\n")


def make_run(d, name="run", pcap=True):
    """A run that executed T1003.001 (LSASS access), T1569.002 (service install) and
    T1046 (a scan nobody detects), with benign events beside them."""
    base = os.path.join(str(d), name)
    _write_ndjson(base + "_events.json", [
        _ev(7045, "malicious", "T1569.002", channel="System", ServiceName="PSEXESVC"),
        _ev(7045, channel="System", ServiceName="GoogleUpdater"),
        _ev(4624, LogonType="2"),
    ])
    _write_ndjson(base + "_sysmon.json", [
        _ev(10, "malicious", "T1003.001", channel="Microsoft-Windows-Sysmon/Operational",
            SourceImage="C:\\Users\\Public\\x.exe", TargetImage="C:\\Windows\\system32\\lsass.exe",
            GrantedAccess="0x1010"),
        _ev(1, channel="Microsoft-Windows-Sysmon/Operational", Image="C:\\Windows\\notepad.exe",
            CommandLine="notepad.exe"),
    ])
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump({"attack_summary": {"events": [{"ttp": "T1003.001"}, {"ttp": "T1569.002"},
                                                 {"ttp": "T1046"}]}}, f)
    if pcap:
        _write_pcapng_fast([
            (_udp(b"hello"), 1.0, None),
            (_udp(b"xxEVILxx"), 2.0, "label=malicious|phase=recon|ttp=T1046"),
            (_udp(b"BENIGN traffic"), 3.0, None),
        ], base + ".pcapng")
    return base


SIGMA_SERVICE = """title: PsExec service installed
id: aaaaaaaa-0000-4000-8000-000000000001
tags: [attack.t1569.002]
logsource: {product: windows, service: system}
detection:
  selection: {EventID: 7045, ServiceName: PSEXESVC}
  condition: selection
"""
SIGMA_LSASS = """title: LSASS access
id: aaaaaaaa-0000-4000-8000-000000000002
tags: [attack.t1003.001]
logsource: {product: windows, category: process_access}
detection:
  selection:
    TargetImage|endswith: '\\lsass.exe'
  condition: selection
"""
SIGMA_NOISY = """title: Any service install
id: aaaaaaaa-0000-4000-8000-000000000003
tags: [attack.t1543.003]
logsource: {product: windows, service: system}
detection:
  selection: {EventID: 7045}
  condition: selection
"""
SIGMA_MISS = """title: vssadmin delete shadows
id: aaaaaaaa-0000-4000-8000-000000000004
tags: [attack.t1490]
logsource: {product: windows, category: process_creation}
detection:
  selection:
    CommandLine|contains|all: [vssadmin, delete, shadows]
  condition: selection
"""

RULES_OK = (
    '# team rules\n'
    'alert udp any any -> any any (msg:"EVIL marker"; content:"EVIL"; '
    'metadata: mitre_technique_id T1046; sid:9500001; rev:1;)\n'
    'alert udp any any -> any any (msg:"Never"; content:"NOT-IN-ANY-PACKET"; sid:9500002; rev:1;)\n'
    'alert udp any any -> any any (msg:"Noisy"; content:"BENIGN"; sid:9500003; rev:1;)\n'
)
RULES_BAD = (
    'alert udp any any -> any any (msg:"Broken"; content:"x"; nosuchkeyword; sid:9500004; rev:1;)\n'
    'alert udp any any -> any any (msg:"Dup"; content:"EVIL"; sid:9500001; rev:1;)\n'
)


def _rules_dir(d, sigma=True, suricata=True):
    rd = os.path.join(str(d), "rules")
    os.makedirs(os.path.join(rd, "sigma", "win"), exist_ok=True)
    if sigma:
        for n, t in [("service.yml", SIGMA_SERVICE), ("lsass.yml", SIGMA_LSASS),
                     ("noisy.yml", SIGMA_NOISY), ("win/miss.yaml", SIGMA_MISS)]:
            with open(os.path.join(rd, "sigma", n), "w", encoding="utf-8") as f:
                f.write(t)
    if suricata:
        with open(os.path.join(rd, "team.rules"), "w", encoding="utf-8") as f:
            f.write(RULES_OK)
    return rd


def _cli(args, capsys):
    code = T.main(args)
    return code, capsys.readouterr().out


# ── rule files ───────────────────────────────────────────────────────────────

def test_collect_rule_files_recursive_and_missing(tmp_path):
    rd = _rules_dir(tmp_path)
    suri, sig, missing = T.collect_rule_files([rd, str(tmp_path / "nope")])
    assert [os.path.basename(p) for p in suri] == ["team.rules"]
    assert sorted(os.path.basename(p) for p in sig) == ["lsass.yml", "miss.yaml", "noisy.yml", "service.yml"]
    assert missing == [str(tmp_path / "nope")]


def test_prepare_suricata_keeps_file_and_line_and_flags_duplicate_sids(tmp_path):
    a = tmp_path / "a.rules"
    b = tmp_path / "b.rules"
    a.write_text(RULES_OK, encoding="utf-8")
    b.write_text(RULES_BAD, encoding="utf-8")
    rules, line_map = T.prepare_suricata([str(a), str(b)], str(tmp_path / "all.rules"))
    by = {(os.path.basename(r.file), r.line): r for r in rules}
    assert by[("a.rules", 2)].rule_id == "9500001" and by[("a.rules", 2)].technique == "T1046"
    assert by[("a.rules", 2)].title == "EVIL marker"
    assert by[("b.rules", 1)].rule_id == "9500004"
    dup = by[("b.rules", 2)]
    assert "duplicate sid 9500001" in dup.load_error and "a.rules:2" in dup.load_error


def test_prepare_sigma_isolates_broken_files_and_skips_non_rules(tmp_path):
    good = tmp_path / "good.yml"
    good.write_text("# two rules\n" + SIGMA_SERVICE + "---\n" + SIGMA_LSASS, encoding="utf-8")
    (tmp_path / "broken.yml").write_text("title: x\ndetection: [unclosed\n", encoding="utf-8")
    (tmp_path / "config.yml").write_text("setting: 1\n", encoding="utf-8")
    rules, bad = T.prepare_sigma([str(good), str(tmp_path / "broken.yml"), str(tmp_path / "config.yml")],
                                 str(tmp_path / "all.yml"))
    assert [(r.title, r.line, r.technique) for r in rules] == [
        ("PsExec service installed", 2, "T1569.002"), ("LSASS access", 10, "T1003.001")]
    assert len(bad) == 1 and bad[0][0].endswith("broken.yml") and "not valid YAML" in bad[0][1]


def test_expectations_are_validated(tmp_path):
    p = tmp_path / "e.yml"
    p.write_text("must_catch: [T1003.001]\nrules:\n  '9500002': {fires: false}\n"
                 "  x: {catches: T1046, false_positives: allowed}\n", encoding="utf-8")
    ex = T.load_expectations(str(p))
    assert ex.must_catch == ["T1003.001"]
    assert ex.rules["x"] == {"catches": ["T1046"], "fires": None, "false_positives": "allowed"}
    for bad in ("must_catch: [lsass]\n", "rules: {a: {catch: [T1046]}}\n", "colour: red\n"):
        p.write_text(bad, encoding="utf-8")
        with pytest.raises(ValueError):
            T.load_expectations(str(p))


def test_expand_actors():
    assert T.expand_actors(["apt29,fin7", "APT29"]) == ["APT29", "FIN7"]
    assert T.expand_actors(["all"]) == ["generic", *T.BUILTIN_ACTORS]
    assert T.expand_actors(["MyPlaybook"]) == ["MyPlaybook"]


# ── Sigma ────────────────────────────────────────────────────────────────────

@needs_sigma
def test_sigma_matrix_noise_misses_and_gaps(tmp_path, capsys):
    make_run(tmp_path, pcap=False)
    rd = _rules_dir(tmp_path, suricata=False)
    code, out = _cli(["--rules", rd, str(tmp_path / "run_events.json"), "--engines", "sigma",
                      "--json", str(tmp_path / "r.json")], capsys)
    assert code == 0, out
    res = json.load(open(tmp_path / "r.json"))
    rules = {r["title"]: r for r in res["rules"]}
    assert rules["PsExec service installed"]["caught"] == ["T1569.002"]
    assert rules["LSASS access"]["caught"] == ["T1003.001"]          # category -> Sysmon EID 10
    assert rules["Any service install"]["hits_benign"] == 1
    assert rules["Any service install"]["caught"] == ["T1569.002"]
    assert rules["vssadmin delete shadows"]["caught"] == [] and rules["vssadmin delete shadows"]["evaluated"]
    assert res["coverage"]["T1046"]["status"] == "gap"
    assert res["matrix"]["sigma:aaaaaaaa-0000-4000-8000-000000000001"]["T1569.002"] == 1
    kinds = {w["kind"] for w in res["warnings"]}
    assert {"false-positive", "gap", "no-fire", "tag-mismatch"} <= kinds
    assert "Coverage: 2 of 3 executed techniques caught" in out


@needs_sigma
def test_failure_modes_set_exit_code_1(tmp_path, capsys):
    make_run(tmp_path, pcap=False)
    rd = _rules_dir(tmp_path, suricata=False)
    run = str(tmp_path / "run_events.json")
    base = ["--rules", rd, run, "--engines", "sigma", "-q"]
    assert _cli(base + ["--fail-on-false-positives"], capsys)[0] == 1
    assert _cli(base + ["--fail-on-gaps"], capsys)[0] == 1
    code, out = _cli(base + ["--must-catch", "T1046"], capsys)
    assert code == 1 and "T1046 is required and no rule caught it" in out
    code, out = _cli(base + ["--must-catch", "T1110.001"], capsys)
    assert code == 1 and "none of the chosen runs executes it" in out
    assert _cli(base + ["--must-catch", "T1569.002,T1003.001"], capsys)[0] == 0

    exp = tmp_path / "expect.yml"
    exp.write_text("rules:\n"
                   "  'Any service install': {false_positives: allowed}\n"
                   "  'vssadmin delete shadows': {fires: false}\n"
                   "  'LSASS access': {catches: [T1003.001]}\n", encoding="utf-8")
    assert _cli(base + ["--expect", str(exp), "--fail-on-false-positives"], capsys)[0] == 0
    exp.write_text("rules:\n  'Any service install': {fires: false}\n"
                   "  'PsExec service installed': {catches: [T1003.001]}\n"
                   "  'no such rule': {fires: false}\n", encoding="utf-8")
    code, out = _cli(base + ["--expect", str(exp)], capsys)
    assert code == 1
    assert "Any service install should not fire and fired 2 time(s)" in out
    assert "PsExec service installed should catch T1003.001 and did not" in out
    assert "not in the rule files: no such rule" in out


@needs_sigma
def test_broken_sigma_file_is_a_load_failure_not_a_crash(tmp_path, capsys):
    make_run(tmp_path, pcap=False)
    rd = _rules_dir(tmp_path, suricata=False)
    with open(os.path.join(rd, "sigma", "broken.yml"), "w") as f:
        f.write("title: x\ndetection: [unclosed\n")
    with open(os.path.join(rd, "sigma", "badfield.yml"), "w") as f:
        f.write(SIGMA_SERVICE.replace("condition: selection", "condition: selection and nope"))
    code, out = _cli(["--rules", rd, str(tmp_path / "run_events.json"), "--engines", "sigma",
                      "--json", str(tmp_path / "r.json")], capsys)
    assert code == 1
    res = json.load(open(tmp_path / "r.json"))
    loads = {os.path.basename(r["file"]): r["loaded"] for r in res["rules"]}
    assert loads["broken.yml"] is False and loads["badfield.yml"] is False
    assert loads["service.yml"] is True
    assert res["coverage"]["T1569.002"]["status"] == "caught"


@needs_sigma
def test_reports_junit_sarif_markdown_csv(tmp_path, capsys):
    make_run(tmp_path, pcap=False)
    rd = _rules_dir(tmp_path, suricata=False)
    with open(os.path.join(rd, "sigma", "pipe.yml"), "w") as f:
        f.write(SIGMA_NOISY.replace("Any service install", "Pipe | in <title>")
                .replace("000000000003", "000000000009"))
    out = {k: str(tmp_path / f"o.{k}") for k in ("xml", "sarif", "md", "csv")}
    code, _ = _cli(["--rules", rd, str(tmp_path / "run_events.json"), "--engines", "sigma",
                    "--must-catch", "T1046", "--junit", out["xml"], "--sarif", out["sarif"],
                    "--markdown", out["md"], "--csv", out["csv"]], capsys)
    assert code == 1
    dom = xml.dom.minidom.parse(out["xml"])
    root = dom.documentElement
    assert root.getAttribute("failures") == "1"                    # T1046 required, not caught
    names = [c.getAttribute("name") for c in dom.getElementsByTagName("testcase")]
    assert "T1046 is caught" in names and "LSASS access" in names
    sarif = json.load(open(out["sarif"]))
    assert sarif["version"] == "2.1.0"
    res = sarif["runs"][0]["results"]
    assert all(r["locations"] for r in res)
    gap = [r for r in res if r["ruleId"] == "MIRAGE004" and "T1046" in r["message"]["text"]]
    assert gap and gap[0]["level"] == "error"
    fp = [r for r in res if r["ruleId"] == "MIRAGE003"]
    assert fp and fp[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith(".yml")
    md = open(out["md"]).read()
    assert "Pipe \\| in &lt;title>" in md and "| T1046 |" in md
    header = open(out["csv"]).readline().strip().split(",")
    assert header[:7] == ["engine", "rule", "title", "file", "line", "loads", "tagged"]
    assert {"T1003.001", "T1569.002", "T1046", "benign"} <= set(header)


@needs_sigma
def test_markdown_appends_to_github_step_summary(tmp_path, capsys, monkeypatch):
    make_run(tmp_path, pcap=False)
    rd = _rules_dir(tmp_path, suricata=False)
    summary = tmp_path / "summary.md"
    summary.write_text("earlier step\n", encoding="utf-8")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    _cli(["--rules", rd, str(tmp_path / "run_events.json"), "--engines", "sigma", "-q",
          "--markdown", str(summary)], capsys)
    text = summary.read_text()
    assert text.startswith("earlier step\n") and "Mirage test" in text


# ── engines and usage ────────────────────────────────────────────────────────

def test_missing_engines(tmp_path, capsys, monkeypatch):
    make_run(tmp_path)
    rd = _rules_dir(tmp_path, sigma=False)
    run = str(tmp_path / "run.pcapng")
    monkeypatch.setattr(shutil, "which", lambda *_: None)
    code, out = _cli(["--rules", rd, run], capsys)
    assert code == 3 and "SKIPPED" in out and "NOT CHECKED" in out
    code, out = _cli(["--rules", rd, run, "--require", "suricata"], capsys)
    assert code == 3 and "required engine(s) not available: suricata" in out


def test_usage_errors(tmp_path, capsys):
    make_run(tmp_path)
    rd = _rules_dir(tmp_path)
    run = str(tmp_path / "run.pcapng")
    assert T.main(["--rules", str(tmp_path / "nope"), run]) == 2
    assert T.main(["--rules", rd, str(tmp_path / "missing.pcapng")]) == 2
    assert T.main(["--rules", rd, run, "--must-catch", "lsass"]) == 2
    assert T.main(["--rules", rd, run, "--engines", "snort"]) == 2
    empty = tmp_path / "empty"
    empty.mkdir()
    assert T.main(["--rules", str(empty), run]) == 2
    capsys.readouterr()


def test_cli_subcommand_dispatch():
    p = subprocess.run([sys.executable, os.path.join(ROOT, "run.py"), "test", "--help"],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0
    assert "mirage test" in p.stdout and "must_catch" in p.stdout


# ── Suricata ─────────────────────────────────────────────────────────────────

@needs_suricata
def test_suricata_catches_misses_noise_and_broken_rules(tmp_path, capsys):
    make_run(tmp_path)
    rd = _rules_dir(tmp_path, sigma=False)
    with open(os.path.join(rd, "z_bad.rules"), "w") as f:
        f.write(RULES_BAD)
    code, out = _cli(["--rules", rd, str(tmp_path / "run.pcapng"), "--engines", "suricata",
                      "--json", str(tmp_path / "r.json")], capsys)
    assert code == 1, out
    res = json.load(open(tmp_path / "r.json"))
    by = {r["rule_id"]: r for r in res["rules"]}
    assert by["9500001"]["caught"] == ["T1046"] and by["9500001"]["hits_benign"] == 0
    assert by["9500002"]["loaded"] and not by["9500002"]["caught"] and by["9500002"]["hits_benign"] == 0
    assert by["9500003"]["hits_benign"] == 1
    assert not by["9500004"]["loaded"]
    dup = [r for r in res["rules"] if r["rule_id"].startswith("9500001@")]
    assert dup and not dup[0]["loaded"] and "duplicate sid" in dup[0]["load_error"]
    assert res["coverage"]["T1046"]["status"] == "caught"
    assert {f["kind"] for f in res["failures"]} == {"load"}


# ── real Mirage runs ─────────────────────────────────────────────────────────

@needs_sigma
@needs_suricata
def test_example_rules_on_a_generated_run(tmp_path, capsys):
    """The example rules in examples/test-rules on a small generated run of the default
    chain: the SVCCTL and PsExec rules catch T1569.002, the Log4Shell and vssadmin rules
    (which should miss) stay quiet."""
    code, out = _cli(["--rules", EXAMPLES, "--actor", "generic", "--users", "10",
                      "--duration", "120", "--seed", "7", "--runs-dir", str(tmp_path / "runs"),
                      "--require", "suricata,sigma", "--json", str(tmp_path / "r.json"), "-q"], capsys)
    assert code == 0, out
    assert os.path.isfile(tmp_path / "runs" / "generic.pcapng")
    res = json.load(open(tmp_path / "r.json"))
    by = {r["rule_id"]: r for r in res["rules"]}
    by.update({r["title"]: r for r in res["rules"]})
    assert "T1569.002" in by["9100002"]["caught"]
    assert "T1569.002" in by["PsExec service installed"]["caught"]
    assert not by["9100004"]["caught"] and by["9100004"]["hits_benign"] == 0
    assert not by["Shadow copies deleted with vssadmin"]["caught"]
    assert all(r["loaded"] for r in res["rules"])
