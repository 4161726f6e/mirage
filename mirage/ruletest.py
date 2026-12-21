"""
mirage test — run your own Suricata and Sigma rules against Mirage's labelled attacks.

`mirage validate` checks the rules Mirage writes. `mirage test` checks the rules *you* write
(or download): it runs them over Mirage runs, whose every malicious packet and log record is
labelled with the ATT&CK technique that produced it, and reports

  * which rules load in their engine (Suricata, pySigma),
  * which techniques each rule caught, as a technique-by-rule matrix,
  * which rules fired on benign traffic (false positives),
  * which techniques the runs executed that none of your rules caught (gaps),
  * whether the expectations you wrote down still hold (e.g. "sid 9000001 catches
    T1558.003", "this rule must not fire", "T1003.001 must be caught").

Runs are either generated on the spot from built-in actors or playbooks (--actor, with a
fixed --seed so a CI result is reproducible) or read from disk (RUN arguments).

Results go to the terminal and, optionally, to JSON, CSV (the full matrix), Markdown
(e.g. $GITHUB_STEP_SUMMARY), JUnit XML (CI test reports) and SARIF 2.1.0 (GitHub code
scanning annotations on the rule files).

Exit codes:
  0  no failures
  1  a failure: a rule did not load, an expectation was not met, a required technique was
     not caught, or (with --fail-on-false-positives / --fail-on-gaps) noise or a gap
  2  usage error, rule files or runs not found, run generation failed
  3  a required engine was missing, or nothing could be checked at all
"""
from __future__ import annotations

import argparse
import csv
import datetime
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape as _xml_escape

from mirage import validate as V

BUILTIN_ACTORS = ("APT29", "FIN7", "LAPSUS", "Lazarus", "VoltTyphoon")
GENERIC = "generic"          # the default attack chain (no --threat-actor)
TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
TOOL_URI = "https://github.com/4161726f6e/mirage"


# ════════════════════════════════════════════════════════════════════════════
# Data model
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class Rule:
    engine: str                  # suricata | sigma
    rule_id: str                 # sid, or Sigma id (title when the rule has no id)
    title: str                   # msg / Sigma title
    file: str                    # path as given (relative to the working directory)
    line: int                    # 1-based line where the rule starts
    technique: str = ""          # ATT&CK id the rule is tagged with ("" if none)
    loaded: bool = False
    load_error: str = ""
    evaluated: bool = False      # ran over at least one run
    note: str = ""
    hits_by_ttp: Dict[str, int] = field(default_factory=dict)   # malicious hits by technique
    hits_benign: int = 0
    hits_by_run: Dict[str, int] = field(default_factory=dict)   # all hits, per run
    missing_fields: List[str] = field(default_factory=list)     # fields the rule tests that the logs lack
    problems: List[Tuple[str, str]] = field(default_factory=list)   # (kind, message)

    @property
    def label(self) -> str:
        if self.engine == "suricata":
            return f"sid {self.rule_id}"
        return self.title or self.rule_id

    @property
    def caught(self) -> List[str]:
        return sorted(t for t, n in self.hits_by_ttp.items() if n and t != "?")

    @property
    def fired(self) -> bool:
        return bool(sum(self.hits_by_ttp.values()) or self.hits_benign)

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k != "problems"}
        d["caught"] = self.caught
        d["problems"] = [{"kind": k, "message": m} for k, m in self.problems]
        return d


@dataclass
class Expectations:
    path: str = ""
    must_catch: List[str] = field(default_factory=list)
    rules: Dict[str, dict] = field(default_factory=dict)   # rule key -> {catches, fires, false_positives}


@dataclass
class Outcome:
    rules: List[Rule]
    runs: List[dict]                         # {name, base, techniques}
    techniques: List[str]                    # executed by the runs, in first-seen order
    engines: Dict[str, dict]                 # engine -> {status, reason, version}
    gaps: List[str] = field(default_factory=list)
    failures: List[Tuple[str, str, Optional[Rule]]] = field(default_factory=list)  # (kind, message, rule)
    warnings: List[Tuple[str, str, Optional[Rule]]] = field(default_factory=list)
    technique_status: Dict[str, str] = field(default_factory=dict)  # caught | gap | gap-required
    exit_code: int = 0
    verdict: str = ""

    def caught_by(self, tech: str) -> List[Rule]:
        return [r for r in self.rules if r.hits_by_ttp.get(tech)]


# ════════════════════════════════════════════════════════════════════════════
# Rule files
# ════════════════════════════════════════════════════════════════════════════

def collect_rule_files(paths: Sequence[str]) -> Tuple[List[str], List[str], List[str]]:
    """Split the given files and directories into (suricata, sigma, missing).
    .rules files are Suricata; .yml/.yaml files are Sigma. Directories are searched
    recursively, in sorted order, so the result is stable."""
    suri: List[str] = []
    sig: List[str] = []
    missing: List[str] = []

    def add(p: str) -> None:
        low = p.lower()
        if low.endswith(".rules"):
            suri.append(p)
        elif low.endswith((".yml", ".yaml")):
            sig.append(p)

    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs.sort()
                for f in sorted(files):
                    add(os.path.join(root, f))
        elif os.path.isfile(p):
            if not p.lower().endswith((".rules", ".yml", ".yaml")):
                missing.append(p + " (not a .rules, .yml or .yaml file)")
            add(p)
        else:
            missing.append(p)
    return suri, sig, missing


def _rel(p: str) -> str:
    try:
        r = os.path.relpath(p)
    except ValueError:       # other drive on Windows
        return p
    return p if r.startswith("..") else r


def prepare_suricata(files: List[str], out_path: str) -> Tuple[List[Rule], Dict[int, Tuple[str, int]]]:
    """Concatenate the Suricata files into one, remembering where each line came from.
    Returns the rules found (with their original file and line) and the line map.
    A sid used twice keeps its first rule; the later ones are reported as not loaded."""
    line_map: Dict[int, Tuple[str, int]] = {}
    out: List[str] = []
    for f in files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh.read().splitlines(), 1):
                out.append(line)
                line_map[len(out)] = (f, i)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    rules: List[Rule] = []
    seen: Dict[str, Rule] = {}
    for sr in V.parse_suricata_file(out_path):
        f, ln = line_map.get(sr.first_line, (out_path, sr.first_line))
        msg = _suricata_msg(out, sr.first_line, sr.last_line)
        r = Rule("suricata", sr.sid, msg, _rel(f), ln, sr.technique)
        if sr.sid in seen:
            first = seen[sr.sid]
            r.load_error = f"duplicate sid {sr.sid} (first used at {first.file}:{first.line})"
            r.rule_id = f"{sr.sid}@{r.file}:{ln}"
        else:
            seen[sr.sid] = r
        rules.append(r)
    return rules, line_map


def _suricata_msg(lines: List[str], first: int, last: int) -> str:
    text = " ".join(x.strip() for x in lines[first - 1:last])
    m = re.search(r'msg\s*:\s*"((?:[^"\\]|\\.)*)"', text)
    return m.group(1) if m else ""


def prepare_sigma(files: List[str], out_path: str) -> Tuple[List[Rule], List[Tuple[str, str]]]:
    """Check each Sigma file on its own (one broken file must not hide the others), then
    write the good documents into one file for the evaluator. Returns the rules, in the
    order the evaluator will report them (plain rules first, then correlations), and a
    list of (file, error) for files that could not be read."""
    import yaml

    plain: List[Rule] = []
    corr: List[Rule] = []
    bad: List[Tuple[str, str]] = []
    docs_out: List[str] = []
    for f in files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError as e:
            bad.append((_rel(f), f"not valid YAML: {str(e).splitlines()[0]}"))
            continue
        starts = _yaml_doc_starts(text)
        chunks = _yaml_doc_chunks(text)
        for k, doc in enumerate(docs):
            if not isinstance(doc, dict) or not ({"detection", "correlation"} & set(doc)):
                continue     # not a rule (empty document, config, a playbook ...)
            line = starts[k] if k < len(starts) else 1
            title = str(doc.get("title") or "")
            rid = str(doc.get("id") or title or f"{_rel(f)}:{line}")
            tech = ""
            for t in doc.get("tags") or []:
                m = re.fullmatch(r"attack\.t(\d{4})(?:[._](\d{3}))?", str(t).lower())
                if m:
                    tech = "T" + m.group(1) + ("." + m.group(2) if m.group(2) else "")
                    break
            r = Rule("sigma", rid, title, _rel(f), line, tech)
            (corr if "correlation" in doc else plain).append(r)
            docs_out.append(chunks[k] if k < len(chunks) else yaml.safe_dump(doc))
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n---\n".join(d.strip("\n") for d in docs_out) + "\n")
    return plain + corr, bad


def _yaml_doc_chunks(text: str) -> List[str]:
    """Split a YAML stream on document markers, keeping each document's own text.
    Empty documents (e.g. a leading '---') are kept so the indexes line up with
    yaml.safe_load_all."""
    chunks: List[str] = []
    cur: List[str] = []
    started = False
    for line in text.splitlines():
        if line.rstrip() == "---" or line.startswith("--- "):
            if started or any(x.strip() and not x.lstrip().startswith("#") for x in cur):
                chunks.append("\n".join(cur))
            cur = [line[4:]] if line.startswith("--- ") else []
            started = True
            continue
        if line.rstrip() == "...":
            continue
        cur.append(line)
    if cur and any(x.strip() and not x.lstrip().startswith("#") for x in cur):
        chunks.append("\n".join(cur))
    elif started and not chunks:
        chunks.append("")
    return chunks


def _yaml_doc_starts(text: str) -> List[int]:
    """1-based line of the first content line of each YAML document."""
    import yaml
    starts: List[int] = []
    try:
        for ev in yaml.parse(text):
            if isinstance(ev, yaml.DocumentStartEvent):
                starts.append(-1)
            elif starts and starts[-1] == -1 and isinstance(ev, (yaml.MappingStartEvent,
                                                                yaml.SequenceStartEvent,
                                                                yaml.ScalarEvent)):
                starts[-1] = ev.start_mark.line + 1
    except yaml.YAMLError:
        pass
    return [s if s > 0 else 1 for s in starts]


# ════════════════════════════════════════════════════════════════════════════
# Expectations
# ════════════════════════════════════════════════════════════════════════════

EXPECT_HELP = """\
Expectations file (YAML), all keys optional:

  must_catch: [T1558.003, T1003.001]   # each must be executed by the runs AND caught
  rules:
    "9000001":                         # Suricata sid, Sigma id, or Sigma title
      catches: [T1558.003]             # must hit malicious traffic of these techniques
    "Suspicious RC4 TGS request":
      false_positives: allowed         # benign hits are not a failure for this rule
    "9000005":
      fires: false                     # must not fire at all (a rule that should miss)
"""


def load_expectations(path: str) -> Expectations:
    import yaml
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError("the expectations file must be a YAML mapping")
    unknown = set(data) - {"must_catch", "rules"}
    if unknown:
        raise ValueError(f"unknown key(s) in expectations: {', '.join(sorted(unknown))}")
    ex = Expectations(path=path)
    mc = data.get("must_catch") or []
    if isinstance(mc, str):
        mc = [x.strip() for x in mc.split(",")]
    for t in mc:
        if not TECH_RE.match(str(t)):
            raise ValueError(f"must_catch: {t!r} is not an ATT&CK technique id like T1003.001")
        ex.must_catch.append(str(t))
    rules = data.get("rules") or {}
    if not isinstance(rules, dict):
        raise ValueError("rules: must map a rule (sid, Sigma id or title) to its expectations")
    for key, spec in rules.items():
        spec = spec or {}
        if not isinstance(spec, dict):
            raise ValueError(f"rules: {key}: expected a mapping")
        bad = set(spec) - {"catches", "fires", "false_positives"}
        if bad:
            raise ValueError(f"rules: {key}: unknown key(s) {', '.join(sorted(bad))}")
        catches = spec.get("catches") or []
        if isinstance(catches, str):
            catches = [catches]
        for t in catches:
            if not TECH_RE.match(str(t)):
                raise ValueError(f"rules: {key}: catches: {t!r} is not an ATT&CK technique id")
        fp = spec.get("false_positives", "fail")
        if fp is True:
            fp = "allowed"
        if fp not in ("allowed", "fail", False, None):
            raise ValueError(f"rules: {key}: false_positives must be 'allowed' or 'fail'")
        ex.rules[str(key)] = {"catches": [str(t) for t in catches],
                              "fires": spec.get("fires"),
                              "false_positives": "allowed" if fp == "allowed" else "fail"}
    return ex


# ════════════════════════════════════════════════════════════════════════════
# Runs
# ════════════════════════════════════════════════════════════════════════════

def find_test_runs(path: str) -> List[V.RunFiles]:
    """Runs (a capture plus its logs) at a path: a run's file or base, or a directory."""
    path = os.path.abspath(path)
    if os.path.isdir(path):
        bases = sorted({V._strip_ext(p) for p in os.listdir(path)
                        if p.endswith((".pcapng", ".pcap"))})
        return [V._collect(os.path.join(path, b)) for b in bases]
    run = V._collect(V._run_base(path))
    return [run] if (run.pcap or run.windows_events or run.sysmon_events or run.zeek) else []


def generate_runs(actors: List[str], out_dir: str, seed: int, users: int, duration: int,
                  playbooks_dir: str = "", log=print) -> List[V.RunFiles]:
    """Generate one run per actor with the Mirage CLI (in a child process, so a run's
    randomness never depends on what ran before it)."""
    os.makedirs(out_dir, exist_ok=True)
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ)
    env["PYTHONPATH"] = pkg_parent + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    runs: List[V.RunFiles] = []
    for actor in actors:
        name = re.sub(r"[^A-Za-z0-9_.-]+", "_", actor).lower()
        cmd = [sys.executable, "-m", "mirage", "--mode", "both", "--seed", str(seed),
               "--users", str(users), "--duration", str(duration), "--no-report",
               "--output-dir", out_dir, "--output", name + ".pcapng"]
        if actor != GENERIC:
            cmd += ["--threat-actor", actor]
        if playbooks_dir:
            cmd += ["--playbooks-dir", playbooks_dir]
        log(f"[*] generating {actor} (seed {seed}, {users} users, {duration} s) ...")
        p = subprocess.run(cmd, capture_output=True, text=True, env=env)
        base = os.path.join(out_dir, name)
        if p.returncode != 0 or not os.path.isfile(base + ".pcapng"):
            raise RuntimeError(f"generating {actor} failed (exit {p.returncode}): "
                               + V._tail(p.stdout + p.stderr, 5))
        runs.append(V._collect(base))
    return runs


def expand_actors(values: List[str]) -> List[str]:
    out: List[str] = []
    for v in values:
        for a in (x.strip() for x in v.split(",")):
            if not a:
                continue
            names = [GENERIC, *BUILTIN_ACTORS] if a.lower() == "all" else [a]
            for n in names:
                canon = next((b for b in BUILTIN_ACTORS if b.lower() == n.lower()), n)
                if canon.lower() == GENERIC:
                    canon = GENERIC
                if canon not in out:
                    out.append(canon)
    return out


# ════════════════════════════════════════════════════════════════════════════
# Testing
# ════════════════════════════════════════════════════════════════════════════

def evaluate(runs: List[V.RunFiles], suri_rules: List[Rule], suri_file: Optional[str],
             sigma_rules: List[Rule], sigma_file: Optional[str], engines: Sequence[str],
             suricata_bin: str, home_net: str, suricata_config: str) -> Tuple[List[dict], Dict[str, dict]]:
    """Run every rule over every run and fold the results into the Rule objects."""
    engine_info: Dict[str, dict] = {}
    run_info: List[dict] = []
    by_sid = {r.rule_id: r for r in suri_rules if not r.load_error}
    loaded_once = {"suricata": set(), "sigma": set()}

    for run in runs:
        name = os.path.basename(run.base)
        labels = V.read_pcapng_labels(run.pcap) if run.pcap else {}
        run_info.append({"name": name, "base": run.base, "techniques": V.run_techniques(run, labels)})
        trial = replace(run, suricata_rules=suri_file, sigma_rules=sigma_file)

        if "suricata" in engines and suri_rules:
            res = V.check_suricata(trial, labels, suricata_bin, home_net, suricata_config)
            _note_engine(engine_info, "suricata", res)
            if res.status != V.SKIP or res.rules:
                for rr in res.rules:
                    r = by_sid.get(rr.rule_id)
                    if r is None:
                        continue
                    if rr.loaded:
                        loaded_once["suricata"].add(r.rule_id)
                    elif not r.load_error or r.load_error == "not loaded by Suricata":
                        r.load_error = rr.load_error
                    if not run.pcap:
                        r.note = r.note or "a run has no capture"
                        continue
                    if rr.loaded:
                        r.evaluated = True
                    _merge_hits(r, rr, name)

        if "sigma" in engines and sigma_rules:
            res = V.check_sigma(trial)
            _note_engine(engine_info, "sigma", res)
            if res.status != V.SKIP or res.rules:
                for r, rr in zip(sigma_rules, res.rules):
                    if rr.loaded:
                        loaded_once["sigma"].add(id(r))
                    elif not r.load_error:
                        r.load_error = rr.load_error
                    if rr.fired is not None:
                        r.evaluated = True
                        if rr.note.startswith("fields not in the log: "):
                            for fld in rr.note[len("fields not in the log: "):].split(", "):
                                if fld and fld not in r.missing_fields:
                                    r.missing_fields.append(fld)
                    elif rr.note and rr.loaded:
                        r.note = _merge_note(r.note, rr.note)
                    _merge_hits(r, rr, name)

    for r in suri_rules:
        r.loaded = r.rule_id in loaded_once["suricata"]
        if r.loaded:
            r.load_error = ""
    for r in sigma_rules:
        r.loaded = id(r) in loaded_once["sigma"]
        if r.loaded:
            r.load_error = ""
    return run_info, engine_info


def _note_engine(info: Dict[str, dict], engine: str, res: V.EngineResult) -> None:
    """Engine status across runs: 'skipped' (not installed), or 'ran'. An engine-level
    error with no per-rule result (e.g. Suricata wrote no eve.json) is kept as reason."""
    cur = info.setdefault(engine, {"status": V.SKIP, "reason": "", "version": ""})
    if res.status == V.SKIP and not res.rules:
        if cur["status"] == V.SKIP:
            cur["reason"] = res.reason
        return
    cur["status"] = "ran"
    cur["version"] = cur["version"] or res.version
    if res.status == V.FAIL and not res.rules and res.reason:
        cur["reason"] = res.reason


def _merge_hits(r: Rule, rr: V.RuleResult, run_name: str) -> None:
    for t, n in rr.hits_by_ttp.items():
        r.hits_by_ttp[t] = r.hits_by_ttp.get(t, 0) + n
    r.hits_benign += rr.hits_benign
    total = sum(rr.hits_by_ttp.values()) + rr.hits_benign
    if total:
        r.hits_by_run[run_name] = r.hits_by_run.get(run_name, 0) + total


def _merge_note(old: str, new: str) -> str:
    if not old:
        return new
    return old if new in old else old + "; " + new


def judge(rules: List[Rule], run_info: List[dict], engine_info: Dict[str, dict],
          expect: Expectations, must_catch: List[str], required_engines: List[str],
          fail_on_fp: bool, fail_on_gaps: bool) -> Outcome:
    techniques: List[str] = []
    for ri in run_info:
        for t in ri["techniques"]:
            if t not in techniques:
                techniques.append(t)
    oc = Outcome(rules=rules, runs=run_info, techniques=techniques, engines=engine_info)
    required_techs = list(dict.fromkeys(list(expect.must_catch) + list(must_catch)))
    skipped = {e for e, i in engine_info.items() if i["status"] == V.SKIP}

    def fail(kind, msg, rule=None):
        oc.failures.append((kind, msg, rule))
        if rule is not None:
            rule.problems.append((kind, msg))

    def warn(kind, msg, rule=None):
        oc.warnings.append((kind, msg, rule))
        if rule is not None:
            rule.problems.append((kind, msg))

    # match expectation keys to rules
    exp_for: Dict[int, dict] = {}
    for key, spec in expect.rules.items():
        hits = [r for r in rules if key in (r.rule_id, r.title, r.label)]
        if not hits:
            fail("expectation", f"expectations name a rule that is not in the rule files: {key}")
            continue
        for r in hits:
            exp_for[id(r)] = spec

    for r in rules:
        spec = exp_for.get(id(r), {})
        if r.engine in skipped:
            continue
        if not r.loaded:
            fail("load", f"{r.label} does not load: {r.load_error or 'rejected by the engine'}", r)
            continue
        if not r.evaluated:
            warn("not-evaluated", f"{r.label} could not be evaluated: {r.note or 'no matching log'}", r)
        if r.hits_benign:
            msg = f"{r.label} fired {r.hits_benign} time(s) on benign traffic"
            if spec.get("false_positives") == "allowed":
                pass
            elif fail_on_fp:
                fail("false-positive", msg, r)
            else:
                warn("false-positive", msg, r)
        if r.evaluated and not r.fired and not spec:
            in_runs = r.technique in techniques if r.technique else None
            why = ("" if in_runs is None else
                   f" (its technique {r.technique} was executed)" if in_runs else
                   f" (its technique {r.technique} is not in these runs)")
            if r.missing_fields:
                why += f"; Mirage's logs have no {', '.join(r.missing_fields)} field"
            warn("no-fire", f"{r.label} did not fire on any run{why}", r)
        elif r.technique and r.caught and r.technique not in r.caught:
            warn("tag-mismatch", f"{r.label} is tagged {r.technique} but caught "
                                 f"{', '.join(r.caught)}", r)
        # expectations
        for t in spec.get("catches", []):
            if t not in techniques:
                fail("expectation", f"{r.label} should catch {t}, but no chosen run executes {t}", r)
            elif not r.hits_by_ttp.get(t):
                fail("expectation", f"{r.label} should catch {t} and did not", r)
        if spec.get("fires") is False and r.fired:
            fail("expectation", f"{r.label} should not fire and fired "
                                f"{sum(r.hits_by_ttp.values()) + r.hits_benign} time(s)", r)
        if spec.get("fires") is True and r.evaluated and not r.fired:
            fail("expectation", f"{r.label} should fire and did not", r)

    any_checked = any(i["status"] != V.SKIP for i in engine_info.values())
    for t in techniques:
        if any(r.hits_by_ttp.get(t) for r in rules):
            oc.technique_status[t] = "caught"
        else:
            oc.gaps.append(t)
            oc.technique_status[t] = "gap-required" if t in required_techs else "gap"
            if not any_checked:
                continue
            if t in required_techs:
                fail("gap", f"{t} is required and no rule caught it")
            elif fail_on_gaps:
                fail("gap", f"{t} was executed and no rule caught it")
            else:
                warn("gap", f"{t} was executed and no rule caught it")
    for t in required_techs:
        if t not in techniques:
            fail("gap", f"{t} is required but none of the chosen runs executes it "
                        "(pick an actor or playbook that does)")

    missing_required = [e for e in required_engines if e in skipped or e not in engine_info]
    n_rules = sum(1 for r in rules if r.engine not in skipped)
    if missing_required:
        oc.exit_code = 3
        oc.verdict = f"FAIL — required engine(s) not available: {', '.join(missing_required)}"
    elif not any_checked:
        oc.exit_code = 3
        oc.verdict = "NOT CHECKED — no engine could run"
    elif oc.failures:
        oc.exit_code = 1
        oc.verdict = f"FAIL — {len(oc.failures)} failure(s), {len(oc.warnings)} warning(s), {n_rules} rules"
    else:
        oc.verdict = f"PASS — {n_rules} rules, {len(oc.warnings)} warning(s)"
    if skipped and oc.exit_code in (0, 1):
        oc.verdict += f" (not checked: {', '.join(sorted(skipped))})"
    return oc


# ════════════════════════════════════════════════════════════════════════════
# Reports
# ════════════════════════════════════════════════════════════════════════════

def _short_label(r: Rule, width: int = 34) -> str:
    s = r.label + (f" {r.title}" if r.engine == "suricata" and r.title else "")
    return s if len(s) <= width else s[: width - 1] + "…"


def format_text(oc: Outcome, verbose: bool = True, grid_max: int = 12) -> str:
    L: List[str] = ["Mirage test"]
    L.append("  runs     : " + ", ".join(f"{r['name']} ({len(r['techniques'])} techniques)"
                                        for r in oc.runs))
    for eng, info in oc.engines.items():
        rs = [r for r in oc.rules if r.engine == eng]
        if info["status"] == V.SKIP:
            L.append(f"  {eng:9s}: SKIPPED — {info['reason']}")
            continue
        ver = (info.get("version") or "").splitlines()[0] if info.get("version") else ""
        L.append(f"  {eng:9s}: {sum(r.loaded for r in rs)}/{len(rs)} rules load, "
                 f"{sum(bool(r.caught) for r in rs)} caught at least one technique, "
                 f"{sum(bool(r.hits_benign) for r in rs)} fired on benign traffic"
                 + (f"  ({ver})" if ver else "") + (f"  — {info['reason']}" if info.get("reason") else ""))

    L.append("")
    caught = [t for t in oc.techniques if oc.technique_status.get(t) == "caught"]
    L.append(f"  Coverage: {len(caught)} of {len(oc.techniques)} executed techniques caught")
    active = [r for r in oc.rules if r.loaded]
    if active and len(active) <= grid_max:
        cols = active
        L.append("")
        L.append("  Technique-by-rule matrix (malicious hits; '.' = none):")
        for i, r in enumerate(cols, 1):
            L.append(f"    [{i:>2}] {r.engine:8s} {_short_label(r, 70)}")
        head = f"    {'technique':11s} " + " ".join(f"{'[' + str(i) + ']':>5s}" for i in range(1, len(cols) + 1))
        L.append(head)
        for t in oc.techniques:
            cells = " ".join(f"{(str(r.hits_by_ttp.get(t)) if r.hits_by_ttp.get(t) else '.'):>5s}" for r in cols)
            mark = "" if oc.technique_status.get(t) == "caught" else \
                "  <- required, not caught" if oc.technique_status.get(t) == "gap-required" else "  <- not caught"
            L.append(f"    {t:11s} {cells}{mark}")
        L.append(f"    {'benign':11s} " + " ".join(
            f"{(str(r.hits_benign) if r.hits_benign else '.'):>5s}" for r in cols))
    else:
        L.append("")
        L.append("  By technique:")
        for t in oc.techniques:
            by = oc.caught_by(t)
            L.append(f"    {t:11s} " + (", ".join(f"{_short_label(r)} ({r.hits_by_ttp[t]})" for r in by)
                                        if by else "NOT CAUGHT"
                                        + (" (required)" if oc.technique_status.get(t) == "gap-required" else "")))

    if verbose and oc.rules:
        L.append("")
        L.append("  Rules:")
        for r in oc.rules:
            if not r.loaded:
                state = "NOLOAD"
            elif any(fr is r for _, _, fr in oc.failures):
                state = "FAIL"
            elif r.caught:
                state = "CATCH"
            elif r.fired:
                state = "NOISE"
            else:
                state = "MISS"
            L.append(f"    {state:6s} {r.engine:8s} {_short_label(r, 50):50s} {r.file}:{r.line}")
            bits = []
            if r.caught:
                bits.append("caught " + ", ".join(f"{t} ({r.hits_by_ttp[t]})" for t in r.caught))
            if r.hits_benign:
                bits.append(f"{r.hits_benign} benign")
            if r.technique:
                bits.append(f"tagged {r.technique}")
            if r.load_error and not r.loaded:
                bits.append(r.load_error)
            elif r.note:
                bits.append(r.note)
            if bits:
                L.append("           " + "; ".join(bits))

    groups = not_evaluated_groups(oc)
    fields = missing_field_counts(oc)
    if groups or fields:
        L.append("")
    if groups:
        n = sum(len(v) for v in groups.values())
        L.append(f"  {n} rule(s) need logs a Mirage run does not have: "
                 + ", ".join(f"{k} ({len(v)})" for k, v in list(groups.items())[:8])
                 + (", ..." if len(groups) > 8 else ""))
    if fields:
        L.append("  Fields your rules test that Mirage's logs lack (a rule that needs one cannot fire): "
                 + ", ".join(f"{k} ({n} rules)" for k, n in fields[:8]))
    if oc.failures or oc.warnings:
        L.append("")
        for kind, msg, _ in oc.failures:
            L.append(f"  FAIL  [{kind}] {msg}")
        for kind, msg, _ in oc.warnings:
            if kind == "not-evaluated" or (kind == "no-fire" and not verbose):
                continue
            L.append(f"  warn  [{kind}] {msg}")
    L.append("")
    L.append(f"Result: {oc.verdict}")
    return "\n".join(L)


def not_evaluated_groups(oc: Outcome) -> Dict[str, List[Rule]]:
    """Rules that could not run, grouped by why (most often: a log source Mirage does
    not produce, e.g. PowerShell script block logs or cloud audit logs)."""
    groups: Dict[str, List[Rule]] = {}
    for kind, _, r in oc.warnings:
        if kind == "not-evaluated" and r is not None:
            why = r.note.split(";")[0] or "no matching log"
            why = re.sub(r"^no log in a Mirage run for logsource ", "", why)
            groups.setdefault(why, []).append(r)
    return dict(sorted(groups.items(), key=lambda kv: -len(kv[1])))


def missing_field_counts(oc: Outcome) -> List[Tuple[str, int]]:
    counts: Dict[str, int] = {}
    for r in oc.rules:
        if r.loaded and not r.fired:
            for f in r.missing_fields:
                counts[f] = counts.get(f, 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def _md(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("<", "&lt;")


def format_markdown(oc: Outcome) -> str:
    caught = [t for t in oc.techniques if oc.technique_status.get(t) == "caught"]
    icon = "✅" if oc.exit_code == 0 else "❌"
    L = [f"## {icon} Mirage test: {len(caught)} of {len(oc.techniques)} techniques caught", "",
         f"**Result:** {_md(oc.verdict)}  ",
         "**Runs:** " + ", ".join(_md(r["name"]) for r in oc.runs), ""]
    L += ["| Technique | Executed by | Caught by |", "|---|---|---|"]
    for t in oc.techniques:
        runs = ", ".join(_md(r["name"]) for r in oc.runs if t in r["techniques"])
        by = oc.caught_by(t)
        cell = ", ".join(f"{_md(_short_label(r, 48))} ({r.hits_by_ttp[t]})" for r in by) if by else \
            ("**not caught (required)**" if oc.technique_status.get(t) == "gap-required" else "not caught")
        L.append(f"| {t} | {runs} | {cell} |")
    L += ["", "| Rule | Engine | Loads | Caught | Benign hits | File |", "|---|---|---|---|---|---|"]
    for r in oc.rules:
        L.append(f"| {_md(_short_label(r, 60))} | {r.engine} | {'yes' if r.loaded else 'no'} | "
                 f"{_md(', '.join(r.caught)) or '—'} | {r.hits_benign or ''} | {_md(r.file)}:{r.line} |")
    if oc.failures:
        L += ["", "**Failures**", ""] + [f"- {_md(m)}" for _, m, _ in oc.failures]
    warns = [m for k, m, _ in oc.warnings if k not in ("no-fire", "not-evaluated")]
    if warns:
        L += ["", "**Warnings**", ""] + [f"- {_md(m)}" for m in warns]
    groups = not_evaluated_groups(oc)
    if groups:
        L += ["", f"{sum(len(v) for v in groups.values())} rule(s) need logs a Mirage run does not have: "
              + ", ".join(f"{_md(k)} ({len(v)})" for k, v in groups.items())]
    fields = missing_field_counts(oc)
    if fields:
        L += ["", "Fields your rules test that Mirage's logs lack: "
              + ", ".join(f"`{_md(k)}` ({n})" for k, n in fields)]
    return "\n".join(L) + "\n"


def format_csv(oc: Outcome) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["engine", "rule", "title", "file", "line", "loads", "tagged"]
               + oc.techniques + ["other_malicious", "benign"])
    for r in oc.rules:
        other = sum(n for t, n in r.hits_by_ttp.items() if t not in oc.techniques)
        w.writerow([r.engine, r.rule_id, r.title, r.file, r.line, int(r.loaded), r.technique]
                   + [r.hits_by_ttp.get(t, 0) for t in oc.techniques] + [other, r.hits_benign])
    return buf.getvalue()


def to_json(oc: Outcome) -> dict:
    return {
        "result": oc.verdict, "exit_code": oc.exit_code,
        "runs": oc.runs, "techniques": oc.techniques, "engines": oc.engines,
        "coverage": {t: {"status": oc.technique_status.get(t, ""),
                         "caught_by": [{"engine": r.engine, "rule": r.rule_id, "hits": r.hits_by_ttp[t]}
                                       for r in oc.caught_by(t)]} for t in oc.techniques},
        "matrix": {f"{r.engine}:{r.rule_id}": {t: r.hits_by_ttp.get(t, 0) for t in oc.techniques}
                   for r in oc.rules},
        "rules": [r.to_dict() for r in oc.rules],
        "failures": [{"kind": k, "message": m, "rule": r.rule_id if r else None} for k, m, r in oc.failures],
        "warnings": [{"kind": k, "message": m, "rule": r.rule_id if r else None} for k, m, r in oc.warnings],
    }


def _xa(s) -> str:
    """Escape for an XML attribute, dropping characters XML 1.0 cannot carry."""
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(s))
    return _xml_escape(s, {'"': "&quot;"})


def format_junit(oc: Outcome) -> str:
    """Two suites: one test per rule (loads, meets its expectations, no failing noise),
    one test per executed technique (caught by at least one rule). An uncaught technique
    that is not required is reported as skipped, not failed."""
    fail_msgs: Dict[int, List[str]] = {}
    for kind, msg, r in oc.failures:
        if r is not None:
            fail_msgs.setdefault(id(r), []).append(msg)
    skipped_engines = {e for e, i in oc.engines.items() if i["status"] == V.SKIP}

    rule_cases = []
    nf = ns = 0
    for r in oc.rules:
        out = (f"loads: {'yes' if r.loaded else 'no'}\ncaught: {', '.join(r.caught) or 'nothing'}\n"
               f"benign hits: {r.hits_benign}\nfile: {r.file}:{r.line}")
        body = f"<system-out>{_xa(out)}</system-out>"
        if r.engine in skipped_engines:
            body = f'<skipped message="{_xa(oc.engines[r.engine]["reason"])}"/>'
            ns += 1
        elif id(r) in fail_msgs:
            m = fail_msgs[id(r)]
            body = f'<failure message="{_xa(m[0])}" type="mirage-test">{_xa(chr(10).join(m))}</failure>' + body
            nf += 1
        rule_cases.append(f'    <testcase classname="mirage.rules.{r.engine}" name="{_xa(r.label)}" '
                          f'file="{_xa(r.file)}" line="{r.line}">{body}</testcase>')

    tech_cases = []
    tf = ts = 0
    for t in oc.techniques:
        st = oc.technique_status.get(t, "")
        by = oc.caught_by(t)
        runs = ", ".join(r["name"] for r in oc.runs if t in r["techniques"])
        out = _xa(f"executed by: {runs}\ncaught by: " + (", ".join(f"{r.label} ({r.hits_by_ttp[t]})" for r in by) or "no rule"))
        if st == "gap-required" or (st == "gap" and any(k == "gap" and t in m for k, m, _ in oc.failures)):
            body = f'<failure message="{_xa(t)} was not caught by any rule" type="mirage-test-gap"/>'
            tf += 1
        elif st == "gap":
            body = f'<skipped message="{_xa(t)} was not caught by any rule (not required)"/>'
            ts += 1
        else:
            body = ""
        tech_cases.append(f'    <testcase classname="mirage.coverage" name="{_xa(t)} is caught">'
                          f'{body}<system-out>{out}</system-out></testcase>')
    other = [m for k, m, r in oc.failures if r is None and not (k == "gap" and any(m.startswith(t + " ") for t in oc.techniques))]
    for m in other:
        tech_cases.append(f'    <testcase classname="mirage.coverage" name="{_xa(m[:80])}">'
                          f'<failure message="{_xa(m)}" type="mirage-test"/></testcase>')
        tf += 1

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    total = len(rule_cases) + len(tech_cases)
    return "\n".join([
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuites name="mirage test" tests="{total}" failures="{nf + tf}" errors="0" skipped="{ns + ts}">',
        f'  <testsuite name="rules" tests="{len(rule_cases)}" failures="{nf}" errors="0" skipped="{ns}" timestamp="{stamp}">',
        *rule_cases,
        "  </testsuite>",
        f'  <testsuite name="coverage" tests="{len(tech_cases)}" failures="{tf}" errors="0" skipped="{ts}" timestamp="{stamp}">',
        *tech_cases,
        "  </testsuite>",
        "</testsuites>", ""])


SARIF_MAX_NO_FIRE = 50    # above this, rules that never fired become one summary result

SARIF_RULES = {
    "load": ("MIRAGE001", "rule-does-not-load", "The rule does not load in its engine."),
    "expectation": ("MIRAGE002", "expectation-not-met", "An expectation in the expectations file was not met."),
    "false-positive": ("MIRAGE003", "fires-on-benign-traffic", "The rule fired on benign traffic in a Mirage run."),
    "gap": ("MIRAGE004", "technique-not-detected", "A technique the runs executed was caught by no rule."),
    "no-fire": ("MIRAGE005", "rule-did-not-fire", "The rule did not fire on any of the chosen runs."),
    "tag-mismatch": ("MIRAGE006", "tag-does-not-match", "The rule caught other techniques than the one it is tagged with."),
}


def format_sarif(oc: Outcome, version: str) -> dict:
    """SARIF 2.1.0. Each result points at the rule's file and line, so GitHub code
    scanning annotates the rule itself. Results that belong to no rule (technique gaps)
    point at the expectations file, or at the first rule file."""
    anchor_file, anchor_line = (oc.rules[0].file, 1) if oc.rules else ("", 1)
    results = []

    def loc(file, line):
        if not file:
            return []
        return [{"physicalLocation": {"artifactLocation": {"uri": file.replace(os.sep, "/")},
                                      "region": {"startLine": max(1, int(line))}}}]

    def add(kind, msg, rule, level):
        rid = SARIF_RULES[kind][0]
        if rule is not None:
            locs = loc(rule.file, rule.line)
        else:
            locs = loc(anchor_file, anchor_line)
        res = {"ruleId": rid, "level": level, "message": {"text": msg}, "locations": locs}
        key = (rule.engine + ":" + rule.rule_id) if rule is not None else msg
        res["partialFingerprints"] = {"mirageTest/v1": f"{rid}:{key}"}
        results.append(res)

    for kind, msg, rule in oc.failures:
        add(kind, msg, rule, "error")
    no_fire = [w for w in oc.warnings if w[0] == "no-fire"]
    for kind, msg, rule in oc.warnings:
        if kind == "not-evaluated":      # one per rule for a whole log source would bury the rest
            continue
        if kind == "no-fire" and len(no_fire) > SARIF_MAX_NO_FIRE:
            continue
        add(kind, msg, rule, "note" if kind in ("no-fire", "tag-mismatch") else "warning")
    if len(no_fire) > SARIF_MAX_NO_FIRE:
        add("no-fire", f"{len(no_fire)} rules did not fire on any of the chosen runs "
                       "(listed one by one in the JSON report)", None, "note")
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "mirage test", "version": version, "informationUri": TOOL_URI,
                "rules": [{"id": i, "name": n, "shortDescription": {"text": d},
                           "helpUri": TOOL_URI + "/blob/main/docs/test-your-rules.md"}
                          for i, n, d in SARIF_RULES.values()]}},
            "results": results,
            "properties": {"techniques": oc.techniques, "gaps": oc.gaps,
                           "runs": [r["name"] for r in oc.runs]},
        }],
    }


# ════════════════════════════════════════════════════════════════════════════
# CLI
# ════════════════════════════════════════════════════════════════════════════

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="mirage test",
        description="Run your own Suricata and Sigma rules against Mirage's labelled attack runs "
                    "and report which techniques each rule catches.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  mirage test --rules detections/ --actor APT29 --actor FIN7
  mirage test --rules my.rules --rules sigma/ --actor all --must-catch T1558.003,T1003.001
  mirage test --rules detections/ runs/apt29.pcapng          # an existing run
  mirage test --rules detections/ --actor all --expect expect.yml \\
              --junit mirage-test.xml --sarif mirage-test.sarif --markdown summary.md

""" + EXPECT_HELP + """
Exit codes: 0 pass, 1 failure, 2 usage/files/generation, 3 required engine missing or nothing checked.
""")
    ap.add_argument("runs", nargs="*", metavar="RUN",
                    help="existing Mirage runs: a run's .pcapng (or any of its files), or a directory of runs")
    ap.add_argument("--rules", action="append", default=[], metavar="PATH", required=True,
                    help="rule file or directory (repeatable): .rules = Suricata, .yml/.yaml = Sigma")
    ap.add_argument("--actor", action="append", default=[], metavar="NAME",
                    help="generate a run for this actor (repeatable or comma-separated): "
                         f"{', '.join(BUILTIN_ACTORS)}, '{GENERIC}' (the default chain), "
                         "a playbook name from --playbooks-dir, or 'all'")
    ap.add_argument("--playbooks-dir", default="", metavar="DIR",
                    help="directory of YAML playbooks for --actor names")
    ap.add_argument("--seed", type=int, default=42, help="seed for generated runs (default 42)")
    ap.add_argument("--users", type=int, default=40, help="users per generated run (default 40)")
    ap.add_argument("--duration", type=int, default=1800, help="seconds per generated run (default 1800)")
    ap.add_argument("--runs-dir", default="", metavar="DIR",
                    help="keep generated runs here (default: a temporary directory, deleted afterwards)")
    ap.add_argument("--expect", default="", metavar="FILE", help="expectations file (YAML, see below)")
    ap.add_argument("--must-catch", default="", metavar="T...,T...",
                    help="techniques that must be caught (comma-separated)")
    ap.add_argument("--fail-on-false-positives", action="store_true",
                    help="fail when a rule fires on benign traffic (unless its expectation allows it)")
    ap.add_argument("--fail-on-gaps", action="store_true",
                    help="fail when any executed technique is caught by no rule")
    ap.add_argument("--engines", default=",".join(V.ENGINES), help="engines to use (default suricata,sigma)")
    ap.add_argument("--require", default="",
                    help="engines that must be available; a missing one is a failure (exit 3)")
    ap.add_argument("--suricata", default="", metavar="PATH", help="suricata binary (default: from PATH)")
    ap.add_argument("--suricata-config", default="", metavar="FILE",
                    help="your suricata.yaml (address groups, port groups, classification ...)")
    ap.add_argument("--home-net", default=V.DEFAULT_HOME_NET,
                    help=f"Suricata HOME_NET (default {V.DEFAULT_HOME_NET}, Mirage's network)")
    ap.add_argument("--json", default="", metavar="FILE", help="write the full result as JSON")
    ap.add_argument("--csv", default="", metavar="FILE", help="write the technique-by-rule matrix as CSV")
    ap.add_argument("--markdown", default="", metavar="FILE",
                    help="write a Markdown summary (append to $GITHUB_STEP_SUMMARY in CI)")
    ap.add_argument("--junit", default="", metavar="FILE", help="write JUnit XML")
    ap.add_argument("--sarif", default="", metavar="FILE", help="write SARIF 2.1.0")
    ap.add_argument("-q", "--quiet", action="store_true", help="summary and failures only")
    args = ap.parse_args(argv)

    def err(msg: str) -> int:
        print(f"[!] {msg}", file=sys.stderr)
        return 2

    engines = [e.strip() for e in args.engines.split(",") if e.strip()]
    required = [e.strip() for e in args.require.split(",") if e.strip()]
    bad = [e for e in engines + required if e not in V.ENGINES]
    if bad:
        return err(f"unknown engine(s): {', '.join(bad)} (known: {', '.join(V.ENGINES)})")
    engines = [e for e in V.ENGINES if e in engines or e in required]

    must_catch = [t.strip() for t in args.must_catch.split(",") if t.strip()]
    for t in must_catch:
        if not TECH_RE.match(t):
            return err(f"--must-catch: {t!r} is not an ATT&CK technique id like T1003.001")
    expect = Expectations()
    if args.expect:
        try:
            expect = load_expectations(args.expect)
        except (OSError, ValueError) as e:
            return err(f"--expect {args.expect}: {e}")

    suri_files, sigma_files, missing = collect_rule_files(args.rules)
    if missing:
        return err("rule path(s) not found: " + ", ".join(missing))
    if not suri_files and not sigma_files:
        return err("no .rules, .yml or .yaml files under: " + ", ".join(args.rules))
    if args.expect:     # the expectations file may sit next to the rules; it is not a rule
        ex = os.path.abspath(args.expect)
        sigma_files = [f for f in sigma_files if os.path.abspath(f) != ex]

    actors = expand_actors(args.actor)
    if not actors and not args.runs:
        actors = [GENERIC, *BUILTIN_ACTORS]
        print("[*] no runs or actors given: testing against the generic chain and every built-in actor")

    suricata_bin = args.suricata or shutil.which("suricata") or ""
    if args.suricata and not os.path.isfile(args.suricata):
        return err(f"--suricata {args.suricata}: not found")

    tmp = tempfile.mkdtemp(prefix="mirage-test-")
    try:
        runs: List[V.RunFiles] = []
        for p in args.runs:
            found = find_test_runs(p)
            if not found:
                return err(f"no Mirage run found at {p}")
            runs.extend(found)
        if actors:
            out_dir = args.runs_dir or os.path.join(tmp, "runs")
            try:
                runs.extend(generate_runs(actors, out_dir, args.seed, args.users, args.duration,
                                          args.playbooks_dir,
                                          log=(lambda *a: None) if args.quiet else print))
            except RuntimeError as e:
                return err(str(e))

        suri_rules: List[Rule] = []
        sigma_rules: List[Rule] = []
        suri_file = sigma_file = None
        bad_files: List[Tuple[str, str]] = []
        if suri_files and "suricata" in engines:
            suri_file = os.path.join(tmp, "your.rules")
            suri_rules, _ = prepare_suricata(suri_files, suri_file)
        if sigma_files and "sigma" in engines:
            sigma_file = os.path.join(tmp, "your.sigma.yml")
            try:
                sigma_rules, bad_files = prepare_sigma(sigma_files, sigma_file)
            except ImportError:
                return err("PyYAML is required")
            if not sigma_rules:
                sigma_file = None

        rules = suri_rules + sigma_rules
        if not rules and not bad_files:
            return err("no rules found in the rule files")
        run_info, engine_info = evaluate(runs, suri_rules, suri_file, sigma_rules, sigma_file,
                                         engines, suricata_bin, args.home_net, args.suricata_config)
        for e in required:
            if e not in engine_info:
                engine_info[e] = {"status": V.SKIP, "reason": "no rules for this engine", "version": ""}
        # broken Sigma files become rules that do not load, so every report shows them
        for f, why in bad_files:
            r = Rule("sigma", f, os.path.basename(f), f, 1, load_error=why)
            rules.append(r)
            engine_info.setdefault("sigma", {"status": "ran", "reason": "", "version": ""})

        oc = judge(rules, run_info, engine_info, expect, must_catch, required,
                   args.fail_on_false_positives, args.fail_on_gaps)
        print(format_text(oc, verbose=not args.quiet))

        from mirage import __version__
        writes = [(args.json, lambda: json.dumps(to_json(oc), indent=2)),
                  (args.csv, lambda: format_csv(oc)),
                  (args.markdown, lambda: format_markdown(oc)),
                  (args.junit, lambda: format_junit(oc)),
                  (args.sarif, lambda: json.dumps(format_sarif(oc, __version__), indent=2))]
        for path, make in writes:
            if path:
                mode = "a" if path == os.environ.get("GITHUB_STEP_SUMMARY") else "w"
                with open(path, mode, encoding="utf-8", newline="") as f:
                    f.write(make())
        return oc.exit_code
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
