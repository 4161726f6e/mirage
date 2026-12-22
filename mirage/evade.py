"""``mirage evade`` — score detection rules against disguised forms of each attack step.

For a run (the generic chain or a built-in actor), Mirage generates the plain attack and then
one disguised run per applicable evasion form (see mirage/evasion.py). It checks the rules —
the run's own Suricata and Sigma rules, or rules you pass with --rules — against the plain run
and every disguised run, and reports how robust each rule and each technique is:

* a rule's robustness is the share of the forms that disguise a technique it catches on which
  it still fires;
* a technique's robustness is the share of its forms that at least one rule still catches;
* a blind spot is a form after which no rule catches the technique at all.

It reuses ``mirage test``'s rule loading and ``mirage validate``'s matchers, so a rule is judged
exactly as those commands judge it. Output: text, and --json / --csv / --markdown / --junit.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from mirage import evasion as EV
from mirage import ruletest as RT
from mirage import validate as V


@dataclass
class RunEval:
    """What one run (plain or one form) showed: techniques each rule caught, and the run's
    own executed techniques."""
    name: str
    form: str                      # "" for the plain baseline run
    caught: Dict[str, Set[str]]    # rule key -> techniques it caught (malicious hits)
    techniques: List[str]          # techniques the run executed
    touched: Set[str] = field(default_factory=set)   # techniques this form changed


def _rule_key(r: RT.Rule) -> str:
    return f"{r.engine}:{r.rule_id}"


def _rule_label(r: RT.Rule) -> str:
    return f"[{r.engine}] {r.label}"


def generate_run(actor: str, form: str, out_dir: str, seed: int, users: int, duration: int,
                 playbooks_dir: str, log) -> V.RunFiles:
    os.makedirs(out_dir, exist_ok=True)
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ)
    env["PYTHONPATH"] = pkg_parent + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    name = (form or "baseline")
    cmd = [sys.executable, "-m", "mirage", "--mode", "both", "--seed", str(seed),
           "--users", str(users), "--duration", str(duration), "--no-report",
           "--output-dir", out_dir, "--output", name + ".pcapng"]
    if actor != RT.GENERIC:
        cmd += ["--threat-actor", actor]
    if form:
        cmd += ["--evasion", form]
    if playbooks_dir:
        cmd += ["--playbooks-dir", playbooks_dir]
    log(f"[*] generating {actor} / {name} ...")
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    base = os.path.join(out_dir, name)
    if p.returncode != 0 or not os.path.isfile(base + ".pcapng"):
        raise RuntimeError(f"generating {actor}/{name} failed (exit {p.returncode}): "
                           + V._tail(p.stdout + p.stderr, 5))
    return V._collect(base)


def _touched_techniques(run: V.RunFiles, form: str) -> Set[str]:
    """Techniques whose events carry this form, read from the run's manifest."""
    manifest = run.manifest or (run.base + ".json")
    out: Set[str] = set()
    try:
        with open(manifest, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return out
    for ev in data.get("attack_summary", {}).get("events", []):
        if form in (ev.get("evasion") or []) and ev.get("ttp"):
            out.add(ev["ttp"])
    return out


def eval_run(run: V.RunFiles, suri_files: List[str], sigma_files: List[str], engines: Sequence[str],
             suricata_bin: str, home_net: str, suricata_config: str, tmp: str,
             form: str) -> Tuple[RunEval, Dict[str, dict]]:
    """Check the rules against one run and record, per rule, the techniques it caught there.
    Fresh Rule objects each call, so hits never carry over between runs."""
    suri_rules: List[RT.Rule] = []
    sigma_rules: List[RT.Rule] = []
    suri_file = sigma_file = None
    if suri_files and "suricata" in engines:
        suri_file = os.path.join(tmp, "rules.rules")
        suri_rules, _ = RT.prepare_suricata(suri_files, suri_file)
    if sigma_files and "sigma" in engines:
        sigma_file = os.path.join(tmp, "rules.sigma.yml")
        sigma_rules, _ = RT.prepare_sigma(sigma_files, sigma_file)
    _, engine_info = RT.evaluate([run], suri_rules, suri_file, sigma_rules, sigma_file,
                                 engines, suricata_bin, home_net, suricata_config)
    labels = V.read_pcapng_labels(run.pcap) if run.pcap else {}
    caught = {_rule_key(r): set(r.caught) for r in suri_rules + sigma_rules}
    re = RunEval(name=os.path.basename(run.base), form=form, caught=caught,
                 techniques=V.run_techniques(run, labels),
                 touched=_touched_techniques(run, form) if form else set())
    return re, engine_info


# ════════════════════════════════════════════════════════════════════════════
# Scoring
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class RuleScore:
    key: str
    label: str
    engine: str
    technique: str
    baseline_techniques: List[str]
    tested: int = 0                # forms that disguise a technique this rule catches
    survived: int = 0              # of those, forms where it still catches it
    defeated_by: List[str] = field(default_factory=list)

    @property
    def robustness(self) -> Optional[float]:
        return None if not self.tested else self.survived / self.tested


@dataclass
class TechScore:
    technique: str
    forms: List[str] = field(default_factory=list)       # forms that disguise it
    still_caught: List[str] = field(default_factory=list)
    blind: List[str] = field(default_factory=list)       # forms after which no rule catches it

    @property
    def robustness(self) -> Optional[float]:
        return None if not self.forms else len(self.still_caught) / len(self.forms)


@dataclass
class Outcome:
    actor: str
    rules_source: str
    engines: Dict[str, dict]
    rules: List[RuleScore]
    techniques: List[TechScore]
    form_titles: Dict[str, str]
    exit_code: int = 0
    verdict: str = ""


def score(actor: str, rules_source: str, baseline: RunEval, form_runs: List[RunEval],
          rule_meta: Dict[str, Tuple[str, str, str]], engines: Dict[str, dict],
          fail_under: Optional[float], fail_on_blind: bool) -> Outcome:
    # Per rule: which baseline techniques it catches
    base_caught = baseline.caught
    rule_scores: Dict[str, RuleScore] = {}
    for key, (label, engine, tech) in rule_meta.items():
        rule_scores[key] = RuleScore(key, label, engine, tech,
                                     sorted(base_caught.get(key, set())))

    tech_runs: Dict[str, List[RunEval]] = {}
    for fr in form_runs:
        for t in fr.touched:
            tech_runs.setdefault(t, []).append(fr)

    # Rule robustness
    for key, rs in rule_scores.items():
        bt = set(rs.baseline_techniques)
        for fr in form_runs:
            overlap = fr.touched & bt
            if not overlap:
                continue
            rs.tested += 1
            still = fr.caught.get(key, set())
            if overlap & still:
                rs.survived += 1
            else:
                rs.defeated_by.append(fr.form)

    # Technique robustness
    tech_scores: List[TechScore] = []
    for t in baseline.techniques:
        frs = tech_runs.get(t, [])
        ts = TechScore(t, [fr.form for fr in frs])
        for fr in frs:
            if any(t in fr.caught.get(k, set()) for k in base_caught):
                ts.still_caught.append(fr.form)
            else:
                ts.blind.append(fr.form)
        if ts.forms:
            tech_scores.append(ts)

    oc = Outcome(actor, rules_source, engines, list(rule_scores.values()), tech_scores,
                 {f.id: f.title for f in EV.FORMS})

    # Verdict
    blind = [ts for ts in tech_scores if ts.blind]
    tested_rules = [r for r in oc.rules if r.tested]
    overall = (sum(r.survived for r in tested_rules) / sum(r.tested for r in tested_rules)
               if tested_rules else None)
    msgs = []
    if overall is not None:
        msgs.append(f"overall rule robustness {overall:.0%}")
    if blind:
        msgs.append(f"{len(blind)} technique(s) with a blind spot")
    oc.verdict = "; ".join(msgs) or "no forms applied"
    if fail_on_blind and blind:
        oc.exit_code = 1
    if fail_under is not None and overall is not None and overall < fail_under:
        oc.exit_code = 1
    return oc


# ════════════════════════════════════════════════════════════════════════════
# Reporting
# ════════════════════════════════════════════════════════════════════════════

def _bar(x: Optional[float], n: int = 10) -> str:
    if x is None:
        return "n/a"
    filled = round(x * n)
    return "#" * filled + "." * (n - filled) + f" {x:.0%}"


def format_text(oc: Outcome, verbose: bool = True) -> str:
    L: List[str] = []
    L.append(f"Mirage evade: {oc.actor}")
    L.append(f"  rules: {oc.rules_source}")
    eng = ", ".join(f"{k} {v.get('version') or v.get('status','')}".strip()
                    for k, v in oc.engines.items()) or "none"
    L.append(f"  engines: {eng}")
    L.append("")

    if not oc.techniques:
        L.append("  No evasion forms applied to this run's techniques.")
        return "\n".join(L)

    L.append("  By technique (how many disguised forms a rule still catches):")
    L.append(f"    {'technique':12s} {'robustness':16s} forms  blind spots")
    for ts in oc.techniques:
        blind = ", ".join(ts.blind) if ts.blind else "-"
        L.append(f"    {ts.technique:12s} {_bar(ts.robustness):16s} "
                 f"{len(ts.still_caught)}/{len(ts.forms)}   {blind}")
    L.append("")

    tested = [r for r in oc.rules if r.tested]
    if tested:
        L.append("  By rule (forms that disguise a technique the rule catches):")
        for r in sorted(tested, key=lambda r: (r.robustness if r.robustness is not None else 1)):
            L.append(f"    {_bar(r.robustness):16s} {r.label}")
            if verbose and r.defeated_by:
                L.append(f"    {'':16s}   defeated by: {', '.join(r.defeated_by)}")
        untested = [r for r in oc.rules if not r.tested]
        if untested and verbose:
            L.append("")
            L.append(f"  {len(untested)} rule(s) not tested (no form disguises what they catch).")
    L.append("")
    L.append(f"  {oc.verdict}")
    return "\n".join(L)


def to_json(oc: Outcome) -> dict:
    return {
        "actor": oc.actor,
        "rules_source": oc.rules_source,
        "engines": oc.engines,
        "verdict": oc.verdict,
        "techniques": [
            {"technique": t.technique, "robustness": t.robustness,
             "forms": t.forms, "still_caught": t.still_caught, "blind_spots": t.blind}
            for t in oc.techniques
        ],
        "rules": [
            {"rule": r.label, "engine": r.engine, "key": r.key,
             "baseline_techniques": r.baseline_techniques,
             "robustness": r.robustness, "tested": r.tested, "survived": r.survived,
             "defeated_by": r.defeated_by}
            for r in oc.rules
        ],
        "forms": oc.form_titles,
    }


def format_csv(oc: Outcome) -> str:
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["kind", "name", "robustness", "tested_or_forms", "survived_or_caught", "defeated_or_blind"])
    for t in oc.techniques:
        w.writerow(["technique", t.technique,
                    "" if t.robustness is None else f"{t.robustness:.3f}",
                    len(t.forms), len(t.still_caught), ";".join(t.blind)])
    for r in oc.rules:
        w.writerow(["rule", r.label,
                    "" if r.robustness is None else f"{r.robustness:.3f}",
                    r.tested, r.survived, ";".join(r.defeated_by)])
    return buf.getvalue()


def format_markdown(oc: Outcome) -> str:
    L = [f"### Mirage evade — {oc.actor}", "", f"Rules: {oc.rules_source}. {oc.verdict}.", ""]
    if oc.techniques:
        L.append("| Technique | Robustness | Forms caught | Blind spots |")
        L.append("|---|---|---|---|")
        for t in oc.techniques:
            rob = "n/a" if t.robustness is None else f"{t.robustness:.0%}"
            L.append(f"| {t.technique} | {rob} | {len(t.still_caught)}/{len(t.forms)} "
                     f"| {', '.join(t.blind) or '-'} |")
        L.append("")
    tested = [r for r in oc.rules if r.tested]
    if tested:
        L.append("| Rule | Robustness | Defeated by |")
        L.append("|---|---|---|")
        for r in sorted(tested, key=lambda r: (r.robustness if r.robustness is not None else 1)):
            L.append(f"| {_md(r.label)} | {r.robustness:.0%} | {', '.join(r.defeated_by) or '-'} |")
    return "\n".join(L) + "\n"


def _md(s: str) -> str:
    return s.replace("|", "\\|")


def format_junit(oc: Outcome) -> str:
    from xml.sax.saxutils import escape as esc
    cases = []
    for ts in oc.techniques:
        name = f"{ts.technique} robustness"
        if ts.blind:
            body = (f'<failure message="blind spot">no rule catches {ts.technique} after: '
                    f'{esc(", ".join(ts.blind))}</failure>')
        else:
            body = ""
        cases.append(f'<testcase classname="{esc(oc.actor)}.technique" '
                     f'name="{esc(name)}">{body}</testcase>')
    fails = sum(1 for ts in oc.techniques if ts.blind)
    out = ['<?xml version="1.0" encoding="UTF-8"?>']
    out.append(f'<testsuites tests="{len(cases)}" failures="{fails}">')
    out.append(f'<testsuite name="mirage-evade {esc(oc.actor)}" tests="{len(cases)}" '
               f'failures="{fails}">')
    out += cases
    out.append("</testsuite></testsuites>")
    return "\n".join(out)


# ════════════════════════════════════════════════════════════════════════════
# CLI
# ════════════════════════════════════════════════════════════════════════════

def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="mirage evade",
        description="Score Suricata and Sigma rules against disguised forms of each attack step.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  mirage evade                                  # the generic chain, its own rules, every form
  mirage evade --actor APT29 --actor FIN7
  mirage evade --rules detections/ --actor all --json evade.json --markdown summary.md
  mirage evade --forms c2-port-8443,kerberoast-aes --actor APT29
  mirage evade --actor FIN7 --fail-on-blind-spots

Exit codes: 0 pass, 1 a blind spot or below --fail-under, 2 usage/files/generation,
            3 a required engine is missing.
""")
    ap.add_argument("--actor", action="append", default=[], metavar="NAME",
                    help=f"run to disguise (repeatable or comma-separated): {', '.join(RT.BUILTIN_ACTORS)}, "
                         f"'{RT.GENERIC}', a playbook name, or 'all'. Default: the generic chain.")
    ap.add_argument("--rules", action="append", default=[], metavar="PATH",
                    help="rule file or directory to score (repeatable). Default: each run's own rules.")
    ap.add_argument("--forms", action="append", default=[], metavar="FORM",
                    help="only these evasion forms (repeatable or comma-separated, or 'all'). "
                         "Default: every form that applies to the run.")
    ap.add_argument("--playbooks-dir", default="", metavar="DIR")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--users", type=int, default=40)
    ap.add_argument("--duration", type=int, default=1800)
    ap.add_argument("--runs-dir", default="", metavar="DIR",
                    help="keep generated runs here (default: a temporary directory)")
    ap.add_argument("--engines", default=",".join(V.ENGINES))
    ap.add_argument("--require", default="", help="engines that must be available (exit 3 if missing)")
    ap.add_argument("--suricata", default="", metavar="PATH")
    ap.add_argument("--suricata-config", default="", metavar="FILE")
    ap.add_argument("--home-net", default=V.DEFAULT_HOME_NET)
    ap.add_argument("--fail-under", type=float, default=None, metavar="FRACTION",
                    help="fail if overall rule robustness is below this (0.0-1.0)")
    ap.add_argument("--fail-on-blind-spots", action="store_true",
                    help="fail if any technique is caught by no rule under some form")
    ap.add_argument("--json", default="", metavar="FILE")
    ap.add_argument("--csv", default="", metavar="FILE")
    ap.add_argument("--markdown", default="", metavar="FILE")
    ap.add_argument("--junit", default="", metavar="FILE")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args(argv)

    def err(msg: str) -> int:
        print(f"[!] {msg}", file=sys.stderr)
        return 2

    engines = [e.strip() for e in args.engines.split(",") if e.strip()]
    required = [e.strip() for e in args.require.split(",") if e.strip()]
    bad = [e for e in engines + required if e not in V.ENGINES]
    if bad:
        return err(f"unknown engine(s): {', '.join(bad)}")
    engines = [e for e in V.ENGINES if e in engines or e in required]

    try:
        only_forms = EV.resolve(args.forms) if args.forms else None
    except ValueError as e:
        return err(str(e))

    user_suri, user_sigma, missing = RT.collect_rule_files(args.rules) if args.rules else ([], [], [])
    if missing:
        return err("rule path(s) not found: " + ", ".join(missing))

    actors = RT.expand_actors(args.actor) if args.actor else [RT.GENERIC]
    suricata_bin = args.suricata or shutil.which("suricata") or ""
    log = (lambda *a: None) if args.quiet else print

    tmp = tempfile.mkdtemp(prefix="mirage-evade-")
    outcomes: List[Outcome] = []
    try:
        for actor in actors:
            run_dir = os.path.join(args.runs_dir or os.path.join(tmp, "runs"),
                                   actor.lower().replace(" ", "_"))
            try:
                base_run = generate_run(actor, "", run_dir, args.seed, args.users, args.duration,
                                        args.playbooks_dir, log)
            except RuntimeError as e:
                return err(str(e))

            # Rules to score: user-supplied, else this run's own.
            if args.rules:
                suri_files, sigma_files = user_suri, user_sigma
                rules_source = ", ".join(args.rules)
            else:
                suri_files = [base_run.suricata_rules] if base_run.suricata_rules else []
                sigma_files = [base_run.sigma_rules] if base_run.sigma_rules else []
                rules_source = "the run's own rules"
            if not suri_files and not sigma_files:
                return err(f"{actor}: no rules to score (run wrote none, and no --rules given)")

            # Which forms apply: those that change a behavior this run executed.
            behaviors = _run_behaviors(base_run)
            applicable = [f.id for f in EV.forms_for(behaviors)]
            if only_forms is not None:
                applicable = [f for f in applicable if f in only_forms]
            if not applicable:
                log(f"[*] {actor}: no evasion forms apply to this run's behaviors")

            eng_info: Dict[str, dict] = {}
            base_eval, ei = eval_run(base_run, suri_files, sigma_files, engines, suricata_bin,
                                     args.home_net, args.suricata_config, tmp, "")
            eng_info.update(ei)
            rule_meta = _rule_meta(suri_files, sigma_files, engines, tmp)

            form_evals: List[RunEval] = []
            for form in applicable:
                try:
                    fr = generate_run(actor, form, run_dir, args.seed, args.users, args.duration,
                                      args.playbooks_dir, log)
                except RuntimeError as e:
                    log(f"[!] skipping {form}: {e}")
                    continue
                fe, ei = eval_run(fr, suri_files, sigma_files, engines, suricata_bin,
                                  args.home_net, args.suricata_config, tmp, form)
                eng_info.update(ei)
                form_evals.append(fe)

            for e in required:
                if e not in eng_info or eng_info[e].get("status") == V.SKIP:
                    print(f"[!] required engine not available: {e}", file=sys.stderr)
                    return 3

            oc = score(actor, rules_source, base_eval, form_evals, rule_meta, eng_info,
                       args.fail_under, args.fail_on_blind_spots)
            outcomes.append(oc)
            print(format_text(oc, verbose=not args.quiet))
            print()

        # File outputs: one object for a single actor, a list for several.
        payload = (to_json(outcomes[0]) if len(outcomes) == 1
                   else [to_json(o) for o in outcomes])
        writers = [
            (args.json, lambda: json.dumps(payload, indent=2)),
            (args.csv, lambda: "\n".join(format_csv(o) for o in outcomes)),
            (args.markdown, lambda: "\n".join(format_markdown(o) for o in outcomes)),
            (args.junit, lambda: format_junit(outcomes[0]) if len(outcomes) == 1
             else _junit_many(outcomes)),
        ]
        for path, make in writers:
            if path:
                mode = "a" if path == os.environ.get("GITHUB_STEP_SUMMARY") else "w"
                with open(path, mode, encoding="utf-8", newline="") as f:
                    f.write(make())
        return max((o.exit_code for o in outcomes), default=0)
    finally:
        if not args.runs_dir:
            shutil.rmtree(tmp, ignore_errors=True)


def _junit_many(outcomes: List[Outcome]) -> str:
    inner = "\n".join(format_junit(o).split("\n", 1)[1] for o in outcomes)  # drop each xml decl
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + inner


def _run_behaviors(run: V.RunFiles) -> Set[str]:
    """Behaviors the run executed, from its manifest events."""
    out: Set[str] = set()
    try:
        with open(run.manifest or (run.base + ".json"), encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return out
    for ev in data.get("attack_summary", {}).get("events", []):
        for b in (ev.get("behaviors") or []):
            out.add(b)
    return out


def _rule_meta(suri_files: List[str], sigma_files: List[str], engines: Sequence[str],
               tmp: str) -> Dict[str, Tuple[str, str, str]]:
    """key -> (label, engine, technique), built once from the rule files."""
    meta: Dict[str, Tuple[str, str, str]] = {}
    if suri_files and "suricata" in engines:
        rules, _ = RT.prepare_suricata(suri_files, os.path.join(tmp, "meta.rules"))
        for r in rules:
            meta[_rule_key(r)] = (_rule_label(r), r.engine, r.technique)
    if sigma_files and "sigma" in engines:
        rules, _ = RT.prepare_sigma(sigma_files, os.path.join(tmp, "meta.sigma.yml"))
        for r in rules:
            meta[_rule_key(r)] = (_rule_label(r), r.engine, r.technique)
    return meta


if __name__ == "__main__":
    sys.exit(main())
