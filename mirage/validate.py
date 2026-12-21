"""
mirage validate — prove that the rules a Mirage run wrote load and fire on that run's own data.

For each run (the set of files Mirage writes next to a .pcapng) this checks:

  Suricata (.rules)
    load : every rule in the file is accepted by Suricata (``--engine-analysis``).
    fire : Suricata reads the run's own capture; every alert is matched, by packet number,
           to the label Mirage wrote into that packet's PCAPNG comment
           (``label=malicious|phase=...|ttp=T....``).

  Sigma (.sigma.yml)
    load : every rule parses in pySigma, with its condition and correlation references.
    fire : every rule is evaluated against the run's own logs for its logsource
           (Windows Security/System -> _events.json, Sysmon -> _sysmon.json,
           Zeek -> _<category>.log), using pySigma's parsed form of the rule.
           event_count correlation rules are evaluated over a sliding window.

A rule PASSES when it loads and matches at least one malicious packet or record that
Mirage labeled with the rule's own ATT&CK technique. Matches on benign traffic are
reported as false positives (and fail the run with --fail-on-false-positives).

An engine that is not installed is reported as SKIPPED, never as passed.
Use --require suricata,sigma to make a missing engine a failure (CI does this).

Exit codes:
  0  every checked rule passed
  1  at least one rule failed (did not load, did not fire, no log to run on)
  2  usage error or run files not found
  3  a required engine was missing, or nothing could be checked at all
"""
from __future__ import annotations

import argparse
import datetime
import glob
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

ENGINES = ("suricata", "sigma")
DEFAULT_HOME_NET = "[10.0.0.0/8]"   # Mirage's enterprise topology lives in 10.0.0.0/8

PASS, FAIL, SKIP = "pass", "fail", "skipped"


# ════════════════════════════════════════════════════════════════════════════
# Data model
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class RuleResult:
    engine: str                  # "suricata" | "sigma"
    rule_id: str                 # sid for Suricata, title for Sigma
    technique: str               # ATT&CK id, e.g. "T1558.003" ("" if unknown)
    variant: str                 # "specific" | "generic" | "threshold"
    loaded: bool = False
    load_error: str = ""
    fired: Optional[bool] = None # None = not evaluated
    hits_own: int = 0            # matches on malicious data of this rule's own technique
    hits_other_malicious: int = 0
    hits_benign: int = 0         # false positives
    note: str = ""               # why it could not fire, missing fields, ...
    status: str = FAIL
    # matches on malicious data, per ATT&CK technique of the data ("?" = labeled without one).
    # `mirage test` builds its technique-by-rule matrix from this.
    hits_by_ttp: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class EngineResult:
    engine: str
    status: str = SKIP           # pass | fail | skipped
    reason: str = ""             # why skipped / engine-level error
    version: str = ""
    rules: List[RuleResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k != "rules"}
        d["rules"] = [r.to_dict() for r in self.rules]
        return d


@dataclass
class RunFiles:
    base: str
    pcap: Optional[str] = None
    manifest: Optional[str] = None
    suricata_rules: Optional[str] = None
    sigma_rules: Optional[str] = None
    windows_events: Optional[str] = None
    sysmon_events: Optional[str] = None
    zeek: Dict[str, str] = field(default_factory=dict)


@dataclass
class RunResult:
    run: RunFiles
    techniques: List[str]
    engines: Dict[str, EngineResult]

    def failed_rules(self) -> List[RuleResult]:
        return [r for e in self.engines.values() if e.status != SKIP for r in e.rules if r.status == FAIL]


# ════════════════════════════════════════════════════════════════════════════
# Finding a run's files
# ════════════════════════════════════════════════════════════════════════════

def find_runs(path: str) -> List[RunFiles]:
    """Resolve a path (run base, .pcapng, any run file, or a directory) to run file sets."""
    path = os.path.abspath(path)
    if os.path.isdir(path):
        bases = sorted({_strip_ext(p) for p in glob.glob(os.path.join(path, "*.pcapng"))
                        + glob.glob(os.path.join(path, "*.pcap"))
                        + glob.glob(os.path.join(path, "*.rules"))
                        + glob.glob(os.path.join(path, "*.sigma.yml"))})
        return [r for r in (_collect(b) for b in bases) if _has_rules(r)]
    run = _collect(_run_base(path))
    return [run] if (_has_rules(run) or run.pcap) else []


_SUFFIXES = (".sigma.yml", "_events.json", "_sysmon.json", "_rules.md", "_report.pdf",
             ".pcapng", ".pcap", ".rules", ".json")


def _strip_ext(p: str) -> str:
    for s in _SUFFIXES:
        if p.endswith(s):
            return p[: -len(s)]
    return p


def _run_base(p: str) -> str:
    m = re.match(r"(.*)_(conn|dns|http|ssl|notice|[a-z0-9_]+)\.log$", p)
    if m and not os.path.exists(p.replace(".log", "")):
        return m.group(1)
    return _strip_ext(p)


def _collect(base: str) -> RunFiles:
    def ex(p):
        return p if os.path.isfile(p) else None
    r = RunFiles(base=base)
    r.pcap = ex(base + ".pcapng") or ex(base + ".pcap")
    r.manifest = ex(base + ".json")
    r.suricata_rules = ex(base + ".rules")
    r.sigma_rules = ex(base + ".sigma.yml")
    r.windows_events = ex(base + "_events.json")
    r.sysmon_events = ex(base + "_sysmon.json")
    for p in glob.glob(glob.escape(base) + "_*.log"):
        r.zeek[p[len(base) + 1:-4]] = p
    return r


def _has_rules(r: RunFiles) -> bool:
    return bool(r.suricata_rules or r.sigma_rules)


def run_techniques(run: RunFiles, labels: Optional[Dict[int, dict]] = None) -> List[str]:
    """ATT&CK techniques the run actually executed (from the manifest, else PCAP labels)."""
    seen: List[str] = []
    if run.manifest:
        try:
            with open(run.manifest, encoding="utf-8") as f:
                m = json.load(f)
            for ev in (m.get("attack_summary") or {}).get("events", []):
                t = ev.get("ttp", "")
                if t and t not in seen:
                    seen.append(t)
        except (OSError, ValueError):
            pass
    if not seen and labels:
        for lab in labels.values():
            t = lab.get("ttp", "")
            if lab.get("label") == "malicious" and t and t not in seen:
                seen.append(t)
    return seen


# ════════════════════════════════════════════════════════════════════════════
# PCAPNG frame comments (Mirage's ground-truth labels)
# ════════════════════════════════════════════════════════════════════════════

def read_pcapng_labels(path: str) -> Dict[int, dict]:
    """Return {packet_number (1-based): {"label":..., "phase":..., "ttp":...}} for labeled packets.

    Reads Enhanced/Simple/obsolete Packet Blocks; labels come from opt_comment (code 1).
    Classic .pcap files carry no comments, so the result is empty for them.
    """
    labels: Dict[int, dict] = {}
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 12 or data[:4] != b"\x0a\x0d\x0d\x0a":
        return labels
    pos, n, endian = 0, 0, "<"
    while pos + 12 <= len(data):
        btype = struct.unpack_from(endian + "I", data, pos)[0]
        if btype == 0x0A0D0D0A:
            endian = "<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        blen = struct.unpack_from(endian + "I", data, pos + 4)[0]
        if blen < 12 or pos + blen > len(data):
            break
        if btype in (6, 2):        # EPB, obsolete PB
            n += 1
            cap_len = struct.unpack_from(endian + "I", data, pos + 20)[0]
            opt = pos + 28 + cap_len + (-cap_len % 4)
            end = pos + blen - 4
            while opt + 4 <= end:
                code, olen = struct.unpack_from(endian + "HH", data, opt)
                if code == 0:
                    break
                if code == 1:
                    text = data[opt + 4: opt + 4 + olen].decode("utf-8", "replace")
                    lab = dict(kv.split("=", 1) for kv in text.split("|") if "=" in kv)
                    if lab:
                        labels[n] = lab
                opt += 4 + olen + (-olen % 4)
        elif btype == 3:           # SPB
            n += 1
        pos += blen
    return labels


def read_pcapng_flow_labels(path: str) -> Dict[tuple, dict]:
    """Labels of malicious packets keyed by their conversation (proto, endpoint, endpoint).

    Suricata raises some alerts with no packet number (on stream reassembly or at flow
    end); those are matched to the run's labels by conversation instead."""
    out: Dict[tuple, dict] = {}
    labels = read_pcapng_labels(path)
    if not labels:
        return out
    with open(path, "rb") as f:
        data = f.read()
    pos, n, endian = 0, 0, "<"
    while pos + 12 <= len(data):
        btype = struct.unpack_from(endian + "I", data, pos)[0]
        if btype == 0x0A0D0D0A:
            endian = "<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        blen = struct.unpack_from(endian + "I", data, pos + 4)[0]
        if blen < 12 or pos + blen > len(data):
            break
        if btype in (6, 2, 3):
            n += 1
            lab = labels.get(n)
            if lab and lab.get("label") == "malicious" and btype != 3:
                cap_len = struct.unpack_from(endian + "I", data, pos + 20)[0]
                key = _flow_key(data[pos + 28:pos + 28 + cap_len])
                if key and key not in out:
                    out[key] = lab
        pos += blen
    return out


def _flow_key(frame: bytes) -> Optional[tuple]:
    """(proto, (ip, port), (ip, port)) of an Ethernet/IPv4 TCP or UDP frame, endpoints sorted."""
    off, etype = 14, frame[12:14] if len(frame) >= 14 else b""
    while etype in (b"\x81\x00", b"\x88\xa8") and len(frame) >= off + 4:
        etype, off = frame[off + 2:off + 4], off + 4
    if etype != b"\x08\x00" or len(frame) < off + 20:
        return None
    ihl = (frame[off] & 0x0F) * 4
    proto = frame[off + 9]
    if proto not in (6, 17) or len(frame) < off + ihl + 4:
        return None
    src = ".".join(str(b) for b in frame[off + 12:off + 16])
    dst = ".".join(str(b) for b in frame[off + 16:off + 20])
    sp, dp = struct.unpack_from(">HH", frame, off + ihl)
    a, b = (src, sp), (dst, dp)
    return ("tcp" if proto == 6 else "udp",) + ((a, b) if a <= b else (b, a))


def _eve_flow_key(e: dict) -> Optional[tuple]:
    proto = str(e.get("proto", "")).lower()
    if proto not in ("tcp", "udp"):
        return None
    try:
        a = (e["src_ip"], int(e.get("src_port") or 0))
        b = (e["dest_ip"], int(e.get("dest_port") or 0))
    except (KeyError, ValueError):
        return None
    return (proto,) + ((a, b) if a <= b else (b, a))


# ════════════════════════════════════════════════════════════════════════════
# Suricata
# ════════════════════════════════════════════════════════════════════════════

@dataclass
class _SuriRule:
    sid: str
    technique: str
    variant: str
    first_line: int
    last_line: int


_RULE_START = re.compile(r"^\s*(alert|drop|pass|reject|rejectsrc|rejectdst|rejectboth)\s")


def parse_suricata_file(path: str) -> List[_SuriRule]:
    """Find each rule in a .rules file the way a reader would: a rule starts at an action
    keyword and ends at the line that closes its options with ')'. Mirage writes rules
    across several lines, which Suricata itself does not accept, so the line span is kept
    to map Suricata's per-line errors back to a rule."""
    rules: List[_SuriRule] = []
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    i = 0
    while i < len(lines):
        if _RULE_START.match(lines[i]):
            start, text = i, lines[i]
            while not text.rstrip().endswith(")") and i + 1 < len(lines) \
                    and not _RULE_START.match(lines[i + 1]):
                i += 1
                text += " " + lines[i].strip()
            sid = re.search(r"\bsid\s*:\s*(\d+)", text)
            tech = (re.search(r"\btechnique\s+(T\d{4}(?:\.\d{3})?)", text)
                    or re.search(r"\bmitre_technique_id\s+(T\d{4}(?:\.\d{3})?)", text))
            msg = re.search(r'msg\s*:\s*"([^"]*)"', text)
            m = (msg.group(1) if msg else "").upper()
            variant = "specific" if "SPECIFIC" in m else "generic" if "GENERIC" in m else ""
            rules.append(_SuriRule(sid=sid.group(1) if sid else f"line{start + 1}",
                                   technique=tech.group(1) if tech else "",
                                   variant=variant, first_line=start + 1, last_line=i + 1))
        i += 1
    return rules


def _suricata_cmd(binary: str, rules: str, logdir: str, home_net: str, config: str) -> List[str]:
    cmd = [binary, "-S", rules, "-l", logdir, "-k", "none",
           "--set", f"vars.address-groups.HOME_NET={home_net}",
           "--set", "vars.address-groups.EXTERNAL_NET=!$HOME_NET"]
    if config:
        cmd += ["-c", config]
    return cmd


def join_multiline_rules(src: str, dst: str) -> int:
    """Write a copy of a .rules file with each multi-line rule joined onto one line.
    Returns how many rules were joined. Used by --join-multiline to look past the
    line-split problem at whatever else would stop a rule from loading or firing."""
    with open(src, encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    rules = parse_suricata_file(src)
    starts = {r.first_line: r for r in rules}
    out, i, joined = [], 1, 0
    while i <= len(lines):
        r = starts.get(i)
        if r and r.last_line > r.first_line:
            out.append(" ".join(x.strip() for x in lines[i - 1:r.last_line]))
            joined += 1
            i = r.last_line + 1
        else:
            out.append(lines[i - 1])
            i += 1
    with open(dst, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    return joined


def check_suricata(run: RunFiles, labels: Dict[int, dict], binary: str, home_net: str,
                   config: str = "", timeout: int = 600, join_multiline: bool = False) -> EngineResult:
    res = EngineResult("suricata")
    if not run.suricata_rules:
        res.reason = "run has no .rules file"
        return res
    if not binary:
        res.reason = "suricata not installed (install Suricata 6 or later, or pass --suricata PATH)"
        return res
    try:
        res.version = subprocess.run([binary, "-V"], capture_output=True, text=True,
                                     timeout=60).stdout.strip()
    except (OSError, subprocess.SubprocessError) as e:
        res.reason = f"cannot run suricata: {e}"
        return res

    with tempfile.TemporaryDirectory(prefix="mirage-validate-") as tmp:
        rules_file = run.suricata_rules
        if join_multiline:
            rules_file = os.path.join(tmp, os.path.basename(run.suricata_rules))
            n = join_multiline_rules(run.suricata_rules, rules_file)
            res.reason = (f"checked a copy with {n} multi-line rules joined onto one line "
                          "(--join-multiline); the file as written is not what was tested")
        rules = parse_suricata_file(rules_file)
        by_sid = {r.sid: RuleResult("suricata", r.sid, r.technique, r.variant) for r in rules}

        # ── load ──
        ana = os.path.join(tmp, "analysis")
        os.makedirs(ana)
        p = subprocess.run(_suricata_cmd(binary, rules_file, ana, home_net, config)
                           + ["--engine-analysis"], capture_output=True, text=True, timeout=timeout)
        out = p.stdout + p.stderr
        loaded = set()
        ra = os.path.join(ana, "rules_analysis.txt")
        if os.path.isfile(ra):
            with open(ra, encoding="utf-8", errors="replace") as f:
                loaded = set(re.findall(r"== Sid: (\d+) ==", f.read()))
        elif "no rules were loaded" not in out:
            res.status, res.reason = FAIL, "suricata engine analysis failed: " + _tail(out)
            return res
        errors = _suricata_errors(out, rules)
        for r in rules:
            rr = by_sid[r.sid]
            rr.loaded = r.sid in loaded
            if not rr.loaded:
                rr.load_error = errors.get(r.sid) or "not loaded by Suricata"
                if r.last_line > r.first_line:
                    rr.load_error += (f" (rule is split over lines {r.first_line}-{r.last_line}; "
                                      "Suricata reads one rule per line unless each line ends with '\\')")

        # ── fire ──
        if not run.pcap:
            for rr in by_sid.values():
                rr.note = "run has no capture to test against"
        elif loaded:
            fire = os.path.join(tmp, "fire")
            os.makedirs(fire)
            p = subprocess.run(_suricata_cmd(binary, rules_file, fire, home_net, config)
                               + ["-r", run.pcap], capture_output=True, text=True, timeout=timeout)
            eve = os.path.join(fire, "eve.json")
            if not os.path.isfile(eve):
                res.status = FAIL
                res.reason = "suricata wrote no eve.json (is eve-log enabled in its config?): " \
                             + _tail(p.stdout + p.stderr)
                return res
            flow_labels = None
            with open(eve, encoding="utf-8") as f:
                for line in f:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if e.get("event_type") != "alert":
                        continue
                    sid = str(e.get("alert", {}).get("signature_id", ""))
                    rr = by_sid.get(sid)
                    if rr is None:
                        continue
                    if e.get("pcap_cnt"):
                        lab = labels.get(int(e["pcap_cnt"]), {})
                    else:   # alert raised without a packet: match by conversation
                        if flow_labels is None:
                            flow_labels = read_pcapng_flow_labels(run.pcap)
                        lab = flow_labels.get(_eve_flow_key(e), {})
                    _count_hit(rr, lab.get("label", "benign"), lab.get("ttp", ""))

    for rr in by_sid.values():
        if rr.loaded and run.pcap:
            rr.fired = rr.hits_own + rr.hits_other_malicious + rr.hits_benign > 0
        _finish(rr)
    res.rules = list(by_sid.values())
    res.status = PASS if all(r.status == PASS for r in res.rules) and res.rules else FAIL
    if not res.rules:
        res.reason = "no rules found in the .rules file"
    return res


def _suricata_errors(output: str, rules: List[_SuriRule]) -> Dict[str, str]:
    """Map Suricata's 'error parsing signature ... at line N' messages to rule sids,
    keeping the first specific reason given for each rule."""
    errs: Dict[str, str] = {}
    pending: List[str] = []
    for line in output.splitlines():
        m = re.search(r"error parsing signature .* at line (\d+)", line)
        if m:
            n = int(m.group(1))
            for r in rules:
                if r.first_line <= n <= r.last_line and r.sid not in errs:
                    why = next((x for x in pending if x), "")
                    errs[r.sid] = (f"line {n}: {why}" if why else f"parse error at line {n}")
                    break
            pending = []
        elif re.match(r"^\s*(E:|\[ERRCODE|.*<Error>)", line):
            pending.append(re.sub(r"^\s*E:\s*[\w-]+:\s*", "", line).strip())
    return errs


def _tail(s: str, n: int = 3) -> str:
    return " | ".join(s.strip().splitlines()[-n:])


# ════════════════════════════════════════════════════════════════════════════
# Sigma
# ════════════════════════════════════════════════════════════════════════════

def _load_ndjson(path: Optional[str]) -> List[dict]:
    out: List[dict] = []
    if not path:
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            e = json.loads(line)
            rec = {k: v for k, v in e.items() if k != "EventData"}
            rec.update(e.get("EventData") or {})
            rec["_label"] = e.get("label", "benign")
            rec["_ttp"] = e.get("mitre_technique", "")
            rec["_ts"] = _parse_time(e.get("TimeCreated"))
            out.append(rec)
    return out


def _load_zeek(path: str) -> List[dict]:
    out: List[dict] = []
    fields: List[str] = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if not line or line.startswith("#"):
                continue
            vals = line.split("\t")
            rec = {k: (None if v in ("-", "(empty)") else v) for k, v in zip(fields, vals)}
            rec["_label"] = rec.get("label") or "benign"
            rec["_ttp"] = rec.get("mitre_ttp") or ""
            rec["_ts"] = _to_float(rec.get("ts"))
            out.append(rec)
    return out


def _parse_time(v) -> Optional[float]:
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    try:
        return datetime.datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _to_float(v) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


# Sigma's generic Windows log categories and the Sysmon event ids that carry them.
SYSMON_CATEGORIES: Dict[str, Tuple[int, ...]] = {
    "process_creation": (1,), "file_change": (2,), "network_connection": (3,),
    "sysmon_status": (4, 16), "process_termination": (5,), "driver_load": (6,),
    "image_load": (7,), "create_remote_thread": (8,), "raw_access_thread": (9,),
    "process_access": (10,), "file_event": (11,), "registry_add": (12,),
    "registry_delete": (12,), "registry_set": (13,), "registry_rename": (14,),
    "registry_event": (12, 13, 14), "create_stream_hash": (15,), "pipe_created": (17, 18),
    "wmi_event": (19, 20, 21), "dns_query": (22,), "file_delete": (23, 26),
    "clipboard_capture": (24,), "process_tampering": (25,), "file_block_executable": (27,),
    "file_block_shredding": (28,), "file_executable_detected": (29,),
}


class _Datasets:
    """The run's logs, loaded once, keyed by Sigma logsource."""

    def __init__(self, run: RunFiles):
        self.run = run
        self._cache: Dict[str, List[dict]] = {}

    def for_logsource(self, ls) -> Tuple[Optional[List[dict]], str]:
        product = (ls.product or "").lower()
        service = (ls.service or "").lower()
        category = (ls.category or "").lower()
        if product == "windows" and service in ("security", "system"):
            recs = self._get("win", lambda: _load_ndjson(self.run.windows_events))
            if not self.run.windows_events:
                return None, "run has no _events.json"
            chan = "Security" if service == "security" else "System"
            return [r for r in recs if str(r.get("Channel", "")) == chan], ""
        if product == "windows" and service == "sysmon":
            if not self.run.sysmon_events:
                return None, "run has no _sysmon.json"
            return self._get("sysmon", lambda: _load_ndjson(self.run.sysmon_events)), ""
        if product == "windows" and not service and category in SYSMON_CATEGORIES:
            # Generic Windows categories (as in the SigmaHQ rule set) are Sysmon events here.
            if not self.run.sysmon_events:
                return None, "run has no _sysmon.json"
            ids = SYSMON_CATEGORIES[category]
            recs = self._get("sysmon", lambda: _load_ndjson(self.run.sysmon_events))
            return [r for r in recs if _to_float(r.get("EventID")) in ids], ""
        if product == "zeek":
            name = category or service
            path = self.run.zeek.get(name)
            if not path:
                return None, f"run has no Zeek {name}.log"
            return self._get("zeek:" + name, lambda: _load_zeek(path)), ""
        return None, f"no log in a Mirage run for logsource {product}/{service or category}"

    def _get(self, key, loader):
        if key not in self._cache:
            self._cache[key] = loader()
        return self._cache[key]


def _sigma_string_regex(s) -> "re.Pattern":
    from sigma.types import SpecialChars
    parts = []
    for p in s.s:
        if isinstance(p, str):
            parts.append(re.escape(p))
        elif p == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif p == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            raise ValueError(f"unsupported placeholder in value {s}")
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL)


def _match_value(value, rec_val) -> bool:
    from sigma import types as st
    if isinstance(value, st.SigmaExpansion):      # e.g. the windash modifier: any variant
        return any(_match_value(v, rec_val) for v in value.values)
    if isinstance(value, st.SigmaNull):
        return rec_val is None
    if rec_val is None:
        return False
    if isinstance(value, st.SigmaString):
        return bool(_sigma_string_regex(value).fullmatch(str(rec_val)))
    if isinstance(value, st.SigmaNumber):
        a, b = _to_float(rec_val), float(value.number)
        return a == b if a is not None else str(rec_val) == str(value.number)
    if isinstance(value, st.SigmaBool):
        return str(rec_val).lower() == str(value.boolean).lower()
    if isinstance(value, st.SigmaRegularExpression):
        flags = 0
        for flag in value.flags:
            flags |= value.sigma_to_python_flags[flag]
        return bool(re.search(str(value.regexp), str(rec_val), flags))
    if isinstance(value, st.SigmaCompareExpression):
        a = _to_float(rec_val)
        if a is None:
            return False
        n, op = float(value.number.number), value.op
        ops = st.SigmaCompareExpression.CompareOperators
        return {ops.LT: a < n, ops.LTE: a <= n, ops.GT: a > n, ops.GTE: a >= n,
                ops.NEQ: a != n}[op]
    if isinstance(value, st.SigmaCIDRExpression):
        import ipaddress
        try:
            return ipaddress.ip_address(str(rec_val)) in ipaddress.ip_network(value.cidr, strict=False)
        except ValueError:
            return False
    raise ValueError(f"unsupported value type {type(value).__name__}")


def _eval(node, rec: dict, fields_used: set) -> bool:
    from sigma import conditions as sc
    if isinstance(node, sc.ConditionAND):
        return all(_eval(a, rec, fields_used) for a in node.args)
    if isinstance(node, sc.ConditionOR):
        return any(_eval(a, rec, fields_used) for a in node.args)
    if isinstance(node, sc.ConditionNOT):
        return not _eval(node.args[0], rec, fields_used)
    if isinstance(node, sc.ConditionFieldEqualsValueExpression):
        fields_used.add(node.field)
        return _match_value(node.value, rec.get(node.field))
    if isinstance(node, sc.ConditionValueExpression):     # keyword search: any field
        return any(_match_value(node.value, v) for k, v in rec.items()
                   if not k.startswith("_") and v is not None)
    raise ValueError(f"unsupported condition element {type(node).__name__}")


def _rule_technique(rule) -> str:
    for t in rule.tags or []:
        m = re.fullmatch(r"t(\d{4})(?:[._](\d{3}))?", str(t.name).lower()) \
            if str(t.namespace).lower() == "attack" else None
        if m:
            return "T" + m.group(1) + ("." + m.group(2) if m.group(2) else "")
    return ""


def _rule_variant(title: str) -> str:
    t = title.lower()
    return "specific" if "specific" in t else "threshold" if "threshold" in t else "generic"


def check_sigma(run: RunFiles) -> EngineResult:
    res = EngineResult("sigma")
    if not run.sigma_rules:
        res.reason = "run has no .sigma.yml file"
        return res
    try:
        import sigma  # noqa: F401
        from sigma.collection import SigmaCollection
        from sigma.correlations import SigmaCorrelationRule
    except ImportError:
        res.reason = "pySigma not installed (pip install pySigma, or pip install '.[validate]')"
        return res
    try:
        from importlib.metadata import version
        res.version = "pySigma " + version("pySigma")
    except Exception:   # pragma: no cover - metadata missing
        res.version = "pySigma"

    with open(run.sigma_rules, encoding="utf-8") as f:
        text = f.read()
    try:
        coll = SigmaCollection.from_yaml(text, collect_errors=True)
    except Exception as e:   # whole file unreadable (e.g. invalid YAML)
        res.status = FAIL
        res.reason = f"the Sigma file does not load: {e}"
        res.rules = [RuleResult("sigma", os.path.basename(run.sigma_rules), "", "",
                                load_error=str(e), status=FAIL)]
        return res
    try:
        coll.resolve_rule_references()
    except Exception as e:
        res.reason = f"correlation references do not resolve: {e}"

    data = _Datasets(run)
    results: Dict[int, RuleResult] = {}
    matches: Dict[int, List[dict]] = {}     # id(rule) -> matched records
    plain = [r for r in coll.rules if not isinstance(r, SigmaCorrelationRule)]
    corrs = [r for r in coll.rules if isinstance(r, SigmaCorrelationRule)]

    for rule in plain:
        rr = RuleResult("sigma", rule.title or str(rule.id), _rule_technique(rule),
                        _rule_variant(rule.title or ""))
        results[id(rule)] = rr
        if rule.errors:
            rr.load_error = "; ".join(str(e) for e in rule.errors)
            _finish(rr)
            continue
        try:
            trees = [c.parse() for c in rule.detection.parsed_condition]
        except Exception as e:
            rr.load_error = f"condition does not parse: {e}"
            _finish(rr)
            continue
        rr.loaded = True
        recs, why = data.for_logsource(rule.logsource)
        if recs is None:
            rr.note = why
            _finish(rr)
            continue
        used: set = set()
        hit: List[dict] = []
        try:
            for rec in recs:
                if any(_eval(t, rec, used) for t in trees):
                    hit.append(rec)
        except ValueError as e:
            rr.note = f"cannot evaluate: {e}"
            _finish(rr)
            continue
        matches[id(rule)] = hit
        for rec in hit:
            _count_hit(rr, rec["_label"], rec["_ttp"])
        rr.fired = bool(hit)
        missing = sorted(f for f in used if recs and not any(f in r for r in recs))
        if missing:
            rr.note = "fields not in the log: " + ", ".join(missing)
        _finish(rr)

    for corr in corrs:
        refs = [ref.rule for ref in corr.rules if getattr(ref, "rule", None) is not None]
        tech = next((_rule_technique(r) for r in refs if _rule_technique(r)), "")
        rr = RuleResult("sigma", corr.title or str(corr.id), tech, "threshold")
        results[id(corr)] = rr
        if corr.errors or len(refs) != len(corr.rules):
            rr.load_error = "; ".join(str(e) for e in corr.errors) or \
                "referenced rule not found in the file"
            _finish(rr)
            continue
        rr.loaded = True
        if str(corr.type.name).lower() != "event_count":
            rr.note = f"correlation type {corr.type.name.lower()} is not evaluated by validate"
            _finish(rr)
            continue
        base = [m for r in refs for m in matches.get(id(r), [])]
        if any(id(r) not in matches for r in refs):
            rr.note = "a referenced rule could not be evaluated"
            _finish(rr)
            continue
        windows = _event_count_windows(base, corr.group_by or [], corr.timespan.seconds,
                                       corr.condition)
        for win in windows:
            labs = [(e["_label"], e["_ttp"]) for e in win]
            mal = [t or "?" for lb, t in labs if lb == "malicious"]
            if any(lb == "malicious" and t == tech for lb, t in labs):
                rr.hits_own += 1
            elif mal:
                rr.hits_other_malicious += 1
            else:
                rr.hits_benign += 1
            if mal:   # a window counts once, for the technique most of its malicious events carry
                top = max(sorted(set(mal)), key=mal.count)
                rr.hits_by_ttp[top] = rr.hits_by_ttp.get(top, 0) + 1
        rr.fired = bool(windows)
        _finish(rr)

    res.rules = list(results.values())
    res.status = PASS if res.rules and all(r.status == PASS for r in res.rules) else FAIL
    if not res.rules:
        res.reason = "no rules found in the .sigma.yml file"
    return res


def _event_count_windows(events: List[dict], group_by: List[str], seconds: int, cond) -> List[List[dict]]:
    """Non-overlapping windows (per group) in which the event count meets the condition.

    For each group, events are sorted by time; a window starts at an event and holds every
    event within `seconds`. When it satisfies the condition it is reported and the next
    window starts after it, so one burst counts once."""
    op = str(cond.op.name).lower()
    n = cond.count
    test = {"gt": lambda c: c > n, "gte": lambda c: c >= n, "lt": lambda c: c < n,
            "lte": lambda c: c <= n, "eq": lambda c: c == n}.get(op, lambda c: False)
    groups: Dict[tuple, List[dict]] = {}
    for e in events:
        if e.get("_ts") is None:
            continue
        groups.setdefault(tuple(str(e.get(g)) for g in group_by), []).append(e)
    found: List[List[dict]] = []
    for evs in groups.values():
        evs.sort(key=lambda e: e["_ts"])
        i = 0
        while i < len(evs):
            j = i
            while j + 1 < len(evs) and evs[j + 1]["_ts"] - evs[i]["_ts"] <= seconds:
                j += 1
            if test(j - i + 1):
                found.append(evs[i:j + 1])
                i = j + 1
            else:
                i += 1
    return found


# ════════════════════════════════════════════════════════════════════════════
# Shared verdict logic
# ════════════════════════════════════════════════════════════════════════════

def _count_hit(rr: RuleResult, label: str, ttp: str) -> None:
    if label == "malicious":
        rr.hits_by_ttp[ttp or "?"] = rr.hits_by_ttp.get(ttp or "?", 0) + 1
        if rr.technique and ttp == rr.technique:
            rr.hits_own += 1
        else:
            rr.hits_other_malicious += 1
    else:
        rr.hits_benign += 1


def _finish(rr: RuleResult) -> None:
    rr.status = PASS if (rr.loaded and rr.hits_own > 0) else FAIL


# ════════════════════════════════════════════════════════════════════════════
# Running and reporting
# ════════════════════════════════════════════════════════════════════════════

def validate_run(run: RunFiles, engines=ENGINES, suricata_bin: Optional[str] = None,
                 home_net: str = DEFAULT_HOME_NET, suricata_config: str = "",
                 join_multiline: bool = False) -> RunResult:
    labels = read_pcapng_labels(run.pcap) if run.pcap else {}
    out: Dict[str, EngineResult] = {}
    if "suricata" in engines:
        out["suricata"] = check_suricata(run, labels, suricata_bin or "", home_net, suricata_config,
                                         join_multiline=join_multiline)
    if "sigma" in engines:
        out["sigma"] = check_sigma(run)
    return RunResult(run=run, techniques=run_techniques(run, labels), engines=out)


def _short(rr: RuleResult) -> str:
    if not rr.loaded:
        return "did not load: " + rr.load_error
    if rr.hits_own:
        s = f"fired on its technique ({rr.hits_own})"
    elif rr.fired:
        s = "fired, but not on its own technique"
    elif rr.fired is False:
        s = "did not fire"
    else:
        s = "not evaluated"
    extra = []
    if rr.hits_other_malicious:
        extra.append(f"{rr.hits_other_malicious} on other techniques")
    if rr.hits_benign:
        extra.append(f"{rr.hits_benign} on benign traffic")
    if extra:
        s += " [" + ", ".join(extra) + "]"
    if rr.note:
        s += " — " + rr.note
    return s


def format_report(rr: RunResult, verbose: bool = True) -> str:
    L: List[str] = []
    name = os.path.basename(rr.run.base)
    L.append(f"Mirage validate: {name}")
    L.append(f"  run files : {os.path.dirname(rr.run.base) or '.'}")
    for eng in rr.engines.values():
        if eng.status == SKIP:
            L.append(f"  {eng.engine:9s}: SKIPPED — {eng.reason}")
        else:
            ok_load = sum(r.loaded for r in eng.rules)
            ok = sum(r.status == PASS for r in eng.rules)
            L.append(f"  {eng.engine:9s}: {ok_load}/{len(eng.rules)} rules load, "
                     f"{ok}/{len(eng.rules)} fire on their own technique"
                     + (f"  ({eng.version.splitlines()[0]})" if eng.version else "")
                     + (f"  — {eng.reason}" if eng.reason else ""))

    # per technique
    techs = list(rr.techniques)
    for eng in rr.engines.values():
        for r in eng.rules:
            if r.technique and r.technique not in techs:
                techs.append(r.technique)
    if techs:
        L.append("")
        L.append("  By technique (in run = executed by this run's attack chain):")
        L.append(f"    {'technique':11s} {'in run':6s}  " + "  ".join(
            f"{e:>13s}" for e in rr.engines))
        for t in techs:
            cells = []
            for eng in rr.engines.values():
                if eng.status == SKIP:
                    cells.append(f"{'skipped':>13s}")
                    continue
                rs = [r for r in eng.rules if r.technique == t]
                cells.append(f"{(str(sum(r.status == PASS for r in rs)) + '/' + str(len(rs)) + ' pass') if rs else 'no rule':>13s}")
            L.append(f"    {t:11s} {'yes' if t in rr.techniques else 'no':6s}  " + "  ".join(cells))
        caught = [t for t in rr.techniques if any(
            r.status == PASS and r.technique == t
            for e in rr.engines.values() if e.status != SKIP for r in e.rules)]
        L.append(f"    Techniques caught by at least one rule: {len(caught)} of {len(rr.techniques)}")

    if verbose:
        for eng in rr.engines.values():
            if eng.status == SKIP or not eng.rules:
                continue
            L.append("")
            L.append(f"  {eng.engine} rules:")
            for r in eng.rules:
                tag = "PASS" if r.status == PASS else "FAIL"
                label = (f"sid {r.rule_id}" if eng.engine == "suricata" else r.rule_id)
                L.append(f"    {tag}  {r.technique or '?':10s} {r.variant or '-':9s} {label}")
                L.append(f"          {_short(r)}")
    return "\n".join(L)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="mirage validate",
        description="Check that the rules a Mirage run wrote load in their engines and fire "
                    "on that run's own capture and logs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  mirage --mode both --threat-actor APT29 --seed 42 --output-dir out --output apt29.pcapng
  mirage validate out/apt29.pcapng
  mirage validate out/ --require suricata,sigma --json validate.json   # CI

Exit codes: 0 all checked rules pass, 1 a rule failed, 2 usage/files,
            3 a required engine was missing or nothing was checked.
""")
    ap.add_argument("paths", nargs="+", metavar="RUN",
                    help="a run's .pcapng (or any of its files, or its base path), or a directory of runs")
    ap.add_argument("--engines", default=",".join(ENGINES),
                    help="engines to check, comma-separated (default: suricata,sigma)")
    ap.add_argument("--require", default="",
                    help="engines that must be available; a missing one fails the check (exit 3)")
    ap.add_argument("--suricata", default="", metavar="PATH", help="suricata binary (default: from PATH)")
    ap.add_argument("--suricata-config", default="", metavar="FILE",
                    help="suricata.yaml to use (default: Suricata's own default)")
    ap.add_argument("--home-net", default=DEFAULT_HOME_NET,
                    help=f"Suricata HOME_NET for the run (default {DEFAULT_HOME_NET}, Mirage's topology)")
    ap.add_argument("--join-multiline", action="store_true",
                    help="diagnostic: test Suricata rules with multi-line rules joined onto one line, "
                         "to see what else is wrong behind the line split (never use in CI)")
    ap.add_argument("--fail-on-false-positives", action="store_true",
                    help="also fail a rule that matched benign traffic")
    ap.add_argument("--json", default="", metavar="FILE", help="write the full result as JSON")
    ap.add_argument("-q", "--quiet", action="store_true", help="summary only, no per-rule lines")
    args = ap.parse_args(argv)

    engines = [e.strip() for e in args.engines.split(",") if e.strip()]
    required = [e.strip() for e in args.require.split(",") if e.strip()]
    bad = [e for e in engines + required if e not in ENGINES]
    if bad:
        print(f"[!] unknown engine(s): {', '.join(bad)} (known: {', '.join(ENGINES)})", file=sys.stderr)
        return 2
    engines = [e for e in ENGINES if e in engines or e in required]

    runs: List[RunFiles] = []
    for p in args.paths:
        found = find_runs(p)
        if not found:
            print(f"[!] no Mirage run with rules found at {p}", file=sys.stderr)
            return 2
        runs.extend(found)

    suricata_bin = args.suricata or shutil.which("suricata") or ""
    if args.suricata and not os.path.isfile(args.suricata):
        print(f"[!] --suricata {args.suricata}: not found", file=sys.stderr)
        return 2

    results = [validate_run(r, engines, suricata_bin, args.home_net, args.suricata_config,
                            args.join_multiline)
               for r in runs]
    if args.fail_on_false_positives:
        for res in results:
            for eng in res.engines.values():
                if eng.status == SKIP:
                    continue
                for r in eng.rules:
                    if r.hits_benign:
                        r.status = FAIL
                        r.note = (r.note + "; " if r.note else "") + "matched benign traffic"
                if any(r.status == FAIL for r in eng.rules):
                    eng.status = FAIL

    for i, res in enumerate(results):
        if i:
            print()
        print(format_report(res, verbose=not args.quiet))

    skipped = sorted({e for res in results for e, er in res.engines.items() if er.status == SKIP})
    checked = sorted({e for res in results for e, er in res.engines.items() if er.status != SKIP})
    missing_required = [e for e in required if e in skipped]
    n_fail = sum(len(res.failed_rules()) for res in results)
    engine_fail = any(er.status == FAIL and not er.rules for res in results for er in res.engines.values())
    n_rules = sum(len(er.rules) for res in results for er in res.engines.values() if er.status != SKIP)

    if missing_required:
        verdict, code = f"FAIL — required engine(s) not available: {', '.join(missing_required)}", 3
    elif not checked:
        verdict, code = "NOT CHECKED — no engine could run", 3
    elif n_fail or engine_fail:
        verdict, code = f"FAIL — {n_fail} of {n_rules} rules failed", 1
    else:
        verdict, code = f"PASS — {n_rules} rules checked", 0
    if skipped and code in (0, 1):
        verdict += f" (not checked: {', '.join(skipped)})"
    print()
    print(f"Result: {verdict}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump({"result": verdict, "exit_code": code,
                       "runs": [{"run": r.run.base, "techniques": r.techniques,
                                 "engines": {k: v.to_dict() for k, v in r.engines.items()}}
                                for r in results]}, f, indent=2)
    return code


if __name__ == "__main__":
    sys.exit(main())
