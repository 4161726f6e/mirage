#!/usr/bin/env python3
"""
Turn a Mirage run into NDJSON that Splunk, Elastic or any log tool can ingest.

    python3 examples/to_ndjson.py runs/apt29/apt29.pcapng [--out-dir ndjson/]

For the run named by any of its files (or its directory, if it holds one run) this
writes one NDJSON file per source, next to the run unless --out-dir is given:

    <run>_zeek_conn.ndjson, _zeek_dns.ndjson, _zeek_http.ndjson, _zeek_ssl.ndjson,
    _zeek_notice.ndjson   Zeek TSV logs, one JSON object per row. Field names stay as
                          Zeek writes them (id.orig_h, ...); "-" becomes absent and
                          counts and times become numbers. Each record starts with
                          "@timestamp" (ISO 8601, UTC) and "log_type": "zeek_conn" etc.
    <run>_windows.ndjson  Windows Security/System and Sysmon events with the EventData
                          fields moved to the top level, so Sigma field names
                          (SubjectUserName, TargetUserName, ...) work as they are.
                          Each record starts with "@timestamp" and "log_type": "windows".

The label, mitre_phase and mitre_ttp / mitre_technique columns are kept, so you can
filter on ground truth. Standard library only.
"""
import argparse
import glob
import json
import os
import sys
from datetime import datetime, timezone

ZEEK_LOGS = ("conn", "dns", "http", "ssl", "notice")
NUMERIC_TYPES = {"count", "int", "port", "double", "interval", "time"}


def run_prefix(path: str) -> str:
    """Return the run's path prefix (directory + run name) from any file or a directory."""
    if os.path.isdir(path):
        pcaps = sorted(glob.glob(os.path.join(path, "*.pcapng")))
        if len(pcaps) != 1:
            sys.exit(f"[!] {path}: expected one .pcapng run in the directory, found {len(pcaps)}; "
                     "name one of the run's files instead")
        path = pcaps[0]
    base = os.path.basename(path)
    for suffix in ("_conn.log", "_dns.log", "_http.log", "_ssl.log", "_notice.log",
                   "_events.json", "_sysmon.json", "_report.pdf", "_rules.md",
                   ".sigma.yml", ".rules", ".pcapng", ".json"):
        if base.endswith(suffix):
            return os.path.join(os.path.dirname(path), base[: -len(suffix)])
    return os.path.splitext(path)[0]


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z")


def zeek_tsv_records(path: str, log_type: str):
    fields, types = [], []
    sep = "\t"
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#separator"):
                sep = line.split(" ", 1)[1].encode().decode("unicode_escape")
            elif line.startswith("#fields"):
                fields = line.split(sep)[1:]
            elif line.startswith("#types"):
                types = line.split(sep)[1:]
            elif line.startswith("#") or not line:
                continue
            else:
                rec = {}
                for i, val in enumerate(line.split(sep)):
                    if i >= len(fields) or val in ("-", "(empty)"):
                        continue
                    t = types[i] if i < len(types) else "string"
                    if t in NUMERIC_TYPES:
                        try:
                            num = float(val)
                            val = int(num) if t in ("count", "int", "port") else num
                        except ValueError:
                            pass
                    elif t == "bool":
                        val = val == "T"
                    rec[fields[i]] = val
                head = {}
                if isinstance(rec.get("ts"), (int, float)):
                    head["@timestamp"] = _iso(rec["ts"])
                head["log_type"] = log_type
                yield {**head, **rec}


def windows_records(path: str):
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            ev = json.loads(line)
            data = ev.pop("EventData", None) or {}
            for k, v in data.items():
                ev.setdefault(k, v)      # never overwrite a top-level field
            head = {"@timestamp": ev["TimeCreated"]} if "TimeCreated" in ev else {}
            head["log_type"] = "windows"
            yield {**head, **ev}


def write(records, out_path: str) -> int:
    n = 0
    with open(out_path, "w", encoding="utf-8") as out:
        for rec in records:
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            n += 1
    return n


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0].strip(),
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run", help="any file of the run (e.g. the .pcapng), or a directory with one run")
    ap.add_argument("--out-dir", default="", help="where to write the .ndjson files (default: beside the run)")
    args = ap.parse_args(argv)

    prefix = run_prefix(args.run)
    name = os.path.basename(prefix)
    out_dir = args.out_dir or os.path.dirname(prefix) or "."
    os.makedirs(out_dir, exist_ok=True)

    wrote = 0
    for log in ZEEK_LOGS:
        src = f"{prefix}_{log}.log"
        if os.path.isfile(src):
            dst = os.path.join(out_dir, f"{name}_zeek_{log}.ndjson")
            n = write(zeek_tsv_records(src, f"zeek_{log}"), dst)
            print(f"[+] {dst}  {n} records")
            wrote += 1

    win = [p for p in (f"{prefix}_events.json", f"{prefix}_sysmon.json") if os.path.isfile(p)]
    if win:
        dst = os.path.join(out_dir, f"{name}_windows.ndjson")
        n = write((r for p in win for r in windows_records(p)), dst)
        print(f"[+] {dst}  {n} records")
        wrote += 1

    if not wrote:
        print(f"[!] no Zeek logs or Windows events found for run '{prefix}'", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
