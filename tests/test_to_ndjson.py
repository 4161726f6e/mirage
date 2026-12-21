"""Tests for examples/to_ndjson.py, the helper the Splunk and Elastic pages use."""
import importlib.util
import json
import os

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "to_ndjson", os.path.join(os.path.dirname(__file__), "..", "examples", "to_ndjson.py"))
to_ndjson = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(to_ndjson)

CONN = (
    "#separator \\x09\n"
    "#path\tconn\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\torig_bytes\tlabel\tmitre_ttp\n"
    "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tcount\tstring\tstring\n"
    "1700000000.5\tC1\t10.0.8.9\t51013\t185.1.2.3\t443\ttcp\tssl\t12000\tmalicious\tT1041\n"
    "1700000001.0\tC2\t10.0.8.10\t5353\t224.0.0.251\t5353\tudp\t-\t0\t-\t-\n"
)

EVENT = {
    "TimeCreated": "2023-11-14T22:13:20.000Z", "EventID": 4624, "Computer": "DC01",
    "EventData": {"LogonType": "3", "TargetUserName": "alice", "Computer": "should-not-win"},
    "label": "malicious", "mitre_technique": "T1550.002",
}


@pytest.fixture
def run(tmp_path):
    (tmp_path / "r.pcapng").write_bytes(b"")
    (tmp_path / "r_conn.log").write_text(CONN, encoding="utf-8")
    (tmp_path / "r_events.json").write_text(json.dumps(EVENT) + "\n", encoding="utf-8")
    return tmp_path


def _read(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def test_zeek_rows_become_typed_json(run, tmp_path):
    out = tmp_path / "out"
    assert to_ndjson.main([str(run / "r.pcapng"), "--out-dir", str(out)]) == 0
    rows = _read(out / "r_zeek_conn.ndjson")
    assert len(rows) == 2
    first = rows[0]
    assert list(first)[:2] == ["@timestamp", "log_type"]          # timestamp first for Splunk
    assert first["@timestamp"] == "2023-11-14T22:13:20.500000Z"
    assert first["log_type"] == "zeek_conn"
    assert first["id.orig_h"] == "10.0.8.9" and first["id.resp_p"] == 443
    assert first["orig_bytes"] == 12000 and first["label"] == "malicious"
    assert "service" not in rows[1] and "label" not in rows[1]       # "-" means absent


def test_windows_eventdata_moves_to_top_level(run, tmp_path):
    out = tmp_path / "out"
    to_ndjson.main([str(run), "--out-dir", str(out)])                 # a directory with one run
    (ev,) = _read(out / "r_windows.ndjson")
    assert "EventData" not in ev
    assert ev["TargetUserName"] == "alice" and ev["LogonType"] == "3"
    assert ev["Computer"] == "DC01"                                   # top-level field kept
    assert ev["@timestamp"] == EVENT["TimeCreated"]
    assert ev["mitre_technique"] == "T1550.002"


def test_any_run_file_names_the_run(run):
    for name in ("r.pcapng", "r_conn.log", "r_events.json", "r.sigma.yml", "r.rules"):
        assert to_ndjson.run_prefix(str(run / name)) == str(run / "r")


def test_nothing_to_convert_is_an_error(tmp_path, capsys):
    (tmp_path / "empty.pcapng").write_bytes(b"")
    assert to_ndjson.main([str(tmp_path / "empty.pcapng")]) == 1
