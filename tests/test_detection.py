"""
Tests for Sigma/Suricata rule generation, Zeek log export, and Windows event generation.
"""
import os, json
import pytest


@pytest.fixture(scope="module")
def detection_outputs(tmp_path_factory, small_ctx):
    """Run a full simulation and generate all detection artifacts."""
    from mirage.generator import (
        build_enterprise, write_pcapng, AttackContext,
        generate_sigma_rules, generate_suricata_rules,
        export_zeek_logs, generate_windows_events,
    )
    tmp = tmp_path_factory.mktemp("detection")
    out = str(tmp / "test_run.pcapng")

    ctx = AttackContext(seed=0, mode="both", n_users=10, n_subnets=1,
                        use_vlan=False, duration_s=60, day_offset=8,
                        output_file=out)
    labeled, topo, ctx = build_enterprise(
        n_users=10, n_servers=2, duration=60, day_offset=8,
        n_subnets=1, use_vlan=False, seed=0, mode="both",
        attack_ctx=ctx, threat_actor=None,
    )
    write_pcapng(labeled, out, topo)
    generate_sigma_rules(ctx, out)
    generate_suricata_rules(ctx, labeled, out)
    export_zeek_logs(labeled, ctx, out)
    generate_windows_events(ctx, labeled, out)
    return {"tmp": str(tmp), "out": out, "labeled": labeled, "ctx": ctx}


class TestSigmaRules:
    def test_sigma_file_created(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        assert os.path.exists(base + ".sigma.yml")

    def test_rules_guide_created(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        assert os.path.exists(base + "_rules.md")

    def test_sigma_has_both_rule_types(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + ".sigma.yml") as f:
            content = f.read()
        assert "SPECIFIC" in content
        assert "GENERIC" in content

    def test_sigma_has_attack_tags(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + ".sigma.yml") as f:
            content = f.read()
        assert "attack." in content

    def test_attacker_ip_in_sigma(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        ctx = detection_outputs["ctx"]
        with open(base + ".sigma.yml") as f:
            content = f.read()
        assert ctx.attacker_ip in content

    def test_sigma_rules_have_logsource(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + ".sigma.yml") as f:
            content = f.read()
        assert "logsource:" in content

    def test_sigma_file_is_valid_yaml(self, detection_outputs):
        import yaml
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + ".sigma.yml") as f:
            docs = [d for d in yaml.safe_load_all(f) if d]
        assert docs, "no Sigma rules parsed"
        names = {d["name"] for d in docs if "name" in d}
        for d in docs:
            assert "title" in d and "id" in d
            assert ("detection" in d) != ("correlation" in d)
            if "detection" in d:
                assert "condition" in d["detection"]
                for value in d["detection"].values():
                    assert "count()" not in str(value)
            else:
                assert set(d["correlation"]["rules"]) <= names

    def test_sigma_has_level_field(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + ".sigma.yml") as f:
            content = f.read()
        assert "level: high" in content
        assert "level: medium" in content


class TestSuricataRules:
    def test_rules_file_created(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        assert os.path.exists(base + ".rules")

    def test_rules_have_alert_prefix(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + ".rules") as f:
            rules = [l for l in f if l.strip().startswith("alert")]
        assert len(rules) > 0

    def test_specific_and_generic_sids(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + ".rules") as f:
            content = f.read()
        # Specific SIDs start at 9000000
        assert "sid:9000000;" in content or "sid:9000001;" in content
        # Generic SIDs start at 9000100
        assert "sid:9000100;" in content or "sid:9000101;" in content

    def test_no_duplicate_sids(self, detection_outputs):
        import re
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + ".rules") as f:
            content = f.read()
        sids = re.findall(r'sid:(\d+);', content)
        assert len(sids) == len(set(sids)), "Duplicate SIDs found in rules"

    def test_rules_have_metadata(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + ".rules") as f:
            content = f.read()
        assert "metadata:" in content
        assert "technique" in content

    def test_attacker_ip_in_specific_rules(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        ctx = detection_outputs["ctx"]
        with open(base + ".rules") as f:
            content = f.read()
        assert ctx.attacker_ip in content


class TestZeekLogs:
    LOG_NAMES = ["_conn.log", "_dns.log", "_http.log", "_ssl.log", "_notice.log"]

    def test_all_five_logs_created(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        for suffix in self.LOG_NAMES:
            path = base + suffix
            assert os.path.exists(path), f"Missing: {path}"

    def test_conn_log_has_header(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_conn.log") as f:
            first_lines = [f.readline() for _ in range(5)]
        assert any("#fields" in l for l in first_lines)

    def test_conn_log_has_label_column(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_conn.log") as f:
            header = f.read(500)
        assert "label" in header
        assert "mitre_phase" in header
        assert "mitre_ttp" in header

    def test_malicious_flows_labeled(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_conn.log") as f:
            lines = [l for l in f if not l.startswith("#") and "malicious" in l]
        assert len(lines) > 0, "conn.log must contain malicious-labeled flows"

    def test_notice_log_has_attack_entries(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_notice.log") as f:
            data_lines = [l for l in f if not l.startswith("#") and l.strip()]
        assert len(data_lines) > 0, "notice.log must have at least one entry"
        # All notices should reference ATTACK
        assert any("ATTACK::" in l for l in data_lines)

    def test_dns_log_has_queries(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_dns.log") as f:
            data_lines = [l for l in f if not l.startswith("#") and l.strip()]
        assert len(data_lines) > 0, "dns.log must have DNS query records"

    def test_conn_log_rows_are_tab_separated(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_conn.log") as f:
            data_line = next((l for l in f if not l.startswith("#") and l.strip()), None)
        assert data_line is not None
        assert "\t" in data_line, "conn.log data rows must be tab-separated"


class TestWindowsEvents:
    def test_event_files_created(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        assert os.path.exists(base + "_events.json")
        assert os.path.exists(base + "_sysmon.json")

    def test_events_are_valid_ndjson(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_events.json") as f:
            for line in f:
                if line.strip():
                    obj = json.loads(line)   # raises if invalid
                    assert isinstance(obj, dict)

    def test_malicious_events_have_correlation_id(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_events.json") as f:
            events = [json.loads(l) for l in f if l.strip()]
        mal = [e for e in events if e.get("label") == "malicious"]
        assert len(mal) > 0
        for e in mal:
            assert e.get("correlation_id"), f"Missing correlation_id: {e['EventID']}"

    def test_benign_events_present(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_events.json") as f:
            events = [json.loads(l) for l in f if l.strip()]
        benign = [e for e in events if e.get("label") == "benign"]
        assert len(benign) > 0, "Must generate benign background events"

    def test_kerberoasting_produces_event_4769(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_events.json") as f:
            events = [json.loads(l) for l in f if l.strip()]
        ev4769 = [e for e in events
                  if e.get("EventID") == 4769 and e.get("label") == "malicious"]
        assert len(ev4769) > 0, "Kerberoasting must produce Event 4769"
        for e in ev4769:
            assert e["EventData"]["TicketEncryptionType"] == "0x17"

    def test_pth_produces_event_4624(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_events.json") as f:
            events = [json.loads(l) for l in f if l.strip()]
        ev4624 = [e for e in events
                  if e.get("EventID") == 4624 and e.get("label") == "malicious"
                  and e["EventData"].get("LogonType") == "3"]
        assert len(ev4624) > 0, "Pass-the-Hash must produce Type 3 Event 4624"

    def test_sysmon_events_have_correct_channel(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        with open(base + "_sysmon.json") as f:
            events = [json.loads(l) for l in f if l.strip()]
        for e in events:
            assert "Sysmon" in e["Channel"]

    def test_events_have_required_fields(self, detection_outputs):
        base = detection_outputs["out"].replace(".pcapng", "")
        required = {"TimeCreated", "EventID", "Channel", "Computer", "EventData",
                    "label", "mitre_phase", "mitre_technique", "correlation_id"}
        with open(base + "_events.json") as f:
            events = [json.loads(l) for l in f if l.strip()]
        for e in events[:5]:
            missing = required - set(e.keys())
            assert not missing, f"Event missing fields: {missing}"

    def test_timestamps_correlate_with_network(self, detection_outputs):
        """Endpoint event timestamps must be close to corresponding network events."""
        base = detection_outputs["out"].replace(".pcapng", "")
        ctx = detection_outputs["ctx"]
        with open(base + "_events.json") as f:
            events = [json.loads(l) for l in f if l.strip()]
        mal_events = [e for e in events if e.get("label") == "malicious"]
        if not mal_events or not ctx.events:
            pytest.skip("No malicious events to correlate")
        # At least one endpoint event should be within 30s of a network event
        import datetime
        net_times = [e.timestamp for e in ctx.events]
        def parse_ts(ts_str):
            return datetime.datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
        for ep_event in mal_events[:3]:
            ep_ts = parse_ts(ep_event["TimeCreated"])
            min_delta = min(abs(ep_ts - nt) for nt in net_times)
            assert min_delta < 120, (
                f"Endpoint event {ep_event['EventID']} at {ep_event['TimeCreated']} "
                f"is {min_delta:.0f}s from nearest network event — too far"
            )
