"""
Tests for YAML playbook loading and execution.
"""
import os, yaml
import pytest

BUILTIN_ACTORS = ["APT29", "Lazarus", "FIN7", "VoltTyphoon", "LAPSUS"]
PLAYBOOKS_DIR  = os.path.join(os.path.dirname(__file__), "..", "playbooks")


class TestPlaybookLoading:
    def test_all_builtin_yamls_exist(self):
        for actor in BUILTIN_ACTORS:
            path = os.path.join(PLAYBOOKS_DIR, f"{actor}.yaml")
            assert os.path.exists(path), f"Missing playbook: {path}"

    def test_yaml_is_valid(self):
        for actor in BUILTIN_ACTORS:
            path = os.path.join(PLAYBOOKS_DIR, f"{actor}.yaml")
            with open(path) as f:
                doc = yaml.safe_load(f)
            assert isinstance(doc, dict), f"{actor}.yaml must be a dict"

    def test_required_top_level_fields(self):
        required = {"name", "origin", "motivation", "beacon_protocol",
                    "beacon_interval_s", "beacon_jitter_pct", "chain"}
        for actor in BUILTIN_ACTORS:
            path = os.path.join(PLAYBOOKS_DIR, f"{actor}.yaml")
            with open(path) as f:
                doc = yaml.safe_load(f)
            missing = required - set(doc.keys())
            assert not missing, f"{actor}.yaml missing fields: {missing}"

    def test_chain_is_non_empty_list(self):
        for actor in BUILTIN_ACTORS:
            path = os.path.join(PLAYBOOKS_DIR, f"{actor}.yaml")
            with open(path) as f:
                doc = yaml.safe_load(f)
            assert isinstance(doc["chain"], list)
            assert len(doc["chain"]) > 0, f"{actor}: chain must have at least one phase"

    def test_each_chain_step_has_generator(self):
        for actor in BUILTIN_ACTORS:
            path = os.path.join(PLAYBOOKS_DIR, f"{actor}.yaml")
            with open(path) as f:
                doc = yaml.safe_load(f)
            for phase in doc["chain"]:
                for step in phase.get("steps", []):
                    assert "generator" in step, (
                        f"{actor}: step in phase '{phase['phase']}' missing 'generator'"
                    )
                    gen = step["generator"]
                    assert gen.startswith("gen_"), (
                        f"{actor}: generator '{gen}' must start with 'gen_'"
                    )

    def test_beacon_interval_is_positive(self):
        for actor in BUILTIN_ACTORS:
            path = os.path.join(PLAYBOOKS_DIR, f"{actor}.yaml")
            with open(path) as f:
                doc = yaml.safe_load(f)
            assert doc["beacon_interval_s"] > 0

    def test_phase_offsets_in_0_1_range(self):
        for actor in BUILTIN_ACTORS:
            path = os.path.join(PLAYBOOKS_DIR, f"{actor}.yaml")
            with open(path) as f:
                doc = yaml.safe_load(f)
            for phase, offset in doc.get("phase_offsets", {}).items():
                assert 0.0 <= offset <= 1.0, (
                    f"{actor}: phase_offset '{phase}' = {offset}, must be 0-1"
                )


class TestLoadPlaybookAPI:
    def test_load_playbook_returns_profile(self):
        from mirage.generator import load_playbook
        path = os.path.join(PLAYBOOKS_DIR, "APT29.yaml")
        profile = load_playbook(path)
        assert profile.name == "APT29"

    def test_profile_has_chain_steps(self):
        from mirage.generator import load_playbook
        path = os.path.join(PLAYBOOKS_DIR, "APT29.yaml")
        profile = load_playbook(path)
        assert isinstance(profile.extra_ttps, list)
        assert len(profile.extra_ttps) > 0

    def test_load_all_playbooks_returns_all_builtins(self):
        from mirage.generator import load_all_playbooks
        profiles = load_all_playbooks(PLAYBOOKS_DIR)
        for actor in BUILTIN_ACTORS:
            assert actor in profiles, f"Missing actor: {actor}"

    def test_load_all_playbooks_external_override(self, tmp_path):
        """External playbook with same name overrides built-in."""
        from mirage.generator import load_all_playbooks
        override = {
            "name": "APT29",
            "origin": "Test override",
            "motivation": "Testing",
            "description": "Override",
            "mitre_group_id": "G0016",
            "references": [],
            "beacon_protocol": "dns",
            "beacon_interval_s": 9999,
            "beacon_jitter_pct": 0.1,
            "c2_domains": [],
            "c2_user_agents": [],
            "persistence_mech": "test",
            "phase_offsets": {"recon": 0.05},
            "chain": [{"phase": "recon", "ttp": "T1046", "mitre_key": "nmap_syn",
                       "note": "test", "wireshark_filter": "", "analyst_note": "",
                       "steps": [{"generator": "gen_nmap_syn", "src": "attacker",
                                  "dst": "targets", "target_count": 1}]}],
        }
        import yaml as _yaml
        override_path = tmp_path / "APT29.yaml"
        with open(override_path, "w") as f:
            _yaml.dump(override, f)

        profiles = load_all_playbooks(str(tmp_path))
        assert profiles["APT29"].beacon_interval_s == 9999

    def test_load_playbook_missing_file_raises(self):
        from mirage.generator import load_playbook
        with pytest.raises(FileNotFoundError):
            load_playbook("/nonexistent/path/Actor.yaml")

    def test_list_actors_includes_all_builtins(self):
        """load_all_playbooks with built-ins dir returns all five actors."""
        from mirage.generator import load_all_playbooks, THREAT_ACTOR_PROFILES
        profiles = load_all_playbooks(PLAYBOOKS_DIR)
        for actor in BUILTIN_ACTORS:
            assert actor in profiles


class TestPlaybookExecution:
    def test_apt29_profile_generates_packets(self):
        from mirage.generator import build_enterprise, AttackContext
        ctx = AttackContext(seed=7, mode="both", n_users=8, n_subnets=1,
                            use_vlan=False, duration_s=60, day_offset=8,
                            output_file="apt29_test.pcapng")
        ctx.playbooks_dir = PLAYBOOKS_DIR
        labeled, _, _ = build_enterprise(
            n_users=8, n_servers=2, duration=60, day_offset=8,
            n_subnets=1, use_vlan=False, seed=7, mode="both",
            attack_ctx=ctx, threat_actor="APT29",
        )
        mal = [lp for lp in labeled if lp.label == "malicious"]
        assert len(mal) > 0, "APT29 playbook must produce malicious packets"

    def test_volt_typhoon_uses_dns_beacon(self):
        """VoltTyphoon's slow_dns_c2 phase should produce DNS-labeled malicious packets."""
        from mirage.generator import build_enterprise, AttackContext
        ctx = AttackContext(seed=8, mode="both", n_users=8, n_subnets=1,
                            use_vlan=False, duration_s=120, day_offset=8,
                            output_file="volt_test.pcapng")
        ctx.playbooks_dir = PLAYBOOKS_DIR
        labeled, _, _ = build_enterprise(
            n_users=8, n_servers=2, duration=120, day_offset=8,
            n_subnets=1, use_vlan=False, seed=8, mode="both",
            attack_ctx=ctx, threat_actor="VoltTyphoon",
        )
        dns_c2 = [lp for lp in labeled
                  if lp.label == "malicious" and lp.ttp == "T1071.004"]
        assert len(dns_c2) > 0, "VoltTyphoon must produce DNS C2 packets"

    def test_lapsus_produces_initial_access_events(self):
        """LAPSUS$ must produce initial_access phase packets (MFA fatigue or equivalent)."""
        from mirage.generator import build_enterprise, AttackContext
        ctx = AttackContext(seed=9, mode="both", n_users=8, n_subnets=1,
                            use_vlan=False, duration_s=60, day_offset=8,
                            output_file="lapsus_test.pcapng")
        ctx.playbooks_dir = PLAYBOOKS_DIR
        labeled, _, _ = build_enterprise(
            n_users=8, n_servers=2, duration=60, day_offset=8,
            n_subnets=1, use_vlan=False, seed=9, mode="both",
            attack_ctx=ctx, threat_actor="LAPSUS",
        )
        # LAPSUS initial_access uses gen_mfa_fatigue (T1621 or T1110.001 mapped to rdp_brute key)
        initial_access = [lp for lp in labeled
                          if lp.label == "malicious" and lp.phase == "initial_access"]
        assert len(initial_access) > 0, "LAPSUS must produce initial_access phase packets"

    def test_all_actors_complete_without_error(self):
        """All five built-in actors must run to completion."""
        from mirage.generator import build_enterprise, AttackContext
        for i, actor in enumerate(BUILTIN_ACTORS):
            ctx = AttackContext(seed=i+10, mode="both", n_users=8, n_subnets=1,
                                use_vlan=False, duration_s=60, day_offset=8,
                                output_file=f"{actor.lower()}_test.pcapng")
            ctx.playbooks_dir = PLAYBOOKS_DIR
            labeled, _, _ = build_enterprise(
                n_users=8, n_servers=2, duration=60, day_offset=8,
                n_subnets=1, use_vlan=False, seed=i+10, mode="both",
                attack_ctx=ctx, threat_actor=actor,
            )
            assert len(labeled) > 0, f"{actor} produced no packets"
