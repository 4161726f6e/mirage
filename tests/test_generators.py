"""
Tests for packet generators, build_enterprise, and post-processors.
"""
import pytest
from scapy.all import IP, TCP, UDP, ICMP, Ether

from mirage.generator import (
    LabeledPacket, AttackContext,
    inject_retransmissions, inject_delayed_acks, inject_fragmentation,
    write_pcapng,
    gen_dns, gen_http, gen_tls, gen_smb, gen_kerberos,
    gen_nmap_syn, gen_icmp_sweep, gen_rdp_brute, gen_pth, gen_kerberoast,
    MITRE_TAGS,
)


class TestBuildEnterprise:
    def test_returns_list_of_labeled_packets(self, both_labeled):
        assert isinstance(both_labeled, list)
        assert len(both_labeled) > 0
        assert isinstance(both_labeled[0], LabeledPacket)

    def test_packets_have_timestamps(self, both_labeled):
        """All packets must have valid float timestamps."""
        for lp in both_labeled:
            t = float(lp.pkt.time)
            assert t > 0, f"Invalid timestamp: {t}"

    def test_benign_mode_has_no_malicious(self, benign_labeled):
        mal = [lp for lp in benign_labeled if lp.label == "malicious"]
        assert len(mal) == 0, "benign mode must not generate malicious packets"

    def test_both_mode_has_benign_and_malicious(self, both_labeled):
        labels = {lp.label for lp in both_labeled}
        assert "benign"    in labels
        assert "malicious" in labels

    def test_malicious_have_phase_and_ttp(self, both_labeled):
        mal = [lp for lp in both_labeled if lp.label == "malicious"]
        for lp in mal:
            assert lp.phase, f"Malicious packet missing phase: {lp}"
            assert lp.ttp,   f"Malicious packet missing ttp: {lp}"

    def test_all_packets_have_scapy_packet(self, both_labeled):
        for lp in both_labeled:
            assert hasattr(lp, "pkt")
            assert lp.pkt is not None

    def test_labeled_packet_has_ip_layer(self, both_labeled):
        ip_packets = [lp for lp in both_labeled if lp.pkt.haslayer("IP")]
        assert len(ip_packets) > 0

    def test_seed_reproducibility(self):
        """Same seed must produce identical packet counts."""
        from mirage.generator import build_enterprise, AttackContext
        def run(seed):
            ctx = AttackContext(seed=seed, mode="both", n_users=5, n_subnets=1,
                                use_vlan=False, duration_s=30, day_offset=8,
                                output_file="repro_test.pcapng")
            labeled, _, _ = build_enterprise(
                n_users=5, n_servers=1, duration=30, day_offset=8,
                n_subnets=1, use_vlan=False, seed=seed, mode="both",
                attack_ctx=ctx, threat_actor=None,
            )
            return len(labeled)
        assert run(42) == run(42), "Same seed must produce same packet count"


class TestAttackPhases:
    EXPECTED_PHASES = {
        "recon", "initial_access", "exploitation",
        "credential_access", "lateral_movement",
        "execution", "command_and_control", "exfiltration",
    }

    def test_all_phases_present(self, both_labeled):
        phases = {lp.phase for lp in both_labeled if lp.label == "malicious"}
        missing = self.EXPECTED_PHASES - phases
        assert not missing, f"Missing attack phases: {missing}"

    def test_mitre_ttps_are_valid_format(self, both_labeled):
        import re
        ttp_pattern = re.compile(r"^T\d{4}(\.\d{3})?$")
        for lp in both_labeled:
            if lp.label == "malicious" and lp.ttp:
                assert ttp_pattern.match(lp.ttp), f"Invalid TTP format: {lp.ttp}"

    def test_mitre_tags_dict_populated(self):
        assert len(MITRE_TAGS) >= 10
        for key, val in MITRE_TAGS.items():
            assert isinstance(key, str)
            assert val.startswith("T"), f"TTP should start with T: {val}"


class TestPostProcessors:
    def _minimal_labeled(self):
        """Create a tiny list of LabeledPackets for post-processor tests."""
        pkts = []
        for i in range(20):
            p = (Ether() / IP(src=f"10.0.0.{i+1}", dst="10.0.0.1") /
                 TCP(sport=50000+i, dport=443, flags="S", seq=1000*i))
            pkts.append(LabeledPacket(p, label="benign"))
        return pkts

    def test_inject_retransmissions_runs(self):
        labeled = self._minimal_labeled()
        original_len = len(labeled)
        inject_retransmissions(labeled, rate=0.5)
        # May add retransmit packets
        assert len(labeled) >= original_len

    def test_inject_delayed_acks_runs(self):
        labeled = self._minimal_labeled()
        inject_delayed_acks(labeled)
        assert len(labeled) > 0

    def test_inject_fragmentation_runs(self):
        # fragmentation needs UDP packets large enough
        pkts = []
        for i in range(5):
            p = (Ether() /
                 IP(src="10.0.0.1", dst="10.0.0.2") /
                 UDP(sport=5000, dport=53) /
                 (b"X" * 1500))
            pkts.append(LabeledPacket(p, label="benign"))
        inject_fragmentation(pkts)
        assert len(pkts) > 0

    def test_inject_retransmissions_produces_list(self):
        labeled = self._minimal_labeled()
        result = inject_retransmissions(labeled, rate=0.3)
        # inject_retransmissions may return a new list or modify in-place
        assert isinstance(result if result is not None else labeled, list)


class TestWritePcapng:
    def test_write_pcapng_creates_file(self, both_labeled, tmp_path):
        from mirage.generator import build_enterprise, AttackContext
        out = str(tmp_path / "test_out.pcapng")
        ctx = AttackContext(seed=5, mode="both", n_users=5, n_subnets=1,
                            use_vlan=False, duration_s=30, day_offset=8,
                            output_file=out)
        _, topo, _ = build_enterprise(n_users=5, n_servers=2, duration=30,
                                      day_offset=8, n_subnets=1, use_vlan=False,
                                      seed=5, mode="both", attack_ctx=ctx)
        write_pcapng(both_labeled, out, topo)
        assert os.path.exists(out)
        assert os.path.getsize(out) > 100

    def test_write_pcapng_readable(self, both_labeled, tmp_path):
        from scapy.all import rdpcap
        from mirage.generator import build_enterprise, AttackContext
        out = str(tmp_path / "readable.pcapng")
        ctx = AttackContext(seed=6, mode="both", n_users=5, n_subnets=1,
                            use_vlan=False, duration_s=30, day_offset=8,
                            output_file=out)
        _, topo, _ = build_enterprise(n_users=5, n_servers=2, duration=30,
                                      day_offset=8, n_subnets=1, use_vlan=False,
                                      seed=6, mode="both", attack_ctx=ctx)
        write_pcapng(both_labeled, out, topo)
        pkts = rdpcap(out)
        assert len(pkts) > 0

    def test_malicious_packets_have_comments(self, both_labeled, tmp_path):
        from scapy.all import rdpcap
        from mirage.generator import build_enterprise, AttackContext
        out = str(tmp_path / "commented.pcapng")
        ctx = AttackContext(seed=7, mode="both", n_users=5, n_subnets=1,
                            use_vlan=False, duration_s=30, day_offset=8,
                            output_file=out)
        _, topo, _ = build_enterprise(n_users=5, n_servers=2, duration=30,
                                      day_offset=8, n_subnets=1, use_vlan=False,
                                      seed=7, mode="both", attack_ctx=ctx)
        write_pcapng(both_labeled, out, topo)
        pkts = rdpcap(out)
        commented = [p for p in pkts
                     if hasattr(p, "comment") and p.comment
                     and b"malicious" in (p.comment if isinstance(p.comment, bytes)
                                          else p.comment.encode())]
        assert len(commented) > 0, "Malicious packets must carry frame comments"


class TestIndividualGenerators:
    """Smoke-test key generators in isolation."""
    GATEWAY = "aa:bb:cc:00:00:01"

    def _host(self, ip="10.0.0.5"):
        from mirage.generator import Host
        return Host(ip=ip, mac="aa:bb:cc:dd:ee:01", hostname="WS-001",
                    username="jsmith01", role="office", subnet="workstations")

    def _topo(self):
        return {"dc_ip": "10.0.0.1", "dc_mac": "aa:bb:cc:00:00:01",
                "proxy_ip": "10.0.0.2",
                "file_server": "10.0.0.3", "jump_server": "10.0.0.4"}

    def test_gen_dns(self):
        pkts = []
        gen_dns(pkts, self._host(), "example.com", "A", 1000.0,
                topo=self._topo(), gw_mac=self.GATEWAY)
        assert len(pkts) > 0
        assert any(p.haslayer("DNS") for p in pkts)

    def test_gen_http(self):
        pkts = []
        # gen_http(pkts, host, server_ip, hostname, path, off, gw_mac, vlan, code)
        gen_http(pkts, self._host(), "93.184.216.34", "example.com",
                 "/index.html", 1000.0, gw_mac=self.GATEWAY)
        assert len(pkts) > 0

    def test_gen_tls(self):
        pkts = []
        gen_tls(pkts, self._host(), "1.2.3.4", "example.com", 1000.0,
                gw_mac=self.GATEWAY)
        assert len(pkts) > 0

    def test_gen_nmap_syn(self):
        pkts = []
        gen_nmap_syn(pkts, self._host(), "10.0.0.10", 1000.0, gw_mac=self.GATEWAY)
        syn_pkts = [p for p in pkts if p.haslayer("TCP") and p["TCP"].flags & 0x02]
        assert len(syn_pkts) > 0

    def test_gen_icmp_sweep(self):
        pkts = []
        gen_icmp_sweep(pkts, self._host(), "10.0.0.", 1000.0, self.GATEWAY)
        icmp_pkts = [p for p in pkts if p.haslayer("ICMP")]
        assert len(icmp_pkts) > 0

    def test_gen_kerberoast(self):
        pkts = []
        gen_kerberoast(pkts, self._host(), 1000.0, self._topo(), vlan=0)
        assert len(pkts) > 0

    def test_gen_pth(self):
        pkts = []
        gen_pth(pkts, self._host(), "10.0.0.20", 1000.0, gw_mac=self.GATEWAY)
        assert len(pkts) > 0


import os
