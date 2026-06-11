"""
Tests for blend mode (injecting attacks into existing captures).
"""
import os, json
import pytest

from scapy.all import wrpcap, Ether, IP, TCP


@pytest.fixture(scope="module")
def tiny_real_pcap(tmp_path_factory):
    """Write a minimal 'real' capture to use as blend input."""
    tmp = tmp_path_factory.mktemp("blend")
    pkts = []
    for i in range(20):
        p = (Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02") /
             IP(src="192.168.1.10", dst="8.8.8.8", id=i+1) /
             TCP(sport=50000+i, dport=443, flags="S"))
        pkts.append(p)
    path = str(tmp / "real.pcapng")
    wrpcap(path, pkts)
    return path


class TestBlendMode:
    def test_blend_noise_creates_output(self, tiny_real_pcap, tmp_path):
        from mirage.generator import blend_pcap
        out = str(tmp_path / "blended.pcapng")
        # blend_pcap first param is source_pcap (not input_pcap)
        blend_pcap(
            source_pcap=tiny_real_pcap,
            output=out,
            inject_attack=False,
            inject_noise=True,
            noise_users=5,
            seed=0,
        )
        assert os.path.exists(out)
        assert os.path.getsize(out) > 1000

    def test_blend_attack_creates_output(self, tiny_real_pcap, tmp_path):
        from mirage.generator import blend_pcap
        out = str(tmp_path / "blended_attack.pcapng")
        blend_pcap(
            source_pcap=tiny_real_pcap,
            output=out,
            inject_attack=True,
            inject_noise=False,
            seed=0,
        )
        assert os.path.exists(out)
        assert os.path.getsize(out) > 1000

    def test_blend_manifest_created(self, tiny_real_pcap, tmp_path):
        from mirage.generator import blend_pcap
        out = str(tmp_path / "blended.pcapng")
        blend_pcap(
            source_pcap=tiny_real_pcap,
            output=out,
            inject_attack=True,
            inject_noise=True,
            seed=42,
        )
        manifest = out.replace(".pcapng", ".json")
        assert os.path.exists(manifest)
        with open(manifest) as f:
            m = json.load(f)
        assert "total_packets" in m

    def test_blend_output_is_valid_pcapng(self, tiny_real_pcap, tmp_path):
        """Blend with noise injection must produce a valid, readable PCAPNG."""
        from mirage.generator import blend_pcap
        from scapy.all import rdpcap
        out = str(tmp_path / "blended_valid.pcapng")
        blend_pcap(
            source_pcap=tiny_real_pcap,
            output=out,
            inject_attack=False,
            inject_noise=True,
            noise_users=10,
            seed=1,
        )
        assert os.path.exists(out)
        assert os.path.getsize(out) > 500
        pkts = rdpcap(out)
        # Must contain at least the original real packets
        assert len(pkts) >= 20
