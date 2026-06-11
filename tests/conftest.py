"""
Shared pytest fixtures for Mirage tests.

All fixtures use small topologies (10 users, 1 subnet, 60s) to keep CI fast.
No network access required — all traffic is generated in memory.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from mirage.generator import (
    build_enterprise, AttackContext,
    THREAT_ACTOR_PROFILES,
)

def _make_ctx(**kwargs):
    """Create an AttackContext with test defaults."""
    defaults = dict(
        seed=0, mode="both", n_users=10, n_subnets=1,
        use_vlan=False, duration_s=60, day_offset=8,
        output_file="test_output.pcapng",
    )
    defaults.update(kwargs)
    return AttackContext(**defaults)

def _run(ctx):
    """Build enterprise simulation from an AttackContext.

    build_enterprise now returns (labeled, topo, ctx) — 3-tuple.
    """
    labeled, topo, _ = build_enterprise(
        n_users=ctx.n_users,
        n_servers=getattr(ctx, "n_servers", 2),
        duration=ctx.duration_s,
        day_offset=ctx.day_offset,
        n_subnets=ctx.n_subnets,
        use_vlan=ctx.use_vlan,
        seed=ctx.seed,
        mode=ctx.mode,
        attack_ctx=ctx,
        threat_actor=ctx.threat_actor,
    )
    return labeled, topo


@pytest.fixture(scope="session")
def small_ctx():
    return _make_ctx(seed=0, mode="both")

@pytest.fixture(scope="session")
def both_labeled(small_ctx):
    labeled, _ = _run(small_ctx)
    return labeled

@pytest.fixture(scope="session")
def benign_ctx():
    return _make_ctx(seed=1, mode="benign")

@pytest.fixture(scope="session")
def benign_labeled(benign_ctx):
    labeled, _ = _run(benign_ctx)
    return labeled

@pytest.fixture(scope="session")
def malicious_ctx():
    return _make_ctx(seed=2, mode="malicious")
