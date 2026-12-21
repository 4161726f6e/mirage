"""
Mirage — enterprise network traffic simulation for blue team training.

Public API
----------
The primary entry point is the CLI (``mirage`` command or
``python -m mirage``).  For programmatic use the main callables are:

    build_enterprise(...)   → List[LabeledPacket]
    write_pcapng(...)       → None
    generate_report(...)    → str   (PDF path)
    load_playbook(path)     → ThreatActorProfile
    load_all_playbooks(dir) → dict[str, ThreatActorProfile]

Data classes
------------
    Host              — simulated network host
    LabeledPacket     — scapy packet + MITRE label metadata
    AttackEvent       — single recorded attack phase event
    AttackContext     — full simulation context (IPs, events, topology)
    ThreatActorProfile — threat actor playbook (supports YAML loading)
"""

__version__ = "1.3.0"
__author__  = "Mirage contributors"
__license__ = "MIT"

from mirage.generator import (
    build_enterprise,
    write_pcapng,
    blend_pcap,
    generate_report,
    generate_sigma_rules,
    generate_suricata_rules,
    export_zeek_logs,
    generate_windows_events,
    load_playbook,
    load_all_playbooks,
    execute_playbook_chain,
    Host,
    LabeledPacket,
    AttackEvent,
    AttackContext,
    ThreatActorProfile,
    DOMAIN,
    MITRE_TAGS,
    THREAT_ACTOR_PROFILES,
)

__all__ = [
    "build_enterprise", "write_pcapng", "blend_pcap",
    "generate_report", "generate_sigma_rules", "generate_suricata_rules",
    "export_zeek_logs", "generate_windows_events",
    "load_playbook", "load_all_playbooks", "execute_playbook_chain",
    "Host", "LabeledPacket", "AttackEvent", "AttackContext", "ThreatActorProfile",
    "DOMAIN", "MITRE_TAGS", "THREAT_ACTOR_PROFILES",
]
