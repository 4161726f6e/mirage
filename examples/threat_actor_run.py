#!/usr/bin/env python3
"""
threat_actor_run.py — run each built-in threat actor profile and compare outputs.

Demonstrates how the five built-in profiles produce meaningfully different
traffic: packet counts, active phases, and C2 intervals all vary by actor.

Usage:
    python examples/threat_actor_run.py
"""
import subprocess, sys, json, os

ACTORS = ["APT29", "Lazarus", "FIN7", "VoltTyphoon", "LAPSUS"]

def run_actor(actor, seed=42):
    out = f"example_{actor}.pcapng"
    cmd = [
        sys.executable, "-m", "mirage",
        "--mode", "both",
        "--users", "40", "--servers", "5",
        "--duration", "1800", "--subnets", "4",
        "--seed", str(seed),
        "--no-report",
        "--threat-actor", actor,
        "--output", out,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"  ERROR: {result.stderr[-200:]}")
        return None

    manifest = out.replace(".pcapng", ".json")
    if os.path.exists(manifest):
        with open(manifest) as f:
            return json.load(f)
    return None


def main():
    print("Mirage — threat actor comparison\n")
    print(f"{'Actor':15s} {'Total pkts':>12s} {'Malicious':>10s} {'Phases':>8s}")
    print("-" * 50)

    for actor in ACTORS:
        print(f"  Running {actor}...", end=" ", flush=True)
        m = run_actor(actor)
        if m:
            total     = m.get("total_packets", 0)
            mal       = m.get("label_counts", {}).get("malicious", 0)
            phases    = len(m.get("phase_counts", {}))
            print(f"\r  {actor:15s} {total:>12,} {mal:>10,} {phases:>8}")
        else:
            print(f"\r  {actor:15s} {'ERROR':>12}")

    print("\nDone. PCAP and detection files written to current directory.")


if __name__ == "__main__":
    main()
