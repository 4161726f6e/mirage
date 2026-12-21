#!/usr/bin/env bash
# The README's 60-second demo: generate an APT29 run, read its labels, run Suricata
# with its own rules, and check every rule with `mirage validate`.
#
#   bash examples/demo.sh [OUT_DIR]        (default OUT_DIR: ./runs)
#
# Needs: mirage (pip install "mirage-pcap[validate]"). TShark and Suricata steps run
# when those tools are installed and are skipped otherwise. In the Docker image all
# three are present:
#   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" mirage-pcap bash /opt/mirage/examples/demo.sh
set -euo pipefail

out="${1:-runs}"
step() { printf '\n\033[1m$ %s\033[0m\n' "$*"; }

step mirage --mode both --users 40 --duration 1800 --seed 42 --threat-actor APT29 --output-dir "$out" --output apt29.pcapng
mirage --mode both --users 40 --duration 1800 --seed 42 --threat-actor APT29 \
       --output-dir "$out" --output apt29.pcapng | tail -n 4

if command -v tshark >/dev/null; then
  step tshark -r "$out/apt29.pcapng" -Y frame.comment -T fields -e frame.number -e frame.comment
  tshark -r "$out/apt29.pcapng" -Y frame.comment -T fields -e frame.number -e frame.comment 2>/dev/null \
    | awk -F'\t' '!seen[$2]++' || true
else
  echo "(tshark not installed: skipping the label view)"
fi

if command -v suricata >/dev/null; then
  logs="$(mktemp -d)"
  step suricata -r "$out/apt29.pcapng" -S "$out/apt29.rules" -k none -l "$logs"
  suricata -r "$out/apt29.pcapng" -S "$out/apt29.rules" -k none -l "$logs" \
           --set "vars.address-groups.HOME_NET=[10.0.0.0/8]" >/dev/null 2>&1
  sed -E 's/^.*\[\*\*\] \[[0-9:]+\] (.*) \[\*\*\].*$/\1/' "$logs/fast.log" | sort | uniq -c | sort -rn
  rm -rf "$logs"
else
  echo "(suricata not installed: skipping the Suricata run; mirage validate will report it as SKIPPED)"
fi

step mirage validate "$out"
mirage validate "$out"
