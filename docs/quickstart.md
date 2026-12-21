# Quick start

## Installation

```bash
pip install mirage-pcap
```

The package is `mirage-pcap`; the command is `mirage`. (`pip install mirage` gets an
unrelated JWST simulator.) To run from a clone instead:

```bash
git clone https://github.com/4161726f6e/mirage.git
cd mirage
pip install -r requirements.txt
```

Or use the Docker image, which also has Zeek, Suricata and TShark:

```bash
docker build -t mirage-pcap https://github.com/4161726f6e/mirage.git
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" mirage-pcap mirage --help
```

## Your first exercise in 5 minutes

### 1. Basic 100-user enterprise capture

```bash
mirage \
    --mode both \
    --users 100 \
    --duration 3600 \
    --seed 42 \
    --output enterprise.pcapng
```

Output files created:
- `enterprise.pcapng` — open in Wireshark
- `enterprise.json` — attack event log
- `enterprise_report.pdf` — analyst walkthrough
- `enterprise.sigma.yml` — Sigma detection rules
- `enterprise.rules` — Suricata rules
- `enterprise_conn.log` — Zeek conn.log
- `enterprise_events.json` — Windows event log
- `enterprise_sysmon.json` — Sysmon log

### 2. Open in Wireshark

```bash
wireshark enterprise.pcapng
```

Filter to attack traffic only:
```
frame.comment
```

Filter to a specific phase:
```
frame.comment contains "lateral_movement"
```

### 3. Test your Suricata rules

```bash
suricata -r enterprise.pcapng -S enterprise.rules -l /tmp/logs/
cat /tmp/logs/fast.log
```

You should see alerts for each attack phase.

### 4. Threat actor exercise

```bash
mirage \
    --mode both \
    --users 100 \
    --threat-actor APT29 \
    --seed 1337 \
    --output apt29_exercise.pcapng
```

The attack chain now uses APT29's documented TTPs: passive LDAP recon (no scan), DCSync credential theft, hourly HTTPS C2 to CDN-lookalike domains, Golden Ticket lateral movement.

### 5. Add to an existing capture (blend mode)

```bash
mirage \
    --blend-pcap monday_traffic.pcap \
    --blend-attack \
    --threat-actor Lazarus \
    --seed 99 \
    --output monday_with_lazarus.pcapng
```

The output contains all original packets plus synthetic Lazarus Group attack traffic, interleaved by timestamp. Attack packets are labeled in PCAPNG EPB comments.

---

## Common workflows

### SOC analyst training exercise

Generate, strip the labels, hand to analysts:

```bash
# Generate labeled capture
mirage --mode both --users 200 \
    --threat-actor FIN7 --seed 42 --output fin7_labeled.pcapng

# Strip labels for analyst exercise (tshark removes EPB comments)
tshark -r fin7_labeled.pcapng -w fin7_exercise.pcap

# Facilitator keeps fin7_labeled.pcapng as answer key
# Analysts work with fin7_exercise.pcap
```

### SIEM rule development

```bash
# Generate capture with known ground truth
mirage --mode malicious --seed 100 \
    --output rule_dev.pcapng

# Load Zeek logs into Splunk/Elastic
# Write detection rules against the labeled data
# Use rule_dev.sigma.yml as the answer key
```

### Reproducible exercises

All simulation parameters plus `--seed` produce byte-identical output:

```bash
mirage --mode both --users 50 \
    --subnets 4 --duration 1800 --seed 42 --output exercise.pcapng

# Running the same command again → identical exercise.pcapng
```

The reproducibility command is printed to the PDF report cover page.
