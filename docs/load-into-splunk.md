# Load a Mirage run into Splunk

This page takes one Mirage run (PCAP, Zeek logs, Windows and Sysmon events, Sigma rules)
into Splunk so you can hunt on it and run Mirage's Sigma rules as Splunk searches.

What was tested: the NDJSON helper and the `sigma convert -t splunk` output below were run
on Mirage 1.3.0 output (seed 42, APT29 and the generic chain) with sigma-cli 4.2.0 and
pySigma-backend-splunk 3.3.0. The Splunk steps themselves were not run against a live
Splunk instance; tell us in an issue if a step differs on your version.

## 1. Make a run

```bash
mirage --mode both --users 40 --duration 1800 --seed 42 --threat-actor APT29 \
       --output-dir runs --output apt29.pcapng
```

or take the sample run attached to the GitHub release.

## 2. Turn the logs into NDJSON

Mirage writes Zeek logs as Zeek TSV and Windows events with their fields under
`EventData`. The helper in `examples/` turns both into one JSON object per line, with
`EventData` fields moved to the top level so Sigma field names (`SubjectUserName`,
`TargetUserName`, `LogonType`, ...) match as they are:

```bash
python3 examples/to_ndjson.py runs/apt29.pcapng --out-dir ndjson/
# ndjson/apt29_zeek_conn.ndjson, _zeek_dns, _zeek_http, _zeek_ssl, _zeek_notice
# ndjson/apt29_windows.ndjson   (Security, System and Sysmon events)
```

Every record starts with `@timestamp` (ISO 8601, UTC) and `log_type`
(`zeek_conn`, `zeek_dns`, ..., `windows`). The ground-truth columns stay:
`label`, `mitre_phase`, and `mitre_ttp` (Zeek) or `mitre_technique` (Windows).
The helper needs only Python's standard library. With Docker, run it inside the image:
`docker run --rm -v "$PWD:/work" mirage-pcap python3 /opt/mirage/examples/to_ndjson.py runs/apt29.pcapng --out-dir ndjson/`.

## 3. Get the NDJSON into Splunk

Create an index for training data first (Settings > Indexes > New Index), for example
`mirage`, so the synthetic events stay apart from production data.

**Splunk Web upload (simplest).** Settings > Add Data > Upload, pick one `.ndjson` file,
set the source type to `_json`, and the index to `mirage`. Splunk reads the timestamp
from `@timestamp`, the first field of each record. Repeat for each file.

**HTTP Event Collector (scriptable).** With a HEC token for the `mirage` index:

```bash
for f in ndjson/*.ndjson; do
  curl -s "https://splunk.example.com:8088/services/collector/raw?sourcetype=_json&index=mirage" \
       -H "Authorization: Splunk $SPLUNK_HEC_TOKEN" --data-binary @"$f"
done
```

Check it landed:

```splunk
index=mirage | stats count by log_type label
```

## 4. Run Mirage's Sigma rules as Splunk searches

```bash
pip install sigma-cli pySigma-backend-splunk
sigma convert -t splunk --without-pipeline runs/apt29.sigma.yml
```

`--without-pipeline` keeps Mirage's field names, which is what the NDJSON above has.
Put `index=mirage` in front of each search. For example, the DCSync rule becomes:

```splunk
index=mirage EventID=4662 AccessMask="0x100" (Properties IN ("*1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*",
  "*1131f6ad-9c07-11d1-f79f-00c04fc2dcd2*", "*89e95b76-444d-4c62-991a-0facbeda640c*"))
  NOT SubjectUserName="*$"
```

Threshold rules (port scans, RDP brute force, Kerberoasting, MFA flooding, HTTP
beaconing) convert to a base search followed by `| bin _time span=...`,
`| stats count as event_count by ...` and `| search event_count > N`, so they work the
same way.

To use the rules on your own production data instead, convert with the pipeline that
matches how you ingest Windows and Zeek logs (for example `-p splunk_windows`) and check
the field names: Mirage's GENERIC rules describe the behavior, but field names differ
between Splunk add-ons.

## 5. Hunt with ground truth

```splunk
# Every malicious Zeek connection, by technique
index=mirage log_type=zeek_conn label=malicious
| stats count by mitre_phase mitre_ttp id.orig_h id.resp_h

# Kerberoasting requests (runs whose chain includes it, such as FIN7 and the generic chain)
index=mirage log_type=windows EventID=4769 TicketEncryptionType="0x17"
| table @timestamp Computer TargetUserName ServiceName IpAddress label

# Pivot from an endpoint event to the packets: correlation_id is a Wireshark filter
index=mirage log_type=windows label=malicious | table @timestamp EventID correlation_id
```

Paste a `correlation_id` value into Wireshark's display filter with the run's `.pcapng`
open to see the packets behind the event.

## 6. Suricata alerts

Splunk does not run Suricata. Run the rules on the capture and send Suricata's
`eve.json` to Splunk the same way (source type `_json`):

```bash
suricata -r runs/apt29.pcapng -S runs/apt29.rules -k none -l suricata-out/ \
         --set "vars.address-groups.HOME_NET=[10.0.0.0/8]"
# suricata-out/eve.json -> upload with source type _json, index mirage
```

`mirage validate runs/` checks that every rule in the run loads and fires before you
spend time on the SIEM side.
