# Load a Mirage run into Security Onion or Elastic

Two routes, depending on what you want to practise:

- **Security Onion:** import the capture and let Security Onion's own Zeek and Suricata
  read it, then add Mirage's Suricata rules. This trains analysts on the tools they use
  at work. Mirage's own logs and labels are not imported this way.
- **Elastic (Elasticsearch and Kibana):** load Mirage's labelled Zeek logs and Windows
  events directly and run Mirage's Sigma rules as ES|QL or Lucene queries. This is the
  route for detection engineering, because every record carries its ground-truth label.

What was tested: the Elastic route below was run end to end on Mirage 1.3.0 output
(seed 42, the generic chain and all five built-in actors) with Elasticsearch 8.18.0,
sigma-cli 4.2.0 and pySigma-backend-elasticsearch 2.3.0: all 86 ES|QL queries converted
from the six runs' Sigma rules returned rows. The Security Onion steps follow its
documentation and were not run here.

## Make a run

```bash
mirage --mode both --users 40 --duration 1800 --seed 42 --threat-actor APT29 \
       --output-dir runs --output apt29.pcapng
mirage validate runs/          # optional: check every rule loads and fires first
```

## Route 1: Security Onion

Security Onion imports captures with
[`so-import-pcap`](https://docs.securityonion.net/en/3/main/so-import-pcap/) on an
Import, Eval or Standalone node. Its documentation names pcap files, so convert the
PCAPNG first (`editcap` comes with Wireshark and TShark, and is in the Docker image):

```bash
editcap -F pcap runs/apt29.pcapng apt29.pcap
sudo so-import-pcap /full/path/to/apt29.pcap
```

Security Onion runs its Zeek and Suricata on the capture, keeps the original timestamps,
and prints a link to the results in SOC. Mirage dates its traffic on the day it runs,
starting at 08:00 by default (`--day-offset`), so widen the time range if you import an
older run. Converting to pcap drops the PCAPNG frame comments that hold Mirage's labels;
the labels are still in the run's `_conn.log` and `.json` manifest.

To see Mirage's rules fire there, add them as custom Suricata detections: in SOC,
Detections > the blue + button > Language: Suricata, paste a rule from `apt29.rules`,
and Create. For the whole file, Security Onion reads custom rules from
`/nsm/rules/custom-local-repos/local-Suricata` (see its
[NIDS page](https://docs.securityonion.net/en/3/main/nids/)). Mirage's SIDs start at
9000000. Then delete the import's folder under `/nsm/import/` and import the pcap again,
because Security Onion rejects a capture it has already imported.

The SPECIFIC rules name the run's own addresses, so they fire only on that run. The
GENERIC rules describe the behavior and are the ones worth trying on real traffic.

## Route 2: Elastic

### 1. Turn the logs into NDJSON

```bash
python3 examples/to_ndjson.py runs/apt29.pcapng --out-dir ndjson/
# ndjson/apt29_zeek_conn.ndjson, _zeek_dns, _zeek_http, _zeek_ssl, _zeek_notice, apt29_windows.ndjson
```

Each record starts with `@timestamp` and `log_type`; Windows `EventData` fields are
moved to the top level so Sigma field names match. The labels stay (`label`,
`mitre_phase`, `mitre_ttp` or `mitre_technique`). With Docker:
`docker run --rm -v "$PWD:/work" mirage-pcap python3 /opt/mirage/examples/to_ndjson.py runs/apt29.pcapng --out-dir ndjson/`.

### 2. Add the index template

Sigma's wildcard rules (`*sharepoint-*`) need keyword fields, not analyzed text, and
`LogonType` must be a number for the ES|QL comparisons. The template in
`examples/elastic_index_template.json` does both for every `mirage-*` index:

```bash
ES=http://localhost:9200          # add -u elastic:... or an API key header as your cluster needs
curl -s -X PUT "$ES/_index_template/mirage" -H 'Content-Type: application/json' \
     --data-binary @examples/elastic_index_template.json
```

Without it, wildcard queries quietly return nothing.

### 3. Load the NDJSON

```bash
for f in ndjson/*.ndjson; do
  idx="mirage-$(basename "$f" .ndjson | cut -d_ -f2- | tr _ -)"      # mirage-zeek-conn, mirage-windows, ...
  awk '{print "{\"index\":{}}"; print}' "$f" |
    curl -s -X POST "$ES/$idx/_bulk?refresh=true" -H 'Content-Type: application/x-ndjson' --data-binary @- |
    grep -q '"errors":false' && echo "$idx loaded"
done
```

Kibana's Upload a file page also takes NDJSON if you prefer the browser; create the
template first so the fields get the right types. In Kibana, make a data view for
`mirage-*` with `@timestamp` as the time field.

### 4. Run Mirage's Sigma rules

```bash
pip install sigma-cli pySigma-backend-elasticsearch
sigma convert -t esql --without-pipeline runs/apt29.sigma.yml
```

Each query starts with `from *`; change it to `from mirage-*` and run it in Kibana's
Discover (ES|QL mode) or with the `_query` API. ES|QL handles the threshold rules too:
they come out with `stats event_count=count() by ...` and a `where event_count > N`.

`-t lucene` gives KQL-style queries for Discover's classic search bar and for detection
rules, but sigma-cli 4.2.0 stops with "Backend returned unexpected format" on files that
contain threshold (correlation) rules, which every built-in run has except APT29 and
VoltTyphoon. Use ES|QL for those files.

`--without-pipeline` keeps Mirage's field names (`id.orig_h`, `SubjectUserName`), which
is what the NDJSON above has. For production data shipped with Elastic Agent or
Winlogbeat, convert with an ECS pipeline such as `-p ecs_windows` and check the field
names, because ECS names differ.

### 5. Hunt with ground truth

```
from mirage-* | where label == "malicious" | stats n = count() by log_type, mitre_phase
```

`correlation_id` on each malicious Windows event is a Wireshark display filter that
opens the packets behind it in the run's `.pcapng`.
