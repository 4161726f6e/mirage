# Test your own rules: `mirage test`

`mirage validate` checks the rules Mirage writes. `mirage test` checks the rules **you**
write or download. It runs your Suricata and Sigma rules over Mirage runs, where every
malicious packet and log record carries the ATT&CK technique that produced it, and tells
you:

- which rules load in their engine,
- which techniques each rule caught (a technique-by-rule matrix),
- which rules fired on benign traffic,
- which techniques the runs executed that none of your rules caught,
- whether the expectations you wrote down still hold.

Because the runs are generated from a fixed seed, the same rules give the same result on
every machine and every CI run, so a rule change that stops a detection shows up as a
failing check.

## Install

```bash
pip install "mirage-pcap[validate]"   # pySigma for the Sigma half
sudo apt install suricata             # Suricata 6 or later for the Suricata half
```

The Docker image has both: `docker run --rm -v "$PWD:/work" mirage-pcap mirage test ...`

## Run it

```bash
# your rules against the generic chain and every built-in actor
mirage test --rules detections/

# chosen actors, a fixed seed, and techniques that must be caught
mirage test --rules suricata/ --rules sigma/ --actor APT29,FIN7 --must-catch T1558.003,T1003.001

# runs you already have
mirage test --rules detections/ runs/apt29.pcapng runs/

# your own playbooks
mirage test --rules detections/ --playbooks-dir playbooks/ --actor MyActor
```

`--rules` takes files or directories, as often as you like: `.rules` files are Suricata,
`.yml`/`.yaml` files are Sigma (other YAML in the folder is skipped). Runs are generated with
`--seed 42 --users 40 --duration 1800` unless you say otherwise; `--runs-dir DIR` keeps them.

Your rules keep their own variables: `HOME_NET` defaults to Mirage's `[10.0.0.0/8]`
(`--home-net`), and `--suricata-config` loads your `suricata.yaml` for port groups,
address groups and classifications.

## Reading the result

```
$ mirage test --rules examples/test-rules --actor APT29,FIN7 --expect examples/test-rules/expect.yml
  ...
  Coverage: 6 of 12 executed techniques caught

  Technique-by-rule matrix (malicious hits; '.' = none):
    [ 1] suricata sid 9100001 TEAM DCSync - DRSUAPI bind between internal hosts
    [ 3] suricata sid 9100003 TEAM Kerberoasting - RC4 service ticket over TCP
    [ 5] suricata sid 9100005 TEAM Large upload over HTTPS
    [ 6] sigma    Kerberos service ticket requested with RC4
    ...
    technique     [1]   [2]   [3]   [4]   [5]   [6]   [7]   [8]   [9]  [10]
    T1003.006       2     .     .     .     .     .     .     .     .     .
    T1041           .     .     .     .     2     .     .     .     .     .
    T1558.003       .     .     .     .     .     6     .     .     .     .
    T1046           .     .     .     .     .     .     .     .     .     .  <- not caught
    benign          .     .     .     .     1     .     .     .     .     .
```

(Rows and legend lines cut for space; seed 42, 40 users, 30 minutes.) Rule 3 caught
nothing although Kerberoasting ran: it only looks at TCP, and the tickets came over UDP.

A number is how many malicious packets (Suricata alerts) or log records (Sigma matches)
of that technique the rule hit; a correlation rule counts each window once. The `benign`
row is false positives. A rule counts for the technique of the traffic it actually hit,
whatever it is tagged with; when the two differ you get a `tag-mismatch` note.

With more than 12 rules the matrix is printed as a list per technique; the full matrix is
always in `--csv` and `--json`.

Two more lines help you tell a real miss from one Mirage can't show:

- **Rules that need logs a Mirage run does not have**, grouped by log source (for example
  PowerShell script block logs or cloud audit logs). Mirage writes Windows Security and
  System events, Sysmon events (Sigma's generic Windows categories such as
  `process_creation` or `process_access` map to the matching Sysmon event ids) and Zeek
  logs.
- **Fields your rules test that Mirage's logs lack**, with how many rules need each. Such
  a rule cannot fire here, whatever the traffic.

## Pass and fail

By default `mirage test` fails (exit 1) only when a rule does not load or an expectation
is not met. Make it stricter with:

| Option | Fails when |
|---|---|
| `--must-catch T...,T...` | a listed technique is not caught, or no chosen run executes it |
| `--fail-on-false-positives` | a rule fires on benign traffic |
| `--fail-on-gaps` | any executed technique is caught by no rule |
| `--require suricata,sigma` | an engine is missing (exit 3); without it a missing engine is SKIPPED, never passed |

### Expectations file

Write down what each rule is for, and keep it true:

```yaml
must_catch: [T1558.003, T1003.001]   # each must be executed by the runs AND caught
rules:
  "9100001":                         # Suricata sid, Sigma id, or Sigma title
    catches: [T1003.006]             # must hit malicious traffic of these techniques
  "Large upload over HTTPS":
    false_positives: allowed         # benign hits are not a failure for this rule
  "9100004":
    fires: false                     # must not fire at all (a rule that should miss)
```

`mirage test --rules detections/ --expect expect.yml`. The example in
[`examples/test-rules/`](../examples/test-rules) has rules that catch, one that is noisy,
one that misses although its technique runs (Kerberoasting over TCP only, while Mirage's
KDC answers over UDP), and two that should miss.

## Reports

| Option | Format | Use |
|---|---|---|
| `--json FILE` | everything: rules, matrix, coverage, failures, warnings | scripts, dashboards |
| `--csv FILE` | the full technique-by-rule matrix | spreadsheets |
| `--markdown FILE` | a summary with coverage and rule tables | `$GITHUB_STEP_SUMMARY` (appended to, not overwritten) |
| `--junit FILE` | one test per rule, one per executed technique | CI test reports |
| `--sarif FILE` | SARIF 2.1.0, each finding on the rule's file and line | GitHub code scanning |

In JUnit, a technique that nothing caught is a failure when it is required and *skipped*
otherwise, so the report shows gaps without failing the build. In SARIF, failures are
errors, false positives and gaps are warnings, and rules that never fired are notes
(summarised in one note when there are more than 50).

Exit codes: 0 pass, 1 failure, 2 usage error (files, runs, generation), 3 a required
engine was missing or nothing could be checked.

## GitHub Action

```yaml
name: Detection rules
on: [push, pull_request]
permissions:
  contents: read
  security-events: write     # only for the SARIF upload
jobs:
  mirage-test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - uses: 4161726f6e/mirage@main          # pin a release tag or commit in production
        with:
          rules: |
            detections/suricata
            detections/sigma
          actors: APT29,FIN7,LAPSUS
          expect: detections/expect.yml
          fail-on-false-positives: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mirage-test.sarif
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: mirage-test
          path: mirage-test.*
```

The action installs Suricata (Ubuntu runners) and the Mirage version of the action's own
ref, runs `mirage test --require suricata,sigma`, writes the Markdown summary to the job
page, and leaves `mirage-test.xml`, `mirage-test.sarif` and `mirage-test.json` in the
workspace. All inputs are in [`action.yml`](../action.yml).

## Limits

- Sigma rules are evaluated by Mirage's own matcher over pySigma's parsed rules, not by a
  SIEM. It supports the Sigma modifiers pySigma resolves (`contains`, `startswith`,
  `endswith`, `all`, `re`, `cidr`, `windash`, `base64offset`, numeric comparisons) and
  `event_count` correlations; other correlation types are reported as not evaluated.
- Field names must match Mirage's logs: Sysmon and Windows event field names as Windows
  writes them, Zeek field names as in Zeek. A rule written for another field mapping
  (ECS, a SIEM's normalised names) needs converting first.
- Mirage's traffic is simulated. A rule that catches a technique here has seen one
  realistic form of it, not every variant; a rule that misses may still be right for
  your network. Read the matrix as evidence, not a guarantee.
