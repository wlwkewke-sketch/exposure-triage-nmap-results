# exposure-triage

[![CI](https://github.com/kayal-cyber/exposure-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/exposure-triage/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/exposure-triage?style=social)](https://github.com/kayal-cyber/exposure-triage)

> Turn nmap XML and masscan output into a ranked, grouped manual-testing
> queue, using only what the scan actually observed.

A large scan dump is not a work list. `exposure-triage` reads the scan
files you already have, applies a transparent rule table to each open
service (port, service name, product string, TLS tunnel flag, NSE script
output), and prints a queue grouped by host so each host is visited once,
with the highest-priority services first. Every item carries its rule IDs,
the evidence it fired on, a manual check to run, and a hardening fix.

## Why another tool?

Banner-to-CVE matching produces long lists of claims a version string
cannot support, and plain service inventories leave the prioritisation to
a spreadsheet. `exposure-triage` is deliberately banner-evidence-only: it
never claims a service is flawed or open to anonymous access from a
banner, it ranks services into a manual-check queue instead, and every
item shows why it ranked there so a reviewer can disagree with the rule
table and say so. The table itself ships as data you can edit: `--rules`
loads a JSON file that adds rules or replaces built-in ones by id, and
`--list-rules`/`--explain` print the effective table. `--diff-against`
diffs the ranked queue itself against a baseline scan, so "which P1s are
new since last month?" is one command. It also merges nmap and masscan
runs (either format, repeated rows collapsed) into one queue, which
single-format viewers do not do for you.

## Features

- Parsers for nmap XML (`-oX`), masscan XML, and masscan JSON (array,
  JSON-lines, or a single record object). Format is detected from file
  content, not the extension, and several files can be triaged in one run.
- Rule table covering control planes (Docker, Kubernetes, etcd, Jenkins),
  data stores (MongoDB, Redis, Elasticsearch, SQL databases), remote
  management (RDP, VNC, WinRM, IPMI, SSH), directory/network services
  (LDAP, SMB, DNS, SNMP), and cleartext/legacy services (FTP, Telnet,
  r-services, plain HTTP).
- NSE script evidence handled carefully: `ftp-anon` only boosts an FTP
  row (plain FTP or FTPS) when the output does not say login is *not*
  allowed, SMB signing scripts (`smb-security-mode`,
  `smb2-security-mode`) only boost an SMB row when signing is reported
  *not required* or *disabled*, `smb-protocols` boosts an SMB row only
  when it lists the SMBv1 dialect (NT LM 0.12), `ssl-enum-ciphers`
  boosts a row only when its least cipher strength grade is D, E, or F,
  `vuln` scripts whose state line reads "NOT VULNERABLE" are ignored,
  and the rest merge into one note listing CVE identifiers instead of
  one row per script.
- TLS tunnel flag respected: FTPS and other `tunnel="ssl"` services do
  not fire the cleartext FTP, HTTP, POP3, IMAP, plain-LDAP, or SMTP
  rules.
- Human queue grouped by host, subnet, priority, or category, opening with
  a verdict line ("4 item(s) need attention now (at P2 or higher; ...)"),
  then evidence, why, check, and fix per item; CSV export with blank
  `done`/`tester`/`notes`/`checked_date` columns; `--json` for pipelines.
- Editable rule table: `--rules FILE` (repeatable) loads JSON rules in the
  same fields as the built-in table (`id`, `category`, `score`, `reason`,
  `check`, `fix`, plus `ports`, `port_ranges`, `http_ports`, `services`,
  `product_patterns`, `protocols`, `skip_if_tls`). A rule whose `id`
  matches a built-in rule replaces it; other ids are added.
  `--list-rules` prints the effective table and `--explain RULE-ID` prints
  one rule's match fields, reason, check, and fix. Invalid rule files fail
  with one error naming the field and value, exit 2.
- Queue diff against a baseline scan: `--diff-against FILE` (repeatable)
  builds the baseline queue with the same rules and context, then shows
  only items that are new or changed (priority, score, category, or primary
  rule differs for the same host/port/protocol), labelled with the baseline
  priority/score. Unchanged items are counted and hidden; baseline-only
  items are counted as removed.
- Malformed hosts/ports produce one parse warning each and are skipped,
  never counted as open services. A file that is not recognisable scan
  output fails with one error and exit code 2.
- No network access. The tool only reads files you point it at.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/exposure-triage
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/exposure-triage
cd exposure-triage
pip install .
```

## Usage

Quick start from a clone (synthetic fixture, so you can see a queue in
about 30 seconds without a scan of your own):

```bash
pip install .
exposure-triage tests/fixtures/example-nmap.xml
```

```bash
# Triage one nmap XML file (human-readable queue, grouped by host)
exposure-triage scan.xml

# Only what is new or changed since a baseline scan
exposure-triage --diff-against last-month.xml scan.xml

# Your own rule table: add/replace rules from a JSON file, inspect it
exposure-triage --rules my-rules.json scan.xml
exposure-triage --rules my-rules.json --list-rules
exposure-triage --explain CP-DOCKER-API

# Combine formats in one queue; overlapping rows are collapsed
exposure-triage nmap.xml masscan.json masscan.xml

# JSON output for scripts (stdout stays pure JSON)
exposure-triage --json scan.xml

# CSV worklist with tester tick-box columns
exposure-triage --csv queue.csv scan.xml

# Only the top of the queue, only data stores, top 20 items
exposure-triage --min-priority P2 --category data-store --limit 20 scan.xml

# State the exposure context explicitly instead of assuming it from addresses
exposure-triage --context external scan.xml
exposure-triage --internal scan.xml

exposure-triage --help     # full option list
exposure-triage --version
```

### How ranking works

Each matched rule has a base score. The item score starts from the
strongest rule, adds a small bonus when several rules match the same
service, and adjusts for context: sensitive categories (control plane,
data store, remote management, cleartext/legacy) score higher when the
host is external than internal. With `--context auto` (the default) the
context is assumed from the address — public addresses count as external,
non-public ones as internal — and every affected item says so in its
reason text. Rules are restricted to the transports the service actually
uses (SSH, MySQL and Docker do not fire on UDP rows; memcached, DNS and
Kerberos legitimately run over UDP). UDP `open|filtered` rows are kept
but scored down and labelled unconfirmed; TCP `open|filtered` rows are
treated as unconfirmed and skipped. Bands: P1 from 90, P2 from 65, P3
from 35, otherwise P4. Services no rule matches still appear as P4 rows
(`TLS-SERVICE` when the scan shows a TLS tunnel, otherwise
`OTHER-SERVICE`) so nothing open is silently dropped.

### Editing the rule table

`--rules FILE` takes a JSON list of rule objects (or `{"rules": [...]}`).
Required per rule: `id`, `category`, `score` (0-100), `reason`, `check`,
`fix`. Optional match fields: `ports`, `port_ranges` (`[[low, high]]`),
`http_ports`, `services`, `product_patterns` (case-insensitive regexes
searched in the product string), `protocols` (`tcp`/`udp`/`sctp`, default
any), `skip_if_tls` (default false). `base_score`, `manual_check`, and
`remediation` are accepted as aliases for `score`, `check`, and `fix`. A
rule needs at least one match field. Example:

```json
[
  {
    "id": "CUSTOM-FROB",
    "category": "data-store",
    "score": 88,
    "reason": "Product matches the Frobnicate store our estate runs.",
    "check": "Manually confirm Frobnicate authentication with the owner.",
    "fix": "Require authentication and bind Frobnicate to app hosts only.",
    "ports": [9999],
    "services": ["frobnicate"],
    "product_patterns": ["\\bfrobnicate\\b"],
    "protocols": ["tcp"]
  }
]
```

Matching still follows the built-in semantics: a probed service identity
(`method="probed"`, conf >= 8) wins over the bare port except on the
`http_ports` a rule lists for it, and TLS-tunnelled rows skip
`skip_if_tls` rules. A rule file is local input you wrote yourself; its
regexes run against scan banner text on your machine only.

### Exit codes

- `0` — no queued item at or above the `--fail-on` priority (default P2).
- `1` — at least one queued item at or above that priority.
- `2` — usage error, unreadable input, or a file that is not recognisable
  nmap/masscan output.

## Example output

Real output from this tool on the synthetic fixture in
`tests/fixtures/example-nmap.xml` (RFC 5737 addresses, `.test` names);
exit code is 1 because P1/P2 items are queued.

```text
4 item(s) need attention now (at P2 or higher; 6 queued in total).
Banner-evidence queue: a listed service is a reason to look manually, not proof of a flaw. Confirm each item with owner-approved methods.

Inputs: tests/fixtures/example-nmap.xml (nmap-xml)
Hosts seen: 3 (down: 0, malformed: 0)
Open services considered: 6 (duplicates collapsed: 0); queued here: 6
Queued by priority: P1=3, P2=1, P3=2

== host 192.0.2.30 (files.example.test) ==
P1 score=100 cleartext-legacy 192.0.2.30:21/tcp ftp - vsftpd 3.0.5 [CL-FTP]
  evidence: 192.0.2.30:21/tcp open; service='ftp'; product='vsftpd'; version='3.0.5'; method='probed'; conf=10; hostnames=files.example.test; from tests/fixtures/example-nmap.xml (nmap-xml)
  matched rules: CL-FTP, SCRIPT-FTP-ANON
  why: Port or product matches FTP without an observed TLS tunnel. NSE script ftp-anon reports anonymous FTP login is allowed; confirm manually whether that is intended. Context assumed: documentation range address (assumed internal; no --context given; pass --external if this range stands in for a public estate).
  check: Manually confirm whether operator accounts traverse this cleartext service, and whether anonymous login is allowed (see script evidence if present).
  fix: Prefer SFTP/FTPS with valid certificates and disable anonymous FTP unless it is an intended public drop.

P2 score=75 directory-network 192.0.2.30:445/tcp microsoft-ds - Microsoft Windows SMB [DN-SMB]
  evidence: 192.0.2.30:445/tcp open; service='microsoft-ds'; product='Microsoft Windows SMB'; method='probed'; conf=10; hostnames=files.example.test; from tests/fixtures/example-nmap.xml (nmap-xml)
  why: Port, service, or product matches SMB file/directory sharing. Context assumed: documentation range address (assumed internal; no --context given; pass --external if this range stands in for a public estate).
  check: Manually confirm SMB signing and whether SMBv1 is disabled, with the owner.
  fix: Require SMB signing, disable SMBv1, and restrict SMB to trusted hosts.

== host 198.51.100.10 (db.example.test) ==
P1 score=100 data-store 198.51.100.10:3306/tcp mysql - MariaDB 10.11.8 (Ubuntu) [DS-MYSQL]
  evidence: 198.51.100.10:3306/tcp open; service='mysql'; product='MariaDB'; version='10.11.8'; extrainfo='Ubuntu'; method='probed'; conf=10; hostnames=db.example.test; from tests/fixtures/example-nmap.xml (nmap-xml)
  why: Port, service, or product matches MySQL or MariaDB. Context assumed: documentation range address (assumed internal; no --context given; pass --external if this range stands in for a public estate).
  check: Manually confirm authentication, bind address, and remote-root policy with the database owner.
  fix: Bind to application hosts or a private network, require TLS for remote connections, and remove remote root access.

P3 score=55 remote-management 198.51.100.10:22/tcp ssh - OpenSSH 9.6p1 Ubuntu [RM-SSH]
  evidence: 198.51.100.10:22/tcp open; service='ssh'; product='OpenSSH'; version='9.6p1 Ubuntu'; method='probed'; conf=10; hostnames=db.example.test; from tests/fixtures/example-nmap.xml (nmap-xml)
  why: Port, service, or product matches SSH remote administration. Context assumed: documentation range address (assumed internal; no --context given; pass --external if this range stands in for a public estate).
  check: Manually confirm key-based login policy, root-login setting, and source restrictions with the owner (review config/logs, not password guesses).
  fix: Prefer key-only authentication, disable direct root login, and restrict SSH sources where practical.

== host 198.51.100.11 (ci.example.test) ==
P1 score=100 control-plane 198.51.100.11:2375/tcp docker - Docker [CP-DOCKER-API]
  evidence: 198.51.100.11:2375/tcp open; service='docker'; product='Docker'; method='probed'; conf=10; hostnames=ci.example.test; from tests/fixtures/example-nmap.xml (nmap-xml)
  why: Port or product matches a container engine API (Docker). Context assumed: documentation range address (assumed internal; no --context given; pass --external if this range stands in for a public estate).
  check: Manually confirm authentication and TLS on the API, and whether it needs to be reachable beyond a management network.
  fix: Bind the API to localhost or a management segment, require TLS with client certificates, and firewall it from untrusted networks.

P3 score=50 cleartext-legacy 198.51.100.11:80/tcp http - nginx 1.24.0 [CL-HTTP]
  evidence: 198.51.100.11:80/tcp open; service='http'; product='nginx'; version='1.24.0'; method='probed'; conf=10; hostnames=ci.example.test; from tests/fixtures/example-nmap.xml (nmap-xml)
  why: Port, service, or product matches plain HTTP without an observed TLS tunnel. Context assumed: documentation range address (assumed internal; no --context given; pass --external if this range stands in for a public estate).
  check: Manually confirm no credentials or sensitive data cross this cleartext service, and whether it should redirect to HTTPS.
  fix: Serve the application over HTTPS and redirect or close the plain-HTTP listener.

Scan files are sensitive client data: keep them out of version control.
```

Note the RFC 5737 fixture addresses are documentation ranges, so context
is assumed internal and labelled as such in every item. Pass
`--external` when the scan covered a public estate behind NAT, where
address-based context would mislead.

Against a baseline scan (`--diff-against base.xml`), the same queue shrinks
to what changed. Real output on two small synthetic scans where MySQL is
new and port 443 dropped from HTTPS to plain HTTP:

```bash
$ exposure-triage --internal --diff-against base.xml cur.xml
```

```text
1 item(s) need attention now (at P2 or higher; 2 queued in total).
Banner-evidence queue: a listed service is a reason to look manually, not proof of a flaw. Confirm each item with owner-approved methods.

Inputs: cur.xml (nmap-xml)
Diff against: base.xml; baseline queue: 2 item(s); showing 1 new and 1 changed, 1 unchanged hidden, 0 baseline-only.
Hosts seen: 1 (down: 0, malformed: 0)
Open services considered: 3 (duplicates collapsed: 0); queued here: 2
Queued by priority: P1=1, P3=1

== host 192.0.2.10 ==
P1 score=100 data-store 192.0.2.10:3306/tcp mysql - MariaDB [DS-MYSQL]
  evidence: 192.0.2.10:3306/tcp open; service='mysql'; product='MariaDB'; method='probed'; conf=10; from cur.xml (nmap-xml)
  diff: new since baseline
  why: Port, service, or product matches MySQL or MariaDB.
  check: Manually confirm authentication, bind address, and remote-root policy with the database owner.
  fix: Bind to application hosts or a private network, require TLS for remote connections, and remove remote root access.

P3 score=50 cleartext-legacy 192.0.2.10:443/tcp http - nginx [CL-HTTP]
  evidence: 192.0.2.10:443/tcp open; service='http'; product='nginx'; method='probed'; conf=10; from cur.xml (nmap-xml)
  diff: changed since baseline (was P4 score=20)
  why: Port, service, or product matches plain HTTP without an observed TLS tunnel.
  check: Manually confirm no credentials or sensitive data cross this cleartext service, and whether it should redirect to HTTPS.
  fix: Serve the application over HTTPS and redirect or close the plain-HTTP listener.

Scan files are sensitive client data: keep them out of version control.
```

To see why a rule fired, `--explain` prints its match fields and text:

```bash
$ exposure-triage --explain CP-DOCKER-API
```

```text
CP-DOCKER-API (control-plane, base score 95, built-in)
Matches: ports 2375,2376; services docker; product /\bdocker\b/; protocols tcp
Why it fires: Port or product matches a container engine API (Docker).
Manual check: Manually confirm authentication and TLS on the API, and whether it needs to be reachable beyond a management network.
Fix: Bind the API to localhost or a management segment, require TLS with client certificates, and firewall it from untrusted networks.
Note: a match is a reason to look manually, not proof of a flaw; the score shown on a queue item also reflects context, extra matched rules and script evidence.
```

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests are offline and run against synthetic fixtures in
`tests/fixtures/` built from RFC 5737/RFC 3849 ranges and `.test` names.

## Legal & ethical use

Use this tool only on scan data from systems you own or are explicitly
authorized to test, with written permission from the system owner.
Unauthorized testing may be illegal in your jurisdiction and can cause
harm. The authors accept no responsibility for misuse. When in doubt,
ask the asset owner first and document the authorization and scope
before running anything. Treat scan files as sensitive client data and
keep them out of version control.

## Disclaimer

This software is provided as is, for authorized security testing and
education only. The author takes no responsibility for misuse or damage
resulting from its use. You are responsible for having permission to
test the systems in your scan files and for complying with applicable
laws.

## License

MIT — see [LICENSE](LICENSE).

---

If exposure-triage helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/exposure-triage

Made by [KAYAL](https://github.com/kayal-cyber)
