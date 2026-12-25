<img src="docs/logo.svg" alt="" width="96">

# Yamori

[Türkçe](README.tr.md)

Named after the yamori (家守), the small gecko on the walls of Japanese houses, whose name means "protector of the house".

A SIEM in a single Go binary. It collects logs, runs [Sigma](https://sigmahq.io) detection rules on them as they arrive, links related events into attacks, and shows the result live.

![One intrusion, from the first password guess to the AWS account](docs/screens/en/incident.webp)

<table>
  <tr>
    <td width="50%" valign="top"><img src="docs/screens/en/overview.webp" alt="Overview"><br><b>Overview</b><br>What needs you now, and how the last day looked.</td>
    <td width="50%" valign="top"><img src="docs/screens/en/assets.webp" alt="Assets"><br><b>Assets</b><br>Machines, accounts and addresses, ranked by risk.</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><img src="docs/screens/en/coverage.webp" alt="Coverage"><br><b>Coverage</b><br>Which attack techniques the rules can see.</td>
    <td width="50%" valign="top"><img src="docs/screens/en/search.webp" alt="Events"><br><b>Events</b><br>Search every stored log line.</td>
  </tr>
</table>

The screenshots show the demo with its simulated traffic. There is a dark theme too.

## Start

There are no ready-made downloads yet. Build the program with Go 1.27 or newer. It is one file without dependencies, so it can be copied to any Linux server:

```bash
git clone https://github.com/garmoths/yamori.git && cd yamori
```

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o yamori ./cmd/yamori
```

**Was this server attacked?** One command, no installation. It finds the system log, the web server and the audit log by itself and looks at the last day:

```bash
sudo ./yamori check
```

`yamori watch` keeps looking, and `yamori top` shows the same as a full-screen view.

**Watch several servers.** On the machine that will collect everything:

```bash
sudo ./yamori install
```

It looks for logs on the machine, says what is missing, and asks for a password and two more things: whether someone will look at the alerts every day, and where to send messages. Then it sets up the service, a daily backup and its own certificate, and watches the machine it runs on. `yamori install -check` only looks and changes nothing. This prints the one line to run on each other server:

```bash
sudo yamori invite
```

**Only look around.** The demo replays an intrusion about once a minute, on simulated traffic in a temporary directory. It prints a password for http://127.0.0.1:8787 and contacts nothing outside your machine:

```bash
go run ./cmd/yamori demo
```

The installer and the services have only been tested against an imitated system so far, not on a real server.

## What it does

- **Collects** from servers with its own agent, and from firewalls, routers and switches over syslog (UDP, TCP or TLS).
- **Parses** syslog, journald, auditd, nginx access logs, AWS CloudTrail, Windows event logs, JSON and firewall messages (Cisco ASA, FortiGate, Linux netfilter). Lines it cannot parse are kept and counted.
- **Detects** with a Sigma engine written from scratch: 18 string, numeric, network and encoding modifiers, nested conditions, and correlations (`event_count`, `value_count`, `temporal`, `temporal_ordered`) that can build on each other.
- **Tells the story**: alerts that share an address, or an account on a server, become one incident with a graph, a timeline you can replay and a Markdown report.
- **Ships 267 rules** for Windows, Linux, web servers, your own applications, networks and AWS, mapped to MITRE ATT&CK, such as "successful SSH login after brute force". Rules can be written, tested against stored events and switched off in the browser.
- **Has rule packs**: Basic, Balanced and Wide add none, 1,716 or 3,302 rules of the [SigmaHQ](https://github.com/SigmaHQ/sigma) project. A trial on your own stored events shows how many more alerts a pack would raise. Only rules for logs that arrive are loaded.
- **Works without a server**: `yamori check` and `yamori watch` look at the machine they run on, `yamori scan` at Windows `.evtx` files or copied text logs. Formats are recognized by content.
- **Works from the terminal**: a live view, search, and closing alerts, with JSON output and exit codes for scripts.
- **Fits into your admin panel**: a small window with the open alerts, a JSON address for your own code, and alerts about password guessing against the panel itself.
- **Knows bad addresses**: import any public feed of addresses, domains or file hashes. New log lines are checked as they arrive, stored ones on request.
- **Supports a team**: alerts and incidents have an owner, a status and a work history. Machines, accounts and addresses are ranked by risk.
- **Keeps order**: urgent alerts come first, and hundreds of alerts from one noisy rule share a single row.
- **Investigates**: a search language over all events, with counts per field.
- **Notifies** Slack, Mattermost or Discord, with one message per burst. Known false alarms can be muted, always with a reason and an end date.
- **Notices silence**: an alert is raised when a server stops sending logs, or when a program forges sshd or sudo entries in the journal.
- **Survives crashes**: the server confirms a batch only after storing it, and recognizes repeats from its agent.
- **Stays small**: one program of about 15 MB, no other services. The size of the database is limited, and an alert is raised before the disk is full.
- **Protects itself**: three roles, Argon2id, two-step login that can be made mandatory, a tamper-evident audit log, and alerts on attacks against its own login page.
- **Speaks** English and Turkish.

## How it works

```mermaid
flowchart LR
  agent[yamori ship] -->|gzip over HTTPS| ingest[Ingest API]
  device[Network devices] -->|syslog| receive[Receiver] --> parse
  ingest --> parse[Parsers] --> queue[Bounded queue]
  lists[Threat lists] --> enrich
  queue --> enrich[Enrichment] --> sigma[Sigma engine] --> corr[Correlation windows]
  corr --> db[(SQLite)]
  sigma --> db
  corr --> sse[Live stream] --> ui[Browser]
  db --> api[Query API] --> ui
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the design decisions, the threat model and the known limits.

## Measured results

On an Apple M2 with 8 cores, using simulated traffic. [Public attack recordings](#tested-with-public-attack-recordings) follow below.

| What | Result |
|---|---|
| Memory of the server, idle and while it stores 300,000 lines | 33 MB, 63 MB |
| Memory of the server with 3,532 rules, most of them from SigmaHQ | about 145 MB |
| Memory and processor time of an agent that sends those lines | 22 MB, 0.2 s |
| First visit to the interface, and every later one | about 115 KB, only changes |
| Parse and evaluate all rules, one core | about 160,000 events/s |
| The same with 3,340 rules (SigmaHQ and the bundled ones) | about 74,000 events/s |
| HTTP to SQLite, 4 clients, 15 s, acknowledged after storage | about 21,700 events/s, 68 MB of memory |
| The same with a threat list of 100,000 domains | about 20,700 events/s, 89 MB of memory |
| Server killed 10 times with `kill -9` while an agent sends 600,000 lines | none lost, none duplicated |
| Agent killed 25 times with `kill -9` while it reads 100,000 journal entries (imitated `journalctl`) | none lost, none duplicated |
| Syslog over TCP, 200,000 messages | all stored |
| Syslog over UDP, 50,000 messages at 10,000/s | all stored |
| Syslog over UDP, 200,000 messages at 100,000/s | 10,000 lost, all of them counted and reported |
| Search on an indexed field, 382,000 events | 16 ms |
| Free text search with no match, 382,000 events | 1.8 s |
| False positives in 100,000 simulated benign events | 0 |

The false positive figure only covers traffic from the bundled simulator. Expect to tune rules on real logs.

### Tested with public attack recordings

The recordings are Windows event logs, each made while an attack technique ran. They were checked with the bundled rules and the 3,302 rules of SigmaHQ release r2026-07-01. None of that data is part of this repository. A recording counts as found when at least one alert has medium severity or higher.

**Recordings that were read while writing the rules.** This shows that known gaps were closed, not how well the rules generalise.

| Collection | Before | Now | Bundled rules alone |
|---|---|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), 278 files | 201 (72%) | 269 (97%) | 209 (75%) |
| [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack), 290 files | 151 (52%) | 278 (96%) | 223 (77%) |

**Recordings nobody had looked at.** Each number is the first attempt, before any rule was adjusted to that data. This is the figure to expect on new attacks.

| Collection | Found | Without "log cleared" alerts |
|---|---|---|
| Half of EVTX-to-MITRE-Attack, after the first round of rules | 109 of 147 (74%) | not counted |
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), 70 small recordings, second round | 67 (96%) | 65 (93%) |
| DeepBlueCLI and YamatoSecurity samples, 32 files, third round | 29 (91%) | 24 (75%) |
| OTRF, 12 larger recordings, final rules | 12 | 12 |

The last column matters because many authors empty the log before they start recording. That alert is correct but says nothing about the attack.

What these numbers do not say:

- An alert means that some rule fired, not that it named the technique. On the 67 unseen OTRF recordings that are filed under a tactic, an alert named that tactic in 55.
- Not every recording contains an attack. Some hold a health report, a protection being switched on or an ordinary login. No rule was written for those, so 100% is not a goal.
- 114 unseen recordings from test labs are few. They cannot prove a rate such as 99%.

**False alarms.** Two ordinary test machines from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) on which nobody attacked anything. The first count came before any rule was adjusted to the server logs.

| Machine | Records | First count | After tuning | Bundled rules alone |
|---|---|---|---|---|
| Windows Server 2022 | 242,133 | 17 alerts | 3 | 14, then 0 |
| Windows 7 | 130,028 | 29 alerts | 24 | 12, then 7 |

The figures after tuning come from the logs that were used for tuning, so expect something closer to the first count on a new machine. The server is a fresh, mostly idle machine without a domain, and its security log spans about two hours. A busy server and a domain controller were not measured. Tuning cost one of 568 recordings: a Defender service set to its default start type, which an ordinary update does in exactly the same way. On the simulated web traffic, one community rule raised 4,915 false alarms in 100,000 events.

**Reader and engine.** All 3,302 rules load. The `.evtx` reader read 423,113 records without an error, after these logs had exposed one: it failed on records written without a template. On the first collection, 433,854 field values were compared with the `evtx` library and differ only in how dates are written. Of 2,434 rules compared with pySigma and SQLite, 2,430 agree on every event. The other four were examined by hand and come from the comparison: SQLite compares text case-sensitively, does not treat the text `3389` as the number, and sees lists as JSON text.

## Use it from the terminal

```bash
yamori connect https://siem.example.com:8787
```

This signs in once and stores a key that lasts 90 days, never the password. Then:

| Command | What it does |
|---|---|
| `yamori top` | All open alerts, live. Enter shows the evidence, `r` resolves, `f` marks a false alarm, `/` searches |
| `yamori status` | A short summary. Ends with exit code 3 while a critical alert is open |
| `yamori alerts -level high` | Lists alerts |
| `yamori show 3fa9c1d2` | One alert with its evidence |
| `yamori close -false-alarm -note "backup job" 3fa9c1d2` | Closes alerts |
| `yamori search 'user:root sshd'` | Searches events |

Every listing takes `-json`. Scripts can set `YAMORI_URL`, `YAMORI_KEY` and `YAMORI_PIN` instead of connecting. With `LANG=tr_TR.UTF-8` or `YAMORI_LANG=tr` the terminal speaks Turkish.

## Connect your admin panel

The Connections page creates what each way needs and shows the code to paste:

- **Show Yamori in the panel.** One line of HTML adds a small window with the open alerts. Only the sites you name may show it. Its key is visible to everyone who sees that page, so it gives numbers and alert titles and nothing else.
- **Report the panel's logins.** A short function for PHP, Node.js or Python sends each login. Yamori then warns about password guessing, attacks on one account from many addresses, and a login that follows them.
- **Read alerts from your own code** at `/api/v1/status`:

```bash
curl -H "Authorization: Bearer $YAMORI_KEY" https://siem.example.com:8787/api/v1/status
```

Web logs of WordPress and other login pages are watched without any of this.

## Set it up by hand

`yamori install` does the following for you on Linux with systemd.

```bash
go build -o bin/yamori ./cmd/yamori
```

```bash
./bin/yamori serve -addr 0.0.0.0:8787 -tls-cert cert.pem -tls-key key.pem
```

The server prints a setup code. Open its address in a browser and use the code to create the first administrator. With `-tls-auto` instead of the two certificate options, the server makes its own certificate. Browsers warn about it once, agents and the terminal check its key.

Two ways to keep it running:

- [deploy/systemd/yamori.service](deploy/systemd/yamori.service), a service without root rights
- [deploy/compose.yml](deploy/compose.yml), containers behind Caddy, which obtains the certificate

**Connect servers.** The Log sources page shows one command that downloads the program from your server, finds the logs and starts the agent. The server hands out its own program. For machines with another processor, put for example `yamori-linux-arm64` into `downloads` below the data directory. On a machine without systemd, or only for a while, this sends logs until you stop it:

```bash
yamori join -here https://siem.example.com:8787 CODE
```

By hand it looks like this, with the token in `YAMORI_TOKEN`:

```bash
./yamori ship -url https://siem.example.com:8787 -format syslog /var/log/auth.log
```

```bash
./yamori ship -url https://siem.example.com:8787 -journal
```

Use one token per server and give it the server's name: the name identifies the machine when a log line does not, and the alert about a silent server is tied to it.

**Connect network devices** by adding these options to `yamori serve`, then point the syslog output of the devices at that port. Syslog has no sign-in, so only the networks you name may send:

```bash
./bin/yamori serve -addr 0.0.0.0:8787 -tls-cert cert.pem -tls-key key.pem -syslog-addr 0.0.0.0:5514 -syslog-allow 10.0.5.0/24
```

`-syslog-tls-addr` does the same over TLS. The Log sources page lists every device, and also addresses that were refused.

CloudTrail delivers files with many records each. Split them into lines and ship the result with `-format cloudtrail`:

```bash
jq -c '.Records[]' cloudtrail-file.json >> /var/spool/yamori/cloudtrail.json
```

**Connect Windows machines** with a forwarder that writes JSON, such as Winlogbeat or NXLog, and ship its output file with `-format windows`. Sysmon events are recognized too. There is no Windows service for the agent yet.

**Choose a rule pack** on the Rules page, or with `yamori install -pack balanced`. The server downloads the SigmaHQ rules from GitHub (3 MB) and accepts only the release this version was tested with. They have their own license, the Detection Rule License 1.1. A server without internet access takes the file `sigma_all_rules.zip` of release r2026-07-01 as `rules/sigmahq-r2026-07-01.zip` below its data directory.

**Add other rules** by naming a directory or .zip file. A rule that Yamori cannot use is reported and left out:

```bash
./bin/yamori serve -extra-rules sigma_all_rules.zip
```

The same option works for `yamori scan`, which checks logs copied from a suspicious machine:

```bash
./bin/yamori scan -extra-rules sigma_all_rules.zip /evidence/logs
```

**Add threat lists** on the Threat lists page, or from a scheduled job. A download that contains no usable entry leaves the old list in place:

```bash
curl -fsS https://example.com/feed.txt | yamori threat import -data /var/lib/yamori -name feed
```

**Get messages and require two-step login** on the Settings page. If someone loses the phone, an admin can reset it on the Users page, or run `yamori user reset-mfa -name <user>` on the server.

**Back up** while the server runs. The copy includes the keys, so store it as carefully as the original:

```bash
./bin/yamori backup -data data -to /mnt/backup/yamori-today
```

**Monitor Yamori itself** with `-metrics-addr 127.0.0.1:9187`, which serves Prometheus metrics. They need no sign-in, so keep that address private.

**When something does not work,** ask on that machine. It checks services, connection, key, clock, disk and backup, and says what to do:

```bash
sudo yamori doctor
```

**Update** the server by copying the new program to it and running `sudo ./yamori install` again. Data and settings stay. Then run this on the other machines. It takes the program from your server and goes back to the old one if the new one does not start:

```bash
sudo yamori update
```

**Storage.** Events are kept for 30 days (`-retention`) and up to 10 GB (`-max-size`), whichever comes first. That is roughly 24 million log lines. Settings show how much is in use. Alerts are not affected.

`-rules <dir>` loads your own rules instead of the bundled ones, and `kill -HUP` reloads them. If a file is invalid, the running rules stay active.

## Development

`sh deploy/release.sh` builds the program for all systems with checksums. [CHANGELOG.md](CHANGELOG.md) lists the versions, [SECURITY.md](SECURITY.md) says how to report a weakness.

```bash
go test -race ./...
```

```bash
node --test web/*.mjs
```

One test requires every alerting rule to fire on the simulated intrusion, so a rule cannot be added without an example that triggers it. The rules about Yamori itself are tested against a running server, those about web logins with written examples. The installation script runs in the tests with the real `curl` and `sh`, on an imitated system. The parsers, the `.evtx` reader, the rule compiler, the search language and the threat list reader are fuzzed in CI. While you work on the interface, `yamori demo -web web/static` serves it from disk.
