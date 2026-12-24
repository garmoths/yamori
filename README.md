# Nazar

A small SIEM in a single Go binary. It collects logs, runs [Sigma](https://sigmahq.io) detection rules on them as they arrive, links related events into attacks, and shows the result live.

![One intrusion, from the first password guess to the AWS account](docs/incidents.jpg)

## Try it

Requires Go 1.27 or newer.

```bash
go run ./cmd/nazar demo
```

The command prints a password for the `admin` account. Open http://127.0.0.1:8787. The demo fills a temporary directory with a day of simulated traffic, then replays an intrusion about once a minute. Nothing outside your machine is contacted.

## What it does

- **Parses** syslog, journald, auditd, nginx access logs, AWS CloudTrail and JSON. Lines it cannot parse are kept and counted.
- **Detects** with a Sigma engine written from scratch: 18 string, numeric, network and encoding modifiers, nested conditions, and correlations (`event_count`, `value_count`, `temporal`, `temporal_ordered`) that can build on each other.
- **Tells the story**: alerts that share an address, or an account on a server, become one incident with a timeline and a Markdown report.
- **Ships 39 rules** mapped to MITRE ATT&CK, such as "successful SSH login after brute force".
- **Investigates**: a search language, alert triage with notes, and a backtest that runs a draft rule against stored events.
- **Notifies** Slack, Mattermost or Discord, with one message per burst. Known false alarms can be muted, always with a reason and an end date.
- **Notices silence**: an alert is raised when a server stops sending logs, or when a program forges sshd or sudo entries in the journal.
- **Survives crashes**: the server confirms a batch only after storing it, and recognizes repeats from its agent.
- **Protects itself**: three roles, Argon2id, two-step login, a tamper-evident audit log, and alerts on attacks against its own login page.
- **Speaks** English and Turkish.

## How it works

```mermaid
flowchart LR
  agent[nazar ship] -->|gzip over HTTPS| ingest[Ingest API]
  ingest --> parse[Parsers] --> queue[Bounded queue]
  queue --> sigma[Sigma engine] --> corr[Correlation windows]
  corr --> db[(SQLite)]
  sigma --> db
  corr --> sse[Live stream] --> ui[Browser]
  db --> api[Query API] --> ui
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains the design decisions, the threat model and the known limits.

## Measured results

On an Apple M2 with 8 cores, using simulated traffic:

| What | Result |
|---|---|
| Parse and evaluate all rules, one core | about 134,000 events/s |
| HTTP to SQLite, 4 clients, 15 s, acknowledged after storage | about 22,000 events/s, 67 MB of memory |
| Server killed 10 times with `kill -9` while an agent sends 600,000 lines | none lost, none duplicated |
| Search on an indexed field, 382,000 events | 16 ms |
| Free text search with no match, 382,000 events | 1.8 s |
| False positives in 100,000 simulated benign events | 0 |

The false positive figure only covers traffic from the bundled simulator. Expect to tune rules on real logs.

## Run it for real

```bash
go build -o bin/nazar ./cmd/nazar
```

```bash
./bin/nazar user add -name admin -role admin
```

```bash
./bin/nazar serve -addr 0.0.0.0:8787 -tls-cert cert.pem -tls-key key.pem
```

Create an ingest token on the Admin page. On each server, put it in `NAZAR_TOKEN` and follow the log files:

```bash
./nazar ship -url https://siem.example.com:8787 -format syslog /var/log/auth.log
```

Logs other than files:

```bash
journalctl -f -o json >> /var/spool/nazar/journal.json
```

```bash
jq -c '.Records[]' cloudtrail-file.json >> /var/spool/nazar/cloudtrail.json
```

Ship these with `-format journald` and `-format cloudtrail`. Use one token per server and give it the server's name: the name identifies the machine when a log line does not, and the alert about a silent server is tied to it.

Turn on two-step login on your account page (click your name). If someone loses the phone, an admin can reset it on the Admin page, or run `nazar user reset-mfa -name <user>` on the server.

Back up `audit.key` and `secret.key` together with the database, but store them separately from it.

To get messages, put the webhook address in a file that only Nazar can read and start the server with `-webhook-file <file>`.

`-rules <dir>` loads your own rules instead of the bundled ones, and `kill -HUP` reloads them. If a file is invalid, the running rules stay active.

## Development

```bash
go test -race ./...
```

```bash
node --test web/report_test.mjs
```

One test requires every alerting rule to fire on the simulated intrusion, so a rule cannot be added without an example that triggers it. The three rules about Nazar itself are tested against a running server. The parsers, the rule compiler and the search language are fuzzed in CI.
