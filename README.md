<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/gecko-dark.webp">
    <img src="docs/gecko-light.webp" alt="A gecko made of characters, walking" width="460">
  </picture>
</p>

# Yamori

**A SIEM in one file, for teams without a security team.** It reads your server logs, links related alerts into one attack story, and tells you what to do next.

[Türkçe](README.tr.md)

![One intrusion, from the first password guess to the AWS account](docs/incident-en.webp)

The screenshot shows the demo with its simulated traffic. There is a dark theme too.

## Try the demo

On a Mac with Apple silicon:

```bash
curl -fL -o yamori https://github.com/garmoths/yamori/releases/latest/download/yamori-darwin-arm64 && chmod +x yamori && ./yamori demo
```

On Linux (for ARM, replace `amd64` with `arm64`):

```bash
curl -fL -o yamori https://github.com/garmoths/yamori/releases/latest/download/yamori-linux-amd64 && chmod +x yamori && ./yamori demo
```

The [releases page](https://github.com/garmoths/yamori/releases) also has a program for Windows, and checksums. With Go 1.27 or newer you can build it yourself:

```bash
git clone https://github.com/garmoths/yamori.git && cd yamori && go run ./cmd/yamori demo
```

Open http://127.0.0.1:8787 and sign in with the password it prints. The demo replays an intrusion about once a minute, on simulated traffic in a temporary directory. It contacts nothing outside your machine.

## Why Yamori

Most security monitoring products want servers of their own and a specialist. Yamori was written for small teams:

- **One program, about 15 MB.** No separate database, no other services.
- **Small.** The server uses about 33 MB of memory when idle.
- **Says what to do.** Every incident comes with next steps, not just an alert.
- **Speaks** English and Turkish, in the browser and in the terminal.

## What it does

- **Collects and parses** logs of Linux, Windows, web, mail and FTP servers, AWS CloudTrail, Suricata and firewalls.
- **Detects** with [Sigma](https://sigmahq.io) rules: 295 are included, mapped to MITRE ATT&CK, and up to 3,302 more come from [SigmaHQ](https://github.com/SigmaHQ/sigma).
- **Tells the story**: related alerts become one incident with a graph, a timeline you can replay and a report.
- **Investigates**: a search language over all events, with downloads as CSV or JSON.
- **Notifies** Slack, Mattermost, Discord, Telegram or ntfy.
- **Notices silence**: an alert is raised when a server stops sending logs.

[All features](docs/FEATURES.md)

## Use it on a server

The Linux download above is one file without dependencies. Copy it to the server, or download it there.

**Was this server attacked?** One command, no installation. It finds the system log, the web server and the audit log by itself and looks at the last day. It needs `sudo` to read those logs:

```bash
sudo ./yamori check
```

`yamori watch` keeps looking, and `yamori top` shows the same as a full-screen view.

**Watch several servers.** `sudo ./yamori install` sets up the machine that collects everything, and `sudo yamori invite` prints the one line to run on each other server. See [Setup](docs/SETUP.md).

## Status

Yamori is in development. The installer and the services have only been tested against an imitated system so far, not on a real server. There is no Windows service for the agent yet.

On 114 public attack recordings nobody had looked at while writing the rules, it raised an alert for 108 on the first attempt, or 101 (89%) without counting "log cleared" alerts. On a Windows Server 2022 that nobody attacked, 242,133 records gave 17 false alarms at first, and 3 after tuning. [Measured results](docs/RESULTS.md) has the details, and what these numbers do not say.

## Documentation

- [Setup](docs/SETUP.md): install, connect servers and network devices, rule packs, backup, updates, your admin panel
- [Terminal](docs/TERMINAL.md): live view, search and closing alerts from the command line
- [Architecture](docs/ARCHITECTURE.md): design decisions, the threat model and the known limits
- [Changelog](CHANGELOG.md) and [how to report a weakness](SECURITY.md)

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

## Development

`sh deploy/release.sh` builds the program for all systems with checksums.

```bash
go test -race ./...
```

```bash
node --test web/*.mjs
```

One test requires every alerting rule to fire on the simulated intrusion, so a rule cannot be added without an example that triggers it. The rules about Yamori itself are tested against a running server, those about web logins with written examples. The installation script runs in the tests with the real `curl` and `sh`, on an imitated system. The parsers, the `.evtx` reader, the rule compiler, the search language and the threat list reader are fuzzed in CI. While you work on the interface, `yamori demo -web web/static` serves it from disk.

## License

[Apache License 2.0](LICENSE). The rules of SigmaHQ are not part of Yamori. They are downloaded only if you choose a pack, and have their own license, the Detection Rule License 1.1.

## The name

The yamori (家守) is the small gecko on the walls of Japanese houses. Its name means "protector of the house".
