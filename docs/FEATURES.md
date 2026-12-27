# What Yamori does

[Back to the README](../README.md)

- **Collects** from servers with its own agent, and from firewalls, routers and switches over syslog (UDP, TCP or TLS).
- **Parses** syslog, journald, auditd, access logs of nginx, Apache, Caddy and Traefik, AWS CloudTrail, Windows event logs, Suricata, CEF, JSON and firewall messages (Cisco ASA, FortiGate, Linux netfilter). Lines it cannot parse are kept and counted.
- **Detects** with a Sigma engine written from scratch: 18 string, numeric, network and encoding modifiers, nested conditions, and correlations (`event_count`, `value_count`, `temporal`, `temporal_ordered`) that can build on each other.
- **Tells the story**: alerts that share an address, or an account on a server, become one incident with a graph, a timeline you can replay and a Markdown report.
- **Ships 295 rules** for Windows, Linux, web, mail and FTP servers, your own applications, networks and AWS, mapped to MITRE ATT&CK, such as "successful SSH login after brute force". Rules can be written, tested against stored events and switched off in the browser.
- **Has rule packs**: Basic, Balanced and Wide add none, 1,716 or 3,302 rules of the [SigmaHQ](https://github.com/SigmaHQ/sigma) project. A trial on your own stored events shows how many more alerts a pack would raise. Only rules for logs that arrive are loaded.
- **Works without a server**: `yamori check` and `yamori watch` look at the machine they run on, `yamori scan` at Windows `.evtx` files or copied text logs. Formats are recognized by content.
- **Works from the terminal**: a live view, search, and closing alerts, with JSON output and exit codes for scripts.
- **Fits into your admin panel**: a small window with the open alerts, a JSON address for your own code, and alerts about password guessing against the panel itself.
- **Knows bad addresses**: import any public feed of addresses, domains or file hashes. New log lines are checked as they arrive, stored ones on request.
- **Supports a team**: alerts and incidents have an owner, a status and a work history. Machines, accounts and addresses are ranked by risk.
- **Keeps order**: urgent alerts come first, and hundreds of alerts from one noisy rule share a single row.
- **Investigates**: a search language over all events, with counts per field, searches by network (`src_ip:10.20.0.0/16`) and downloads as CSV or JSON.
- **Notifies** Slack, Mattermost, Discord, Telegram or ntfy, with one message per burst. What cannot be delivered is tried again for a day. Known false alarms can be muted, always with a reason and an end date.
- **Notices silence**: an alert is raised when a server stops sending logs, or when a program forges sshd or sudo entries in the journal.
- **Survives crashes**: the server confirms a batch only after storing it, and recognizes repeats from its agent.
- **Stays small**: one program of about 15 MB, no other services. The size of the database is limited, and an alert is raised before the disk is full.
- **Protects itself**: three roles, Argon2id, two-step login that can be made mandatory, a tamper-evident audit log, and alerts on attacks against its own login page.
- **Speaks** English and Turkish.
