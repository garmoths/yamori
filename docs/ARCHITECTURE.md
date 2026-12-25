# Architecture

## Decisions

**One consumer for detection.** Parsing runs in parallel on request goroutines. Detection and storage run on one goroutine, because ordered correlation needs events in order. One core evaluates about 160,000 events/s and the full path to SQLite handles about 21,700, so detection is not the bottleneck.

**Refuse instead of dropping.** The queue is bounded. When it is full the server answers 429 for the whole batch and the agent retries it. An attacker who floods the system can delay events but cannot make it silently skip them.

**Confirm after storing, then skip repeats.** The server answers 202 only when a batch is on disk, and the agent moves its saved position only after that answer. A crash therefore repeats lines instead of losing them. Each request names the file and byte offset it starts from. The server stores the position in the same transaction as the events and skips anything before it, so repeats do not reach detection either.

**Correlation uses event time.** Windows follow the timestamp in the log, so late batches and replays give the same result. Timestamps more than ten minutes ahead of the server clock are replaced, since a forged future date would otherwise expire every window.

**Ask only the rules that can match.** Checking 3,340 rules one after the other reduced throughput from 160,000 to 12,000 events/s. Most rules need some fixed text to be present, so each is filed under the four bytes of its text that are rarest among all rules. An event is read once, and only rules whose bytes occur in it are evaluated, which gives 74,000 events/s. Rules without such text, for example pure regular expressions, are always evaluated. A test with random rules and events requires the same answer as asking every rule, and 57,364 real and simulated events gave identical results.

**Community rules may fail, own rules may not.** An invalid file in `-rules` stops the start, because it would leave a gap that nobody notices. Files in `-extra-rules` are written by others and change without our doing, so a bad one is logged and left out.

**A pack loads only what can match.** 2,571 of the 3,302 SigmaHQ rules are for Windows and useless on a Linux server. Each event is assigned to one of six areas by its product and category, and a new area triggers a reload two seconds later. An event in that gap is checked by the bundled rules only. The alternative, loading everything, costs memory on every small server for a case that happens once per area.

**The rule release is pinned by its checksum.** Rules decide what a server notices, so whoever could change the download could switch detection off without a trace. The price is that new community rules arrive with a new version of the program. Until the new file is there, the previous one stays in use.

**Late events get their own window.** A window follows the newest event. An event that is too old for it opens a second one, so a machine that delivers its logs late, or one with a clock that runs ahead, cannot make the engine blind to the rest.

**One set of names for Windows.** The same act appears in different places: a registry change as Sysmon 13 or Security 4657, a script as PowerShell 4104 or 800. The parser gives them the field names of Sysmon, so that one rule covers all of them.

**Rules describe behaviour.** No Windows rule depends on a host, account or path that only one recording has. A few name well-known attack tools, since those names do appear in real attacks. Each rule comes with an example in `rules/testdata` that it must recognise.

**Own `.evtx` reader.** The format is binary XML with templates that refer to each other by offset. Nesting and the number of elements per record are limited, so a crafted file cannot loop or fill memory. A damaged record is counted and skipped, and the rest of the file is still read.

**Bounded state.** Each correlation tracks at most 50,000 groups and evicts the least recently used. A window never stores more entries than the rule's threshold. Someone who rotates source addresses can push out old groups but cannot exhaust memory.

**One alert per attack.** After a correlation fires for a group it stays quiet for one timespan. Repeats of a plain rule on the same address, user and host within ten minutes raise a counter.

**Incidents are computed when read.** Alerts are linked by source address, or by an account on a host, with at most one hour between them. An alert that names only a host joins whatever else happens there. Sharing only a user name is not enough, because `root` exists everywhere. Nothing is stored, so the linking can be improved later and applies to old alerts too. The cost is that one attacker who changes address and account appears as two incidents.

**Mutes hide alerts, not events.** They apply after detection, so correlations still see the muted activity. Each one needs a reason, ends after at most 90 days and counts what it hid.

**Silence is a signal.** Agents send a heartbeat every 30 seconds, because a quiet log file and a stopped agent look the same otherwise. After five minutes without one, an alert is raised once and tied to that server.

**Enrichment happens before detection.** Threat list matches become ordinary fields, so a normal Sigma rule raises the alert and other rules can use them. Fields with these names are removed from incoming logs first, so a sender cannot fake a match. A domain entry also covers its subdomains, and private networks are never accepted into a list, since one bad feed line would otherwise flag everything. A lookup among 100,000 entries costs about 1 µs per event.

**Audit records are joined while they arrive.** Linux writes one command as several records, and only one of them names the account. The last 8,192 calls are remembered and their account, program and process are added to the other records of the same call.

**The journal is read with a cursor.** `yamori ship -journal` runs `journalctl` and stores its cursor with the position, so entries written while the agent was stopped are sent when it returns.

**Syslog is accepted, but not trusted.** Network devices cannot run an agent, and syslog has neither a sign-in nor confirmations. Only named networks may send, and every event carries the address it came from. Over TCP a full queue makes the sender wait. Over UDP that is impossible, so messages that must be dropped are counted and raise an alert.

**The first administrator needs a setup code.** It is printed on the server's console. Without it, whoever finds a fresh server first would own it.

**One engine, with or without a server.** `yamori check`, `watch` and `top` run the same parsers, rules and correlations in memory. Nothing is installed or stored, which makes a first look at a suspicious machine cheap. A big file is entered by binary search near the wanted time instead of being read from the start.

**The server's key is the trust anchor.** Most small servers have no domain, so `-tls-auto` creates a certificate. Turning off verification would be the easy way out. Instead, agents, the terminal and the installation command compare the public key with a pinned one. The certificate is renewed by itself and the key stays, so pins remain valid. A damaged key file stops the start, because silently creating another key would lock out every agent.

**Machines join with a code, not with a token.** The command that people copy into chats and tickets holds a code that ends after an hour and a set number of machines. The machine exchanges it for its own token. Joining again replaces the old token, so no false alert about a silent server follows.

**Keys can do less than people.** An API key never administers, cannot create further keys, and has at most the rights its owner has now, not those from the day it was made. Blocking the owner blocks the key.

**A panel gets its own, smallest role.** A key inside a web page is public to everyone who sees that page. The `status` role therefore reads one address that returns counts and rule titles, without addresses, accounts or log text. The key stands after the `#`, which browsers do not send, so it does not end up in access logs. Only the widget page may be framed, and only by sites an administrator has named.

**Log text is cleaned before it reaches the terminal.** An attacker chooses user names and URLs. Control characters and invisible direction marks in them could otherwise recolour, hide or retitle what the operator sees.

**The disk has a budget.** Time alone does not limit storage, because a noisy day can bring more than a quiet month. Every minute the space in use is compared with `-max-size`, and the oldest events go first. The file itself does not shrink, since SQLite uses freed pages again and a rewrite would need twice the space. If something else fills the disk, an alert comes at 5 % free, while it can still be stored.

**Updates are pulled, never pushed.** A server that could replace the program on every machine would be the best target in the network. An administrator starts `yamori update` on the machine itself. It takes the program over the pinned connection, starts it once, keeps the old one until the service runs, and otherwise restores it.

**The agent steps back.** Its service has the lowest priority for processor and disk and a hard memory limit, so a fault in it cannot slow down the machine it protects.

**Lists are folded by rule.** Four or more open alerts of one rule share a row, and the most severe come first. In a test with community rules, one rule raised 987 of 995 incidents and buried six critical ones.

**Unknown rule features are errors.** A modifier the engine does not support rejects the rule. Ignoring it would leave a rule that looks active and detects something else.

**SQLite, with no full-text index.** One file is enough for the intended size, and write-ahead logging lets searches run during ingestion. A trigram index was measured on 382,000 events: free text search became about 1,000 times faster, but indexing cost 16 µs per event on top of roughly 40 µs, and the file grew by 26 %. Ingestion matters more here, and searches are normally limited by time and by indexed fields.

**No frontend framework.** Log lines are written by attackers and shown in the browser. All text goes through DOM text nodes, and the content security policy allows no inline script or style. There are no third-party frontend packages to audit.

**Every colour has one job.** Warm colours (red, orange, yellow) mean danger. Blue, which lies opposite of them on the colour wheel, means "you can act here" or "this is chosen", and the greys carry a trace of it, so one critical alert stands out on a full page. Green means fine. The steps were computed in OKLCH, separately for the light and the dark theme: text has a contrast of at least 4.5 to its ground, and the severities stay apart for red-green blind readers. No meaning rests on colour alone: severity also has rising bars and a word. **A key belongs to a control.** A button names its own shortcut with `hot('n')` (`web/static/keys.js`), and the key presses the button that is on screen. So a shortcut cannot do what the page does not offer, rights included. The logo is drawn as dots (`web/static/dots.js`); movement uses the browser's own view transitions and animations (`web/static/motion.js`) and stops when the system asks for less motion.

**The name is data.** `build.Name` is written into the pages by the server and read by `web/static/brand.js`. The lettering is drawn from its letters. The gecko is one drawing, `web/static/mark.svg`, which is the icon in the browser tab and is reused by reference everywhere else. No Turkish text puts an ending on the name, because endings depend on its vowels, and a test keeps it that way. The command, the service and the settings are called `yamori` and stay so until they are renamed on purpose, since installed machines depend on them.

## Threat model

| Threat | Defence |
|---|---|
| Log injection to fake a source address | sshd parsing anchors to the last `from`, which sshd writes itself. Tested with crafted user names |
| Forged entries from local users (`logger -t sshd`) | With journald, the program that really wrote the entry is checked. Plain syslog cannot show this |
| Flooding the syslog port to hide an attack | Losses inside the server are counted and raise an alert. Memory, connections and remembered senders are limited |
| Text inside a message that imitates a firewall header | Headers are only read at the start of a message. Tested with crafted user names |
| Stopping the agent to hide an attack | Heartbeats, see above |
| Log content that acts as markup in chat messages or reports | Special characters are neutralized, evidence is fenced. Tested with crafted names |
| Stored XSS through log content | Text nodes only, strict CSP |
| SQL injection through search | Values and field names are bound parameters. Fuzzed |
| ReDoS through rules | Go regular expressions run in linear time |
| Rule files that explode at compile time | Repeated modifiers rejected, nesting limited. The first was found while investigating a fuzzing run |
| Decompression bombs and huge batches | Limits on compressed size, decompressed size and line count, all applied before parsing |
| Password guessing | Limits per address and per account and address, Argon2id, same answer and similar timing for unknown accounts |
| Stolen password | Two-step login (TOTP, checked against the RFC 6238 vectors). A code works once, also when two logins arrive together. Five wrong codes per account in five minutes |
| Accounts without two-step login | An administrator can require it. Open sessions are then limited to setting it up, and it cannot be turned off again. The administrator must use it first |
| Fresh server taken over by a stranger | One-time setup code, see above |
| Changed community rules at the download address | The checksum of the release is part of the program. Another file is not loaded |
| Poisoned or broken threat feed | Private networks are skipped, a download without usable entries does not replace the list. A feed that lists a legitimate public address still causes false alarms |
| Stolen session | Changing the password or two-step login asks for the password again and ends all other sessions |
| CSRF | `SameSite=Strict` cookies and Go's cross-origin check |
| Stolen database | Session and ingest tokens are stored as hashes. Authenticator secrets and the webhook address are encrypted with a key kept outside the database. The address is never shown again, only its host |
| Compromised agent | A token can only write. Events carry the name of the token that sent them and cannot claim to come from Yamori |
| Someone between the machine and the server during installation | The command pins the server's public key for the script and the program. Tested with a wrong key |
| Leaked installation command | The code ends after an hour and after the named number of machines. It only allows sending logs. Wrong codes are limited per address |
| Leaked API key | Never administers, can expire, is listed and deleted on the Connections page, stored as a hash |
| Yamori framed by a hostile site (clickjacking) | Framing is refused except for the widget on named sites, and the widget has no actions |
| Escape sequences in logs that manipulate the terminal | Removed, see above. Tested |
| Edited audit log | HMAC chain. `yamori audit verify` reports the first broken entry |
| Credentials sent in clear text | Server and agent refuse to use the network without TLS |

## Known limits

- "Stored" means handed to the operating system. SQLite runs with `synchronous=NORMAL`, so a power failure, unlike a process crash, can lose the most recent transactions.
- Repeats are only recognized for senders that give a position, as `yamori ship` does. Other clients that retry can create duplicates.
- Correlation windows live in memory. After a restart they are filled again from the last hour, at most 20,000 events, so slower attacks start from zero. A rule change only empties those that it concerns.
- Someone with both the database and `audit.key` can rewrite the audit log. Removing entries from its end is only visible if you compare the printed head with a copy kept elsewhere.
- Lines without a time zone are read in the zone of the agent, and those of network devices in the zone of the server.
- A login counts as new by its network, /16 for IPv4 and /32 for IPv6. A thief who uses the same provider in the same region is not noticed.
- The formats of Dovecot, Postfix, vsftpd, Caddy, Traefik, Suricata and CEF were tested with samples written from documentation, not with logs from real systems.
- Evidence of alerts may take up a quarter of the storage limit. Beyond that the oldest is deleted, so an attacker who causes very many alerts can still push it out.
- Not every Sigma feature is supported: aggregation expressions, `expand` and field mapping pipelines are missing. The mapping of Windows event logs to rule categories is built in.
- 9 of 278 public attack recordings raise no alert of medium severity or higher, even with the community rules.
- Windows rules were measured on lab recordings and on two ordinary test machines. Their false alarm rate on busy servers and domain controllers is unknown.
- Event descriptions are not in `.evtx` files, so Yamori shows the fields instead of the sentence that Windows displays.
- Records of one auditd event are joined only when the `SYSCALL` record arrives first, as auditd writes it, and within the last 8,192 calls.
- `yamori ship -journal` was tested with an imitated `journalctl`. The systemd units, `yamori install` and the container image have not been run on a real system. The installation script and the steps around it were tested with an imitated one.
- The first `yamori connect` to a server with its own certificate shows the key and asks. Whoever confirms without comparing it is not protected against someone in between.
- The paths of hosting panels (Plesk, cPanel) and of Caddy come from their documentation and were not tried on such systems.
- A web log does not say whether a login worked, so guessing against a login page is counted by requests. An office behind one address can cause a false alarm.
- A journald entry without a known program is believed, because journald cannot always look up processes that end quickly.
- The incident list reads the newest 5,000 alerts of the chosen period.
- The journald, auditd and CloudTrail parsers were tested with samples written from their documentation, not with logs from production systems.
- TOTP does not stop a phishing page that relays the code at once. Passkeys would.
- Syslog senders are identified only by address. UDP addresses can be forged, and an allowed device can claim any host name. Use TLS or a separate management network.
- UDP messages that the operating system drops before Yamori reads them are not counted.
- The firewall parsers were tested with samples written from memory of the vendors' formats, not with real devices.
- A firewall names machines by address only, so a scan that starts from a server under attack appears as a separate incident.
- One server only. There is no clustering.
