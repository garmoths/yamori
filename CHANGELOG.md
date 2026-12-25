# Changes

## 0.15.0 (2026-12-25)

Alerts keep their evidence and reach someone, and more kinds of logs are understood. The rules and formats that are new here were tried with sample lines only, not with logs of real systems.

Detection:

- An attack that goes on is one alert with the true number of attempts, for at most a day. It used to become a new alert for every ten (#65, #67)
- When the attack goes on after its alert was closed, a new alert is raised (#66). A restart no longer forgets what was being counted (#68)
- Password guessing against Dovecot, Postfix and vsftpd, and a login after it (#4)
- A login from a network that is new to an account that has been known for a week (#69). Networks are wide on purpose, /16 for IPv4, because home addresses change
- Alerts of Suricata from `eve.json` (#72)
- A link in a threat list marks this page only, not the whole site (#71). **Import lists with links again**, the stored ones hold only the host names
- 7 new rules, 295 in all

Logs:

- Access logs of Caddy, Traefik and nginx in JSON are checked by the web rules (#9). JSON with the field names of Elastic is understood (#64)
- Messages in the Common Event Format (#63) and structured data of RFC 5424 (#62)
- Lines without a time zone are read with the zone of the agent that sent them (#60)
- CloudTrail files with many records can be sent as they are (#73). Logins with an SSH key name the key (#70)
- Access logs of sites with "error" in their name are no longer skipped (#97)

Alerts and search:

- Events that an alert names are kept as long as the alert, up to a quarter of the storage limit (#38)
- Messages that cannot be delivered are tried again for a day, and Settings shows whether they arrive (#35). Telegram and ntfy (part of #36), links to the alert (#89), Turkish messages (#90)
- Search by network, such as `src_ip:10.20.0.0/16` (#31), and by dates (#93)
- Search results and alerts as CSV or JSON, up to 50,000 rows. Every download is in the audit log (#33)
- The chart of a search counts the newest events first and shows what it has after a few seconds (#32)
- The alert list goes on after the first page and can be limited to a period (#95). Dates of other years show the year (#92)

Server:

- A renewed certificate is used within seconds, without a restart (#78). Syslog over TLS works with `-tls-auto` (#79)
- The limit for sign-in attempts counts an IPv6 /64 network as one address (#77)
- The audit log names users, tokens, searches and mutes instead of giving a number (#80)

## 0.14.0 (2026-12-25)

A search for ways to get past Yamori, and for lines that get lost. Everything that was found is in the [issues](https://github.com/garmoths/yamori/issues); this version fixes the serious part.

Detection:

- One invalid sequence such as `%zz` in a request no longer hides the rest of it from the rules, and arguments that auditd splits into parts are read completely
- `message repeated 11 times` counts as eleven failed logins (#1)
- Servers that accept only SSH keys notice when someone tries account after account (#2)
- Attempts from different addresses of one IPv6 /64 network count together (#13)
- 21 new rules, 288 in all: cross-site scripting, command injection, Shellshock, Spring4Shell, cloud keys, PHP wrappers and secret files on web servers (#15); reverse shells, downloads passed to a shell, SSH keys, setuid programs, deleted history, containers with access to the host and miners on Linux (#16); cron jobs (#17), administrator groups (#18) and `su` (#3)

Logs:

- After a rotation while the agent was stopped, the rest of the old file is sent first. Nothing is lost either when a log is emptied in place and grows quickly (#22, #23)
- When a proxy calls a request too large, the agent sends smaller ones (#24)
- Network devices whose messages begin with a date or a counter can send over TCP (#27)
- More time formats: numbers since 1970, offsets without a colon, fractions of a second (#7, #8). Access logs with the site name in front (#5)

Server:

- Text with a backslash, a quote or `<` can be searched by copying it, and values in lists are found (#28, #29)
- Alerts that wait to be sent are sent before the server stops (#34)
- `/healthz` answers 503 when nothing can be stored (#39)
- A right password without the second step is in the audit log, and raises an alert if the sign-in is not finished within five minutes (#46)
- Machines disappear from the list with their last event, and one syslog sender can add at most 500 names a day (#37)
- `token add` and other commands no longer create a new database in the wrong directory (#40). The API refuses unknown filter values (#49)
- No page is wider than a phone any more, and checkboxes and timeline marks are easier to hit (#51, #52)

## 0.13.0 (2026-12-25)

The program is now called Yamori, and it has a logo. A yamori (家守) is the small gecko that lives on Japanese houses; its name means "protector of the house". Up to 0.12.0 it was called Nazar.

- The command is `yamori`. The services, the folders in `/etc` and `/var/lib`, the `YAMORI_` settings, the `yamori_` metrics and the headers follow
- New tokens start with `ymr_`, new keys with `ymk_`
- The gecko stands in the header, the footer, the browser tab and the embedded panel. On the sign-in page it climbs up from behind the name
- **An installation of 0.12.0 or older does not become a Yamori by updating.** Nothing was published under the old name, so there is no migration: install again

## 0.12.0 (2026-12-25)

Rule packs, and an installation that looks at the machine first.

- Three packs on the Rules page: Basic has the 267 bundled rules, Balanced adds 1,716 tested SigmaHQ rules of high severity, Wide adds all 3,302
- Only rules for logs that arrive are loaded. When a new kind of log appears, its rules follow within seconds
- A trial replays the stored events of the last seven days and shows how many more alerts a pack would raise. If one rule causes most of them, it starts switched off
- The SigmaHQ rules are downloaded only when a pack needs them. The program knows their checksum and refuses any other file
- `nazar install` shows the system, the logs and what is missing, then asks for a password and two things it cannot find out. `nazar install -check` only looks
- Web server logs in unusual places are found through the configuration of nginx and Apache

## 0.11.0 (2026-12-25)

Easier to read, colours with a meaning, and a key for everything that is done often.

- Text is larger and stronger: 15 px instead of 14, nothing to read below 13, and a contrast of at least 4.5 on every page in both themes
- Colours have one job each. Red, orange and yellow mean danger, blue means "you can act here" or "this is chosen", green means fine. The warm colours were spaced so that colour-blind readers tell them apart
- Severity is shown by rising bars, and by a coloured label at the top of an alert or incident. Charts have solid columns with a legend
- Keyboard shortcuts, shown on the buttons they press: `g` and a letter opens a page, `j` and `k` move through every list, `1` to `5` choose a period, `n` adds something new. `?` lists all of them and can switch them off
- The status of an alert is one click or one key, and `z` takes the last change back
- Fixed: in the rule editor the cursor could stand beside the letter it belonged to, and there was a scroll bar without need
- Fixed: on phones the bar for selected alerts was wider than the screen

## 0.10.0 (2026-12-25)

A new interface, and a name that can be changed in one place.

- New header with a menu per section, new footer with the last hour, new sign-in page, and a bar at the bottom on phones
- Colour now only means danger or state. Everything else is black, white and grey
- Charts, large numbers and the logo are drawn as a board of lights. The overview shows events and alerts on one time axis
- Movement shows what changed: pages slide in the direction of the menu, rows move to their new place, numbers roll. People who ask their system for less motion see none of it
- The name comes from `build.Name`: pages, logo, icon, messages, reports, the terminal and authenticator apps follow it
- When the server cannot be reached, pages say so and load again by themselves once it is back
- Fixed: a dialog stayed open when the page behind it changed
- Fixed: selecting an alert with the keyboard lost the place in the list

## 0.9.0 (2026-12-25)

The first numbered version. It is complete enough to use, but has not yet run on a real production server.

- Look for attacks on one machine without a server: `check`, `watch`, `top`, `scan`
- Use a server from the terminal: `connect`, `status`, `alerts`, `show`, `close`, `search`
- Set up with one command each: `install`, `invite`, `join`, and `update` for agents, which goes back to the old version if the new one does not start
- `doctor` finds common faults and says how to fix them
- Connections page: a window for other admin panels, API keys, and reports about their logins
- The database has a size limit (`-max-size`, 10 GB), and an alert is raised before the disk is full
- Settings show the state of the server: version, storage, disk, last backup
- The interface is sent compressed and kept by the browser
- Lists show the most urgent first, and many alerts of one rule share a row
- 267 rules, now also for logins of websites and your own applications
- Fixed: in Apache logs shared by several sites, the site was taken for the visitor's address
