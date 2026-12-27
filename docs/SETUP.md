# Setup

[Back to the README](../README.md)

## Install on Linux

**Watch several servers.** On the machine that will collect everything:

```bash
sudo ./yamori install
```

It looks for logs on the machine, says what is missing, and asks for a password and two more things: whether someone will look at the alerts every day, and where to send messages. Then it sets up the service, a daily backup and its own certificate, and watches the machine it runs on. `yamori install -check` only looks and changes nothing. This prints the one line to run on each other server:

```bash
sudo yamori invite
```

The installer and the services have only been tested against an imitated system so far, not on a real server.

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

- [deploy/systemd/yamori.service](../deploy/systemd/yamori.service), a service without root rights
- [deploy/compose.yml](../deploy/compose.yml), containers behind Caddy, which obtains the certificate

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

CloudTrail writes files with many records each. Send them as they are, unpacked, with `-format cloudtrail`.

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

## Connect your admin panel

The Connections page creates what each way needs and shows the code to paste:

- **Show Yamori in the panel.** One line of HTML adds a small window with the open alerts. Only the sites you name may show it. Its key is visible to everyone who sees that page, so it gives numbers and alert titles and nothing else.
- **Report the panel's logins.** A short function for PHP, Node.js or Python sends each login. Yamori then warns about password guessing, attacks on one account from many addresses, and a login that follows them.
- **Read alerts from your own code** at `/api/v1/status`:

```bash
curl -H "Authorization: Bearer $YAMORI_KEY" https://siem.example.com:8787/api/v1/status
```

Web logs of WordPress and other login pages are watched without any of this.
