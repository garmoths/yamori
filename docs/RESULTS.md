# Measured results

[Back to the README](../README.md)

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

## Tested with public attack recordings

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
