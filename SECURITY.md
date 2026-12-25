# Security

Yamori reads logs that attackers write, and holds what they would like to know. Reports about weaknesses are welcome.

**Reporting.** Please do not open a public issue. Describe the version (`yamori version`), what an attacker can do, and the steps that show it, through the private vulnerability report of the repository.

**Supported version.** Only the latest one receives fixes. Until 1.0 there are no fixes for older versions.

**What counts.** Anything that breaks a promise in the [threat model](docs/ARCHITECTURE.md#threat-model), for example a log line that runs a script in the browser, a key that can do more than its role, or an event that is lost without being counted. Limits that are already listed there are known.
