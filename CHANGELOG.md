# Changelog

All notable changes, by milestone. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Each milestone links to its pull
request; [SPEC.md](docs/SPEC.md) has the acceptance criteria and
[docs/adr/](docs/adr/) the decisions behind them.

## [1.1.0] - 2026-12-25

### Added

- New rule, `new-key`: a login with an SSH key the user has never used, as after
  an attacker adds their own to `authorized_keys`. High when the account was
  broken into before ([ADR-0026](docs/adr/0026-new-ssh-keys.md)).
- New rule, `sudo-abuse`: repeated wrong sudo passwords, commands sudo refused,
  and commands that read password hashes, stop the logging or destroy logs.
  Medium in a session that began with a suspicious login, high in one that broke
  in ([ADR-0027](docs/adr/0027-sudo-abuse.md)).
- New rule, `slow-guessing`: a few guesses at a time over a whole day, by one
  source or at one account, that stay under the other rules' limits. Medium when
  aimed at accounts people log in to, high once the guesser logs in
  ([ADR-0029](docs/adr/0029-slow-guessing.md)).
- `account-change` also reports deleted users, and changed passwords, UIDs and
  login shells. Medium for UID 0, root's password and a shell for an account that
  had none, high after a break-in; people's own password changes are left out
  ([ADR-0028](docs/adr/0028-more-account-changes.md)).
- Dashboard: a page for each address, with its failed logins and logins on a
  timeline, the accounts it tried, every incident it had a part in, and its log
  lines. Incidents link to it, and searching for an address offers it
  ([ADR-0030](docs/adr/0030-a-page-per-address.md)).
- `--state <file>`: live mode survives a restart. It analyzes what was logged
  while it was down, through rotation, continues attacks in progress without
  reporting them twice, and keeps the networks it learned
  ([ADR-0021](docs/adr/0021-surviving-a-restart.md)).
- `--journal`: read or follow the systemd journal, for servers without an
  `auth.log`. Login lines forged by local users are ignored there
  ([ADR-0023](docs/adr/0023-reading-the-systemd-journal.md)).
- Several files in one run, such as `/var/log/auth.log*`: put in order of time
  and read as one log.
- `--db-keep` and `--db-max-size`: remove old data from the database, by age and
  by size ([ADR-0024](docs/adr/0024-limits-on-the-database.md)).
- `--follow` says so when the log doesn't exist yet.
- `deploy/log-analyzer.service`: a systemd unit for live mode.
- The evaluation measures alerts (medium severity or higher, all rules), and
  break-ins after guessing.
- `bruteForce.typoAttempts` setting.
- Quality checks in CI: Semgrep rules for this project's hazards, CodeQL, property
  tests for the parser, mutation tests of the core, and a benchmark held to the
  README's numbers ([ADR-0025](docs/adr/0025-quality-checks.md)).

### Changed

- Dashboard: redesigned for investigating incidents, in light and dark. Drag on
  the timeline or enter dates to filter by time, see a summary of each incident's
  rules, users and techniques, and copy its log lines. It now uses one small
  local script, and still works with scripts blocked
  ([ADR-0018](docs/adr/0018-dashboard-interactions.md)).
- Fewer false alerts, 1 instead of 34 on the labelled corpus, with the same
  attacks alerted on ([ADR-0022](docs/adr/0022-fewer-false-alerts.md)):
  - Colleagues behind one address who mistype once or twice and then log in no
    longer add up to a brute force, or to a high-severity possible breach by
    the next person.
  - A distributed brute force is low while every source is in a network the
    account already logs in from.
  - A password login from another internal network is low for a user who already
    works from one.

### Fixed

- On a quiet server, a login long after a password spray or a distributed attack,
  even a day later, still turned it into a break-in. The time limit now applies
  whether or not other lines were logged in between.
- `trustedNetworks` refuses addresses that aren't valid: an IPv4 part in the
  middle of an IPv6 address, and numbers with a leading zero (`010.0.0.0/8`),
  which some systems read as octal. If your config has one, it is now an error.
- `--follow --db` writes to the database whenever it has caught up with the log.
  It used to wait for 5,000 lines or a clean stop, so the dashboard lagged, and
  a crash lost lines that the state file counted as read.
- Attacks on servers that only accept SSH keys are detected. sshd logs no
  `Failed …` line for a rejected key there, so connections that end before login
  now count as one failed login each, without counting password failures twice
  ([ADR-0019](docs/adr/0019-connections-that-end-before-login.md)). Totals of
  failed logins can be higher than before: 138 instead of 116 on the sample
  log, with the same incidents.
- Gzipped logs (`auth.log.2.gz`) are now read, from a file or stdin. Before,
  every line was skipped as unrecognized and the report ended with "No
  suspicious activity found."
- Input with content but no recognized line (another format, xz or zstd data, a
  zero-filled log) is now an error with exit status 2, not a clean report with
  exit status 0. A failed run no longer stays in the `--db` file, where it
  looked like a clean one.
- A clean report on a log with skipped lines now says it covers only the lines
  that could be read.
- `--follow` no longer remembers an incident number for every source it has ever
  seen, which grew without limit in a flood of addresses. It keeps 10,000, and
  incident ids are still never reused within a run
  ([ADR-0020](docs/adr/0020-live-incident-ids.md)).
- Discord alerts showed all their lines as one, with the line breaks escaped. The
  lines now break, and a newline forged inside a log field is still escaped.
- A password spray or distributed brute force with more accounts or sources than
  the limits allow now says that some were left out, instead of stopping the
  count without a warning.

### Removed

- The MIT `LICENSE` file and the license field in `package.json`.

## [1.0.1] - 2026-10-17

### Fixed

- `--window` and `--lookback` crashed with a ReferenceError on any valid
  value (for example `--window 1h`); they now work as documented. A test
  covers valid values, not only invalid ones.

### Changed

- Internal refactoring with no change in output: one error helper for both
  command-line tools, one JSON time replacer, one SQLite transaction helper,
  a shorter terminal report function, and less duplication in the CLI.

## [1.0.0] - 2026-10-17

The first release: milestones M0 to M6 on top of v0.1.0. CLI flags, exit
codes and JSON fields from v0.1.0 still work; everything new is additive.

### M6: MITRE ATT&CK ([#10](https://github.com/Athbba/log-analyzer/pull/10))

- Every finding is labelled with the ATT&CK techniques it is evidence of
  (Enterprise v20, IDs checked against attack.mitre.org): in the terminal
  report, as an `attack` array in `--json`, live JSON lines and SQLite, and
  as links on the dashboard ([ADR-0017](docs/adr/0017-attack-labels.md)).
- `docs/detections.md` gains a mapping table and a technique for every rule.

### M5: Dashboard ([#9](https://github.com/Athbba/log-analyzer/pull/9))

- `npm run dashboard`: a local, read-only web view of a `--db` file with an
  SVG timeline, filters by severity, rule and IP or username, and drill-down
  from each finding to its raw log lines.
- Loopback only, Host check against DNS rebinding, cross-site requests
  refused, GET/HEAD only, database opened read-only, no JavaScript under a
  strict CSP ([ADR-0016](docs/adr/0016-local-read-only-dashboard.md)).

### M4: Storage ([#8](https://github.com/Athbba/log-analyzer/pull/8))

- `--db <file>`: a versioned `node:sqlite` store of runs, raw lines, events,
  incidents and findings, in batch and live mode, with parameterised SQL
  ([ADR-0015](docs/adr/0015-sqlite-storage.md)).
- Brute force and unusual hour reimplemented in SQL, tested to give identical
  findings to the JavaScript rules.

### M3: Live mode ([#7](https://github.com/Athbba/log-analyzer/pull/7))

- `--follow`: watches a log through `create` and `copytruncate` rotation,
  partial lines and a missing file; stops cleanly on SIGINT/SIGTERM
  ([ADR-0013](docs/adr/0013-following-a-log.md)).
- `--discord`: one alert per incident and per escalation, rate-limited,
  retried with backoff, bounded queue, mentions disabled
  ([ADR-0014](docs/adr/0014-discord-alerting.md)).

### M2b: New detections ([#6](https://github.com/Athbba/log-analyzer/pull/6))

- Password spraying, distributed brute force, first login from a new
  source, and log tampering (gaps, time going backwards, NUL bytes,
  truncation) ([ADR-0011](docs/adr/0011-new-detections.md)).
- Config file with strict validation (`--config`, `--print-config`)
  ([ADR-0010](docs/adr/0010-config-file.md)); IPv6 counted per /64.
- `npm run eval`: precision and recall on a labelled synthetic corpus and
  the lab recording, published in [docs/evaluation.md](docs/evaluation.md)
  and checked by CI ([ADR-0012](docs/adr/0012-evaluation-methodology.md)).

### M2a: Streaming engine ([#4](https://github.com/Athbba/log-analyzer/pull/4))

- All rules run on a streaming engine with bounded state: every kind of
  state has an eviction rule and a hard cap, and hitting one is reported
  ([ADR-0007](docs/adr/0007-streaming-engine-with-bounded-state.md)).
  Memory stays flat on a million-line log instead of growing with it.
- Hostile-input hardening: a line-length cap, escaped terminal output
  (control characters and bidi overrides), and a pure year resolver
  ([ADR-0008](docs/adr/0008-hostile-input.md)).
- A property test checks the engine against the original rules on random
  event streams ([ADR-0009](docs/adr/0009-property-based-testing.md)).

### M1: Docker lab ([#3](https://github.com/Athbba/log-analyzer/pull/3))

- A Docker lab with a real OpenSSH and rsyslog target and an attacker
  container on an internal network, with scenarios for password guessing, a
  break-in with a backdoor account, and normal admin work
  ([ADR-0006](docs/adr/0006-docker-lab.md)).
- The recorded `auth.log` is a labelled test fixture, and CI replays the
  scenarios and checks a fresh log on every pull request.

### M0: Foundation ([#1](https://github.com/Athbba/log-analyzer/pull/1))

- ESLint, `tsc --checkJs` in strict mode on JSDoc types, and GitHub Actions
  on Node 22 and 24 with SHA-pinned actions and least-privilege permissions.
- `main` protected: pull requests only, required checks, no force pushes
  ([ADR-0005](docs/adr/0005-ci-and-branch-protection.md)).
- SPEC.md, PLAN.md, CLAUDE.md and the first ADRs.

## [0.1.0] - 2026-09-18

- Command-line analyzer for SSH `auth.log`: brute force, possible breach,
  unusual hour and account change, with terminal and JSON reports and a
  synthetic sample log with an answer key.

[1.1.0]: https://github.com/Athbba/log-analyzer/releases/tag/v1.1.0
[1.0.1]: https://github.com/Athbba/log-analyzer/releases/tag/v1.0.1
[1.0.0]: https://github.com/Athbba/log-analyzer/releases/tag/v1.0.0
