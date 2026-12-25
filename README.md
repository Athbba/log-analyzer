# SSH Log Analyzer

[![CI](https://github.com/Athbba/log-analyzer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Athbba/log-analyzer/actions/workflows/ci.yml)
![Node.js 22.13+](https://img.shields.io/badge/node-%E2%89%A522.13-339933)
![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20dependencies-0-blue)

**Reads a Linux SSH login log (`auth.log`) and tells you who attacked the server, how, and whether they got in.**

```sh
git clone https://github.com/Athbba/log-analyzer.git && cd log-analyzer
node bin/analyze.js samples/auth.log --db runs.db   # analyze a sample log and save the results
npm run dashboard -- --db runs.db                    # open http://127.0.0.1:4797/ to browse them
```

Needs Node.js 22.13 or later. Nothing else to install.

![Dashboard: run summary, timeline of failed logins and incidents, filters and the incident list](docs/images/dashboard.png)

## What it does

Servers log every SSH login attempt. On a server facing the internet that is thousands of lines a day, and real attacks hide in the noise. The analyzer turns those lines into a short list of **incidents**: everything one attacker did, in order, with a severity.

Here is one attacker from the sample log. They guessed a password, got in at 3:39 AM, and two minutes later created a hidden admin account:

```text
HIGH    198.51.100.23
  2026-09-09 03:21:40  brute force      14 failed logins over 16m 1s
                                        2 usernames: deploy (12), root (2)
                                        then logged in as deploy (password) at 2026-09-09 03:39:12
                                        ATT&CK T1110.001 Brute Force: Password Guessing
  2026-09-09 03:39:12  possible breach  deploy logged in (password) after 14 failed logins in the previous 17m 32s
  2026-09-09 03:39:12  new source       deploy logged in (password) from 198.51.100.0/24, a network not seen for deploy before
  2026-09-09 03:39:12  unusual hour     deploy logged in (password) at 03:39
  2026-09-09 03:40:56  account change   new user sysupdate, member of sudo
                                        by deploy via sudo, in a session from 198.51.100.23
```

(Shortened: the real output gives every finding its [MITRE ATT&CK](https://attack.mitre.org/) technique. See the [full report](docs/usage.md#the-full-report-for-the-sample-log).)

## What it detects

| Detection | What it catches | ATT&CK |
|---|---|---|
| Brute force | many failed logins from one address | T1110.001 |
| Password spray | a few guesses each at many accounts | T1110.003 |
| Distributed brute force | one account guessed from many addresses | T1110.001 |
| Slow guessing | a few guesses at a time, all day long | T1110.001, T1110.003 |
| Possible breach | a successful login right after failures | T1110.001, T1078.003 |
| New source | a login from a network the user never used | T1078.003, T1021.004 |
| New key | a login with an SSH key the user never used, worst after a break-in | T1098.004, T1078.003 |
| Unusual hour | a login in the middle of the night | T1078.003 |
| Account change | a new or deleted user, new admin rights, a changed password, UID or login shell | T1136.001, T1098.007, T1098, T1531 |
| Sudo abuse | guessing the sudo password, trying forbidden commands, reading password hashes, wiping logs | T1548.003, T1110.001, T1003.008, T1685, T1685.006 |
| Log tampering | lines deleted from or added to the log | T1685.006 |

Each detection, with its settings and known false alarms: [docs/detections.md](docs/detections.md).

## Features

- **Live mode:** `--follow` watches the log as it is written, even through log rotation, and can send alerts to Discord. With `--state` it survives restarts: it checks what was logged while it was down. A systemd unit is included.
- **Servers without an `auth.log`:** `--journal` reads the systemd journal instead.
- **Storage and dashboard:** `--db` saves results to SQLite, and a local dashboard shows them, down to the raw log lines.
- **JSON output** for other tools, and exit codes that can fail a cron job or a CI step.
- **Safe with hostile input:** attackers control parts of every log line, so all output is escaped and memory use stays flat on huge logs.

All commands and options: [docs/usage.md](docs/usage.md).

## How it works

```mermaid
flowchart LR
  IN["auth.log<br/>file, stdin or --follow"] --> PA["parser"]
  PA --> EN["detection engine<br/>11 rules"]
  EN --> INC["incidents<br/>with ATT&CK labels"]
  INC --> OUT["terminal / JSON"]
  INC --> DC["Discord"]
  INC --> DB[("SQLite")]
  DB --> DA["dashboard"]
```

The parser and the rules are pure functions: no files, network or clock. Everything else sits around them. Lines are processed one at a time, so memory stays flat however long the log is. CI runs a million hostile lines through it on every pull request and fails if it doesn't manage at least 50,000 lines a second and at most 60 MB of memory in use.

## How it is tested

- **More than 300 automated tests**, run on every pull request. Property tests check that no username an attacker picks can disguise an attempt.
- **Security scans:** CodeQL, plus [Semgrep rules](tools/semgrep/rules.yml) for this project's own hazards.
- **Tests of the tests:** mutation testing breaks the detection code in about 3,200 small ways, and the tests notice 89% of them. A run below 80% fails.
- **Real OpenSSH logs:** CI runs a Docker lab that attacks a real SSH server and checks the analyzer catches every attack.
- **Measured accuracy:** precision and recall for each rule, and how many alerts are false, on 40 labelled synthetic logs, published in [docs/evaluation.md](docs/evaluation.md).

Design, testing and benchmarks in detail: [docs/how-it-works.md](docs/how-it-works.md).

## About this project

I built this to learn how SOC analysts read authentication logs: how sshd, sudo and the account tools write to them, and how to tell real attacks from everyday noise like typos.

Development is AI-assisted: I set the direction, requirements and standards, and review the results; much of the code is written with Claude Code working under that direction. [CLAUDE.md](CLAUDE.md) holds the rules it works by.

It is a learning project, not a production security tool, and has been tested on synthetic and lab logs rather than real-world traffic. On a real server, use fail2ban, auditd and a SIEM. The [spec](SPEC.md), [plan](PLAN.md) and [decision records](docs/adr/) explain the choices behind it, and the [changelog](CHANGELOG.md) lists what changed in each version.

