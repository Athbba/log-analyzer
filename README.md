# SSH Log Analyzer

A successful SSH login after five failed attempts might be a break-in. It might also be someone who forgot their password. I built this to learn what else you can tell from a Linux authentication log.

The analyzer groups related events into a timeline. In the [sample log](samples/auth.log), one address tries two usernames, signs in as `deploy` and creates a new account with sudo access less than two minutes later.

![Dashboard showing failed logins and a timeline of incidents](docs/images/dashboard.png)

## Try the sample

You'll need Node.js 22.13 or later. There are no runtime dependencies.

```sh
git clone https://github.com/Athbba/log-analyzer.git
cd log-analyzer
node bin/analyze.js samples/auth.log --db runs.db
npm run dashboard -- --db runs.db
```

Open [the dashboard](http://127.0.0.1:4797/) and look for `198.51.100.23`. You can trace each finding back to the original log lines.

For live monitoring, `--follow` watches the file through log rotation, and `--journal` reads from systemd. The [usage guide](docs/usage.md) covers saved state, Discord alerts and JSON output.

## What changed when I tested it

The first version collected events before analyzing them. On a million synthetic lines, that used 363 MB of live heap by the end of the run. Processing one line at a time took about a second longer and finished at 47 MB. The [benchmark](docs/how-it-works.md) checks for at least 50,000 lines a second and at most 60 MB of memory in use (live heap after garbage collection).

On [40 synthetic datasets](docs/evaluation.md), the single-source brute-force rule reached 93% precision and 89% recall. Five genuine typos can still trigger an alert. Attacks split across multiple addresses were harder to catch. The [detection notes](docs/detections.md) explain all 11 rules, their thresholds and the MITRE ATT&CK mappings.

I used synthetic logs and a local OpenSSH lab for testing. I haven't evaluated the tool on production traffic.

[Design decisions](docs/adr/) · [Changelog](CHANGELOG.md) · [Contributing](docs/CONTRIBUTING.md)

I chose the detection requirements and reviewed the results. Claude Code wrote much of the implementation.
