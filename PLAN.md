# Plan

Small tasks, in order. Each says how it is verified. One branch and pull
request per milestone (or per part, when a milestone is split). A task is done
when its check passes in CI, not just locally.

Status: `[x]` done, `[ ]` to do.

Working rules (also in CLAUDE.md): small commits with conventional messages;
small pull requests; merge with "rebase and merge", never squash, and never
rewrite `main`; CI runs the Docker lab, not the local machine; the browser is
for one final visual check only; `AGENTS.md` stays out of commits.

## M0: Foundation (`chore/m0-foundation`)

- [x] SPEC.md, PLAN.md, CLAUDE.md, ADR-0001 to ADR-0005. *Check: files exist and are linked from the README.*
- [x] ESLint (flat config, `@eslint/js` recommended + a few strict rules). *Check: `npm run lint` exits 0; a planted `eval()` makes it fail.*
- [x] JSDoc types for parse, detectors, report, CLI; `tsc --checkJs --strict`. *Check: `npm run typecheck` exits 0; a planted type error makes it fail.*
- [x] GitHub Actions: lint, typecheck, test on Node 22 and 24; SHA-pinned actions; `permissions: contents: read`. *Check: green run on the PR.*
- [x] Dependabot for npm and Actions. *Check: config validates (GitHub shows no error on the PR).*
- [x] Protect `main`: PRs only, required checks, up to date, admins included, no force push. *Check: `gh api …/branches/main/protection` reads back all four required checks, strict, admins enforced, no force push or deletion; PR #1 merged through it. (A direct push was not attempted, since if protection were off it would land on `main`.)*

## M1: Docker lab (`feat/m1-docker-lab`)

- [x] Target image: Debian + OpenSSH + rsyslog, lab users and keys generated at build time. *Check: `docker compose up target` then `ssh` with the lab key works.*
- [x] Attacker image + scenario runner that only targets `target`. *Check: running it with another host name exits non-zero without connecting.*
- [x] Scenarios: guessing, break-in + backdoor, admin work. *Check: the target's `auth.log` contains the expected sshd/sudo/useradd lines.*
- [x] `npm run lab` collects the log into `test/fixtures/lab/`, with `labels.json`. *Check: rerun produces a log with the same labelled findings.*
- [x] Fixture tests assert the labelled findings. *Check: `npm test` passes; removing one labelled line makes it fail.*
- [x] CI job `lab-e2e`: build, run, analyze the fresh log. *Check: green run, log uploaded as an artifact.*

## M2a: Streaming engine (`refactor/m2a-streaming-engine`)

- [x] Copy the current rules to `test/reference/` as an oracle. *Check: it passes the existing tests.*
- [x] Bounded primitives: time-windowed deque, LRU map with TTL and cap. *Check: unit tests for eviction order and caps.*
- [x] Engine + four rules as detectors, `analyze()` kept as a façade. *Check: the 35 original tests pass unchanged.*
- [x] Property test: engine vs reference on random ordered event streams. *Check: 1,000+ cases agree on each run; 7 planted bugs in the new paths: 6 caught by it, the 7th (a same-second case the generator can't reach) by a targeted test.*
- [x] Bounded-state test: 500k failures from 200k IPs keep every detector under its caps. *Check: test pushes 200k failures from 100k IPs plus one 2,000-username attack and asserts `size()` and the eviction counters.*
- [x] Safe line reader (length cap, CRLF, no unbounded buffering). *Check: a 50 MB line with no newline never buffers more than 8 KiB (asserted on the splitter's buffer).*
- [x] Time resolver (closest-to-previous year). *Check: Dec/Jan in both directions, late lines, explicit `--year`.*
- [x] Escape control characters and bidi overrides in terminal output. *Check: test with `\x1b[2J` and U+202E usernames.*
- [x] Streaming CLI path (no event array). *Check: CLI tests unchanged; `npm run bench`: live heap 41/43/42/40 MB across 1M lines vs 93→359 MB the old way.*

## M2b: New detections (`feat/m2b-detections`)

- [x] Config file loader with strict validation; tuning options for every rule. *Check: round trip of the defaults; typos and wrong types rejected; CLI flags override the file; bad file exits 2.*
- [x] Password spraying. *Check: positive tests plus lookalikes: scanner noise, office-NAT typos, a dictionary attack.*
- [x] Distributed brute force. *Check: positive tests plus lookalikes: roaming user, nonexistent accounts, IPv6 rotation in one /64, trusted networks.*
- [x] First login from a new source. *Check: learning period, first-ever login, same /24, shared office network, trusted networks that still build the baseline.*
- [x] Log tampering: gaps, backwards time, truncation signal, NUL bytes. *Check: NTP steps and DST (with and without offsets) don't alert.*
- [x] IPv6 counted per /64 in every attempt-counting rule. *Check: rotation within a /64 is one brute force.*
- [x] Shared-IP false positive from M1 fixed. *Check: lab labels now expect one low possible breach on the office IP.*
- [x] 11 planted bugs in the new rules. *Check: all 11 caught.*
- [x] Labelled synthetic corpus (40 seeded datasets) and lab scenarios for spraying and distributed attacks, with truth labels. *Check: lab run matches labels; corpus is deterministic (CI regenerates it).*
- [x] `npm run eval`: precision/recall per rule → `docs/evaluation.md`. *Check: CI job `eval` fails if the committed file differs.*
- [x] docs/detections.md: every rule's lines, tuning and false positives. *Check: counts match docs/evaluation.md.*

## M3: Live mode (`feat/m3-live-mode`)

- [x] File follower: polling, inode change, copytruncate vs truncation, partial lines, missing file. *Check: tests for each on real files, on Windows and on Linux (Docker and CI).*
- [x] Live incident tracker: opened / escalated / updated / closed, idle close, caps. *Check: one opened per attack, one escalated per rise; caps tested.*
- [x] Live pipeline + `--follow` + signals + flush deadline. *Check: child-process test sends SIGTERM, exit 0, last events flushed (Linux).*
- [x] Discord sink: dedup, rate limit, retry/backoff, bounded queue, safe content, secret URL. *Check: 7 tests against a local mock webhook, incl. 429, 5xx, 4xx, slow and hanging servers.*
- [x] Soak test: 100,000 hostile lines through a live run keep state under its caps. *Check: `engine.size()` asserted.*
- [x] `.env` loading for `DISCORD_WEBHOOK_URL`; `.env.example`. *Check: CLI test with a temp `.env` and the mock webhook.*

## M4: Storage (`feat/m4-sqlite`)

- [x] Schema v1 (runs, lines, events, incidents, findings), versioned; store for batch and live mode via `--db`. *Check: CLI round trip against the JSON report; live incidents updated and closed; newer schema refused; read-only enforced; hostile strings stored as data.*
- [x] Drill-down: from a finding to its raw lines. *Check: attacker B's brute force returns its 14 guesses and the login.*
- [x] SQL brute force + SQL unusual hour. *Check: identical findings to JavaScript on the sample (3 settings), the lab, 29 corpus logs, 300 random streams with ties and IPv6; 4 planted SQL bugs all caught.*

## M5: Dashboard (`feat/m5-dashboard`)

- [x] Server: 127.0.0.1 or ::1 only, Host check, CSP with no script, GET/HEAD only, read-only DB. No JSON API: `--json` and the SQLite file cover that ([ADR-0016](docs/adr/0016-local-read-only-dashboard.md)). *Check: HTTP tests for headers on every response, 405 for other methods, 421 for other Hosts, 404 for unknown paths, refusal to bind non-loopback.*
- [x] UI: SVG timeline, incident drill-down to raw lines, filters by severity, rule and IP/username; `npm run dashboard`. *Check: rendered HTML tests; one visual check in the browser (screenshots in `docs/images/`).*
- [x] Hostile-data tests. *Check: `<script>`, attribute breakouts and bidi overrides in usernames render as inert text on every page.*

## M6: ATT&CK (`feat/m6-attack`)

- [x] Technique mapping in core; shown in all outputs. IDs checked against attack.mitre.org (ATT&CK v20, which moved T1070.002 to T1685.006) ([ADR-0017](docs/adr/0017-attack-labels.md)). *Check: tests per rule and per kind of account change; `attack` on every finding in the terminal report, `--json`, live JSON lines, SQLite and the dashboard.*
- [x] `docs/detections.md`: ATT&CK mapping table and a technique line per rule. *Check: test asserts every rule is in the table, every technique is linked, and local links resolve.*

## M7: Advanced quality (`feat/m7-quality`)

- [x] Semgrep with custom rules; CodeQL. *Check: CI jobs green; a planted `eval` is flagged.*
- [x] fast-check property tests for the parser. *Check: invariants hold for 10k+ cases.*
- [x] Stryker mutation testing with a break threshold. *Check: score recorded in docs.*
- [x] Benchmark (speed + memory) in CI. *Check: numbers in README match the CI output.*

## Dashboard follow-up (`feat/dashboard-redesign`)

What the carbon redesign (ADR-0018) still lacked after a browser and code review.

- [x] Incident case summary: rules, users and techniques over every finding, not the first 200. *Check: test on an incident with 250 findings; browser review.*
- [x] Evidence: first finding open, line-number range and real total in the summary. *Check: rendered HTML test for the range and the capped total.*
- [x] Narrow screens and rule chips: stacked rows under 600 px, filters folded, compact metadata, first two rules then "+N more". *Check: no clipped columns at 375 px in both themes; works without JavaScript.*
- [ ] Timeline bars identifiable without hover. *Check: each bar has a visible source label or matching key at desktop and 375 px.*
- [ ] Labels and scope copy: 12 px minimum, sentence case, "Medium" spelled out, one scope sentence for the counts. *Check: browser review; existing count tests still pass.*

## False all-clears (`claude/elegant-newton-ayovym`)

Inputs on which the analyzer reported "No suspicious activity found" without
having looked, or having missed the attack.

- [x] Gzipped logs are read; input with no recognized line exits 2. *Check: gzip gives the plain log's incidents from a file and stdin; cut-off gzip, other formats and a zero-filled log are errors and leave no stored run.*
- [x] Attempts on key-only servers are counted ([ADR-0019](docs/adr/0019-connections-that-end-before-login.md)). *Check: brute force and breach found without a `Failed` line; the lab log gains no failures; evaluation unchanged; connection memory capped.*

## Live mode survives restarts (`claude/live-restarts-*`)

- [x] `--state`: carry on after a restart, through rotation, with learned networks ([ADR-0021](docs/adr/0021-surviving-a-restart.md)). *Check: restarting at 7 sets of points in the sample log gives the incidents of an uninterrupted run; rename, copytruncate, gzip and lost positions on real files; SIGTERM and SIGKILL through the CLI.*
- [x] systemd unit. *Check: `systemd-analyze verify`.*

## Fewer false alarms (`claude/fewer-false-alarms`)

- [x] False alerts measured over all rules, by cause. *Check: `npm run eval`; 34 of 162 alerts false before.*
- [x] Typos behind one address, expired credentials on internal hosts, moves between internal networks ([ADR-0022](docs/adr/0022-fewer-false-alerts.md)). *Check: 1 of 129 alerts false, the same 129 attacks alerted on, no rule's recall lower; 17 planted bugs caught.*
- [ ] Precision on public SSH logs, not kept in the repository.

## Real server setups (`claude/server-setups-*`)

- [x] `--journal`: read and follow the systemd journal ([ADR-0023](docs/adr/0023-reading-the-systemd-journal.md)). *Check: hostile entries, restarts and unreadable journals against a stand-in; `scripts/journal-check.js` against a real journal in CI.*
- [x] Several files in one run. *Check: the sample log split in three, in any order, gives the incidents of the whole; unreadable and repeated files are errors.*
- [x] Database limits by age and size ([ADR-0024](docs/adr/0024-limits-on-the-database.md)). *Check: 60 MB written with a 10 MB limit stays under 15 MB; open incidents and a run in use are kept; browser review of the notice.*
- [x] Live data is committed when caught up. *Check: a second connection sees it while running, before the state is saved.*

## New SSH keys (`claude/admiring-clarke-p0cqnu`)

- [x] `new-key` rule: keys new for a user, high after a break-in to the account ([ADR-0026](docs/adr/0026-new-ssh-keys.md)). *Check: positive tests and lookalikes; caps and restarts; 16 planted bugs caught.*
- [x] Planted keys and harmless new keys in the labelled corpus. *Check: `npm run eval`; 17 of 20 found, the same 129 of the other attacks alerted on.*

## Sudo abuse (`claude/sudo-abuse-*`)

- [x] The parser reads the commands sudo refused. *Check: every reason, with lookalikes that must not match.*
- [x] `sudo-abuse` rule: wrong passwords, refused and risky commands, worse after a suspicious login ([ADR-0027](docs/adr/0027-sudo-abuse.md)). *Check: positive tests and lookalikes; caps; 92% of mutants caught in the new files; browser review of its findings.*
- [x] Sudo attacks and harmless sudo use in the labelled corpus. *Check: `npm run eval`; 46 of 51 found, the attacks measured before still alerted on.*
- [x] A lab scenario with a real sudo. *Check: `lab-e2e` in CI.*
- [ ] Record that scenario in the committed fixture. *Check: `npm run lab:fixture`, then remove `inFixture` from the labels.*

## More account changes (`claude/account-changes-*`)

- [x] The parser reads deleted users, and changed passwords, UIDs and shells. *Check: every message, with lookalikes; wording compared in shadow 4.5, 4.13, 4.17 and 4.20.*
- [x] `account-change` reports them ([ADR-0028](docs/adr/0028-more-account-changes.md)). *Check: tests of each severity, own changes, and break-ins found before and after; the original behaviour still equals the frozen rules; browser review of the findings.*
- [x] Account attacks and admin work in the labelled corpus. *Check: `npm run eval`; 29 of 38 found, the other 9 low by design or wiped from the log.*
- [x] A lab scenario with the real tools. *Check: `lab-e2e` in CI.*
- [ ] Record that scenario in the committed fixture, with the sudo one. *Check: `npm run lab:fixture`, then remove `inFixture` from the labels.*

## Slow guessing (`claude/slow-attacks-*`)

- [x] `slow-guessing` rule: one source or one account over a day, low unless aimed at accounts in use, high after a login ([ADR-0029](docs/adr/0029-slow-guessing.md)). *Check: positive tests and lookalikes; caps; 94% of mutants caught in the new file; browser review of its findings.*
- [x] Slow attacks, and old passwords and returning scanners, in the labelled corpus. *Check: `npm run eval`; 259 instead of 229 attacks alerted on, 33 instead of 28 false alerts, none of the earlier ones lost.*

## A page per address (`claude/attacker-page-*`)

- [x] `/source?ip=…`: everything a run holds about one address, linked from incidents and the search ([ADR-0030](docs/adr/0030-a-page-per-address.md)). *Check: tests of the counts, caps, IPv6, removed lines and hostile addresses; browser review on desktop and mobile in both themes; 2 ms for a small address and 1 s for one with 500,000 attempts.*

## Deferred

- [ ] Dashboard sorting, pagination past the caps, exports, run comparison, a manual theme switch. *Check: each its own tested change.*
- [x] Dashboard time filter (SPEC M5: "filters by … time"). Landed with the carbon redesign: a brush and validated from/to fields ([ADR-0018](docs/adr/0018-dashboard-interactions.md)). *Check: a from/to filter on the incident list, with tests for bounds and bad input.*
