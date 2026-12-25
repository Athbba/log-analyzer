# ADR-0027: Reporting abuse of sudo

- Status: accepted
- Date: 2026-12-25

## Context

After getting into an account, an attacker wants root. sudo logs every command
it runs and every one it refuses, but the parser skipped the refusals, and
commands were used only to tell who changed an account. An attacker with a
stolen key could guess the sudo password all night without a finding.

## Decision

- **One rule, `sudo-abuse`, with a `kind`:** wrong passwords, refused commands,
  risky commands. They answer one question (is someone after root?), share their
  severity logic, and are tuned together.
- **The session decides the severity.** Everything here is also done by honest
  users, so alone it is low, or medium for six wrong passwords. In a session that
  began with a suspicious login it is medium from the first sign, and in one that
  broke in, high.
- **The session, not the account.** `new-key` looks at the account's last week,
  because a planted key is used later. Here the owner may be working at the same
  time, so only sessions open at that moment count. If several are, the finding
  lists their addresses and names one only if it is the suspicious one.
- **Refusals are a new event type, `sudo-refused`,** so that nothing that reads
  `sudo` events (commands that ran) can mistake one for the other.
- **The risky commands are a short fixed list.** Reading `/etc/shadow`, stopping
  the logging and destroying logs have few honest uses. Editors, package
  managers and root shells have many.
- **A run of refusals is one finding,** so an agent that fails every five
  minutes is one low finding and not hundreds.
- **SSH sessions are tracked once,** in `SshSessions`, for this rule and
  account-change. What counts as a break-in is shared with `new-key`.

## Alternatives

- Reporting every command in a session that broke in: the incident is already
  high, and the raw lines are there.
- Reporting root shells: true of nearly every admin session.
- Reading PAM's `authentication failure` lines for sudo: they repeat the same
  attempts, and also cover a typo followed by the right password.
- A configurable list of commands: possible later. A pattern from the
  configuration would need its own protection against slow regexes.

## Consequences

- Someone who forgets their sudo password causes an alert: 8 of the 18 false
  alerts on the labelled corpus.
- A web shell trying sudo as `www-data` is only low, because the log looks the
  same as for a misconfigured service.
- `sudo-refused` events and the new finding are additions, so the compatibility
  contract and the database schema are unchanged. Databases written before have
  no refusals stored.
- The state isn't saved with `--state`: a restart re-reads the recent log.
