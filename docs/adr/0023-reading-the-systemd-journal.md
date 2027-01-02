# ADR-0023: Reading the systemd journal through journalctl

- Status: accepted
- Date: 2026-12-24

## Context

Debian 12 and later install no rsyslog by default, so many servers have no
`/var/log/auth.log`: logins are only in the systemd journal. There the analyzer
could not be used live, and `--follow /var/log/auth.log` waited for a file that
would never come, without saying so.

The journal is a binary format. Reading it takes libsystemd, a parser of our
own, or `journalctl`.

## Decision

- **`--journal` starts `journalctl --output=json`**, for a report or with
  `--follow`. It is on every machine that has a journal, handles rotation and
  compression, and adds no dependency. It is started without a shell, with fixed
  arguments; the only variable one is a cursor. It gets no environment variables
  but `PATH`, because ours can hold the webhook URL.
- **Each entry becomes the line rsyslog would have written** (`core/journal.js`,
  pure), and the entries asked for are those rsyslog puts in `auth.log`: the
  facilities auth and authpriv. The parser, rules, storage and dashboard are the
  same for both. Times are the server's own, with their UTC offset.
- **sshd and account-tool messages count only if root sent them.** Any local user
  can write "Accepted password for root" under the name `sshd`, and in `auth.log`
  that can't be told from the real one (see [SPEC.md](../SPEC.md)). journald records the
  sender's user ID itself. A forged line is kept, as `sshd(uid=1000)`, which no
  rule reads. sudo logs as the user who called it, so its messages are trusted
  as much as in `auth.log`.
- **Control characters are escaped like rsyslog does** (`#012`), and names are
  reduced to one word, so an entry can't become two lines or pose as another
  program.
- **Restarts use the journal's cursor** instead of ADR-0021's hash, and read
  the last two days before it again to rebuild attacks in progress. For a cursor
  that is gone, journalctl silently takes the closest entry, so it is looked up
  first; if it is gone, a notice says that entries may be missing.
- **A journal that can't be read is an error, not a clean report**: no
  permission, only the user's own entries visible, no login messages at all, or
  journalctl failing halfway.

## Consequences

- Deleting entries from a journal can't be told from journald cleaning up old
  ones, so there is no counterpart to the "log was truncated" finding. Gaps and
  clock steps are still reported.
- sshd in a container with its own user IDs, logging to the host's journal, is
  not believed: its root is not the host's.
- If journalctl stops by itself, it is started again after the last entry read,
  with a notice.
- The unit tests use a stand-in for journalctl. `scripts/journal-check.js` runs
  the analyzer against a real journal, in CI.
