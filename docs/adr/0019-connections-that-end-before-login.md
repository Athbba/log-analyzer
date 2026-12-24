# ADR-0019: Connections that end before login are failed logins

- Status: accepted
- Date: 2026-12-24

## Context

Every rule that counts attempts counted sshd's `Failed …` lines and nothing
else. sshd writes that line at its default LogLevel for a wrong password, for a
username that doesn't exist, or once half of `MaxAuthTries` is used up. A
rejected key for a real account is otherwise logged only at `VERBOSE`
(`auth_log()` in OpenSSH's `auth.c`).

So on a server with `PasswordAuthentication no`, guessing at `root` leaves only
lines like this, and the analyzer reported "No suspicious activity found":

```text
sshd[1]: Connection closed by authenticating user root 203.0.113.9 port 4000 [preauth]
```

A server that accepts passwords writes the same line after the `Failed …`
lines of the same connection, so counting it always would double the total.

## Decision

- **A connection that named a user and ended before login counts as one
  failure, unless a failure was already counted on it.** The parser remembers
  connections with a counted failure by host, address and port, until their
  last line. The lines used are `Connection closed by`, `Connection reset by`
  and `Disconnected from`, followed by `authenticating user` or `invalid user`,
  and `maximum authentication attempts exceeded`.
- **It happens in the parser**, so every rule, the SQL rules, storage and the
  dashboard get the same failures. The event's `method` is `preauth`, since the
  log doesn't say what was tried.
- **The memory is bounded**: 50,000 connections, dropped after 10 minutes of
  log time (sshd itself gives up after 2). Hitting the cap is reported like any
  other limit; the cost is a failure counted twice, never one missed.
- **Alone, such a connection doesn't make a login suspicious.** `ssh-copy-id`
  produces one on every run, as does Ctrl+C at the password prompt. A possible
  breach that would be low is held back unless a `Failed …` line is among its
  failures. It is still high at the brute-force threshold.
- **`Disconnecting … : <reason>` lines are not used.** The reason can quote a
  username after the address, so an attacker could make the line name any
  address. Running out of attempts is logged on its own line just before.

## Consequences

- Attacks on key-only servers are found with the same thresholds. One
  connection is one attempt, however many keys it offered.
- A username probe that hangs up without guessing is counted too: the log
  can't tell it from an attempt. The sample log now has 138 failed logins
  instead of 116, with the same incidents. The evaluation is unchanged.
- An internet-facing key-only server will now report the constant guessing at
  `root` (`distributedBruteForce.ignoreUsers` mutes it in that rule).
- OpenSSH before 7.5 leaves the username out of these lines; those
  connections still can't be told from a port scan and are not counted.
- Parsing a log made mostly of failed logins is about 13% slower
  (`npm run bench`).
