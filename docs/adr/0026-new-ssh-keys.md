# ADR-0026: Reporting SSH keys that are new for a user

- Status: accepted
- Date: 2026-12-24

## Context

sshd logs the fingerprint of the key in every key login, and the parser threw
it away. Adding a key to `authorized_keys` is a common way to keep access after
a break-in, and nothing in the report showed it: once the attacker's address had
logged in, even new-source knew its network.

## Decision

- **A separate rule, `new-key`,** rather than more detail on new-source: a
  planted key matters most when it comes from a network already seen.
- **Low on its own.** New laptops and rotations are normal. A network that is
  new too makes it medium, and a break-in to the same account within
  `limits.memory` makes it high. The break-ins are the other rules' findings.
- **The rule sees each event before the others,** so a login that is itself the
  break-in doesn't count as one that came before.
- **A key shared between accounts is part of the same finding** (`otherUsers`),
  not a rule or a higher severity. One admin key for several accounts is common.
- **An event's `key` is the type and fingerprint, and is absent unless it
  matches exactly.** Certificates are left out: many setups issue one per login,
  so each would look new.
- **Known keys and break-ins are saved with `--state`,** like known networks. A
  state file from an older version has none, so the rule then learns for a day.
- **One bounded class, `UserHistory`,** holds both known networks and known keys.

## Alternatives

- Tracking the certificate authority of a certificate instead of its own key:
  possible later, but the ID field next to it is free text.
- Watching `authorized_keys` itself: not in the log, and out of scope.

## Consequences

- `key` and the new finding are additions, so the compatibility contract holds.
  The database schema is unchanged: the finding carries the key, and the raw
  line is there for the rest.
- The state file now also holds key fingerprints. They are not secret, but they
  do identify a key across servers.
- A server that changes `FingerprintHash` makes every key look new once.
- A stolen copy of a user's own key can't be told apart by its fingerprint.
