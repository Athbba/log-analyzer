# ADR-0022: Fewer false alerts, measured as alerts

- Status: accepted
- Date: 2026-12-24

## Context

The evaluation (ADR-0012) counted findings per rule and left out possible
breach as a "context rule". Counting what someone is actually told about,
incidents of medium severity or higher, showed that 34 of 162 alerts on the
corpus were false, and that possible breach was the main cause: when several
people behind one office address each mistyped once, everyone who logged in
after the fifth was a high-severity break-in. The next cause was an expired
credential on several internal hosts, seen as a distributed attack.

## Decision

- **Alerts are part of the evaluation**, over all rules, with their causes. The
  corpus gains the attack it lacked, guessing followed by a login, so that a
  quieter possible breach has something to miss.
- **A typo is forgiven once its user logs in.** Up to `typoAttempts` (2)
  failures followed by a login as the same user from the same source stop
  counting in the brute-force and possible-breach rules, as they already did
  for spraying. Failures for anyone who doesn't log in go on counting. Nothing
  is forgiven once an attack is under way or a login has been reported as high.
- **An account's own networks lower the severity of a distributed attack** to
  low. One source from anywhere else makes it medium, and a login by any of the
  sources high. The first version left those failures out altogether; the
  Docker lab, where attackers and users share a network, showed that this hides
  an attack from inside completely.
- **A password login from another internal network is low, not medium**, for a
  user who already works from one (RFC 1918 and IPv6 unique local addresses).
  It stays in the report, since that is also what moving sideways looks like.
- **The networks of each user are kept once**, in `known-networks.js`, for both
  rules that ask about them.

## Alternatives

- Treating all private addresses as trusted: `trustedNetworks` does that for
  those who want it. As a default it would hide a compromised internal host.
- Muting key logins from new networks, which are mostly travel: they are low
  already, and a stolen key looks exactly the same.

## Consequences

- False alerts on the corpus go from 34 to 1, with the same 129 attacks
  alerted on. The corpus was written by the author of the rules, and these
  causes were found in it, so real logs will improve by less.
- An attacker who has the right password within two tries for each of several
  accounts is reported as low possible breaches. The first two of those logins
  are still medium as new sources, unless they come from a known network.
- Guessing from inside the account's own network, spread over several hosts, no
  longer alerts until it succeeds, or until one host reaches the brute-force
  threshold.
- The SQL brute force (ADR-0015) has no typo allowance, so the tests compare it
  with `typoAttempts` 0.
