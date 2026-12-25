# ADR-0029: Slow and small guessing

- Status: accepted
- Date: 2026-12-25

## Context

The guessing rules look for five failures in ten minutes, six accounts in an
hour, or four sources in an hour. Someone who knows such limits, or just isn't
in a hurry, stays under them: a guess every half hour, a spray over four
accounts, a botnet of three. The corpus showed the gap (none of 14 sprays over
3–5 accounts were found) and had no slow attacks at all.

Lowering the limits doesn't work. The fewer guesses it takes, the more an
attack looks like what happens every day: scanners passing by, old passwords in
scripts and phones, and people who mistype.

## Decision

- **One new rule, `slow-guessing`, over a whole day.** The other rules keep their
  limits, so what they report means what it did. It looks from both sides: one
  source (8 failures, or 3 accounts), and one account (8 failures from 3
  sources).
- **Most of the rule is what not to count:** failures from networks the user, or
  several others, log in from; nonexistent usernames; one or two typos before a
  login; and bursts, which belong to the other rules.
- **Medium only when it is aimed at accounts people log in to.** The first
  version called any three existing accounts medium, and alerted on 29 returning
  scanners in the corpus: they try `mail` and `backup` too. What a scanner's list
  doesn't have is your users. The rest is in the report at low. root doesn't
  count, because everybody tries it.
- **An internal address failing for one account is low.** It is nearly always an
  old password in a script.
- **A login by the guesser is high,** up to a day after the last guess. It counts
  as a break-in for the rules that ask about one (new keys, sudo, account
  changes): no other rule sees it, since possible breach looks back 30 minutes.
- **What a louder rule already reports isn't reported again,** for a day. An
  attack that starts slowly and speeds up does get both, in one incident.

## Alternatives

- Longer windows and lower limits in the existing rules: the same false alerts,
  in rules that now have hardly any.
- A score that adds up over days: harder to explain to whoever gets the alert,
  and harder to tune.
- Counting typos and known networks at low: true for everyone, every week.

## Consequences

- On the corpus, which gained slow attacks and five lookalikes, 259 attacks
  instead of 229 cause an alert, for 33 false alerts instead of 28. Slow attacks:
  26 of 42, up from 7. Sprays over 3–5 accounts: 9 of 14, up from 3. Shared attacks:
  25 of 34, up from 20. No attack that was alerted on before is lost.
- Two kinds of false alert remain: a phone that keeps trying an old password from
  a mobile network, which looks the same as someone guessing it; and scanners that
  try an account an attacker has logged in to, which then counts as in use.
- Still missed: fewer than 8 guesses at one or two accounts, two sources sharing
  one account, more than a day between guesses, and guessing from the user's own
  network.
- An account that nobody logged in to since the log began counts as unused, so an
  attack in the first hours of a new log may be low.
- In a flood the state is a few hundred bytes for each address and account of the
  last day, within `limits.maxKeys`.
- The Docker lab has no scenario for it: the rule ignores anything shorter than
  ten minutes, and the lab is there for real log formats, which are the same.
