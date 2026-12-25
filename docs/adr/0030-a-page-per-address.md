# ADR-0030: A page per address

- Status: accepted
- Date: 2026-12-25

## Context

An incident shows what the rules reported. The next question is usually about
the address: what else did it do, which accounts did it try, did it ever get in?
The answer was spread over incidents, or in no incident at all: an address that
took part in a distributed attack has none of its own.

## Decision

- **`/source?ip=…` shows everything a run holds about one source:** failed
  logins and logins, a timeline, the accounts, its incidents, others' incidents
  that involve it, and its log lines.
- **A source is what the rules count:** an IPv4 address, or an IPv6 network of
  the size the run was analyzed with. Any address of the network finds the page,
  which lists the addresses seen. Otherwise the page and the incident of the same
  name would show different numbers.
- **The list's filters don't apply, and the page says so.** "Everything" that
  silently leaves something out is worse than a long page. The filters are only
  carried along for the way back.
- **It gives no verdict.** People log in from addresses too, and several of
  these have incidents. The page says what happened, and the severity shown is
  that of the address's own incidents.
- **Others' incidents count when a finding ties them to it:** an attack on one
  account that it took part in, a change while it was logged in, a login after its
  break-in. A finding names only its 20 busiest sources, so past those the events
  decide.
- **The address is a query parameter, looked up as it is.** What a forged log
  line calls an address can hold any character, so nothing is parsed out of the
  path, and only what the run holds gets a page. Anything else is a 404 that
  doesn't repeat the request.
- **The queries name the index `events_by_source`.** SQLite would read the whole
  run for each: 330 ms instead of 2 ms for an address with two lines in a run of
  500,000. An address behind all 500,000 takes a second.

## Consequences

- The lists show at most 50 accounts, 100 logins, 100 incidents of each kind and
  60 log lines, each with the real count beside it.
- What the database limits removed ([ADR-0024](0024-limits-on-the-database.md))
  isn't counted, and the page says how many lines that was.
- A page covers one run. An address seen in several runs has a page in each.
