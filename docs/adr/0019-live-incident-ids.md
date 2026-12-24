# ADR-0019: Live incident ids stay unique when a source is forgotten

- Status: accepted
- Date: 2026-12-24

## Context

A live incident's id is its key and a number: `ip 198.51.100.7 #2` is that
address's second incident. The tracker kept the last number of every key it had
ever seen, so a flood of distinct addresses grew that map without limit.

Forgetting a key and starting it again at `#1` would reuse an id. The Discord
sink remembers by id what it has already alerted on, so it would silently
swallow the alert for the new incident, and readers of the `--json` stream would
merge two incidents. (SQLite is not affected: rows are matched by object, and
the id is not stored.)

## Decision

- Remember the last number of at most 10,000 keys (`maxNumbered`). Over that,
  the key that opened an incident least recently is forgotten.
- Keep one more number: the highest among all forgotten keys. A key that isn't
  remembered is numbered from there, not from 1. If it was forgotten, its old
  numbers were no higher than that, so its new id can't repeat one.
- This uses a plain `Map`, not `BoundedMap`, which counts every eviction in
  `Health` as a possibly missed detection. Forgetting a number misses nothing.

A single run-wide counter would also be unique, with no map at all, but `#2`
would no longer say that this source has been here before.

## Consequences

- Ids look the same as before until 10,000 sources have had an incident in one
  run. After that a number can skip ahead: a new source may start at `#2`. It
  still only goes up for each source, but is not an exact count.
- Ids are unique within a run, not across restarts, as before.
