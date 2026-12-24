# ADR-0024: Limits on the database by age and size

- Status: accepted
- Date: 2026-12-24

## Context

With `--db` every line is stored (ADR-0015), and nothing was ever removed. In
live mode the database grows for as long as the server runs, and how fast is up
to whoever is attacking: a flood of guesses could fill the disk.

## Decision

- **Two limits, both off by default:** `--db-keep 90d` and `--db-max-size 2GB`,
  or `storage` in the config file. Deleting stored data should be something the
  user asked for. The least values are one day and 10 MB, so a typo can't empty
  the database.
- **By age**, checked hourly: a report goes by the day it was made, since the log
  in it may be years old. A live run is one run for months, so its lines, events
  and closed incidents go by their own time.
- **By size**, checked at every commit: the oldest run first, and within it raw
  lines and events before incidents, which are small and matter most. It starts
  just below the limit and stops at 85% of it, in steps of 1,000 lines so that
  live mode is not held up.
- **Never what is in use:** open incidents, and a run that isn't finished,
  unless a later run of the same kind on the same log has replaced it (live mode
  was killed). A nightly report can share the database with live mode.
- **The database says so.** Each run counts the lines it lost, and the dashboard
  shows it next to the line count and at each finding whose lines are affected.
- **The file is compacted only when opened over its limit**, with `VACUUM`.
  Otherwise SQLite reuses the freed space, and the file stays near its limit.

## Consequences

- The size limit is approximate: a batch of 5,000 lines and SQLite's write-ahead
  log come on top, some megabytes.
- After a line is removed, a finding that stays has less evidence than it had.
- A one-off report on a log larger than the limit keeps only the end of it. It
  is still analyzed whole, and a message says how many lines were not kept.
