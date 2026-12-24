# ADR-0020: Surviving a restart by reading the recent log again

- Status: accepted
- Date: 2026-12-24

## Context

A restart of live mode began at the end of the log (ADR-0013). Everything
logged while it was down was never analyzed, attacks in progress were
forgotten, and the new-source rule spent another 24 hours learning. An attacker
who can make the analyzer restart, or who waits for a reboot, was not seen.

Carrying on means restoring the state of eight rules, the incident tracker and
the parser. That state is maps, windows and findings that refer to each other
by identity, and it changes whenever a rule does.

## Decision

- **The log is the record.** After a restart the lines before the saved
  position go through the same parser, engine and tracker again, with nothing
  reported or stored. That rebuilds the attacks in progress and the incidents
  still open, using whatever the rules are now. Only then does reporting start.
  Reading again is limited to 64 MB, a few seconds, and never goes back before
  the point where the first run began.
- **`--state <file>` saves what the log can't give back:** the position, the
  log time of the last line, and the networks the new-source rule learned over
  90 days (`save` and `restore` on a rule). It is opt-in, because it writes a
  file with usernames and networks.
- **The position is recognized by content**, a hash of the 1 KB before it, not
  by name or inode. It is found again in a renamed file, a copy
  (`copytruncate`) or a gzipped one, and the copies rotated after it are read in
  order. The same hash tells a log that grew from one that was replaced.
- **If it can't be found, the log is read from its start**, with a notice.
  Repeating an alert is better than missing an attack. If the log itself got
  shorter and nothing was rotated since the save, that is reported as
  tampering, as it is while running.
- **Saved when caught up**, at most every 5 seconds, and at shutdown, by
  writing a new file and renaming it. After a crash, the lines since the last
  save count as new. An unfinished last line is left for the next run.
- **A damaged state file, or one for another log, is an error** (exit 2). A
  silent fresh start would be the gap this is meant to close. A failing save is
  only a notice: detection matters more.
- **A systemd unit** (`deploy/log-analyzer.service`) runs it as a throwaway
  user that can read logs and write only its own state directory.

## Consequences

- Restarting at any point of the sample log gives the incidents of an
  uninterrupted run, each opened once (tested).
- After a crash, up to 5 seconds of lines may be reported twice. Alerts still
  queued for Discord when the process ends are lost, as before.
- Only what is still in the current log, or in the copy holding the position,
  is read again. Right after a rotation, an attack from before it is not
  remembered.
- An incident still open at the restart is not announced again, only its
  escalation. That includes one that only new, stricter settings would have
  reported: settings changed at a restart apply to what is logged from then on.
- With `--db`, each start is a run of its own, holding only the lines it read
  as new. An incident carried over is stored with its earlier findings, but
  their raw lines are in the earlier run.
- Copies compressed with xz, bzip2 or zstd can't be read; they are named in a
  notice.
