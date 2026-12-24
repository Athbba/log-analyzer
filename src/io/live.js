// Live mode: follow a log, or the systemd journal, as it is written and report incidents as they
// happen. The same parser and engine as for a file; what differs is that
// findings are flushed whenever the follower has caught up, incidents are kept
// open while active and closed when quiet (core/live-incidents.js), and sinks
// (terminal, JSON lines, Discord) receive incident events instead of a report.
//
// Nothing here waits for a sink: sinks queue their own work, so a slow webhook
// can't delay the next line.
//
// With a saved state, the lines an earlier run already read come first. They
// go through the same parser, engine and tracker, but nothing is reported or
// stored: they rebuild the attacks in progress and the incidents still open,
// which that run reported.

import { createEngine } from '../core/engine.js';
import { createIncidentTracker } from '../core/live-incidents.js';
import { createParser } from '../core/parse.js';
import { errorMessage } from './cli.js';
import { createFollower } from './follow.js';
import { createJournalFollower } from './journal.js';
import { JOURNAL, toSaved } from './state.js';

/** @typedef {import('../types.js').AnalyzerOptions} AnalyzerOptions */
/** @typedef {import('../core/live-incidents.js').IncidentEvent} IncidentEvent */
/** @typedef {import('./state.js').SavedState} SavedState */

/**
 * @typedef {object} Sink
 * @property {string} name
 * @property {(event: IncidentEvent) => void} [onIncident]  Must return quickly.
 * @property {(message: string) => void} [onNotice]  Things about the input: rotation, a missing file.
 * @property {() => void} [onIdle]  Caught up with the log; called before the state is saved.
 * @property {(deadlineMs?: number) => Promise<unknown>} [close]
 */

/**
 * @param {object} settings
 * @param {string} [settings.path]  The log to follow, unless `journal` is given.
 * @param {{ command?: string, retryMs?: number }} [settings.journal]  Follow the systemd journal (see journal.js).
 * @param {Sink[]} settings.sinks
 * @param {AnalyzerOptions} [settings.options]
 * @param {number} [settings.year]
 * @param {boolean} [settings.fromStart]
 * @param {number} [settings.pollMs]
 * @param {number} [settings.idleMs]  Close incidents after this long without findings (log time).
 * @param {number} [settings.closeDeadlineMs]  How long sinks get to finish at shutdown.
 * @param {import('./analyze-stream.js').LineTap} [settings.tap]  Called for every line (for storage).
 * @param {{ saved: SavedState | null, save: (state: SavedState) => void }} [settings.state]
 *   Carry on from `saved`, and hand new states to `save`: while running, when caught up, and at the end.
 * @param {number} [settings.checkpointMs]  Least time between saves while running.
 * @param {number} [settings.maxReplay]  Most bytes to read again (see follow.js).
 */
export function startLive({ path = JOURNAL, journal, sinks, options = {}, year, fromStart = false, pollMs = 250, idleMs, closeDeadlineMs = 5000, tap, state, checkpointMs = 5000, maxReplay }) {
  const saved = state?.saved ?? null;
  /** @type {{ items(): AsyncIterable<import('./follow.js').FollowItem | import('./journal.js').JournalItem>, position(): Promise<SavedState['position'] | null>, stop(): Promise<void> }} */
  const follower = journal
    ? createJournalFollower({ ...journal, pollMs, fromStart, resume: /** @type {{ position: import('./state.js').JournalPosition } | null} */ (saved) })
    : createFollower(path, {
      pollMs, fromStart, holdPartial: state !== undefined, ...(maxReplay !== undefined && { maxReplay }),
      resume: /** @type {{ position: import('./state.js').Position, savedAt: number } | null} */ (saved),
    });
  const parser = createParser({ year, now: Date.now() });
  /** @param {IncidentEvent[]} events */
  const dispatch = (events) => {
    if (catchingUp) return;
    for (const event of events) {
      for (const sink of sinks) {
        try {
          sink.onIncident?.(event);
        } catch (err) {
          console.error(`${sink.name}: ${errorMessage(err)}`);
        }
      }
    }
  };
  /** What each sink's last onIdle threw: a full disk fails every time, and is said once. */
  /** @type {Map<string, string>} */
  const idleErrors = new Map();
  const idle = () => {
    for (const sink of sinks) {
      try {
        sink.onIdle?.();
        idleErrors.delete(sink.name);
      } catch (err) {
        if (idleErrors.get(sink.name) !== errorMessage(err)) console.error(`${sink.name}: ${errorMessage(err)}`);
        idleErrors.set(sink.name, errorMessage(err));
      }
    }
  };
  /** @param {string} message */
  const notice = (message) => { for (const sink of sinks) sink.onNotice?.(message); };
  const engine = createEngine(options, { keepFindings: false, onFinding: (f, isNew) => dispatch(tracker.onFinding(f, isNew)) });
  const tracker = createIncidentTracker({ ipv6Prefix: engine.options.ipv6Prefix, ...(idleMs !== undefined && { idleMs }) });
  let catchingUp = saved !== null;
  let lineNo = 0;
  /** Lines read again after a restart; not counted as read by this run. */
  let reread = 0;
  let lastTime = saved?.lastTime ?? 0;
  let sinceFlush = 0;
  let lastCheckpoint = -Infinity;
  let lastPosition = '';
  let isSaveFailing = false;
  /** @type {() => void} */
  let isReady = () => {};
  /** @type {Promise<void>} */
  const ready = new Promise((resolve) => { isReady = resolve; });
  const unusable = saved ? engine.restore(saved.rules) : [];

  const flush = () => {
    engine.flush();
    dispatch(tracker.advance(lastTime));
    sinceFlush = 0;
  };

  /** The next line is new: from here on, everything is reported. */
  function caughtUp() {
    flush();
    catchingUp = false;
    reread = lineNo;
    parser.resetStats();
    for (const rule of unusable) notice(`what ${rule} had learned was saved with other settings; it is learning again`);
  }

  async function checkpoint() {
    if (!state) return;
    const position = await follower.position();
    if (!position || JSON.stringify(position) === lastPosition) return;
    lastCheckpoint = Date.now();
    try {
      state.save(toSaved(path, { position, lastTime, rules: engine.save() }));
      lastPosition = JSON.stringify(position);
      isSaveFailing = false;
    } catch (err) {
      // Detection matters more than the state; it is tried again next time.
      if (!isSaveFailing) notice(`can't save the state, so a restart would repeat or miss lines: ${errorMessage(err)}`);
      isSaveFailing = true;
    }
  }

  const done = (async () => {
    for await (const item of follower.items()) {
      switch (item.type) {
        case 'line': {
          const { event, info } = parser.read(item.text, ++lineNo);
          if (info) {
            lastTime = info.time;
            engine.line(info);
          }
          if (event) engine.push(event);
          if (!catchingUp) tap?.({ text: item.text, lineNo, event, info });
          if (++sinceFlush >= 1000) flush();
          break;
        }
        case 'idle':
          flush();
          idle();
          if (Date.now() - lastCheckpoint >= checkpointMs) await checkpoint();
          isReady();
          break;
        case 'resumed': {
          caughtUp();
          const open = tracker.size();
          notice(`carrying on in ${item.file}${'offset' in item ? ` at byte ${item.offset}` : ''}, ${open} ${open === 1 ? 'incident' : 'incidents'} still open`);
          break;
        }
        case 'lost':
          caughtUp();
          notice(`the saved position in ${path} is gone (rotated away, or the log was edited); reading the log from its start`);
          break;
        case 'skipped':
          caughtUp();
          notice('the last entry read is no longer in the journal; entries written since then may be missing');
          break;
        case 'interrupted':
          notice(`journalctl stopped (${item.reason}); starting it again`);
          break;
        case 'empty':
          notice('there are no login messages in the journal yet');
          break;
        case 'unreadable':
          notice(`can't read all of ${item.file}; some lines written while this was not running are missing`);
          break;
        case 'rotated':
          notice(`${path} was rotated; following the new file`);
          break;
        case 'missing':
          notice(`${path} is missing; waiting for it to come back`);
          break;
        case 'truncated':
          notice(`${path} shrank from ${item.fromBytes} to ${item.toBytes} bytes without being rotated`);
          engine.signal({ type: 'truncated', time: lastTime, line: lineNo, fromBytes: item.fromBytes, toBytes: item.toBytes });
          break;
      }
    }
    flush();
    idle();
    await checkpoint();
    dispatch(tracker.closeAll());
    const reports = await Promise.all(sinks.map((s) => s.close?.(closeDeadlineMs)));
    return { lines: catchingUp ? 0 : lineNo - reread, stats: parser.stats, health: { ...parser.health.evicted, ...engine.health.evicted }, sinks: reports, size: engine.size() };
  })();

  return {
    /** Resolves when the follower has stopped and the sinks have closed. */
    done,
    /** Resolves the first time it has caught up with the log. */
    ready,
    /** Stops following; `done` resolves after a last read and the sinks' close. */
    async stop() {
      await follower.stop();
      return done;
    },
    engine,
    tracker,
  };
}
