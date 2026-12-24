// Reads the systemd journal through journalctl, for servers that keep no
// auth.log (docs/adr/0023): all of it, or followed as it is written, from
// where an earlier run stopped if there was one.
//
// journalctl is started directly, without a shell, and nothing from the log
// ends up in its arguments. The one value that isn't fixed is a cursor, which
// journald makes up.
//
// What rsyslog would put in auth.log is asked for: syslog and native messages
// of the facilities auth and authpriv.

import { spawn } from 'node:child_process';
import { toLogLine } from '../core/journal.js';
import { LineSplitter } from '../core/lines.js';

/** @typedef {import('../core/journal.js').JournalEntry} JournalEntry */

/**
 * A place in the journal.
 * @typedef {object} JournalPosition
 * @property {string} cursor  The last entry read.
 * @property {number} time  Its time, in microseconds.
 * @property {number} since  Entries before this time (microseconds) were never analyzed.
 */

/**
 * Like the items of createFollower (follow.js). 'skipped' comes in place of
 * 'resumed' if the saved entry is gone: reading goes on with the first one after
 * it. 'interrupted' is journalctl ending by itself; it is started again.
 * @typedef {{ type: 'line', text: string }
 *   | { type: 'idle' }
 *   | { type: 'empty' }
 *   | { type: 'resumed', file: string }
 *   | { type: 'skipped' }
 *   | { type: 'interrupted', reason: string }} JournalItem
 */

const FILTER = ['SYSLOG_FACILITY=4', 'SYSLOG_FACILITY=10', '_TRANSPORT=syslog', '_TRANSPORT=journal'];
const FORMAT = ['--output=json', '--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_HOSTNAME,_PID,_UID', '--no-pager'];
// Values over 4096 bytes are left out, but one byte may take five characters.
const MAX_ENTRY = 128 * 1024;
const NO_ACCESS = /insufficient permissions|not seeing messages from other users/i;
const DAY = 24 * 3_600_000;
/** Lines handed out before the consumer gets an 'idle' to save its position. */
const SLICE = 20_000;

/** The server's UTC offset. @param {number} ms */
const localOffset = (ms) => -new Date(ms).getTimezoneOffset();

/** @param {number} micros */
const atTime = (micros) => `--since=@${Math.floor(micros / 1e6)}.${String(micros % 1e6).padStart(6, '0')}`;

/**
 * Starts journalctl.
 * @param {string} command
 * @param {string[]} args
 */
function launch(command, args) {
  const child = spawn(command, [...FORMAT, ...args, ...FILTER], {
    stdio: ['ignore', 'pipe', 'pipe'],
    // Its messages are matched, so they must be in English. It needs nothing
    // else from the environment, which can hold the webhook URL.
    env: { PATH: process.env.PATH, LC_ALL: 'C' },
    // In a group of its own, Ctrl+C in the terminal doesn't reach it: this
    // process stops it, once it has read what is left.
    detached: true,
  });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (text) => { stderr = (stderr + text).slice(0, 4096); });
  /** @type {NodeJS.ErrnoException | null} */
  let failure = null;
  child.on('error', (err) => { failure = err; });
  let isClosed = false;
  /** @type {Promise<void>} */
  const closed = new Promise((resolve) => {
    child.on('close', () => { isClosed = true; resolve(); });
  });
  const splitter = new LineSplitter(MAX_ENTRY);
  return {
    child,
    closed,
    isClosed: () => isClosed,
    /** @param {Buffer} chunk */
    entries: (chunk) => splitter.push(chunk).map((json) => toLogLine(json, localOffset)).filter((e) => e !== null),
    /** Why its output can't be relied on, or null. Complete once it has closed. */
    problem() {
      if (failure) return failure.code === 'ENOENT' ? 'journalctl is not installed; --journal needs systemd' : failure.message;
      if (NO_ACCESS.test(stderr)) return 'this user may not read all of it; run as root, or add the user to the systemd-journal group';
      if (child.exitCode !== 0) return stderr.trim().split('\n')[0] || `journalctl ended with ${child.signalCode ?? `status ${child.exitCode}`}`;
      return null;
    },
  };
}

/**
 * Entries that are in the journal now, in batches.
 * @param {string} command
 * @param {string[]} [args]  Which ones.
 * @returns {AsyncGenerator<JournalEntry[]>}
 * @throws {Error} If they can't be read, or not all of them.
 */
async function* read(command, args = []) {
  const run = launch(command, args);
  try {
    for await (const chunk of run.child.stdout) yield run.entries(chunk);
    await run.closed;
    const problem = run.problem();
    if (problem !== null) throw new Error(problem);
  } finally {
    run.child.kill();
  }
}

/**
 * One entry, if there is any: the newest, or the one at a cursor.
 * @param {string} command
 * @param {string[]} args
 */
async function only(command, args) {
  /** @type {JournalEntry | null} */
  let found = null;
  for await (const [entry] of read(command, ['--lines=1', ...args])) found ??= entry ?? null;
  return found;
}

/**
 * Everything in the journal, as the text of an auth.log.
 * @param {string} [command]
 * @returns {AsyncGenerator<string>}
 */
export async function* readJournal(command = 'journalctl') {
  let isEmpty = true;
  for await (const entries of read(command)) {
    if (entries.length === 0) continue;
    isEmpty = false;
    yield entries.map((e) => `${e.text}\n`).join('');
  }
  // Every machine with logins has some. "No incidents" would be a claim about
  // a log that isn't there.
  if (isEmpty) throw new Error('there are no login messages in it');
}

/**
 * @param {object} [options]
 * @param {string} [options.command]
 * @param {number} [options.pollMs]  How long without new entries counts as caught up.
 * @param {boolean} [options.fromStart]  Read what is already there first (default: start at the end).
 * @param {{ position: JournalPosition } | null} [options.resume]  Carry on from here (wins over fromStart).
 * @param {number} [options.replayMs]  How far before the position to read again.
 * @param {number} [options.retryMs]  Wait before starting journalctl again; doubles up to a minute.
 */
export function createJournalFollower({ command = 'journalctl', pollMs = 250, fromStart = false, resume = null, replayMs = 2 * DAY, retryMs = 1000 } = {}) {
  let stopped = false;
  /** @type {(() => void) | null} */
  let wake = null;
  /** @type {Promise<void> | null} */
  let running = null;
  /** The last entry handed out. */
  let last = resume ? { cursor: resume.position.cursor, time: resume.position.time } : null;
  let since = resume?.position.since ?? 0;
  let isCatchingUp = true;

  /**
   * Waits this long, or until stop() or `emitter` has news.
   * @param {number} ms
   * @param {import('node:stream').Readable} [emitter]
   */
  const pause = (ms, emitter) => new Promise((resolve) => {
    const done = () => {
      clearTimeout(timer);
      for (const event of ['readable', 'end']) emitter?.off(event, done);
      wake = null;
      resolve(undefined);
    };
    const timer = setTimeout(done, ms);
    for (const event of ['readable', 'end']) emitter?.on(event, done);
    wake = done;
  });

  /** @param {JournalEntry[]} entries @returns {Generator<JournalItem>} */
  function* handOut(entries) {
    for (const entry of entries) {
      last = entry;
      yield { type: 'line', text: entry.text };
    }
  }
  const afterLast = () => (last ? [`--after-cursor=${last.cursor}`] : []);

  /** What is in the journal and not read yet. @returns {AsyncGenerator<JournalItem>} */
  async function* rest() {
    for await (const entries of read(command, afterLast())) yield* handOut(entries);
  }

  /**
   * The entries before the saved position that the rules need to catch up.
   * @param {JournalPosition} position
   * @returns {AsyncGenerator<JournalItem>}
   */
  async function* replay(position) {
    // For a cursor that is gone, journalctl takes the closest entry instead.
    if ((await only(command, [`--cursor=${position.cursor}`]))?.cursor !== position.cursor) {
      yield { type: 'skipped' };
      return;
    }
    const from = Math.max(position.since, position.time - replayMs * 1000);
    // It ends at the saved entry. If the clock was set back, or that entry is
    // the one before the first start, a later one may come first: stop there, as
    // everything after the saved entry is still to be read as new.
    replaying: for await (const entries of read(command, [atTime(from)])) {
      for (const { cursor, time, text } of entries) {
        if (stopped || time > position.time) break replaying;
        yield { type: 'line', text };
        if (cursor === position.cursor) break replaying;
      }
    }
    if (!stopped) yield { type: 'resumed', file: 'the journal' };
  }

  /** @returns {AsyncGenerator<JournalItem>} */
  async function* items() {
    // Also shows whether the journal can be read, before anything relies on it.
    const newest = await only(command, []);
    if (!newest) yield { type: 'empty' };
    if (resume) {
      yield* replay(resume.position);
    } else if (newest && !fromStart) {
      last = newest;
      since = newest.time + 1;
    }
    if (stopped) return;
    isCatchingUp = false;
    yield* rest();
    yield { type: 'idle' };

    let delay = retryMs;
    while (!stopped) {
      // --follow alone would begin with the last ten entries.
      const run = launch(command, ['--follow', '--no-tail', ...afterLast()]);
      try {
        for (let handedOut = 0; !stopped;) {
          const chunk = run.child.stdout.read();
          if (chunk !== null) {
            const entries = run.entries(chunk);
            yield* handOut(entries);
            delay = retryMs;
            if ((handedOut += entries.length) < SLICE) continue;
          }
          handedOut = 0;
          yield { type: 'idle' };
          if (chunk !== null) continue;
          if (run.child.stdout.readableEnded || run.isClosed()) break;
          await pause(pollMs, run.child.stdout);
        }
      } finally {
        run.child.kill();
        await run.closed;
      }
      if (stopped) break;
      yield { type: 'interrupted', reason: run.problem() ?? 'it ended by itself' };
      await pause(delay);
      delay = Math.min(delay * 2, 60_000);
    }
    yield* rest();
  }

  return {
    /**
     * Lines and events, until stop(). Can be iterated once.
     * @returns {AsyncGenerator<JournalItem>}
     */
    items() {
      /** @type {() => void} */
      let finish = () => {};
      running = new Promise((resolve) => { finish = resolve; });
      const inner = items();
      return (async function* () {
        try {
          yield* inner;
        } finally {
          finish();
        }
      })();
    },
    /**
     * The last entry handed out, for a later `resume`. Null while catching up
     * with a saved position, or if there was no entry yet.
     * @returns {Promise<JournalPosition | null>}
     */
    position: async () => (last && !isCatchingUp ? { cursor: last.cursor, time: last.time, since } : null),
    /** Stops after a last read; resolves once the iteration has ended. */
    async stop() {
      stopped = true;
      wake?.();
      await running;
    },
  };
}
