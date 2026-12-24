// The state file of live mode (--state): where reading got to, and what the
// rules learned that the log can't teach them again (docs/adr/0021). It holds
// usernames and networks, so only its owner may read it, but no log lines.
//
// It is validated strictly. A damaged file is an error rather than a fresh
// start, which would skip everything logged since it was saved.

import { closeSync, fsyncSync, openSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs';
import { resolve } from 'node:path';
import { errorMessage } from './cli.js';

const VERSION = 1;

/**
 * A place in a log file that can be found again after the file was renamed,
 * copied or compressed.
 * @typedef {object} Position
 * @property {string} inode  Of the file, when it was saved.
 * @property {number} start  Where reading this file began: earlier lines were never analyzed.
 * @property {number} offset  The end of the last whole line read.
 * @property {string} tail  Hash of the bytes just before `offset` (io/rotated.js).
 */

/** @typedef {import('./journal.js').JournalPosition} JournalPosition */

/** Stands for the systemd journal where a log's path is expected. No path resolves to it. */
export const JOURNAL = 'journal:';

/**
 * @typedef {object} LiveState
 * @property {Position | JournalPosition} position  Which one depends on the log.
 * @property {number} lastTime  Log time of the last line read, ms.
 * @property {Record<string, unknown>} rules  What rules saved, by rule name.
 */

/** @typedef {LiveState & { version: number, log: string, savedAt: number }} SavedState */

/** @param {string} log */
const idOf = (log) => (log === JOURNAL ? log : resolve(log));

/**
 * Completes a state for saving.
 * @param {string} log  The log it belongs to: a path, or JOURNAL.
 * @param {LiveState} state
 * @returns {SavedState}
 */
export function toSaved(log, state) {
  return { version: VERSION, log: idOf(log), savedAt: Date.now(), ...state };
}

/**
 * @param {string} path
 * @param {string} log  The log about to be followed.
 * @returns {SavedState | null}  Null if there is no such file yet.
 */
export function loadState(path, log) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (err) {
    if (/** @type {NodeJS.ErrnoException} */ (err).code === 'ENOENT') return null;
    throw new Error(`can't read state file ${path}: ${errorMessage(err)}`, { cause: err });
  }
  let state;
  try {
    state = JSON.parse(text);
  } catch {
    state = null;
  }
  if (!isState(state)) {
    throw new Error(`state file ${path} is damaged or from another version; delete it to start over (at the end of the log, or with --from-start)`);
  }
  if (state.log !== idOf(log)) throw new Error(`state file ${path} is for ${state.log}, not ${idOf(log)}`);
  return state;
}

/**
 * Writes the state so that a crash leaves either the old file or the new one.
 * @param {string} path
 * @param {SavedState} state
 */
export function saveState(path, state) {
  const temporary = `${path}.tmp`;
  // Created anew, so it is never someone else's file or link.
  rmSync(temporary, { force: true });
  const fd = openSync(temporary, 'wx', 0o600);
  try {
    writeSync(fd, JSON.stringify(state));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(temporary, path);
}

/** @param {any} s @returns {s is SavedState} */
function isState(s) {
  const p = s?.position;
  const isOffset = (/** @type {unknown} */ n) => Number.isSafeInteger(n) && /** @type {number} */ (n) >= 0;
  return s?.version === VERSION && typeof s.log === 'string' && Number.isFinite(s.savedAt) && Number.isFinite(s.lastTime)
    && typeof s.rules === 'object' && s.rules !== null
    && (s.log === JOURNAL
      ? typeof p?.cursor === 'string' && /^[\x21-\x7e]{1,1000}$/.test(p.cursor) && isOffset(p.time) && isOffset(p.since)
      : typeof p?.inode === 'string' && typeof p.tail === 'string' && isOffset(p.start) && isOffset(p.offset) && p.start <= p.offset);
}
