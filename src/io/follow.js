// Follows a log file as it is written, like `tail -F`, and survives what
// logrotate and attackers do to it:
//
// - new lines, including a last line still being written (held until its
//   newline arrives);
// - rotation by rename ("create" mode): the old file is read to its end, then
//   the new one is opened and read from the start;
// - copytruncate: the file is copied to auth.log.1 and emptied in place. A file
//   that shrinks while a freshly written sibling (auth.log.1, auth.log-2026…)
//   exists is a rotation;
// - truncation without such a sibling is reported as "truncated", which the
//   log-tampering rule treats as high: nothing legitimate empties auth.log;
// - the file disappearing for a while, and coming back.
//
// Given a saved position, it starts there instead: lines read before the
// position come first, so the rules can catch up, then 'resumed', then
// everything written since, through any rotations in between (docs/adr/0020).
//
// It polls with stat() rather than using fs.watch, which behaves differently
// on every platform and misses events on network filesystems. Inodes are
// compared as bigints so they are exact on every OS.

import { readdir, open, stat } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { LineSplitter } from '../core/lines.js';
import { canUnpack, hashTail, locate, looksRotated, readFrom, rotatedSince } from './rotated.js';

/** @typedef {import('./state.js').Position} Position */

/**
 * Lines and events, in order. 'idle' comes after each poll that has caught up
 * with the file, so a consumer knows when to flush. When resuming, lines before
 * 'resumed' were read by an earlier run; 'lost' comes in its place if the
 * position is gone, and the log is then read from its start. 'unreadable' is a
 * rotated copy whose lines are missing.
 * @typedef {{ type: 'line', text: string }
 *   | { type: 'rotated' }
 *   | { type: 'missing' }
 *   | { type: 'idle' }
 *   | { type: 'resumed', file: string, offset: number }
 *   | { type: 'lost' }
 *   | { type: 'unreadable', file: string }
 *   | { type: 'truncated', fromBytes: number, toBytes: number }} FollowItem
 */

/**
 * @param {string} path
 * @param {object} [options]
 * @param {number} [options.pollMs]  How often to check the file.
 * @param {boolean} [options.fromStart]  Read what is already in the file first (default: start at its end).
 * @param {number} [options.maxLineLength]  Passed to LineSplitter.
 * @param {number} [options.chunkSize]  Bytes per read.
 * @param {number} [options.maxReadPerPoll]  Bytes read before yielding to the next poll, so a huge backlog
 *   is processed in slices and stop() stays responsive.
 * @param {number} [options.rotationWindowMs]  How recent a rotated sibling must be for a shrink to count as rotation.
 * @param {{ position: Position, savedAt: number } | null} [options.resume]  Carry on from here (wins over fromStart).
 * @param {number} [options.maxReplay]  Most bytes before the position to read again.
 * @param {boolean} [options.holdPartial]  Leave an unfinished last line for the next run, instead of
 *   returning it at stop().
 */
export function createFollower(path, {
  pollMs = 250, fromStart = false, maxLineLength, chunkSize = 64 * 1024, maxReadPerPoll = 8 << 20, rotationWindowMs = 60_000,
  resume = null, maxReplay = 64 << 20, holdPartial = false,
} = {}) {
  let stopped = false;
  /** @type {(() => void) | null} */
  let wake = null;
  /** @type {Promise<void> | null} */
  let running = null;
  const splitter = new LineSplitter(maxLineLength);
  let toResume = resume;
  /** @type {import('node:fs/promises').FileHandle | null} */
  let handle = null;
  let inode = -1n;
  let offset = 0;
  /** Where reading this file began, and the end of its last whole line. */
  let start = 0;
  let lineEnd = 0;
  /** The position when the file was closed at stop(). */
  /** @type {Position | null} */
  let finalPosition = null;

  /** Waits for the next poll, or until stop(). */
  const pause = () => new Promise((resolve) => {
    const timer = setTimeout(() => { wake = null; resolve(undefined); }, pollMs);
    wake = () => { clearTimeout(timer); wake = null; resolve(undefined); };
  });

  /** @returns {Promise<import('node:fs').BigIntStats | null>} */
  async function statOrNull() {
    try {
      return await stat(path, { bigint: true });
    } catch (err) {
      const code = /** @type {NodeJS.ErrnoException} */ (err).code;
      // EPERM: on Windows a file being deleted can't be opened or stat'ed.
      if (code === 'ENOENT' || code === 'EPERM') return null;
      throw err;
    }
  }

  /** Whether logrotate just made a copy of the file next to it. */
  async function freshlyRotated() {
    const dir = dirname(path);
    const since = Date.now() - rotationWindowMs;
    let entries;
    try {
      entries = await readdir(dir);
    } catch {
      return false;
    }
    for (const entry of entries) {
      if (!looksRotated(join(dir, entry), path)) continue;
      const s = await stat(join(dir, entry)).catch(() => null);
      if (s && s.mtimeMs >= since) return true;
    }
    return false;
  }

  /** @returns {Promise<Position | null>} */
  async function currentPosition() {
    if (!handle || toResume) return null;
    const tail = await hashTail(handle, lineEnd);
    return tail === null ? null : { inode: String(inode), start, offset: lineEnd, tail };
  }

  /** @returns {AsyncGenerator<FollowItem>} */
  async function* items() {
    let opened = false;
    let missing = false;
    const buffer = Buffer.alloc(chunkSize);

    /**
     * Reads what has been appended since the last read, up to byte `end`.
     * @returns {AsyncGenerator<FollowItem>}
     */
    async function* drain(end = Infinity) {
      if (!handle) return;
      let read = 0;
      while (read < maxReadPerPoll && offset < end) {
        const { bytesRead } = await handle.read(buffer, 0, Math.min(buffer.length, end - offset), offset);
        if (bytesRead === 0) break;
        const newline = buffer.subarray(0, bytesRead).lastIndexOf(0x0a);
        if (newline !== -1) lineEnd = offset + newline + 1;
        offset += bytesRead;
        read += bytesRead;
        for (const text of splitter.push(buffer.subarray(0, bytesRead))) yield /** @type {FollowItem} */ ({ type: 'line', text });
      }
    }

    /** @param {number} at */
    const startAt = (at) => { offset = start = lineEnd = at; };

    /**
     * Finds the saved position, and reads up to the present: the lines before
     * it, those after it, and any copies rotated since. The log is opened
     * before looking for copies: if it is rotated meanwhile, it is still the
     * one to read after them.
     * @param {NonNullable<typeof resume>} saved
     * @returns {AsyncGenerator<FollowItem>}
     */
    async function* pickUp({ position, savedAt }) {
      handle = await open(path, 'r');
      const info = await handle.stat({ bigint: true });
      inode = info.ino;
      startAt(0);
      const found = await locate({ file: path, handle, inode: String(inode) }, position);
      if (!found) {
        yield { type: 'lost' };
        const shrank = String(info.ino) === position.inode && Number(info.size) < position.offset;
        if (shrank && !(await rotatedSince(path, savedAt))) {
          yield { type: 'truncated', fromBytes: position.offset, toBytes: Number(info.size) };
        }
        return;
      }

      // With a limit, reading begins inside a line. Begin one byte early, so
      // that the first "line" is always the rest of that one, and drop it: an
      // attacker could have made it look like a whole line.
      const isCut = position.offset - maxReplay > position.start;
      const from = isCut ? position.offset - maxReplay - 1 : position.start;
      let toDrop = isCut ? 1 : 0;
      const resumed = /** @type {const} */ ({ type: 'resumed', file: found.file, offset: position.offset });

      if (found.file === path) {
        startAt(from);
        for (let before = -1; offset < position.offset && offset !== before && !stopped;) {
          before = offset; // no progress means it just shrank, which the main loop deals with
          for await (const item of drain(position.offset)) if (toDrop-- <= 0) yield item;
        }
        if (stopped) return;
        splitter.end();
        startAt(offset);
        start = Math.min(position.start, offset);
        yield resumed;
        return;
      }

      let left = position.offset - from;
      let isResumed = false;
      for (const file of [found.file, ...found.newer]) {
        try {
          if (!canUnpack(file)) throw new Error('unknown compression');
          for await (const chunk of readFrom(file, file === found.file ? from : 0)) {
            if (stopped) return;
            const before = chunk.subarray(0, left);
            left -= before.length;
            for (const text of splitter.push(before)) if (toDrop-- <= 0) yield { type: 'line', text };
            if (left > 0) continue;
            if (!isResumed) {
              isResumed = true;
              splitter.end();
              yield resumed;
            }
            for (const text of splitter.push(chunk.subarray(before.length))) yield { type: 'line', text };
          }
        } catch {
          yield { type: 'unreadable', file };
        }
        // Whatever went wrong, what comes next is new and must be reported.
        if (!isResumed) {
          isResumed = true;
          left = 0;
          splitter.end();
          yield resumed;
        }
        const last = splitter.end();
        if (last !== null) yield { type: 'line', text: last };
      }
      yield { type: 'rotated' };
    }

    async function closeHandle() {
      await handle?.close();
      handle = null;
    }

    try {
      while (!stopped) {
        const info = await statOrNull();
        if (handle && info && info.ino !== inode) {
          // Renamed away and replaced: finish the old file first.
          yield* drain();
          const last = splitter.end();
          if (last !== null) yield { type: 'line', text: last };
          await closeHandle();
        }
        if (!handle && info && toResume) {
          yield* pickUp(toResume);
          if (stopped) break;
          toResume = null;
          opened = true;
          continue; // look again: it may have been rotated in the meantime
        }
        if (!handle) {
          if (info) {
            handle = await open(path, 'r');
            inode = info.ino;
            startAt(!opened && !fromStart ? Number(info.size) : 0);
            if (opened) yield { type: 'rotated' };
            opened = true;
            missing = false;
          } else if (!missing && opened) {
            missing = true;
            yield { type: 'missing' };
          }
        } else if (!info) {
          // Gone (deleted, or renamed with nothing in its place yet). Keep
          // reading the open file: processes may still be writing to it.
          yield* drain();
          if (!missing) {
            missing = true;
            yield { type: 'missing' };
          }
        } else if (Number(info.size) < offset) {
          const fromBytes = offset;
          splitter.end();
          if (await freshlyRotated()) {
            yield { type: 'rotated' };
            startAt(0);
          } else {
            yield { type: 'truncated', fromBytes, toBytes: Number(info.size) };
            const from = Math.min(start, Number(info.size));
            startAt(Number(info.size));
            start = from;
          }
        }
        yield* drain();
        yield { type: 'idle' };
        if (!stopped) await pause();
      }
      if (!toResume) {
        yield* drain();
        const last = splitter.end();
        if (last !== null && !holdPartial) yield { type: 'line', text: last };
      }
    } finally {
      finalPosition = await currentPosition();
      await closeHandle();
    }
  }

  return {
    /**
     * Lines and events, until stop(). Can be iterated once.
     * @returns {AsyncGenerator<FollowItem>}
     */
    items() {
      /** @type {() => void} */
      let finish = () => {};
      running = new Promise((resolve) => { finish = () => resolve(undefined); });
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
     * The end of the last whole line handed out, for a later `resume`. To be
     * asked at an 'idle' item, or after the end. Null when there is none (yet):
     * no file, or still catching up with a saved position.
     */
    position: async () => finalPosition ?? currentPosition(),
    /** Lines cut off for being too long, so far. */
    get oversized() {
      return splitter.oversized;
    },
    /** Stops after a last read; resolves once the iteration has ended. */
    async stop() {
      stopped = true;
      wake?.();
      await running;
    },
  };
}
