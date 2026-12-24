// Limits on the database, by age and by size (docs/adr/0024). Without them it
// grows with every line, and how many lines there are is up to whoever is
// attacking.
//
// Raw lines and events go oldest first, a little at a time so that live mode
// isn't held up. Each run counts how many lines it lost, so that the dashboard
// can say so. A run that another process may still be writing is never removed,
// nor are incidents that are open.

import { errorMessage } from './cli.js';

/** @typedef {import('node:sqlite').DatabaseSync} DatabaseSync */

/**
 * @typedef {object} StorageLimits
 * @property {number | null} [keepMs]  Remove what is older than this.
 * @property {number | null} [maxBytes]  Remove the oldest data when the database gets larger.
 */

const DAY = 86_400_000;
const HOUR = 3_600_000;
const LINES_AT_ONCE = 10_000;
/** Smaller steps for the size limit, to not remove more than needed. */
const LINES_PER_STEP = 1000;
const INCIDENTS_PER_STEP = 1000;

// A finished run, or one that a later run on the same log has replaced: live
// mode was killed and started again.
const IS_OVER = '(finished_at IS NOT NULL OR EXISTS (SELECT 1 FROM runs later WHERE later.source = runs.source AND later.mode = runs.mode AND later.id > runs.id))';

/**
 * @param {DatabaseSync} db
 * @param {StorageLimits} limits
 * @param {(db: DatabaseSync, work: () => void) => void} inTransaction
 */
export function createRetention(db, { keepMs = null, maxBytes = null }, inTransaction) {
  let lastByAge = -Infinity;
  let removedLines = 0;
  let removedRuns = 0;

  /** @param {string} sql @param {(string | number)[]} params @returns {any} */
  const row = (sql, ...params) => db.prepare(sql).get(...params);
  /** @param {string} pragma */
  const pragma = (pragma) => Number(row(`PRAGMA ${pragma}`)[pragma]);
  const usedBytes = () => (pragma('page_count') - pragma('freelist_count')) * pragma('page_size');

  /**
   * Removes a run's first lines, and their events.
   * @param {number} run
   * @param {number} before  Only lines before this one.
   * @param {number} atMost
   * @returns {number} How many lines.
   */
  function dropLines(run, before, atMost) {
    const last = row(`SELECT MAX(line) AS line FROM (SELECT line FROM lines WHERE run = ? AND line < ? ORDER BY line LIMIT ?)`, run, before, atMost).line;
    if (last === null) return 0;
    let dropped = 0;
    inTransaction(db, () => {
      dropped = Number(db.prepare('DELETE FROM lines WHERE run = ? AND line <= ?').run(run, last).changes);
      db.prepare('DELETE FROM events WHERE run = ? AND line <= ?').run(run, last);
      db.prepare(`UPDATE runs SET stats = json_set(COALESCE(stats, '{}'), '$.removedLines',
        COALESCE(json_extract(stats, '$.removedLines'), 0) + ?) WHERE id = ?`).run(dropped, run);
    });
    removedLines += dropped;
    return dropped;
  }

  /** @param {number} run */
  function dropRun(run) {
    while (dropLines(run, Number.MAX_SAFE_INTEGER, LINES_AT_ONCE) > 0);
    db.prepare('DELETE FROM runs WHERE id = ?').run(run); // incidents and findings cascade
    removedRuns++;
  }

  /**
   * @param {number} keep
   * @param {number} now
   */
  function byAge(keep, now) {
    // A report is as old as the day it was made: the log in it may be from
    // years ago.
    const madeBefore = new Date(now - keep).toISOString();
    for (const { id } of /** @type {{ id: number }[]} */ (db.prepare(
      `SELECT id FROM runs WHERE mode = 'file' AND ${IS_OVER} AND COALESCE(finished_at, started_at) < ?`).all(madeBefore))) dropRun(id);

    // Live runs go on for months, so theirs is the log's own time, which is the
    // server's wall clock.
    const wallNow = now - new Date(now).getTimezoneOffset() * 60_000;
    const cutoff = wallNow - keep;
    for (const { id, isOver } of /** @type {{ id: number, isOver: number }[]} */ (db.prepare(
      `SELECT id, ${IS_OVER} AS isOver FROM runs WHERE mode = 'follow'`).all())) {
      // Everything before the first line that is recent. One dated in the
      // future isn't, or it would keep all that follow it.
      const recent = row('SELECT line FROM lines WHERE run = ? AND time BETWEEN ? AND ? ORDER BY line LIMIT 1', id, cutoff, wallNow + DAY);
      if (recent || row('SELECT 1 FROM lines WHERE run = ? AND time < ? LIMIT 1', id, cutoff)) {
        while (dropLines(id, recent?.line ?? Number.MAX_SAFE_INTEGER, LINES_AT_ONCE) > 0);
      }
      db.prepare(`DELETE FROM incidents WHERE run = ? AND last < ?${isOver ? '' : ' AND closed = 1'}`).run(id, cutoff);
      const isEmpty = !row('SELECT 1 FROM lines WHERE run = ? UNION ALL SELECT 1 FROM incidents WHERE run = ? LIMIT 1', id, id);
      if (isOver && isEmpty) db.prepare('DELETE FROM runs WHERE id = ? AND COALESCE(finished_at, started_at) < ?').run(id, madeBefore);
    }
  }

  /** Removes a little of the oldest data. @returns {boolean} Whether there was any. */
  function dropOldest() {
    for (const { id, isOver } of /** @type {{ id: number, isOver: number }[]} */ (db.prepare(
      `SELECT id, ${IS_OVER} AS isOver FROM runs ORDER BY id`).all())) {
      if (dropLines(id, Number.MAX_SAFE_INTEGER, LINES_PER_STEP) > 0) return true;
      if (isOver) {
        dropRun(id);
        return true;
      }
      const { changes } = db.prepare(`DELETE FROM incidents WHERE id IN
        (SELECT id FROM incidents WHERE run = ? AND closed = 1 ORDER BY id LIMIT ?)`).run(id, INCIDENTS_PER_STEP);
      if (changes > 0) return true;
    }
    return false;
  }

  return {
    /**
     * Removes what is over the limits. Cheap when nothing is. Must be called
     * outside a transaction.
     * @param {number} now  Real time, ms.
     * @param {boolean} [force]  Look at ages now, rather than once an hour.
     */
    apply(now, force = false) {
      if (keepMs !== null && (force || now - lastByAge >= HOUR)) {
        lastByAge = now;
        byAge(keepMs, now);
      }
      // Some room on both sides: the limit isn't passed between two checks, and
      // not every check removes something.
      if (maxBytes !== null && usedBytes() > 0.95 * maxBytes) {
        while (usedBytes() > 0.85 * maxBytes && dropOldest());
      }
    },
    /**
     * Gives space back to the disk, if the file is over its limit. SQLite reuses
     * freed space but doesn't shrink the file by itself.
     */
    compact() {
      if (maxBytes === null || pragma('page_count') * pragma('page_size') <= maxBytes) return;
      try {
        db.exec('VACUUM');
        db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
      } catch (err) {
        // It needs free disk space, and nobody else using the database. The
        // file still won't grow, so go on.
        console.error(`can't shrink the database file: ${errorMessage(err)}`);
      }
    },
    /** What has been removed so far. */
    removed: () => ({ lines: removedLines, runs: removedRuns }),
  };
}
