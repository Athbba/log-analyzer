// What a run holds about one source: an IPv4 address, or an IPv6 network, as
// the rules count them (core/net.js). Read-only, every value a bound
// parameter, and every list capped with its real count beside it.

import { sourceOf } from '../core/net.js';
import { BY_SEVERITY, failureTrace, INCIDENT_ROWS } from './queries.js';

/** @typedef {import('node:sqlite').DatabaseSync} DatabaseSync */
/** @typedef {import('./queries.js').IncidentListRow} IncidentListRow */

export const LIMITS = { accounts: 50, logins: 100, incidents: 100, names: 20, lines: 60 };
const TRACE_BUCKETS = 160;

/**
 * A source's events: the two types that have an address. Without the index
 * named, SQLite reads the whole run, even for a source with two lines in it.
 */
const EVENTS = "events INDEXED BY events_by_source WHERE run = ? AND type IN ('failure', 'success') AND source = ?";

/**
 * The source an address belongs to, if the run has anything about it.
 * @param {DatabaseSync} db
 * @param {number} run
 * @param {string} text  From the request: an address, or a source as stored.
 * @returns {string | null}
 */
export function findSource(db, run, text) {
  const { prefix } = /** @type {{ prefix: number | null }} */ (
    db.prepare("SELECT json_extract(options, '$.bruteForce.ipv6Prefix') AS prefix FROM runs WHERE id = ?").get(run) ?? { prefix: null });
  const known = db.prepare(`SELECT EXISTS (SELECT 1 FROM ${EVENTS})
    OR EXISTS (SELECT 1 FROM incidents WHERE run = ? AND ip = ?) AS known`);
  for (const source of new Set([text, sourceOf(text, prefix ?? 64)])) {
    if (/** @type {{ known: number }} */ (known.get(run, source, run, source)).known) return source;
  }
  return null;
}

/**
 * Incidents of other sources, or of none, with a finding that involves this
 * one: an attack on one account that it took part in, a change or a sudo
 * command while it was logged in, or a login after its break-in. A finding
 * lists only its busiest sources, so past those the events decide.
 */
const RELATED = `i.run = ? AND i.ip IS NOT ? AND i.id IN (
  WITH own (ip) AS (SELECT ? UNION SELECT ip FROM events INDEXED BY events_by_source WHERE run = ? AND type = 'success' AND source = ?)
  SELECT f.incident FROM incidents o JOIN findings f ON f.incident = o.id
  WHERE o.run = ? AND o.ip IS NOT ? AND CASE
    WHEN f.rule IN ('distributed-brute-force', 'slow-guessing') THEN
      EXISTS (SELECT 1 FROM json_each(f.data, '$.sources') s WHERE json_extract(s.value, '$.ip') = ?)
      OR (json_extract(f.data, '$.sourceCount') > json_array_length(f.data, '$.sources')
        AND EXISTS (SELECT 1 FROM events e WHERE e.run = ? AND e.type = 'failure' AND e.source = ? AND e.user = f.user AND e.time BETWEEN f.time AND f.until))
    WHEN f.rule IN ('account-change', 'sudo-abuse', 'new-key') THEN
      EXISTS (SELECT 1 FROM json_each(f.data, '$.sessionIps') s WHERE s.value IN (SELECT ip FROM own))
      OR json_extract(f.data, '$.afterBreach.ip') IN (SELECT ip FROM own)
    ELSE 0 END)`;

/**
 * @param {DatabaseSync} db
 * @param {string} where
 * @param {(string | number)[]} params
 */
function incidentsWhere(db, where, params) {
  const rows = /** @type {IncidentListRow[]} */ (db.prepare(`${INCIDENT_ROWS} WHERE ${where} ${BY_SEVERITY} LIMIT ?`).all(...params, LIMITS.incidents));
  const count = rows.length < LIMITS.incidents ? rows.length
    : Number(/** @type {{ n: number }} */ (db.prepare(`SELECT COUNT(*) AS n FROM incidents i WHERE ${where}`).get(...params)).n);
  return { rows, count };
}

/** Names from a query asked for one more than are listed. @param {unknown[]} rows */
const capped = (rows) => ({
  list: /** @type {{ name: string }[]} */ (rows).slice(0, LIMITS.names).map((r) => r.name),
  more: rows.length > LIMITS.names,
});

/**
 * Everything the page of a source shows.
 * @param {DatabaseSync} db
 * @param {number} run
 * @param {string} source  From findSource.
 */
export function sourceDetail(db, run, source) {
  // One pass over the events: per account, and the totals of all accounts.
  const accountRows = /** @type {{ user: string, failures: number, logins: number, missing: number, first: number, last: number, total: number, failedAt: number,
    missingTotal: number, failureTotal: number, loginTotal: number, lineTotal: number, start: number, end: number }[]} */ (db.prepare(
    `SELECT *, COUNT(*) OVER () AS total, SUM(failures > 0) OVER () AS failedAt, SUM(missing) OVER () AS missingTotal,
       SUM(failures) OVER () AS failureTotal, SUM(logins) OVER () AS loginTotal, SUM(lines) OVER () AS lineTotal,
       MIN(first) OVER () AS start, MAX(last) OVER () AS end
     FROM (
       SELECT user, SUM(CASE WHEN type = 'failure' THEN count ELSE 0 END) AS failures, SUM(type = 'success') AS logins,
         MIN(COALESCE(invalid_user, 0)) AS missing, COUNT(*) AS lines, MIN(time) AS first, MAX(time) AS last
       FROM ${EVENTS} GROUP BY user)
     ORDER BY logins > 0 DESC, failures DESC, user LIMIT ?`).all(run, source, LIMITS.accounts));
  const totals = accountRows.at(0);
  const own = incidentsWhere(db, 'i.run = ? AND i.ip = ?', [run, source]);
  const related = incidentsWhere(db, RELATED, [run, source, source, run, source, run, source, source, run, source]);

  // The span also covers its incidents, whose log lines may have been removed.
  const times = [...(totals ? [totals.start, totals.end] : []), ...own.rows.flatMap((i) => [i.time, i.last])];
  const first = times.length ? Math.min(...times) : null;
  const last = times.length ? Math.max(...times) : null;
  const hosts = capped(db.prepare(`SELECT DISTINCT host AS name FROM ${EVENTS} ORDER BY name LIMIT ?`).all(run, source, LIMITS.names + 1));
  const addresses = source.includes('/')
    ? capped(db.prepare(`SELECT DISTINCT ip AS name FROM ${EVENTS} ORDER BY name LIMIT ?`).all(run, source, LIMITS.names + 1))
    : { list: [source], more: false };
  return {
    source, first, last,
    failures: totals?.failureTotal ?? 0,
    loginCount: totals?.loginTotal ?? 0,
    lineCount: totals?.lineTotal ?? 0,
    hosts: hosts.list, moreHosts: hosts.more,
    addresses: addresses.list, moreAddresses: addresses.more,
    accounts: accountRows.map(({ user, failures, logins, missing, first: from, last: to }) => ({ user, failures, logins, missing: Boolean(missing), first: from, last: to })),
    accountCount: totals?.total ?? 0,
    failedAccountCount: totals?.failedAt ?? 0,
    missingCount: totals?.missingTotal ?? 0,
    logins: /** @type {{ line: number, time: number, user: string, method: string | null, host: string, ip: string }[]} */ (db.prepare(
      `SELECT line, time, user, method, host, ip FROM events INDEXED BY events_by_source WHERE run = ? AND type = 'success' AND source = ? ORDER BY time, line LIMIT ?`).all(run, source, LIMITS.logins)),
    incidents: own.rows, incidentCount: own.count,
    related: related.rows, relatedCount: related.count,
    lines: /** @type {{ line: number, time: number | null, text: string }[]} */ (db.prepare(
      `SELECT l.line, l.time, l.text FROM (SELECT run, line FROM ${EVENTS} ORDER BY line LIMIT ?) e
       JOIN lines l ON l.run = e.run AND l.line = e.line ORDER BY l.line`).all(run, source, LIMITS.lines)),
    trace: first === null || last === null ? [] : failureTrace(db, run, first, last, TRACE_BUCKETS, source),
  };
}
