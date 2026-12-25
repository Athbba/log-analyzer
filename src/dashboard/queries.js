// Read-only queries for the dashboard. Every value from the request is a
// bound parameter, and filter values are checked against fixed lists first.

import { techniquesFor } from '../core/attack.js';
import { evidence, evidenceCount } from '../io/store.js';

/** @typedef {import('node:sqlite').DatabaseSync} DatabaseSync */
/** @typedef {import('../types.js').Finding} Finding */

export const SEVERITIES = ['high', 'medium', 'low'];
export const RULES = [
  'brute-force', 'password-spray', 'distributed-brute-force', 'slow-guessing', 'possible-breach',
  'new-source', 'new-key', 'unusual-hour', 'account-change', 'sudo-abuse', 'log-tampering',
];

/**
 * @typedef {object} Filters
 * @property {string[]} severities  Subset of SEVERITIES; empty means all.
 * @property {string | null} rule  One of RULES, or null for any.
 * @property {string} q  Text to find in the source IP, subject or users ('' for none).
 * @property {number | null} [from] Inclusive server-clock range start.
 * @property {number | null} [to] Inclusive server-clock range end.
 */

/** @param {DatabaseSync} db */
export function listRuns(db) {
  return /** @type {{ id: number, source: string, mode: string, started_at: string }[]} */ (
    db.prepare('SELECT id, source, mode, started_at FROM runs ORDER BY id DESC LIMIT 50').all());
}

/**
 * @param {DatabaseSync} db
 * @param {number} id
 */
export function runSummary(db, id) {
  const run = /** @type {any} */ (db.prepare('SELECT id, source, mode, started_at, finished_at, stats FROM runs WHERE id = ?').get(id));
  if (!run) return null;
  const span = /** @type {{ first: number | null, last: number | null, lines: number }} */ (
    db.prepare('SELECT MIN(time) AS first, MAX(time) AS last, COUNT(*) AS lines FROM lines WHERE run = ?').get(id));
  return { ...run, stats: run.stats ? JSON.parse(run.stats) : null, ...span };
}

/**
 * Validated, bound predicates shared by the list and uncapped totals.
 * @param {number} run
 * @param {Filters} filters
 */
function incidentWhere(run, { severities, rule, q, from, to }) {
  const where = ['i.run = ?'];
  /** @type {(string | number)[]} */
  const params = [run];
  const chosen = severities.filter((s) => SEVERITIES.includes(s));
  if (chosen.length > 0) {
    where.push(`i.severity IN (${chosen.map(() => '?').join(', ')})`);
    params.push(...chosen);
  }
  if (rule !== null && RULES.includes(rule)) {
    where.push('EXISTS (SELECT 1 FROM findings r WHERE r.incident = i.id AND r.rule = ?)');
    params.push(rule);
  }
  if (q !== '') {
    const like = `%${q.replace(/[!%_]/g, (c) => `!${c}`)}%`;
    where.push(`(i.ip LIKE ? ESCAPE '!' OR i.subject LIKE ? ESCAPE '!'
      OR EXISTS (SELECT 1 FROM findings u WHERE u.incident = i.id AND u.user LIKE ? ESCAPE '!'))`);
    params.push(like, like, like);
  }
  if (from !== undefined && from !== null) { where.push('i.last >= ?'); params.push(from); }
  if (to !== undefined && to !== null) { where.push('i.time <= ?'); params.push(to); }
  return { where: where.join(' AND '), params };
}

/** @typedef {{ id: number, ip: string | null, subject: string | null, severity: string, time: number, last: number, closed: number, findings: number, rules: string }} IncidentListRow */

/** Incident rows, the most severe first: INCIDENT_ROWS WHERE … BY_SEVERITY LIMIT ?. */
export const INCIDENT_ROWS = `SELECT i.id, i.ip, i.subject, i.severity, i.time, i.last, i.closed,
    COUNT(f.id) AS findings, group_concat(DISTINCT f.rule) AS rules
  FROM incidents i JOIN findings f ON f.incident = i.id`;
export const BY_SEVERITY = `GROUP BY i.id
  ORDER BY CASE i.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, i.time, i.id`;

/** @param {DatabaseSync} db @param {number} run @param {Filters} filters */
export function incidentsFor(db, run, filters) {
  const { where, params } = incidentWhere(run, filters);
  return /** @type {IncidentListRow[]} */ (db.prepare(`${INCIDENT_ROWS} WHERE ${where} ${BY_SEVERITY} LIMIT 500`).all(...params));
}

/** Counts the complete matching set, before the 500-row display cap.
 * @param {DatabaseSync} db @param {number} run @param {Filters} filters
 */
export function incidentCounts(db, run, filters) {
  const { where, params } = incidentWhere(run, filters);
  const rows = /** @type {{ severity: string, n: number }[]} */ (db.prepare(
    `SELECT i.severity, COUNT(*) AS n FROM incidents i WHERE ${where} GROUP BY i.severity`).all(...params));
  const counts = { high: 0, medium: 0, low: 0, total: 0 };
  for (const row of rows) {
    if (row.severity === 'high' || row.severity === 'medium' || row.severity === 'low') counts[row.severity] = row.n;
    counts.total += row.n;
  }
  return counts;
}

/**
 * How many incidents a run has, unfiltered and uncapped.
 * @param {DatabaseSync} db
 * @param {number} run
 */
export function countIncidents(db, run) {
  return Number(/** @type {{ n: number }} */ (db.prepare('SELECT COUNT(*) AS n FROM incidents WHERE run = ?').get(run)).n);
}

/** Evidence lines are counted up to this many; more shows as "10,000+". */
export const EVIDENCE_COUNT_CAP = 10_000;

/**
 * What a whole incident involves, over all its findings rather than the
 * first `maxFindings` the page lists: its rules (in RULES order), the
 * usernames its findings name (sorted, at most `maxUsers`, with the real
 * count), the addresses they list when there isn't just one, and its ATT&CK
 * techniques.
 * @param {DatabaseSync} db
 * @param {number} id
 * @param {number} [maxUsers]
 */
export function incidentSummary(db, id, maxUsers = 20) {
  // Account changes, sudo abuse and slow guessing map to techniques by what happened, so those
  // facts come along; every other rule maps by name alone. At most a few dozen rows.
  const kinds = /** @type {{ rule: string, created: number | null, privileged: number | null, deleted: number | null, password: string | null, manipulated: number, kind: string | null, risks: string | null, sprayed: number }[]} */ (db.prepare(
    `SELECT DISTINCT rule,
       CASE WHEN rule = 'account-change' THEN json_extract(data, '$.created') END AS created,
       CASE WHEN rule = 'account-change' THEN json_array_length(data, '$.privilegedGroups') > 0 END AS privileged,
       CASE WHEN rule = 'account-change' THEN json_extract(data, '$.deleted') END AS deleted,
       CASE WHEN rule = 'account-change' THEN json_extract(data, '$.password') END AS password,
       rule = 'account-change' AND (json_type(data, '$.uidFrom') IS NOT NULL OR json_type(data, '$.shell') IS NOT NULL) AS manipulated,
       CASE WHEN rule = 'sudo-abuse' THEN json_extract(data, '$.kind') END AS kind,
       CASE WHEN rule = 'sudo-abuse' THEN json_extract(data, '$.risks') END AS risks,
       rule = 'slow-guessing' AND json_array_length(data, '$.users') > 2 AS sprayed
     FROM findings WHERE incident = ?`).all(id));
  const rules = RULES.filter((r) => kinds.some((k) => k.rule === r));
  /** @type {Map<string, { id: string, name: string }>} */
  const techniques = new Map();
  for (const k of kinds) {
    const finding = /** @type {Finding} */ (/** @type {unknown} */ ({ rule: k.rule, created: Boolean(k.created), privilegedGroups: k.privileged ? [''] : [], deleted: Boolean(k.deleted), password: k.password, ...(k.manipulated && { uidFrom: 0 }), kind: k.kind, risks: JSON.parse(k.risks ?? '[]'), users: k.sprayed ? [0, 0, 0] : [] }));
    for (const t of techniquesFor(finding)) techniques.set(t.id, t);
  }

  // A finding names users in its user column, its tally of tried usernames,
  // and the login that followed.
  const names = `SELECT user AS name FROM findings WHERE incident = ? AND user IS NOT NULL
    UNION SELECT json_extract(j.value, '$.user') FROM findings f, json_each(f.data, '$.users') j
      WHERE f.incident = ? AND j.type = 'object'
    UNION SELECT json_extract(data, '$.loggedIn.user') FROM findings WHERE incident = ?`;
  const users = /** @type {{ name: string }[]} */ (db.prepare(
    `SELECT name FROM (${names}) WHERE name IS NOT NULL ORDER BY name LIMIT ?`).all(id, id, id, maxUsers)).map((r) => r.name);
  const userCount = Number(/** @type {{ n: number }} */ (db.prepare(
    `SELECT COUNT(*) AS n FROM (${names}) WHERE name IS NOT NULL`).get(id, id, id)).n);

  // The busiest sources of an attack on one account, or the sessions that were
  // open; findings list at most 20 each.
  const addresses = /** @type {{ ip: string }[]} */ (db.prepare(
    `SELECT DISTINCT ip FROM (
       SELECT json_extract(j.value, '$.ip') AS ip FROM findings f, json_each(f.data, '$.sources') j WHERE f.incident = ? AND j.type = 'object'
       UNION ALL SELECT j.value FROM findings f, json_each(f.data, '$.sessionIps') j WHERE f.incident = ?)
     WHERE ip IS NOT NULL ORDER BY ip LIMIT 21`).all(id, id)).map((r) => r.ip);
  const { unlisted } = /** @type {{ unlisted: number }} */ (db.prepare(
    `SELECT EXISTS (SELECT 1 FROM findings WHERE incident = ? AND json_extract(data, '$.sourceCount') > json_array_length(data, '$.sources')) AS unlisted`).get(id));

  return { rules, users, userCount, addresses: addresses.slice(0, 20), moreAddresses: unlisted === 1 || addresses.length > 20, techniques: [...techniques.values()].sort((a, b) => a.id.localeCompare(b.id)) };
}

/**
 * An incident with its findings and, for each, the raw lines behind it.
 * @param {DatabaseSync} db
 * @param {number} id
 * @param {number} [linesPerFinding]
 * @param {number} [maxFindings]  An incident from one file can hold any number of findings.
 */
export function incidentDetail(db, id, linesPerFinding = 60, maxFindings = 200) {
  const incident = /** @type {any} */ (db.prepare('SELECT * FROM incidents WHERE id = ?').get(id));
  if (!incident) return null;
  const rows = /** @type {{ id: number, data: string }[]} */ (
    db.prepare('SELECT id, data FROM findings WHERE incident = ? ORDER BY time, id LIMIT ?').all(id, maxFindings));
  const total = Number(/** @type {{ n: number }} */ (db.prepare('SELECT COUNT(*) AS n FROM findings WHERE incident = ?').get(id)).n);
  const findings = rows.map((row) => {
    /** @type {Finding} */
    const finding = JSON.parse(row.data);
    const lines = evidence(db, incident.run, finding, linesPerFinding + 1);
    const more = lines.length > linesPerFinding;
    // Counted only when capped, and only up to EVIDENCE_COUNT_CAP.
    const count = more ? evidenceCount(db, incident.run, finding, EVIDENCE_COUNT_CAP) : lines.length;
    return { id: row.id, finding, lines: lines.slice(0, linesPerFinding), more, count };
  });
  return { incident, findings, total };
}

/**
 * Finding times for the incidents drawn on the timeline, at most `perIncident`
 * each, so a busy incident can't crowd out another's marks.
 * @param {DatabaseSync} db
 * @param {number[]} ids  The charted incidents (a few dozen at most).
 * @param {number} [perIncident]
 */
export function findingMarks(db, ids, perIncident = 200) {
  /** @type {Map<number, number[]>} */
  const marks = new Map();
  if (ids.length === 0) return marks;
  const rows = /** @type {{ incident: number, time: number }[]} */ (db.prepare(
    `SELECT incident, time FROM (
       SELECT incident, time, ROW_NUMBER() OVER (PARTITION BY incident ORDER BY time, id) AS n
       FROM findings WHERE incident IN (${ids.map(() => '?').join(', ')}))
     WHERE n <= ? ORDER BY incident, time`).all(...ids, perIncident));
  for (const { incident, time } of rows) {
    const list = marks.get(incident);
    if (list) list.push(time);
    else marks.set(incident, [time]);
  }
  return marks;
}

/**
 * Failed logins over a time span, in `buckets` equal slices.
 * @param {DatabaseSync} db
 * @param {number} run
 * @param {number} first
 * @param {number} last
 * @param {number} buckets
 * @param {string | null} [source]  Only this source's.
 */
export function failureTrace(db, run, first, last, buckets, source = null) {
  const span = Math.max(1, last - first);
  const counts = new Array(buckets).fill(0);
  const rows = /** @type {{ bucket: number, n: number }[]} */ (db.prepare(
    `SELECT MIN(CAST((time - ?) * ? / ? AS INTEGER), ?) AS bucket, SUM(count) AS n
     FROM events ${source === null ? '' : 'INDEXED BY events_by_source'}
     WHERE run = ? AND type = 'failure' ${source === null ? '' : 'AND source = ?'} GROUP BY bucket`)
    .all(first, buckets, span, buckets - 1, run, ...(source === null ? [] : [source])));
  for (const { bucket, n } of rows) if (bucket >= 0) counts[bucket] = n;
  return counts;
}

