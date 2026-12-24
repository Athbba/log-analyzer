import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { test } from 'node:test';
import { analyzeStream } from '../src/io/analyze-stream.js';
import { openStore } from '../src/io/store.js';
import { findingMarks, incidentCounts, incidentDetail, incidentsFor, incidentSummary, runSummary } from '../src/dashboard/queries.js';
import { incidentPage, overviewPage } from '../src/dashboard/views.js';
import { parseRangeTime } from '../src/dashboard/server.js';

const filters = { severities: [], rule: null, q: '' };

test('time boundaries select overlapping incidents inclusively and totals ignore display limits', async () => {
  const store = openStore(':memory:');
  try {
    const run = store.beginRun({ source: 'synthetic.log', mode: 'file', options: {} });
    const lines = [10, 11].flatMap((hour, n) => Array.from({ length: 5 }, (_, i) =>
      `Sep  7 ${hour}:00:0${i} host sshd[1]: Failed password for root from 192.0.2.${n + 1} port 1 ssh2`));
    const { incidents } = await analyzeStream(Readable.from([lines.join('\n') + '\n']), { year: 2026, tap: store.tap(run, 64) });
    store.saveIncidents(run, incidents);
    const first = Date.UTC(2026, 8, 7, 10);
    assert.equal(incidentsFor(store.db, run, { ...filters, from: first, to: first })[0].ip, '192.0.2.1');
    assert.equal(incidentsFor(store.db, run, { ...filters, from: first + 5_000, to: first + 3_600_000 - 1 }).length, 0);
    assert.equal(incidentCounts(store.db, run, { ...filters, q: '192.0.2.2' }).total, 1);
    const copies = Array.from({ length: 520 }, (_, i) => ({ ...incidents[0], ip: `10.0.${i >> 8}.${i & 255}` }));
    const largeRun = store.beginRun({ source: 'large.log', mode: 'file', options: {} });
    store.saveIncidents(largeRun, copies);
    assert.equal(incidentsFor(store.db, largeRun, filters).length, 500);
    assert.equal(incidentCounts(store.db, largeRun, filters).total, 520);
    assert.equal(incidentCounts(store.db, largeRun, { ...filters, from: first + 5000 }).total, 0);
  } finally { store.close(); }
});

test('time input accepts exact server-clock dates and rejects normalization or unsafe values', () => {
  assert.equal(parseRangeTime(null), null);
  assert.equal(parseRangeTime(''), null);
  assert.equal(parseRangeTime('2026-09-07T10:00'), Date.UTC(2026, 8, 7, 10));
  assert.equal(parseRangeTime('2026-09-07T10:00:00.123'), Date.UTC(2026, 8, 7, 10, 0, 0, 123));
  assert.equal(parseRangeTime('2026-09-07T10:00:00.1'), Date.UTC(2026, 8, 7, 10, 0, 0, 100));
  assert.equal(parseRangeTime('2026-09-07T10:00:00.12'), Date.UTC(2026, 8, 7, 10, 0, 0, 120));
  assert.equal(parseRangeTime('0'), 0);
  for (const invalid of ['2026-02-30T12:00', '2026-09-07T24:00', '-1', '9999999999999999', '<script>', 'NaN']) {
    assert.throws(() => parseRangeTime(invalid), /invalid time range/, invalid);
  }
});

/** A syslog timestamp, `ms` after Jan 1 2026 00:00 on the server clock. @param {number} ms */
const syslogTime = (ms) => {
  const d = new Date(Date.UTC(2026, 0, 1) + ms);
  return `${d.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' })} ${String(d.getUTCDate()).padStart(2, ' ')} ${d.toISOString().slice(11, 19)}`;
};

/** Stores `lines` as one run in an in-memory store. @param {string[]} lines */
async function storeRun(lines) {
  const store = openStore(':memory:');
  const run = store.beginRun({ source: 'synthetic.log', mode: 'file', options: {} });
  const { incidents } = await analyzeStream(Readable.from([lines.join('\n') + '\n']), { year: 2026, tap: store.tap(run, 5000) });
  store.saveIncidents(run, incidents);
  store.finishRun(run, {});
  return { store, run };
}

test('the incident summary covers every finding, not just the 200 the page lists', async () => {
  // One IP guessing in 205 bursts, 30 minutes apart: 205 brute-force findings
  // in one incident. Only the last burst tries "zed".
  const lines = [];
  for (let b = 0; b < 205; b++) {
    const user = b === 204 ? 'zed' : 'root';
    for (let g = 0; g < 6; g++) lines.push(`${syslogTime(b * 30 * 60_000 + g * 1000)} web01 sshd[1]: Failed password for ${user} from 198.51.100.7 port 1 ssh2`);
  }
  const { store } = await storeRun(lines);
  try {
    const { id } = /** @type {{ id: number }} */ (store.db.prepare('SELECT id FROM incidents').get());
    const detail = /** @type {NonNullable<ReturnType<typeof incidentDetail>>} */ (incidentDetail(store.db, id));
    assert.equal(detail.findings.length, 200);
    assert.equal(detail.total, 205);

    const summary = incidentSummary(store.db, id);
    assert.deepEqual(summary.rules, ['brute-force']);
    assert.deepEqual(summary.users, ['root', 'zed'], 'a user seen only after the first 200 findings is still listed');
    assert.equal(summary.userCount, 2);
    assert.deepEqual(summary.techniques.map((t) => t.id), ['T1110.001']);

    const capped = incidentSummary(store.db, id, 1);
    assert.deepEqual(capped.users, ['root'], 'users are capped');
    assert.equal(capped.userCount, 2, 'with the real count');
  } finally { store.close(); }
});

test('the incident summary reads users from every kind of finding and techniques from account changes', async () => {
  const { store } = await storeRun([
    ...Array.from({ length: 6 }, (_, g) => `${syslogTime(g * 1000)} web01 sshd[1]: Failed password for admin from 192.0.2.9 port 1 ssh2`),
    `${syslogTime(10_000)} web01 sshd[1]: Accepted password for deploy from 192.0.2.9 port 1 ssh2`,
    `${syslogTime(20_000)} web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/useradd -G sudo backdoor`,
    `${syslogTime(20_000)} web01 useradd[9]: new user: name=backdoor, UID=1200, GID=1200, home=/home/backdoor, shell=/bin/bash`,
  ]);
  try {
    const ids = /** @type {{ id: number }[]} */ (store.db.prepare('SELECT id FROM incidents ORDER BY id').all()).map((r) => r.id);
    const all = ids.map((id) => incidentSummary(store.db, id));
    const users = new Set(all.flatMap((s) => s.users));
    for (const user of ['admin', 'deploy', 'backdoor']) assert.ok(users.has(user), `${user} is listed`);
    const techniques = new Set(all.flatMap((s) => s.techniques.map((t) => t.id)));
    assert.ok(techniques.has('T1136.001'), 'account creation is mapped from the stored finding');
  } finally { store.close(); }
});

test('evidence reports its line range and the real total when the page shows only the first lines', async () => {
  // 70 guesses inside one minute and a bit: one brute-force finding backed by 70 lines.
  const lines = Array.from({ length: 70 }, (_, g) => `${syslogTime(g * 1000)} web01 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2`);
  const { store, run } = await storeRun(lines);
  try {
    const { id } = /** @type {{ id: number }} */ (store.db.prepare('SELECT id FROM incidents').get());
    const detail = /** @type {NonNullable<ReturnType<typeof incidentDetail>>} */ (incidentDetail(store.db, id));
    const [first] = detail.findings;
    assert.equal(first.lines.length, 60);
    assert.equal(first.more, true);
    assert.equal(first.count, 70, 'the real number of lines behind the finding');

    const page = incidentPage({ run: /** @type {any} */ (runSummary(store.db, run)), ...detail, summary: incidentSummary(store.db, id) });
    assert.match(page, /First 60 of 70 log lines, lines 1–60/);
    assert.match(page, /<details open>/, 'the first finding opens with its evidence showing');
    assert.match(page, /<dt>Users<\/dt>\s*<dd>root<\/dd>/);
  } finally { store.close(); }
});

test('incident rows show the first two rules and count the rest, with every rule in the accessible text', () => {
  const run = { id: 1, source: 's.log', mode: 'file', started_at: '2026-01-01T00:00:00Z', first: null, last: null, lines: 0 };
  const row = (/** @type {number} */ id, /** @type {string} */ rules) => ({ id, ip: `192.0.2.${id}`, subject: null, severity: 'high', time: 0, last: 0, findings: 1, rules });
  const page = overviewPage({
    run, runs: [], total: 2, trace: [], marks: new Map(), filters,
    incidents: [row(1, 'unusual-hour,account-change,brute-force,new-source,possible-breach'), row(2, 'new-source,brute-force')],
  });
  const [busy, quiet] = [...page.matchAll(/<span class="rules"[^>]*>(.*?)<\/span><span class="count">/g)].map((m) => m[1]);
  assert.equal((busy.match(/class="rule-chip"/g) ?? []).length, 2, 'two chips on a busy row');
  assert.match(busy, /Brute force<\/span><span class="rule-chip">Possible breach<\/span>/, 'in the fixed rule order');
  assert.match(busy, /\+3 more/);
  assert.match(busy, /<span class="sr-only">, new source, unusual hour, account change<\/span>/, 'the rest are read out');
  assert.equal((quiet.match(/class="rule-chip"/g) ?? []).length, 2);
  assert.doesNotMatch(quiet, /more/, 'no overflow when two rules fit');
});

test('timeline marks come from the charted incidents, however many findings come before them', async () => {
  // An early IP with many bursts, then a late one: a run-wide time cap would
  // spend itself on the early incident and leave the late one unmarked.
  const lines = [];
  for (let b = 0; b < 30; b++) {
    for (let g = 0; g < 6; g++) lines.push(`${syslogTime(b * 30 * 60_000 + g * 1000)} web01 sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2`);
  }
  for (let g = 0; g < 6; g++) lines.push(`${syslogTime(40 * 30 * 60_000 + g * 1000)} web01 sshd[1]: Failed password for root from 192.0.2.2 port 1 ssh2`);
  const { store } = await storeRun(lines);
  try {
    const ids = Object.fromEntries(/** @type {{ id: number, ip: string }[]} */ (store.db.prepare('SELECT id, ip FROM incidents').all()).map((r) => [r.ip, r.id]));
    const late = findingMarks(store.db, [ids['192.0.2.2']]);
    assert.deepEqual([...late.keys()], [ids['192.0.2.2']], 'only the incidents asked for');
    assert.equal(late.get(ids['192.0.2.2'])?.length, 1);
    const capped = findingMarks(store.db, [ids['192.0.2.1'], ids['192.0.2.2']], 5);
    assert.equal(capped.get(ids['192.0.2.1'])?.length, 5, 'each incident is capped on its own');
    assert.equal(capped.get(ids['192.0.2.2'])?.length, 1, 'so a busy incident cannot crowd out another');
    assert.deepEqual(findingMarks(store.db, []), new Map());
  } finally { store.close(); }
});

test('a run that lost old lines to a limit says so, in total and at each finding it concerns', async () => {
  const burst = (/** @type {number} */ day, /** @type {string} */ ip) => Array.from({ length: 6 }, (_, i) =>
    `${syslogTime(day * 86_400_000 + i * 1000)} web01 sshd[1]: Failed password for root from ${ip} port 1 ssh2`);
  const { store, run } = await storeRun([...burst(0, '192.0.2.1'), ...burst(1, '192.0.2.2')]);
  try {
    const pages = () => {
      const summary = /** @type {NonNullable<ReturnType<typeof runSummary>>} */ (runSummary(store.db, run));
      const incidents = incidentsFor(store.db, run, filters);
      const detail = (/** @type {string} */ ip) => {
        const found = /** @type {NonNullable<ReturnType<typeof incidentDetail>>} */ (incidentDetail(store.db, incidents.find((i) => i.ip === ip)?.id ?? 0));
        return incidentPage({ run: summary, ...found });
      };
      return {
        overview: overviewPage({ run: summary, runs: [], incidents, total: 2, trace: [], marks: new Map(), filters }),
        old: detail('192.0.2.1'), recent: detail('192.0.2.2'),
      };
    };
    for (const page of Object.values(pages())) assert.doesNotMatch(page, /removed/i);
    store.db.exec("DELETE FROM lines WHERE line <= 4; DELETE FROM events WHERE line <= 4; UPDATE runs SET stats = json_set(stats, '$.removedLines', 1234)");
    const { overview, old, recent } = pages();
    assert.match(overview, /Lines removed<\/span><span>1,234 older/);
    assert.match(old, /older log lines .* were removed/i);
    assert.doesNotMatch(recent, /removed/i);
  } finally { store.close(); }
});
