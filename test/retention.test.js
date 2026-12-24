// Limits on the database: old data goes by age or size, oldest first, never
// what is still in use, and the database says that something was removed.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { parseConfig, parseSize, toConfig } from '../src/core/config.js';
import { resolveOptions } from '../src/core/options.js';
import { runSummary } from '../src/dashboard/queries.js';
import { openStore } from '../src/io/store.js';

const BIN = fileURLToPath(new URL('../bin/analyze.js', import.meta.url));
const DAY = 86_400_000;
const NOW = Date.UTC(2026, 9, 17, 12);
const MB = 1 << 20;

/** @param {import('node:test').TestContext} t */
function tempDb(t) {
  const dir = mkdtempSync(join(tmpdir(), 'retention-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'runs.db');
}

/** @typedef {ReturnType<typeof openStore>} Store */
/** @param {Store} store @param {string} sql @param {any[]} params */
const all = (store, sql, ...params) => /** @type {any[]} */ (store.db.prepare(sql).all(...params)).map((r) => ({ ...r }));
/** @param {Store} store @param {string} table */
const count = (store, table) => all(store, `SELECT COUNT(*) AS n FROM ${table}`)[0].n;

/** An event and its raw line. @param {number} line @param {number} time */
const event = (line, time) => /** @type {any} */ ({ type: 'failure', line, time, host: 'h', pid: 1, ip: '192.0.2.1', user: 'u', invalidUser: false, method: 'password', count: 1 });
/** @param {number} time @param {string} [ip] */
const incident = (time, ip = '192.0.2.1') => /** @type {any} */ ({
  key: `ip ${ip}`, ip, subject: null, severity: 'low', time, last: time,
  findings: [{ rule: 'unusual-hour', severity: 'low', ip, user: 'u', time, method: 'password' }],
});
/** @param {Store} store @param {number} run @param {any} what @param {'opened' | 'closed'} type */
const live = (store, run, what, type) => store.saveLiveEvent(run, /** @type {any} */ ({ type, incident: what, finding: type === 'opened' ? what.findings[0] : null }));
/** @param {Store} store @param {'file' | 'follow'} mode @param {number} [startedAt] */
function newRun(store, mode, startedAt) {
  const run = store.beginRun({ source: mode, mode, options: {} });
  if (startedAt !== undefined) store.db.prepare('UPDATE runs SET started_at = ?, finished_at = ? WHERE id = ?').run(new Date(startedAt).toISOString(), new Date(startedAt).toISOString(), run);
  return run;
}

// --- By age ---

test('by age: a live run loses its old lines, events and closed incidents, and keeps the rest', (t) => {
  const store = openStore(tempDb(t), { limits: { keepMs: 30.5 * DAY }, now: () => NOW });
  t.after(() => store.close());
  const run = newRun(store, 'follow');
  for (let day = 60; day >= 0; day--) store.addEvent(run, event(100 - day, NOW - day * DAY), 'text', 64);
  store.addLine(run, 30, null, 'a line without a time, between old ones');
  const [oldClosed, oldOpen, fresh] = [incident(NOW - 50 * DAY, '192.0.2.1'), incident(NOW - 50 * DAY, '192.0.2.2'), incident(NOW - DAY, '192.0.2.3')];
  for (const i of [oldClosed, oldOpen, fresh]) live(store, run, i, 'opened');
  live(store, run, oldClosed, 'closed');
  store.flush();
  store.prune();
  assert.deepEqual(all(store, 'SELECT MIN(line) AS first, COUNT(*) AS n FROM lines'), [{ first: 70, n: 31 }]);
  assert.equal(count(store, 'events'), 31);
  assert.deepEqual(all(store, 'SELECT ip FROM incidents ORDER BY ip'), [{ ip: '192.0.2.2' }, { ip: '192.0.2.3' }]);
  assert.equal(count(store, 'findings'), 2);
  // The open incident can still be updated and closed.
  live(store, run, oldOpen, 'closed');
  store.finishRun(run, { stats: {} });
  assert.equal(runSummary(store.db, run)?.stats.removedLines, 31);
});

test('by age: a report counts from when it was made, not from the age of the log in it', (t) => {
  const store = openStore(tempDb(t), { limits: { keepMs: 30.5 * DAY }, now: () => NOW });
  t.after(() => store.close());
  const old = newRun(store, 'file', NOW - 32 * DAY);
  const recent = newRun(store, 'file', NOW - 29 * DAY);
  for (const run of [old, recent]) {
    store.addEvent(run, event(1, NOW - 900 * DAY), 'text', 64);
    store.saveIncidents(run, [incident(NOW - 900 * DAY)]);
  }
  store.prune();
  for (const table of ['lines', 'events', 'incidents', 'findings']) assert.equal(count(store, table), 1, table);
  assert.deepEqual(all(store, 'SELECT id FROM runs'), [{ id: recent }]);
});

test('by age: an earlier live run goes once nothing in it is recent, also if it never finished', (t) => {
  const store = openStore(tempDb(t), { limits: { keepMs: 30.5 * DAY }, now: () => NOW });
  t.after(() => store.close());
  const [gone, crashed, current] = [newRun(store, 'follow', NOW - 90 * DAY), newRun(store, 'follow', NOW - 90 * DAY), newRun(store, 'follow')];
  for (const run of [gone, crashed]) store.addEvent(run, event(1, NOW - 80 * DAY), 'text', 64);
  store.addEvent(crashed, event(2, NOW - 2 * DAY), 'text', 64);
  live(store, gone, incident(NOW - 80 * DAY), 'opened'); // never closed: it crashed
  store.flush();
  store.prune();
  assert.deepEqual(all(store, 'SELECT id FROM runs'), [{ id: crashed }, { id: current }]);
  assert.deepEqual(all(store, 'SELECT run, line FROM lines'), [{ run: crashed, line: 2 }]);
  assert.equal(count(store, 'incidents'), 0);
});

test('by age: a line dated in the future does not protect the old ones after it', (t) => {
  const store = openStore(tempDb(t), { limits: { keepMs: 30.5 * DAY }, now: () => NOW });
  t.after(() => store.close());
  const run = newRun(store, 'follow');
  store.addEvent(run, event(1, NOW + 4000 * DAY), 'forged', 64);
  for (let i = 2; i < 10; i++) store.addEvent(run, event(i, NOW - 40 * DAY), 'text', 64);
  store.addEvent(run, event(10, NOW), 'text', 64);
  store.flush();
  store.prune();
  assert.deepEqual(all(store, 'SELECT line FROM lines'), [{ line: 10 }]);
});

// --- By size ---

test('by size: the file stays near the limit however much is written, keeping the newest', (t) => {
  const path = tempDb(t);
  const limit = 10 * MB;
  const store = openStore(path, { limits: { maxBytes: limit }, now: () => NOW });
  t.after(() => store.close());
  const run = newRun(store, 'follow');
  const text = 'x'.repeat(500);
  let largest = 0;
  // About 60 MB in all.
  for (let i = 1; i <= 100_000; i++) {
    store.addEvent(run, event(i, NOW), text, 64);
    if (i % 10_000 === 0) largest = Math.max(largest, statSync(path).size);
  }
  store.flush();
  assert.ok(largest < 1.5 * limit, `${largest} bytes`);
  const [{ first, last, n }] = all(store, 'SELECT MIN(line) AS first, MAX(line) AS last, COUNT(*) AS n FROM lines');
  assert.equal(last, 100_000);
  assert.equal(last - first + 1, n, 'one continuous stretch');
  assert.ok(n > 5000, `${n} lines left`);
  assert.equal(count(store, 'events'), n);
  store.finishRun(run, {});
  assert.equal(runSummary(store.db, run)?.stats.removedLines, 100_000 - n);
});

test('by size: earlier runs go first, and even incidents alone can not outgrow it', (t) => {
  const store = openStore(tempDb(t), { limits: { maxBytes: 10 * MB }, now: () => NOW });
  t.after(() => store.close());
  const first = newRun(store, 'file', NOW - DAY);
  for (let i = 1; i <= 4000; i++) store.addEvent(first, event(i, NOW), 'x'.repeat(500), 64);
  const current = newRun(store, 'follow');
  const open = incident(NOW, '192.0.2.200');
  live(store, current, open, 'opened');
  for (let i = 1; i <= 60_000; i++) {
    const other = incident(NOW, `10.0.${i >> 8}.${i & 255}`);
    live(store, current, other, 'opened');
    live(store, current, other, 'closed');
  }
  store.flush();
  assert.deepEqual(all(store, 'SELECT id FROM runs'), [{ id: current }]);
  assert.ok(count(store, 'incidents') < 60_000);
  assert.equal(all(store, "SELECT COUNT(*) AS n FROM incidents WHERE ip = '192.0.2.200'")[0].n, 1, 'an open incident stays');
  const { page_count: pages } = /** @type {any} */ (store.db.prepare('PRAGMA page_count').get());
  assert.ok(pages * 4096 < 15 * MB, `${pages} pages`);
});

test('a live run stays while in use, whatever a nightly report on the same log removes', (t) => {
  const path = tempDb(t);
  const store = openStore(path, { now: () => NOW });
  t.after(() => store.close());
  const running = store.beginRun({ source: 'systemd journal', mode: 'follow', options: {} });
  store.addEvent(running, event(1, NOW - 90 * DAY), 'text', 64);
  store.flush();
  const nightly = openStore(path, { limits: { keepMs: 30.5 * DAY, maxBytes: 10 * MB }, now: () => NOW + 365 * DAY });
  const report = nightly.beginRun({ source: 'systemd journal', mode: 'file', options: {} });
  for (let i = 1; i <= 30_000; i++) nightly.addEvent(report, event(i, NOW), 'x'.repeat(500), 64);
  nightly.prune();
  nightly.close();
  store.addEvent(running, event(2, NOW), 'text', 64);
  store.flush();
  assert.deepEqual(all(store, 'SELECT line FROM lines WHERE run = ?', running), [{ line: 2 }]);
});

test('by size: a database that is already too large is shrunk when opened', (t) => {
  const path = tempDb(t);
  const before = openStore(path);
  const run = newRun(before, 'file', NOW);
  for (let i = 1; i <= 50_000; i++) before.addEvent(run, event(i, NOW), 'x'.repeat(500), 64);
  before.finishRun(run, {});
  before.close();
  assert.ok(statSync(path).size > 20 * MB);
  openStore(path, { limits: { maxBytes: 10 * MB }, now: () => NOW }).close();
  assert.ok(statSync(path).size <= 10 * MB, `${statSync(path).size} bytes`);
});

test('without limits nothing is ever removed', (t) => {
  const store = openStore(tempDb(t), { now: () => NOW });
  t.after(() => store.close());
  const run = newRun(store, 'file', NOW - 4000 * DAY);
  store.addEvent(run, event(1, NOW - 4000 * DAY), 'text', 64);
  store.flush();
  store.prune();
  assert.equal(count(store, 'lines'), 1);
});

// --- Settings ---

test('settings: sizes, and a round trip through the config file', () => {
  assert.deepEqual(['10MB', '500MB', '2GB', '9MB', '0GB', '5', 'GB', '1.5GB', '5 MB', '9999999GB'].map(parseSize),
    [10 * MB, 500 * MB, 2048 * MB, null, null, null, null, null, null, null]);
  const { settings, errors } = parseConfig({ storage: { keep: '90d', maxSize: '2GB' } });
  assert.deepEqual([errors, settings.storage], [[], { keepMs: 90 * DAY, maxBytes: 2048 * MB }]);
  assert.deepEqual(toConfig(resolveOptions({}), settings).storage, { keep: '90d', maxSize: '2GB' });
  assert.deepEqual(parseConfig(toConfig(resolveOptions({}))).errors, []);
  assert.equal(parseConfig({ storage: { keep: '1h', maxSize: '1MB' } }).errors.length, 2);
});

test('cli: limits are applied, said on stderr, and checked', (t) => {
  const db = tempDb(t);
  const log = `${db}.log`;
  writeFileSync(log, Array.from({ length: 60_000 }, (_, i) => `2026-10-17T08:00:00.${String(i).padStart(6, '0')}+00:00 web01 sshd[1]: ${'x'.repeat(400)}\n`).join(''));
  const cli = (/** @type {string[]} */ ...args) => spawnSync(process.execPath, ['--no-warnings', BIN, log, ...args], { encoding: 'utf8' });
  const { stderr, status } = cli('--db', db, '--db-max-size', '10MB');
  assert.equal(status, 0, stderr);
  assert.match(stderr, /removed [\d,]+ old lines from .*runs\.db to stay within --db-max-size/);
  assert.ok(statSync(db).size < 15 * MB);
  for (const args of [['--db-keep', '90d'], ['--db', db, '--db-keep', '1h'], ['--db', db, '--db-max-size', '1MB'], ['--db', db, '--db-keep', 'x']]) {
    assert.equal(cli(...args).status, 2, args.join(' '));
  }
});
