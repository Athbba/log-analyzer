// The new-key rule: SSH keys a user never logged in with before, and what
// makes one worth an alert. Lookalikes, limits and restarts included.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createEngine } from '../src/core/engine.js';
import { evidence, openStore } from '../src/io/store.js';
import { describe } from '../src/report.js';

/** @typedef {import('../src/types.js').AuthEvent} AuthEvent */
/** @typedef {import('../src/types.js').AnalyzerOptions} AnalyzerOptions */

const T0 = Date.UTC(2026, 8, 7, 12);
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** A key by a short name. @param {string} name */
const key = (name) => `ED25519 SHA256:${name.padEnd(43, '0')}`;
let line = 0;
const base = (/** @type {number} */ hours, /** @type {string} */ ip, /** @type {string} */ user) =>
  ({ time: T0 + hours * HOUR, host: 'web01', pid: 20, line: ++line, ip, user });
/** A login, with a key unless `k` is null. @returns {AuthEvent} */
const login = (/** @type {number} */ hours, /** @type {string} */ user, /** @type {string | null} */ k, ip = '10.0.1.5') =>
  ({ type: 'success', ...base(hours, ip, user), method: k === null ? 'password' : 'publickey', count: 1, ...(k !== null && { key: key(k) }) });
/** @returns {AuthEvent} */
const fail = (/** @type {number} */ hours, /** @type {string} */ user, ip = '198.51.100.7', count = 6) =>
  ({ type: 'failure', ...base(hours, ip, user), invalidUser: false, method: 'password', count });

/**
 * The rule's findings, loosely typed.
 * @param {AuthEvent[]} events
 * @param {AnalyzerOptions} [options]
 * @returns {any[]}
 */
function found(events, options = {}) {
  const engine = createEngine(options);
  for (const e of events) engine.push(e);
  return engine.findings().filter((f) => f.rule === 'new-key');
}
const brief = (/** @type {AuthEvent[]} */ events, options = {}) => found(events, options).map((f) => `${f.severity} ${f.user} ${f.ip}`);

test('a key never seen for the user is reported once, with what it is and what came before', () => {
  const events = [login(0, 'alice', 'laptop'), login(1, 'alice', 'desktop'), login(30, 'alice', 'laptop'), login(31, 'alice', 'other'), login(32, 'alice', 'other')];
  assert.deepEqual(found(events), [{
    rule: 'new-key', severity: 'low', ip: '10.0.1.5', time: T0 + 31 * HOUR, user: 'alice', method: 'publickey',
    key: key('other'), knownKeys: 2, otherUsers: [], newNetwork: false, afterBreach: null,
  }]);
});

test('a first key of someone who used a password until now is reported', () => {
  const [f] = found([login(0, 'bob', null), login(30, 'bob', 'first')]);
  assert.deepEqual([f.severity, f.user, f.knownKeys], ['low', 'bob', 0]);
});

test('a new key from a new network is medium, but not from an internal, shared or trusted one', () => {
  const known = login(0, 'alice', 'laptop');
  const from = (/** @type {string} */ ip, options = {}, before = [known]) => brief([...before, login(30, 'alice', 'other', ip)], options);
  assert.deepEqual(from('198.51.100.7'), ['medium alice 198.51.100.7']);
  assert.deepEqual(from('10.0.2.5'), ['low alice 10.0.2.5']);
  assert.deepEqual(from('198.51.100.7', { trustedNetworks: ['198.51.100.0/24'] }), ['low alice 198.51.100.7'], 'still reported');
  const office = ['bob', 'carol'].map((u) => login(0, u, u, '198.51.100.9'));
  assert.deepEqual(from('198.51.100.7', {}, [known, ...office]), ['low alice 198.51.100.7']);
});

test('a new key after the account was broken into is high, wherever it comes from', () => {
  const guessed = [login(0, 'bob', null), fail(30, 'bob'), login(30.1, 'bob', null, '198.51.100.7')];
  for (const ip of ['198.51.100.7', '203.0.113.9', '10.0.1.5']) {
    const [f, ...more] = found([...guessed, login(50, 'bob', 'planted', ip)]);
    assert.equal(more.length, 0);
    assert.deepEqual([f.severity, f.ip, f.afterBreach], ['high', ip, { time: T0 + 30.1 * HOUR, ip: '198.51.100.7' }]);
  }
  assert.deepEqual(brief([login(0, 'alice', 'laptop'), ...guessed, login(50, 'alice', 'other')]), ['low alice 10.0.1.5'], 'someone else\'s account');
  assert.deepEqual(brief([login(0, 'bob', 'laptop'), ...guessed, login(50, 'bob', 'laptop')]), [], 'bob, with the key he always had');
  assert.deepEqual(brief([...guessed, login(30.1 + 7 * 24, 'bob', 'other')]), ['high bob 10.0.1.5']);
  assert.deepEqual(brief([...guessed, login(30.2 + 7 * 24, 'bob', 'other')]), ['low bob 10.0.1.5'], 'over a week later');
});

test('a mistyped password before a login is not a break-in', () => {
  assert.deepEqual(brief([login(0, 'bob', null), fail(30, 'bob', '10.0.1.5', 1), login(30.1, 'bob', null), login(50, 'bob', 'first')]), ['low bob 10.0.1.5']);
});

test('break-ins by spraying and from many sources count too', () => {
  const users = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank'];
  const spray = users.map((u, i) => fail(30 + i / 10, u, '198.51.100.7', 1));
  assert.deepEqual(brief([login(0, 'bob', null), ...spray, login(31.2, 'bob', null, '198.51.100.7'), login(50, 'bob', 'planted')]), ['high bob 10.0.1.5']);
  const many = [1, 2, 3, 4].map((n) => fail(30 + n / 100, 'bob', `203.0.113.${n}`, 2));
  const [f] = found([login(0, 'bob', null), ...many, login(30.9, 'bob', null, '203.0.113.2'), login(50, 'bob', 'planted')]);
  assert.deepEqual([f.severity, f.afterBreach], ['high', { time: T0 + 30.9 * HOUR, ip: '203.0.113.2' }]);
});

test('the last break-in before the login counts, by the times in the log', () => {
  const breakIn = (/** @type {number} */ hours, /** @type {string} */ ip) => [fail(hours, 'bob', ip), login(hours + 0.1, 'bob', null, ip)];
  const start = login(0, 'bob', null);
  const after = (/** @type {AuthEvent[]} */ ...events) => found([start, ...events]).map((f) => f.afterBreach?.ip ?? null);
  assert.deepEqual(after(...breakIn(30, '198.51.100.7'), ...breakIn(40, '203.0.113.9'), login(50, 'bob', 'planted')), ['203.0.113.9']);
  assert.deepEqual(after(...breakIn(30, '198.51.100.7'), login(29.9, 'bob', 'planted')), [null], 'logged late, but from before it');
  // On a quiet server, where nothing has moved the clock on to forget it.
  const quiet = [0.2, 0.3, 0.4].map((h) => login(30 + h, 'carol', null));
  assert.deepEqual(after(...breakIn(30, '198.51.100.7'), ...quiet, login(30.2 + 7 * 24, 'bob', 'other')), [null]);
});

test('a login that is itself the break-in is not one that came before', () => {
  const [f] = found([login(0, 'bob', null), fail(30, 'bob'), login(30.1, 'bob', 'new', '198.51.100.7')]);
  assert.deepEqual([f.severity, f.afterBreach], ['medium', null]);
});

test('a key that other accounts use says so, also on an account\'s first login', () => {
  const events = [login(0, 'dave', 'daves'), login(1, 'carol', 'daves'), login(30, 'root', 'daves')];
  const [f] = found(events);
  assert.deepEqual([f.severity, f.user, f.knownKeys, f.otherUsers], ['low', 'root', 0, ['carol', 'dave']]);
});

test('lookalikes: the learning period, a first-ever login, the same key from elsewhere, no fingerprint', () => {
  assert.deepEqual(found([login(0, 'alice', 'a'), login(23.9, 'alice', 'b')]), [], 'still learning');
  assert.equal(found([login(0, 'alice', 'a'), login(24, 'alice', 'b')]).length, 1);
  assert.deepEqual(found([login(0, 'alice', 'a'), login(30, 'erin', 'e')]), [], 'nothing to compare with');
  assert.deepEqual(found([login(0, 'alice', 'a'), login(30, 'alice', 'a', '198.51.100.7')]), []);
  assert.deepEqual(found([login(0, 'alice', 'a'), login(30, 'alice', null)]), []);
});

test('settings: off, a learning period, and how long a key stays known', () => {
  const events = [login(0, 'alice', 'a'), login(2, 'alice', 'b')];
  assert.equal(found(events, { newKey: { learningMs: HOUR } }).length, 1);
  assert.equal(found(events, { newKey: { learningMs: HOUR, enabled: false } }).length, 0);
  const later = (/** @type {number} */ days) => [login(0, 'alice', 'a'), login(24 * days - 1, 'alice', null), login(24 * days, 'alice', 'a')];
  assert.equal(found(later(90)).length, 0);
  assert.equal(found(later(91)).length, 1);
  assert.equal(found(later(6), { newKey: { rememberMs: 5 * DAY } }).length, 1);
});

test('memory: keys, their users and broken-into accounts are capped, and forgotten', () => {
  const engine = createEngine({ limits: { maxKeys: 200 } }, { keepFindings: false });
  for (let i = 0; i < 2000; i++) {
    engine.push(fail(i / 100, `user${i}`, `10.${i >> 8}.${i & 255}.1`));
    engine.push(login(i / 100, `user${i}`, null, `10.${i >> 8}.${i & 255}.1`));
    engine.push(login(i / 100, `user${i}`, `k${i}`));
    engine.push(login(i / 100, 'collector', `k${i}`));
    engine.push(login(i / 100, `user${i}`, 'shared'));
  }
  engine.flush();
  const { keys, entries } = engine.size()['new-key'];
  assert.equal(keys, 3 * 200);
  assert.ok(entries <= 200 * 100, `${entries} entries`);
  assert.ok(engine.health.evicted['new-key: broken-into accounts'] > 0 && engine.health.evicted['known keys: keys'] > 0, 'and dropping them is counted');
  engine.advance(T0 + 200 * DAY);
  assert.deepEqual(engine.size()['new-key'], { keys: 0, entries: 0 });
});

test('the other users of a key are remembered and listed up to ten', () => {
  const users = Array.from({ length: 30 }, (_, i) => login(0, `user${i}`, 'shared'));
  const engine = createEngine();
  for (const e of users) engine.push(e);
  assert.deepEqual(engine.size()['new-key'], { keys: 30 + 1, entries: 30 + 11 });
  const [f] = found([...users, login(30, 'root', 'shared')]);
  assert.equal(f.otherUsers.length, 10);
  assert.ok(describe(f).some((l) => l.endsWith(', and others')), describe(f).join('\n'));
});

test('known keys and break-ins survive a restart, unless what was saved is damaged', () => {
  const first = createEngine();
  for (const e of [login(0, 'alice', 'a'), login(1, 'bob', null), fail(30, 'bob'), login(30.1, 'bob', null, '198.51.100.7')]) first.push(e);
  const saved = JSON.parse(JSON.stringify(first.save()));
  const after = (/** @type {any} */ state) => {
    const engine = createEngine();
    const refused = engine.restore(state);
    for (const e of [login(48, 'alice', 'a'), login(49, 'alice', 'b'), login(50, 'bob', 'planted')]) engine.push(e);
    return { refused, found: engine.findings().flatMap((f) => (f.rule === 'new-key' ? [`${f.severity} ${f.user}`] : [])) };
  };
  assert.deepEqual(after(saved), { refused: [], found: ['low alice', 'high bob'] });
  assert.deepEqual(after({ ...saved, 'new-key': undefined }), { refused: [], found: [] }, 'saved by an older version: learn first');
  const good = saved['new-key'];
  for (const bad of [null, 'x', {}, { ...good, logins: [['alice', 1, T0]] }, { ...good, breaches: null }, { ...good, breaches: [['bob', '198.51.100.7']] },
    { ...good, breaches: [[1, '198.51.100.7', T0]] }, { ...good, breaches: [null] }]) {
    assert.deepEqual(after({ ...saved, 'new-key': bad }), { refused: ['new-key'], found: [] }, JSON.stringify(bad));
  }
  assert.deepEqual(createEngine().restore(JSON.parse(JSON.stringify(createEngine().save()))), [], 'also before any login');
});

test('the finding in words', () => {
  const words = (/** @type {AuthEvent[]} */ ...events) => found(events).map(describe).at(-1);
  assert.deepEqual(words(login(0, 'alice', 'a'), login(30, 'alice', 'b', '198.51.100.7')), [
    'alice logged in with an SSH key not seen for alice before', key('b'), 'previously 1 other key', 'from 198.51.100.7, a network not seen for alice before either',
  ]);
  assert.deepEqual(words(login(0, 'dave', 'd'), login(1, 'bob', null), fail(30, 'bob'), login(30.1, 'bob', null, '198.51.100.7'), login(50, 'bob', 'd')), [
    'bob logged in with an SSH key for the first time', key('d'), 'the same key is used by dave', 'bob was broken into from 198.51.100.7 at 2026-09-08 18:06:00',
  ]);
});

test('from the log to the report and the stored evidence: a planted key', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'new-key-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'runs.db');
  const log = [
    `Sep  7 09:00:00 web01 sshd[1]: Accepted publickey for bob from 10.0.1.5 port 40000 ssh2: ${key('bobs')}`,
    ...[1, 2, 3, 4, 5, 6].map((s) => `Sep  8 12:00:0${s} web01 sshd[2]: Failed password for bob from 198.51.100.7 port 4100${s} ssh2`),
    'Sep  8 12:00:09 web01 sshd[3]: Accepted password for bob from 198.51.100.7 port 41009 ssh2',
    `Sep  8 15:00:00 web01 sshd[4]: Accepted publickey for bob from 203.0.113.9 port 42000 ssh2: ${key('planted')}`,
  ];
  const bin = fileURLToPath(new URL('../bin/analyze.js', import.meta.url));
  const run = (/** @type {string[]} */ ...args) => spawnSync(process.execPath, [bin, '-', '--year', '2026', ...args], { input: `${log.join('\n')}\n`, encoding: 'utf8' });
  const text = run();
  assert.equal(text.status, 1);
  assert.match(text.stdout, /^HIGH {4}203\.0\.113\.9$/m);
  assert.match(text.stdout, /new key {10}bob logged in with an SSH key not seen for bob before/);

  const { incidents } = JSON.parse(run('--json', '--db', file).stdout);
  const finding = incidents.find((/** @type {any} */ i) => i.ip === '203.0.113.9').findings.find((/** @type {any} */ f) => f.rule === 'new-key');
  assert.deepEqual([finding.key, finding.afterBreach], [key('planted'), { time: '2026-09-08T12:00:09', ip: '198.51.100.7' }]);
  const store = openStore(file, { readOnly: true });
  t.after(() => store.close());
  const stored = /** @type {{ data: string }} */ (store.db.prepare("SELECT data FROM findings WHERE rule = 'new-key'").get());
  assert.deepEqual(evidence(store.db, 1, JSON.parse(stored.data)).map((l) => l.text), [log[log.length - 1]]);
});
