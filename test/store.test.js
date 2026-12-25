// SQLite storage: what a run stores, drill-down to raw lines, hostile strings,
// the schema version, and read-only access.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { analyzeStream } from '../src/io/analyze-stream.js';
import { evidence, openStore, SCHEMA_VERSION } from '../src/io/store.js';
import { incidentSummary } from '../src/dashboard/queries.js';

const BIN = fileURLToPath(new URL('../bin/analyze.js', import.meta.url));
const SAMPLE = fileURLToPath(new URL('../samples/auth.log', import.meta.url));

/** @param {import('node:test').TestContext} t */
function tempDb(t) {
  const dir = mkdtempSync(join(tmpdir(), 'store-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'runs.db');
}

/**
 * Analyzes `text` with a store attached, as the CLI does with --db.
 * @param {ReturnType<typeof openStore>} store
 * @param {string} text
 */
async function analyzeInto(store, text) {
  const run = store.beginRun({ source: 'test', mode: 'file', options: {} });
  const { incidents, stats } = await analyzeStream(Readable.from([text]), { year: 2026, tap: store.tap(run, 64) });
  store.saveIncidents(run, incidents);
  store.finishRun(run, { stats });
  return { run, incidents };
}

test('CLI --db stores the run: every line, the events, and the incidents of the report', (t) => {
  const file = tempDb(t);
  const json = spawnSync(process.execPath, [BIN, SAMPLE, '--year', '2026', '--json', '--db', file], { encoding: 'utf8' });
  assert.equal(json.status, 1);
  assert.match(json.stderr, /stored as run 1 in /);
  const report = JSON.parse(json.stdout);
  const store = openStore(file, { readOnly: true });
  const count = (/** @type {string} */ table) => /** @type {any} */ (store.db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get()).n;
  assert.equal(count('lines'), report.stats.lines);
  assert.equal(count('incidents'), report.incidents.length);
  assert.equal(count('findings'), report.incidents.reduce((n, i) => n + i.findings.length, 0));
  const stored = /** @type {any[]} */ (store.db.prepare('SELECT severity, ip, subject FROM incidents ORDER BY id').all());
  assert.deepEqual(stored.map((i) => [i.severity, i.ip ?? i.subject]), report.incidents.map((i) => [i.severity, i.ip ?? i.subject]));
  store.close();
});

test('drill-down: a finding leads back to the raw log lines behind it', async (t) => {
  const store = openStore(':memory:');
  t.after(() => store.close());
  const { readFileSync } = await import('node:fs');
  const { run, incidents } = await analyzeInto(store, readFileSync(SAMPLE, 'utf8'));
  const b = incidents.find((i) => i.ip === '198.51.100.23');
  const brute = b?.findings.find((f) => f.rule === 'brute-force');
  assert.ok(brute);
  const lines = evidence(store.db, run, brute);
  assert.equal(lines.filter((l) => l.text.includes('Failed password')).length, 14, 'all 14 guesses');
  assert.ok(lines.some((l) => l.text.includes('Accepted password for deploy from 198.51.100.23')), 'and the login that followed');
  const change = b?.findings.find((f) => f.rule === 'account-change');
  assert.ok(change && evidence(store.db, run, change).some((l) => l.text.includes('useradd -m -s /bin/bash -G sudo sysupdate')));
});

test('hostile strings are stored and read back as data, never as SQL', async (t) => {
  const store = openStore(':memory:');
  t.after(() => store.close());
  const evil = "x'); DROP TABLE runs; --";
  const lines = ['00', '10', '20', '30', '40'].map((s) => `Sep  7 10:00:${s} web01 sshd[1]: Failed password for invalid user ${evil} from 192.0.2.1 port 1 ssh2`);
  const { run } = await analyzeInto(store, lines.join('\n'));
  const users = /** @type {any[]} */ (store.db.prepare('SELECT DISTINCT user FROM events WHERE run = ?').all(run));
  assert.deepEqual(users.map((u) => u.user), [evil]);
  const finding = JSON.parse(/** @type {any} */ (store.db.prepare('SELECT data FROM findings').get()).data);
  assert.deepEqual(finding.users, [{ user: evil, attempts: 5 }]);
  assert.equal(/** @type {any} */ (store.db.prepare('SELECT COUNT(*) AS n FROM runs').get()).n, 1, 'the runs table is still there');
});

test('schema: versioned, reopened as is, refused when newer; read-only is read-only', (t) => {
  const file = tempDb(t);
  openStore(file).close();
  const again = openStore(file);
  assert.equal(/** @type {any} */ (again.db.prepare('PRAGMA user_version').get()).user_version, SCHEMA_VERSION);
  again.db.exec(`PRAGMA user_version = ${SCHEMA_VERSION + 1}`);
  again.close();
  assert.throws(() => openStore(file), /newer than this analyzer/);
  assert.throws(() => openStore(file, { readOnly: true }), /schema is version 2, expected 1/);

  const fresh = tempDb(t).replace('runs.db', 'other.db');
  openStore(fresh).close();
  const reader = openStore(fresh, { readOnly: true });
  try {
    assert.throws(() => reader.db.exec("INSERT INTO runs (source, mode, started_at, options) VALUES ('x', 'file', 'now', '{}')"), /readonly/i);
  } finally {
    reader.close();
  }
});

test('live: what was read is in the database before the state says so, also when killed', async (t) => {
  const { appendFileSync, writeFileSync } = await import('node:fs');
  const { startLive } = await import('../src/io/live.js');
  const dir = mkdtempSync(join(tmpdir(), 'store-live-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'auth.log');
  writeFileSync(file, '');
  const store = openStore(join(dir, 'runs.db'));
  const run = store.beginRun({ source: file, mode: 'follow', options: {} });
  // A second connection sees only what is committed.
  const other = openStore(join(dir, 'runs.db'), { readOnly: true });
  const stored = () => /** @type {any} */ (other.db.prepare('SELECT (SELECT COUNT(*) FROM lines) AS lines, (SELECT COUNT(*) FROM incidents) AS incidents').get());
  /** @type {[number, number][]} */
  const atSave = [];
  const live = startLive({
    path: file, pollMs: 5, checkpointMs: 0, fromStart: true, tap: store.tap(run, 64),
    state: { saved: null, save: (s) => { atSave.push([/** @type {any} */ (s.position).offset, stored().lines]); } },
    sinks: [{ name: 'sqlite', onIncident: (e) => store.saveLiveEvent(run, e), onIdle: () => store.flush(), close: async () => store.flush() }],
  });
  t.after(() => live.stop()); // or a failed check would leave it running
  await live.ready;
  const line = '2026-10-17T13:00:00+00:00 web01 sshd[9]: Failed password for deploy from 198.51.100.23 port 1 ssh2\n';
  for (let i = 0; i < 6; i++) appendFileSync(file, line);
  for (let i = 0; i < 200 && stored().incidents === 0; i++) await new Promise((resolve) => setTimeout(resolve, 10));
  assert.deepEqual({ ...stored() }, { lines: 6, incidents: 1 }, 'while still running');
  await live.stop();
  for (const [offset, lines] of atSave) assert.equal(lines, offset / line.length);
  other.close();
  store.close();
});

test('live mode stores each incident once, updates it as it changes, and marks it closed at shutdown', async (t) => {
  const { appendFileSync, writeFileSync } = await import('node:fs');
  const { setTimeout: sleep } = await import('node:timers/promises');
  const { startLive } = await import('../src/io/live.js');
  const dir = mkdtempSync(join(tmpdir(), 'store-live-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'auth.log');
  writeFileSync(file, '');
  const store = openStore(':memory:');
  const run = store.beginRun({ source: file, mode: 'follow', options: {} });
  const live = startLive({
    path: file, pollMs: 20, tap: store.tap(run, 64),
    sinks: [{ name: 'sqlite', onIncident: (e) => store.saveLiveEvent(run, e), close: async () => store.flush() }],
  });
  await sleep(60);
  const at = (s) => `2026-10-17T13:00:${String(s).padStart(2, '0')}.000000+00:00 web01 sshd-session[9]:`;
  for (let s = 0; s < 6; s++) appendFileSync(file, `${at(s)} Failed password for deploy from 198.51.100.23 port 1 ssh2\n`);
  await sleep(120);
  appendFileSync(file, `${at(10)} Accepted password for deploy from 198.51.100.23 port 2 ssh2\n`);
  await sleep(120);
  await live.stop();
  const incidents = /** @type {any[]} */ (store.db.prepare('SELECT ip, severity, closed FROM incidents').all());
  assert.deepEqual(incidents.map((i) => ({ ...i })), [{ ip: '198.51.100.23', severity: 'high', closed: 1 }]);
  const rules = /** @type {any[]} */ (store.db.prepare('SELECT rule, severity FROM findings ORDER BY id').all());
  assert.deepEqual(rules.map((r) => `${r.rule} ${r.severity}`), ['brute-force high', 'possible-breach high']);
  assert.equal(/** @type {any} */ (store.db.prepare('SELECT COUNT(*) AS n FROM lines').get()).n, 7);
  store.close();
});

test('a planted SSH key, from the log to the report and the stored evidence: a planted key', (t) => {
  const file = tempDb(t);
  /** An SSH key by a short name. @param {string} name */
  const key = (name) => `ED25519 SHA256:${name.padEnd(43, '0')}`;
  const log = [
    `Sep  7 09:00:00 web01 sshd[1]: Accepted publickey for bob from 10.0.1.5 port 40000 ssh2: ${key('bobs')}`,
    ...[1, 2, 3, 4, 5, 6].map((s) => `Sep  8 12:00:0${s} web01 sshd[2]: Failed password for bob from 198.51.100.7 port 4100${s} ssh2`),
    'Sep  8 12:00:09 web01 sshd[3]: Accepted password for bob from 198.51.100.7 port 41009 ssh2',
    `Sep  8 15:00:00 web01 sshd[4]: Accepted publickey for bob from 203.0.113.9 port 42000 ssh2: ${key('planted')}`,
  ];
  const run = (/** @type {string[]} */ ...args) => spawnSync(process.execPath, [BIN, '-', '--year', '2026', ...args], { input: `${log.join('\n')}\n`, encoding: 'utf8' });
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

test('sudo abuse, from the log to the report, the stored evidence and the dashboard summary', (t) => {
  const file = tempDb(t);
  const sudo = (/** @type {string} */ time, /** @type {string} */ user, /** @type {string} */ text, command = '/usr/bin/su', host = 'web01') =>
    `Sep  8 ${time} ${host} sudo: ${user.padStart(8)} : ${text}TTY=pts/0 ; PWD=/home/${user} ; USER=root ; COMMAND=${command}`;
  const login = (/** @type {string} */ time, /** @type {string} */ user, /** @type {string} */ ip, /** @type {number} */ pid) =>
    `Sep  8 ${time} web01 sshd[${pid}]: Accepted password for ${user} from ${ip} port 40000 ssh2`;
  const wrong = '3 incorrect password attempts ; ';
  const log = [
    login('09:00:00', 'dave', '10.0.1.5', 1),
    sudo('09:01:00', 'dave', wrong),
    sudo('09:01:00', 'dave', wrong, '/usr/bin/id', 'db01'),
    sudo('09:01:30', 'carol', wrong),
    sudo('09:02:00', 'dave', wrong),
    sudo('09:02:10', 'dave', 'command not allowed ; '),
    sudo('09:03:00', 'dave', '', '/usr/bin/id'),
    sudo('09:04:00', 'dave', '', '/usr/bin/id -u'),
    ...[1, 2, 3, 4, 5, 6].map((s) => `Sep  8 12:00:0${s} web01 sshd[2]: Failed password for bob from 198.51.100.7 port 4100${s} ssh2`),
    login('12:00:09', 'bob', '198.51.100.7', 3),
    sudo('12:01:00', 'bob', '', '/usr/bin/cat /etc/shadow'),
    sudo('12:01:05', 'bob', '', '/usr/bin/rm /var/log/auth.log'),
  ];
  const run = (/** @type {string[]} */ ...args) => spawnSync(process.execPath, [BIN, '-', '--year', '2026', ...args], { input: `${log.join('\n')}\n`, encoding: 'utf8' });
  assert.match(run().stdout, /sudo abuse {7}bob ran 2 risky commands through sudo: password hashes, logs removed or changed/);
  run('--json', '--db', file);
  const store = openStore(file, { readOnly: true });
  t.after(() => store.close());
  const rows = /** @type {any[]} */ (store.db.prepare("SELECT incident, severity, ip, data FROM findings WHERE rule = 'sudo-abuse' ORDER BY time, severity DESC").all());
  const lines = rows.map((r) => evidence(store.db, 1, JSON.parse(r.data)).map((l) => l.line));
  assert.deepEqual(rows.map((r, i) => [r.severity, r.ip, JSON.parse(r.data).kind, lines[i]]), [
    ['medium', '10.0.1.5', 'wrong-password', [2, 5, 7]], // with the command that ran after
    ['low', '10.0.1.5', 'not-allowed', [6]],
    ['high', '198.51.100.7', 'risky-command', [16, 17]],
  ]);
  const { rules, techniques } = incidentSummary(store.db, rows[2].incident);
  assert.ok(rules.includes('sudo-abuse'));
  assert.deepEqual(techniques.map((x) => x.id).filter((x) => /^T1(548|003|685)/.test(x)), ['T1003.008', 'T1548.003', 'T1685.006']);
  assert.ok(incidentSummary(store.db, rows[0].incident).techniques.some((x) => x.id === 'T1110.001'));
});

test('account changes, from the log to the stored evidence and the dashboard summary', (t) => {
  const file = tempDb(t);
  const at = (/** @type {string} */ time, /** @type {string} */ text) => `Sep  8 ${time} web01 ${text}`;
  const sudo = (/** @type {string} */ time, /** @type {string} */ user, /** @type {string} */ command) => at(time, `sudo: ${user} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=${command}`);
  const login = (/** @type {string} */ time, /** @type {string} */ user, /** @type {string} */ ip, /** @type {number} */ pid) => at(time, `sshd[${pid}]: Accepted password for ${user} from ${ip} port 40000 ssh2`);
  const log = [
    login('09:00:00', 'dave', '10.0.1.5', 1),
    sudo('09:01:00', 'dave', '/usr/bin/passwd'), // 2: root's
    at('09:01:10', 'passwd[10]: pam_unix(passwd:chauthtok): password changed for root'),
    login('09:30:00', 'erin', '10.0.1.9', 2),
    sudo('09:31:00', 'erin', '/usr/sbin/userdel bob'), // 5
    at('09:31:00', "userdel[11]: delete user 'bob'"),
    login('10:00:00', 'carol', '10.0.1.7', 3),
    sudo('10:01:00', 'carol', '/usr/sbin/usermod -u 0 -o -s /bin/bash <b>x</b>'), // 8
    at('10:01:00', "usermod[12]: change user '<b>x</b>' UID from '5' to '0'"),
    at('10:01:00', "usermod[12]: change user '<b>x</b>' shell from '/usr/sbin/nologin' to '/bin/bash'"),
  ];
  const run = (/** @type {string[]} */ ...args) => spawnSync(process.execPath, [BIN, '-', '--year', '2026', ...args], { input: `${log.join('\n')}\n`, encoding: 'utf8' });
  assert.match(run().stdout, /account change {3}UID of <b>x<\/b> changed from 5 to 0 \(same as root\); login shell of <b>x<\/b> changed from \/usr\/sbin\/nologin to \/bin\/bash/);
  run('--json', '--db', file);
  const store = openStore(file, { readOnly: true });
  t.after(() => store.close());
  const rows = /** @type {any[]} */ (store.db.prepare("SELECT incident, severity, ip, data FROM findings WHERE rule = 'account-change' ORDER BY time").all());
  assert.deepEqual(rows.map((r) => [
    r.severity, r.ip, evidence(store.db, 1, JSON.parse(r.data)).map((l) => l.line),
    incidentSummary(store.db, r.incident).techniques.map((x) => x.id).filter((id) => /^T1(098|531|136)/.test(id)),
  ]), [
    ['medium', '10.0.1.5', [2, 3], ['T1098']],
    ['low', '10.0.1.9', [5, 6], ['T1531']],
    ['medium', '10.0.1.7', [8, 9, 10], ['T1098']],
  ]);
});

test('slow guessing, from the log to the report, the stored evidence and the dashboard summary', (t) => {
  const file = tempDb(t);
  const line = (/** @type {number} */ hour, /** @type {string} */ what, /** @type {string} */ user, /** @type {string} */ ip) =>
    `Sep  8 ${String(hour).padStart(2, '0')}:00:00 web01 sshd[${100 + hour}]: ${what} password for ${user} from ${ip} port 40000 ssh2`;
  const log = [line(0, 'Accepted', 'bob', '10.0.1.5')];
  for (let h = 1; h <= 8; h++) log.push(line(h, 'Failed', 'bob', `198.51.100.${h % 3}`), line(h, 'Failed', h % 2 ? 'mail' : 'news', '203.0.113.9'));
  log.push(line(9, 'Accepted', 'bob', '198.51.100.1'), line(10, 'Failed', 'www-data', '203.0.113.9'));
  const run = (/** @type {string[]} */ ...args) => spawnSync(process.execPath, [BIN, '-', '--year', '2026', ...args], { input: `${log.join('\n')}\n`, encoding: 'utf8' });
  assert.match(run().stdout, /user bob[^]*slow guessing {4}bob: 8 failed logins from 3 sources over 7h/);
  run('--json', '--db', file);
  const store = openStore(file, { readOnly: true });
  t.after(() => store.close());
  const rows = /** @type {any[]} */ (store.db.prepare("SELECT incident, severity, ip, user, data FROM findings WHERE rule = 'slow-guessing' ORDER BY ip").all());
  assert.deepEqual(rows.map((r) => {
    const { rules, users, techniques } = incidentSummary(store.db, r.incident);
    return [r.severity, r.ip, r.user, evidence(store.db, 1, JSON.parse(r.data)).map((l) => l.line), rules, users, techniques.map((x) => x.id)];
  }), [
    ['high', null, 'bob', [2, 4, 6, 8, 10, 12, 14, 16, 18], ['slow-guessing'], ['bob'], ['T1110.001']],
    ['low', '203.0.113.9', null, [3, 5, 7, 9, 11, 13, 15, 17, 19], ['slow-guessing'], ['mail', 'news', 'www-data'], ['T1110.003']],
  ]);
});
