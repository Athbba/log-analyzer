// The page for one source: everything a run holds about an address.

import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { test } from 'node:test';
import { findSource, sourceDetail } from '../src/dashboard/source-queries.js';
import { failureTrace, incidentSummary, runSummary } from '../src/dashboard/queries.js';
import { sourcePage } from '../src/dashboard/source-view.js';
import { analyzeStream } from '../src/io/analyze-stream.js';
import { openStore } from '../src/io/store.js';

const MINUTE = 60_000;
const START = Date.UTC(2026, 0, 1);

/** @param {number} ms @param {string} message @param {string} [host] */
const line = (ms, message, host = 'web01') => {
  const d = new Date(START + ms);
  return `${d.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' })} ${String(d.getUTCDate()).padStart(2, ' ')} ${d.toISOString().slice(11, 19)} ${host} ${message}`;
};
/** @param {number} ms @param {string} ip @param {string} user @param {string} [host] */
const failed = (ms, ip, user, host) => line(ms, `sshd[1]: Failed password for ${user} from ${ip} port 1 ssh2`, host);
/** @param {number} ms @param {string} ip @param {string} user */
const accepted = (ms, ip, user) => line(ms, `sshd[1]: Accepted password for ${user} from ${ip} port 1 ssh2`);

/** @param {import('node:test').TestContext} t @param {string[]} lines @param {{ options?: object, prefix?: number }} [settings] */
async function storeRun(t, lines, { options = {}, prefix = 64 } = {}) {
  const store = openStore(':memory:');
  t.after(() => store.close());
  const run = store.beginRun({ source: 'synthetic.log', mode: 'file', options });
  const { incidents } = await analyzeStream(Readable.from([`${lines.join('\n')}\n`]), { year: 2026, options: { ipv6Prefix: prefix }, tap: store.tap(run, prefix) });
  store.saveIncidents(run, incidents);
  store.finishRun(run, {});
  return { store, db: store.db, run };
}

/** @param {import('node:sqlite').DatabaseSync} db @param {number} run @param {string} source */
function render(db, run, source) {
  const summary = /** @type {any} */ (runSummary(db, run));
  return sourcePage({ run: summary, ...sourceDetail(db, run, source) });
}

const ATTACKER = '198.51.100.7';

/** A burst at root and two other names on two hosts, then a login; and someone else's failure. */
const breakIn = [
  ...Array.from({ length: 6 }, (_, i) => failed(i * 1000, ATTACKER, 'root')),
  failed(10_000, ATTACKER, 'invalid user oracle'),
  failed(11_000, ATTACKER, 'deploy', 'db01'),
  failed(12_000, ATTACKER, 'deploy', 'db01'),
  failed(13_000, '203.0.113.5', 'alice'),
  accepted(20_000, ATTACKER, 'deploy'),
];

test('a source is found by address, and by any address of its IPv6 network', async (t) => {
  const { db, run } = await storeRun(t, [failed(0, ATTACKER, 'root'), failed(1000, '2001:db8:1:2::5', 'root')]);
  assert.equal(findSource(db, run, ATTACKER), ATTACKER);
  assert.equal(findSource(db, run, '2001:db8:1:2::5'), '2001:db8:1:2::/64');
  assert.equal(findSource(db, run, '2001:DB8:1:2::99'), '2001:db8:1:2::/64', 'one that was not seen itself');
  assert.equal(findSource(db, run, '2001:db8:1:2::/64'), '2001:db8:1:2::/64');
  for (const absent of ['198.51.100', '198.51.100.70', '%', '2001:db8:1:3::5', 'root', '']) assert.equal(findSource(db, run, absent), null, absent);
  assert.equal(findSource(db, run + 1, ATTACKER), null, 'only in the run asked for');
});

test('the IPv6 network size is the one the run was analyzed with', async (t) => {
  const { db, run } = await storeRun(t, [failed(0, '2001:db8:1:2::5', 'root')], { options: { bruteForce: { ipv6Prefix: 48 } }, prefix: 48 });
  assert.equal(findSource(db, run, '2001:db8:1:ffff::1'), '2001:db8:1::/48');
});

test('what a source did is counted in full, and nobody else\'s attempts are', async (t) => {
  const { db, run } = await storeRun(t, [
    ...breakIn,
    line(30_000, `sshd[1]: message repeated 4 times: [ Failed password for root from ${ATTACKER} port 1 ssh2]`),
  ]);
  const detail = sourceDetail(db, run, ATTACKER);
  assert.equal(detail.failures, 13, 'a repeated line counts as its attempts');
  assert.equal(detail.loginCount, 1);
  assert.deepEqual([detail.first, detail.last], [START, START + 30_000]);
  assert.deepEqual(detail.hosts, ['db01', 'web01']);
  assert.deepEqual(detail.accounts.map(({ user, failures, logins, missing }) => ({ user, failures, logins, missing })), [
    { user: 'deploy', failures: 2, logins: 1, missing: false },
    { user: 'root', failures: 10, logins: 0, missing: false },
    { user: 'oracle', failures: 1, logins: 0, missing: true },
  ], 'accounts it logged in to come first, then the most tried');
  assert.equal(detail.accountCount, 3);
  assert.equal(detail.missingCount, 1);
  assert.deepEqual(detail.logins.map(({ user, method, host, ip, line: n }) => ({ user, method, host, ip, n })),
    [{ user: 'deploy', method: 'password', host: 'web01', ip: ATTACKER, n: 11 }]);
  assert.equal(detail.lineCount, 11);
  assert.ok(detail.lines.every((l) => l.text.includes(ATTACKER)));
  assert.equal(detail.trace.reduce((a, b) => a + b, 0), 13);
});

test('lists are capped while the counts beside them stay exact, and the page says so', async (t) => {
  const { db, run } = await storeRun(t, [
    ...Array.from({ length: 130 }, (_, i) => failed(i * 1000, ATTACKER, `user${String(i).padStart(3, '0')}`)),
    ...Array.from({ length: 120 }, (_, i) => accepted(200_000 + i * 1000, ATTACKER, 'user000')),
  ]);
  const detail = sourceDetail(db, run, ATTACKER);
  assert.equal(detail.accounts.length, 50);
  assert.equal(detail.accountCount, 130);
  assert.equal(detail.logins.length, 100);
  assert.equal(detail.loginCount, 120);
  assert.equal(detail.lines.length, 60);
  assert.equal(detail.lineCount, 250);
  const page = render(db, run, ATTACKER);
  assert.match(page, /First 100 of 120 logins/);
  assert.match(page, /First 50 of 130 accounts/);
  assert.match(page, /First 60 of 250 log lines/);
});

test('an incident the source only took part in is listed apart from its own', async (t) => {
  const bots = Array.from({ length: 25 }, (_, n) => `203.0.113.${n + 1}`);
  const { db, run } = await storeRun(t, [
    // Each of 25 addresses tries deploy; the finding itself lists only the 20 busiest.
    ...bots.flatMap((ip, n) => Array.from({ length: n < 20 ? 2 : 1 }, (_, i) => failed((n * 2 + i) * 1000, ip, 'deploy'))),
    failed(55_000, '192.0.2.77', 'root'),
    ...Array.from({ length: 6 }, (_, i) => failed(120 * MINUTE + i * 1000, bots[0], 'root')),
  ]);
  const both = sourceDetail(db, run, bots[0]);
  assert.deepEqual(both.incidents.map((i) => i.ip), [bots[0]]);
  assert.deepEqual(both.related.map((i) => i.subject), ['user deploy']);
  const attack = incidentSummary(db, both.related[0].id);
  assert.equal(attack.addresses.length, 20);
  assert.equal(attack.moreAddresses, true, 'and the incident says it doesn\'t name them all');
  const unlisted = sourceDetail(db, run, bots[24]);
  assert.equal(unlisted.incidents.length, 0);
  assert.deepEqual(unlisted.related.map((i) => i.subject), ['user deploy'], 'also one the finding has no room to name');
  assert.equal(sourceDetail(db, run, '192.0.2.77').related.length, 0, 'someone else\'s failure at the same time is not part of it');
});

test('a later login or change that a finding ties to the source is listed too', async (t) => {
  const { store, db, run } = await storeRun(t, breakIn);
  const finding = {
    rule: 'new-key', severity: 'high', ip: '192.0.2.9', time: START + MINUTE, user: 'deploy', method: 'publickey', key: 'ED25519 SHA256:x',
    knownKeys: 1, otherUsers: [], newNetwork: true, afterBreach: { time: START + 20_000, ip: ATTACKER },
  };
  const change = {
    rule: 'account-change', severity: 'medium', ip: null, time: START + 2 * MINUTE, user: 'backdoor', created: true, uid: 1200, groups: [], privilegedGroups: [],
    by: 'deploy', sessionIps: ['192.0.2.9', ATTACKER], afterBreach: null,
  };
  store.saveIncidents(run, /** @type {any} */ ([
    { ip: '192.0.2.9', subject: null, severity: 'high', time: finding.time, findings: [finding] },
    { ip: null, subject: null, severity: 'medium', time: change.time, findings: [change] },
  ]));
  assert.deepEqual(sourceDetail(db, run, ATTACKER).related.map((i) => i.rules), ['new-key', 'account-change']);
  assert.equal(sourceDetail(db, run, '203.0.113.5').related.length, 0);
});

test('a source whose log lines were removed still has its incidents', async (t) => {
  const { db, run } = await storeRun(t, breakIn);
  db.exec("DELETE FROM lines; DELETE FROM events; UPDATE runs SET stats = json_set(COALESCE(stats, '{}'), '$.removedLines', 11)");
  assert.equal(findSource(db, run, ATTACKER), ATTACKER);
  const page = render(db, run, ATTACKER);
  assert.match(page, /11 older lines were removed/);
  assert.match(page, /href="\/incidents\/1\?run=1"/);
});

test('the page shows the login, the accounts and the incident, and links back to the run', async (t) => {
  const { db, run } = await storeRun(t, breakIn);
  const page = render(db, run, ATTACKER);
  assert.match(page, /<h1>198\.51\.100\.7<\/h1>/);
  assert.match(page, /<dt>Failed logins<\/dt>\s*<dd>9 at 3 accounts, 1 of which doesn(?:'|&#39;)t exist<\/dd>/);
  assert.match(page, /<dt>Logins<\/dt>\s*<dd>1, as deploy<\/dd>/);
  assert.match(page, /class="login-mark"/);
  assert.match(page, /href="\/incidents\/1\?run=1"/);
  assert.match(page, /href="\/\?run=1"/);
  assert.doesNotMatch(page, /class="brush"|range-start/, 'its timeline has no window to select');
  assert.doesNotMatch(page, /203\.0\.113\.5/);
});

test('an account it only logged in to is not one it failed at', async (t) => {
  const { db, run } = await storeRun(t, [failed(0, ATTACKER, 'root'), accepted(1000, ATTACKER, 'alice')]);
  const page = render(db, run, ATTACKER);
  assert.match(page, /<dt>Failed logins<\/dt>\s*<dd>1 at 1 account<\/dd>/);
  assert.match(page, />2 accounts</, 'the table has both');
});

test('a source with no incident gets a page that says so, without a verdict', async (t) => {
  const { db, run } = await storeRun(t, breakIn);
  const page = render(db, run, '203.0.113.5');
  assert.match(page, /No rule reported this address/);
  assert.match(page, /<dt>Failed logins<\/dt>\s*<dd>1 at 1 account<\/dd>/);
  assert.match(page, /<dt>Logins<\/dt>\s*<dd>None<\/dd>/);
  assert.doesNotMatch(page, /class="timeline"/, 'one moment has no timeline');
});

test('an IPv6 source lists the addresses it used', async (t) => {
  const { db, run } = await storeRun(t, [failed(0, '2001:db8:1:2::5', 'root'), accepted(1000, '2001:db8:1:2::6', 'alice')]);
  const page = render(db, run, '2001:db8:1:2::/64');
  assert.match(page, /<dt>Addresses<\/dt>\s*<dd>2001:db8:1:2::5, 2001:db8:1:2::6<\/dd>/);
});

test('the failure trace covers one source when asked', async (t) => {
  const { db, run } = await storeRun(t, breakIn);
  const sum = (/** @type {number[]} */ list) => list.reduce((a, b) => a + b, 0);
  assert.equal(sum(failureTrace(db, run, START, START + 20_000, 10)), 10);
  assert.equal(sum(failureTrace(db, run, START, START + 20_000, 10, '203.0.113.5')), 1);
});

test('an incident names the addresses it involves', async (t) => {
  const { db } = await storeRun(t, [
    ...Array.from({ length: 5 }, (_, n) => [0, 1].map((i) => failed((n * 2 + i) * 1000, `203.0.113.${n + 1}`, 'deploy'))).flat(),
  ]);
  const { id } = /** @type {{ id: number }} */ (db.prepare('SELECT id FROM incidents').get());
  assert.deepEqual(incidentSummary(db, id).addresses, [1, 2, 3, 4, 5].map((n) => `203.0.113.${n}`));
});
