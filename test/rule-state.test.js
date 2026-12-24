// What the rules remember, for how long, and what a finding says about it.
// Written from the gaps mutation testing found (docs/adr/0025): the rules had
// tests for what they report, but few for old state being let go.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createEngine } from '../src/core/engine.js';
import { toIncidents } from '../src/core/incidents.js';
import { createParser } from '../src/core/parse.js';

/** @typedef {import('../src/types.js').AuthEvent} AuthEvent */
/** @typedef {import('../src/types.js').AnalyzerOptions} AnalyzerOptions */

const T0 = Date.UTC(2026, 8, 7, 12);
const MIN = 60_000;
const DAY = 24 * 60 * MIN;
let line = 0;
const event = (minute, fields) => ({ time: T0 + minute * MIN, host: 'web01', pid: 10, line: ++line, ...fields });
/** @returns {AuthEvent} */
const fail = (ip, user, minute, count = 1) => event(minute, { type: 'failure', ip, user, invalidUser: false, method: 'password', count });
/** @returns {AuthEvent} */
const ok = (ip, user, minute) => event(minute, { type: 'success', ip, user, method: 'password', count: 1 });
/** Findings of one rule, loosely typed. @param {AuthEvent[]} events @param {AnalyzerOptions} [options] @returns {any[]} */
const found = (rule, events, options = {}) => {
  const engine = createEngine(options);
  for (const e of events) engine.push(e);
  return engine.findings().filter((f) => f.rule === rule);
};
const USERS = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank', 'grace', 'heidi'];
const SPRAYER = '198.51.100.7';
const spray = (from, every = 1, users = USERS.slice(0, 6)) => users.map((u, i) => fail(SPRAYER, u, from + i * every));
const source = (i) => `203.0.113.${i + 1}`;
/** Two guesses at root from each of `n` sources. */
const distributed = (from, n = 4) => Array.from({ length: n * 2 }, (_, i) => fail(source(i % n), 'root', from + i));

// --- Password spraying ---

test('spray: the finding lists every account with its attempts, most attempts first, then by name', () => {
  const events = [...spray(0), fail(SPRAYER, 'dave', 7), fail(SPRAYER, 'heidi', 8, 3)];
  const [f] = found('password-spray', events);
  assert.deepEqual(f.users, [
    { user: 'heidi', attempts: 3 }, { user: 'dave', attempts: 2 }, { user: 'alice', attempts: 1 }, { user: 'bob', attempts: 1 },
    { user: 'carol', attempts: 1 }, { user: 'erin', attempts: 1 }, { user: 'frank', attempts: 1 },
  ]);
  assert.deepEqual([f.attempts, f.userCount, f.time, f.until, f.loggedIn], [10, 6, T0, T0 + 8 * MIN, null]);
});

test('spray: only guesses of the last hour count, to the minute', () => {
  // The sixth account comes exactly an hour after the first, or a minute later.
  const upTo = (minute) => [...spray(0, 1, USERS.slice(0, 5)), fail(SPRAYER, 'frank', minute)];
  assert.equal(found('password-spray', upTo(60)).length, 1);
  assert.equal(found('password-spray', upTo(61)).length, 0);
  // One account every 13 minutes: never more than five in an hour, however long it goes on.
  const slow = Array.from({ length: 40 }, (_, i) => fail(SPRAYER, `user${i}`, i * 13));
  assert.equal(found('password-spray', slow).length, 0);
});

test('spray: more than two guesses at an account is not spraying it, until the old ones expire', () => {
  const heavy = [fail(SPRAYER, 'frank', 0, 2), fail(SPRAYER, 'frank', 1)];
  const others = USERS.slice(0, 5);
  assert.equal(found('password-spray', [...heavy, ...spray(2, 1, others)]).length, 0);
  assert.equal(found('password-spray', [heavy[0], ...spray(2, 1, others)]).length, 1, 'two are still a light touch');
  // At minute 60.5 the first two of frank's three guesses are over an hour old.
  assert.equal(found('password-spray', [...heavy, ...spray(50, 1, others), fail(SPRAYER, 'alice', 60.5)]).length, 1);
});

test('spray: a login by one mistyping user clears their failures, not everyone\'s', () => {
  const others = spray(0, 1, USERS.slice(0, 5));
  assert.equal(found('password-spray', [...others, ok(SPRAYER, 'alice', 5.5), fail(SPRAYER, 'frank', 6)]).length, 0, 'five are left');
  assert.equal(found('password-spray', [...others, ok(SPRAYER, 'alice', 5.5), fail(SPRAYER, 'frank', 6), fail(SPRAYER, 'grace', 7)]).length, 1);
  assert.equal(found('password-spray', [...others, ok(SPRAYER, 'zoe', 5.5), fail(SPRAYER, 'frank', 6)]).length, 1, 'a login by someone else changes nothing');
});

test('spray: a pause of up to an hour continues the attack, a longer one starts another', () => {
  const again = (from) => found('password-spray', [...spray(0), ...spray(from)]).map((f) => f.attempts);
  assert.deepEqual(again(65), [12]);
  assert.deepEqual(again(66), [6, 6]);
});

test('spray: only a login to a sprayed account makes it a break-in, and the first one is kept', () => {
  const [other] = found('password-spray', [...spray(0), ok(SPRAYER, 'zoe', 7)]);
  assert.deepEqual([other.severity, other.loggedIn], ['medium', null]);
  const [hit] = found('password-spray', [...spray(0), ok(SPRAYER, 'bob', 7), ok(SPRAYER, 'carol', 8)]);
  assert.deepEqual([hit.severity, hit.loggedIn], ['high', { time: T0 + 7 * MIN, user: 'bob', method: 'password' }]);
  // Up to an hour after the last guess, also on a quiet server.
  const after = (minute) => found('password-spray', [...spray(0), ok(SPRAYER, 'bob', minute)])[0].severity;
  assert.deepEqual([after(65), after(66), after(1440)], ['high', 'medium', 'medium']);
});

// --- Distributed brute force ---

test('distributed: the finding lists every source with its attempts, most attempts first, then by address', () => {
  const [f] = found('distributed-brute-force', [...distributed(0), fail(source(2), 'root', 9, 3), fail(source(5), 'root', 10), fail(source(4), 'root', 11)]);
  assert.deepEqual(f.sources, [
    { ip: source(2), attempts: 5 }, { ip: source(0), attempts: 2 }, { ip: source(1), attempts: 2 }, { ip: source(3), attempts: 2 },
    { ip: source(4), attempts: 1 }, { ip: source(5), attempts: 1 },
  ]);
  assert.deepEqual([f.attempts, f.sourceCount, f.time, f.until], [13, 6, T0, T0 + 11 * MIN]);
});

test('distributed: only attempts and sources of the last hour count, to the minute', () => {
  // The attempt that completes it comes exactly an hour after the first, or a minute later.
  const upTo = (minute) => [...distributed(0).slice(0, 7), fail(source(3), 'root', minute)];
  assert.equal(found('distributed-brute-force', upTo(60)).length, 1);
  assert.equal(found('distributed-brute-force', upTo(61)).length, 0, 'seven attempts are left');
  // Enough attempts, but the fourth source was seen only once, too long ago.
  const three = Array.from({ length: 12 }, (_, i) => fail(source(i % 3), 'root', 55 + i));
  assert.equal(found('distributed-brute-force', [fail(source(3), 'root', 0), ...three.slice(0, 5)]).length, 0);
  assert.equal(found('distributed-brute-force', [fail(source(3), 'root', 0), ...three.slice(6)]).length, 0);
});

test('distributed: a pause of up to an hour continues the attack, a longer one starts another', () => {
  const again = (from) => found('distributed-brute-force', [...distributed(0), ...distributed(from)]).map((f) => f.attempts);
  assert.deepEqual(again(67), [16]);
  assert.deepEqual(again(68), [8, 8]);
});

test('distributed: a login counts from an attacking source, up to an hour and a half after the attack', () => {
  const after = (ip, minute) => {
    const [f] = found('distributed-brute-force', [...distributed(0), ok(ip, 'root', minute)]);
    return [f.severity, f.loggedIn];
  };
  assert.deepEqual(after(source(0), 60), ['high', { time: T0 + 60 * MIN, ip: source(0), method: 'password' }]);
  assert.deepEqual(after('192.0.2.50', 60), ['medium', null], 'from an address that took no part');
  assert.equal(after(source(0), 7 + 90)[0], 'high');
  // Also on a quiet server, where no other line has moved the clock on.
  assert.equal(after(source(0), 7 + 91)[0], 'medium');
  assert.equal(after(source(0), 1440)[0], 'medium');
});

// --- Letting go ---

test('every rule lets go of its state once it is too old to matter', () => {
  const engine = createEngine({}, { keepFindings: false });
  const size = () => Object.fromEntries(Object.entries(engine.size()).map(([rule, { keys, entries }]) => [rule, keys + entries]));
  const events = [
    ok('10.0.0.5', 'alice', 0), ...spray(1), ...distributed(10), ...Array.from({ length: 8 }, () => fail('192.0.2.9', 'bob', 20)), ok('192.0.2.9', 'bob', 21),
    event(22, { type: 'sudo', user: 'bob', command: '/usr/sbin/useradd -m eve' }),
    event(22, { type: 'account', program: 'useradd', action: 'user-created', user: 'eve', uid: 1005 }),
    event(23, { type: 'logout', user: 'bob', pid: 10 }), fail('192.0.2.77', 'carol', 24), ok('192.0.2.77', 'carol', 25),
  ];
  for (const e of events) engine.push(/** @type {AuthEvent} */ (e));
  engine.flush();
  const held = size();
  for (const rule of ['brute-force', 'password-spray', 'distributed-brute-force', 'possible-breach', 'account-change', 'new-source']) {
    assert.ok(held[rule] > 0, `${rule} remembers the attack: ${JSON.stringify(held)}`);
  }
  // Spraying needs an hour; a distributed attack is kept for a late login.
  engine.advance(T0 + 200 * MIN);
  engine.advance(T0 + 400 * MIN);
  assert.deepEqual([size()['password-spray'], size()['distributed-brute-force']], [0, 0]);
  assert.ok(size()['possible-breach'] + size()['account-change'] > 0, 'a break-in is remembered for days');
  engine.advance(T0 + 9 * DAY);
  engine.advance(T0 + 10 * DAY);
  assert.deepEqual({ ...size(), 'new-source': 0 }, Object.fromEntries(Object.keys(held).map((rule) => [rule, 0])));
  assert.ok(size()['new-source'] > 0, 'known networks are remembered for 90 days');
  engine.advance(T0 + 92 * DAY);
  assert.equal(size()['new-source'], 0);
});

test('the clock is only ever moved forward', () => {
  const engine = createEngine();
  for (const e of spray(0)) engine.push(e);
  const before = engine.size();
  engine.advance(T0 - DAY);
  assert.deepEqual(engine.size(), before);
});

test('the reported size counts everything held', () => {
  const engine = createEngine();
  for (const e of spray(0)) engine.push(e);
  assert.deepEqual(engine.size()['password-spray'], { keys: 1, entries: 6 + 6 + 6 }, 'failures, accounts, and the tally of the attack');
  const other = createEngine();
  for (const e of distributed(0)) other.push(e);
  assert.deepEqual(other.size()['distributed-brute-force'], { keys: 1, entries: 8 + 4 + 4 });
});

// --- What was learned, across a restart ---

test('known networks can be saved and restored, unless they are damaged or were learned with other settings', () => {
  const first = createEngine();
  first.push(ok('10.0.0.5', 'alice', 0));
  first.push(ok('192.0.2.9', 'bob', 1));
  const saved = JSON.parse(JSON.stringify(first.save()));
  assert.deepEqual(Object.keys(saved), ['new-key', 'new-source']);
  assert.equal(saved['new-source'].start, T0);

  const alerts = (/** @type {any} */ state, options = {}) => {
    const engine = createEngine(options);
    const refused = engine.restore(state);
    engine.push(ok('192.0.2.200', 'alice', 2 * 1440)); // a new network, two days later
    engine.push(ok('192.0.2.10', 'bob', 2 * 1440)); // his own
    return { refused, alerts: engine.findings().filter((f) => f.rule === 'new-source').map((f) => 'user' in f && f.user) };
  };
  assert.deepEqual(alerts(saved), { refused: [], alerts: ['alice'] });
  assert.deepEqual(alerts({}), { refused: [], alerts: [] }, 'nothing saved: it learns from the start');
  const damaged = (/** @type {object} */ change) => alerts({ 'new-source': { ...saved['new-source'], ...change } });
  for (const change of [{ logins: null }, { logins: ['x'] }, { logins: [['alice', '10.0.0.0/24']] }, { logins: [[1, '10.0.0.0/24', T0]] }, { logins: [['alice', 1, T0]] },
    { logins: [...saved['new-source'].logins, null] }, { prefixV4: 16 }, { prefixV6: 48 }]) {
    assert.deepEqual(damaged(change), { refused: ['new-source'], alerts: [] }, JSON.stringify(change));
  }
  assert.deepEqual(alerts({ 'new-source': null }).refused, ['new-source']);
  assert.deepEqual(alerts(saved, { newSource: { prefixV4: 16 } }).refused, ['new-source']);
  assert.equal(createEngine().save()['new-source'] !== undefined, true, 'also before any login');
  assert.deepEqual(createEngine().restore(JSON.parse(JSON.stringify(createEngine().save()))), []);
});

// --- Incidents ---

test('incidents are ordered by severity, time, then source; findings by time, then rule', () => {
  /** @returns {any} */
  const finding = (rule, severity, ip, minute, user = 'root') => ({ rule, severity, ip, user, time: T0 + minute * MIN });
  const list = [
    finding('log-tampering', 'medium', null, 0), finding('distributed-brute-force', 'medium', null, 0, 'zoe'), finding('distributed-brute-force', 'medium', null, 0, 'amy'),
    finding('unusual-hour', 'low', '192.0.2.1', -5), finding('brute-force', 'medium', '192.0.2.8', 0), finding('brute-force', 'medium', '192.0.2.3', 0),
    finding('account-change', 'high', '192.0.2.9', 9), finding('possible-breach', 'medium', '192.0.2.9', 9), finding('brute-force', 'medium', '192.0.2.9', 8),
    finding('brute-force', 'medium', '192.0.2.5', -1), finding('account-change', 'medium', null, 0), finding('account-change', 'low', null, 3),
  ];
  const expected = [
    ['192.0.2.9', 'high', ['brute-force', 'possible-breach', 'account-change']],
    ['192.0.2.5', 'medium', ['brute-force']],
    ['192.0.2.3', 'medium', ['brute-force']],
    ['192.0.2.8', 'medium', ['brute-force']],
    ['the log itself', 'medium', ['log-tampering']],
    ['user amy', 'medium', ['distributed-brute-force']],
    ['user zoe', 'medium', ['distributed-brute-force']],
    [null, 'medium', ['account-change', 'account-change']],
    ['192.0.2.1', 'low', ['unusual-hour']],
  ];
  for (const input of [list, [...list].reverse()]) {
    assert.deepEqual(toIncidents(input).map((i) => [i.ip ?? i.subject, i.severity, i.findings.map((f) => f.rule)]), expected);
  }
});

// --- Log tampering ---

/** The tampering findings in a log. @param {string[]} stamps @param {AnalyzerOptions} [options] @returns {any[]} */
const tampering = (stamps, options = {}) => {
  const parser = createParser({ year: 2026, now: 0 });
  const engine = createEngine(options);
  stamps.forEach((stamp, i) => {
    const { info } = parser.read(`${stamp} web01 CRON[1]: x`, i + 1);
    if (info) engine.line(info);
  });
  return engine.findings();
};
const says = (/** @type {string[]} */ ...stamps) => tampering(stamps).map((f) => f.detail);

test('tampering: a gap or step back says how long it was', () => {
  assert.deepEqual(says('Sep  7 01:00:00', 'Sep  7 03:00:00'), [], 'two hours exactly is allowed');
  assert.deepEqual(says('Sep  7 01:00:00', 'Sep  7 03:01:00'), ['no log lines for 2h 1m']);
  assert.deepEqual(says('Sep  7 01:00:00', 'Sep  7 04:00:00'), ['no log lines for 3h']);
  assert.deepEqual(says('Sep  7 03:00:00', 'Sep  7 02:55:00'), [], 'five minutes exactly is allowed');
  assert.deepEqual(says('Sep  7 03:00:00', 'Sep  7 02:54:00'), ['timestamps went back 6m at line 2']);
  assert.deepEqual(says('Sep  7 03:00:00', 'Sep  7 02:01:00'), [], 'about an hour may be the end of summer time');
  assert.deepEqual(says('Sep  7 03:00:00', 'Sep  7 01:54:00'), ['timestamps went back 1h 6m at line 2']);
});

test('tampering: with time zones in the log, real time counts and not the wall clock', () => {
  // The end of summer time: the clock goes back an hour, time does not.
  assert.deepEqual(says('2026-10-25T02:59:00+02:00', '2026-10-25T02:00:00+01:00'), []);
  assert.deepEqual(says('2026-10-25T02:59:00+02:00', '2026-10-25T01:59:00+02:00'), ['timestamps went back 1h at line 2'], 'a real hour, then');
  // Offsets of every form, all the same instant.
  assert.deepEqual(says('2026-09-07T12:00:00Z', '2026-09-07T17:30:00+05:30', '2026-09-07T08:30:00-03:30', '2026-09-07T07:00:00-0500', '2026-09-07T12:00:00+00:00'), []);
  assert.deepEqual(says('2026-09-07T12:00:00Z', '2026-09-07T12:00:00-03:30'), ['no log lines for 3h 30m']);
  assert.deepEqual(says('2026-09-07T12:00:00Z', '2026-09-07T12:00:00+03:30'), ['timestamps went back 3h 30m at line 2']);
  // Lines without one, between lines with one, are compared by the wall clock.
  assert.deepEqual(says('2026-09-07T12:00:00+02:00', 'Sep  7 12:01:00', '2026-09-07T12:02:00+02:00'), []);
});

test('tampering: switched off, it reports nothing, truncation included', () => {
  const off = { tampering: { enabled: false } };
  assert.deepEqual(tampering(['Sep  7 01:00:00', 'Sep  7 09:00:00', 'Sep  7 02:00:00'], off), []);
  for (const enabled of [true, false]) {
    const engine = createEngine({ tampering: { enabled } });
    engine.signal({ type: 'truncated', time: T0, line: 1, fromBytes: 10, toBytes: 0 });
    assert.equal(engine.findings().length, Number(enabled));
  }
});
