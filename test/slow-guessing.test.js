// The slow-guessing rule: guesses too few or too far apart for the other rules,
// by one source or at one account, and the harmless failures that look alike.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createEngine } from '../src/core/engine.js';
import { describe } from '../src/report.js';

/** @typedef {import('../src/types.js').AuthEvent} AuthEvent */
/** @typedef {import('../src/types.js').AnalyzerOptions} AnalyzerOptions */

const T0 = Date.UTC(2026, 8, 7);
const MIN = 60_000;
const HOUR = 60;
const DAY = 24 * HOUR;
const AWAY = '198.51.100.7';
const HOME = '10.0.1.5';
let line = 0;
let pid = 100;
/** Times are in minutes. */
const base = (/** @type {number} */ min, /** @type {string} */ user, /** @type {string} */ ip) => ({ time: T0 + min * MIN, host: 'web01', pid: ++pid, line: ++line, user, ip });
/** @returns {AuthEvent} */
const fail = (/** @type {number} */ min, /** @type {string} */ user, ip = AWAY, { count = 1, invalidUser = false } = {}) =>
  ({ type: 'failure', ...base(min, user, ip), invalidUser, method: 'password', count });
const noUser = (/** @type {number} */ min, /** @type {string} */ user, ip = AWAY) => fail(min, user, ip, { invalidUser: true });
/** @returns {AuthEvent} */
const login = (/** @type {number} */ min, /** @type {string} */ user, ip = HOME, method = 'password') => ({ type: 'success', ...base(min, user, ip), method, count: 1 });
/** `n` guesses at the users in turn, `gap` minutes apart. */
const guesses = (/** @type {number} */ from, /** @type {number} */ n, /** @type {number} */ gap, /** @type {string[]} */ users, ip = AWAY) =>
  Array.from({ length: n }, (_, i) => fail(from + i * gap, users[i % users.length], ip));

/** @param {AuthEvent[]} events @param {AnalyzerOptions} [options] @returns {any[]} */
function all(events, options = {}) {
  const engine = createEngine(options);
  for (const e of [...events].sort((a, b) => a.time - b.time)) engine.push(e);
  return engine.findings();
}
const found = (/** @type {AuthEvent[]} */ events, options = {}) => all(events, options).filter((f) => f.rule === 'slow-guessing');
const brief = (/** @type {AuthEvent[]} */ events, options = {}) => found(events, options).map((f) => `${f.severity} ${f.kind} ${f.ip ?? f.user} ${f.attempts}`);
/** bob and carol work from the office, so their accounts are in use. */
const office = [login(-10, 'bob'), login(-9, 'carol', '10.0.1.6')];
/** Guesses, at a server where bob and carol work. */
const at = (/** @type {AuthEvent[]} */ ...events) => brief([...office, ...events]);

// --- One source ---

test('one source guessing one account all day is found, though no other rule sees it', () => {
  const events = [...office, ...guesses(60, 12, 20, ['bob'])];
  assert.deepEqual(brief(events.slice(0, 2 + 7)), [], 'seven guesses');
  assert.deepEqual(brief(events.slice(0, 2 + 8)), [`medium source ${AWAY} 8`]);
  assert.deepEqual(all(events).map((f) => f.rule), ['slow-guessing']);
  assert.deepEqual(found(events), [{
    rule: 'slow-guessing', severity: 'medium', kind: 'source', ip: AWAY, user: null, time: T0 + 60 * MIN, until: T0 + (60 + 11 * 20) * MIN,
    attempts: 12, users: [{ user: 'bob', attempts: 12 }], invalidUsers: 0, sourceCount: 1, sources: [{ ip: AWAY, attempts: 12 }], loggedIn: null,
  }]);
});

test('three accounts that exist are enough, with one guess each', () => {
  assert.deepEqual(at(fail(0, 'bob'), fail(90, 'www-data')), []);
  assert.deepEqual(at(fail(0, 'bob'), fail(90, 'www-data'), fail(300, 'bob')), [], 'two accounts');
  assert.deepEqual(at(fail(0, 'bob'), fail(90, 'www-data'), fail(300, 'carol')), [`medium source ${AWAY} 3`]);
  assert.deepEqual(at(fail(0, 'root'), fail(90, 'www-data'), fail(300, 'carol')), [], 'everyone guesses at root');
  assert.deepEqual(at(fail(0, 'bob'), fail(90, 'www-data'), noUser(300, 'oracle')), [], 'or at names that don\'t exist');
});

test('a scanner is low: only root, only accounts nobody uses, or mostly names that don\'t exist', () => {
  assert.deepEqual(brief([login(-5, 'root'), ...guesses(0, 9, 30, ['root'])]), [`low source ${AWAY} 9`]);
  assert.deepEqual(at(...guesses(0, 9, 30, ['mail', 'backup', 'news'])), [`low source ${AWAY} 9`]);
  assert.deepEqual(at(...guesses(0, 9, 30, ['mail', 'backup', 'news']), fail(300, 'bob')), [`medium source ${AWAY} 10`], 'until it tries one that someone uses');
  assert.deepEqual(brief(Array.from({ length: 40 }, (_, i) => noUser(i * 30, `user${i}`))), [], 'nothing it tries exists');
  const list = [fail(0, 'bob'), ...['admin', 'test', 'oracle', 'git'].map((u, i) => noUser(10 + i * 20, u)), fail(100, 'backup'), fail(130, 'news')];
  assert.deepEqual(at(...list), [`low source ${AWAY} 3`]);
  assert.equal(found(list)[0].invalidUsers, 4);
  assert.deepEqual(at(...list.filter((_, i) => i !== 1)), [`medium source ${AWAY} 3`], 'as many that exist as not');
  assert.deepEqual(at(...list, fail(150, 'mail')), [`medium source ${AWAY} 4`], 'it gets worse with the next real one');
  assert.deepEqual(at(...list, fail(150, 'mail'), noUser(160, 'x'), noUser(170, 'y')), [`medium source ${AWAY} 4`], 'but not milder');
});

test('one account from an internal address is more likely an old password in a script', () => {
  const desk = '10.0.9.9';
  assert.deepEqual(at(...guesses(0, 10, 30, ['bob'], desk)), [`low source ${desk} 10`]);
  assert.deepEqual(at(...guesses(0, 10, 30, ['bob', 'carol'], desk)), [`medium source ${desk} 10`], 'several accounts are not');
  assert.deepEqual(at(...guesses(0, 10, 30, ['bob'], desk), login(320, 'bob', desk)), [`high source ${desk} 10`], 'nor is it if that gets in');
  // Unless nobody has seen bob before: a log has to start somewhere.
  const first = guesses(0, 10, 30, ['bob'], desk);
  assert.deepEqual(brief([...first, login(320, 'bob', desk)]), [`low source ${desk} 10`]);
  assert.deepEqual(brief([...first, login(320, 'carol', desk)]), [`high source ${desk} 10`]);
  assert.deepEqual(brief([...first, fail(310, 'mail', desk), login(320, 'bob', desk)]), [`high source ${desk} 11`]);
  assert.deepEqual(at(...guesses(0, 10, 30, ['bob']), login(320, 'bob', AWAY)), [`high source ${AWAY} 10`], 'only from inside');
});

test('guesses count for a day, and later ones are another finding', () => {
  assert.deepEqual(at(fail(0, 'bob'), fail(60, 'mail'), fail(DAY, 'news')), [`medium source ${AWAY} 3`]);
  assert.deepEqual(at(fail(0, 'bob'), fail(60, 'mail'), fail(DAY + 1, 'news')), []);
  assert.deepEqual(at(...guesses(0, 8, 20, ['bob']), fail(140 + DAY, 'bob')), [`medium source ${AWAY} 9`], 'one attack while it goes on');
  assert.deepEqual(at(...guesses(0, 8, 20, ['bob']), ...guesses(141 + DAY, 8, 20, ['bob'])), [`medium source ${AWAY} 8`, `medium source ${AWAY} 8`]);
  assert.deepEqual(at(fail(0, 'bob', AWAY, { count: 4 }), fail(20, 'bob', AWAY, { count: 4 })), [`medium source ${AWAY} 8`], 'collapsed lines count in full');
});

test('ten minutes are left to the other rules', () => {
  const tries = guesses(0, 3, 5, ['bob', 'mail', 'news']);
  assert.deepEqual(at(...tries), []);
  assert.deepEqual(at(...tries, fail(10.01, 'bob')), [`medium source ${AWAY} 4`]);
});

test('names that don\'t exist are forgotten with the guesses they came with', () => {
  const first = [fail(0, 'mail'), ...['a', 'b', 'c', 'd', 'e'].map((u, i) => noUser(i + 1, u))];
  const next = [fail(60 + DAY, 'bob'), fail(90 + DAY, 'mail'), fail(120 + DAY, 'news')];
  assert.deepEqual(at(...first, ...next), [`medium source ${AWAY} 3`]);
  assert.equal(found([...office, ...first, ...next])[0].invalidUsers, 0);
});

test('an IPv6 source is its /64', () => {
  assert.deepEqual(at(fail(0, 'bob', '2001:db8:1:2::1'), fail(60, 'mail', '2001:db8:1:2::2'), fail(120, 'news', '2001:db8:1:2:ffff::3')), ['medium source 2001:db8:1:2::/64 3']);
});

// --- Getting in ---

test('a login by the guesser is a break-in, long after the other rules stopped looking', () => {
  const slow = [...office, ...guesses(60, 10, 40, ['bob', 'carol'])];
  const [f] = found([...slow, login(9 * HOUR, 'bob', AWAY)]);
  assert.deepEqual([f.severity, f.loggedIn], ['high', { time: T0 + 9 * HOUR * MIN, user: 'bob', ip: AWAY, method: 'password' }]);
  assert.deepEqual(brief([...slow, login(9 * HOUR, 'dave', AWAY)]), [`high source ${AWAY} 10`], 'right at the first guess');
  assert.deepEqual(brief([...slow, login(9 * HOUR, 'dave', AWAY, 'publickey')]), [`medium source ${AWAY} 10`], 'nobody guesses a key');
  assert.deepEqual(brief([...slow, login(9 * HOUR, 'bob', AWAY, 'publickey')]), [`high source ${AWAY} 10`], 'but it did want bob');
  assert.deepEqual(brief([...slow, login(9 * HOUR, 'bob', HOME)]), [`medium source ${AWAY} 10`], 'bob from his desk');
  assert.deepEqual(brief([...slow, login(420 + DAY, 'bob', AWAY)]), [`high source ${AWAY} 10`], 'up to a day after the last guess');
  assert.deepEqual(brief([...slow, login(421 + DAY, 'bob', AWAY)]), [`medium source ${AWAY} 10`]);
  const twice = found([...slow, login(9 * HOUR, 'bob', AWAY), login(10 * HOUR, 'carol', AWAY)]);
  assert.equal(twice[0].loggedIn.user, 'bob', 'the first login');
});

test('someone who logs in from that address anyway is not the guesser', () => {
  const cafe = [...office, login(5, 'bob', AWAY)];
  assert.deepEqual(brief([...cafe, ...guesses(60, 9, 30, ['carol']), login(9 * HOUR, 'bob', AWAY)]), [`medium source ${AWAY} 9`]);
});

test('later rules treat it as the break-in it is', () => {
  const events = [...office, ...guesses(60, 10, 40, ['bob']), login(9 * HOUR, 'bob', AWAY)];
  /** @type {AuthEvent[]} */
  const after = [
    { type: 'sudo-refused', time: T0 + (9 * HOUR + 5) * MIN, host: 'web01', pid: null, line: ++line, user: 'bob', action: 'not-allowed', count: 1, command: '/usr/bin/id' },
    { type: 'account', time: T0 + (9 * HOUR + 6) * MIN, host: 'web01', pid: 9, line: ++line, program: 'passwd', action: 'password-changed', user: 'bob' },
  ];
  const list = all([...events, ...after]);
  assert.equal(list.find((f) => f.rule === 'sudo-abuse')?.severity, 'high');
  const change = list.find((f) => f.rule === 'account-change');
  assert.deepEqual([change?.severity, change?.ip, change?.afterBreach], ['high', AWAY, { time: T0 + 9 * HOUR * MIN, user: 'bob', attempts: 10 }]);
});

// --- Failures that are nobody's attack ---

test('a user\'s own network, a shared one and a trusted one don\'t count', () => {
  assert.deepEqual(brief([login(0, 'bob', AWAY), ...guesses(60, 20, 30, ['bob'])]), [], 'an old password in bob\'s phone');
  const shared = [...office, login(0, 'alice', AWAY), login(1, 'dave', AWAY)];
  assert.deepEqual(brief([...shared, fail(60, 'bob'), fail(70, 'carol'), fail(80, 'erin')]), [], 'an office');
  assert.deepEqual(brief([...shared.slice(0, 3), fail(60, 'bob'), fail(70, 'carol'), fail(80, 'erin')]), [`medium source ${AWAY} 3`], 'one user is not an office');
  assert.deepEqual(brief([...office, fail(60, 'bob'), fail(70, 'carol'), fail(80, 'erin')], { trustedNetworks: ['198.51.100.0/24'] }), []);
  assert.deepEqual(brief([...office, ...guesses(0, 12, 30, ['bob'])], { slowGuessing: { ignoreUsers: ['bob'] } }), []);
  assert.deepEqual(brief([...office, ...guesses(0, 12, 30, ['bob'])], { slowGuessing: { enabled: false } }), []);
});

test('mistyped once or twice before logging in is a typo', () => {
  const typo = (/** @type {number} */ min, /** @type {string} */ user, n = 1) => [...guesses(min, n, 1, [user]), login(min + 3, user, AWAY)];
  assert.deepEqual(at(...typo(0, 'bob', 2), fail(120, 'erin'), fail(130, 'mail')), []);
  assert.deepEqual(at(fail(0, 'news'), ...typo(5, 'bob', 2), fail(120, 'erin'), fail(130, 'mail')), [`low source ${AWAY} 3`], 'only theirs is taken back');
  assert.deepEqual(brief([...office, ...guesses(0, 3, 1, ['bob']), login(5, 'bob', AWAY), fail(120, 'erin'), fail(130, 'mail')]), [`medium source ${AWAY} 5`], 'three are not');
});

test('what a louder rule reports is not reported again', () => {
  const loud = all([...guesses(0, 6, 1, ['bob', 'mail', 'news']), ...guesses(60, 9, 30, ['bob', 'mail', 'news'])]);
  assert.deepEqual(loud.map((f) => f.rule), ['brute-force']);
  const spray = all(guesses(0, 8, 9, ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'], AWAY));
  assert.deepEqual(spray.map((f) => f.rule), ['slow-guessing', 'password-spray'], 'unless it was slow at first');
  const quick = all([...office, ...guesses(0, 3, 3, ['bob', 'mail', 'news']), ...guesses(60, 9, 30, ['bob', 'mail', 'news'])], { spray: { minUsers: 3 } });
  assert.deepEqual(quick.map((f) => f.rule), ['password-spray']);
  const later = brief([...office, ...guesses(0, 6, 1, ['bob']), ...guesses(2 * DAY, 8, 30, ['bob'])]);
  assert.deepEqual(later, [`medium source ${AWAY} 8`], 'days later it is news again');
});

// --- One account ---

const ips = ['198.51.100.1', '203.0.113.2', '192.0.2.3', '198.51.100.4'];
const botnet = (/** @type {number} */ from, /** @type {string} */ user, sources = 3, n = 8, gap = 90) =>
  Array.from({ length: n }, (_, i) => fail(from + i * gap, user, ips[i % sources]));

test('one account guessed from three places over a day is found', () => {
  const events = [...office, ...botnet(60, 'bob')];
  assert.deepEqual(brief(events.slice(0, -1)), [], 'seven guesses');
  assert.deepEqual(brief([...office, ...botnet(60, 'bob', 2)]), [], 'two places');
  assert.deepEqual(at(...botnet(60, 'bob', 3, 8, 6 * HOUR)), [], 'never eight in a day');
  assert.deepEqual(all(events).map((f) => f.rule), ['slow-guessing']);
  const [f] = found([...events, fail(12 * HOUR, 'bob', ips[3])]);
  assert.deepEqual(f, {
    rule: 'slow-guessing', severity: 'medium', kind: 'account', ip: null, user: 'bob', time: T0 + 60 * MIN, until: T0 + 12 * HOUR * MIN,
    attempts: 9, users: [{ user: 'bob', attempts: 9 }], invalidUsers: 0, sourceCount: 4,
    sources: [{ ip: ips[0], attempts: 3 }, { ip: ips[1], attempts: 3 }, { ip: ips[2], attempts: 2 }, { ip: ips[3], attempts: 1 }], loggedIn: null,
  });
});

test('an account nobody uses is low, and root is left out', () => {
  assert.deepEqual(brief(botnet(0, 'backup')), ['low account backup 8']);
  assert.deepEqual(brief(botnet(0, 'root', 3, 12)), []);
  assert.deepEqual(brief(botnet(0, 'oracle').map((e) => ({ .../** @type {any} */ (e), invalidUser: true }))), []);
});

test('a login as that account by one of them is a break-in', () => {
  const events = [...office, ...botnet(60, 'bob')];
  const [f] = found([...events, login(14 * HOUR, 'bob', ips[1])]);
  assert.deepEqual([f.severity, f.loggedIn], ['high', { time: T0 + 14 * HOUR * MIN, user: 'bob', ip: ips[1], method: 'password' }]);
  assert.deepEqual(brief([...events, login(14 * HOUR, 'carol', ips[1])]), ['medium account bob 8'], 'as someone else');
  assert.deepEqual(brief([...events, login(14 * HOUR, 'bob', HOME)]), ['medium account bob 8'], 'by bob');
  assert.deepEqual(brief([...events, login(14 * HOUR, 'bob', '192.0.2.200')]), ['medium account bob 8'], 'from a fourth place');
});

test('someone on the move who gets in shortly after is not an attack', () => {
  const trip = [...office, fail(60, 'bob', ips[0]), fail(61, 'bob', ips[0]), fail(75, 'bob', ips[1]), fail(76, 'bob', ips[1]), login(85, 'bob')];
  const next = [fail(300, 'bob', ips[2]), fail(301, 'bob', ips[2]), fail(302, 'bob', ips[2]), fail(303, 'bob', ips[2])];
  assert.deepEqual(brief([...trip, ...next]), []);
  assert.deepEqual(brief([...trip.slice(0, -1), ...next]), ['medium account bob 8'], 'without the login');
  assert.deepEqual(brief([...trip.slice(0, -1), login(120, 'bob'), ...next]), ['medium account bob 8'], 'or if it came much later');
});

test('the account\'s user logging in as usual doesn\'t hide an attack on it', () => {
  const [before, after] = [botnet(60, 'bob').slice(0, 5), botnet(60, 'bob').slice(5)]; // the fifth guess is at 7:00
  assert.deepEqual(at(...before, login(7 * HOUR + 5, 'bob'), ...after), ['medium account bob 8'], 'each place had tried before');
  const three = [fail(60, 'bob', ips[0]), fail(61, 'bob', ips[0]), fail(62, 'bob', ips[0]), login(65, 'bob')];
  const more = [fail(300, 'bob', ips[1]), fail(301, 'bob', ips[1]), fail(302, 'bob', ips[1]), fail(400, 'bob', ips[2]), fail(401, 'bob', ips[2])];
  assert.deepEqual(at(...three, ...more), ['medium account bob 8'], 'three in a row are not a typo');
});

test('a finding lists the busiest first, and at most twenty sources', () => {
  const [one] = found([...office, ...guesses(0, 6, 20, ['news', 'mail']), fail(130, 'bob'), fail(140, 'zoe'), fail(150, 'zoe'), fail(160, 'zoe'), fail(170, 'zoe')]);
  assert.deepEqual(one.users.map((/** @type {any} */ u) => `${u.user} ${u.attempts}`), ['zoe 4', 'mail 3', 'news 3', 'bob 1']);
  const many = Array.from({ length: 25 }, (_, i) => fail(i * 20, 'bob', `100.64.${i}.1`));
  const [f] = found([...office, ...many, fail(600, 'bob', '100.64.24.1')]);
  assert.deepEqual([f.sourceCount, f.sources.length, f.sources[0]], [25, 20, { ip: '100.64.24.1', attempts: 2 }]);
});

test('a distributed brute force is not reported again', () => {
  const rules = all([...office, ...Array.from({ length: 16 }, (_, i) => fail(60 + i * 4, 'bob', ips[i % 4]))]).map((f) => f.rule);
  assert.deepEqual(rules.filter((r) => r !== 'brute-force'), ['distributed-brute-force']);
});

// --- The report, updates and limits ---

test('the report says who, how slowly, and whether they got in', () => {
  const slow = [...office, noUser(59, 'x'), ...guesses(60, 10, 40, ['bob', 'mail']), noUser(500, 'admin')];
  assert.deepEqual(describe(found(slow)[0]), ['10 failed logins over 6h, too slow for a brute force', '2 usernames and 1 that doesn\'t exist: bob (5), mail (5)', 'never logged in']);
  assert.equal(describe(found([...slow, login(9 * HOUR, 'bob', AWAY)])[0])[2], 'then logged in as bob (password) at 2026-09-07 09:00:00');
  const events = [...office, ...botnet(60, 'bob')];
  assert.deepEqual(describe(found(events)[0]), ['bob: 8 failed logins from 3 sources over 10h 30m', '198.51.100.1 (3), 203.0.113.2 (3), 192.0.2.3 (2)', 'no login from any of them']);
  assert.equal(describe(found([...events, login(14 * HOUR, 'bob', ips[1])])[0])[2], 'then bob logged in from 203.0.113.2 (password) at 2026-09-07 14:00:00');
});

test('changes to a finding are passed on as updates', () => {
  /** @type {string[]} */
  const seen = [];
  const engine = createEngine({}, { onFinding: (f, isNew) => { if (f.rule === 'slow-guessing') seen.push(`${isNew ? 'new' : 'updated'} ${f.severity} ${f.attempts}`); } });
  for (const e of [...office, ...guesses(0, 9, 20, ['bob']), login(200, 'bob', AWAY)]) {
    engine.push(e);
    engine.flush();
  }
  assert.deepEqual(seen, ['new medium 8', 'updated medium 9', 'updated high 9']);
  engine.push(noUser(210, 'admin'));
  engine.flush();
  assert.equal(seen.length, 4, 'a name that doesn\'t exist is news too');
});

test('state has caps, survives a flood, and is let go', () => {
  const engine = createEngine({ limits: { maxKeys: 100, maxUsersPerFinding: 20 } });
  const held = () => engine.size()['slow-guessing'];
  engine.push(fail(0, 'bob'));
  engine.push(fail(20, 'mail'));
  for (let i = 0; i < 5000; i++) engine.push(fail(30 + i / 500, `u${i % 300}`, `10.${i >> 8}.${i & 255}.1`));
  assert.ok(held().keys <= 200, `${held().keys} keys`);
  assert.ok(engine.health.evicted['slow-guessing: sources'] > 0);
  assert.ok(engine.health.evicted['slow-guessing: accounts'] > 0);
  engine.push(fail(50, 'news'));
  assert.equal(engine.findings().filter((f) => f.rule === 'slow-guessing' && f.ip === AWAY).length, 1, 'one-off addresses don\'t push out a source with two guesses');
  for (let i = 0; i < 100; i++) engine.push(fail(60 + i * 11, `v${i}`));
  const [f] = /** @type {any[]} */ (engine.findings().filter((x) => x.ip === AWAY && x.rule === 'slow-guessing'));
  assert.ok(f.users.length <= 20 && f.attempts > 20, 'names per finding');
  assert.ok(engine.health.evicted['slow-guessing: usernames per finding'] > 0);
  for (let h = 20; h < 100; h++) engine.advance(T0 + h * HOUR * MIN);
  assert.deepEqual(held(), { keys: 0, entries: 0 });
});

test('one account hammered from two places keeps a limited list', () => {
  const engine = createEngine({ limits: { maxEntriesPerKey: 10 } });
  for (const e of [...office, ...Array.from({ length: 30 }, (_, i) => fail(i * 5, 'bob', ips[i % 2]))]) engine.push(e);
  // Each source is an attack of its own by now: one target each. The account has none, so its guesses.
  assert.deepEqual(engine.size()['slow-guessing'], { keys: 3, entries: 12 });
  assert.ok(engine.health.evicted['slow-guessing: guesses per source or account'] >= 1);
  engine.push(noUser(151, 'x', ips[0]));
  assert.equal(engine.size()['slow-guessing'].entries, 13);
});

test('switched off, it keeps nothing', () => {
  const engine = createEngine({ slowGuessing: { enabled: false } });
  for (const e of guesses(0, 9, 1, ['bob', 'mail'])) engine.push(e);
  assert.deepEqual(engine.size()['slow-guessing'], { keys: 0, entries: 0 });
});

test('names that don\'t exist cost nothing until the source tries one that does', () => {
  const engine = createEngine();
  for (let i = 0; i < 1000; i++) engine.push(noUser(i / 100, 'admin', `10.1.${i >> 8}.${i & 255}`));
  assert.deepEqual(engine.size()['slow-guessing'], { keys: 0, entries: 0 });
});
