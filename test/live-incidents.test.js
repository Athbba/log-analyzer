// Live incidents: one "opened" per attack, one "escalated" per rise in
// severity, "updated" for everything else, and incidents closed when quiet.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createEngine } from '../src/core/engine.js';
import { createIncidentTracker } from '../src/core/live-incidents.js';

/** @typedef {import('../src/types.js').AuthEvent} AuthEvent */

const T0 = Date.UTC(2026, 8, 7, 12);
const MIN = 60_000;
/** @returns {AuthEvent} */
const fail = (ip, minute, user = 'deploy') =>
  ({ type: 'failure', time: T0 + minute * MIN, host: 'web01', pid: 1, line: 0, ip, user, invalidUser: false, method: 'password', count: 1 });
/** @returns {AuthEvent} */
const ok = (ip, minute, user = 'deploy') =>
  ({ type: 'success', time: T0 + minute * MIN, host: 'web01', pid: 2, line: 0, ip, user, method: 'password', count: 1 });

/**
 * Feeds events through an engine into a tracker, flushing after each one as
 * live mode does, and returns the incident events as "type severity key".
 * @param {AuthEvent[]} events
 * @param {{ idleMs?: number }} [options]
 */
function live(events, options = {}) {
  /** @type {string[]} */
  const out = [];
  const tracker = createIncidentTracker(options);
  /** @param {import('../src/core/live-incidents.js').IncidentEvent[]} list */
  const record = (list) => out.push(...list.map((e) => `${e.type} ${e.incident.severity} ${e.incident.ip ?? e.incident.subject}`));
  const engine = createEngine({}, { keepFindings: false, onFinding: (f) => record(tracker.onFinding(f)) });
  for (const e of events) {
    engine.push(e);
    engine.flush();
    record(tracker.advance(e.time));
  }
  record(tracker.closeAll());
  return out;
}

const attack = (ip, from) => [0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6].map((m) => fail(ip, from + m));

test('an attack opens one incident; more of the same only updates it', () => {
  assert.deepEqual(live(attack('198.51.100.7', 0)), [
    'opened medium 198.51.100.7',
    'updated medium 198.51.100.7',
    'updated medium 198.51.100.7',
    'closed medium 198.51.100.7',
  ]);
});

test('a break-in escalates the open incident once', () => {
  const events = live([...attack('198.51.100.7', 0), ok('198.51.100.7', 2)]);
  assert.deepEqual(events.filter((e) => !e.startsWith('updated')), [
    'opened medium 198.51.100.7',
    'escalated high 198.51.100.7',
    'closed high 198.51.100.7',
  ]);
});

test('separate attackers get separate incidents', () => {
  const opened = live([...attack('198.51.100.7', 0), ...attack('203.0.113.9', 1)]).filter((e) => e.startsWith('opened'));
  assert.deepEqual(opened, ['opened medium 198.51.100.7', 'opened medium 203.0.113.9']);
});

test('an incident closes after the quiet period, and a later attack opens a new one', () => {
  const events = live([...attack('198.51.100.7', 0), fail('192.0.2.1', 30), ...attack('198.51.100.7', 40)], { idleMs: 20 * MIN });
  assert.deepEqual(events.filter((e) => !e.startsWith('updated')), [
    'opened medium 198.51.100.7',
    'closed medium 198.51.100.7',
    'opened medium 198.51.100.7',
    'closed medium 198.51.100.7',
  ]);
});

test('open incidents and their findings are capped', () => {
  const tracker = createIncidentTracker({ maxOpen: 3, maxFindingsPerIncident: 2 });
  for (let i = 0; i < 10; i++) {
    tracker.onFinding({ rule: 'unusual-hour', severity: 'low', ip: `192.0.2.${i}`, time: T0 + i, user: 'u', method: 'password' });
  }
  for (let i = 0; i < 5; i++) {
    tracker.onFinding({ rule: 'unusual-hour', severity: 'low', ip: '192.0.2.9', time: T0 + 100 + i, user: 'u', method: 'password' });
  }
  assert.equal(tracker.size(), 3);
  const nine = tracker.open().find((i) => i.ip === '192.0.2.9');
  assert.equal(nine?.findings.length, 2);
  assert.equal(nine?.droppedFindings, 4);
});

test('a new kind of finding in an open incident is marked firstSeen, an update to one is not', () => {
  const tracker = createIncidentTracker();
  /** @type {any} */
  const brute = { rule: 'brute-force', severity: 'medium', ip: '198.51.100.88', time: T0, until: T0, attempts: 5, users: [], invalidUsers: 0, loggedIn: null };
  /** @type {any} */
  const spray = { rule: 'password-spray', severity: 'medium', ip: '198.51.100.88', time: T0, until: T0, attempts: 6, userCount: 6, users: [], loggedIn: null };
  tracker.onFinding(brute, true);
  assert.deepEqual(tracker.onFinding(spray, true).map((e) => [e.type, e.firstSeen]), [['updated', true]]);
  assert.deepEqual(tracker.onFinding(brute, false).map((e) => [e.type, e.firstSeen]), [['updated', false]]);
});

test('findings without a source are filed by what they are about', () => {
  const tracker = createIncidentTracker();
  /** @returns {any} */
  const finding = (rule, user) => ({ rule, severity: 'medium', ip: null, time: T0, until: T0, user, loggedIn: null });
  const opened = [finding('distributed-brute-force', 'root'), finding('distributed-brute-force', 'admin'), finding('slow-guessing', 'bob'), finding('log-tampering'), finding('account-change', 'eve')]
    .flatMap((f) => tracker.onFinding(f, true).map((e) => [e.type, e.incident.subject, e.incident.id]));
  assert.deepEqual(opened, [
    ['opened', 'user root', 'subject user root #1'], ['opened', 'user admin', 'subject user admin #1'],
    ['opened', 'user bob', 'subject user bob #1'],
    ['opened', 'the log itself', 'subject the log itself #1'], ['opened', null, 'subject null #1'],
  ]);
  assert.deepEqual(tracker.onFinding(finding('distributed-brute-force', 'root'), true).map((e) => [e.type, e.incident.findings.length]), [['updated', 2]]);
});

test('an incident spans its findings, and stays open for the quiet period after the latest activity in any', () => {
  const tracker = createIncidentTracker({ idleMs: 60 * MIN });
  /** @returns {any} */
  const finding = (minute, until, /** @type {number | null} */ loggedIn = null) =>
    ({ rule: 'brute-force', severity: 'medium', ip: '198.51.100.7', time: T0 + minute * MIN, until: T0 + until * MIN, loggedIn: loggedIn === null ? null : { time: T0 + loggedIn * MIN } });
  tracker.onFinding(finding(10, 20), true);
  tracker.onFinding(finding(5, 15, 40), true);
  const [incident] = tracker.open();
  assert.deepEqual([incident.time, incident.last], [T0 + 5 * MIN, T0 + 40 * MIN], 'from the first guess to the login');
  tracker.onFinding(finding(12, 13), true);
  assert.deepEqual([incident.time, incident.last], [T0 + 5 * MIN, T0 + 40 * MIN], 'older news changes neither');
  assert.deepEqual(tracker.advance(T0 + 100 * MIN), [], 'exactly the quiet period');
  assert.deepEqual(tracker.advance(T0 + 101 * MIN), [{ type: 'closed', incident, finding: null }]);
  assert.deepEqual([tracker.size(), tracker.closeAll()], [0, []]);
});

test('a finding that changes after its incident closed opens a new one; the one closed for room is reported', () => {
  const tracker = createIncidentTracker({ maxOpen: 1 });
  /** @returns {any} */
  const finding = (ip) => ({ rule: 'brute-force', severity: 'medium', ip, time: T0, until: T0, loggedIn: null });
  const [a, b] = [finding('192.0.2.1'), finding('192.0.2.2')];
  const said = (/** @type {import('../src/core/live-incidents.js').IncidentEvent[]} */ events) => events.map((e) => `${e.type} ${e.incident.id}`);
  assert.deepEqual(said(tracker.onFinding(a, true)), ['opened ip 192.0.2.1 #1']);
  assert.deepEqual(said(tracker.onFinding(b, true)), ['closed ip 192.0.2.1 #1', 'opened ip 192.0.2.2 #1']);
  assert.deepEqual(said(tracker.onFinding(a)), ['closed ip 192.0.2.2 #1', 'opened ip 192.0.2.1 #2']);
  assert.deepEqual(said(tracker.closeAll()), ['closed ip 192.0.2.1 #2']);
  assert.equal(tracker.size(), 0);
});

/** A low finding from `ip`, enough to open an incident. @returns {import('../src/types.js').Finding} */
const oddHour = (ip, time) => ({ rule: 'unusual-hour', severity: 'low', ip, time, user: 'u', method: 'password' });

test('incident numbers are remembered for a capped number of sources, least recently opened forgotten first', () => {
  const tracker = createIncidentTracker({ maxOpen: 1, maxNumbered: 3 });
  const open = (ip) => tracker.onFinding(oddHour(ip, T0)).find((e) => e.type === 'opened')?.incident.id;
  assert.equal(open('192.0.2.1'), 'ip 192.0.2.1 #1');
  open('192.0.2.2');
  open('192.0.2.3');
  assert.equal(open('192.0.2.1'), 'ip 192.0.2.1 #2');
  assert.equal(tracker.numbered(), 3);
  open('192.0.2.4'); // over the cap: 192.0.2.2 (at #1) goes, not 192.0.2.1 (at #2), which was back since
  assert.equal(tracker.numbered(), 3);
  // A source not remembered is numbered after the highest forgotten number, #1.
  assert.equal(open('192.0.2.5'), 'ip 192.0.2.5 #2');
  assert.equal(open('192.0.2.1'), 'ip 192.0.2.1 #3');

  for (let i = 0; i < 50_000; i++) tracker.onFinding(oddHour(`10.${i >> 16}.${(i >> 8) & 255}.${i & 255}`, T0));
  assert.equal(tracker.numbered(), 3);
  assert.equal(tracker.size(), 1);
});

test('the default caps hold in a flood of distinct sources', () => {
  const tracker = createIncidentTracker({ maxOpen: 100 });
  for (let i = 0; i < 50_000; i++) tracker.onFinding(oddHour(`10.${i >> 16}.${(i >> 8) & 255}.${i & 255}`, T0));
  assert.equal(tracker.size(), 100);
  assert.equal(tracker.numbered(), 10_000);
});

test('no incident id is ever used twice in a run, even after its source was forgotten', () => {
  // maxOpen > maxNumbered: sources are also forgotten while their incident is open.
  for (const maxOpen of [1, 2, 5]) {
    const tracker = createIncidentTracker({ maxOpen, maxNumbered: 2, idleMs: 7 * MIN });
    const ids = new Set();
    let opened = 0;
    for (let i = 0; i < 2000; i++) {
      const time = T0 + i * MIN;
      tracker.advance(time);
      // Sources come back at uneven intervals, some often and some rarely.
      for (const { type, incident } of tracker.onFinding(oddHour(`192.0.2.${(i * i) % 11}`, time))) {
        if (type !== 'opened') continue;
        opened++;
        ids.add(incident.id);
      }
    }
    assert.ok(opened > 100, `only ${opened} incidents opened`);
    assert.equal(ids.size, opened, `maxOpen ${maxOpen}: an id was reused`);
  }
});
