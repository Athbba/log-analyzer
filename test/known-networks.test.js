// The shared record of where each user logs in from: what it knows, when it
// forgets, and that it stays bounded.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Health, TimeWindow } from '../src/core/bounded.js';
import { createEngine } from '../src/core/engine.js';
import { KnownNetworks } from '../src/core/known-networks.js';
import { resolveOptions } from '../src/core/options.js';

const DAY = 86_400_000;

/** @param {import('../src/types.js').AnalyzerOptions} [options] */
function known(options) {
  const health = new Health();
  const networks = new KnownNetworks(resolveOptions(options), health);
  return { networks, health, login: (/** @type {string} */ user, /** @type {string} */ ip, /** @type {number} */ time) => networks.learn(user, networks.networkOf(ip), time) };
}

test('a network is known per user, by prefix, for 90 days after the last login from it', () => {
  const { networks, login } = known();
  login('alice', '10.0.1.5', 0);
  assert.equal(networks.has('alice', '10.0.1.200', DAY), true);
  assert.equal(networks.has('alice', '10.0.2.5', DAY), false);
  assert.equal(networks.has('bob', '10.0.1.5', DAY), false);
  assert.equal(networks.has('alice', '10.0.1.5', 90 * DAY), true);
  assert.equal(networks.has('alice', '10.0.1.5', 90 * DAY + 1), false);
});

test('others at a network do not include the user', () => {
  const { networks, login } = known();
  login('alice', '10.0.1.5', 0);
  login('bob', '10.0.1.6', 0);
  assert.deepEqual(['alice', 'bob', 'carol'].map((u) => networks.othersAt(u, '10.0.1.9')), [1, 1, 2]);
});

test('a login is new from a network that is not the user\'s, shared, or trusted', () => {
  const { networks, login } = known({ trustedNetworks: ['192.0.2.0/24'] });
  login('alice', '10.0.1.5', 0);
  for (const user of ['bob', 'carol']) login(user, '203.0.113.5', 0);
  const from = (/** @type {string} */ ip, user = 'alice', time = DAY) => networks.noveltyOf(user, ip, time);
  assert.equal(from('10.0.1.200'), 'none', 'her own');
  assert.equal(from('10.0.1.200', 'alice', 91 * DAY), 'internal', 'no longer');
  assert.equal(from('10.0.2.5'), 'internal');
  assert.equal(from('198.51.100.5'), 'external');
  assert.equal(from('10.0.1.5', 'bob'), 'external', 'from outside to inside');
  assert.equal(from('192.0.2.5'), 'none', 'trusted');
  assert.equal(from('203.0.113.9'), 'none', 'two others use it');
  assert.equal(from('198.51.100.5', 'dave'), 'none', 'a first login has nothing to compare with');
});

test('unused networks and users are forgotten as the log goes on', () => {
  const { networks, login } = known();
  login('alice', '10.0.1.5', 0);
  login('alice', '10.0.2.5', 50 * DAY);
  login('bob', '10.0.3.5', 0);
  networks.advance(100 * DAY);
  assert.deepEqual(networks.logins(), [['alice', '10.0.2.0/24', 50 * DAY]]);
  assert.deepEqual(networks.size(), { keys: 2, entries: 2 });

  const engine = createEngine();
  /** @param {number} time @param {string} user */
  const event = (time, user) => /** @type {any} */ ({ type: 'success', time, host: 'h', pid: 1, line: 1, ip: '10.0.1.5', user, method: 'publickey', count: 1 });
  engine.push(event(0, 'alice'));
  for (let i = 0; i < 4; i++) engine.push(event(100 * DAY + i, 'bob'));
  assert.deepEqual(engine.size()['new-source'], { keys: 2, entries: 2 }, 'the engine moves it along');
});

test('users, networks, and networks per user are capped', () => {
  const { networks, login, health } = known({ limits: { maxKeys: 500 } });
  for (let i = 0; i < 3000; i++) login(`user${i}`, `10.${i >> 8}.${i & 255}.1`, i);
  assert.deepEqual(networks.size(), { keys: 1000, entries: 1000 });
  assert.equal(health.total, 5000, 'and dropping them is counted');
  for (let i = 0; i < 300; i++) login('traveller', `172.16.${i & 255}.1`, 4000 + i);
  assert.equal(networks.of('traveller').length, 100);
  assert.equal(networks.has('traveller', `172.16.${299 & 255}.1`, 5000), true, 'the oldest go first');
});

test('a time window can drop items from the middle', () => {
  const window = new TimeWindow('test', 10, new Health());
  for (let time = 0; time < 6; time++) window.push({ time });
  window.dropBefore(2);
  window.removeWhere((item) => item.time === 3);
  assert.deepEqual([...window].map((i) => i.time), [2, 4, 5]);
  assert.equal(window.length, 3);
  window.dropBefore(5);
  assert.deepEqual([...window], [{ time: 5 }]);
});
