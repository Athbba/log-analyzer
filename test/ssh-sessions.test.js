// Which SSH sessions are open at a moment, as account-change and sudo-abuse ask.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Health } from '../src/core/bounded.js';
import { resolveOptions } from '../src/core/options.js';
import { SshSessions } from '../src/core/ssh-sessions.js';

const make = (limits = {}) => {
  const health = new Health();
  return { health, sessions: new SshSessions(resolveOptions({ limits }), health) };
};
const base = (/** @type {number} */ time, /** @type {number | null} */ pid, user = 'bob', host = 'web01') => ({ time, pid, user, host, line: 1 });
/** @returns {import('../src/types.js').AuthEvent} */
const login = (/** @type {number} */ time, /** @type {number | null} */ pid, /** @type {string} */ ip, user = 'bob', host = 'web01') =>
  ({ type: 'success', ...base(time, pid, user, host), ip, method: 'password', count: 1 });
/** @returns {import('../src/types.js').AuthEvent} */
const logout = (/** @type {number} */ time, /** @type {number | null} */ pid, user = 'bob', host = 'web01') => ({ type: 'logout', ...base(time, pid, user, host) });

test('a session is open from its login to its logout, both included', () => {
  const { sessions } = make();
  sessions.onEvent(login(10, 1, '10.0.0.1'));
  assert.deepEqual(sessions.ipsAt('web01', 9, 'bob'), []);
  assert.deepEqual(sessions.ipsAt('web01', 10, 'bob'), ['10.0.0.1']);
  sessions.onEvent(logout(20, 1));
  assert.deepEqual(sessions.ipsAt('web01', 20, 'bob'), ['10.0.0.1'], 'in the same second');
  assert.deepEqual(sessions.ipsAt('web01', 21, 'bob'), []);
  assert.deepEqual(sessions.size(), { keys: 0, entries: 1 });
  sessions.onEvent(logout(20, 9));
  assert.equal(sessions.size().entries, 1, 'kept while the second lasts');
  sessions.onEvent(logout(21, 9));
  assert.equal(sessions.size().entries, 0, 'then forgotten');
});

test('sessions are told apart by server, process and user, and listed oldest first, each address once', () => {
  const { sessions } = make();
  for (const e of [login(1, 1, '10.0.0.2'), login(2, 2, '10.0.0.1'), login(3, 3, '10.0.0.2'), login(4, 1, '10.0.0.3', 'carol'), login(5, 1, '10.0.0.4', 'bob', 'db01')]) sessions.onEvent(e);
  assert.deepEqual(sessions.ipsAt('web01', 9, 'bob'), ['10.0.0.2', '10.0.0.1']);
  assert.deepEqual(sessions.ipsAt('web01', 9, null), ['10.0.0.2', '10.0.0.1', '10.0.0.3']);
  assert.deepEqual(sessions.ipsAt('db01', 9, null), ['10.0.0.4']);
  for (const e of [logout(6, 2, 'carol'), logout(6, 2, 'bob', 'db01'), logout(6, 4)]) sessions.onEvent(e);
  assert.equal(sessions.size().keys, 5, 'none of these is a session that is open');
});

test('sessions that can never be seen to end stay open, until they are forgotten', () => {
  const { sessions } = make({ memoryMs: 1_000_000 });
  sessions.onEvent(login(1, null, '10.0.0.1'));
  sessions.onEvent(login(2, null, '10.0.0.2'));
  sessions.onEvent(login(3, 7, '10.0.0.3'));
  sessions.onEvent(login(4, 7, '10.0.0.4')); // the process ID came round again
  sessions.onEvent(logout(5, null));
  sessions.onEvent(logout(5, 7));
  assert.deepEqual(sessions.ipsAt('web01', 6, 'bob'), ['10.0.0.1', '10.0.0.2', '10.0.0.3']);
  sessions.advance(1);
  sessions.advance(1_000_002);
  assert.deepEqual(sessions.ipsAt('web01', 6, 'bob'), ['10.0.0.2', '10.0.0.3']);
  sessions.advance(3_000_000);
  assert.equal(sessions.size().keys, 0);
});

test('there is a cap on open sessions, and reaching it is counted', () => {
  const { sessions, health } = make({ maxKeys: 10 });
  for (let i = 0; i < 100; i++) sessions.onEvent(login(i, i, `10.0.0.${i}`));
  assert.equal(sessions.size().keys, 10);
  assert.equal(health.evicted['open SSH sessions'], 90);
});
