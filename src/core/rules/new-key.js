// New SSH key: a user logs in with a key they have never used before. An
// attacker who got in once often adds a key of their own to the account's
// authorized_keys, which goes on working after the password is changed. The
// first login with it is where that shows in the log.
//
// People get new keys too (a new laptop, a rotation), so on its own this is
// low. It is medium when the network is also new for the user, and high when
// the account was broken into in the last `limits.memoryMs`: a login that
// followed guessing, as the other rules see it.
//
// The first `learningMs` of the log only build the baseline. A user's very
// first login has nothing to compare with, and is reported only if the key is
// already another account's: one key that opens several accounts is common for
// admins, and is also how an attacker moves from one account to the next.
//
// A login only has a key if sshd logged its fingerprint. Certificates have
// none here (see parse.js).
//
// State: the keys of each user, and the last break-in of each account.

import { BoundedMap } from '../bounded.js';
import { UserHistory } from '../user-history.js';

/** @typedef {import('../../types.js').Finding} Finding */
/** @typedef {import('../../types.js').SuccessEvent} SuccessEvent */
/** @typedef {import('../engine.js').RuleContext} RuleContext */
/** @typedef {import('../engine.js').Rule} Rule */
/** @typedef {{ user: string, ip: string, time: number }} Breach */

/** Other users of a key listed in a finding. */
export const MAX_OTHER_USERS = 10;
const SWEEP_EVERY_MS = 60 * 60_000;

/**
 * @param {RuleContext} ctx
 * @returns {Rule}
 */
export function createNewKey(ctx) {
  const { newKey, limits } = ctx.options;
  const keys = new UserHistory('keys', { rememberMs: newKey.rememberMs, maxUsers: MAX_OTHER_USERS + 1, maxKeys: limits.maxKeys }, ctx.health);
  /** @type {BoundedMap<string, Breach>} */
  const breaches = new BoundedMap('new-key: broken-into accounts', limits.maxKeys, ctx.health);
  let start = -Infinity;
  let nextSweep = -Infinity;

  /** @param {Breach} breach */
  function remember(breach) {
    const last = breaches.get(breach.user);
    if (!last || breach.time >= last.time) breaches.set(breach.user, breach);
  }

  /**
   * @param {SuccessEvent} event
   * @param {string} key
   */
  function check({ user, ip, time, method }, key) {
    if (keys.has(user, key, time)) return;
    const otherUsers = keys.others(user, key).sort().slice(0, MAX_OTHER_USERS);
    if (ctx.knownNetworks.of(user).length === 0 && otherUsers.length === 0) return;
    const newNetwork = ctx.knownNetworks.noveltyOf(user, ip, time) === 'external';
    const breach = breaches.get(user);
    const isAfterBreach = breach !== undefined && breach.time <= time && breach.time >= time - limits.memoryMs;
    ctx.emit({
      rule: 'new-key',
      severity: isAfterBreach ? 'high' : newNetwork ? 'medium' : 'low',
      ip,
      time,
      user,
      method,
      key,
      knownKeys: keys.of(user).length,
      otherUsers,
      newNetwork,
      afterBreach: isAfterBreach ? { time: breach.time, ip: breach.ip } : null,
    });
  }

  return {
    name: 'new-key',

    onEvent(event) {
      if (start === -Infinity) start = event.time;
      if (event.type !== 'success' || event.key === undefined) return;
      if (newKey.enabled && event.time >= start + newKey.learningMs) check(event, event.key);
      keys.learn(event.user, event.key, event.time);
    },

    onFinding(finding) {
      const breach = breachIn(finding);
      if (breach) remember(breach);
    },

    onAdvance(time) {
      keys.advance(time);
      if (time < nextSweep) return;
      nextSweep = time + SWEEP_EVERY_MS;
      breaches.sweep((b) => b.time < time - limits.memoryMs);
    },

    save() {
      return {
        start: start === -Infinity ? null : start,
        logins: keys.logins(),
        breaches: [...breaches.values()].map(({ user, ip, time }) => [user, ip, time]),
      };
    },

    restore(saved) {
      if (!UserHistory.isValid(saved?.logins) || !UserHistory.isValid(saved.breaches)) return false;
      if (Number.isFinite(saved.start)) start = saved.start;
      for (const [user, key, time] of saved.logins) keys.learn(user, key, time);
      for (const [user, ip, time] of saved.breaches) remember({ user, ip, time });
      return true;
    },

    size() {
      const known = keys.size();
      return { keys: known.keys + breaches.size, entries: known.entries };
    },
  };
}

/**
 * The break-in a finding of another rule reports, if it does.
 * @param {Finding} f
 * @returns {Breach | null}
 */
function breachIn(f) {
  if (f.severity !== 'high') return null;
  switch (f.rule) {
    case 'possible-breach':
      return { user: f.user, ip: f.ip, time: f.time };
    case 'brute-force':
    case 'password-spray':
      return f.loggedIn && { user: f.loggedIn.user, ip: f.ip, time: f.loggedIn.time };
    case 'distributed-brute-force':
      return f.loggedIn && { user: f.user, ip: f.loggedIn.ip, time: f.loggedIn.time };
    default:
      return null;
  }
}
