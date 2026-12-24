// First login from a new source: a user logs in from a network they have
// never logged in from before. Stolen credentials are usually used from the
// attacker's own infrastructure, so this catches logins that look normal in
// every other way (no failures, daytime, the right password or key).
//
// "Network" is the /24 (IPv4) or /64 (IPv6) around the address, so a home
// connection that changes address within its ISP block isn't new each time.
// The first `learningMs` of the log only build the baseline. A user's very
// first login is never reported (there's no baseline to compare with; new
// accounts are the account-change rule's job). Logins from trusted networks
// are never reported, and nor are networks that `sharedNetworkUsers` other
// users already log in from: that is the organisation's own (an office NAT, a
// VPN exit), not an attacker's. Password logins are medium, key logins low: a key
// can't be guessed, so a key login from somewhere new is more likely the
// user travelling.
//
// This rule has inherent false positives (travel, a new ISP, a new VPN exit),
// which is why it is low or medium and never high on its own.

import { BoundedMap } from '../bounded.js';
import { networkMatcher, parseCidr, prefixOf } from '../net.js';

/** @typedef {import('../../types.js').NewSourceFinding} NewSourceFinding */
/** @typedef {import('../engine.js').RuleContext} RuleContext */
/** @typedef {import('../engine.js').Rule} Rule */

/** Networks remembered per user; older ones are forgotten first. */
const MAX_NETWORKS_PER_USER = 100;

/**
 * @param {RuleContext} ctx
 * @returns {Rule}
 */
export function createNewSource(ctx) {
  const { newSource, trustedNetworks, limits } = ctx.options;
  const { learningMs, prefixV4, prefixV6, rememberMs, sharedNetworkUsers } = newSource;
  const trusted = networkMatcher(trustedNetworks.flatMap((c) => parseCidr(c) ?? []));
  /** Per user: network → last login time, least recent first. */
  /** @type {BoundedMap<string, Map<string, number>>} */
  const users = new BoundedMap('new-source: users', limits.maxKeys, ctx.health);
  /** Per network: up to sharedNetworkUsers users seen there, and when. */
  /** @type {BoundedMap<string, Map<string, number>>} */
  const networks = new BoundedMap('new-source: networks', limits.maxKeys, ctx.health);
  let start = -Infinity;
  let nextSweep = -Infinity;

  /**
   * After a restart the log is read again from before the state was saved, so
   * a login may be older than the last one known.
   * @param {string} user
   * @param {string} network
   * @param {number} time
   */
  function learn(user, network, time) {
    const others = networks.touch(network, () => new Map());
    if (others.has(user) || others.size < sharedNetworkUsers + 1) others.set(user, Math.max(time, others.get(user) ?? time));
    const known = users.touch(user, () => new Map());
    const last = Math.max(time, known.get(network) ?? time);
    known.delete(network);
    known.set(network, last);
    if (known.size > MAX_NETWORKS_PER_USER) known.delete(/** @type {string} */ (known.keys().next().value));
  }

  return {
    name: 'new-source',

    onEvent(event) {
      if (start === -Infinity) start = event.time;
      if (!newSource.enabled || event.type !== 'success') return;
      const network = prefixOf(event.ip, prefixV4, prefixV6);
      const isFirstLogin = !users.has(event.user);
      const others = networks.get(network) ?? new Map();
      const shared = sharedNetworkUsers > 0 && [...others.keys()].filter((u) => u !== event.user).length >= sharedNetworkUsers;
      const known = users.touch(event.user, () => new Map());
      const seenBefore = known.has(network);
      learn(event.user, network, event.time);

      // Trusted networks build the baseline but are never reported.
      if (seenBefore || isFirstLogin || shared || trusted(event.ip) || event.time < start + learningMs) return;
      ctx.emit({
        rule: 'new-source',
        severity: event.method === 'password' ? 'medium' : 'low',
        ip: event.ip,
        time: event.time,
        user: event.user,
        method: event.method,
        network,
        knownNetworks: known.size - 1,
      });
    },

    onAdvance(time) {
      if (time < nextSweep) return;
      nextSweep = time + 60 * 60_000;
      /** @param {Map<string, number>} seen */
      const forget = (seen) => {
        for (const [key, last] of seen) if (last < time - rememberMs) seen.delete(key);
        return seen.size === 0;
      };
      users.sweep(forget);
      networks.sweep(forget);
    },

    save() {
      const logins = [...users.entries()].flatMap(([user, known]) => [...known].map(([network, time]) => [user, network, time]));
      return { start: start === -Infinity ? null : start, prefixV4, prefixV6, logins };
    },

    restore(saved) {
      const isValid = Array.isArray(saved?.logins) && saved.logins.every((/** @type {any} */ l) =>
        Array.isArray(l) && typeof l[0] === 'string' && typeof l[1] === 'string' && Number.isFinite(l[2]));
      if (!isValid || saved.prefixV4 !== prefixV4 || saved.prefixV6 !== prefixV6) return false;
      if (Number.isFinite(saved.start)) start = saved.start;
      for (const [user, network, time] of saved.logins) learn(user, network, time);
      return true;
    },

    size() {
      let entries = 0;
      for (const known of users.values()) entries += known.size;
      for (const seen of networks.values()) entries += seen.size;
      return { keys: users.size + networks.size, entries };
    },
  };
}
