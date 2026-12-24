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
// VPN exit), not an attacker's.
//
// Password logins are medium. Key logins are low: a key can't be guessed, so a
// key login from somewhere new is more likely the user travelling. So are
// logins from one internal (private) network by a user who works from another:
// a colleague on a different floor, far more often than an attacker who is
// already inside.
//
// This rule has inherent false positives (travel, a new ISP, a new VPN exit),
// which is why it is low or medium and never high on its own.

import { UserHistory } from '../user-history.js';

/** @typedef {import('../../types.js').NewSourceFinding} NewSourceFinding */
/** @typedef {import('../engine.js').RuleContext} RuleContext */
/** @typedef {import('../engine.js').Rule} Rule */

/**
 * @param {RuleContext} ctx
 * @returns {Rule}
 */
export function createNewSource(ctx) {
  const { knownNetworks } = ctx;
  const { newSource } = ctx.options;
  const { learningMs, prefixV4, prefixV6 } = newSource;
  let start = -Infinity;

  return {
    name: 'new-source',

    onEvent(event) {
      if (start === -Infinity) start = event.time;
      if (!newSource.enabled || event.type !== 'success' || event.time < start + learningMs) return;
      const { ip, user, time, method } = event;
      const novelty = knownNetworks.noveltyOf(user, ip, time);
      if (novelty === 'none') return;
      ctx.emit({
        rule: 'new-source',
        severity: method === 'password' && novelty === 'external' ? 'medium' : 'low',
        ip,
        time,
        user,
        method,
        network: knownNetworks.networkOf(ip),
        knownNetworks: knownNetworks.of(user).length,
      });
    },

    save() {
      return { start: start === -Infinity ? null : start, prefixV4, prefixV6, logins: knownNetworks.logins() };
    },

    restore(saved) {
      if (!UserHistory.isValid(saved?.logins) || saved.prefixV4 !== prefixV4 || saved.prefixV6 !== prefixV6) return false;
      if (Number.isFinite(saved.start)) start = saved.start;
      for (const [user, network, time] of saved.logins) knownNetworks.learn(user, network, time);
      return true;
    },

    size: () => knownNetworks.size(),
  };
}
