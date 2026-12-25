// The networks each user logs in from, shared by the rules that ask whether a
// source is a user's own: new-source (a login from anywhere else), new-key (a
// new key matters more from there) and distributed-brute-force (failures from
// there are seldom an attacker's) and slow-guessing (which leaves them out). The engine adds each login after the rules
// have seen it.
//
// A network is a prefix (`newSource.prefixV4` and `prefixV6`), known until
// there has been no login from it for `newSource.rememberMs`.

import { isPrivate, networkMatcher, parseCidr, prefixOf } from './net.js';
import { UserHistory } from './user-history.js';

export class KnownNetworks {
  #history;
  #isTrusted;

  /**
   * @param {import('../types.js').ResolvedOptions} options
   * @param {import('./bounded.js').Health} health
   */
  constructor({ newSource, trustedNetworks, limits }, health) {
    this.options = newSource;
    // One more than counts as shared, since the user asked about may be among them.
    this.#history = new UserHistory('networks', {
      rememberMs: newSource.rememberMs, maxUsers: newSource.sharedNetworkUsers + 1, maxKeys: limits.maxKeys,
    }, health);
    this.#isTrusted = networkMatcher(trustedNetworks.flatMap((c) => parseCidr(c) ?? []));
  }

  /** The network an address is in. @param {string} ip */
  networkOf(ip) {
    return prefixOf(ip, this.options.prefixV4, this.options.prefixV6);
  }

  /** The networks a user has logged in from, if any. @param {string} user */
  of(user) {
    return this.#history.of(user);
  }

  /**
   * Whether the user has logged in from around `ip`, as of `time`.
   * @param {string} user
   * @param {string} ip
   * @param {number} time
   */
  has(user, ip, time) {
    return this.#history.has(user, this.networkOf(ip), time);
  }

  /**
   * How many other users have logged in from around `ip` (it stops counting
   * at `sharedNetworkUsers`).
   * @param {string} user
   * @param {string} ip
   */
  othersAt(user, ip) {
    return this.#history.others(user, this.networkOf(ip)).length;
  }

  /**
   * Whether enough other users log in from around `ip` for it to be the
   * organisation's own network.
   * @param {string} user
   * @param {string} ip
   */
  isShared(user, ip) {
    const { sharedNetworkUsers } = this.options;
    return sharedNetworkUsers > 0 && this.othersAt(user, ip) >= sharedNetworkUsers;
  }

  /**
   * How a login from `ip` compares with where the user logged in from before:
   * - `none`: nothing new. A known network, one that `sharedNetworkUsers` others
   *   use, a trusted one, or a first login, with nothing to compare with.
   * - `internal`: new, but from one private network to another.
   * - `external`: new.
   * @param {string} user
   * @param {string} ip
   * @param {number} time
   * @returns {'none' | 'internal' | 'external'}
   */
  noveltyOf(user, ip, time) {
    const known = this.of(user);
    if (known.length === 0 || this.has(user, ip, time) || this.isShared(user, ip) || this.#isTrusted(ip)) return 'none';
    return isPrivate(ip) && known.some((network) => isPrivate(network.split('/')[0])) ? 'internal' : 'external';
  }

  /**
   * @param {string} user
   * @param {string} network
   * @param {number} time
   */
  learn(user, network, time) {
    this.#history.learn(user, network, time);
  }

  /** Forgets networks not used for `rememberMs`. @param {number} time */
  advance(time) {
    this.#history.advance(time);
  }

  /** Every [user, network, last login], least recent first. */
  logins() {
    return this.#history.logins();
  }

  size() {
    return this.#history.size();
  }
}
