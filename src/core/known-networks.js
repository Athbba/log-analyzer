// The networks each user logs in from, shared by the rules that ask whether a
// source is a user's own: new-source (a login from anywhere else) and
// distributed-brute-force (failures from there are seldom an attacker's). The
// engine adds each login after the rules have seen it.
//
// A network is a prefix (`newSource.prefixV4` and `prefixV6`), known until
// there has been no login from it for `newSource.rememberMs`.

import { BoundedMap } from './bounded.js';
import { prefixOf } from './net.js';

/** Networks remembered per user; older ones are forgotten first. */
const MAX_NETWORKS_PER_USER = 100;

export class KnownNetworks {
  /** Per user: network → last login time, least recent first. */
  /** @type {BoundedMap<string, Map<string, number>>} */
  #users;
  /** Per network: up to sharedNetworkUsers + 1 users seen there, and when. */
  /** @type {BoundedMap<string, Map<string, number>>} */
  #networks;
  #nextSweep = -Infinity;

  /**
   * @param {import('../types.js').ResolvedOptions} options
   * @param {import('./bounded.js').Health} health
   */
  constructor({ newSource, limits }, health) {
    this.options = newSource;
    this.#users = new BoundedMap('known networks: users', limits.maxKeys, health);
    this.#networks = new BoundedMap('known networks: networks', limits.maxKeys, health);
  }

  /** The network an address is in. @param {string} ip */
  networkOf(ip) {
    return prefixOf(ip, this.options.prefixV4, this.options.prefixV6);
  }

  /** The networks a user has logged in from, if any. @param {string} user */
  of(user) {
    return [...(this.#users.get(user)?.keys() ?? [])];
  }

  /**
   * Whether the user has logged in from around `ip`, as of `time`.
   * @param {string} user
   * @param {string} ip
   * @param {number} time
   */
  has(user, ip, time) {
    const last = this.#users.get(user)?.get(this.networkOf(ip));
    return last !== undefined && last >= time - this.options.rememberMs;
  }

  /**
   * How many other users have logged in from around `ip` (it stops counting
   * at `sharedNetworkUsers`).
   * @param {string} user
   * @param {string} ip
   */
  othersAt(user, ip) {
    const seen = this.#networks.get(this.networkOf(ip));
    return seen ? seen.size - Number(seen.has(user)) : 0;
  }

  /**
   * After a restart the log is read again from before the state was saved, so
   * a login may be older than the last one known.
   * @param {string} user
   * @param {string} network
   * @param {number} time
   */
  learn(user, network, time) {
    const others = this.#networks.touch(network, () => new Map());
    if (others.has(user) || others.size < this.options.sharedNetworkUsers + 1) others.set(user, Math.max(time, others.get(user) ?? time));
    const known = this.#users.touch(user, () => new Map());
    const last = Math.max(time, known.get(network) ?? time);
    known.delete(network);
    known.set(network, last);
    if (known.size > MAX_NETWORKS_PER_USER) known.delete(/** @type {string} */ (known.keys().next().value));
  }

  /** Forgets networks not used for `rememberMs`. @param {number} time */
  advance(time) {
    if (time < this.#nextSweep) return;
    this.#nextSweep = time + 60 * 60_000;
    /** @param {Map<string, number>} seen */
    const forget = (seen) => {
      for (const [key, last] of seen) if (last < time - this.options.rememberMs) seen.delete(key);
      return seen.size === 0;
    };
    this.#users.sweep(forget);
    this.#networks.sweep(forget);
  }

  /** Every [user, network, last login], least recent first. */
  logins() {
    return [...this.#users.entries()].flatMap(([user, known]) => [...known].map(([network, time]) => [user, network, time]));
  }

  size() {
    let entries = 0;
    for (const known of this.#users.values()) entries += known.size;
    for (const seen of this.#networks.values()) entries += seen.size;
    return { keys: this.#users.size + this.#networks.size, entries };
  }
}
