// What each user has logged in with or from before: networks
// (known-networks.js) or SSH keys (rules/new-key.js). A thing is known until it
// has not been used for `rememberMs`. Bounded: users, things, things per user
// and users per thing are all capped, the least recent going first.

import { BoundedMap } from './bounded.js';

/** Things remembered per user; older ones are forgotten first. */
const MAX_PER_USER = 100;
const SWEEP_EVERY_MS = 60 * 60_000;

export class UserHistory {
  /** Per user: thing → last login time, least recent first. */
  /** @type {BoundedMap<string, Map<string, number>>} */
  #users;
  /** Per thing: up to `maxUsers` users seen with it, and when. */
  /** @type {BoundedMap<string, Map<string, number>>} */
  #things;
  #nextSweep = -Infinity;

  /**
   * @param {string} what  The things, in the plural, for the health counters.
   * @param {{ rememberMs: number, maxUsers: number, maxKeys: number }} options
   *   `maxUsers` is how many users of one thing are remembered.
   * @param {import('./bounded.js').Health} health
   */
  constructor(what, { rememberMs, maxUsers, maxKeys }, health) {
    this.rememberMs = rememberMs;
    this.maxUsers = maxUsers;
    this.#users = new BoundedMap(`known ${what}: users`, maxKeys, health);
    this.#things = new BoundedMap(`known ${what}: ${what}`, maxKeys, health);
  }

  /** The things a user has logged in with, if any. @param {string} user */
  of(user) {
    return [...(this.#users.get(user)?.keys() ?? [])];
  }

  /**
   * Whether the user has logged in with it, as of `time`.
   * @param {string} user
   * @param {string} thing
   * @param {number} time
   */
  has(user, thing, time) {
    const last = this.#users.get(user)?.get(thing);
    return last !== undefined && last >= time - this.rememberMs;
  }

  /**
   * The other users who have logged in with it, of the `maxUsers` remembered.
   * @param {string} user
   * @param {string} thing
   */
  others(user, thing) {
    return [...(this.#things.get(thing)?.keys() ?? [])].filter((u) => u !== user);
  }

  /**
   * After a restart the log is read again from before the state was saved, so
   * a login may be older than the last one known.
   * @param {string} user
   * @param {string} thing
   * @param {number} time
   */
  learn(user, thing, time) {
    const users = this.#things.touch(thing, () => new Map());
    if (users.has(user) || users.size < this.maxUsers) users.set(user, Math.max(time, users.get(user) ?? time));
    const known = this.#users.touch(user, () => new Map());
    const last = Math.max(time, known.get(thing) ?? time);
    known.delete(thing);
    known.set(thing, last);
    if (known.size > MAX_PER_USER) known.delete(/** @type {string} */ (known.keys().next().value));
  }

  /** Forgets what has not been used for `rememberMs`. @param {number} time */
  advance(time) {
    if (time < this.#nextSweep) return;
    this.#nextSweep = time + SWEEP_EVERY_MS;
    /** @param {Map<string, number>} seen */
    const forget = (seen) => {
      for (const [key, last] of seen) if (last < time - this.rememberMs) seen.delete(key);
      return seen.size === 0;
    };
    this.#users.sweep(forget);
    this.#things.sweep(forget);
  }

  /** Every [user, thing, last login], least recent first. @returns {[string, string, number][]} */
  logins() {
    return [...this.#users.entries()].flatMap(([user, known]) => [...known].map(([thing, time]) => /** @type {[string, string, number]} */ ([user, thing, time])));
  }

  /**
   * Whether saved logins, read back from a file, have the form of `logins()`.
   * @param {unknown} saved
   * @returns {saved is [string, string, number][]}
   */
  static isValid(saved) {
    return Array.isArray(saved) && saved.every((l) =>
      Array.isArray(l) && typeof l[0] === 'string' && typeof l[1] === 'string' && Number.isFinite(l[2]));
  }

  size() {
    let entries = 0;
    for (const known of this.#users.values()) entries += known.size;
    for (const users of this.#things.values()) entries += users.size;
    return { keys: this.#users.size + this.#things.size, entries };
  }
}
