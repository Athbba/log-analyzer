// The SSH sessions open at any moment, shared by the rules that ask where a
// sudo user came from (account-change, sudo-abuse). A session starts with its
// login and ends with sshd's "session closed", which the same process logs.
// Bounded: at most `limits.maxKeys` sessions, forgotten after `limits.memoryMs`.

import { BoundedMap } from './bounded.js';

/** @typedef {import('../types.js').AuthEvent} AuthEvent */
/** @typedef {{ host: string, ip: string, user: string, start: number, end: number, seq: number }} Session */

const SWEEP_EVERY_MS = 60_000;

/**
 * @param {string} host
 * @param {number | null} pid
 * @param {string} user
 */
const keyOf = (host, pid, user) => `${host} ${pid} ${user}`;

export class SshSessions {
  /** Open sessions by host, sshd PID and user; sessions that can't be closed get a unique key. */
  /** @type {BoundedMap<string, Session>} */
  #open;
  /** Sessions that closed at the current time still count as open at that time. */
  /** @type {Session[]} */
  #closedNow = [];
  #seq = 0;
  #clock = -Infinity;
  #nextSweep = -Infinity;

  /**
   * @param {import('../types.js').ResolvedOptions} options
   * @param {import('./bounded.js').Health} health
   */
  constructor({ limits }, health) {
    this.memoryMs = limits.memoryMs;
    this.#open = new BoundedMap('open SSH sessions', limits.maxKeys, health);
  }

  /** @param {AuthEvent} event */
  onEvent(event) {
    if (event.time > this.#clock) {
      this.#clock = event.time;
      this.#closedNow = this.#closedNow.filter((s) => s.end >= this.#clock);
    }
    if (event.type === 'success') {
      const session = { host: event.host, ip: event.ip, user: event.user, start: event.time, end: Infinity, seq: this.#seq++ };
      const key = event.pid === null ? `unclosable ${session.seq}` : keyOf(event.host, event.pid, event.user);
      // A reused PID before the old session logged out: the old one can
      // never be closed now, so it stays open (until it is forgotten).
      const previous = this.#open.get(key);
      if (previous) this.#open.set(`unclosable ${previous.seq}`, previous);
      this.#open.set(key, session);
    } else if (event.type === 'logout' && event.pid !== null) {
      const key = keyOf(event.host, event.pid, event.user);
      const session = this.#open.get(key);
      if (session) {
        session.end = event.time;
        this.#open.delete(key);
        this.#closedNow.push(session);
      }
    }
  }

  /**
   * The addresses of the sessions open on a host at a time, oldest login first.
   * @param {string} host
   * @param {number} time
   * @param {string | null} user  Only this user's, or anyone's if null.
   */
  ipsAt(host, time, user) {
    const open = [...this.#open.values(), ...this.#closedNow]
      .filter((s) => s.host === host && s.start <= time && time <= s.end && (user === null || s.user === user))
      .sort((a, b) => a.seq - b.seq);
    return [...new Set(open.map((s) => s.ip))];
  }

  /** Forgets sessions whose end was never logged. @param {number} time */
  advance(time) {
    if (time < this.#nextSweep) return;
    this.#nextSweep = time + SWEEP_EVERY_MS;
    this.#open.sweep((s) => s.start < time - this.memoryMs);
  }

  size() {
    return { keys: this.#open.size, entries: this.#closedNow.length };
  }
}
