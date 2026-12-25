// Account change: a new or deleted user, a user added to an admin group, or a
// changed password, UID or login shell. The account tools don't log who ran
// them, so the source IP is worked out: the sudo line that ran the tool names
// the user, and that user's SSH sessions open at the time give the IP. With no
// sudo line (a root shell), every open session is a candidate. High when a
// candidate IP had already broken in (a high-severity possible breach, or slow
// guessing that got in); otherwise medium for what gives root or opens a closed
// account, low for the rest. People changing their own password or shell are
// not reported, unless from an IP that broke in (docs/adr/0028).
//
// State: sudo lines from the last minute, the tool runs of
// the last minute (useradd -G logs the user and each group on separate lines),
// break-ins per IP, and recent changes that a breach escalated
// after the fact could still affect.

import { BoundedMap, TimeWindow } from '../bounded.js';
import { breachIn } from '../breach.js';

/** @typedef {import('../../types.js').AuthEvent} AuthEvent */
/** @typedef {import('../../types.js').SudoEvent} SudoEvent */
/** @typedef {import('../../types.js').AccountEvent} AccountEvent */
/** @typedef {import('../../types.js').Finding} Finding */
/** @typedef {import('../../types.js').AccountChangeFinding} AccountChangeFinding */
/** @typedef {import('../engine.js').RuleContext} RuleContext */
/** @typedef {import('../engine.js').Rule} Rule */
/** @typedef {import('../breach.js').Breach & { attempts: number, finding: Finding }} BreakIn */

const MINUTE = 60_000;
// adduser prompts for a password and details, so allow for a slow typist.
const SUDO_MATCH_MS = MINUTE;
// Lines of one useradd/usermod run arrive within moments of each other.
const CHANGE_GROUP_MS = MINUTE;
// Commands whose sudo line identifies who made an account change.
const ACCOUNT_TOOLS = new Set(['useradd', 'adduser', 'usermod', 'gpasswd', 'userdel', 'deluser', 'passwd', 'chsh']);
// Shells that turn a login away.
const NO_LOGIN = new Set(['nologin', 'false', 'sync', 'halt', 'shutdown']);
// Tools that people may use on their own account without root.
const OWN_TOOLS = new Set(['passwd', 'chsh']);
const RANK = { low: 0, medium: 1, high: 2 };

/**
 * One run of an account tool.
 * @typedef {object} Change
 * @property {string} host
 * @property {number} time  Its first line.
 * @property {string} user  The account created or changed.
 * @property {boolean} created
 * @property {number | null} uid
 * @property {string[]} groups
 * @property {Pick<AccountChangeFinding, 'deleted' | 'password' | 'uidFrom' | 'shell'>} facts  What else happened.
 * @property {boolean} own  People can do this to their own account, and it was theirs.
 * @property {string | null} by  The sudo user, if a sudo line matched.
 * @property {string[]} sessionIps
 * @property {AccountChangeFinding | null} finding
 */

/**
 * @param {RuleContext} ctx
 * @returns {Rule}
 */
export function createAccountChange(ctx) {
  const { adminGroups, windowMs, limits } = ctx.options;
  /** @type {TimeWindow<SudoEvent>} */
  const sudo = new TimeWindow('account-change: sudo lines', limits.maxKeys, ctx.health);
  /** @type {BoundedMap<string, Change>} */
  const changes = new BoundedMap('account-change: tool runs', limits.maxKeys, ctx.health);
  /** Break-ins per IP, oldest first, by the finding that reported each. */
  /** @type {BoundedMap<string, BreakIn[]>} */
  const breaches = new BoundedMap('account-change: breached IPs', limits.maxKeys, ctx.health);
  /** Changes a breach escalated after the fact could still affect. */
  /** @type {TimeWindow<Change>} */
  const recent = new TimeWindow('account-change: recent changes', limits.maxKeys, ctx.health);
  let nextSweep = -Infinity;

  /**
   * The most recent break-in from any of `ips` at or before `time`.
   * @param {string[]} ips
   * @param {number} time
   */
  function breachBefore(ips, time) {
    /** @type {BreakIn | undefined} */
    let latest;
    for (const ip of ips) {
      for (const b of breaches.get(ip) ?? []) {
        if (b.time <= time && (!latest || b.time > latest.time)) latest = b;
      }
    }
    return latest;
  }

  /**
   * Creates or updates the finding for a change, if it is one worth reporting.
   * @param {Change} change
   */
  function evaluate(change) {
    const privilegedGroups = change.groups.filter((g) => adminGroups.includes(g));
    const privileged = privilegedGroups.length > 0 || change.uid === 0;
    if (!change.created && !privileged && Object.keys(change.facts).length === 0) return;
    const breach = breachBefore(change.sessionIps, change.time);
    const severity = breach ? 'high' : privileged || opensAccount(change) ? 'medium' : 'low';
    if (!change.finding && ((change.own && severity === 'low') || isPartOfCreation(change, severity))) return;
    /** @type {AccountChangeFinding} */
    const fields = {
      rule: 'account-change',
      severity,
      ip: breach?.ip ?? (change.sessionIps.length === 1 ? change.sessionIps[0] : null),
      time: change.time,
      user: change.user,
      created: change.created,
      uid: change.uid,
      groups: [...change.groups],
      privilegedGroups,
      by: change.by,
      sessionIps: change.sessionIps,
      afterBreach: breach ? { time: breach.time, user: breach.user, attempts: breach.attempts } : null,
      ...change.facts,
    };
    if (change.finding) {
      Object.assign(change.finding, fields);
      ctx.update(change.finding);
    } else {
      change.finding = fields;
      ctx.emit(fields);
    }
  }

  /**
   * Whether this is the password set while creating a user, by adduser or by
   * hand, and the new user is reported as at least as severe.
   * @param {Change} change
   * @param {import('../../types.js').Severity} severity
   */
  function isPartOfCreation({ host, user, facts }, severity) {
    if (facts.password !== 'changed' || Object.keys(facts).length > 1) return false;
    for (const c of recent) {
      if (c.created && c.host === host && c.user === user && c.finding && RANK[c.finding.severity] >= RANK[severity]) return true;
    }
    return false;
  }

  /** @param {AccountEvent} event */
  function onAccount(event) {
    const key = `${event.host} ${event.program} ${event.pid ?? event.time} ${event.user}`;
    let change = changes.get(key);
    if (!change) {
      const by = whoRan(event);
      change = {
        host: event.host,
        time: event.time,
        user: event.user,
        created: false,
        uid: null,
        groups: [],
        facts: {},
        own: OWN_TOOLS.has(event.program) &&
          (by === null ? ctx.sessions.ipsAt(event.host, event.time, event.user).length > 0 : by === event.user),
        by,
        sessionIps: ctx.sessions.ipsAt(event.host, event.time, by),
        finding: null,
      };
      changes.set(key, change);
      recent.push(change);
    }
    const { facts } = change;
    switch (event.action) {
      case 'user-created':
        change.created = true;
        change.uid = event.uid ?? null;
        break;
      case 'group-added':
        if (event.group !== undefined && !change.groups.includes(event.group)) change.groups.push(event.group);
        break;
      case 'user-deleted':
        facts.deleted = true;
        break;
      case 'password-changed':
        facts.password = 'changed';
        break;
      case 'password-locked':
        facts.password = 'locked';
        break;
      case 'password-unlocked':
        facts.password = 'unlocked';
        break;
      case 'uid-changed':
        change.uid = event.uid ?? null;
        facts.uidFrom = event.uidFrom;
        break;
      case 'shell-changed':
        facts.shell = { from: event.shellFrom ?? null, to: event.shell ?? '' };
        break;
    }
    evaluate(change);
  }

  /**
   * The user whose sudo line, within the last minute, ran an account tool on
   * this event's user.
   * @param {AccountEvent} event
   */
  function whoRan(event) {
    for (const s of sudo.reversed()) {
      if (s.host === event.host && event.time - s.time <= SUDO_MATCH_MS && runsAccountToolOn(s.command, event)) {
        return s.user;
      }
    }
    return null;
  }

  return {
    name: 'account-change',

    onEvent(event) {
      switch (event.type) {
        case 'sudo':
          sudo.dropBefore(event.time - SUDO_MATCH_MS);
          sudo.push(event);
          break;
        case 'account':
          onAccount(event);
          break;
      }
    },

    onFinding(finding) {
      // Any break-in after faster guessing is also a possible breach.
      if (finding.rule !== 'possible-breach' && finding.rule !== 'slow-guessing') return;
      const breach = breachIn(finding);
      if (!breach) return;
      const list = breaches.touch(breach.ip, () => []);
      if (list.some((b) => b.finding === finding)) return;
      list.push({ ...breach, attempts: finding.attempts, finding });
      list.sort((a, b) => a.time - b.time);
      // A breach that became high after the fact escalates changes made since.
      for (const change of recent) {
        if (change.time >= breach.time && change.sessionIps.includes(breach.ip)) evaluate(change);
      }
    },

    onAdvance(time) {
      if (time < nextSweep) return;
      nextSweep = time + Math.min(windowMs, CHANGE_GROUP_MS);
      sudo.dropBefore(time - SUDO_MATCH_MS);
      changes.sweep((c) => c.time < time - CHANGE_GROUP_MS);
      recent.removeWhere((c) => c.time < time - windowMs);
      const forgotten = time - limits.memoryMs;
      breaches.sweep((list) => {
        const kept = list.filter((b) => b.time >= forgotten);
        list.splice(0, list.length, ...kept);
        return list.length === 0;
      });
    },

    size() {
      let entries = 0;
      for (const list of breaches.values()) entries += list.length;
      return {
        keys: ctx.sessions.size().keys + changes.size + breaches.size,
        entries: sudo.length + ctx.sessions.size().entries + recent.length + entries,
      };
    },
  };
}

/** The last part of a path. @param {string} path */
const nameOf = (path) => path.slice(path.lastIndexOf('/') + 1);

/**
 * Whether a change opens an account that was closed: root, which usually has
 * no password, or one whose shell turned logins away.
 * @param {Change} change
 */
function opensAccount({ user, facts: { password, shell } }) {
  if (user === 'root' && (password === 'changed' || password === 'unlocked')) return true;
  return Boolean(shell?.from) && NO_LOGIN.has(nameOf(shell?.from ?? '')) && !NO_LOGIN.has(nameOf(shell?.to ?? ''));
}

/**
 * @param {string} command
 * @param {AccountEvent} event
 */
function runsAccountToolOn(command, { program, user }) {
  const [path, ...args] = command.trim().split(/\s+/);
  const name = nameOf(path);
  // chpasswd reads the names from its input, and passwd alone is about root here.
  if (name === 'chpasswd') return program === 'chpasswd';
  if (name === 'passwd' && args.length === 0) return program === 'passwd' && user === 'root';
  return ACCOUNT_TOOLS.has(name) && args.includes(user);
}
