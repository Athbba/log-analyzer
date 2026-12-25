// Sudo abuse: someone on the server trying to get root's rights, or using them
// for what attackers do next. Three signs, each its own finding:
//
// - wrong-password: `wrongPasswords` or more wrong sudo passwords. Someone who
//   got in with a key doesn't know the account's password. Medium.
// - not-allowed: sudo refused because the user may not run that. Low.
// - risky-command: a command from the short list in sudo-risk.js. Low.
//
// Users mistype and admins read logs, so the session matters more than the
// command. In one that began with a suspicious login (medium or high: a new
// network, a new key) the first sign of any kind is medium, and in one that
// broke in it is high.
//
// Signs of one kind by one user on one server, each within `windowMs` of the
// one before, are one finding, which grows and never gets milder.
//
// State: those runs, and the suspicious logins by source and user.

import { BoundedMap } from '../bounded.js';
import { breachIn } from '../breach.js';
import { sourceOf } from '../net.js';
import { SEVERITIES } from '../options.js';
import { risksOf } from '../sudo-risk.js';

/** @typedef {import('../../types.js').SudoEvent} SudoEvent */
/** @typedef {import('../../types.js').SudoRefusedEvent} SudoRefusedEvent */
/** @typedef {import('../../types.js').SudoAbuseFinding} SudoAbuseFinding */
/** @typedef {import('../../types.js').SudoRisk} SudoRisk */
/** @typedef {import('../../types.js').Finding} Finding */
/** @typedef {import('../../types.js').Severity} Severity */
/** @typedef {import('../engine.js').RuleContext} RuleContext */
/** @typedef {import('../engine.js').Rule} Rule */
/** @typedef {NonNullable<SudoAbuseFinding['suspectLogin']>} SuspectLogin */
/** @typedef {{ time: number, until: number, count: number, commands: string[], risks: SudoRisk[], finding: SudoAbuseFinding | null }} Run */

/** Different commands quoted in a finding, and how much of each. */
export const MAX_COMMANDS = 5;
export const MAX_COMMAND_LENGTH = 200;
const MAX_SESSION_IPS = 10;
const SWEEP_EVERY_MS = 60_000;

/** @param {string} text */
const cut = (text) => (text.length > MAX_COMMAND_LENGTH ? `${text.slice(0, MAX_COMMAND_LENGTH)}…` : text);

/**
 * The suspicious login a finding of another rule is about, if any.
 * @param {Finding} f
 * @returns {(SuspectLogin & { user: string }) | null}
 */
function suspectIn(f) {
  const breach = breachIn(f);
  if (breach) return { ...breach, rule: f.rule, breach: true };
  if (f.severity === 'low') return null;
  if (f.rule !== 'possible-breach' && f.rule !== 'new-source' && f.rule !== 'new-key') return null;
  return { user: f.user, ip: f.ip, time: f.time, rule: f.rule, breach: false };
}

/**
 * @param {RuleContext} ctx
 * @returns {Rule}
 */
export function createSudoAbuse(ctx) {
  const { sudoAbuse: { enabled, wrongPasswords, windowMs, ignoreUsers }, limits, ipv6Prefix } = ctx.options;
  /** @type {BoundedMap<string, Run>} */
  const runs = new BoundedMap('sudo-abuse: runs of refusals', limits.maxKeys, ctx.health);
  /** @type {BoundedMap<string, SuspectLogin>} */
  const suspects = new BoundedMap('sudo-abuse: suspicious logins', limits.maxKeys, ctx.health);
  let nextSweep = -Infinity;

  /** @param {string} ip @param {string} user */
  const loginKey = (ip, user) => `${sourceOf(ip, ipv6Prefix)} ${user}`;
  /** @param {SudoEvent | SudoRefusedEvent} event @param {SudoAbuseFinding['kind']} kind */
  const runKey = (event, kind) => `${event.host} ${event.user} ${kind}`;
  /** @param {Run} run @param {number} time */
  const continues = (run, time) => time <= run.until + windowMs && time >= run.time - windowMs;

  /**
   * The worst suspicious login among a user's open sessions, with the address
   * the session has (a break-in is remembered by source, such as an IPv6 /64).
   * @param {string[]} ips
   * @param {string} user
   */
  function suspectAmong(ips, user) {
    /** @type {SuspectLogin | null} */
    let worst = null;
    for (const ip of ips) {
      const login = suspects.get(loginKey(ip, user));
      if (login && (!worst || (login.breach && !worst.breach))) worst = { ...login, ip };
    }
    return worst;
  }

  /**
   * @param {SudoEvent | SudoRefusedEvent} event
   * @param {SudoAbuseFinding['kind']} kind
   * @param {number} count
   * @param {SudoRisk[]} [risks]
   */
  function add(event, kind, count, risks = []) {
    const { time, user, host } = event;
    const key = runKey(event, kind);
    let run = runs.get(key);
    if (!run || !continues(run, time)) run = { time, until: time, count: 0, commands: [], risks: [], finding: null };
    runs.set(key, run);
    run.time = Math.min(run.time, time);
    run.until = Math.max(run.until, time);
    run.count += count;
    const command = cut(event.command);
    if (command !== '' && !run.commands.includes(command) && run.commands.length < MAX_COMMANDS) run.commands.push(command);
    run.risks = [...new Set([...run.risks, ...risks])].sort();

    const sessionIps = ctx.sessions.ipsAt(host, time, user);
    const suspectLogin = suspectAmong(sessionIps, user);
    /** @type {Severity | null} */
    const severity = suspectLogin ? (suspectLogin.breach ? 'high' : 'medium')
      : kind !== 'wrong-password' ? 'low'
      : run.count >= wrongPasswords ? 'medium' : null;

    const grown = { time: run.time, until: run.until, count: run.count, commands: run.commands, risks: run.risks };
    /** Where it came from, as of the event that set the severity. */
    const origin = () => ({
      ip: suspectLogin?.ip ?? (sessionIps.length === 1 ? sessionIps[0] : null),
      sessionIps: sessionIps.slice(0, MAX_SESSION_IPS),
      suspectLogin,
    });
    const { finding } = run;
    if (finding) {
      Object.assign(finding, grown);
      if (severity && SEVERITIES.indexOf(severity) < SEVERITIES.indexOf(finding.severity)) Object.assign(finding, { severity }, origin());
      ctx.update(finding);
    } else if (severity) {
      run.finding = { rule: 'sudo-abuse', severity, kind, user, host, ...grown, ...origin(), ranAfter: null };
      ctx.emit(run.finding);
    }
  }

  return {
    name: 'sudo-abuse',

    onEvent(event) {
      if (!enabled || (event.type !== 'sudo' && event.type !== 'sudo-refused') || ignoreUsers.includes(event.user)) return;
      if (event.type === 'sudo-refused') {
        add(event, event.action, event.count);
        return;
      }
      const risks = risksOf(event.command);
      if (risks.length > 0) add(event, 'risky-command', 1, risks);
      const guesses = runs.get(runKey(event, 'wrong-password'));
      if (guesses?.finding && !guesses.finding.ranAfter && continues(guesses, event.time)) {
        guesses.finding.ranAfter = { time: event.time, command: cut(event.command) };
        ctx.update(guesses.finding);
      }
    },

    onFinding(finding) {
      const suspect = suspectIn(finding);
      if (!suspect) return;
      const { user, ...login } = suspect;
      const key = loginKey(login.ip, user);
      const last = suspects.get(key);
      const isWorse = !last || (login.breach === last.breach ? login.time >= last.time : login.breach);
      if (isWorse) suspects.set(key, login);
    },

    onAdvance(time) {
      if (time < nextSweep) return;
      nextSweep = time + SWEEP_EVERY_MS;
      runs.sweep((r) => r.until < time - windowMs);
      suspects.sweep((s) => s.time < time - limits.memoryMs);
    },

    size() {
      return { keys: runs.size + suspects.size, entries: [...runs.values()].reduce((n, r) => n + r.commands.length, 0) };
    },
  };
}
