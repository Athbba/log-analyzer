// Renders analysis results as a terminal report or as JSON. Times are the
// server's wall clock (see parse.js), so they are printed without a timezone.

import { styleText } from 'node:util';
import { techniquesFor, withAttack } from './core/attack.js';
import { safeText } from './core/text.js';
import { SEVERITIES } from './detectors.js';

/** @typedef {import('./types.js').Finding} Finding */
/** @typedef {import('./types.js').Incident} Incident */
/** @typedef {import('./types.js').ResolvedOptions} Options */
/** @typedef {import('./types.js').ParseStats} ParseStats */
/** @typedef {import('./types.js').Severity} Severity */
/**
 * Problems with the run itself: lines too long to read, and detector state
 * dropped because a limit was reached (core/bounded.js).
 * @typedef {{ oversizedLines: number, maxLineLength: number, evicted: Record<string, number> }} RunHealth
 */
/** @typedef {{ source: string, stats: ParseStats, options: Options, incidents: Incident[], health?: RunHealth, files?: import('./io/log-files.js').LogPart[] }} Result */

/** Short names of the rules, as printed. */
/** @type {Record<Finding['rule'], string>} */
export const LABELS = {
  'brute-force': 'brute force',
  'possible-breach': 'possible breach',
  'unusual-hour': 'unusual hour',
  'account-change': 'account change',
  'password-spray': 'password spray',
  'distributed-brute-force': 'distributed',
  'slow-guessing': 'slow guessing',
  'new-source': 'new source',
  'new-key': 'new key',
  'sudo-abuse': 'sudo abuse',
  'log-tampering': 'log tampering',
};
/** @type {Record<import('./types.js').SudoRisk, string>} */
const RISKS = { credentials: 'password hashes', logging: 'logging stopped', logs: 'logs removed or changed' };
/** @type {Record<Severity, 'red' | 'yellow' | 'cyan'>} */
const COLORS = { high: 'red', medium: 'yellow', low: 'cyan' };
const INDENT = ' '.repeat(2 + 19 + 2 + 17);

/** A wall-clock time as "2026-09-09 03:39:12". @param {number} ms */
export const stamp = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
/** @param {number} ms */
const hhmm = (ms) => stamp(ms).slice(11, 16);
/** @param {number} n */
const pad2 = (n) => String(n).padStart(2, '0');
/** @param {number} n */
const num = (n) => n.toLocaleString('en-US');
/** @param {number} n @param {string} word */
const plural = (n, word) => `${num(n)} ${word}${n === 1 ? '' : 's'}`;

/**
 * A duration as "1h 2m 3s", leaving out zero parts.
 * @param {number} ms
 */
export function duration(ms) {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  /** @type {[number, string][]} */
  const parts = [[Math.floor(s / 3600), 'h'], [Math.floor(s / 60) % 60, 'm'], [s % 60, 's']];
  return parts
    .filter(([n]) => n > 0)
    .map(([n, unit]) => `${n}${unit}`)
    .join(' ');
}

/**
 * @param {Incident[]} incidents
 * @returns {Record<Severity, number>}
 */
function countBySeverity(incidents) {
  return /** @type {Record<Severity, number>} */ (
    Object.fromEntries(SEVERITIES.map((s) => [s, incidents.filter((i) => i.severity === s).length])));
}

/**
 * The terminal report.
 * @param {Result} result
 * @param {{ color?: boolean }} [options]
 */
export function formatText({ source, stats, options, incidents, health, files = [] }, { color = false } = {}) {
  /** @param {Parameters<typeof styleText>[0]} style @param {string} text */
  const paint = (style, text) => (color ? styleText(style, text) : text);
  const out = [
    paint('bold', `SSH auth log analysis: ${safeText(source)}`),
    `${plural(stats.lines, 'line')}` +
      (stats.first === null || stats.last === null ? '' : `, ${stamp(stats.first)} to ${stamp(stats.last)}`),
    ...files.map((f) => `  from line ${num(f.firstLine).padEnd(9)}  ${safeText(f.name)}`),
    `${plural(stats.failures, 'failed login')}, ${plural(stats.successes, 'successful login')}`,
    ...warnings(stats, health).map((line) => paint('yellow', line)),
    '',
    'Rules:',
    ...ruleSummary(options),
  ];

  for (const incident of incidents) {
    const source = safeText(incident.ip ?? incident.subject ?? 'no single source IP');
    out.push('', paint(['bold', COLORS[incident.severity]], incident.severity.toUpperCase().padEnd(8)) + paint('bold', source));
    for (const finding of incident.findings) {
      // Every line of a description mixes fixed text with log fields, so the
      // whole line is escaped.
      const [first, ...more] = describe(finding).map(safeText);
      out.push(`  ${paint('dim', stamp(finding.time))}  ${paint(COLORS[finding.severity], LABELS[finding.rule].padEnd(17))}${first}`);
      for (const line of more) out.push(INDENT + line);
      const attack = attackLine(finding);
      if (attack) out.push(INDENT + paint('dim', attack));
    }
  }

  out.push('');
  if (incidents.length === 0) {
    const partial = stats.unrecognized > 0 || (health?.oversizedLines ?? 0) > 0;
    out.push(partial
      ? paint('yellow', 'No suspicious activity found in the lines that could be read.')
      : paint('green', 'No suspicious activity found.'));
  } else {
    const counts = countBySeverity(incidents);
    const breakdown = SEVERITIES.filter((s) => counts[s] > 0).map((s) => `${counts[s]} ${s}`).join(', ');
    out.push(paint('bold', `${plural(incidents.length, 'incident')}: ${breakdown}`));
  }
  return out.join('\n') + '\n';
}

/**
 * Warnings about the run itself: unreadable or oversized lines, and detector
 * state dropped at a limit.
 * @param {ParseStats} stats
 * @param {RunHealth} [health]
 * @returns {string[]}
 */
function warnings(stats, health) {
  const lines = [];
  if (stats.unrecognized > 0) {
    lines.push(`Warning: skipped ${plural(stats.unrecognized, 'line')} not in a recognized syslog format.`);
  }
  if (health && health.oversizedLines > 0) {
    lines.push(`Warning: skipped ${plural(health.oversizedLines, 'line')} longer than ${num(health.maxLineLength)} bytes.`);
  }
  const dropped = health ? Object.entries(health.evicted) : [];
  if (dropped.length > 0) {
    const total = dropped.reduce((sum, [, n]) => sum + n, 0);
    lines.push(`Warning: detector state limits were reached (${num(total)} items dropped); some activity may be missed.`);
    for (const [what, n] of dropped) lines.push(`  ${what}: ${num(n)}`);
  }
  return lines;
}

/**
 * One line per enabled rule, with its current settings.
 * @param {Options} options
 * @returns {string[]}
 */
function ruleSummary(options) {
  const [from, to] = options.night;
  const lines = [
    `  brute force      ${options.threshold}+ failed logins from one IP within ${duration(options.windowMs)}`,
    `  possible breach  a login from an IP with failed logins in the previous ${duration(options.lookbackMs)}`,
    `  unusual hour     a login between ${pad2(from)}:00 and ${pad2((to + 23) % 24)}:59`,
    `  account change   a new, deleted or changed user, or one added to ${options.adminGroups.join('/')}; high if made from an IP that broke in`,
  ];
  const { spray, distributed, slowGuessing, newSource, newKey, sudoAbuse, tampering } = options;
  if (spray.enabled) {
    lines.push(`  password spray   ${spray.minUsers}+ real accounts from one source within ${duration(spray.windowMs)}, at most ${spray.maxAttemptsPerUser} tries each`);
  }
  if (distributed.enabled) {
    lines.push(`  distributed      one account guessed from ${distributed.minSources}+ sources (${distributed.minAttempts}+ failures) within ${duration(distributed.windowMs)}`);
  }
  if (slowGuessing.enabled) {
    lines.push(`  slow guessing    ${slowGuessing.minAttempts}+ failures by one source or at one account (from ${slowGuessing.minSources}+ sources), or ${slowGuessing.minUsers}+ real accounts tried, within ${duration(slowGuessing.windowMs)}`);
  }
  if (newSource.enabled) {
    lines.push(`  new source       a login from a network the user hasn't logged in from before (after ${duration(newSource.learningMs)} of learning)`);
  }
  if (newKey.enabled) {
    lines.push(`  new key          a login with an SSH key the user hasn't used before (after ${duration(newKey.learningMs)} of learning)`);
  }
  if (sudoAbuse.enabled) {
    lines.push(`  sudo abuse       ${sudoAbuse.minGuesses}+ wrong sudo passwords, a command sudo refused, or a risky one; worse after a suspicious login`);
  }
  if (tampering.enabled) {
    lines.push(`  log tampering    no lines for ${duration(tampering.maxGapMs)}, time going back ${duration(tampering.maxBackwardsMs)}+, NUL bytes, or truncation`);
  }
  return lines;
}

/**
 * A finding's ATT&CK techniques as one line, e.g. "ATT&CK T1110.001 Brute
 * Force: Password Guessing", or '' if it has none. Fixed text only, no log fields.
 * @param {Finding} finding
 */
export function attackLine(finding) {
  const techniques = techniquesFor(finding);
  return techniques.length > 0 ? `ATT&CK ${techniques.map((t) => `${t.id} ${t.name}`).join(', ')}` : '';
}

/** A username with its attempts, e.g. "root (12)". @param {{ user: string, attempts: number }} u */
const tally = (u) => `${u.user} (${u.attempts})`;

/**
 * The first five items, and how many more of `total` there are.
 * @param {string[]} items
 * @param {number} total
 */
const firstFive = (items, total) => `${items.slice(0, 5).join(', ')}${total > 5 ? `, +${total - 5} more` : ''}`;

/**
 * The text lines describing one finding. They contain log fields: escape them
 * for the medium they are shown in.
 * @param {Finding} f
 * @returns {string[]}
 */
export function describe(f) {
  switch (f.rule) {
    case 'brute-force': {
      const invalid = f.invalidUsers > 0 ? `, ${num(f.invalidUsers)} nonexistent` : '';
      return [
        `${plural(f.attempts, 'failed login')} over ${duration(f.until - f.time)}`,
        `${plural(f.users.length, 'username')}${invalid}: ${firstFive(f.users.map(tally), f.users.length)}`,
        f.loggedIn
          ? `then logged in as ${f.loggedIn.user} (${f.loggedIn.method}) at ${stamp(f.loggedIn.time)}`
          : 'never logged in',
      ];
    }
    case 'possible-breach': {
      const gap = duration(f.time - f.firstFailure);
      const lines = [f.attempts === 1
        ? `${f.user} logged in (${f.method}) ${gap} after 1 failed login`
        : `${f.user} logged in (${f.method}) after ${num(f.attempts)} failed logins in the previous ${gap}`];
      if (!f.sameUser) lines.push(`the failures were for other usernames: ${f.users.map((u) => u.user).join(', ')}`);
      return lines;
    }
    case 'unusual-hour':
      return [`${f.user} logged in (${f.method}) at ${hhmm(f.time)}`];
    case 'password-spray': {
      return [
        `${plural(f.userCount, 'account')} tried a few times each, ${plural(f.attempts, 'failed login')} over ${duration(f.until - f.time)}`,
        firstFive(f.users.map(tally), f.users.length),
        f.loggedIn
          ? `then logged in as ${f.loggedIn.user} (${f.loggedIn.method}) at ${stamp(f.loggedIn.time)}`
          : 'never logged in as any of them',
      ];
    }
    case 'distributed-brute-force': {
      return [
        `${f.user}: ${plural(f.attempts, 'failed login')} from ${plural(f.sourceCount, 'source')} over ${duration(f.until - f.time)}`,
        firstFive(f.sources.map((s) => `${s.ip} (${s.attempts})`), f.sourceCount),
        f.loggedIn
          ? `then ${f.user} logged in from ${f.loggedIn.ip} (${f.loggedIn.method}) at ${stamp(f.loggedIn.time)}`
          : 'no login from any of them',
      ];
    }
    case 'slow-guessing': {
      const failures = plural(f.attempts, 'failed login');
      const took = duration(f.until - f.time);
      if (f.kind === 'account') {
        return [
          `${f.user}: ${failures} from ${plural(f.sourceCount, 'source')} over ${took}`,
          firstFive(f.sources.map((s) => `${s.ip} (${s.attempts})`), f.sourceCount),
          f.loggedIn
            ? `then ${f.user} logged in from ${f.loggedIn.ip} (${f.loggedIn.method}) at ${stamp(f.loggedIn.time)}`
            : 'no login from any of them',
        ];
      }
      const invalid = f.invalidUsers > 0 ? ` and ${num(f.invalidUsers)} that ${f.invalidUsers === 1 ? 'doesn\'t' : 'don\'t'} exist` : '';
      return [
        `${failures} over ${took}, too slow for a brute force`,
        `${plural(f.users.length, 'username')}${invalid}: ${firstFive(f.users.map(tally), f.users.length)}`,
        f.loggedIn
          ? `then logged in as ${f.loggedIn.user} (${f.loggedIn.method}) at ${stamp(f.loggedIn.time)}`
          : 'never logged in',
      ];
    }
    case 'new-source':
      return [
        `${f.user} logged in (${f.method}) from ${f.network}, a network not seen for ${f.user} before`,
        `previously from ${plural(f.knownNetworks, 'other network')}`,
      ];
    case 'new-key': {
      const lines = [
        f.knownKeys > 0 ? `${f.user} logged in with an SSH key not seen for ${f.user} before` : `${f.user} logged in with an SSH key for the first time`,
        f.key,
      ];
      if (f.knownKeys > 0) lines.push(`previously ${plural(f.knownKeys, 'other key')}`);
      if (f.otherUsers.length > 0) lines.push(`the same key is used by ${f.otherUsers.slice(0, 5).join(', ')}${f.otherUsers.length > 5 ? ', and others' : ''}`);
      if (f.newNetwork) lines.push(`from ${f.ip}, a network not seen for ${f.user} before either`);
      if (f.afterBreach) lines.push(`${f.user} was broken into from ${f.afterBreach.ip} at ${stamp(f.afterBreach.time)}`);
      return lines;
    }
    case 'sudo-abuse': {
      const lines = [
        f.kind === 'wrong-password' ? `${f.user} gave sudo ${plural(f.count, 'wrong password')}${f.until > f.time ? ` over ${duration(f.until - f.time)}` : ''}`
        : f.kind === 'not-allowed' ? `sudo refused ${f.user} ${f.count === 1 ? 'once' : `${num(f.count)} times`}: not allowed`
        : `${f.user} ran ${plural(f.count, 'risky command')} through sudo: ${f.risks.map((r) => RISKS[r]).join(', ')}`,
        ...f.commands.map((c) => `${f.kind === 'risky-command' ? 'ran' : 'for'}: ${c}`),
        f.sessionIps.length > 0 ? `in a session from ${f.sessionIps.join(' or ')}` : `${f.user} had no SSH session open`,
      ];
      if (f.suspectLogin?.breach) lines.push(`${f.user} was broken into from ${f.suspectLogin.ip} at ${stamp(f.suspectLogin.time)}`);
      else if (f.suspectLogin) lines.push(`the session began with a suspicious login (${LABELS[f.suspectLogin.rule]}) at ${stamp(f.suspectLogin.time)}`);
      if (f.ranAfter) lines.push(`then ran through sudo at ${stamp(f.ranAfter.time)}: ${f.ranAfter.command}`);
      return lines;
    }
    case 'log-tampering':
      return [f.detail, f.kind === 'gap' ? `from ${stamp(f.time)} to ${stamp(f.until)}` : `noticed at line ${num(f.line)}`];
    case 'account-change': {
      const what = [];
      if (f.created) what.push(`new user ${f.user}${f.uid === 0 ? ' with UID 0 (same as root)' : ''}${f.groups.length ? `, member of ${f.groups.join(', ')}` : ''}`);
      else if (f.groups.length > 0) what.push(`${f.user} added to ${f.groups.join(', ')}`);
      if (f.deleted) what.push(`user ${f.user} deleted`);
      if (f.uidFrom !== undefined) what.push(`UID of ${f.user} changed from ${f.uidFrom} to ${f.uid}${f.uid === 0 ? ' (same as root)' : ''}`);
      if (f.shell) what.push(`login shell of ${f.user} changed${f.shell.from === null ? '' : ` from ${f.shell.from || 'the default'}`} to ${f.shell.to || 'the default'}`);
      if (f.password) what.push(`password of ${f.user} ${f.password}`);
      const lines = [what.join('; ')];
      const ips = f.sessionIps.join(' or ');
      lines.push(f.by
        ? `by ${f.by} via sudo, ${ips ? `in a session from ${ips}` : `but ${f.by} had no SSH session open`}`
        : `no sudo record; ${ips ? `SSH sessions were open from ${ips}` : 'no SSH session was open'}`);
      if (f.afterBreach) {
        lines.push(`${f.ip} broke in as ${f.afterBreach.user} at ${stamp(f.afterBreach.time)} ` +
          `after ${plural(f.afterBreach.attempts, 'failed login')}`);
      }
      return lines;
    }
  }
}

/**
 * A JSON.stringify replacer that prints the numbers under `keys` as
 * wall-clock ISO strings without a zone, e.g. "2026-09-09T03:39:12".
 * @param {string[]} keys
 * @returns {(key: string, value: unknown) => unknown}
 */
export function wallClockReplacer(keys) {
  const timeKeys = new Set(keys);
  return (key, value) => (timeKeys.has(key) && typeof value === 'number' ? new Date(value).toISOString().slice(0, 19) : value);
}

/**
 * The JSON report. Times are printed as wall-clock ISO strings without a zone.
 * @param {Result} result
 */
export function formatJson({ source, stats, options, incidents, health, files }) {
  const report = {
    source,
    ...(files && { files }),
    stats,
    rules: {
      bruteForce: { threshold: options.threshold, windowSeconds: options.windowMs / 1000 },
      possibleBreach: { lookbackSeconds: options.lookbackMs / 1000 },
      unusualHour: { fromHour: options.night[0], toHour: options.night[1] },
      accountChange: { adminGroups: options.adminGroups },
    },
    summary: countBySeverity(incidents),
    ...(health && { health }),
    incidents: incidents.map((i) => ({ ...i, findings: i.findings.map(withAttack) })),
  };
  return JSON.stringify(report, wallClockReplacer(['time', 'until', 'firstFailure', 'first', 'last']), 2) + '\n';
}
