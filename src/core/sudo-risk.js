// Which commands run through sudo are worth a look whoever runs them: reading
// the password hashes, stopping the logging, removing or changing the logs an
// investigation needs. A short list on purpose. Restarting services, editing
// files and opening a root shell are what admins do all day (docs/adr/0027).
//
// Pure text matching on what sudo logged. Someone who hides what they do (a
// script, a wildcard, an editor's shell) is not seen.

/** @typedef {import('../types.js').SudoRisk} SudoRisk */

const SHADOW = /^\/etc\/g?shadow-?$/;
const LOOK_ONLY = new Set(['ls', 'stat']);

const LOGGERS = new Set(['rsyslog', 'rsyslogd', 'syslog', 'syslogd', 'syslog-ng', 'systemd-journald', 'auditd']);
const STOP = new Set(['stop', 'disable', 'mask', 'kill', 'pkill', 'killall', 'remove', 'purge']);
// Signals that make a logger reopen its files, as log rotation does.
const RELOAD = new Set(['-HUP', '-SIGHUP', '-1', 'HUP', 'SIGHUP']);

const LOGS = /^\/var\/log(?:\/\*?|\/(?:auth\.log|secure|syslog|messages|wtmp|btmp|lastlog|audit|journal)(?:[./-].*)?)?$/;
const DESTROY = new Set(['rm', 'shred', 'truncate', 'unlink', 'mv', 'ln', '-delete']);
// "> /var/log/…", which empties the file, but not ">> /var/log/…"; and dd's "of=/var/log/…".
const EMPTIES = /(?:[^>]>\s*| of=)["']?\/var\/log\//;

/**
 * @param {string} command  As sudo logged it.
 * @returns {SudoRisk[]}  Sorted.
 */
export function risksOf(command) {
  /** @type {Set<SudoRisk>} */
  const risks = new Set();
  // The directory comes before the command in the line, so one called
  // "x ; COMMAND=/bin/ls" would hide the real command. Judge every candidate.
  for (const part of command.split(' ; COMMAND=')) {
    const words = part.split(/[\s"'`;|&<>()=]+/).filter((w) => w !== '');
    const names = words.map((w) => w.slice(w.lastIndexOf('/') + 1));
    const has = (/** @type {Set<string>} */ set) => names.some((n) => set.has(n));

    if ((words.some((w) => SHADOW.test(w)) && !LOOK_ONLY.has(names[0])) ||
      names[0] === 'unshadow' || (names[0] === 'getent' && names[1] === 'shadow')) risks.add('credentials');

    const services = new Set(names.map((n) => n.replace(/\.(?:service|socket)$/, '')));
    if (([...services].some((s) => LOGGERS.has(s)) && has(STOP) && !has(RELOAD)) || stopsAuditing(names)) risks.add('logging');

    if (words.some((w) => LOGS.test(w)) && (has(DESTROY) || EMPTIES.test(part) || overwrites(names))) risks.add('logs');
  }
  return [...risks].sort();
}

/** auditctl -e 0 (off) or -D (no rules). @param {string[]} names */
const stopsAuditing = (names) =>
  names.includes('auditctl') && (names.includes('-D') || names.includes('-e0') || names[names.indexOf('-e') + 1] === '0');

/**
 * Writing over a file in place: cp /dev/null …, tee without -a, sed -i.
 * @param {string[]} names
 */
function overwrites(names) {
  return (names.includes('cp') && names.includes('null')) ||
    (names.includes('tee') && !names.includes('-a') && !names.includes('--append')) ||
    (names.includes('sed') && names.some((n) => n.startsWith('-i') || n.startsWith('--in-place')));
}
