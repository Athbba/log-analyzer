// Turns auth.log lines into the events the detectors need: failed and
// successful SSH logins, SSH logouts, commands sudo ran or refused, and account
// changes (new users, users added to groups). Every other line is skipped on purpose. In
// particular the PAM "authentication failure" and "Invalid user" lines describe
// the same attempts as the "Failed …" lines, so counting them would double up.
//
// A connection that ends before login without a "Failed …" line is a failed
// login too: at sshd's default LogLevel that is all a key-only server writes
// about an attempt on a real account (docs/adr/0019). Telling the two apart
// takes a little memory, the only state here besides the clock and counters.
//
// Times are the server's wall clock, stored as UTC milliseconds so that nothing
// is shifted by the timezone of the machine running the analyzer: 03:00 in the
// log is 03:00 here, which is what the unusual-hours rule needs.
//
// Pure: no I/O and no clock. `now` is passed in for the year guess.

import { BoundedMap, Health } from './bounded.js';
import { createSyslogClock } from './time.js';

const NUL = String.fromCharCode(0);

/** @typedef {import('../types.js').AuthEvent} AuthEvent */
/** @typedef {import('../types.js').EventBase} EventBase */
/** @typedef {import('../types.js').ParseStats} ParseStats */
/** @typedef {import('../types.js').LineInfo} LineInfo */

/** @type {Record<string, number>} */
const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

// "Sep  7 03:39:12 web01 …": classic syslog, which has no year.
const SYSLOG_RE = /^([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) (.*)$/;
// "2026-09-07T03:39:12.123456+00:00 web01 …": RFC 3339, used by newer Debian/Ubuntu.
const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})? (\S+) (.*)$/;
// "sshd[5452]: message" or "sudo: message".
const PROGRAM_RE = /^([^\s[:]+)(?:\[(\d+)\])?: (.*)$/;

// OpenSSH 9.8+ logs from sshd-session, and 10.0+ also from sshd-auth.
const SSHD_PROGRAMS = new Set(['sshd', 'sshd-session', 'sshd-auth']);
// rsyslog collapses identical consecutive lines; N counts the repeats after the first.
const REPEATED_RE = /^message repeated (\d+) times: \[ (.*)\]$/;
// The username is attacker-controlled and may itself contain "from 10.0.0.1 port 22",
// so it is matched greedily: the address is always the last "from … port …".
const FAILED_RE = /^Failed (\S+) for (invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?(?::.*?)?(?: \[preauth\])?$/;
const ACCEPTED_RE = /^Accepted (\S+) for (.*) from (\S+) port (\d+)(?: ssh2)?(?::(.*))?$/;
// What follows a publickey login: " ED25519 SHA256:…", or an MD5 fingerprint from
// before OpenSSH 6.8 or with FingerprintHash md5. Certificates ("ED25519-CERT
// SHA256:… ID …") don't match: they are often issued anew for every login.
const KEY_RE = /^ ([A-Z0-9-]{1,32} (?:SHA256:[A-Za-z0-9+/]{43}|(?:MD5:)?[0-9a-f]{2}(?::[0-9a-f]{2}){15}))(?:, .*)?$/;
// The end of a connection that named a user but never logged in. ("Disconnected
// from user alice …", without "authenticating", is the end of a session.) The
// address is again the last one. "Disconnecting …: <reason>" lines are left out:
// the reason can quote a username after the address, which would let it spoof one.
const PREAUTH_END_RE = /^(?:Connection (?:closed|reset) by|Disconnected from) (authenticating|invalid) user (.*) (\S+) port (\d+)(?: \[preauth\])?$/;
// Comes before "Disconnecting …: Too many authentication failures".
const MAX_TRIES_RE = /^(?:error: )?maximum authentication attempts exceeded for (invalid user )?(.*) from (\S+) port (\d+) ssh2(?: \[preauth\])?$/;
// Logged by the same sshd process as the "Accepted" line, however the session ends.
const SESSION_CLOSED_RE = /^pam_unix\(sshd:session\): session closed for user (\S+)$/;

// A command sudo ran. Refusals put the reason before the first key.
const SUDO_RE = /^ *(\S+) : (?:TTY|PWD)=.*? ; COMMAND=(.*)$/;
const SUDO_REFUSED_RE = /^ *(\S+) : (?:([1-9]\d{0,5}) incorrect password attempts?|user NOT in sudoers|user NOT authorized on host|command not allowed) ; ((?:HOST|TTY|PWD)=.*)$/;
const SUDO_COMMAND = ' ; COMMAND=';

// shadow-utils account tools. adduser and addgroup are wrappers around these.
const ACCOUNT_PROGRAMS = new Set(['useradd', 'usermod', 'gpasswd', 'userdel', 'passwd', 'chpasswd', 'chsh']);
const NEW_USER_RE = /^new user: name=([^,]+), UID=(\d+),/;
// From useradd -G and usermod -aG. The "shadow group" twin line is skipped.
const ADDED_TO_GROUP_RE = /^add '([^']+)' to group '([^']+)'$/;
// From gpasswd -a, which `adduser <user> <group>` uses.
const GPASSWD_ADDED_RE = /^user (\S+) added by \S+ to group (\S+)$/;
// The wording is the same in shadow 4.5 to 4.20. PAM logs a password set with
// passwd or chpasswd; passwd itself logs its other options (-l, -u, -d, …),
// without saying which.
const DELETED_RE = /^delete user '([^']+)'$/;
const PAM_PASSWORD_RE = /^pam_unix\(\w+:chauthtok\): password changed for (\S+)$/;
const PASSWD_RE = /^password for '([^']+)' changed by '[^']*'$/;
const USERMOD_PASSWORD_RE = /^(change|lock|unlock) user '([^']+)' password$/;
const UID_RE = /^change user '([^']+)' UID from '(\d+)' to '(\d+)'$/;
const SHELL_RE = /^change user '([^']+)' shell from '([^']*)' to '(.*)'$/;
const CHSH_RE = /^changed user '([^']+)' shell to '(.*)'$/;

/** Connections remembered as already counted, until their last line. */
export const MAX_CONNECTIONS = 50_000;
// Well over sshd's LoginGraceTime (2 minutes), after which the connection is gone.
const CONNECTION_MEMORY_MS = 10 * 60_000;
const CLEANUP_EVERY = 256;

/**
 * A line-at-a-time parser with running counters.
 * @param {{ year?: number, now: number }} options
 *   `year` is the year of the first syslog line, if known; otherwise it is
 *   guessed so the log doesn't start in the future relative to `now` (ms).
 */
export function createParser({ year, now }) {
  const syslogTime = createSyslogClock({ year, now });
  /** @type {ParseStats} */
  const stats = { lines: 0, unrecognized: 0, failures: 0, successes: 0, first: null, last: null };
  /** Time of the last line with a timestamp, for NUL-damaged lines without one. */
  /** @type {number | null} */
  let lastTime = null;
  const health = new Health();
  /** Connections with a failure already counted, and when. */
  /** @type {BoundedMap<string, number>} */
  const counted = new BoundedMap('parser: open connections', MAX_CONNECTIONS, health);
  let sinceCleanup = 0;

  /**
   * Parses one line. `info` is set for every line with a timestamp, and for
   * damaged lines containing NUL bytes, which are removed first so that a real
   * line written right after a zero-filled hole is still read.
   * @param {string} raw  One line, without its newline.
   * @param {number} lineNo  Its 1-based position in the input.
   * @returns {{ event: AuthEvent | null, info: LineInfo | null }}
   */
  function read(raw, lineNo) {
    const hasNul = raw.includes(NUL);
    const line = hasNul ? raw.replaceAll(NUL, '') : raw;
    /** @returns {{ event: null, info: LineInfo | null }} */
    const damagedOnly = () => ({
      event: null,
      info: hasNul && lastTime !== null ? { time: lastTime, line: lineNo, offsetMinutes: null, hasNul } : null,
    });
    if (line === '') return damagedOnly();
    stats.lines++;

    /** @type {RegExpExecArray | null} */
    let m;
    /** @type {number} */
    let time;
    /** @type {number | null} */
    let offsetMinutes = null;
    /** @type {string} */
    let host;
    /** @type {string} */
    let rest;
    if ((m = SYSLOG_RE.exec(line)) && m[1] in MONTHS) {
      time = syslogTime(MONTHS[m[1]], +m[2], +m[3], +m[4], +m[5]);
      [host, rest] = [m[6], m[7]];
    } else if ((m = ISO_RE.exec(line))) {
      time = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
      offsetMinutes = isoOffset(m[7]);
      [host, rest] = [m[8], m[9]];
    } else {
      stats.unrecognized++;
      return damagedOnly();
    }
    lastTime = time;
    if (stats.first === null || time < stats.first) stats.first = time;
    if (stats.last === null || time > stats.last) stats.last = time;
    /** @type {LineInfo} */
    const info = { time, line: lineNo, offsetMinutes, hasNul };

    const program = PROGRAM_RE.exec(rest);
    if (!program) return { event: null, info };
    const [, name, pid, msg] = program;
    /** @type {EventBase} */
    const base = { time, host, pid: pid === undefined ? null : Number(pid), line: lineNo };
    const event = SSHD_PROGRAMS.has(name) ? sshdEvent(msg, base)
      : name === 'sudo' ? sudoEvent(msg, base)
      : ACCOUNT_PROGRAMS.has(name) ? accountEvent(msg, { ...base, program: name })
      : null;
    if (event?.type === 'failure') stats.failures += event.count;
    if (event?.type === 'success') stats.successes++;
    return { event, info };
  }

  /**
   * @param {string} msg
   * @param {EventBase} base
   * @returns {AuthEvent | null}
   */
  function sshdEvent(msg, base) {
    let count = 1;
    const repeated = REPEATED_RE.exec(msg);
    if (repeated) [count, msg] = [Number(repeated[1]), repeated[2]];

    /** @param {string} ip @param {string} port */
    const connection = (ip, port) => `${base.host} ${ip} ${port}`;
    let m;
    if ((m = FAILED_RE.exec(msg))) {
      remember(connection(m[4], m[5]), base.time);
      return { type: 'failure', ...base, ip: m[4], user: m[3], invalidUser: Boolean(m[2]), method: m[1], count };
    }
    if (repeated) return null;
    if ((m = ACCEPTED_RE.exec(msg))) {
      counted.delete(connection(m[3], m[4]));
      const key = m[1] === 'publickey' && m[5] !== undefined ? KEY_RE.exec(m[5])?.[1] : undefined;
      return { type: 'success', ...base, ip: m[3], user: m[2], method: m[1], count: 1, ...(key !== undefined && { key }) };
    }
    if ((m = SESSION_CLOSED_RE.exec(msg))) return { type: 'logout', ...base, user: m[1] };

    // The end of a connection is a failure only if none was logged on it.
    const isLast = (m = PREAUTH_END_RE.exec(msg)) !== null;
    if (!m && !(m = MAX_TRIES_RE.exec(msg))) return null;
    const key = connection(m[3], m[4]);
    const isCounted = counted.has(key);
    if (isLast) counted.delete(key);
    else remember(key, base.time);
    if (isCounted) return null;
    return { type: 'failure', ...base, ip: m[3], user: m[2], invalidUser: m[1]?.startsWith('invalid') ?? false, method: 'preauth', count: 1 };
  }

  /**
   * Marks a connection as counted, and forgets those that must have ended
   * without a last line in the log.
   * @param {string} connection
   * @param {number} time
   */
  function remember(connection, time) {
    // Not on every call: finding the oldest entry of a Map means stepping over
    // the slots of deleted ones. In either direction, so an entry with a forged
    // date can't stay for good.
    if (++sinceCleanup >= CLEANUP_EVERY) {
      sinceCleanup = 0;
      counted.dropOldest((seen) => Math.abs(time - seen) > CONNECTION_MEMORY_MS);
    }
    counted.set(connection, time);
  }

  /**
   * @param {string} line
   * @param {number} lineNo
   * @returns {AuthEvent | null}
   */
  const parse = (line, lineNo) => read(line, lineNo).event;

  return {
    parse,
    read,
    stats,
    /** Counts from zero again, after lines that only served to catch up. */
    resetStats() {
      Object.assign(stats, { lines: 0, unrecognized: 0, failures: 0, successes: 0, first: null, last: null });
    },
    health,
    /** Connections remembered, for bounded-memory tests. */
    size: () => counted.size,
  };
}

/**
 * Minutes east of UTC from an RFC 3339 offset ("Z", "+02:00", "-0500").
 * @param {string | undefined} text
 */
function isoOffset(text) {
  if (text === undefined) return null;
  if (text === 'Z') return 0;
  const digits = text.slice(1).replace(':', '');
  const minutes = Number(digits.slice(0, 2)) * 60 + Number(digits.slice(2));
  return text[0] === '-' ? -minutes : minutes;
}

/**
 * @param {string} msg
 * @param {EventBase} base
 * @returns {AuthEvent | null}
 */
function sudoEvent(msg, base) {
  const m = SUDO_RE.exec(msg);
  if (m) return { type: 'sudo', ...base, user: m[1], command: m[2] };

  const repeated = REPEATED_RE.exec(msg);
  const refused = SUDO_REFUSED_RE.exec(repeated ? repeated[2] : msg);
  if (!refused) return null;
  const [, user, wrongPasswords, rest] = refused;
  const at = rest.indexOf(SUDO_COMMAND);
  return {
    type: 'sudo-refused', ...base, user,
    action: wrongPasswords === undefined ? 'not-allowed' : 'wrong-password',
    count: Number(wrongPasswords ?? 1) * Number(repeated?.[1] ?? 1),
    command: at === -1 ? '' : rest.slice(at + SUDO_COMMAND.length),
  };
}

/**
 * @param {string} msg
 * @param {EventBase & { program: string }} base
 * @returns {AuthEvent | null}
 */
function accountEvent(msg, base) {
  let m;
  if ((m = NEW_USER_RE.exec(msg))) return { type: 'account', ...base, action: 'user-created', user: m[1], uid: Number(m[2]) };
  if ((m = ADDED_TO_GROUP_RE.exec(msg))) return { type: 'account', ...base, action: 'group-added', user: m[1], group: m[2] };
  if ((m = GPASSWD_ADDED_RE.exec(msg))) return { type: 'account', ...base, action: 'group-added', user: m[1], group: m[2] };
  if ((m = DELETED_RE.exec(msg))) return { type: 'account', ...base, action: 'user-deleted', user: m[1] };
  if ((m = PAM_PASSWORD_RE.exec(msg) ?? PASSWD_RE.exec(msg))) return { type: 'account', ...base, action: 'password-changed', user: m[1] };
  if ((m = USERMOD_PASSWORD_RE.exec(msg))) {
    const action = m[1] === 'change' ? 'password-changed' : m[1] === 'lock' ? 'password-locked' : 'password-unlocked';
    return { type: 'account', ...base, action, user: m[2] };
  }
  if ((m = UID_RE.exec(msg))) return { type: 'account', ...base, action: 'uid-changed', user: m[1], uidFrom: Number(m[2]), uid: Number(m[3]) };
  if ((m = SHELL_RE.exec(msg))) return { type: 'account', ...base, action: 'shell-changed', user: m[1], shellFrom: m[2], shell: m[3] };
  if ((m = CHSH_RE.exec(msg))) return { type: 'account', ...base, action: 'shell-changed', user: m[1], shell: m[2] };
  return null;
}
