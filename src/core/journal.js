// Turns an entry of the systemd journal, as `journalctl --output=json` prints
// it, into the line rsyslog would have written to auth.log. Everything after
// that (parser, rules, storage, dashboard) is the same for both.
//
// The journal knows something auth.log doesn't: who really sent a message.
// Anyone on the machine can write "Accepted password for root" as "sshd", but
// journald records the sender's user ID itself, in _UID, which clients can't
// set. So messages of sshd and the account tools count only if root sent them
// (docs/adr/0023).
//
// Pure: the server's UTC offset is passed in as a function.

// The programs whose messages the parser acts on and that always log as root.
// Not sudo, which logs as the user who called it.
const ROOT_PROGRAMS = new Set(['sshd', 'sshd-session', 'sshd-auth', 'useradd', 'usermod', 'gpasswd']);

const TOO_LONG = '(message left out: longer than 4096 bytes)';
// The largest time a Date can hold, in microseconds.
const MAX_TIME = 8.64e18;

/**
 * @typedef {object} JournalEntry
 * @property {string} cursor  Where it is in the journal, for journalctl.
 * @property {number} time  When journald received it: microseconds since 1970, UTC.
 * @property {string} text  The log line.
 */

/**
 * A field's text. journalctl prints a field with unprintable characters as an
 * array of bytes, a field set several times as an array of its values, and one
 * over 4096 bytes as null.
 * @param {unknown} value
 * @returns {string | null}
 */
function textOf(value) {
  if (typeof value === 'string') return value;
  if (!Array.isArray(value) || value.length === 0) return null;
  if (typeof value[0] !== 'number') return textOf(value[0]);
  return Buffer.from(value).toString('utf8');
}

/** Control characters as "#012", like rsyslog. @param {string} text */
const escapeControls = (text) =>
  // eslint-disable-next-line no-control-regex -- matching control characters is the point
  text.replace(/[\x00-\x1f\x7f]/g, (c) => `#${c.charCodeAt(0).toString(8).padStart(3, '0')}`);

/**
 * One word that can't be read as the end of its field.
 * @param {string | null} text
 */
const word = (text) => escapeControls(text ?? '').replace(/[\s:[\]]/g, '_') || '-';

/** @param {number} n */
const pad2 = (n) => String(n).padStart(2, '0');

/**
 * @param {string} json  One line of journalctl's output.
 * @param {(ms: number) => number} offsetAt  Minutes the server's clock is ahead of UTC at a time.
 * @returns {JournalEntry | null}  Null if it isn't an entry.
 */
export function toLogLine(json, offsetAt) {
  let entry;
  try {
    entry = JSON.parse(json);
  } catch {
    return null;
  }
  const cursor = entry?.__CURSOR;
  const time = Number(entry?.__REALTIME_TIMESTAMP);
  if (typeof cursor !== 'string' || !(time >= 0 && time < MAX_TIME)) return null;

  const ms = Math.floor(time / 1000);
  const offset = offsetAt(ms);
  const wall = new Date(ms + offset * 60_000).toISOString().slice(0, -1);
  const micros = String(time % 1000).padStart(3, '0');
  const zone = `${offset < 0 ? '-' : '+'}${pad2(Math.floor(Math.abs(offset) / 60))}:${pad2(Math.abs(offset) % 60)}`;

  let program = word(textOf(entry.SYSLOG_IDENTIFIER));
  if (ROOT_PROGRAMS.has(program) && entry._UID !== '0') program += `(uid=${/^\d+$/.test(entry._UID) ? entry._UID : '?'})`;
  const pid = /^\d+$/.test(entry._PID) ? `[${entry._PID}]` : '';
  const message = entry.MESSAGE === null ? TOO_LONG : escapeControls(textOf(entry.MESSAGE) ?? '');
  return { cursor, time, text: `${wall}${micros}${zone} ${word(textOf(entry._HOSTNAME))} ${program}${pid}: ${message}` };
}
