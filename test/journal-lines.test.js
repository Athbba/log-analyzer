// What one entry of the systemd journal becomes, and who is believed. Reading
// and following the journal is tested in journal.test.js.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import fc from 'fast-check';
import { toLogLine } from '../src/core/journal.js';
import { createParser } from '../src/core/parse.js';

const START = Date.UTC(2026, 9, 17, 8) * 1000;
const FAILED = 'Failed password for deploy from 198.51.100.23 port 4000 ssh2';
const ACCEPTED = 'Accepted password for deploy from 198.51.100.23 port 4001 ssh2';

/** An entry `seconds` after 2026-10-17 08:00 UTC. @param {number} seconds @param {Record<string, unknown>} [fields] */
function entry(seconds, fields = {}) {
  const time = START + Math.round(seconds * 1e6);
  return {
    __CURSOR: `s=aa;i=${time.toString(16)};t=${time}`, __REALTIME_TIMESTAMP: String(time),
    _HOSTNAME: 'web01', _UID: '0', _PID: '900', SYSLOG_IDENTIFIER: 'sshd', MESSAGE: FAILED, ...fields,
  };
}
/** @param {Record<string, unknown>} fields */
const lineOf = (fields, offset = 0) => toLogLine(JSON.stringify(entry(0, fields)), () => offset)?.text;
/** @param {string | undefined} line */
const eventOf = (line) => createParser({ now: Date.now() }).parse(line ?? '', 1);

test('an entry becomes the line rsyslog would have written, in the server\'s own time', () => {
  assert.equal(lineOf({}), `2026-10-17T08:00:00.000000+00:00 web01 sshd[900]: ${FAILED}`);
  assert.equal(lineOf({}, 330), `2026-10-17T13:30:00.000000+05:30 web01 sshd[900]: ${FAILED}`);
  assert.equal(lineOf({}, -90), `2026-10-17T06:30:00.000000-01:30 web01 sshd[900]: ${FAILED}`);
  assert.equal(lineOf({ _PID: undefined }), `2026-10-17T08:00:00.000000+00:00 web01 sshd: ${FAILED}`);
});

test('an sshd or account message is believed only if root sent it', () => {
  // Any local user can write to the journal under any name, but not fake _UID.
  for (const program of ['sshd', 'sshd-session', 'sshd-auth']) {
    assert.equal(eventOf(lineOf({ SYSLOG_IDENTIFIER: program }))?.type, 'failure');
    for (const _UID of ['1000', undefined, ['0', '1000'], '', '00', 0]) {
      assert.equal(eventOf(lineOf({ SYSLOG_IDENTIFIER: program, _UID })), null, `${program} from ${_UID}`);
    }
  }
  const newUser = 'new user: name=eve, UID=1001, GID=1001, home=/home/eve, shell=/bin/sh, from=none';
  assert.equal(eventOf(lineOf({ SYSLOG_IDENTIFIER: 'useradd', MESSAGE: newUser }))?.type, 'account');
  assert.equal(eventOf(lineOf({ SYSLOG_IDENTIFIER: 'useradd', MESSAGE: newUser, _UID: '1000' })), null);
  // It stays visible in the stored lines, marked.
  assert.match(lineOf({ _UID: '1000' }) ?? '', / sshd\(uid=1000\)\[900\]: Failed/);
});

test('a sudo command counts whoever ran it: sudo logs as the calling user', () => {
  const MESSAGE = '  alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/sbin/useradd eve';
  assert.deepEqual([eventOf(lineOf({ SYSLOG_IDENTIFIER: 'sudo', _UID: '1000', MESSAGE }))].map((e) => e?.type === 'sudo' && e.user), ['alice']);
});

test('a hostile name, host or message can not add a line or pose as another program', () => {
  const forged = `x\n2026-10-17T08:00:00+00:00 web01 sshd[1]: ${ACCEPTED}`;
  assert.equal(lineOf({ MESSAGE: forged }), `2026-10-17T08:00:00.000000+00:00 web01 sshd[900]: ${forged.replaceAll('\n', '#012')}`);
  for (const SYSLOG_IDENTIFIER of [`sshd: ${ACCEPTED}`, `sshd[1]: ${ACCEPTED}`, 'sshd:', 'sshd ', 'sshd[1]', '', null, 'sshd\u0000', `sshd\n`]) {
    const line = lineOf({ SYSLOG_IDENTIFIER, _UID: '1000', MESSAGE: ACCEPTED });
    assert.equal(eventOf(line), null, `${SYSLOG_IDENTIFIER} gave ${line}`);
  }
  assert.equal(eventOf(lineOf({ _HOSTNAME: `h sshd[1]: ${ACCEPTED} `, _UID: '1000' })), null);
});

test('messages come as text, bytes, several values, or left out for being long', () => {
  const bytes = [...Buffer.from('Failed password for \x1b\xff from 198.51.100.23 port 4 ssh2', 'latin1')];
  assert.match(lineOf({ MESSAGE: bytes }) ?? '', /sshd\[900\]: Failed password for #033\ufffd from 198/);
  assert.match(lineOf({ MESSAGE: ['first', 'second'] }) ?? '', /: first$/);
  assert.match(lineOf({ MESSAGE: [bytes, 'second'] }) ?? '', /: Failed password for #033/);
  assert.match(lineOf({ MESSAGE: null }) ?? '', /: \(message left out/);
  assert.equal(eventOf(lineOf({ MESSAGE: null })), null);
});

test('any JSON gives at most one line, and never throws', () => {
  for (const json of ['', '{', 'null', '[]', '"x"', '{}', '{"__CURSOR":"s=1"}', '{"__CURSOR":"s=1","__REALTIME_TIMESTAMP":"9e99"}']) {
    assert.equal(toLogLine(json, () => 0), null, json);
  }
  const value = fc.oneof(fc.string(), fc.string({ unit: 'binary' }), fc.constant(null), fc.array(fc.integer()), fc.array(fc.string()), fc.integer());
  fc.assert(fc.property(value, value, value, value, fc.constantFrom('1000', '65534', null), (SYSLOG_IDENTIFIER, MESSAGE, _HOSTNAME, _PID, _UID) => {
    const line = lineOf({ SYSLOG_IDENTIFIER, MESSAGE, _HOSTNAME, _PID, _UID });
    // eslint-disable-next-line no-control-regex -- no control character may survive
    assert.doesNotMatch(line ?? '', /[\x00-\x1f\x7f]/);
    const event = eventOf(line);
    assert.ok(event === null || event.type === 'sudo', line);
  }), { numRuns: 500 });
});

test('the time keeps its microseconds, and the first instant of 1970 is a time', () => {
  const at = (/** @type {string} */ time) => toLogLine(JSON.stringify({ ...entry(0), __REALTIME_TIMESTAMP: time }), () => 0);
  assert.match(at('1792224000000007')?.text ?? '', /^\S+T\d\d:\d\d:\d\d\.000007\+00:00 /);
  assert.match(at('1792224000123456')?.text ?? '', /\.123456\+00:00 /);
  assert.equal(at('0')?.time, 0);
  assert.equal(at('-1'), null);
});
