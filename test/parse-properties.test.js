// Property-based tests for the parser (docs/adr/0009): whatever a log line
// holds, these statements must stay true. An attacker chooses the username in
// "Failed password for <username> from <address> …", so usernames here are
// made to look like the rest of the line.
//
// PROPERTY_RUNS raises the number of cases for a long local run.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import fc from 'fast-check';
import { LineSplitter } from '../src/core/lines.js';
import { createParser } from '../src/core/parse.js';
import { safeText } from '../src/core/text.js';

const RUNS = Number(process.env.PROPERTY_RUNS ?? 2000);
/** @type {(...args: any[]) => any} */
const check = (...args) => fc.assert(/** @type {any} */ (fc.property)(...args), { numRuns: RUNS });

// --- Generators ---

/** Pieces of real sshd messages, to build misleading usernames from. */
const PIECES = [
  // Whole endings, which random pieces would rarely line up to.
  ' from 6.6.6.6 port 22 ssh2', ' from 6.6.6.6 port 22 ssh2: ', ' 6.6.6.6 port 22', ' 6.6.6.6 port 22 [preauth]',
  ' from ', '6.6.6.6', ' port ', '22', ' ssh2', ': ', ' [preauth]', 'invalid user ', 'authenticating user ', 'root', 'a', ' ', '[', ']',
  'Failed password for ', 'Accepted password for ', 'Connection closed by ', 'message repeated 5 times: [ ', ' ; ', 'COMMAND=', "'", 'é', '\u202e', '\x1b[2J',
];
const name = fc.array(fc.oneof({ weight: 4, arbitrary: fc.constantFrom(...PIECES) }, { weight: 1, arbitrary: fc.string({ maxLength: 6 }) }), { maxLength: 12 })
  // A log line can't hold these: rsyslog and journald escape or split on them.
  .map((parts) => parts.join('').replace(/[\0\n\r\u2028\u2029]/g, ''));
const address = fc.oneof(fc.ipV4(), fc.ipV6());
const port = fc.integer({ min: 1, max: 65535 });
const pid = fc.integer({ min: 1, max: 4_194_304 });
const host = fc.stringMatching(/^[a-z][a-z0-9-]{0,14}$/);
const program = fc.constantFrom('sshd', 'sshd-session', 'sshd-auth');
/** Whole seconds within 2026. */
const time = fc.integer({ min: Date.UTC(2026, 0, 1) / 1000, max: Date.UTC(2026, 11, 31, 23, 59, 59) / 1000 }).map((s) => s * 1000);

const MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
const syslogStamp = (ms) => {
  const d = new Date(ms);
  return `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2)} ${d.toISOString().slice(11, 19)}`;
};
const parser = () => createParser({ year: 2026, now: Date.UTC(2027, 0, 1) });
/** @type {(line: string) => any} */
const parseOne = (line) => parser().parse(line, 1);
const sshd = (message) => `2026-09-07T03:12:46.000000+00:00 web01 sshd[42]: ${message}`;

// --- Properties ---

test('any text at all parses without an error, the same way every time', () => {
  const anyLine = fc.oneof(
    fc.string({ unit: 'binary', maxLength: 200 }),
    name.map(sshd),
    fc.tuple(time, host, fc.string({ maxLength: 20 }), name).map(([t, h, p, m]) => `${syslogStamp(t)} ${h} ${p}: ${m}`),
  );
  check(fc.array(anyLine, { maxLength: 20 }), (lines) => {
    const [a, b] = [parser(), parser()];
    const events = lines.map((line, i) => a.read(line, i + 1));
    assert.deepEqual(lines.map((line, i) => b.read(line, i + 1)), events);
    assert.deepEqual(a.stats, b.stats);
    assert.equal(a.stats.lines, lines.filter((l) => l.replaceAll('\0', '') !== '').length);
    assert.equal(a.stats.failures, events.reduce((n, { event }) => n + (event?.type === 'failure' ? event.count : 0), 0));
    assert.equal(a.stats.successes, events.filter(({ event }) => event?.type === 'success').length);
    for (const [i, { event, info }] of events.entries()) {
      if (event) assert.deepEqual([event.line, event.time], [i + 1, info?.time], 'an event has the line number and time of its line');
    }
  });
});

test('no username can change the address, the user or the outcome of a failed login', () => {
  check(name, fc.boolean(), address, port, fc.constantFrom('', ' [preauth]'), (user, invalidUser, ip, p, end) => {
    const event = parseOne(sshd(`Failed password for ${invalidUser ? 'invalid user ' : ''}${user} from ${ip} port ${p} ssh2${end}`));
    assert.equal(event?.type, 'failure');
    assert.equal(event.ip, ip);
    // sshd itself writes the same line for the account "invalid user x".
    const looksInvalid = !invalidUser && user.startsWith('invalid user ');
    assert.deepEqual([event.user, event.invalidUser], looksInvalid ? [user.slice('invalid user '.length), true] : [user, invalidUser]);
  });
});

test('no username can change the address of a connection that ended before login', () => {
  const ends = fc.constantFrom('Connection closed by', 'Connection reset by', 'Disconnected from');
  check(name, ends, fc.constantFrom('authenticating', 'invalid'), address, port, (user, end, kind, ip, p) => {
    const event = parseOne(sshd(`${end} ${kind} user ${user} ${ip} port ${p} [preauth]`));
    assert.deepEqual([event?.type, event?.ip, event?.user, event?.invalidUser, event?.method], ['failure', ip, user, kind === 'invalid', 'preauth']);
  });
});

test('no username can make a failure look like a login', () => {
  const messages = fc.constantFrom(
    (u) => `Failed password for invalid user ${u} from 192.0.2.1 port 22 ssh2`,
    (u) => `Invalid user ${u} from 192.0.2.1 port 22`,
    (u) => `Connection closed by invalid user ${u} 192.0.2.1 port 22 [preauth]`,
    (u) => `error: maximum authentication attempts exceeded for invalid user ${u} from 192.0.2.1 port 22 ssh2 [preauth]`,
    (u) => `User ${u} from 192.0.2.1 not allowed because not listed in AllowUsers`,
  );
  check(messages, name, (message, user) => {
    const event = parseOne(sshd(message(user)));
    assert.ok(event === null || (event.type === 'failure' && event.count === 1 && event.ip === '192.0.2.1'), JSON.stringify(event));
  });
});

test('a login is read back exactly, in both timestamp formats', () => {
  const user = fc.stringMatching(/^[a-z_][a-z0-9_.-]{0,20}$/);
  check(time, host, program, pid, user, address, port, fc.constantFrom('password', 'publickey', 'keyboard-interactive/pam'), (t, h, prog, id, u, ip, p, method) => {
    const rest = `${h} ${prog}[${id}]: Accepted ${method} for ${u} from ${ip} port ${p} ssh2`;
    const expected = { type: 'success', time: t, host: h, pid: id, line: 1, ip, user: u, method, count: 1 };
    assert.deepEqual(parseOne(`${syslogStamp(t)} ${rest}`), expected);
    assert.deepEqual(parseOne(`${new Date(t).toISOString().slice(0, 19)}.123456+02:00 ${rest}`), expected);
  });
});

test('a connection counts once, however sshd reports its end', () => {
  const failed = fc.integer({ min: 0, max: 6 });
  check(name, address, port, failed, fc.boolean(), fc.boolean(), (user, ip, p, n, tooMany, closed) => {
    const lines = [
      ...Array(n).fill(`Failed password for invalid user ${user} from ${ip} port ${p} ssh2`),
      ...(tooMany ? [`error: maximum authentication attempts exceeded for invalid user ${user} from ${ip} port ${p} ssh2 [preauth]`] : []),
      ...(closed ? [`Connection closed by invalid user ${user} ${ip} port ${p} [preauth]`] : []),
    ];
    const one = parser();
    lines.forEach((line, i) => one.parse(sshd(line), i + 1));
    assert.equal(one.stats.failures, Math.max(n, tooMany || closed ? 1 : 0));
    if (closed) assert.equal(one.size(), 0, 'and is forgotten when it ends');
  });
});

test('"message repeated N times" stands for N copies of the line', () => {
  check(name, address, port, fc.integer({ min: 1, max: 9999 }), (user, ip, p, n) => {
    const message = `Failed password for ${user} from ${ip} port ${p} ssh2`;
    const one = parser();
    assert.deepEqual(one.parse(sshd(`message repeated ${n} times: [ ${message}]`), 1), { ...parseOne(sshd(message)), count: n });
    assert.equal(one.stats.failures, n);
    // Only failures are counted from a repeat; the first copy of anything else was enough.
    for (const other of [`Accepted password for root from ${ip} port ${p} ssh2`, `Connection closed by invalid user ${user} ${ip} port ${p} [preauth]`]) {
      assert.equal(parseOne(sshd(`message repeated ${n} times: [ ${other}]`)), null);
    }
  });
});

test('NUL bytes anywhere in a line change nothing except the damage mark', () => {
  const line = sshd('Failed password for root from 192.0.2.1 port 22 ssh2');
  check(fc.array(fc.nat(line.length), { minLength: 1, maxLength: 5 }), (positions) => {
    let damaged = line;
    for (const at of positions) damaged = `${damaged.slice(0, at)}\0${damaged.slice(at)}`;
    const [clean, dirty] = [parser().read(line, 1), parser().read(damaged, 1)];
    assert.deepEqual(dirty, { event: clean.event, info: { ...clean.info, hasNul: true } });
  });
});

test('lines come out the same however the bytes are split into chunks', () => {
  const text = fc.array(fc.oneof(fc.string({ unit: 'grapheme', maxLength: 30 }), name), { maxLength: 8 }).map((lines) => lines.join('\n'));
  check(text, fc.array(fc.nat(300), { maxLength: 8 }), fc.integer({ min: 8, max: 64 }), (content, cuts, limit) => {
    const bytes = Buffer.from(content);
    const whole = new LineSplitter(limit);
    const pieces = new LineSplitter(limit);
    const at = [0, ...cuts.filter((c) => c < bytes.length).sort((a, b) => a - b), bytes.length];
    const expected = [...whole.push(bytes), whole.end()];
    const actual = [...at.slice(1).flatMap((to, i) => pieces.push(bytes.subarray(at[i], to))), pieces.end()];
    assert.deepEqual(actual, expected);
    assert.equal(pieces.oversized, whole.oversized);
  });
});

test('text made safe has no character that can move, hide or reorder output', () => {
  // Drawn from the blocks these characters are in, neighbours included.
  const nearby = fc.oneof(fc.integer({ min: 0, max: 0xa0 }), fc.integer({ min: 0x2000, max: 0x2070 }), fc.constantFrom(0x61b, 0x61c, 0x61d, 0xfefe, 0xfeff));
  check(fc.oneof(name, fc.array(nearby, { maxLength: 40 }).map((codes) => String.fromCharCode(...codes))), (text) => {
    const safe = safeText(text);
    // eslint-disable-next-line no-control-regex -- matching control characters is the point
    assert.doesNotMatch(safe, /[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/);
    assert.equal(safeText(safe), safe, 'a second pass changes nothing');
  });
});
