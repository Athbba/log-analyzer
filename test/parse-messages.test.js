// Which messages count, exactly. sshd, sudo and the account tools quote text an
// attacker chose, so a message only counts when all of it has the known form:
// the same words in the middle of another message mean nothing.

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createParser } from '../src/core/parse.js';

const parse = (/** @type {string} */ line) => createParser({ year: 2026, now: 0 }).read(line, 1);
const at = (/** @type {string} */ rest) => parse(`Sep  7 03:12:46 web01 ${rest}`).event;

/** One message of each kind that counts, with what may not follow it. */
const MESSAGES = [
  ['sshd[1]', 'Failed password for root from 192.0.2.1 port 22 ssh2', 'failure'],
  ['sshd-auth[1]', 'Failed publickey for root from 192.0.2.1 port 22', 'failure'],
  ['sshd-session[1]', 'Accepted password for root from 192.0.2.1 port 22 ssh2', 'success'],
  ['sshd[1]', 'Accepted publickey for root from 192.0.2.1 port 22', 'success'],
  ['sshd[1]', 'Connection closed by authenticating user root 192.0.2.1 port 22 [preauth]', 'failure'],
  ['sshd[1]', 'Connection reset by invalid user x 192.0.2.1 port 22', 'failure'],
  ['sshd[1]', 'Disconnected from authenticating user root 192.0.2.1 port 22 [preauth]', 'failure'],
  ['sshd[1]', 'error: maximum authentication attempts exceeded for root from 192.0.2.1 port 22 ssh2 [preauth]', 'failure'],
  ['sshd[1]', 'maximum authentication attempts exceeded for invalid user x from 192.0.2.1 port 22 ssh2', 'failure'],
  ['sshd[1]', 'message repeated 12 times: [ Failed password for root from 192.0.2.1 port 22 ssh2]', 'failure'],
  ['sshd[1]', 'pam_unix(sshd:session): session closed for user root', 'logout'],
  ['useradd[1]', 'new user: name=eve, UID=1001, GID=1001, home=/home/eve, shell=/bin/sh, from=none', 'account'],
  ['usermod[1]', "add 'eve' to group 'sudo'", 'account'],
  ['gpasswd[1]', 'user eve added by root to group sudo', 'account'],
];

test('each message counts as it is, and not with other text before or after it', () => {
  for (const [program, message, type] of MESSAGES) {
    assert.equal(at(`${program}: ${message}`)?.type, type, message);
    assert.equal(at(`${program}: fatal: ${message}`), null, `before: ${message}`);
    // The line about a new user goes on after what is read from it.
    if (program !== 'useradd[1]') assert.equal(at(`${program}: ${message} and more`), null, `after: ${message}`);
  }
});

test('sudo: the user is read from the start of the message, and only from commands that ran', () => {
  const command = 'TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/id -u';
  for (const [message, user] of [[`  alice : ${command}`, 'alice'], [`alice : PWD=/ ; COMMAND=/usr/bin/id -u`, 'alice']]) {
    const event = at(`sudo: ${message}`);
    assert.deepEqual(event?.type === 'sudo' && [event.user, event.command], [user, '/usr/bin/id -u']);
  }
  for (const message of [`bad alice : ${command}`, `alice : a password is required ; ${command}`, 'alice : TTY=pts/0 ; PWD=/root ; USER=root']) {
    assert.equal(at(`sudo: ${message}`), null, message);
  }
});

test('sudo refusals: who, why, how many wrong passwords, and for which command', () => {
  const rest = 'TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/id -u';
  /** @param {string} message */
  const refusal = (message) => {
    const e = at(`sudo: ${message}`);
    return e?.type === 'sudo-refused' ? [e.user, e.action, e.count, e.command] : e;
  };
  for (const [why, action, count] of /** @type {const} */ ([
    ['1 incorrect password attempt', 'wrong-password', 1], ['3 incorrect password attempts', 'wrong-password', 3],
    ['user NOT in sudoers', 'not-allowed', 1], ['user NOT authorized on host', 'not-allowed', 1], ['command not allowed', 'not-allowed', 1],
  ])) {
    assert.deepEqual(refusal(`   alice : ${why} ; ${rest}`), ['alice', action, count, '/usr/bin/id -u'], why);
    for (const start of ['HOST=web01 ; TTY=pts/0', 'PWD=/']) assert.deepEqual(refusal(`alice : ${why} ; ${start} ; COMMAND=list`), ['alice', action, count, 'list'], start);
    assert.deepEqual(refusal(`message repeated 2 times: [   alice : ${why} ; ${rest}]`), ['alice', action, count * 2, '/usr/bin/id -u'], 'collapsed by rsyslog');
    for (const no of [`bad alice : ${why} ; ${rest}`, `alice : ${why}`, `alice : ${why}; ${rest}`, `alice : so ${why} ; ${rest}`, `alice : ${why} ; USER=root`]) assert.equal(refusal(no), null, no);
  }
  assert.deepEqual(refusal('alice : command not allowed ; TTY=pts/0 ; PWD=/root ; USER=root'), ['alice', 'not-allowed', 1, ''], 'no command given');
  for (const n of ['0', '9999999', 'x', '-1']) assert.equal(refusal(`alice : ${n} incorrect password attempts ; ${rest}`), null, n);
  assert.equal(at(`sudo: message repeated 2 times: [ alice : ${rest}]`), null, 'only refusals are read from collapsed lines');
});

test('a key login says which key, by type and fingerprint', () => {
  const login = (/** @type {string} */ rest, method = 'publickey') => {
    const event = at(`sshd[1]: Accepted ${method} for alice from 192.0.2.1 port 22 ssh2${rest}`);
    assert.ok(event?.type === 'success', rest);
    assert.deepEqual([event.user, event.ip], ['alice', '192.0.2.1']);
    return event;
  };
  const sha = `SHA256:${'aB3+/'.repeat(8)}xyz`;
  const md5 = Array(16).fill('0f').join(':');
  for (const key of [`ED25519 ${sha}`, `ED25519-SK ${sha}`, `RSA MD5:${md5}`, `RSA ${md5}`]) assert.equal(login(`: ${key}`).key, key);
  assert.equal(login(`: RSA ${sha}, extra`).key, `RSA ${sha}`, 'what the login method adds is not part of the key');

  // Not a key the user has: a certificate (often a new one for every login), or the client machine's.
  assert.equal('key' in login(`: ED25519-CERT ${sha} ID alice (serial 7) CA RSA ${sha}`), false);
  assert.equal('key' in login(`: ED25519 ${sha}, client user "alice"`, 'hostbased'), false);
  // Nor anything that isn't exactly a fingerprint.
  for (const other of ['', ': ', `: ${sha}`, `:ED25519 ${sha}`, `: ED25519 ${sha}x`, `: ED25519 ${sha.slice(0, -1)}`, `: ed25519 ${sha}`, `: RSA ${md5}:0f`, `: x ED25519 ${sha}`, `: ED25519 ${sha} x`]) {
    assert.equal('key' in login(other), false, other);
  }
});

test('a message counts only from the program that writes it', () => {
  assert.equal(at('CRON[1]: Accepted password for root from 192.0.2.1 port 22 ssh2'), null);
  assert.equal(at('my sshd[1]: Accepted password for root from 192.0.2.1 port 22 ssh2'), null);
  assert.equal(at('sshd[1]: new user: name=eve, UID=1001, GID=1001'), null);
  assert.equal(at('useradd[1]: Accepted password for root from 192.0.2.1 port 22 ssh2'), null);
  assert.equal(at('no program here'), null);
});

test('the timestamp has to be at the start of the line, and whole', () => {
  const rest = 'web01 sshd[1]: Accepted password for root from 192.0.2.1 port 22 ssh2';
  for (const good of ['Sep  7 03:12:46', 'Sep 17 03:12:46', '2026-09-07T03:12:46Z', '2026-09-07T03:12:46', '2026-09-07T03:12:46.1+0200', '2026-09-07T03:12:46.123456-11:30']) {
    assert.equal(parse(`${good} ${rest}`).event?.type, 'success', good);
    assert.deepEqual(parse(`x${good} ${rest}`), { event: null, info: null }, `x${good}`);
  }
  for (const bad of ['Foo  7 03:12:46', 'Sep  7 3:12:46', '2026-9-07T03:12:46Z', '2026-09-07T03:12:46.Z', '2026-09-07 03:12:46']) {
    assert.deepEqual(parse(`${bad} ${rest}`), { event: null, info: null }, bad);
  }
});

test('the run\'s first and last time do not depend on the order of the lines', () => {
  const line = (/** @type {number} */ day) => `2026-09-0${day}T00:00:00Z web01 CRON[1]: x`;
  for (const order of [[1, 2, 3], [3, 2, 1], [2, 3, 1], [2, 1, 3]]) {
    const parser = createParser({ now: 0 });
    order.forEach((day, i) => parser.parse(line(day), i + 1));
    assert.deepEqual([parser.stats.first, parser.stats.last], [Date.UTC(2026, 8, 1), Date.UTC(2026, 8, 3)]);
    parser.resetStats();
    assert.deepEqual(parser.stats, { lines: 0, unrecognized: 0, failures: 0, successes: 0, first: null, last: null });
  }
});

test('a line that is only NUL bytes is damage at the time of the line before it', () => {
  const parser = createParser({ year: 2026, now: 0 });
  assert.deepEqual(parser.read('\0\0', 1), { event: null, info: null }, 'nothing to go by yet');
  parser.read('2026-09-07T03:12:46Z web01 CRON[1]: x', 2);
  const damaged = { event: null, info: { time: Date.UTC(2026, 8, 7, 3, 12, 46), line: 3, offsetMinutes: null, hasNul: true } };
  assert.deepEqual(parser.read('\0\0', 3), damaged);
  assert.deepEqual(parser.read('\0garbage', 3), damaged);
  assert.deepEqual(parser.read('', 4), { event: null, info: null });
  assert.deepEqual(parser.read('garbage', 5), { event: null, info: null });
});

test('account tools: what each one changed, and nothing from similar lines', () => {
  const read = (/** @type {string} */ rest) => {
    const e = at(rest);
    if (e?.type !== 'account') return e;
    const { type, time, host, pid: p, line, program, ...rest2 } = e;
    return rest2;
  };
  for (const [line, expected] of /** @type {[string, object][]} */ ([
    ["userdel[1]: delete user 'bob'", { action: 'user-deleted', user: 'bob' }],
    ['passwd[1]: pam_unix(passwd:chauthtok): password changed for bob', { action: 'password-changed', user: 'bob' }],
    ['chpasswd[1]: pam_unix(chpasswd:chauthtok): password changed for bob', { action: 'password-changed', user: 'bob' }],
    ["passwd[1]: password for 'bob' changed by 'root'", { action: 'password-changed', user: 'bob' }],
    ["usermod[1]: change user 'bob' password", { action: 'password-changed', user: 'bob' }],
    ["usermod[1]: lock user 'bob' password", { action: 'password-locked', user: 'bob' }],
    ["usermod[1]: unlock user 'bob' password", { action: 'password-unlocked', user: 'bob' }],
    ["usermod[1]: change user 'bob' UID from '1001' to '0'", { action: 'uid-changed', user: 'bob', uidFrom: 1001, uid: 0 }],
    ["usermod[1]: change user 'bob' shell from '/usr/sbin/nologin' to '/bin/bash'", { action: 'shell-changed', user: 'bob', shellFrom: '/usr/sbin/nologin', shell: '/bin/bash' }],
    ["usermod[1]: change user 'bob' shell from '' to '/bin/bash'", { action: 'shell-changed', user: 'bob', shellFrom: '', shell: '/bin/bash' }],
    ["chsh[1]: changed user 'bob' shell to '/bin/zsh'", { action: 'shell-changed', user: 'bob', shell: '/bin/zsh' }],
  ])) {
    assert.deepEqual(read(line), expected, line);
    assert.equal(read(line.replace(': ', ': x ')), null, `before: ${line}`);
    if (!line.includes('shell')) assert.equal(read(`${line} x`), null, `after: ${line}`);
    assert.equal(read(line.replace(/^\w+/, 'cron')), null, `another program: ${line}`);
  }
  for (const line of [
    "userdel[1]: delete 'bob' from group 'sudo'", "userdel[1]: removed group 'bob' owned by 'bob'",
    "usermod[1]: change user 'bob' GID from '100' to '0'", "usermod[1]: change user 'bob' home from '/a' to '/b'",
    "usermod[1]: change user 'bob' UID from 'x' to '0'", "chsh[1]: can't change shell for 'bob'",
    'passwd[1]: pam_unix(passwd:chauthtok): authentication failure; user=bob',
  ]) assert.equal(read(line), null, line);
});
