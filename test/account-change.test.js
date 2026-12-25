// The account-change rule beyond new users and groups: deleted users,
// passwords, UIDs and login shells, from the lines the tools write to what is
// reported. (New users and admin groups are in detectors.test.js.)

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createEngine } from '../src/core/engine.js';
import { createParser } from '../src/core/parse.js';
import { describe } from '../src/report.js';

/** @typedef {import('../src/types.js').AnalyzerOptions} AnalyzerOptions */

const NOW = Date.UTC(2026, 11, 31);
const HOME = '10.0.1.81';
const AWAY = '198.51.100.23';
let pid = 1000;
const at = (/** @type {string} */ hms, /** @type {string} */ rest) => `Sep  7 ${hms} web01 ${rest}`;
const tool = (/** @type {string} */ hms, /** @type {string} */ program, /** @type {string} */ msg) => at(hms, `${program}[${++pid}]: ${msg}`);
const sudo = (/** @type {string} */ hms, /** @type {string} */ user, /** @type {string} */ command) =>
  at(hms, `sudo: ${user} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=${command}`);
const login = (/** @type {string} */ hms, /** @type {string} */ user, ip = HOME, sshd = 20) => at(hms, `sshd[${sshd}]: Accepted password for ${user} from ${ip} port 22 ssh2`);
const logout = (/** @type {string} */ hms, /** @type {string} */ user, sshd = 20) => at(hms, `sshd[${sshd}]: pam_unix(sshd:session): session closed for user ${user}`);
/** Six guesses, then in: a break-in at 11:01. */
const breakIn = (/** @type {string} */ user, sshd = 66) => [
  at('11:00:00', `sshd[${sshd}]: message repeated 6 times: [ Failed password for ${user} from ${AWAY} port 22 ssh2]`), login('11:01:00', user, AWAY, sshd)];

const passwd = (/** @type {string} */ hms, /** @type {string} */ user, program = 'passwd') => tool(hms, program, `pam_unix(${program}:chauthtok): password changed for ${user}`);
const userdel = (/** @type {string} */ hms, /** @type {string} */ user) => tool(hms, 'userdel', `delete user '${user}'`);
const uid = (/** @type {string} */ hms, /** @type {string} */ user, /** @type {number} */ from, /** @type {number} */ to) => tool(hms, 'usermod', `change user '${user}' UID from '${from}' to '${to}'`);
const shell = (/** @type {string} */ hms, /** @type {string} */ user, /** @type {string} */ from, /** @type {string} */ to) => tool(hms, 'usermod', `change user '${user}' shell from '${from}' to '${to}'`);
const chsh = (/** @type {string} */ hms, /** @type {string} */ user, /** @type {string} */ to) => tool(hms, 'chsh', `changed user '${user}' shell to '${to}'`);
const useradd = (/** @type {string} */ hms, /** @type {string} */ user) => tool(hms, 'useradd', `new user: name=${user}, UID=1200, GID=1200, home=/home/${user}, shell=/bin/bash`);

/**
 * The rule's findings, loosely typed.
 * @param {string[]} lines
 * @param {AnalyzerOptions} [options]
 * @returns {any[]}
 */
function found(lines, options = {}) {
  const parser = createParser({ year: 2026, now: NOW });
  const engine = createEngine(options);
  lines.forEach((text, i) => {
    const event = parser.parse(text, i + 1);
    if (event) engine.push(event);
  });
  return engine.findings().filter((f) => f.rule === 'account-change');
}
const brief = (/** @type {string[]} */ lines, options = {}) => found(lines, options).map((f) => `${f.severity} ${describe(f)[0]}`);

// --- What is worth reporting ---

test('changes to someone else\'s account are low, with who made them', () => {
  const lines = [login('10:00:00', 'dave'),
    sudo('10:01:00', 'dave', '/usr/sbin/userdel -r bob'), userdel('10:01:00', 'bob'),
    sudo('10:02:00', 'dave', '/usr/bin/passwd carol'), passwd('10:02:10', 'carol'),
    sudo('10:03:00', 'dave', '/usr/sbin/usermod -L erin'), tool('10:03:00', 'usermod', "lock user 'erin' password"),
    sudo('10:04:00', 'dave', '/usr/sbin/usermod -u 1500 frank'), uid('10:04:00', 'frank', 1001, 1500),
    sudo('10:05:00', 'dave', '/usr/bin/chsh -s /usr/sbin/nologin grace'), chsh('10:05:00', 'grace', '/usr/sbin/nologin'),
    sudo('10:06:00', 'dave', '/usr/sbin/usermod -U erin'), tool('10:06:00', 'usermod', "unlock user 'erin' password"),
  ];
  assert.deepEqual(brief(lines), [
    'low user bob deleted',
    'low password of carol changed',
    'low password of erin locked',
    'low UID of frank changed from 1001 to 1500',
    'low login shell of grace changed to /usr/sbin/nologin',
    'low password of erin unlocked',
  ]);
  for (const f of found(lines)) assert.deepEqual([f.by, f.ip, f.sessionIps, f.created, f.afterBreach], ['dave', HOME, [HOME], false, null]);
  assert.deepEqual(found(lines)[0], {
    rule: 'account-change', severity: 'low', ip: HOME, time: Date.UTC(2026, 8, 7, 10, 1), user: 'bob', created: false, uid: null,
    groups: [], privilegedGroups: [], by: 'dave', sessionIps: [HOME], afterBreach: null, deleted: true,
  });
});

test('UID 0, root\'s password and a login for a no-login account are medium', () => {
  assert.deepEqual(brief([uid('10:00:00', 'bob', 1001, 0)]), ['medium UID of bob changed from 1001 to 0 (same as root)']);
  assert.deepEqual(brief([uid('10:00:00', 'toor', 0, 1001)]), ['low UID of toor changed from 0 to 1001']);
  assert.deepEqual(brief([passwd('10:00:00', 'root')]), ['medium password of root changed']);
  assert.deepEqual(brief([login('09:00:00', 'root'), passwd('10:00:00', 'root')]), ['medium password of root changed'], 'by root too');
  assert.deepEqual(brief([tool('10:00:00', 'usermod', "unlock user 'root' password")]), ['medium password of root unlocked']);
  assert.deepEqual(brief([tool('10:00:00', 'usermod', "lock user 'root' password")]), ['low password of root locked'], 'hardening');
  for (const no of ['/usr/sbin/nologin', '/sbin/nologin', '/bin/false', '/bin/sync']) {
    assert.deepEqual(brief([shell('10:00:00', 'www-data', no, '/bin/bash')]), [`medium login shell of www-data changed from ${no} to /bin/bash`]);
    assert.deepEqual(brief([shell('10:00:00', 'www-data', '/bin/bash', no)]), [`low login shell of www-data changed from /bin/bash to ${no}`]);
  }
  assert.deepEqual(brief([shell('10:00:00', 'list', '/usr/sbin/nologin', '/bin/false')]), ['low login shell of list changed from /usr/sbin/nologin to /bin/false']);
  assert.deepEqual(brief([shell('10:00:00', 'bob', '', '/bin/bash')]), ['low login shell of bob changed from the default to /bin/bash']);
});

test('one run that changes several things is one finding, as severe as the worst of them', () => {
  const run = (/** @type {string} */ msg) => at('10:00:00', `usermod[77]: change user 'games' ${msg}`);
  assert.deepEqual(brief([run("password"), run("UID from '5' to '0'"), run("shell from '/usr/sbin/nologin' to '/bin/bash'")]), [
    'medium UID of games changed from 5 to 0 (same as root); login shell of games changed from /usr/sbin/nologin to /bin/bash; password of games changed',
  ]);
});

test('people changing their own password or shell are not reported', () => {
  assert.deepEqual(brief([login('10:00:00', 'bob'), passwd('10:01:00', 'bob')]), []);
  assert.deepEqual(brief([login('10:00:00', 'bob'), chsh('10:01:00', 'bob', '/bin/zsh')]), []);
  assert.deepEqual(brief([login('10:00:00', 'dave'), sudo('10:01:00', 'dave', '/usr/bin/passwd dave'), passwd('10:01:05', 'dave')]), [], 'with sudo');
  // Not their own doing, as far as the log shows.
  assert.deepEqual(brief([login('10:00:00', 'bob'), logout('10:00:30', 'bob'), passwd('10:01:00', 'bob')]), ['low password of bob changed'], 'logged out before');
  assert.deepEqual(brief([login('10:00:00', 'bob'), userdel('10:01:00', 'bob')]), ['low user bob deleted'], 'users can\'t do this');
  assert.deepEqual(brief([login('10:00:00', 'bob'), uid('10:01:00', 'bob', 1001, 1002)]), ['low UID of bob changed from 1001 to 1002']);
  assert.deepEqual(brief([login('10:00:00', 'bob'), shell('10:01:00', 'bob', '/bin/sh', '/bin/bash')]), ['low login shell of bob changed from /bin/sh to /bin/bash'], 'usermod needs root');
  assert.deepEqual(brief([login('10:00:00', 'bob'), tool('10:01:00', 'usermod', "lock user 'bob' password")]), ['low password of bob locked']);
  assert.deepEqual(brief([login('10:00:00', 'bob'), login('10:00:10', 'dave', HOME, 21), sudo('10:01:00', 'dave', '/usr/bin/passwd bob'), passwd('10:01:05', 'bob')]),
    ['low password of bob changed'], 'dave did it, while bob was logged in');
});

test('the password set while creating a user belongs to that, for ten minutes', () => {
  const create = [login('10:00:00', 'dave'), sudo('10:01:00', 'dave', '/usr/sbin/adduser erin'), useradd('10:01:00', 'erin')];
  const isNew = `low new user erin`;
  assert.deepEqual(brief([...create, passwd('10:01:20', 'erin')]), [isNew]);
  assert.deepEqual(brief([...create, passwd('10:20:00', 'erin')]), [isNew, 'low password of erin changed']);
  assert.deepEqual(brief([...create, passwd('10:01:20', 'bob')]), [isNew, 'low password of bob changed'], 'someone else\'s');
  assert.deepEqual(brief([...create, userdel('10:01:20', 'erin')]), [isNew, 'low user erin deleted'], 'only the password');
  assert.deepEqual(brief([...create, passwd('10:01:20', 'erin').replace('web01', 'db01')]), [isNew, 'low password of erin changed'], 'on another server');
  const run = (/** @type {string} */ msg) => at('10:01:20', `usermod[78]: change user 'erin' ${msg}`);
  assert.deepEqual(brief([...create, run('password'), run("UID from '1200' to '1300'")]),
    [isNew, 'low UID of erin changed from 1200 to 1300; password of erin changed'], 'nothing else is left out with it');
  assert.deepEqual(brief([useradd('10:59:00', 'erin'), ...breakIn('deploy'), passwd('11:02:00', 'erin')]),
    [isNew, 'high password of erin changed'], 'worse than the creation');
});

// --- After a break-in ---

test('from a session that broke in everything is high, even their "own" password', () => {
  assert.deepEqual(brief([...breakIn('bob'), passwd('11:02:00', 'bob')]), ['high password of bob changed']);
  assert.deepEqual(brief([...breakIn('bob'), chsh('11:02:00', 'bob', '/bin/zsh')]), ['high login shell of bob changed to /bin/zsh']);
  assert.deepEqual(brief([...breakIn('bob'), userdel('11:02:00', 'alice')]), ['high user alice deleted']);
  assert.deepEqual(brief([...breakIn('bob'), sudo('11:02:00', 'bob', '/usr/sbin/usermod -s /bin/bash list'), shell('11:02:00', 'list', '/usr/sbin/nologin', '/bin/bash')]),
    ['high login shell of list changed from /usr/sbin/nologin to /bin/bash']);
  const [f] = found([...breakIn('bob'), passwd('11:02:00', 'bob')]);
  assert.deepEqual([f.ip, f.by, f.afterBreach], [AWAY, null, { time: Date.UTC(2026, 8, 7, 11, 1), user: 'bob', attempts: 6 }]);
  assert.deepEqual(brief([...breakIn('bob'), logout('11:02:00', 'bob', 66), login('11:03:00', 'bob'), passwd('11:04:00', 'bob')]), [], 'the attacker has gone');
  assert.deepEqual(brief([...breakIn('bob'), login('11:03:00', 'dave'), sudo('11:04:00', 'dave', '/usr/bin/passwd carol'), passwd('11:04:00', 'carol')]),
    ['low password of carol changed'], 'dave did it');
});

test('a login that turns out to be a break-in later makes the changes since then high', () => {
  const guesses = (/** @type {string} */ hms, /** @type {number} */ n) => at(hms, `sshd[65]: message repeated ${n} times: [ Failed password for bob from ${AWAY} port 22 ssh2]`);
  const lines = [guesses('11:00:00', 3), login('11:01:00', 'bob', AWAY, 66), passwd('11:02:00', 'bob'), passwd('11:02:30', 'carol')];
  assert.deepEqual(brief(lines), ['low password of carol changed'], 'three wrong passwords can be a typo');
  assert.deepEqual(brief([...lines, guesses('11:03:00', 4)]), ['high password of carol changed', 'high password of bob changed'], 'seven around a login are not');
});

test('sudo tells who ran a tool that doesn\'t name the user', () => {
  const others = [login('10:00:00', 'dave'), login('10:00:10', 'bob', '10.0.1.57', 21)];
  const by = (/** @type {string} */ command, /** @type {string} */ change) => found([...others, sudo('10:01:00', 'dave', command), change])[0]?.by;
  assert.equal(by('/usr/bin/passwd', passwd('10:01:05', 'root')), 'dave', 'sudo passwd is about root');
  assert.equal(by('/usr/sbin/chpasswd', passwd('10:01:05', 'carol', 'chpasswd')), 'dave', 'chpasswd reads the names from its input');
  assert.equal(by('/usr/bin/passwd', passwd('10:01:05', 'carol')), null);
  assert.equal(by('/usr/bin/passwd carol', passwd('10:01:05', 'root')), null);
  assert.equal(by('/usr/bin/passwd', uid('10:01:05', 'root', 0, 1)), null, 'passwd does not change UIDs');
  assert.equal(by('/usr/sbin/chpasswd', userdel('10:01:05', 'carol')), null);
  assert.equal(by('/usr/sbin/deluser carol', userdel('10:01:05', 'carol')), 'dave');
  assert.equal(by('/usr/bin/id carol', userdel('10:01:05', 'carol')), null);
});

test('a run that goes on is passed on as an update, not as another finding', () => {
  /** @type {[string, boolean][]} */
  const seen = [];
  const engine = createEngine({}, { onFinding: (f, isNew) => seen.push([`${f.severity} ${describe(f)[0]}`, isNew]) });
  const parser = createParser({ year: 2026, now: NOW });
  for (const [hms, change] of [['10:00:00', "UID from '5' to '6'"], ['10:00:01', "shell from '/bin/false' to '/bin/sh'"]]) {
    engine.push(/** @type {any} */ (parser.parse(at(hms, `usermod[79]: change user 'games' ${change}`), 1)));
    engine.flush();
  }
  assert.deepEqual(seen, [
    ['low UID of games changed from 5 to 6', true],
    ['medium UID of games changed from 5 to 6; login shell of games changed from /bin/false to /bin/sh', false],
  ]);
});

// --- Limits ---

test('what is remembered about recent changes has a cap, and runs out', () => {
  const engine = createEngine({ limits: { maxKeys: 50 } });
  const parser = createParser({ year: 2026, now: NOW });
  const push = (/** @type {string} */ text) => {
    const event = parser.parse(text, 1);
    if (event) engine.push(event);
  };
  for (let i = 0; i < 500; i++) push(passwd('10:00:00', `user${i}`, 'chpasswd'));
  const held = () => {
    const { keys, entries } = engine.size()['account-change'];
    return keys + entries;
  };
  assert.equal(held(), 100, 'tool runs and recent changes, 50 each');
  assert.equal(engine.health.evicted['account-change: recent changes'], 450, 'and says so');
  for (const time of ['10:05:00', '10:15:00', '10:25:00']) push(passwd(time, 'late'));
  assert.equal(held(), 2 + 1, 'the last ten minutes, and the last minute of tool runs');
});
