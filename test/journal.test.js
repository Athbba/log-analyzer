// Reading the systemd journal: what an entry becomes, who is believed, and
// following it across restarts. The journal itself is played by
// fixtures/journalctl.js; scripts/journal-check.js runs against a real one.

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { appendFileSync, copyFileSync, chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';
import { toLogLine } from '../src/core/journal.js';
import { createParser } from '../src/core/parse.js';
import { startLive } from '../src/io/live.js';

/** @typedef {import('../src/io/state.js').SavedState} SavedState */

const BIN = fileURLToPath(new URL('../bin/analyze.js', import.meta.url));
const FAKE = fileURLToPath(new URL('./fixtures/journalctl.js', import.meta.url));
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

// --- One entry ---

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
  assert.equal(lineOf({ MESSAGE: forged }), `2026-10-17T08:00:00.000000+00:00 web01 sshd[900]: ${forged.replace('\n', '#012')}`);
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

// --- Following ---

/** @param {import('node:test').TestContext} t @param {object[]} [entries] */
function fakeJournal(t, entries = []) {
  const dir = mkdtempSync(join(tmpdir(), 'journal-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'journal.jsonl');
  /** @param {object[]} list */
  const text = (list) => list.map((e) => `${JSON.stringify(e)}\n`).join('');
  writeFileSync(file, text(entries));
  // The command as found on PATH.
  copyFileSync(FAKE, join(dir, 'journalctl'));
  writeFileSync(join(dir, 'package.json'), '{"type":"module"}');
  chmodSync(join(dir, 'journalctl'), 0o755);
  const env = { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH}` };
  return {
    dir, file, env,
    add: (/** @type {object[]} */ ...more) => appendFileSync(file, text(more)),
    set: (/** @type {object[]} */ list) => writeFileSync(file, text(list)),
  };
}
const failures = (from, n) => Array.from({ length: n }, (_, i) => entry(from + i));

/**
 * @param {ReturnType<typeof fakeJournal>} journal
 * @param {SavedState | null} saved
 * @param {Partial<Parameters<typeof startLive>[0]> & { during?: () => Promise<void> }} [settings]
 */
async function run(journal, saved, { during, ...settings } = {}) {
  /** @type {{ events: string[], notices: string[], texts: string[], states: SavedState[] }} */
  const seen = { events: [], notices: [], texts: [], states: [] };
  const live = startLive({
    journal: { command: join(journal.dir, 'journalctl'), retryMs: 20 }, pollMs: 5, checkpointMs: 0,
    tap: ({ text }) => seen.texts.push(text),
    state: { saved, save: (s) => { seen.states.push(structuredClone(s)); } },
    sinks: [{
      name: 'recorder',
      onIncident: (e) => { if (e.type === 'opened' || e.type === 'escalated') seen.events.push(`${e.type} ${e.incident.severity} ${e.incident.ip ?? e.incident.subject}`); },
      onNotice: (m) => { seen.notices.push(m); },
    }],
    ...settings,
  });
  await Promise.race([live.ready, live.done]);
  await during?.();
  const result = await live.stop();
  return { ...seen, state: seen.states.at(-1) ?? saved, result };
}
/** @param {() => boolean} done */
async function until(done) {
  for (let i = 0; i < 400 && !done(); i++) await sleep(10);
}

test('live: starts at the end of the journal, reports an attack, and reads the rest at a stop', async (t) => {
  const journal = fakeJournal(t, failures(0, 20));
  const { events, texts } = await run(journal, null, {
    during: async () => {
      journal.add(...failures(100, 6));
      await sleep(150);
      journal.add(entry(110, { MESSAGE: ACCEPTED }));
    },
  });
  assert.equal(texts.length, 7, 'nothing from before the start, nothing left behind');
  assert.deepEqual(events, ['opened medium 198.51.100.23', 'escalated high 198.51.100.23']);
});

test('live: an attack across a restart is one attack, and nothing is missed or repeated', async (t) => {
  const journal = fakeJournal(t, [entry(-1000, { MESSAGE: 'x' })]);
  const first = await run(journal, null, { during: async () => { journal.add(...failures(0, 6)); await sleep(100); } });
  assert.deepEqual(first.events, ['opened medium 198.51.100.23']);
  journal.add(...failures(20, 3), entry(30, { MESSAGE: ACCEPTED }));
  const second = await run(journal, first.state);
  assert.equal(second.texts.length, 4);
  assert.deepEqual(second.events, ['escalated high 198.51.100.23']);
  assert.match(second.notices.join(), /carrying on in the journal, 1 incident still open/);
  const third = await run(journal, second.state);
  assert.deepEqual([third.texts, third.events], [[], []]);
});

test('live: entries from before the first start are not read again as if they had been', async (t) => {
  const journal = fakeJournal(t, failures(0, 20));
  const first = await run(journal, null, { during: async () => { journal.add(entry(100)); await sleep(100); } });
  const second = await run(journal, first.state, { during: async () => { journal.add(entry(101)); await sleep(100); } });
  assert.deepEqual(second.events, [], 'two failures are no attack');
  assert.match(second.notices.join(), /, 0 incidents still open/);
});

test('live: new entries are never read as old ones too, which would count them twice', async (t) => {
  // Killed before anything new was saved: the position is where it started.
  const journal = fakeJournal(t, [entry(-1000)]);
  const { states } = await run(journal, null, { during: async () => { journal.add(...failures(0, 3)); await sleep(100); } });
  const second = await run(journal, states[0]);
  assert.deepEqual([second.texts.length, second.events], [3, []], 'three failures, not six');
  // The clock was set back: by time, the saved entry comes before older ones.
  const back = fakeJournal(t, [entry(-1000)]);
  const before = await run(back, null, { during: async () => { back.add(entry(0), entry(-600)); await sleep(100); } });
  back.add(...failures(-500, 2));
  const after = await run(back, before.state);
  assert.deepEqual([after.texts.length, after.events.filter((e) => !e.includes('log itself'))], [2, []]);
  // Set back while it was down: the new entries come before the saved one by time.
  const down = fakeJournal(t, [entry(-1000)]);
  const saved = await run(down, null, { during: async () => { down.add(entry(0)); await sleep(100); } });
  down.add(...failures(-60, 3));
  const last = await run(down, saved.state);
  assert.deepEqual([last.texts.length, last.events.filter((e) => !e.includes('log itself'))], [3, []], 'four failures, not seven');
});

test('live: when the saved entry was cleaned up, it says so and reads what came after', async (t) => {
  const journal = fakeJournal(t, [entry(-1000)]);
  const first = await run(journal, null, { during: async () => { journal.add(...failures(0, 2)); await sleep(100); } });
  journal.set(failures(50, 8));
  const second = await run(journal, first.state);
  assert.equal(second.texts.length, 8);
  assert.deepEqual(second.events, ['opened medium 198.51.100.23']);
  assert.match(second.notices.join(), /entries .* may be missing/);
});

test('live: journalctl stopping by itself is reported, and no entry is lost', async (t) => {
  const journal = fakeJournal(t, [entry(-1000)]);
  const { texts, notices } = await run(journal, null, {
    during: async () => {
      journal.add(...failures(0, 3), { die: join(journal.dir, 'died') });
      await sleep(200);
      journal.add(...failures(10, 3));
      await sleep(300);
    },
  });
  assert.equal(texts.length, 6);
  assert.match(notices.join(), /journalctl stopped.*starting it again/);
});

test('live: a position saved from a file is not used for the journal, or the other way round', async (t) => {
  const journal = fakeJournal(t, failures(0, 3));
  const state = join(journal.dir, 'state.json');
  writeFileSync(state, JSON.stringify({ version: 1, log: '/var/log/auth.log', savedAt: 1, lastTime: 1, rules: {}, position: { inode: '1', tail: '', start: 0, offset: 0 } }));
  const result = spawnSync(process.execPath, [BIN, '--journal', '--follow', '--state', state], { env: journal.env, encoding: 'utf8' });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /state file .* is for \/var\/log\/auth.log, not/);
});

// --- Through the CLI ---

const cli = (journal, ...args) => spawnSync(process.execPath, [BIN, '--journal', ...args], { env: journal.env, encoding: 'utf8' });

test('cli: --journal analyzes what the journal holds', (t) => {
  const journal = fakeJournal(t, [...failures(0, 6), entry(10, { MESSAGE: ACCEPTED })]);
  const { status, stdout } = cli(journal, '--json');
  assert.equal(status, 1);
  const { source, incidents, stats } = JSON.parse(stdout);
  assert.deepEqual([source, stats.lines, incidents[0].ip, incidents[0].severity], ['systemd journal', 7, '198.51.100.23', 'high']);
});

test('cli: a journal that can not be read, or not all of it, is an error and not an all-clear', (t) => {
  const quiet = [entry(0, { MESSAGE: 'x' })];
  const cases = /** @type {[object[], RegExp][]} */ ([
    [[], /no login messages/],
    [[{ stderr: 'No journal files were opened due to insufficient permissions.', exit: 1 }], /systemd-journal group/],
    [[{ stderr: 'Hint: You are currently not seeing messages from other users and the system.' }, ...quiet], /systemd-journal group/],
    [[...quiet, { stderr: 'Failed to iterate through journal: Bad message', exit: 1 }], /Bad message/],
  ]);
  for (const [entries, message] of cases) {
    const journal = fakeJournal(t, entries);
    const db = join(journal.dir, 'runs.db');
    const { status, stdout, stderr } = cli(journal, '--db', db);
    assert.deepEqual([status, stdout], [2, ''], stderr);
    assert.match(stderr, message);
    if (entries.length > 0 && !stderr.includes('Bad')) {
      const live = cli(journal, '--follow');
      assert.equal(live.status, 2);
      assert.match(live.stderr, message);
    }
  }
  const missing = spawnSync(process.execPath, [BIN, '--journal'], { env: { PATH: '/nonexistent' }, encoding: 'utf8' });
  assert.equal(missing.status, 2);
  assert.match(missing.stderr, /journalctl .*not installed/);
});

test('cli: a missing auth.log points to the journal, also when waiting for it', async (t) => {
  const { dir } = fakeJournal(t);
  const once = spawnSync(process.execPath, [BIN, join(dir, 'auth.log')], { encoding: 'utf8' });
  assert.equal(once.status, 2);
  assert.match(once.stderr, /--journal/);
  const live = spawn(process.execPath, [BIN, '--follow', join(dir, 'auth.log')]);
  t.after(() => live.kill('SIGKILL'));
  let err = '';
  live.stderr.on('data', (c) => { err += c; });
  await until(() => err.includes('\n'));
  assert.match(err, /does not exist yet; waiting for it.*--journal/);
});

test('cli: --journal takes no log file and no --year', (t) => {
  const journal = fakeJournal(t);
  for (const extra of [['auth.log'], ['--year', '2026']]) assert.equal(cli(journal, ...extra).status, 2);
});

test('cli: SIGTERM stops it, saves the state, and leaves no journalctl behind', async (t) => {
  const journal = fakeJournal(t, [entry(-10)]);
  const state = join(journal.dir, 'state.json');
  // The fake fails if it is handed the webhook URL, which is none of its business.
  const env = { ...journal.env, DISCORD_WEBHOOK_URL: 'https://discord.com/api/webhooks/1/token' };
  const child = spawn(process.execPath, [BIN, '--journal', '--follow', '--json', '--state', state], { env });
  let out = '';
  child.stdout.on('data', (c) => { out += c; });
  let err = '';
  child.stderr.on('data', (c) => { err += c; });
  const closed = new Promise((resolve) => child.on('close', resolve));
  await until(() => { try { return readFileSync(state, 'utf8') !== ''; } catch { return false; } });
  journal.add(...failures(0, 6));
  await until(() => out.includes('"opened"'));
  child.kill('SIGTERM');
  assert.equal(await closed, 0, err);
  assert.match(out, /"opened"/);
  assert.equal(JSON.parse(readFileSync(state, 'utf8')).position.cursor, entry(5).__CURSOR);
  const left = spawnSync('pgrep', ['-f', join(journal.dir, 'journalctl')], { encoding: 'utf8' }).stdout;
  assert.equal(left, '');
});
