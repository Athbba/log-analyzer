// Restarting live mode with a saved state: nothing logged while it was down is
// missed, nothing already reported is reported again, an attack that spans the
// restart is still one attack, and what was learned is kept.

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { appendFileSync, copyFileSync, existsSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, truncateSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { createEngine } from '../src/core/engine.js';
import { createFollower } from '../src/io/follow.js';
import { startLive } from '../src/io/live.js';
import { loadState, saveState } from '../src/io/state.js';
import { openStore } from '../src/io/store.js';

/** @typedef {import('../src/io/state.js').SavedState & { position: import('../src/io/state.js').Position }} SavedState */

const BIN = fileURLToPath(new URL('../bin/analyze.js', import.meta.url));
const SAMPLE = readFileSync(new URL('../samples/auth.log', import.meta.url), 'utf8').trimEnd().split('\n');
const HOUR = 3600;

/** A line `seconds` after 2026-10-17 08:00. @param {number} seconds @param {string} msg */
const at = (seconds, msg) => `${new Date(Date.UTC(2026, 9, 17, 8) + seconds * 1000).toISOString().replace('Z', '+00:00')} web01 sshd[9]: ${msg}\n`;
const failure = (s, ip = '198.51.100.23', user = 'deploy') => at(s, `Failed password for ${user} from ${ip} port ${1000 + (s % 60_000)} ssh2`);
const login = (s, ip = '198.51.100.23', user = 'deploy') => at(s, `Accepted password for ${user} from ${ip} port ${1000 + (s % 60_000)} ssh2`);
const failures = (from, n, ip) => Array.from({ length: n }, (_, i) => failure(from + i, ip)).join('');

/** @param {import('node:test').TestContext} t */
function tempLog(t) {
  const dir = mkdtempSync(join(tmpdir(), 'resume-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'auth.log');
  writeFileSync(file, '');
  return file;
}

/**
 * One run of live mode over whatever is in the log, from start to clean stop.
 * @param {string} file
 * @param {SavedState | null} saved
 * @param {Partial<Parameters<typeof startLive>[0]> & { during?: () => Promise<void> }} [settings]
 */
async function run(file, saved, { during, ...settings } = {}) {
  /** @type {string[]} */
  const events = [];
  /** @type {string[]} */
  const notices = [];
  /** @type {string[]} */
  const texts = [];
  /** @type {SavedState[]} */
  const states = [];
  /** @type {import('../src/types.js').Finding[]} */
  const findings = [];
  const live = startLive({
    path: file, pollMs: 5, fromStart: true, checkpointMs: 0,
    tap: ({ text }) => texts.push(text),
    state: { saved, save: (s) => { states.push(/** @type {SavedState} */ (structuredClone(s))); } },
    sinks: [{
      name: 'recorder',
      onIncident: (e) => {
        if (e.finding) findings.push(e.finding);
        if (e.type === 'opened' || e.type === 'escalated') events.push(`${e.type} ${e.incident.severity} ${e.incident.ip ?? e.incident.subject}`);
      },
      onNotice: (m) => { notices.push(m); },
    }],
    ...settings,
  });
  await Promise.race([live.ready, live.done]);
  await during?.();
  const result = await live.stop();
  return { events, findings, notices, texts, states, state: states.at(-1) ?? saved, result };
}

// --- Nothing missed, nothing repeated ---

test('an attack logged while it was down is reported after the restart', async (t) => {
  const file = tempLog(t);
  appendFileSync(file, login(0, '10.0.1.5', 'alice'));
  const first = await run(file, null);
  assert.deepEqual(first.events, []);
  appendFileSync(file, failures(60, 6));
  const second = await run(file, first.state);
  assert.deepEqual(second.events, ['opened medium 198.51.100.23']);
  assert.equal(second.texts.length, 6, 'only the new lines count as read');
  assert.equal(second.result.lines, 6);
  assert.deepEqual([second.result.stats.lines, second.result.stats.failures, second.result.stats.successes], [6, 6, 0]);
});

test('without a saved state it starts at the end, as before', async (t) => {
  const file = tempLog(t);
  appendFileSync(file, failures(0, 6));
  const { events, texts } = await run(file, null, { fromStart: false });
  assert.deepEqual([events, texts], [[], []]);
});

test('an attack that spans the restart is counted as one, and not reported twice', async (t) => {
  const file = tempLog(t);
  appendFileSync(file, failures(0, 4));
  const first = await run(file, null);
  assert.deepEqual(first.events, [], 'four guesses are below the threshold');
  appendFileSync(file, failure(10));
  const second = await run(file, first.state);
  assert.deepEqual(second.events, ['opened medium 198.51.100.23']);
  const idle = await run(file, second.state);
  assert.deepEqual(idle.events, [], 'a restart alone reports nothing');
  assert.ok(idle.notices.some((n) => /1 incident still open/.test(n)), idle.notices.join('; '));
  appendFileSync(file, login(20));
  assert.deepEqual((await run(file, idle.state)).events, ['escalated high 198.51.100.23']);
});

test('restarting anywhere in the sample log gives the incidents of an uninterrupted run, each opened once', async (t) => {
  const settings = { year: 2026, idleMs: 90 * 24 * HOUR * 1000 };
  /** @param {string[]} events */
  const summary = (events) => {
    /** @type {Map<string, { opened: number, severity: string }>} */
    const seen = new Map();
    for (const [type, severity, ...where] of events.map((e) => e.split(' '))) {
      const entry = seen.get(where.join(' ')) ?? { opened: 0, severity };
      if (type === 'opened') entry.opened++;
      entry.severity = severity; // events come in order, and severity only rises
      seen.set(where.join(' '), entry);
    }
    return [...seen].sort(([a], [b]) => a.localeCompare(b));
  };
  const whole = tempLog(t);
  writeFileSync(whole, `${SAMPLE.join('\n')}\n`);
  const expected = summary((await run(whole, null, settings)).events);
  assert.equal(expected.length, 6);

  const attack = SAMPLE.findIndex((l) => l.includes('Accepted password for deploy from 198.51.100.23'));
  assert.ok(attack > 0);
  for (const cuts of [[1], [attack - 5], [attack], [attack + 1], [attack + 4], [300, 301, 700, 1100], [SAMPLE.length - 1]]) {
    const file = tempLog(t);
    /** @type {SavedState | null} */
    let state = null;
    const events = [];
    const texts = [];
    for (const [i, from] of [0, ...cuts].entries()) {
      appendFileSync(file, `${SAMPLE.slice(from, cuts[i]).join('\n')}\n`);
      const result = await run(file, state, settings);
      state = result.state;
      events.push(...result.events);
      texts.push(...result.texts);
    }
    assert.deepEqual(summary(events), expected, `restarted at ${cuts}`);
    assert.deepEqual(texts, SAMPLE, `every line read once, restarted at ${cuts}`);
  }
});

test('silence across the restart is still a gap in the log', async (t) => {
  const file = tempLog(t);
  appendFileSync(file, login(0, '10.0.1.5', 'alice'));
  const first = await run(file, null);
  appendFileSync(file, login(5 * HOUR, '10.0.1.5', 'alice'));
  assert.deepEqual((await run(file, first.state)).events, ['opened low the log itself']);
});

test('a line cut in half by the stop is read once, whole', async (t) => {
  const file = tempLog(t);
  const line = failure(5);
  appendFileSync(file, failure(0) + line.slice(0, 40));
  const first = await run(file, null);
  appendFileSync(file, line.slice(40));
  const second = await run(file, first.state);
  assert.deepEqual([...first.texts, ...second.texts], [failure(0).trim(), line.trim()]);
});

test('after a crash it carries on from the last checkpoint', async (t) => {
  const file = tempLog(t);
  const { states } = await run(file, null, {
    during: async () => {
      appendFileSync(file, failures(0, 3));
      await sleep(60);
      appendFileSync(file, failures(10, 3));
      await sleep(60);
    },
  });
  // As if killed after the first batch: the second is read again, nothing is lost.
  const crashed = states.find((s) => s.position.offset === failures(0, 3).length);
  assert.ok(crashed, 'saved while running, not only at the end');
  const after = await run(file, crashed);
  assert.equal(after.texts.join('\n'), failures(10, 3).trim());
  assert.deepEqual(after.events, ['opened medium 198.51.100.23']);
});

test('checkpoints are rate-limited, and skipped when nothing was read', async (t) => {
  const file = tempLog(t);
  const quiet = await run(file, null, { during: () => sleep(80) });
  assert.equal(quiet.states.length, 1);
  const busy = await run(file, null, {
    checkpointMs: 60_000,
    during: async () => { for (let i = 0; i < 5; i++) { appendFileSync(file, failure(i)); await sleep(20); } },
  });
  assert.equal(busy.states.length, 2, 'the first, and the one at shutdown');
});

test('a stop while still catching up does not move the saved position', async (t) => {
  const file = tempLog(t);
  appendFileSync(file, failures(0, 5000)); // several reads long
  const { state } = await run(file, null);
  assert.ok(state);
  const follower = createFollower(file, { pollMs: 5, resume: state, maxReadPerPoll: 64 * 1024 });
  let read = 0;
  for await (const item of follower.items()) {
    assert.equal(item.type, 'line');
    if (++read === 1) void follower.stop();
  }
  assert.ok(read < 5000, `${read} lines read`);
  assert.equal(await follower.position(), null, 'nothing to save, so the old state stays');
});

test('a position inside a line, after a truncation, is where the next line starts', async (t) => {
  const file = tempLog(t);
  const first = await run(file, null, {
    during: async () => {
      appendFileSync(file, failures(0, 2));
      await sleep(40);
      truncateSync(file, failure(0).length + 20);
      await sleep(40);
    },
  });
  assert.deepEqual([first.state?.position.start, first.state?.position.offset], [0, failure(0).length + 20]);
  appendFileSync(file, failure(5));
  assert.deepEqual((await run(file, first.state)).texts, [failure(5).trim()]);
});

// --- The log was rotated while it was down ---

/** Runs, changes the log with `rotate`, and returns what the next run read. */
async function across(t, rotate, before = failures(0, 3)) {
  const file = tempLog(t);
  appendFileSync(file, before);
  const first = await run(file, null);
  await rotate(file, () => sleep(15));
  return run(file, first.state);
}
const lines = (/** @type {string} */ text) => text.trim().split('\n');

test('rotation by rename: the rest of the old file, then the new one', async (t) => {
  const { texts, events, notices } = await across(t, async (file, step) => {
    appendFileSync(file, failure(10));
    renameSync(file, `${file}.1`);
    await step();
    writeFileSync(file, failure(20));
  });
  assert.deepEqual(texts, lines(failure(10) + failure(20)));
  assert.deepEqual(events, ['opened medium 198.51.100.23'], 'guesses on both sides of both boundaries add up');
  assert.ok(notices.some((n) => n.includes('auth.log.1')), notices.join('; '));
});

test('several rotations, the oldest compressed: every file in order', async (t) => {
  const { texts } = await across(t, async (file, step) => {
    appendFileSync(file, failure(10));
    writeFileSync(`${file}.2.gz`, gzipSync(readFileSync(file)));
    rmSync(file);
    await step();
    writeFileSync(`${file}.1`, failure(20));
    writeFileSync(`${file}.bak`, failure(99)); // not a rotated copy
    await step();
    writeFileSync(file, failure(30));
  });
  assert.deepEqual(texts, lines(failure(10) + failure(20) + failure(30)));
});

test('copytruncate: found again in the copy, even if the log has grown past the old position', async (t) => {
  for (const after of [failure(20), failures(20, 30)]) {
    const { texts, events } = await across(t, async (file) => {
      appendFileSync(file, failure(10));
      copyFileSync(file, `${file}.1`);
      truncateSync(file, 0);
      appendFileSync(file, after);
    });
    assert.deepEqual(texts, lines(failure(10) + after));
    assert.deepEqual(events, ['opened medium 198.51.100.23'], 'no tampering');
  }
});

test('a rotated copy it cannot read is named, not skipped in silence', async (t) => {
  const { texts, notices } = await across(t, async (file, step) => {
    renameSync(file, `${file}.3`);
    await step();
    writeFileSync(`${file}.2.xz`, 'xz data');
    await step();
    writeFileSync(`${file}.1.gz`, gzipSync(failures(20, 500)).subarray(0, 300)); // cut off
    await step();
    writeFileSync(file, failure(900));
  });
  assert.equal(texts.at(-1), failure(900).trim());
  for (const name of ['auth.log.2.xz', 'auth.log.1.gz']) assert.ok(notices.some((n) => n.includes(name)), `${name}: ${notices.join('; ')}`);
});

test('a rotation while it is still reading the rotated copies loses nothing', async (t) => {
  const file = tempLog(t);
  appendFileSync(file, failures(0, 3));
  const { state } = await run(file, null);
  appendFileSync(file, failure(10));
  renameSync(file, `${file}.1`);
  await sleep(15);
  writeFileSync(file, failure(20));
  assert.ok(state);
  const follower = createFollower(file, { pollMs: 5, resume: state });
  const texts = [];
  for await (const item of follower.items()) {
    if (item.type === 'resumed') {
      renameSync(`${file}.1`, `${file}.2`);
      renameSync(file, `${file}.1`);
      writeFileSync(file, failure(30));
    }
    if (item.type === 'line') texts.push(item.text);
    if (item.type === 'idle') void follower.stop();
  }
  assert.deepEqual(texts, lines(failures(0, 3) + failure(10) + failure(20) + failure(30)));
});

// --- The saved position is gone ---

test('if the saved position is nowhere to be found, the log is read from its start, and says so', async (t) => {
  const { texts, events, notices } = await across(t, async (file) => {
    rmSync(file);
    writeFileSync(`${file}.new`, failures(50, 5)); // a new inode, longer than the old position
    renameSync(`${file}.new`, file);
  });
  assert.deepEqual(texts, lines(failures(50, 5)));
  assert.deepEqual(events, ['opened medium 198.51.100.23']);
  assert.ok(notices.some((n) => /saved position/.test(n)), notices.join('; '));
});

test('a log emptied in place while it was down, with no rotated copy since, is tampering', async (t) => {
  const { events, texts, findings } = await across(t, async (file) => {
    writeFileSync(`${file}.1`, 'an older rotation\n');
    utimesSync(`${file}.1`, new Date(2020, 1, 1), new Date(2020, 1, 1));
    truncateSync(file, 0);
    appendFileSync(file, login(100, '10.0.1.5', 'alice'));
  });
  assert.deepEqual(events, ['opened high the log itself']);
  assert.equal(texts.length, 1);
  assert.equal(findings[0].time, Date.UTC(2026, 9, 17, 8, 0, 2), 'dated by the last line read before');
});

test('if the log did rotate meanwhile, a shorter one is not tampering, even with the old copy gone', async (t) => {
  const { events, notices } = await across(t, async (file, step) => {
    await step();
    writeFileSync(`${file}.1`, failures(50, 2)); // a later rotation; the one with the position was deleted
    truncateSync(file, 0);
    appendFileSync(file, login(100, '10.0.1.5', 'alice'));
  });
  assert.deepEqual(events, []);
  assert.ok(notices.some((n) => /saved position/.test(n)), notices.join('; '));
});

test('history is re-read up to a limit, never taking the rest of a cut line for a line', async (t) => {
  // The cut lands on a username that looks like a line of its own. Counting it
  // would make five guesses out of four.
  const rest = at(9, 'Failed password for deploy from 198.51.100.23 port 7 ssh2');
  const recent = failures(10, 3);
  for (const cutAt of [-1, 0, 1]) {
    const file = tempLog(t);
    appendFileSync(file, at(1, `Failed password for invalid user ${rest.trim()}`) + recent);
    const first = await run(file, null);
    appendFileSync(file, failure(20));
    const { events, texts } = await run(file, first.state, { maxReplay: recent.length + rest.length + cutAt });
    assert.deepEqual([events, texts.length], [[], 1], `cut at ${cutAt}`);
    appendFileSync(file, failure(21));
    // The three lines after it do count.
    const again = await run(file, first.state, { maxReplay: recent.length + rest.length + cutAt });
    assert.deepEqual(again.events, ['opened medium 198.51.100.23']);
  }
});

// --- What was learned ---

test('known networks survive a restart, though the logs they came from are gone', async (t) => {
  const file = tempLog(t);
  const day = 24 * HOUR;
  // Two days of alice at the office, longer than the 24 h of learning.
  appendFileSync(file, [0, 1, 2].map((d) => login(d * day, '10.0.1.5', 'alice')).join(''));
  const settings = { options: { tampering: { enabled: false } } };
  const first = await run(file, null, settings);
  rmSync(file);
  writeFileSync(file, login(2 * day + HOUR, '10.0.1.5', 'alice') + login(2 * day + 2 * HOUR, '203.0.113.50', 'alice'));
  const state = JSON.parse(JSON.stringify(first.state)); // as from the file
  assert.deepEqual((await run(file, state, settings)).events, ['opened medium 203.0.113.50']);
  // Without it, the next 24 hours only learn.
  assert.deepEqual((await run(file, null, settings)).events, []);
  // Networks saved at another size say nothing about these: learn again, and say so.
  const resized = await run(file, state, { options: { tampering: { enabled: false }, newSource: { prefixV4: 16 } } });
  assert.deepEqual(resized.events, []);
  assert.ok(resized.notices.some((n) => /new-source/.test(n)), resized.notices.join('; '));
});

test('re-reading old logins does not make a known network look unused', () => {
  const day = 86_400_000;
  const event = (d, ip, type = 'success') => /** @type {any} */ ({ type, time: d * day + 12 * 3_600_000, host: 'h', pid: 1, line: 1, ip, user: 'alice', invalidUser: false, method: 'password', count: 1 });
  const before = createEngine();
  for (const e of [event(0, '10.0.1.5'), event(80, '10.0.1.5'), event(85, '10.0.2.5')]) before.push(e);
  const after = createEngine();
  assert.deepEqual(after.restore(JSON.parse(JSON.stringify(before.save()))), []);
  after.push(event(0, '10.0.1.5')); // read again
  // Networks are forgotten after 90 days. Three events confirm the date.
  for (let i = 0; i < 3; i++) after.push(event(100, '192.0.2.1', 'failure'));
  after.push(event(100, '10.0.1.5'));
  assert.deepEqual(after.findings().filter((f) => f.rule === 'new-source'), []);
});

// --- Storage ---

test('--db: an incident carried over from before the restart is stored with its earlier findings', async (t) => {
  const file = tempLog(t);
  appendFileSync(file, failure(0) + login(5));
  const first = await run(file, null);
  assert.deepEqual(first.events, ['opened low 198.51.100.23']);
  appendFileSync(file, failures(1.5 * HOUR, 6));
  const store = openStore(':memory:');
  t.after(() => store.close());
  const id = store.beginRun({ source: file, mode: 'follow', options: {} });
  await run(file, first.state, { tap: store.tap(id, 64), sinks: [{ name: 'sqlite', onIncident: (e) => store.saveLiveEvent(id, e) }] });
  store.flush();
  const rows = (/** @type {string} */ sql) => store.db.prepare(sql).all().map((r) => Object.values(r).join(' '));
  assert.deepEqual(rows('SELECT ip, severity, closed FROM incidents'), ['198.51.100.23 medium 1']);
  assert.deepEqual(rows('SELECT rule, severity FROM findings ORDER BY rule'), ['brute-force medium', 'possible-breach low']);
  assert.deepEqual(rows('SELECT COUNT(*) FROM lines'), ['6']);
});

// --- The state file ---

test('the state file is private, replaced whole, and holds no log lines', async (t) => {
  const file = tempLog(t);
  appendFileSync(file, failures(0, 3));
  const path = `${file}-state.json`.replace('auth.log', 'live');
  const { state } = await run(file, null);
  assert.ok(state);
  saveState(path, state);
  saveState(path, state);
  assert.deepEqual(loadState(path, file), state);
  if (process.platform !== 'win32') assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.equal(existsSync(`${path}.tmp`), false);
  assert.doesNotMatch(readFileSync(path, 'utf8'), /Failed password/);
  assert.equal(loadState(`${path}.missing`, file), null);
});

test('a state file that is damaged, from another version, or for another log is refused', async (t) => {
  const file = tempLog(t);
  const path = file.replace('auth.log', 'state.json');
  const { state } = await run(file, null);
  const bad = {
    'not JSON': '{"version": 1',
    'another version': JSON.stringify({ ...state, version: 99 }),
    'a negative offset': JSON.stringify({ ...state, position: { ...state?.position, offset: -1 } }),
    'a start after the offset': JSON.stringify({ ...state, position: { ...state?.position, start: 5 } }),
    'no position': JSON.stringify({ ...state, position: undefined }),
    null: 'null',
  };
  for (const [name, text] of Object.entries(bad)) {
    writeFileSync(path, text);
    assert.throws(() => loadState(path, file), /state file/, name);
  }
  writeFileSync(path, JSON.stringify(state));
  assert.throws(() => loadState(path, `${file}2`), /is for .*auth\.log/);
});

test('live mode keeps running when the state cannot be saved, and says so once', async (t) => {
  const file = tempLog(t);
  const { events, notices } = await run(file, null, {
    state: { saved: null, save: () => { throw new Error('disk full'); } },
    during: async () => {
      appendFileSync(file, failures(0, 3));
      await sleep(30);
      appendFileSync(file, failures(10, 3));
      await sleep(30);
    },
  });
  assert.deepEqual(events, ['opened medium 198.51.100.23']);
  assert.equal(notices.filter((n) => n.includes('disk full')).length, 1, notices.join('; '));
});

test('CLI: --state is checked before anything is followed', (t) => {
  const file = tempLog(t);
  const cli = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', timeout: 10_000 });
  const state = file.replace('auth.log', 'state.json');
  const alone = cli('--state', state, file);
  assert.deepEqual([alone.status, /--state only makes sense with --follow/.test(alone.stderr)], [2, true]);
  // It would pass for a rotated copy, whose age tells rotation from tampering.
  const clash = cli('--follow', '--state', `${file}.state`, file);
  assert.deepEqual([clash.status, /rotated copy/.test(clash.stderr)], [2, true], clash.stderr);
  const nowhere = cli('--follow', '--state', file.replace('auth.log', 'no/state.json'), file);
  assert.deepEqual([nowhere.status, /can't write/.test(nowhere.stderr)], [2, true], nowhere.stderr);
  writeFileSync(state, 'junk');
  const junk = cli('--follow', '--state', state, file);
  assert.deepEqual([junk.status, /state file .* delete it/s.test(junk.stderr)], [2, true], junk.stderr);
});

test('CLI: killed or stopped, --follow --state picks up what it missed', { skip: process.platform === 'win32' && 'Windows has no catchable SIGTERM' }, async (t) => {
  const file = tempLog(t);
  const state = file.replace('auth.log', 'state.json');
  /** @param {'SIGTERM' | 'SIGKILL'} signal @param {(out: () => string) => Promise<void>} during */
  const session = async (signal, during) => {
    const child = spawn(process.execPath, [BIN, '--follow', '--json', '--state', state, file], { cwd: join(file, '..') });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.stderr.on('data', (d) => { out += d; });
    const exited = new Promise((resolve) => child.on('exit', resolve));
    await during(() => out);
    child.kill(signal);
    await exited;
    return out;
  };
  /** @param {() => boolean} ready */
  const until = async (ready) => { for (let i = 0; !ready() && i < 100; i++) await sleep(100); };
  await session('SIGKILL', () => until(() => existsSync(state)));
  appendFileSync(file, failures(0, 6));
  const second = await session('SIGTERM', (out) => until(() => out().includes('"opened"')));
  assert.match(second, /"event":"opened"/);
  assert.match(second, /stopped after 6 lines/);
  appendFileSync(file, login(20));
  const third = await session('SIGTERM', (out) => until(() => out().includes('"escalated"')));
  assert.match(third, /"event":"escalated"/);
  assert.doesNotMatch(third, /"event":"opened"/);
  assert.match(third, /stopped after 1 line/);
});
