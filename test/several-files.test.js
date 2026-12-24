// Several log files in one run: put in order of time whatever order they are
// given in, read as one log, and never silently incomplete.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { openStore } from '../src/io/store.js';

const BIN = fileURLToPath(new URL('../bin/analyze.js', import.meta.url));
const SAMPLE = readFileSync(new URL('../samples/auth.log', import.meta.url), 'utf8').trimEnd().split('\n');

/** @param {string} when  "Sep  7 09:00:00" @param {string} [text] */
const line = (when, text = 'Failed password for deploy from 198.51.100.23 port 5 ssh2') => `${when} web01 sshd[1]: ${text}\n`;

/** @param {import('node:test').TestContext} t @param {Record<string, string | Buffer>} files */
function inDir(t, files) {
  const dir = mkdtempSync(join(tmpdir(), 'several-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const [name, content] of Object.entries(files)) writeFileSync(join(dir, name), content);
  return {
    dir,
    run: (/** @type {string[]} */ ...args) => spawnSync(process.execPath, [BIN, ...args], { cwd: dir, encoding: 'utf8' }),
  };
}

test('a log split by logrotate gives the incidents of the whole one, in any order', (t) => {
  const part = (/** @type {number} */ from, /** @type {number} */ to) => `${SAMPLE.slice(from, to).join('\n')}\n`;
  const third = Math.floor(SAMPLE.length / 3);
  const { run } = inDir(t, {
    whole: part(0, SAMPLE.length),
    'auth.log.2.gz': gzipSync(part(0, third)), 'auth.log.1': part(third, 2 * third), 'auth.log': part(2 * third, SAMPLE.length),
  });
  const whole = JSON.parse(run('whole', '--json', '--year', '2026').stdout);
  for (const order of [['auth.log.2.gz', 'auth.log.1', 'auth.log'], ['auth.log', 'auth.log.1', 'auth.log.2.gz']]) {
    const { stdout, status } = run(...order, '--json', '--year', '2026');
    const result = JSON.parse(stdout);
    assert.equal(status, 1);
    assert.deepEqual([result.incidents, result.stats], [whole.incidents, whole.stats]);
    assert.deepEqual(result.files, [
      { name: 'auth.log.2.gz', firstLine: 1, lines: third },
      { name: 'auth.log.1', firstLine: third + 1, lines: third },
      { name: 'auth.log', firstLine: 2 * third + 1, lines: SAMPLE.length - 2 * third },
    ]);
  }
});

test('an attack across a rotation is one attack', (t) => {
  const { run } = inDir(t, {
    'auth.log.1': [0, 1, 2].map((s) => line(`Sep  7 09:00:0${s}`)).join(''),
    'auth.log': [3, 4, 5].map((s) => line(`Sep  7 09:00:0${s}`)).join(''),
  });
  assert.equal(JSON.parse(run('auth.log', '--json').stdout).incidents.length, 0);
  assert.equal(JSON.parse(run('auth.log', 'auth.log.1', '--json').stdout).incidents[0].findings[0].attempts, 6);
});

test('files without a year are ordered across New Year, by when they were last written', (t) => {
  // Months in an order that no single guess of the year gives, on any day.
  const { dir, run } = inDir(t, { a: line('Jun  5 09:00:00'), b: line('Mar  2 09:00:00'), c: line('Feb  9 09:00:00') });
  for (const [name, when] of [['a', '2022-06-06'], ['b', '2023-03-03'], ['c', '2024-02-10']]) utimesSync(join(dir, name), new Date(when), new Date(when));
  assert.deepEqual(JSON.parse(run('c', 'b', 'a', '--json').stdout).files.map((f) => f.name), ['a', 'b', 'c']);
});

test('the last line of a file without a newline is not joined to the next file', (t) => {
  const { run } = inDir(t, { 1: line('Sep  7 09:00:00').trimEnd(), 2: line('Sep  7 09:00:01') });
  assert.equal(JSON.parse(run('1', '2', '--json').stdout).stats.failures, 2);
});

test('one file that can not be read fails the whole run, by name', (t) => {
  const good = line('Sep  7 09:00:00');
  const { dir, run } = inDir(t, { good, garbage: 'not a log\n'.repeat(3), cut: gzipSync(good.repeat(500)).subarray(0, 40), empty: '' });
  for (const [bad, message] of /** @type {const} */ ([
    ['garbage', /garbage.*recognized syslog format/], ['missing', /missing.*no such file/], ['cut', /cut.*unexpected end of file/],
  ])) {
    const { status, stdout, stderr } = run('good', bad, '--db', 'runs.db');
    assert.deepEqual([status, stdout], [2, ''], bad);
    assert.match(stderr, message);
  }
  const db = openStore(join(dir, 'runs.db'));
  t.after(() => db.close());
  assert.equal(db.db.prepare('SELECT COUNT(*) AS n FROM runs').get()?.n, 0, 'no half-stored run');
  // logrotate leaves empty files behind; that is no error.
  assert.equal(run('good', 'empty').status, 0);
  assert.equal(run('empty').status, 0);
});

test('the same lines twice are an error, not twice as many attacks', (t) => {
  const log = line('Sep  7 09:00:00') + line('Sep  7 09:00:01');
  const { run } = inDir(t, { 'auth.log.1': log, 'auth.log.1.gz': gzipSync(log), other: line('Sep  8 09:00:00') });
  for (const files of [['auth.log.1', 'other', 'auth.log.1.gz'], ['other', 'other'], ['other', './other']]) {
    const { status, stderr } = run(...files);
    assert.equal(status, 2, files.join());
    assert.match(stderr, /same first line/);
  }
});

test('several files go with neither stdin, --follow nor --journal', (t) => {
  const { run } = inDir(t, { a: line('Sep  7 09:00:00'), b: line('Sep  7 09:00:01') });
  for (const args of [['a', '-'], ['--follow', 'a', 'b'], ['--journal', 'a', 'b']]) assert.equal(run(...args).status, 2, args.join());
});

test('the report says which lines came from which file, with names made safe', (t) => {
  const { run } = inDir(t, { 'a\x1b[31m': line('Sep  7 09:00:00'), b: line('Sep  7 09:00:01') + line('Sep  7 09:00:02') });
  const { stdout } = run('b', 'a\x1b[31m');
  assert.match(stdout, /SSH auth log analysis: a\\x1b\[31m … b \(2 files\)\n/);
  assert.match(stdout, /\n {2}from line 1 +a\\x1b\[31m\n {2}from line 2 +b\n/);
});
