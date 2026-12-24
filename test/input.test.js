// What the CLI does with input that isn't a plain, readable log: compressed
// files are read, and input nothing could be read from is an error. Neither
// may ever come out as "No suspicious activity found."

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { gunzipIfNeeded } from '../src/io/gunzip.js';
import { openStore } from '../src/io/store.js';

const BIN = fileURLToPath(new URL('../bin/analyze.js', import.meta.url));
const SAMPLE = readFileSync(new URL('../samples/auth.log', import.meta.url));
const cli = (args, input) => spawnSync(process.execPath, [BIN, ...args], { input, encoding: 'utf8' });
const OK = 'Sep  7 09:00:00 web01 sshd[1]: Accepted publickey for alice from 10.0.1.23 port 5 ssh2\n';

/** @param {import('node:test').TestContext} t @param {string} name @param {Buffer | string} content */
function tempFile(t, name, content) {
  const dir = mkdtempSync(join(tmpdir(), 'input-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, name);
  writeFileSync(file, content);
  return file;
}

/** @param {AsyncIterable<Buffer | string>} stream */
async function readAll(stream) {
  const chunks = [];
  for await (const chunk of stream) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks).toString();
}

/** @param {Buffer} bytes @param {number} size */
async function* chunksOf(bytes, size) {
  for (let i = 0; i < bytes.length; i += size) yield bytes.subarray(i, i + size);
}

// --- Compressed logs ---

test('a gzipped log gives the same incidents as the plain one, from a file or stdin', (t) => {
  const incidents = (/** @type {ReturnType<typeof cli>} */ { stdout }) => JSON.parse(stdout).incidents;
  const plain = cli(['-', '--json', '--year', '2026'], SAMPLE);
  // Recognized by content, not by name: rotated logs get renamed.
  const file = cli([tempFile(t, 'auth.log.2', gzipSync(SAMPLE)), '--json', '--year', '2026']);
  const stdin = cli(['-', '--json', '--year', '2026'], gzipSync(SAMPLE));
  assert.deepEqual([file.status, stdin.status], [1, 1]);
  assert.deepEqual(incidents(file), incidents(plain));
  assert.deepEqual(incidents(stdin), incidents(plain));
});

test('gzip is recognized when chunks split its first bytes, and several gzip members are all read', async () => {
  const joined = Buffer.concat([gzipSync('one\n'), gzipSync('two\n')]);
  assert.equal(await readAll(gunzipIfNeeded(chunksOf(joined, 1))), 'one\ntwo\n');
});

test('anything that is not gzip passes through unchanged, however short', async () => {
  for (const text of ['', 'x', '\x1f', '\x1fplain', 'plain text\n']) {
    assert.equal(await readAll(gunzipIfNeeded(chunksOf(Buffer.from(text), 1))), text);
  }
});

test('a cut-off gzip file is an error, not a report on the part that could be read', (t) => {
  const zipped = gzipSync(SAMPLE);
  const { status, stdout, stderr } = cli([tempFile(t, 'auth.log.gz', zipped.subarray(0, zipped.length / 2))]);
  assert.equal(status, 2);
  assert.equal(stdout, '');
  assert.match(stderr, /can't read .*auth\.log\.gz: unexpected end of file/);
});

// --- Input nothing could be read from ---

test('input with no recognized line is an error in every output mode', () => {
  const inputs = { 'another format': 'hello\nworld\n', 'one oversized line': 'x'.repeat(10_000), 'xz data': Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0, 10, 1, 2]), 'a zero-filled log': Buffer.alloc(4096) };
  for (const [name, input] of Object.entries(inputs)) {
    for (const args of [['-'], ['-', '--json']]) {
      const { status, stdout, stderr } = cli(args, input);
      assert.equal(status, 2, name);
      assert.equal(stdout, '', name);
      assert.match(stderr, /can't analyze stdin: no line is in a recognized syslog format/, name);
    }
  }
});

test('an empty log is not an error: logrotate leaves one behind', () => {
  assert.equal(cli(['-'], '').status, 0);
  assert.equal(cli(['-'], '\n\n').status, 0);
});

test('a failed run leaves nothing in the --db file that would look like a clean one', (t) => {
  const db = tempFile(t, 'unused', '').replace(/unused$/, 'runs.db');
  assert.equal(cli(['-', '--db', db], 'hello\nworld\n').status, 2);
  assert.equal(cli(['-', '--db', db], gzipSync(SAMPLE).subarray(0, 4000)).status, 2);
  const store = openStore(db, { readOnly: true });
  t.after(() => store.close());
  for (const table of ['runs', 'lines', 'events']) {
    assert.deepEqual({ ...store.db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() }, { n: 0 }, table);
  }
});

test('the all-clear says so when part of the log could not be read', () => {
  assert.match(cli(['-'], OK).stdout, /^No suspicious activity found\.$/m);
  for (const bad of ['garbage\n', `${'x'.repeat(10_000)}\n`]) {
    const { status, stdout } = cli(['-'], OK + bad);
    assert.equal(status, 0);
    assert.match(stdout, /^No suspicious activity found in the lines that could be read\.$/m);
  }
});
