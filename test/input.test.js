// What the CLI does with input that isn't a plain, readable log.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import { gunzipIfNeeded } from '../src/io/gunzip.js';

const BIN = fileURLToPath(new URL('../bin/analyze.js', import.meta.url));
const SAMPLE = readFileSync(new URL('../samples/auth.log', import.meta.url));
const cli = (args, input) => spawnSync(process.execPath, [BIN, ...args], { input, encoding: 'utf8' });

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
