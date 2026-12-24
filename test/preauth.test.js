// Connections that end before login. On a server that only accepts keys, sshd
// at its default LogLevel writes no "Failed …" line for a real account: the
// line that ends the connection is the only trace of the attempt. On a server
// that accepts passwords the same line follows a "Failed …" line and must not
// be counted again.

import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { test } from 'node:test';
import { MAX_CONNECTIONS, createParser } from '../src/core/parse.js';
import { analyzeStream } from '../src/io/analyze-stream.js';
import { startLive } from '../src/io/live.js';

const IP = '203.0.113.9';
/** @param {number} seconds */
const at = (seconds) => new Date(Date.UTC(2026, 0, 10, 10) + seconds * 1000).toISOString().replace('.000Z', '+00:00');
/** @param {number} seconds @param {number} pid @param {string} msg */
const sshd = (seconds, pid, msg) => `${at(seconds)} web01 sshd[${pid}]: ${msg}`;

/** @param {string[]} lines @returns {any[]} */
function parse(lines) {
  const parser = createParser({ year: 2026, now: 0 });
  return lines.flatMap((line, i) => parser.parse(line, i + 1) ?? []);
}
/** @param {string[]} lines */
const attempts = (lines) => parse(lines).map((e) => [e.type, e.user, e.ip, e.invalidUser, e.method, e.count]);
/** @param {string[]} lines */
async function findings(lines) {
  const { incidents } = await analyzeStream(Readable.from([lines.join('\n')]));
  return incidents.flatMap((i) => i.findings.map((f) => `${f.rule}:${f.severity}`));
}

// --- What counts ---

test('a connection that ends before login, with no "Failed" line, is one failed login', () => {
  assert.deepEqual(attempts([
    sshd(1, 1, `Connection closed by authenticating user root ${IP} port 4001 [preauth]`),
    sshd(2, 2, `Connection reset by authenticating user root ${IP} port 4002 [preauth]`),
    sshd(3, 3, `Received disconnect from ${IP} port 4003:11: Bye Bye [preauth]`),
    sshd(3, 3, `Disconnected from authenticating user root ${IP} port 4003 [preauth]`),
    sshd(4, 4, `Invalid user admin from ${IP} port 4004`),
    sshd(4, 4, `Connection closed by invalid user admin ${IP} port 4004 [preauth]`),
    sshd(5, 5, 'Connection closed by authenticating user root 2001:db8::7 port 4005 [preauth]'),
  ]), [
    ['failure', 'root', IP, false, 'preauth', 1],
    ['failure', 'root', IP, false, 'preauth', 1],
    ['failure', 'root', IP, false, 'preauth', 1],
    ['failure', 'admin', IP, true, 'preauth', 1],
    ['failure', 'root', '2001:db8::7', false, 'preauth', 1],
  ]);
});

test('running out of attempts is one failed login, not one per line about it', () => {
  assert.deepEqual(attempts([
    sshd(1, 1, `error: maximum authentication attempts exceeded for root from ${IP} port 4001 ssh2 [preauth]`),
    sshd(1, 1, `Disconnecting authenticating user root ${IP} port 4001: Too many authentication failures [preauth]`),
    sshd(2, 2, `error: maximum authentication attempts exceeded for invalid user pi from ${IP} port 4002 ssh2 [preauth]`),
    sshd(2, 2, `Connection closed by invalid user pi ${IP} port 4002 [preauth]`),
  ]), [['failure', 'root', IP, false, 'preauth', 1], ['failure', 'pi', IP, true, 'preauth', 1]]);
});

// --- What must not be counted (again) ---

test('a connection with a "Failed" line is not counted again when it ends', () => {
  const failed = `Failed password for root from ${IP} port 4001 ssh2`;
  assert.deepEqual(attempts([
    sshd(1, 1, failed),
    sshd(5, 1, `message repeated 2 times: [ ${failed}]`),
    sshd(6, 1, `error: maximum authentication attempts exceeded for root from ${IP} port 4001 ssh2 [preauth]`),
    sshd(6, 1, `Connection closed by authenticating user root ${IP} port 4001 [preauth]`),
  ]).map((e) => e[5]), [1, 2]);
});

test('connections are told apart, even interleaved or reusing a port', () => {
  assert.deepEqual(attempts([
    sshd(1, 1, `Failed password for root from ${IP} port 4001 ssh2`),
    sshd(2, 2, `Connection closed by authenticating user root ${IP} port 4002 [preauth]`),
    sshd(3, 1, `Connection closed by authenticating user root ${IP} port 4001 [preauth]`),
    sshd(4, 3, `Connection closed by authenticating user root ${IP} port 4001 [preauth]`),
  ]).map((e) => e[4]), ['password', 'preauth', 'preauth']);
});

test('the same address and port on another host, or after a login, is another connection', () => {
  const failed = `Failed password for root from ${IP} port 4001 ssh2`;
  const closed = `Connection closed by authenticating user root ${IP} port 4001 [preauth]`;
  assert.deepEqual(attempts([
    sshd(1, 1, failed),
    sshd(2, 1, closed).replace('web01', 'web02'),
  ]).map((e) => e[4]), ['password', 'preauth']);
  assert.deepEqual(attempts([
    sshd(1, 1, failed),
    sshd(2, 1, `Accepted password for root from ${IP} port 4001 ssh2`),
    sshd(300, 2, closed),
  ]).map((e) => e[4]), ['password', 'password', 'preauth']);
});

test('ends of connections that never tried to log in, or did log in, are not failures', () => {
  assert.deepEqual(attempts([
    sshd(1, 1, `Connection closed by ${IP} port 4001 [preauth]`),
    sshd(2, 2, `Connection reset by ${IP} port 4002`),
    sshd(3, 3, `Unable to negotiate with ${IP} port 4003: no matching key exchange method found. Their offer: x [preauth]`),
    sshd(4, 4, `Disconnected from user alice ${IP} port 4004`),
    sshd(5, 5, `Connection closed by user alice ${IP} port 4005`),
  ]), []);
});

test('the recorded lab log, where every guess has a "Failed" line, gains no failures', () => {
  const lines = readFileSync(new URL('./fixtures/lab/auth.log', import.meta.url), 'utf8').split('\n');
  assert.deepEqual(parse(lines).filter((e) => e.method === 'preauth'), []);
});

// --- Hostile usernames ---

test('a username cannot spoof the address of a connection that ends', () => {
  const user = 'x 10.0.1.23 port 22 [preauth]';
  assert.deepEqual(attempts([
    sshd(1, 1, `Connection closed by invalid user ${user} ${IP} port 4001 [preauth]`),
    sshd(2, 2, `error: maximum authentication attempts exceeded for invalid user a from 10.0.1.23 port 22 ssh2 from ${IP} port 4002 ssh2 [preauth]`),
    // The reason quotes a second username, after the address: where the address
    // is can't be told, so the line is not used.
    sshd(3, 3, `Disconnecting invalid user a ${IP} port 4003: Change of username or service not allowed: (a,ssh-connection) -> (b 10.0.1.23 port 22 [preauth]`),
  ]).map((e) => [e[1], e[2]]), [[user, IP], ['a from 10.0.1.23 port 22 ssh2', IP]]);
});

test('memory for open connections is capped, and forgets connections whose end was never logged', () => {
  const flood = createParser({ year: 2026, now: 0 });
  for (let i = 0; i < MAX_CONNECTIONS + 500; i++) {
    flood.parse(sshd(1, i, `Failed password for root from 10.${i >> 16}.${(i >> 8) & 255}.${i & 255} port 4001 ssh2`), i + 1);
  }
  assert.equal(flood.size(), MAX_CONNECTIONS);
  assert.deepEqual(flood.health.evicted, { 'parser: open connections': 500 });

  const slow = createParser({ year: 2026, now: 0 });
  for (let i = 0; i < 5000; i++) slow.parse(sshd(i * 60, i, `Failed password for root from ${IP} port ${i} ssh2`), i + 1);
  assert.ok(slow.size() <= 300, `${slow.size()} connections remembered`);
  assert.deepEqual(slow.health.evicted, {});
});

test('dropped connection state is reported with the run, from a file and live', async (t) => {
  const lines = Array.from({ length: MAX_CONNECTIONS + 1 }, (_, i) => sshd(1, i, `Failed password for root from ${IP} port ${i} ssh2`));
  const { health } = await analyzeStream(Readable.from([lines.join('\n')]));
  assert.equal(health.evicted['parser: open connections'], 1);

  const dir = mkdtempSync(join(tmpdir(), 'preauth-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'auth.log');
  writeFileSync(path, `${lines.join('\n')}\n`);
  const live = await startLive({ path, sinks: [], fromStart: true, pollMs: 5 }).stop();
  assert.equal(live.lines, lines.length);
  assert.equal(live.health['parser: open connections'], 1);
});

// --- What the rules make of it ---

/** @param {number} n @param {string} user */
const closed = (n, user = 'root') => Array.from({ length: n }, (_, i) => sshd(i, i, `Connection closed by authenticating user ${user} ${IP} port ${4000 + i} [preauth]`));

test('guessing at a key-only server is a brute force, and a login after it a high breach', async () => {
  assert.deepEqual(await findings(closed(5)), ['brute-force:medium']);
  const after = await findings([...closed(5), sshd(60, 99, `Accepted publickey for root from ${IP} port 4999 ssh2: ED25519 SHA256:abc`)]);
  assert.deepEqual(after, ['brute-force:high', 'possible-breach:high']);
});

test('one aborted connection and then a login is not worth a finding', async () => {
  // ssh-copy-id does this every time: it tries the key, then asks for the
  // password. So does anyone who presses Ctrl+C at the prompt and reconnects.
  const login = sshd(60, 99, `Accepted password for alice from ${IP} port 4999 ssh2`);
  assert.deepEqual(await findings([...closed(1, 'alice'), login]), []);
  // With a wrong password in between it is the usual low finding.
  assert.deepEqual(await findings([...closed(1, 'alice'), sshd(30, 50, `Failed password for alice from ${IP} port 4500 ssh2`), login]), ['possible-breach:low']);
});

test('an unreported login is still escalated when a brute force turns out to cover it', async () => {
  const login = sshd(3.5, 99, `Accepted password for root from ${IP} port 4999 ssh2`);
  const lines = closed(5);
  assert.deepEqual(await findings([...lines.slice(0, 4), login, lines[4]]), ['brute-force:high', 'possible-breach:high']);
});
