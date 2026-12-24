#!/usr/bin/env node
// Checks --journal against a real systemd journal: an attack found while
// following, across a restart, and afterwards, and a forged login ignored.
// The unit tests use a stand-in for journalctl; this shows the stand-in is
// right. CI runs it on a throwaway machine:
//
//   sudo node scripts/journal-check.js --write-to-journal
//
// It must be root, and it writes a few made-up sshd messages (documentation
// addresses only) to this machine's journal, hence the flag.

import { spawn, spawnSync } from 'node:child_process';
import { chmodSync, cpSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../bin/analyze.js', import.meta.url));
const ATTACKER = '198.51.100.23';
const FORGED = '203.0.113.66';
const NOBODY = { uid: 65534, gid: 65534 };

if (!process.argv.includes('--write-to-journal') || process.getuid?.() !== 0) {
  console.error('usage: sudo node scripts/journal-check.js --write-to-journal');
  process.exit(2);
}

/** @param {string} message @param {{ uid?: number, gid?: number }} [as] */
function log(message, as = {}) {
  const { status } = spawnSync('logger', ['-p', 'auth.info', '-t', 'sshd', message], as);
  if (status !== 0) throw new Error(`logger failed: ${status}`);
}

/** @param {string} what @param {boolean} ok @param {string} detail */
function check(what, ok, detail) {
  console.log(`${ok ? 'ok  ' : 'FAIL'}  ${what}`);
  if (ok) return;
  console.log(detail.slice(0, 4000));
  process.exitCode = 1;
}

/**
 * Follows the journal while `during` runs, then stops it.
 * @param {string} state
 * @param {() => void} during
 */
async function follow(state, during) {
  const child = spawn(process.execPath, [BIN, '--journal', '--follow', '--json', '--state', state]);
  let [out, err] = ['', ''];
  child.stdout.on('data', (chunk) => { out += chunk; });
  child.stderr.on('data', (chunk) => { err += chunk; });
  const closed = new Promise((resolve) => { child.on('close', resolve); });
  await sleep(2000);
  during();
  await sleep(2000);
  child.kill('SIGTERM');
  const status = await closed;
  const events = out.split('\n').filter(Boolean).map((line) => JSON.parse(line));
  return { status, events, all: `${out}\n${err}` };
}

const dir = mkdtempSync(join(tmpdir(), 'journal-check-'));
try {
  const state = join(dir, 'state.json');
  const has = (/** @type {any[]} */ events, /** @type {string} */ type, /** @type {string} */ ip) =>
    events.some((e) => e.event === type && JSON.stringify(e).includes(ip));

  log('Server listening on 0.0.0.0 port 22.');
  const before = await follow(state, () => {
    for (let i = 0; i < 6; i++) log(`Failed password for deploy from ${ATTACKER} port ${4000 + i} ssh2`);
    log(`Accepted password for root from ${FORGED} port 22 ssh2`, NOBODY);
  });
  check('an attack is reported while following', before.status === 0 && has(before.events, 'opened', ATTACKER), before.all);

  log(`Accepted password for deploy from ${ATTACKER} port 4100 ssh2`);
  const after = await follow(state, () => {});
  check('the break-in while it was down escalates the same incident',
    has(after.events, 'escalated', ATTACKER) && !has(after.events, 'opened', ATTACKER), after.all);

  const { status, stdout, stderr } = spawnSync(process.execPath, [BIN, '--journal', '--json'], { encoding: 'utf8', maxBuffer: 1 << 28 });
  check('the whole journal shows it too', status === 1 && stdout.includes(ATTACKER), `exit ${status}\n${stderr}`);
  check('a login forged by another user is not believed', !`${before.all}${after.all}${stdout}`.includes(FORGED), before.all);

  // From a copy that this user can read: a checkout in someone's home isn't.
  const copy = join(dir, 'copy');
  for (const part of ['bin', 'src', 'package.json']) cpSync(fileURLToPath(new URL(`../${part}`, import.meta.url)), join(copy, part), { recursive: true });
  chmodSync(dir, 0o755);
  const denied = spawnSync(process.execPath, [join(copy, 'bin/analyze.js'), '--journal'], { encoding: 'utf8', cwd: copy, ...NOBODY });
  check('a user who may not read the journal gets an error, not an all-clear', denied.status === 2 && /may not read all of it/.test(denied.stderr), `exit ${denied.status}\n${denied.stdout}${denied.stderr}`);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
