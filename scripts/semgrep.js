#!/usr/bin/env node
// Runs the project's Semgrep rules (tools/semgrep/rules.yml):
//   1. the samples in rules.js, which show that each rule fires;
//   2. violations planted in a copy of the folder layout, which show that the
//      rules look at the right files. A path filter that matches nothing
//      passes the samples and reports no problems, ever;
//   3. the repository itself.
// Usage: node scripts/semgrep.js   (install: see docs/adr/0025)

import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const RULES = 'tools/semgrep/rules.yml';
// No usage reports and no calls home: the rules are all in this repository.
const env = { ...process.env, SEMGREP_SEND_METRICS: 'off', SEMGREP_ENABLE_VERSION_CHECK: '0' };
/** @param {string[]} args @param {string} [cwd] */
const semgrep = (args, cwd = ROOT) => {
  const result = spawnSync(process.env.SEMGREP_BIN ?? 'semgrep', args, { cwd, env, encoding: 'utf8', maxBuffer: 1 << 28 });
  if (result.error) throw result.error;
  return result;
};
let failed = false;
/** @param {string} name @param {boolean} ok @param {string} [detail] */
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'}  ${name}${ok ? '' : `\n${detail}`}`);
  failed ||= !ok;
};

const samples = semgrep(['--test', '--metrics=off', 'tools/semgrep']);
check('every rule flags its samples and nothing else', samples.status === 0 && samples.stdout.includes('All tests passed'), samples.stdout + samples.stderr);

const BAD = "import { spawn } from 'node:child_process';\nfetch(line);\neval(line);\nnew Html(line);\nnew RegExp(line);\ndb.exec(`DELETE FROM runs WHERE id = ${line}`);\nspawn(line, [], { shell: true });\n";
const EVERYWHERE = ['no-code-from-strings', 'no-shell', 'no-values-in-sql'];
/** @type {Record<string, string[]>} */
const EXPECTED = {
  'bin/planted.js': [...EVERYWHERE, 'no-child-processes', 'no-other-network', 'no-raw-html', 'no-regex-from-values'],
  'scripts/planted.js': [...EVERYWHERE, 'no-raw-html', 'no-regex-from-values'],
  'src/core/planted.js': [...EVERYWHERE, 'no-child-processes', 'no-other-network', 'no-raw-html', 'no-regex-from-values'],
  'src/core/text.js': [...EVERYWHERE, 'no-child-processes', 'no-other-network', 'no-raw-html'],
  'src/dashboard/html.js': [...EVERYWHERE, 'no-child-processes', 'no-other-network', 'no-regex-from-values'],
  'src/io/journal.js': [...EVERYWHERE, 'no-other-network', 'no-raw-html', 'no-regex-from-values'],
  'src/io/sinks/discord.js': [...EVERYWHERE, 'no-child-processes', 'no-raw-html', 'no-regex-from-values'],
};
const dir = mkdtempSync(join(tmpdir(), 'semgrep-planted-'));
try {
  cpSync(join(ROOT, RULES), join(dir, 'rules.yml'));
  for (const file of Object.keys(EXPECTED)) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), BAD);
  }
  // Semgrep reads the rules' paths from the root of the git repository.
  spawnSync('git', ['init', '-q'], { cwd: dir });
  const planted = semgrep(['scan', '--metrics=off', '--json', '--quiet', '--no-git-ignore', '--config', 'rules.yml', 'bin', 'scripts', 'src'], dir);
  /** @type {Record<string, string[]>} */
  const found = Object.fromEntries(Object.keys(EXPECTED).map((file) => [file, []]));
  for (const { path, check_id: id } of JSON.parse(planted.stdout).results) found[path]?.push(id.split('.').at(-1));
  for (const [file, rules] of Object.entries(EXPECTED)) {
    const got = [...new Set(found[file])].sort().join(', ');
    const want = [...rules].sort().join(', ');
    check(`violations planted in ${file} are found`, got === want, `  expected ${want}\n  found    ${got}`);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

const scan = semgrep(['scan', '--metrics=off', '--error', '--quiet', '--config', RULES, 'bin', 'scripts', 'src']);
check('the repository is clean', scan.status === 0, scan.stdout + scan.stderr);
process.exitCode = failed ? 1 : 0;
