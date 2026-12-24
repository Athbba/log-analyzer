#!/usr/bin/env node
// Stands in for journalctl in the tests: prints entries from journal.jsonl,
// next to it, with the options the analyzer uses. The behaviour copied here was observed with systemd 255; scripts/journal-check.js checks
// the analyzer against the real thing.
//
// Control lines in the file: {"stderr": "…"} is printed to stderr on every
// start, {"exit": n} makes it stop there, {"die": "marker file"} makes the
// first --follow stop there.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
/** @param {string} name */
const option = (name) => args.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);
const file = fileURLToPath(new URL('./journal.jsonl', import.meta.url));
const follow = args.includes('--follow');
const cursor = option('cursor') ?? option('after-cursor');
const since = option('since');
const time = (/** @type {any} */ e) => Number(e.__REALTIME_TIMESTAMP);

if (process.env.DISCORD_WEBHOOK_URL) {
  console.error('the webhook URL was passed on');
  process.exit(1);
}
const read = () => readFileSync(file, 'utf8').split('\n').slice(0, -1).filter(Boolean).map((l) => JSON.parse(l));
const all = read();
for (const e of all) {
  if (e.stderr) console.error(e.stderr);
  if (e.exit !== undefined) process.exit(e.exit);
}
if (cursor !== undefined && !/^s=/.test(cursor)) {
  console.error('Failed to seek to cursor: Invalid argument');
  process.exit(1);
}

let entries = all.filter((e) => e.__CURSOR);
let from = 0;
if (cursor !== undefined) {
  // A cursor that is gone leads to the closest entry after it, without a word.
  const at = Number(/t=(\d+)/.exec(cursor)?.[1]);
  const exact = entries.findIndex((e) => e.__CURSOR === cursor);
  from = exact !== -1 ? exact + (option('after-cursor') ? 1 : 0) : entries.findIndex((e) => time(e) > at);
  if (from === -1) from = entries.length;
} else if (since !== undefined) {
  from = entries.findIndex((e) => time(e) >= Number(since.slice(1)) * 1e6);
  if (from === -1) from = entries.length;
}
// The last n entries, or with a cursor the first n from there.
const lines = option('lines');
if (lines !== undefined && cursor !== undefined) entries = entries.slice(0, from + Number(lines));
else if (lines !== undefined) from = Math.max(from, entries.length - Number(lines));
let printed = from;
const print = () => {
  for (const e of entries.slice(printed)) process.stdout.write(`${JSON.stringify(e)}\n`);
  printed = entries.length;
};
print();
if (follow) {
  setInterval(() => {
    const now = read();
    entries = now.filter((e) => e.__CURSOR);
    print();
    const die = now.find((e) => e.die)?.die;
    if (die && !existsSync(die)) {
      writeFileSync(die, '');
      process.exit(1);
    }
  }, 5);
}
