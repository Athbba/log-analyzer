// Finds a saved position again after the log was rotated. File names don't
// say where it went (auth.log.1 today was auth.log yesterday), so it is
// recognized by content: a hash of the bytes just before the position. That
// works for a renamed file, a copy (copytruncate) and a gzipped one, and
// tells a log that grew from one that was replaced or edited.

import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { open, readdir, stat } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { gunzipIfNeeded } from './gunzip.js';

/** @typedef {import('./state.js').Position} Position */
/** @typedef {{ file: string, inode: string, mtime: bigint }} LogFile */

const TAIL_BYTES = 1024;

// logrotate's names: auth.log.1, auth.log-20261017, each perhaps compressed.
const ROTATED_RE = /^[.-]\d[\d-]*(\.gz|\.xz|\.bz2|\.zst)?$/;

/**
 * Whether `file` is named like a rotated copy of `log`, by logrotate or any
 * other tool.
 * @param {string} file
 * @param {string} log
 */
export function looksRotated(file, log) {
  const name = basename(log);
  return dirname(resolve(file)) === dirname(resolve(log)) && (basename(file).startsWith(`${name}.`) || basename(file).startsWith(`${name}-`));
}

/**
 * The rotated copies next to a log, oldest first.
 * @param {string} log
 * @returns {Promise<LogFile[]>}
 */
async function rotatedCopies(log) {
  const name = basename(log);
  const entries = new Set(await readdir(dirname(log)).catch(() => []));
  /** @type {LogFile[]} */
  const copies = [];
  for (const entry of entries) {
    const suffix = entry.startsWith(name) ? ROTATED_RE.exec(entry.slice(name.length)) : null;
    // While a copy is being compressed, both versions exist.
    if (!suffix || (suffix[1] && entries.has(entry.slice(0, -suffix[1].length)))) continue;
    const file = join(dirname(log), entry);
    const info = await stat(file, { bigint: true }).catch(() => null);
    if (info?.isFile()) copies.push({ file, inode: String(info.ino), mtime: info.mtimeNs });
  }
  return copies.sort((a, b) => (a.mtime < b.mtime ? -1 : Number(a.mtime > b.mtime)));
}

/**
 * Where the log and its position are now.
 * @param {{ file: string, handle: import('node:fs/promises').FileHandle, inode: string }} log
 *   The log, opened. If it was rotated since, it still counts as the log.
 * @param {Position} position
 * @returns {Promise<{ file: string, newer: string[] } | null>}
 *   The file that holds the position (perhaps the log itself), and the copies
 *   rotated after it, in order. Null if no file does.
 */
export async function locate(log, position) {
  const copies = (await rotatedCopies(log.file)).filter((c) => c.inode !== log.inode);
  // Most likely first, since checking a compressed copy means unpacking it.
  /** @type {{ file: string, inode: string }[]} */
  const candidates = [log, ...copies.toReversed()]
    .sort((a, b) => Number(b.inode === position.inode) - Number(a.inode === position.inode));
  for (const candidate of candidates) {
    // Before the first line there is nothing to recognize but the file itself.
    const isHere = position.offset === 0
      ? candidate.inode === position.inode
      : (await (candidate === log ? hashTail(log.handle, position.offset) : tailOf(candidate.file, position.offset)).catch(() => null)) === position.tail;
    if (!isHere) continue;
    const index = copies.findIndex((c) => c.file === candidate.file);
    return { file: candidate.file, newer: index === -1 ? [] : copies.slice(index + 1).map((c) => c.file) };
  }
  return null;
}

/**
 * Whether anything was rotated since `time`.
 * @param {string} log
 * @param {number} time  Real time, ms.
 */
export async function rotatedSince(log, time) {
  const newest = (await rotatedCopies(log)).at(-1);
  return newest !== undefined && Number(newest.mtime / 1_000_000n) >= time;
}

/**
 * Hash of the bytes just before `offset`.
 * @param {import('node:fs/promises').FileHandle} handle
 * @param {number} offset
 */
export async function hashTail(handle, offset) {
  const length = Math.min(TAIL_BYTES, offset);
  const buffer = Buffer.alloc(length);
  const { bytesRead } = await handle.read(buffer, 0, length, offset - length);
  return bytesRead === length ? hash([buffer]) : null;
}

/**
 * The same for a file that may be compressed; null if it is too short.
 * @param {string} file
 * @param {number} offset
 */
async function tailOf(file, offset) {
  if (!file.endsWith('.gz')) {
    const handle = await open(file, 'r');
    try {
      return await hashTail(handle, offset);
    } finally {
      await handle.close();
    }
  }
  const from = offset - Math.min(TAIL_BYTES, offset);
  const parts = [];
  let length = 0;
  for await (const chunk of readFrom(file, from)) {
    parts.push(chunk.subarray(0, offset - from - length));
    length += /** @type {Buffer} */ (parts.at(-1)).length;
    if (length === offset - from) return hash(parts);
  }
  return null;
}

/**
 * The content of a file from byte `from` on, unpacked if it is gzipped.
 * @param {string} file
 * @param {number} from
 * @returns {AsyncGenerator<Buffer>}
 */
export async function* readFrom(file, from) {
  let skip = from;
  for await (const chunk of gunzipIfNeeded(createReadStream(file))) {
    const bytes = Buffer.from(chunk);
    if (skip < bytes.length) yield bytes.subarray(skip);
    skip = Math.max(0, skip - bytes.length);
  }
}

/** Whether `readFrom` can unpack a file with this name. @param {string} file */
export const canUnpack = (file) => !/\.(xz|bz2|zst)$/.test(file);

/** @param {Buffer[]} parts */
function hash(parts) {
  const sha = createHash('sha256');
  for (const part of parts) sha.update(part);
  return sha.digest('hex');
}
