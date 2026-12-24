// Several log files read as one, for logs that logrotate has split. They are
// put in order of time by their first line, so `auth.log*` works although the
// shell lists the newest file first: out of order, attacks that cross a
// rotation would be missed and every seam would look like tampering.
//
// Each file has to be readable by itself. In the joined log, one that isn't
// would only be a few unrecognized lines.

import { open } from 'node:fs/promises';
import { createParser } from '../core/parse.js';
import { errorMessage } from './cli.js';
import { gunzipIfNeeded } from './gunzip.js';
import { readLines } from './read-lines.js';

/** @typedef {import('node:fs/promises').FileHandle} FileHandle */
/** @typedef {{ name: string, firstLine: number, lines: number }} LogPart  Where a file is in the joined log. */

const NEWLINE = 0x0a;

/** @param {FileHandle} handle */
const contentOf = (handle) => gunzipIfNeeded(handle.createReadStream({ start: 0, autoClose: false }));

/**
 * The first line with a timestamp, or null if the file is empty.
 * @param {FileHandle} handle
 */
async function firstEntry(handle) {
  // A syslog line has no year. The file was written after its lines were, and
  // rotated files keep the time they were last written.
  const parser = createParser({ now: (await handle.stat()).mtimeMs });
  const { lines, splitter } = readLines(contentOf(handle), { maxLength: 8192 });
  let isEmpty = true;
  for await (const text of lines) {
    const { info } = parser.read(text, 1);
    if (info) return { text, time: info.time };
    if (text !== '') isEmpty = false;
  }
  if (isEmpty && splitter.oversized === 0) return null;
  throw new Error('no line is in a recognized syslog format (is it an auth.log, plain or gzipped?)');
}

/**
 * Opens log files and puts them in order. They stay open, so a rotation in the
 * meantime doesn't matter.
 * @param {string[]} paths
 * @returns {Promise<{ parts: LogPart[], stream: AsyncGenerator<Buffer | string> }>}
 *   `parts` has the line numbers once `stream` has been read.
 * @throws {Error} Naming the file, if one can't be read or is there twice.
 */
export async function openLogs(paths) {
  /** @type {{ name: string, handle: FileHandle, first: { text: string, time: number } | null }[]} */
  const files = [];
  const closeAll = () => Promise.all(files.map((f) => f.handle.close()));
  try {
    for (const name of paths) {
      try {
        const handle = await open(name);
        const file = { name, handle, first: /** @type {{ text: string, time: number } | null} */ (null) };
        files.push(file);
        file.first = await firstEntry(handle);
      } catch (err) {
        throw new Error(`${name}: ${errorMessage(err)}`, { cause: err });
      }
    }
    // auth.log.1 next to auth.log.1.gz, or the same path twice.
    /** @type {Map<string, string>} */
    const seen = new Map();
    for (const { name, first } of files) {
      if (!first) continue;
      const twin = seen.get(first.text);
      if (twin !== undefined) throw new Error(`${name}: it has the same first line as ${twin}, so its attacks would count twice; give only one of them`);
      seen.set(first.text, name);
    }
  } catch (err) {
    await closeAll();
    throw err;
  }
  files.sort((a, b) => (a.first?.time ?? -Infinity) - (b.first?.time ?? -Infinity) || 0);
  const parts = files.map(({ name }) => ({ name, firstLine: 1, lines: 0 }));

  async function* joined() {
    let line = 1;
    try {
      for (const [i, { name, handle }] of files.entries()) {
        const part = parts[i];
        part.firstLine = line;
        let last = NEWLINE;
        try {
          for await (const chunk of contentOf(handle)) {
            const bytes = Buffer.from(chunk);
            for (let at = -1; (at = bytes.indexOf(NEWLINE, at + 1)) !== -1;) part.lines++;
            if (bytes.length > 0) last = bytes[bytes.length - 1];
            yield bytes;
          }
        } catch (err) {
          throw new Error(`${name}: ${errorMessage(err)}`, { cause: err });
        }
        if (last !== NEWLINE) {
          part.lines++;
          yield '\n';
        }
        line += part.lines;
      }
    } finally {
      await closeAll();
    }
  }
  return { parts, stream: joined() };
}
