// Reads gzipped logs (auth.log.2.gz, as logrotate leaves them) like plain
// ones. Gzip is recognized by its first two bytes, not by the file name, so it
// also works on stdin and on renamed files. No syslog line starts with them.
//
// Decompression is streamed, so a small file that unpacks to a huge one costs
// time but no memory: lines are still capped by core/lines.js.

import { Readable, pipeline } from 'node:stream';
import { createGunzip } from 'node:zlib';

const GZIP_MAGIC = Buffer.from([0x1f, 0x8b]);

/**
 * @param {AsyncIterable<Buffer | string>} source
 * @returns {AsyncGenerator<Buffer | string>}  The bytes of `source`, decompressed if they are gzip.
 */
export async function* gunzipIfNeeded(source) {
  const chunks = source[Symbol.asyncIterator]();
  // A pipe may deliver one byte at a time, so collect enough to decide.
  let head = Buffer.alloc(0);
  while (head.length < GZIP_MAGIC.length) {
    const { value, done } = await chunks.next();
    if (done) break;
    head = Buffer.concat([head, Buffer.from(value)]);
  }
  async function* all() {
    if (head.length > 0) yield head;
    yield* { [Symbol.asyncIterator]: () => chunks };
  }
  if (!head.subarray(0, GZIP_MAGIC.length).equals(GZIP_MAGIC)) {
    yield* all();
    return;
  }
  // pipeline passes read errors on to the reader of `gunzip`, which throws them.
  const gunzip = createGunzip();
  pipeline(Readable.from(all()), gunzip, () => {});
  yield* gunzip;
}
