// Signal: opens compressed logs in the browser: .gz, .zip, .tar and .tar.gz.
// Files go by their first bytes, not their name. An archive can be damaged or made to cause trouble,
// so every read is bounds-checked, and unpacking stops at a limit: a tiny file can unpack to something enormous.
import { isEvtx } from './evtx.js';

export const MAX_BYTES = 40_000_000;
// One budget for the whole import selection. Count bytes materialized, not just
// files kept: discarded binary/damaged entries and inner gzip output cost work too.
export const createImportBudget = (limit = MAX_BYTES) => ({ left: limit });
function charge(budget, size) {
  if (size > budget.left) { budget.left = 0; return false; }
  budget.left -= size;
  return true;
}
const MAX_FILES = 1000;
const mb = n => `${Math.round(n / 1e6)} MB`;
const isGzip = b => b[0] === 0x1f && b[1] === 0x8b;
const isZip = b => b[0] === 0x50 && b[1] === 0x4b && (b[2] === 3 && b[3] === 4 || b[2] === 5 && b[3] === 6);
const ascii = (b, from, to) => new TextDecoder().decode(b.subarray(from, to)).replace(/\0[\s\S]*$/, '');
const isTar = b => b.length >= 512 && ascii(b, 257, 262) === 'ustar';

const CRC = Array.from({ length: 256 }, (_, n) => { for (let i = 0; i < 8; i++) n = n & 1 ? n >>> 1 ^ 0xedb88320 : n >>> 1; return n >>> 0; });
const crc32 = b => { let c = 0xffffffff; for (const x of b) c = CRC[(c ^ x) & 255] ^ c >>> 8; return ~c >>> 0; };

/** The unpacked bytes, or null past the limit. Throws when they're damaged. */
async function inflate(bytes, format, budget) {
  if (!budget.left) return null;
  const parts = []; let size = 0;
  const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream(format)).getReader();
  for (;;) {
    const { done, value } = await reader.read(); if (done) break;
    if (!charge(budget, value.length)) { reader.cancel().catch(() => {}); return null; }
    size += value.length;
    parts.push(value);
  }
  const out = new Uint8Array(size); let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

/** What's in a .zip, from the list at its end. Each read charges actual output bytes to the shared budget, even if CRC fails. */
function zipFiles(b) {
  const v = new DataView(b.buffer, b.byteOffset, b.length), u16 = at => v.getUint16(at, true), u32 = at => v.getUint32(at, true);
  let end = b.length - 22; while (end >= 0 && u32(end) !== 0x06054b50) end--;
  if (end < 0) throw new RangeError('No list of files');
  const count = u16(end + 10), files = []; let at = u32(end + 16);
  for (let i = 0; i < count; i++) {
    if (u32(at) !== 0x02014b50) throw new RangeError('Not a file entry');
    const locked = u16(at + 8) & 1, method = u16(at + 10), crc = u32(at + 16), packed = u32(at + 20), size = u32(at + 24), nameSize = u16(at + 28), start = u32(at + 42);
    const name = new TextDecoder().decode(b.subarray(at + 46, at + 46 + nameSize));
    files.push({ name, locked, read: async budget => {
      if (u32(start) !== 0x04034b50 || method !== 0 && method !== 8) throw new RangeError('Cannot read this entry');
      const from = start + 30 + u16(start + 26) + u16(start + 28);
      if (from + packed > b.length || method === 0 && packed !== size) throw new RangeError('Damaged');
      if (size > budget.left) return null;
      const raw = b.subarray(from, from + packed);
      // Stored files don't decompress, but copying and checking them still uses work.
      const out = method ? await inflate(raw, 'deflate-raw', budget) : charge(budget, raw.length) ? raw.slice() : null;
      if (out && (out.length !== size || crc32(out) !== crc)) throw new RangeError('Damaged');
      return out;
    } });
    at += 46 + nameSize + u16(at + 30) + u16(at + 32);
  }
  return files;
}

/** Read a complete octal field, not just its numeric prefix. */
function tarOctal(b, from, to) {
  const field = new TextDecoder().decode(b.subarray(from, to));
  const value = field.match(/^ *([0-7]+)[\0 ]*$/)?.[1];
  return value === undefined ? NaN : Number.parseInt(value, 8);
}

/** Header checksum covers names, sizes and types, not the file contents. */
function tarHeaderOK(b, at) {
  const expected = tarOctal(b, at + 148, at + 156);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 32 : b[at + i];
  return sum === expected;
}

/** What's in a .tar. Links, folders and devices are passed over. */
function tarFiles(b, prepaid = false) {
  const files = []; let long = '';
  for (let at = 0; ; ) {
    if (at + 512 > b.length) { files.push({ name: '', cut: true }); break; }
    const header = b.subarray(at, at + 512);
    if (header.every(byte => byte === 0)) break;
    const size = tarOctal(b, at + 124, at + 136), kind = b[at + 156] ? String.fromCharCode(b[at + 156]) : '0', from = at + 512;
    if (!isTar(header) || !tarHeaderOK(b, at) || !Number.isSafeInteger(size) || size < 0) { files.push({ name: '', badHeader: true }); break; }
    if (from + Math.ceil(size / 512) * 512 > b.length) { files.push({ name: '', cut: true }); break; }
    // A name over 100 letters comes in an entry of its own, just before its file.
    if (kind === 'L') long = ascii(b, from, from + size);
    else if (kind === 'x') long = new TextDecoder().decode(b.subarray(from, from + size)).match(/^\d+ path=(.*)$/m)?.[1] ?? long;
    else {
      const folder = b[at + 262] === 0 ? ascii(b, at + 345, at + 500) : ''; // older kinds keep other things there
      if (kind === '0' || kind === '7') files.push({ name: long || (folder && folder + '/') + ascii(b, at, at + 100), read: async budget => prepaid ? b.slice(from, from + size) : size > budget.left ? null : charge(budget, size) ? b.slice(from, from + size) : null });
      long = '';
    }
    at = from + Math.ceil(size / 512) * 512;
  }
  return files;
}

/** Extra files a Mac or Windows adds to an archive, and folders. */
const CLUTTER = /\/$|(?:^|\/)(?:__MACOSX\/|\._|\.DS_Store$|Thumbs\.db$|desktop\.ini$)/i;
/** A picture or a program, not a log. UTF-16 text starts with a mark that says so. */
const notText = b => !isEvtx(b) && !(b[0] === 0xff && b[1] === 0xfe || b[0] === 0xfe && b[1] === 0xff) && b.subarray(0, 4096).includes(0);

/**
 * Unpack a file. Gives its `buffer`, or the `files` inside with a `note` naming any left out, or a `problem`.
 * A file that isn't compressed comes back as it was unless the shared budget is full.
 * A gzip-expanded tar is already charged for its non-overlapping member bytes; a nested gzip still charges its new output.
 */
export async function unpack(buffer, name = 'That file', limit = MAX_BYTES, budget = createImportBudget(limit)) {
  let prepaid = false, b = new Uint8Array(buffer);
  if (typeof DecompressionStream === 'undefined' && (isGzip(b) || isZip(b))) return { problem: `This browser can't open compressed files. Unpack ${name} first, then add it.` };
  if (isGzip(b)) {
    try { b = await inflate(b, 'gzip', budget); } catch { return { problem: `${name} is damaged or incomplete, so Signal couldn't unpack it. None of it was added.` }; }
    if (!b) return { problem: `${name} is larger than ${mb(limit)} once unpacked, so Signal skipped it. Try fewer days.` };
    buffer = b.buffer; prepaid = true;
  }
  if (!isZip(b) && !isTar(b)) {
    // Gzip output was already charged. Plain files also share the selection limit.
    if (!prepaid && (b.length > budget.left || !charge(budget, b.length)))
      return { problem: `${name} goes over the ${mb(limit)} import limit, so Signal skipped it. Add fewer files at once.` };
    return { buffer };
  }

  let entries; try { entries = isZip(b) ? zipFiles(b) : tarFiles(b, prepaid); } catch { return { problem: `${name} is damaged or incomplete, so Signal couldn't unpack it. None of it was added.` }; }
  const files = [], out = { locked: [], damaged: [], big: [], archive: [], other: [] }; let cut = false, badHeader = false;
  entries = entries.filter(e => { cut ||= !!e.cut; badHeader ||= !!e.badHeader; return !e.cut && !e.badHeader && !CLUTTER.test(e.name); });
  const extra = Math.max(0, entries.length - MAX_FILES);
  for (const e of entries.slice(0, MAX_FILES)) {
    if (e.locked) { out.locked.push(e.name); continue; }
    let inner; try { inner = await e.read(budget); if (inner && isGzip(inner)) inner = await inflate(inner, 'gzip', budget); } catch { out.damaged.push(e.name); continue; }
    if (!inner) out.big.push(e.name);
    else if (isZip(inner) || isTar(inner)) out.archive.push(e.name);
    else if (notText(inner)) out.other.push(e.name);
    else if (inner.length) files.push({ name: e.name, buffer: inner.buffer });
  }
  const list = names => names.slice(0, 3).join(', ') + (names.length > 3 ? ` and ${names.length - 3} more` : '');
  const note = [
    files.length && `Opened ${files.length} file${files.length === 1 ? '' : 's'} from ${name}.`,
    cut && `${name} is cut short, so some files are missing.`,
    badHeader && `${name} has a damaged file header. Signal stopped there, so some files may be missing.`,
    extra && `Signal skipped ${extra} more, because it opens up to ${MAX_FILES} at a time.`,
    out.locked.length && `Skipped, because they need a password: ${list(out.locked)}.`,
    out.damaged.length && `Skipped, because Signal couldn't unpack them: ${list(out.damaged)}.`,
    out.big.length && `Skipped, because they go over ${mb(limit)} in all: ${list(out.big)}.`,
    out.archive.length && `Skipped, because they need unpacking first: ${list(out.archive)}.`,
    out.other.length && `Skipped, because they aren't text: ${list(out.other)}.`
  ].filter(Boolean).join(' ');
  return files.length ? { files, note } : { problem: note || `${name} has no files in it.` };
}
