// Signal: opens the .evtx files Windows itself saves, in the browser. Each holds 64 KB chunks of events in
// Microsoft's binary XML (documented as MS-EVEN6). This turns every event back into the XML Event Viewer shows.
// A file can be damaged or made to cause trouble, so every read is bounds-checked and each event has a size limit.

const CHUNK = 65536, FILE_HEADER = 4096, FIRST_RECORD = 512, RECORD = 0x2a2a;
const MAX_XML = 1_000_000, MAX_DEPTH = 16, MAX_STEPS = 200_000;
const escapeXml = s => s.replace(/[&<>"\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c] ?? ' ');
const utf16 = new TextDecoder('utf-16le'), ansi = new TextDecoder('windows-1252');
const starts = (bytes, word) => [...word].every((c, i) => bytes[i] === c.charCodeAt(0));
export const isEvtx = bytes => starts(bytes, 'ElfFile\0');

const hex = (n, width = 0) => n.toString(16).padStart(width, '0');
/** Windows counts 100-nanosecond steps from 1601. */
const fileTime = n => new Date(Number(n / 10_000n) - 11_644_473_600_000).toISOString();

/** One value as text, the way Event Viewer writes it. */
function valueText(view, at, size, type) {
  const bytes = new Uint8Array(view.buffer, view.byteOffset + at, size);
  switch (type) {
    case 0x00: return '';
    case 0x01: return utf16.decode(bytes).replace(/\0+$/, '');
    case 0x02: return ansi.decode(bytes).replace(/\0+$/, '');
    case 0x03: return String(view.getInt8(at));
    case 0x04: return String(view.getUint8(at));
    case 0x05: return String(view.getInt16(at, true));
    case 0x06: return String(view.getUint16(at, true));
    case 0x07: return String(view.getInt32(at, true));
    case 0x08: return String(view.getUint32(at, true));
    case 0x09: return String(view.getBigInt64(at, true));
    case 0x0a: return String(view.getBigUint64(at, true));
    case 0x0b: return String(view.getFloat32(at, true));
    case 0x0c: return String(view.getFloat64(at, true));
    case 0x0d: return view.getUint32(at, true) ? 'true' : 'false';
    case 0x0f: return `{${hex(view.getUint32(at, true), 8)}-${hex(view.getUint16(at + 4, true), 4)}-${hex(view.getUint16(at + 6, true), 4)}-${[...bytes.slice(8, 16)].map((b, i) => (i === 2 ? '-' : '') + hex(b, 2)).join('')}}`.toUpperCase();
    case 0x10: case 0x14: case 0x15: return `0x${hex(size === 8 ? view.getBigUint64(at, true) : view.getUint32(at, true))}`;
    case 0x11: return fileTime(view.getBigUint64(at, true));
    case 0x12: { const [y, mo, , d, h, m, s, ms] = Array.from({ length: 8 }, (_, i) => view.getUint16(at + i * 2, true)); return new Date(Date.UTC(y, mo - 1, d, h, m, s, ms)).toISOString(); }
    case 0x13: { // An account's ID, such as S-1-5-18
      const parts = Array.from({ length: bytes[1] }, (_, i) => view.getUint32(at + 8 + i * 4, true));
      return ['S', bytes[0], view.getUint16(at + 2) * 2 ** 32 + view.getUint32(at + 4), ...parts].join('-');
    }
    case 0x81: return utf16.decode(bytes).split('\0').filter(Boolean).join(', ');
    default: return [...bytes].map(b => hex(b, 2)).join('').toUpperCase();
  }
}

/** One event's binary XML, between two places in its chunk, as text. */
function eventXml(view, from, to) {
  let out = '', steps = 0;
  const add = text => { out += text; if (out.length > MAX_XML) throw new RangeError('Too much text in one event'); };
  const u16 = at => view.getUint16(at, true), u32 = at => view.getUint32(at, true);
  const string = (at, count) => utf16.decode(new Uint8Array(view.buffer, view.byteOffset + at, count * 2));
  /** A name is stored once in a chunk. The first use has it right there, so it has to be stepped over. */
  const name = at => { const where = u32(at), count = u16(where + 6), inline = where === at + 4;
    const text = string(where + 8, count); if (!/^[\p{L}_][\p{L}\p{N}_.:-]*$/u.test(text)) throw new RangeError('Not a name');
    return { text, next: at + 4 + (inline ? 10 + count * 2 : 0) }; };

  function walk(at, end, values, depth) {
    if (depth > MAX_DEPTH) throw new RangeError('Too many levels');
    const open = []; let quoted = false;
    const closeQuote = () => { if (quoted) add('"'); quoted = false; };
    while (at < end) {
      if (++steps > MAX_STEPS) throw new RangeError('Too many parts in one event');
      const token = view.getUint8(at);
      switch (token & 0xbf) {
        case 0x00: return at + 1;
        case 0x01: { const n = name(at + 7); add(`<${n.text}`); open.push(n.text); at = n.next + (token & 0x40 ? 4 : 0); break; }
        case 0x02: closeQuote(); add('>'); at += 1; break;
        case 0x03: closeQuote(); add('/>'); open.pop(); at += 1; break;
        case 0x04: if (!open.length) throw new RangeError('Nothing to close'); add(`</${open.pop()}>`); at += 1; break;
        case 0x05: { if (view.getUint8(at + 1) !== 1) throw new RangeError('Unknown text'); const count = u16(at + 2); add(escapeXml(string(at + 4, count))); at += 4 + count * 2; break; }
        case 0x06: { closeQuote(); const n = name(at + 1); add(` ${n.text}="`); quoted = true; at = n.next; break; }
        case 0x07: { const count = u16(at + 1); add(escapeXml(string(at + 3, count))); at += 3 + count * 2; break; }
        case 0x08: add(`&#${u16(at + 1)};`); at += 3; break;
        case 0x09: { const n = name(at + 1); add(`&${n.text};`); at = n.next; break; }
        case 0x0a: at = name(at + 1).next; break; // Processing instructions say nothing about the event.
        case 0x0b: at += 3 + u16(at + 1) * 2; break;
        case 0x0c: at = template(at, depth); break;
        case 0x0d: case 0x0e: {
          const value = values?.[u16(at + 1)]; if (!value) throw new RangeError('Missing value');
          if (value.type === 0x21) walk(value.at, value.at + value.size, null, depth + 1);
          else if (value.size) add(escapeXml(valueText(view, value.at, value.size, value.type)));
          at += 4; break;
        }
        case 0x0f: at += 4; break;
        default: throw new RangeError('Unknown part');
      }
    }
    return at;
  }
  /** Events of one kind share a template, and each only stores the values to put in it. */
  function template(at, depth) {
    const where = u32(at + 6), length = u32(where + 20);
    let next = at + 10 + (where === at + 10 ? 24 + length : 0);
    const count = u32(next); next += 4;
    if (count > CHUNK / 4) throw new RangeError('Too many values');
    let data = next + count * 4;
    const values = Array.from({ length: count }, (_, i) => { const value = { at: data, size: u16(next + i * 4), type: view.getUint8(next + i * 4 + 2) }; data += value.size; return value; });
    if (data > view.byteLength) throw new RangeError('Cut short');
    walk(where + 24, Math.min(where + 24 + length, view.byteLength), values, depth + 1);
    return data;
  }
  walk(from, to, null, 0);
  return out;
}

/**
 * Every event in a .evtx file, oldest first, as `line` makes it from the event's XML.
 * `damaged` counts events that couldn't be read, or that `line` made nothing of.
 */
export function readEvtx(bytes, line = xml => xml) {
  const events = []; let damaged = bytes.length < FILE_HEADER ? 1 : 0;
  for (let start = FILE_HEADER; start < bytes.length; start += CHUNK) {
    const chunk = bytes.subarray(start, start + CHUNK);
    if (!starts(chunk, 'ElfChnk\0')) { if (chunk.some(b => b)) damaged++; continue; }
    const view = new DataView(chunk.buffer, chunk.byteOffset, chunk.length);
    const free = view.byteLength >= 52 ? Math.min(view.getUint32(48, true), CHUNK) : 0;
    for (let at = FIRST_RECORD; at < free;) {
      const size = at + 28 <= view.byteLength && view.getUint32(at, true) === RECORD ? view.getUint32(at + 4, true) : 0;
      if (size < 28 || at + size > view.byteLength) { damaged++; break; } // Without a size there's no finding the next one.
      try { const made = line(eventXml(view, at + 24, at + size - 4)); if (made) events.push([view.getBigUint64(at + 8, true), made]); else damaged++; } catch { damaged++; }
      at += size;
    }
  }
  // A full log starts again from the top, so the oldest events can be in the middle.
  events.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return { events: events.map(e => e[1]), damaged };
}
