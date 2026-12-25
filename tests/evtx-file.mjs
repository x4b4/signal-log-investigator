// Writes small .evtx files for the tests, laid out the way Windows does it: names and templates are stored
// once per chunk, and the event's own data sits in a second template inside the first.
const u = (size, n) => { const b = Buffer.alloc(size); if (size === 8) b.writeBigUInt64LE(BigInt(n)); else b.writeUIntLE(Number(n), 0, size); return b; };
const wide = s => Buffer.from(s, 'utf16le');
export const crc32 = bytes => { let c = ~0; for (const b of bytes) { c ^= b; for (let i = 0; i < 8; i++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0); } return ~c >>> 0; };
export const fileTime = iso => BigInt(Date.parse(iso) + 11_644_473_600_000) * 10_000n;

/** A value and its type, as stored after a template. */
const SID = s => { const [, rev, auth, ...subs] = s.split('-'); return Buffer.concat([Buffer.from([+rev, subs.length, 0, 0, 0, 0, 0, +auth]), ...subs.map(x => u(4, x))]); };
const encode = v => v === null ? [0, Buffer.alloc(0)] : typeof v === 'string' ? [1, wide(v)] : typeof v === 'number' ? [8, u(4, v)] : v.sid ? [0x13, SID(v.sid)] : v.hex !== undefined ? [0x14, u(4, v.hex)] : v.u16 !== undefined ? [6, u(2, v.u16)] : v.time ? [0x11, u(8, fileTime(v.time))] : v.xml ? [0x21, v.xml] : [v.type, v.bytes];

function writeChunk(events, first) {
  const chunk = Buffer.alloc(65536); let at = 512, last = 512; const names = new Map(), templates = new Map();
  // Everything is built knowing where it will land, because names and templates point at places in the chunk.
  const name = (text, here) => { if (names.has(text)) return u(4, names.get(text)); names.set(text, here + 4); return Buffer.concat([u(4, here + 4), u(4, 0), u(2, 0), u(2, text.length), wide(text), u(2, 0)]); };
  const slot = (i, type) => Buffer.concat([Buffer.from([0x0e]), u(2, i), Buffer.from([type])]);
  /** el: [name, attributes, children]; a number is a place for a value, a string is fixed text. */
  function element([tag, attrs, children], here) {
    const list = Object.entries(attrs), parts = []; let p = here;
    const put = b => { parts.push(b); p += b.length; };
    put(Buffer.concat([Buffer.from([list.length ? 0x41 : 0x01]), u(2, 0xffff)])); const sizeAt = p - here; put(u(4, 0));
    put(name(tag, p));
    if (list.length) { const listAt = p - here; put(u(4, 0)); const from = p;
      list.forEach(([k, v], i) => { put(Buffer.from([i < list.length - 1 ? 0x46 : 0x06])); put(name(k, p)); put(content(v)); });
      parts.fix = [listAt, p - from]; }
    if (!children.length) put(Buffer.from([0x03])); else { put(Buffer.from([0x02])); for (const c of children) put(Array.isArray(c) ? element(c, p) : content(c)); put(Buffer.from([0x04])); }
    const out = Buffer.concat(parts); out.writeUInt32LE(out.length - sizeAt - 4, sizeAt); if (parts.fix) out.writeUInt32LE(parts.fix[1], parts.fix[0]);
    return out;
  }
  const content = c => typeof c === 'number' ? slot(c, 1) : Buffer.concat([Buffer.from([0x05, 1]), u(2, c.length), wide(c)]);
  function instance(key, tree, values, here) {
    let p = here + 4 + 10, def = Buffer.alloc(0), where = templates.get(key);
    if (where === undefined) { where = p; templates.set(key, where);
      const body = Buffer.concat([Buffer.from([0x0f, 1, 1, 0]), element(tree, where + 24 + 4), Buffer.from([0])]);
      def = Buffer.concat([u(4, 0), Buffer.alloc(16, templates.size), u(4, body.length), body]); }
    const start = [Buffer.from([0x0f, 1, 1, 0, 0x0c, 1]), u(4, templates.size), u(4, where), def]; p += def.length;
    p += 4 + values.length * 4;
    const encoded = values.map(v => { const [type, bytes] = encode(typeof v === 'function' ? v(p) : v); p += bytes.length; return [type, bytes]; });
    return Buffer.concat([...start, u(4, values.length), ...encoded.map(([type, bytes]) => Buffer.concat([u(2, bytes.length), Buffer.from([type, 0])])), ...encoded.map(e => e[1])]);
  }
  events.forEach((e, i) => {
    const keys = Object.keys(e.data ?? {}), number = first + i;
    const inner = here => ({ xml: Buffer.concat([instance(`data:${e.log ?? ''}:${keys}`, e.log
      ? ['UserData', {}, [[e.log, { xmlns: 'http://manifests.microsoft.com/win/2004/08/windows/eventlog' }, keys.map((k, n) => [k, {}, [n]])]]]
      : ['EventData', {}, keys.map((k, n) => ['Data', { Name: k }, [n]])], keys.map(k => e.data[k]), here), Buffer.from([0])]) });
    const system = ['System', {}, [['Provider', { Name: 0 }, []], ['EventID', { Qualifiers: 5 }, [1]], ['TimeCreated', { SystemTime: 2 }, []], ['EventRecordID', {}, [6]], ['Channel', {}, [3]], ['Computer', {}, ['FRONT-DESK']]]];
    const body = Buffer.concat([instance('event', ['Event', { xmlns: 'http://schemas.microsoft.com/win/2004/08/events/event' }, [system, 4]],
      [e.provider ?? 'Microsoft-Windows-Security-Auditing', { u16: e.id }, { time: e.time }, e.channel ?? 'Security', inner, null, { type: 0x0a, bytes: u(8, number) }], at + 24), Buffer.from([0])]);
    const pad = (8 - (body.length + 28) % 8) % 8, size = body.length + 28 + pad;
    Buffer.concat([u(4, 0x2a2a), u(4, size), u(8, number), u(8, fileTime(e.time)), body, Buffer.alloc(pad), u(4, size)]).copy(chunk, at);
    last = at; at += size;
  });
  chunk.write('ElfChnk\0', 0, 'latin1');
  [[8, first], [16, first + events.length - 1], [24, first], [32, first + events.length - 1]].forEach(([p, n]) => chunk.writeBigUInt64LE(BigInt(n), p));
  chunk.writeUInt32LE(128, 40); chunk.writeUInt32LE(last, 44); chunk.writeUInt32LE(at, 48);
  chunk.writeUInt32LE(crc32(chunk.subarray(512, at)), 52);
  chunk.writeUInt32LE(crc32(Buffer.concat([chunk.subarray(0, 120), chunk.subarray(128, 512)])), 124);
  return chunk;
}

/** A whole file. Each inner list is a chunk; `firsts` numbers their first events, for logs that have started again from the top. */
export function evtxFile(chunks, firsts) {
  let next = 1; const body = chunks.map((c, i) => { const first = firsts?.[i] ?? next; next = first + c.length; return writeChunk(c, first); });
  const head = Buffer.alloc(4096); head.write('ElfFile\0', 0, 'latin1');
  head.writeBigUInt64LE(BigInt(Math.max(0, chunks.length - 1)), 16); head.writeBigUInt64LE(BigInt(next), 24);
  head.writeUInt32LE(128, 32); head.writeUInt16LE(1, 36); head.writeUInt16LE(3, 38); head.writeUInt16LE(4096, 40); head.writeUInt16LE(chunks.length, 42);
  head.writeUInt32LE(crc32(head.subarray(0, 120)), 124);
  return Buffer.concat([head, ...body]);
}
