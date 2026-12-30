// A list of known-bad addresses, websites and files, pasted from a security warning or blocklist.
// Everything stays in the browser: entries are only compared with the log lines. Pure functions, no DOM.
const HOST = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$/;
const FILE = /\.(?:exe|dll|ps1|bat|cmd|vbs|jse?|lnk|msi|docx?|xlsx?|pptx?|pdf|txt|csv|log|json|xml|html?|php|aspx?|png|jpe?g|gif|rar)$/;
const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/;
const number = ip => { const p = ip.split('.'); return p.length === 4 && p.every(x => /^\d{1,3}$/.test(x) && Number(x) < 256) ? p.reduce((n, x) => n * 256 + Number(x), 0) : null; };
// URL parses a bracketed literal locally (no request); keep one canonical
// spelling for the list while the recorded address and raw proof stay intact.
export const canonicalIPv6 = s => {
  if (typeof s !== 'string' || s.length > 45 || !s.includes(':') || !/^[a-f0-9:.]+$/i.test(s)) return null;
  try { return new URL(`http://[${s}]`).hostname.slice(1,-1); } catch { return null; }
};
export function* ipv6Literals(text, findingIds=false) {
  const pattern = findingIds ? /(?:(?<![\w:.])|(?<=on-list:))[a-f0-9:.]{2,45}(?![\w:.])/gi :
    /(?<![\w:.])[a-f0-9:.]{2,45}(?![\w:.])/gi;
  for (const m of String(text).matchAll(pattern)) {
    const literal=m[0].replace(/\.$/,''); // sentence punctuation, not part of the IP
    const value=canonicalIPv6(literal);
    if(value) yield {literal,value,index:m.index};
  }
}
// Canonical URL output contains eight groups or a single compressed run.
const int6 = ip => {
  const [a,b]=ip.split('::'), left=a?a.split(':'):[], right=b?b.split(':'):[];
  const parts=b===undefined?left:[...left,...Array(8-left.length-right.length).fill('0'),...right];
  return BigInt('0x'+parts.map(p=>p.padStart(4,'0')).join(''));
};
const address6 = n => canonicalIPv6(n.toString(16).padStart(32,'0').match(/.{4}/g).join(':'));
const prefix6 = (n,bits) => n>>BigInt(128-bits);
function network6(ip,bits) {
  const prefix=prefix6(int6(ip),bits);
  return {kind:'net6',value:`${address6(prefix<<BigInt(128-bits))}/${bits}`,bits,prefix};
}
/** Warnings break addresses on purpose, as in hxxp://bad[.]example, so nobody opens one by accident. */
const mend = s => s.replace(/^["'<(]+|["'>),.;]+$/g, '').replace(/[[({](?:\.|dot)[\])}]/gi, '.').replace(/\[(:|:\/\/|@)\]/g, '$1').replace(/^(?:hxxp|h\*\*p|meow)(s?):/i, 'http$1:').toLowerCase();

/** One entry as { kind, value }, or null. `link` marks a web address, which in a table may only be a reference. */
function read(word) {
  let s = mend(word), link = false;
  if (HASH.test(s)) return { kind: 'hash', value: s };
  const net = s.match(/^([\d.]+)\/(\d{1,2})$/);
  if (net) { const n = number(net[1]), bits = Number(net[2]); return n === null || bits < 8 || bits > 32 ? null : bits === 32 ? { kind: 'ip', value: net[1] } : { kind: 'net', value: s, size: 2 ** (32 - bits), from: Math.floor(n / 2 ** (32 - bits)) }; }
  const net6=s.match(/^([a-f0-9:.]+)\/(\d{1,3})$/);
  if(net6&&net6[1].includes(':')) {
    const ip=canonicalIPv6(net6[1]), bits=Number(net6[2]);
    // Reject enormous catch-all ranges, as with IPv4 prefixes below /8.
    return !ip||bits<16||bits>128?null:bits===128?{kind:'ip',value:ip}:network6(ip,bits);
  }
  if (/^[a-z][a-z+.-]*:\/\//.test(s)) { link = true; try { s = new URL(s.replace(/^[a-z+.-]+:/, 'http:')).hostname.replace(/^\[|\]$/g, ''); } catch { return null; } }
  const six = canonicalIPv6(s); if (six) return { kind: 'ip', value: six, link };
  s = s.replace(/^(?:\*\.|\.|[^\s@/]+@)/, '').replace(/\/.*$/, '').replace(/:\d{1,5}$/, '');
  if (number(s) !== null) return { kind: 'ip', value: s, link };
  return HOST.test(s) && !FILE.test(s) ? { kind: 'name', value: s, link } : null;
}

/** Read a pasted list: one entry per line, or a table with commas, tabs or bars. Lines starting with # are notes. */
export function readBadList(text) {
  const list = { ips: new Set(), names: new Set(), hashes: new Set(), nets: [], nets6: [], v6ByBits: new Map(), hasV6: false, size: 0, skipped: 0 };
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim().replace(/^(?:0\.0\.0\.0|127\.0\.0\.1)\s+(?=\S)/, ''); // a hosts file
    if (!line || /^(?:#|;|\/\/)/.test(line)) continue;
    const got = [];
    for (const cell of line.split(/[,;\t|]/)) {
      const words = cell.trim().replace(/\s+(?:#|\/\/|-|–|\().*$/, '').split(/\s+/), entries = words.map(read);
      if (entries.every(Boolean)) for (const x of entries) if (!x.link || !got.length) got.push(x);
    }
    if (!got.length) list.skipped++;
    for (const x of got) {
      if (x.kind === 'net') { if (!list.nets.some(n => n.value === x.value)) list.nets.push(x); }
      else if(x.kind==='net6') {
        let group=list.v6ByBits.get(x.bits);
        if(!group)list.v6ByBits.set(x.bits,group=new Map());
        if(!group.has(x.prefix)){group.set(x.prefix,x.value);list.nets6.push(x.value);}
        list.hasV6=true;
      } else {
        list[{ ip: 'ips', name: 'names', hash: 'hashes' }[x.kind]].add(x.value);
        if(x.kind==='ip'&&x.value.includes(':'))list.hasV6=true;
      }
    }
  }
  list.size = list.ips.size + list.names.size + list.hashes.size + list.nets.length + list.nets6.length;
  return list;
}

/** Every entry of the list that a piece of log text names. A name also covers the names under it. */
export function onBadList(text, list) {
  const found = new Set(), low = String(text).toLowerCase();
  // "Chrome/108.0.0.0" is a version, not an address.
  if (list.ips.size || list.nets.length) for (const [ip] of low.matchAll(/(?<![\w.]|[a-z]\/)\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)/g)) {
    if (list.ips.has(ip)) found.add(ip);
    const n = list.nets.length ? number(ip) : null;
    if (n !== null) for (const net of list.nets) if (Math.floor(n / net.size) === net.from) found.add(net.value);
  }
  // Match a complete literal, including IPv4-mapped IPv6, never a valid-
  // looking head of a malformed longer address. Lookup is bounded by the
  // number of prefix lengths (113), not the number of listed networks.
  if(list.hasV6&&low.includes(':'))for(const {value:ip} of ipv6Literals(low)){
    if(list.ips.has(ip))found.add(ip);
    if(list.v6ByBits.size){
      const n=int6(ip);
      for(const [bits,group] of list.v6ByBits){const match=group.get(prefix6(n,bits));if(match)found.add(match);}
    }
  }
  if (list.names.size) for (const [name] of low.matchAll(/[a-z0-9_-]+(?:\.[a-z0-9_-]+)+/g)) {
    for (let s = name; s.includes('.'); s = s.slice(s.indexOf('.') + 1)) if (list.names.has(s)) found.add(s);
  }
  if (list.hashes.size) for (const [h] of low.matchAll(/(?<![a-f0-9])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-f0-9])/g)) if (list.hashes.has(h)) found.add(h);
  return found;
}


/** Show what the current list check actually found, never re-scan raw lines or infer safety. */
export function badListCoverage(list, findings, checked) {
  const entries = [...list.ips, ...list.nets.map(n => n.value), ...list.nets6, ...list.names, ...list.hashes];
  const byKey = new Map(checked ? findings.filter(f => f.rule.id === 'on-list' && f.evidence.length).map(f => [f.key, f]) : []);
  const matches = [], rest = [];
  for (const value of entries) {
    const found = byKey.get(value);
    if (found) matches.push({ value, finding: found.id, lines: new Set(found.evidence.map(e => e.n)).size });
    else rest.push({ value, finding: null, lines: 0 });
  }
  return { rows: [...matches, ...rest], matched: matches.length, checked: Boolean(checked) };
}

/** Filter the recorded entries for review; never rerun detection or infer safety. */
export function filterBadListCoverage(result, query, matchedOnly = false) {
  const term = String(query || '').trim().toLowerCase();
  return result.rows.filter(row => (!matchedOnly || result.checked && row.finding) &&
    row.value.toLowerCase().includes(term));
}
