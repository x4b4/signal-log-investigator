// A list of known-bad addresses, websites and files, pasted from a security warning or blocklist.
// Everything stays in the browser: entries are only compared with the log lines. Pure functions, no DOM.
const HOST = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$/;
const FILE = /\.(?:exe|dll|ps1|bat|cmd|vbs|jse?|lnk|msi|docx?|xlsx?|pptx?|pdf|txt|csv|log|json|xml|html?|php|aspx?|png|jpe?g|gif|rar)$/;
const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/;
const number = ip => { const p = ip.split('.'); return p.length === 4 && p.every(x => /^\d{1,3}$/.test(x) && Number(x) < 256) ? p.reduce((n, x) => n * 256 + Number(x), 0) : null; };
const v6 = s => { if ((s.match(/:/g) || []).length < 2 || !/^[a-f0-9:.]+$/.test(s)) return null; try { return new URL(`http://[${s}]`).hostname.slice(1, -1); } catch { return null; } };
/** Warnings break addresses on purpose, as in hxxp://bad[.]example, so nobody opens one by accident. */
const mend = s => s.replace(/^["'<(]+|["'>),.;]+$/g, '').replace(/[[({](?:\.|dot)[\])}]/gi, '.').replace(/\[(:|:\/\/|@)\]/g, '$1').replace(/^(?:hxxp|h\*\*p|meow)(s?):/i, 'http$1:').toLowerCase();

/** One entry as { kind, value }, or null. `link` marks a web address, which in a table may only be a reference. */
function read(word) {
  let s = mend(word), link = false;
  if (HASH.test(s)) return { kind: 'hash', value: s };
  const net = s.match(/^([\d.]+)\/(\d{1,2})$/);
  if (net) { const n = number(net[1]), bits = Number(net[2]); return n === null || bits < 8 || bits > 32 ? null : bits === 32 ? { kind: 'ip', value: net[1] } : { kind: 'net', value: s, size: 2 ** (32 - bits), from: Math.floor(n / 2 ** (32 - bits)) }; }
  if (/^[a-z][a-z+.-]*:\/\//.test(s)) { link = true; try { s = new URL(s.replace(/^[a-z+.-]+:/, 'http:')).hostname.replace(/^\[|\]$/g, ''); } catch { return null; } }
  const six = v6(s); if (six) return { kind: 'ip', value: six, link };
  s = s.replace(/^(?:\*\.|\.|[^\s@/]+@)/, '').replace(/\/.*$/, '').replace(/:\d{1,5}$/, '');
  if (number(s) !== null) return { kind: 'ip', value: s, link };
  return HOST.test(s) && !FILE.test(s) ? { kind: 'name', value: s, link } : null;
}

/** Read a pasted list: one entry per line, or a table with commas, tabs or bars. Lines starting with # are notes. */
export function readBadList(text) {
  const list = { ips: new Set(), names: new Set(), hashes: new Set(), nets: [], size: 0, skipped: 0 };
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
      else list[{ ip: 'ips', name: 'names', hash: 'hashes' }[x.kind]].add(x.value);
    }
  }
  list.size = list.ips.size + list.names.size + list.hashes.size + list.nets.length;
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
  if (list.ips.size && low.includes(':')) for (const [s] of low.matchAll(/(?<![\w:.])[a-f0-9]{0,4}(?::[a-f0-9]{0,4}){2,7}(?![\w:])/g)) { const ip = v6(s); if (ip && list.ips.has(ip)) found.add(ip); }
  if (list.names.size) for (const [name] of low.matchAll(/[a-z0-9_-]+(?:\.[a-z0-9_-]+)+/g)) {
    for (let s = name; s.includes('.'); s = s.slice(s.indexOf('.') + 1)) if (list.names.has(s)) found.add(s);
  }
  if (list.hashes.size) for (const [h] of low.matchAll(/(?<![a-f0-9])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-f0-9])/g)) if (list.hashes.has(h)) found.add(h);
  return found;
}


/** Show what the current list check actually found, never re-scan raw lines or infer safety. */
export function badListCoverage(list, findings, checked) {
  const entries = [...list.ips, ...list.nets.map(n => n.value), ...list.names, ...list.hashes];
  const byKey = new Map(checked ? findings.filter(f => f.rule.id === 'on-list' && f.evidence.length).map(f => [f.key, f]) : []);
  const matches = [], rest = [];
  for (const value of entries) {
    const found = byKey.get(value);
    if (found) matches.push({ value, finding: found.id, lines: new Set(found.evidence.map(e => e.n)).size });
    else rest.push({ value, finding: null, lines: 0 });
  }
  return { rows: [...matches, ...rest], matched: matches.length, checked: Boolean(checked) };
}
