// Evidence helpers: identifier redaction and indicator extraction. Pure functions, unit-tested.
import { ipContext, isAddress } from './parse.js';
import { outsideMail } from './rules.js';

// Email addresses often occur only in a sender/recipient field or a raw line.
// Preserve assignment delimiters and punctuation around ordinary mailboxes.
const EMAIL_ADDRESS = /(?:(?<=<)[A-Za-z0-9.!#$%&'*+\/=?^_\x60{|}~-]+|(?<![A-Za-z0-9.!#$%&'*+?^{}|~_-])(?:[A-Za-z0-9.!#$%&'*+?^{}|~_-]+|"(?:[^"\\\r\n]|\\.)+"))@(?:\[(?:IPv6:)?[a-fA-F0-9:.]+\]|[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?)*)(?![\w@-]|\.[\w])/g;
const IPV4 = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)/g;

export function makeRedactor(events, lines) {
  const map = new Map(), back = new Map(); const n = { ip: 0, user: 0, host: 0 };
  const add = (v, kind) => { if (v && v.length > 1 && !map.has(v)) map.set(v, `${kind}-${++n[kind]}`); };
  for (const e of events) {
    add(e.src, 'ip'); add(e.user, 'user'); add(e.host, 'host');
    for (const to of e.fields?.forwardTo || []) add(to, 'user');
    for (const who of e.fields?.people || []) add(who, 'user');
    if (e.parser === 'mail') add(e.fields?.to, 'user');
    if (e.type === 'Service ticket requested') { add(e.fields.service, 'user'); add(e.fields.domain, 'host'); }
  }
  for (const e of events) for (const ip of [e.fields?.dst, e.fields?.awsPacketSrc, e.fields?.awsPacketDst]) if (isAddress(ip)) add(ip, 'ip');
  for (const l of lines) {
    for (const m of l.raw.matchAll(EMAIL_ADDRESS)) add(m[0], 'user');
    for (const m of l.raw.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) add(m[0], 'ip');
    // A valid IPv6 address may appear only in an unread raw record. Unlike ordinary
    // hex words or timestamps, it must pass literal validation before adding an alias.
    for (const m of l.raw.matchAll(/(?<![\w.:])[a-fA-F0-9:.]{2,45}(?![\w.:])/g)) {
      const ip = m[0].replace(/\.$/, '');
      if (ip.includes(':') && isAddress(ip)) add(ip, 'ip');
    }
  }
  const keys = [...map.keys()].sort((a, b) => b.length - a.length).map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  // Scan in one pass: whole addresses win over their known user/host parts,
  // and pseudonyms emitted by one alternative are never processed again.
  const known = keys.length ? `|(?<![\\w.-])(?:${keys.join('|')})(?![\\w-]|\\.\\d)` : '';
  const re = new RegExp(`(?:${EMAIL_ADDRESS.source})${known}|(?:${IPV4.source})`, 'g');
  const fn = str => String(str).replace(re, m => {
    if (!map.has(m)) { add(m, m.includes('@') ? 'user' : 'ip'); back.set(map.get(m), m); fn.size = map.size; }
    return map.get(m);
  });
  for (const [k, v] of map) back.set(v, k);
  fn.size = map.size; fn.map = map;
  fn.reverse = str => String(str).replace(/\b(?:ip|user|host)-\d+\b/g, m => back.get(m) ?? m);
  return fn;
}
export function redactDeep(v, fn) { if (typeof v === 'string') return fn(v); if (Array.isArray(v)) return v.map(x => redactDeep(x, fn)); if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redactDeep(x, fn)])); return v; }

export function extractIndicators(findings, verdicts, includeBenign = false) {
  const fs = findings.filter(f => includeBenign || verdicts[f.id] !== 'benign');
  const ev = [...new Map(fs.flatMap(f => f.evidence).map(e => [e.n, e])).values()];
  const set = () => new Set();
  const out = { addresses: set(), urls: set(), files: set(), accounts: set(), agents: set() };
  for (const e of ev) {
    if (e.src && !['private', 'loopback', 'link-local'].includes(ipContext(e.src))) out.addresses.add(e.src);
    if (e.type === 'Program connected out' && e.fields.dst && !['private', 'loopback', 'link-local'].includes(ipContext(e.fields.dst))) out.addresses.add(e.fields.dst);
    const text = [e.fields?.command, e.fields?.path].filter(Boolean).join(' ');
    for (const m of text.matchAll(/https?:\/\/[^\s'"|;]+/g)) out.urls.add(m[0]);
    for (const m of (e.fields?.command || '').matchAll(/(?:^|\s|=)(\/(?:tmp|dev\/shm|var\/tmp|var\/log|etc|root|home|usr\/local)\/[^\s;|&'"]+)/g)) out.files.add(m[1]);
    if (e.fields?.agent && e.category === 'web') out.agents.add(e.fields.agent);
  }
  for (const f of fs) { if (f.rule.id === 'mail-forward') for (const e of f.evidence) for (const to of outsideMail(e)) out.accounts.add(to); if (f.rule.id === 'account-change') out.accounts.add(f.key); if (f.rule.id === 'success-after-fail') out.accounts.add(f.evidence[f.evidence.length - 1].user); if (f.rule.id === 'login-after-block') { const user = f.evidence.find(e => e.type === 'Successful login')?.user; if (user) out.accounts.add(user); } }
  return Object.fromEntries(Object.entries(out).map(([k, v]) => [k, [...v].sort()]));
}

// Keep each indicator group compact without hiding the tail of long lists.
export function pageIndicators(values, requested = 0) {
  const size = 50, count = Math.max(1, Math.ceil(values.length / size));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * size, end = Math.min(values.length, start + size);
  return { count, index, start, end, rows: values.slice(start, end) };
}

/**
 * Check an AI answer against the evidence it was given. Each paragraph is
 * labelled: "supported" (cites known lines and every identifier it names
 * appears in those lines), "partial" (cites known lines, but names something
 * not in them), "unknown-lines" (cites lines that were never sent), or
 * "uncited" (makes claims without citations).
 */
export function checkCitations(text, sentLines, identifiers = [], pattern = null) {
  const byN = new Map(sentLines.map(l => [l.n, l.text]));
  return String(text).split(/\n{2,}/).map(p => p.trim()).filter(Boolean).map(para => {
    const refs = [...new Set([...para.matchAll(/\bL(\d+)(?:\s*[-–]\s*L?(\d+))?/g)].flatMap(m => {
      const a = Number(m[1]), b = m[2] ? Number(m[2]) : a; const out = []; for (let i = a; i <= Math.min(b, a + 200); i++) out.push(i); return out;
    }))];
    if (!refs.length) return { para, status: /^#|^\*\*[^*]+\*\*:?$|^[-*] *$/.test(para) || para.length < 60 ? 'heading' : 'uncited', refs, missing: [], unknown: [] };
    const unknown = refs.filter(n => !byN.has(n));
    const cited = refs.filter(n => byN.has(n)).map(n => byN.get(n)).join('\n');
    const named = new Set([...identifiers.filter(id => para.includes(id)), ...(pattern ? [...para.matchAll(pattern)].map(m => m[0]) : [])]);
    const missing = [...named].filter(id => !cited.includes(id));
    return { para, refs, unknown, missing, status: unknown.length ? 'unknown-lines' : missing.length ? 'partial' : 'supported' };
  });
}

// Copy the original inspected text, not rendered HTML, normalized fields or a
// finding's summary. Never use a network fallback if clipboard access fails.
export async function copyRawLine(raw, clipboard) {
  if (typeof raw !== 'string' || typeof clipboard?.writeText !== 'function') return false;
  try { await clipboard.writeText(raw); return true; } catch { return false; }
}

/** A late model response must never replace the answer for a newer investigation. */
export function createEvidenceRequestGate() {
  let token = null;
  return {
    begin() { if (token) return null; token = {}; return token; },
    pending: () => token !== null,
    current: candidate => token !== null && candidate === token,
    finish(candidate) { if (!token || candidate !== token) return false; token = null; return true; },
    invalidate() { const had = token !== null; token = null; return had; }
  };
}
