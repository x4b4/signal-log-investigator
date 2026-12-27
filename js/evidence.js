// Evidence helpers: identifier redaction and indicator extraction. Pure functions, unit-tested.
import { ipContext, isAddress } from './parse.js';
import { outsideMail, recordedLogin } from './rules.js';
import { canonicalIPv6, ipv6Literals } from './badlist.js';

// Email addresses often occur only in a sender/recipient field or a raw line.
// Preserve assignment delimiters and punctuation around ordinary mailboxes.
const EMAIL_ADDRESS = /(?:(?<=<)[A-Za-z0-9.!#$%&'*+\/=?^_\x60{|}~-]+|(?<![A-Za-z0-9.!#$%&'*+?^{}|~_-])(?:[A-Za-z0-9.!#$%&'*+?^{}|~_-]+|"(?:[^"\\\r\n]|\\.)+"))@(?:\[(?:IPv6:)?[a-fA-F0-9:.]+\]|[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?)*)(?![\w@-]|\.[\w])/g;
const IPV4 = /(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)/g;

// Recognized, explicitly labeled credentials: do not match prose about passwords,
// sudo's PWD (a directory), or MySQL's "using password: YES/NO" status.
const CREDENTIAL = /(?<![\w-])(?<!using )(?<prefix>["']?(?:password|passwd|(?:api|access|refresh|session|auth)[_-]?(?:key|token)|secret[_-]?access[_-]?key|client[_-]?secret|secret[_-]?key|secret|token|authorization)["']?[ \t]*[:=][ \t]*)(?<value>"(?:\\[^\r\n]|[^"\\\r\n])*"?|'(?:\\[^\r\n]|[^'\\\r\n])*'?|(?:Bearer|Basic)[ \t]+[^\s&,;{}<>()[\]"']+|[^\s&,;{}<>()[\]"']+)/gi;

function credentialMatch(m) {
  const { prefix, value } = m.groups;
  const quote = /^["']/.test(value) ? value[0] : '';
  let escapes = 0;
  if (quote && value.endsWith(quote)) for (let i = value.length - 2; i >= 0 && value[i] === '\\'; i--) escapes++;
  const close = quote && value.length > 1 && value.endsWith(quote) && escapes % 2 === 0 ? quote : '';
  const inner = quote ? value.slice(1, close ? -1 : undefined) : value;
  const scheme = /^authorization["']?[ \t]*[:=]/i.test(prefix.replace(/^["']/, '')) ? inner.match(/^(?:Bearer|Basic)[ \t]+/i)?.[0] : '';
  if (/^authorization["']?[ \t]*[:=]/i.test(prefix.replace(/^["']/, '')) && !scheme) return null;
  const secret = inner.slice(scheme?.length || 0);
  if (!secret) return null;
  // Preserve JSON quotation. Decoded strings can also appear in parsed fields.
  let decoded;
  if (quote === '"' && close && !scheme) { try { decoded = JSON.parse(value); } catch {} }
  return { prefix: prefix + quote + (scheme || ''), secret, close, decoded };
}

export function makeRedactor(events, lines) {
  const map = new Map(), back = new Map(); const n = { ip: 0, user: 0, host: 0, secret: 0 };
  const add = (v, kind) => { if (v && v.length > 1 && !map.has(v)) map.set(v, `${kind}-${++n[kind]}`); };
  // First collect explicit secret values from all lines, including unread ones.
  // A value may also appear later as a parsed field, URL or copied indicator.
  // Explicit assignments are always hidden. Limit the extra literal index so
  // attacker-controlled megabytes or thousands of unique values can't enlarge
  // the combined identifier regex without bound.
  let secretBudget = 65536;
  const canIndex = v => v.length >= 2 && v.length <= 2048 && v.length <= secretBudget;
  const addSecret = v => {
    if (!v) return 'secret-hidden';
    if (!map.has(v)) {
      if (n.secret >= 512 || !canIndex(v)) return 'secret-hidden';
      secretBudget -= v.length; add(v, 'secret');
    }
    return map.get(v).startsWith('secret-') ? map.get(v) : 'secret-hidden';
  };
  for (const l of lines) for (const m of l.raw.matchAll(CREDENTIAL)) {
    const c = credentialMatch(m); if (!c) continue;
    const alias = addSecret(c.secret);
    if (alias !== 'secret-hidden' && typeof c.decoded === 'string' && !map.has(c.decoded) && canIndex(c.decoded)) {
      secretBudget -= c.decoded.length; map.set(c.decoded, alias);
    }
  }
  for (const e of events) {
    add(e.src, 'ip'); add(e.user, 'user'); add(e.host, 'host');
    add(e.fields?.storageAccount, 'host'); add(e.fields?.storageProject, 'host');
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
    for(const {literal} of ipv6Literals(l.raw)) add(literal,'ip');
  }
  // A normalized list entry can use the alias of the same recorded IPv6
  // address without changing the aliases or reverse spelling of raw proof.
  const v6ProofAliases=new Map();
  for(const [literal,alias] of map)if(alias.startsWith('ip-')&&literal.includes(':')){
    const value=canonicalIPv6(literal);
    if(value&&!v6ProofAliases.has(value))v6ProofAliases.set(value,alias);
  }
  const keys = [...map.keys()].sort((a, b) => b.length - a.length).map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  // Scan in one pass: whole addresses win over their known user/host parts,
  // and pseudonyms emitted by one alternative are never processed again.
  const known = keys.length ? `|(?<![\\w.-])(?:${keys.join('|')})(?![\\w-]|\\.\\d)` : '';
  const re = new RegExp(`(?:${EMAIL_ADDRESS.source})${known}|(?:${IPV4.source})`, 'g');
  const knownIdentifiers = str => String(str).replace(re, m => {
    if (!map.has(m)) { add(m, m.includes('@') ? 'user' : 'ip'); back.set(map.get(m), m); fn.size = map.size; }
    return map.get(m);
  });
  // A normalized list range/address can appear only in a finding or report,
  // not verbatim in the input events. Recognize complete IPv6 literals in
  // the final text too, including an on-list: ID. Do not leak such a range
  // merely because its network address isn't one of the recorded hosts.
  const identifiers=str=>{
    const text=String(str);let out='',from=0;
    for(const {literal,index,value} of ipv6Literals(text,true)){
      if(!map.has(literal)){
        const proof=v6ProofAliases.get(value);
        if(proof)map.set(literal,proof);
        else {add(literal,'ip');back.set(map.get(literal),literal);v6ProofAliases.set(value,map.get(literal));}
        fn.size=map.size;
      }
      out+=knownIdentifiers(text.slice(from,index))+map.get(literal);
      from=index+literal.length;
    }
    return out+knownIdentifiers(text.slice(from));
  };
  // Explicit labels also protect one-character secrets and notes not in the original logs.
  const fn = str => {
    const text = String(str); let out = '', from = 0;
    for (const m of text.matchAll(CREDENTIAL)) {
      const c = credentialMatch(m); if (!c) continue;
      out += identifiers(text.slice(from, m.index)) + c.prefix + addSecret(c.secret) + c.close;
      from = m.index + m[0].length;
    }
    fn.size = map.size;
    return out + identifiers(text.slice(from));
  };
  // Credentials must never be restored from aliases in a model's answer.
  for (const [k, v] of map) if (!v.startsWith('secret-')) back.set(v, k);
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
  for (const f of fs) { if (f.rule.id === 'mail-forward') for (const e of f.evidence) for (const to of outsideMail(e)) out.accounts.add(to); if (f.rule.id === 'account-change') out.accounts.add(f.key); if (['success-after-fail', 'login-after-block'].includes(f.rule.id)) { const user = recordedLogin(f)?.user; if (user) out.accounts.add(user); } }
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
