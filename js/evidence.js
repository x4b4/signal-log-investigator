// Evidence helpers: identifier redaction and indicator extraction. Pure functions, unit-tested.
import { ipContext } from './parse.js';

export function makeRedactor(events, lines) {
  const map = new Map(); const n = { ip: 0, user: 0, host: 0 };
  const add = (v, kind) => { if (v && v.length > 1 && !map.has(v)) map.set(v, `${kind}-${++n[kind]}`); };
  for (const e of events) { add(e.src, 'ip'); add(e.user, 'user'); add(e.host, 'host'); }
  for (const l of lines) for (const m of l.raw.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) add(m[0], 'ip');
  const keys = [...map.keys()].sort((a, b) => b.length - a.length).map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const re = keys.length ? new RegExp(`(?<![\\w.-])(?:${keys.join('|')})(?![\\w-]|\\.\\d)`, 'g') : null;
  const fn = str => re ? String(str).replace(re, m => map.get(m)) : str;
  fn.size = map.size; return fn;
}
export function redactDeep(v, fn) { if (typeof v === 'string') return fn(v); if (Array.isArray(v)) return v.map(x => redactDeep(x, fn)); if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, redactDeep(x, fn)])); return v; }

export function extractIndicators(findings, verdicts, includeBenign = false) {
  const fs = findings.filter(f => includeBenign || verdicts[f.id] !== 'benign');
  const ev = [...new Map(fs.flatMap(f => f.evidence).map(e => [e.n, e])).values()];
  const set = () => new Set();
  const out = { addresses: set(), urls: set(), files: set(), accounts: set(), agents: set() };
  for (const e of ev) {
    if (e.src && !['private', 'loopback', 'link-local'].includes(ipContext(e.src))) out.addresses.add(e.src);
    const text = [e.fields?.command, e.fields?.path].filter(Boolean).join(' ');
    for (const m of text.matchAll(/https?:\/\/[^\s'"|;]+/g)) out.urls.add(m[0]);
    for (const m of (e.fields?.command || '').matchAll(/(?:^|\s|=)(\/(?:tmp|dev\/shm|var\/tmp|var\/log|etc|root|home|usr\/local)\/[^\s;|&'"]+)/g)) out.files.add(m[1]);
    if (e.fields?.agent && e.category === 'web') out.agents.add(e.fields.agent);
  }
  for (const f of fs) { if (f.rule.id === 'account-change') out.accounts.add(f.key); if (f.rule.id === 'success-after-fail') out.accounts.add(f.evidence[f.evidence.length - 1].user); }
  return Object.fromEntries(Object.entries(out).map(([k, v]) => [k, [...v].sort()]));
}
