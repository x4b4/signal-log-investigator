// Evidence helpers: identifier redaction and indicator extraction. Pure functions, unit-tested.
import { ipContext, isAddress } from './parse.js';
import { outsideMail, recordedLogin } from './rules.js';
import { canonicalIPv6, ipv6Literals } from './badlist.js';

// Split only the original log text. A recorded name like "mark" or "amp"
// must never match generated tag names or HTML entities. Keep decoration bounded.
export function findingHighlightParts(raw, finding) {
  const text = String(raw ?? ''), keys = new Set();
  let size = 0;
  for (const value of [finding?.key, ...(finding?.evidence || []).map(e => e.user)]) {
    if (typeof value !== 'string' || value.length <= 2 || keys.has(value)) continue;
    keys.add(value); size += value.length;
    if (keys.size > 128 || size > 4096) return [text];
  }
  if (!keys.size) return [text];
  const escaped = [...keys].sort((a, b) => b.length - a.length)
    .map(k => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  let end = 0;
  const parts = [];
  for (const m of text.matchAll(new RegExp(escaped.join('|'), 'g'))) {
    parts.push(text.slice(end, m.index), m[0]); end = m.index + m[0].length;
    if (parts.length >= 1000) break;
  }
  parts.push(text.slice(end));
  return parts;
}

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

const INDICATOR_GROUPS = ['addresses', 'urls', 'files', 'accounts', 'agents'];

// Share extraction with the evidence view so every displayed value can be
// traced back to the same physical lines, not a substring search of raw text.
function eachIndicator(findings, verdicts, includeBenign, emit) {
  const fs = findings.filter(f => includeBenign || verdicts[f.id] !== 'benign');
  const ev = [...new Map(fs.flatMap(f => f.evidence).map(e => [e.n, e])).values()];
  for (const e of ev) {
    if (e.src && !['private', 'loopback', 'link-local'].includes(ipContext(e.src))) emit('addresses', e.src, e);
    if (e.type === 'Program connected out' && e.fields.dst && !['private', 'loopback', 'link-local'].includes(ipContext(e.fields.dst))) emit('addresses', e.fields.dst, e);
    const text = [e.fields?.command, e.fields?.path].filter(Boolean).join(' ');
    for (const m of text.matchAll(/https?:\/\/[^\s'"|;]+/g)) emit('urls', m[0], e);
    for (const m of (e.fields?.command || '').matchAll(/(?:^|\s|=)(\/(?:tmp|dev\/shm|var\/tmp|var\/log|etc|root|home|usr\/local)\/[^\s;|&'"]+)/g)) emit('files', m[1], e);
    if (e.fields?.agent && e.category === 'web') emit('agents', e.fields.agent, e);
  }
  for (const f of fs) {
    if (f.rule.id === 'mail-forward') for (const e of f.evidence) for (const to of outsideMail(e)) emit('accounts', to, e);
    if (f.rule.id === 'account-change') for (const e of f.evidence) emit('accounts', f.key, e);
    if (['success-after-fail', 'login-after-block'].includes(f.rule.id)) {
      const login = recordedLogin(f);
      if (login?.user) emit('accounts', login.user, login);
    }
  }
}

export function extractIndicators(findings, verdicts, includeBenign = false) {
  const out = Object.fromEntries(INDICATOR_GROUPS.map(k => [k, new Set()]));
  eachIndicator(findings, verdicts, includeBenign, (group, value) => out[group].add(value));
  return Object.fromEntries(Object.entries(out).map(([k, v]) => [k, [...v].sort()]));
}

function indicatorLines(findings, verdicts, group, value) {
  const matches = new Map();
  eachIndicator(findings, verdicts, false, (kind, v, e) => {
    if (kind === group && v === value && typeof e.raw === 'string') matches.set(e.n, e);
  });
  return [...matches.values()];
}

export function indicatorEvidenceSelection(findings, verdicts, group, value) {
  const evidence = indicatorLines(findings, verdicts, group, value).map(e => ({ n: e.n, raw: e.raw }));
  return evidence.length ? { kind: 'indicator-selection', title: 'Indicator evidence', group, value, evidence } : null;
}

export function resolveIndicatorEvidenceSelection(selection, findings, verdicts) {
  const original = new Map(selection.evidence.map(e => [e.n, e.raw]));
  const evidence = indicatorLines(findings, verdicts, selection.group, selection.value)
    .filter(e => original.has(e.n) && original.get(e.n) === e.raw);
  // Keep an empty scope when the proof disappears after reanalysis or review.
  return { title: selection.title, evidence };
}

// Search the displayed indicator strings only. Keep exact values and order
// so a result still opens the same proof, not a raw-text query.
export function filterIndicators(values, search = '') {
  const term = String(search).trim().toLowerCase();
  return term ? values.filter(value => value.toLowerCase().includes(term)) : values;
}

// Keep each indicator group compact without hiding the tail of long lists.
export function pageIndicators(values, requested = 0) {
  const size = 50, count = Math.max(1, Math.ceil(values.length / size));
  const index = Math.max(0, Math.min(count - 1, Number.isInteger(requested) ? requested : 0));
  const start = index * size, end = Math.min(values.length, start + size);
  return { count, index, start, end, rows: values.slice(start, end) };
}

// The local helper caps transmitted line text at 2,000 Unicode characters
// and context at 8,000. Send and check the same bounded text, without a
// partial identifier at the cut point. This does not modify original logs.
const TOKEN = /[\p{L}\p{N}_@.:\-]/u, AI_CLIP_MARKER=' [truncated]';
export function clipAiText(value, limit) {
  const text=String(value), chars=[];
  for(const c of text){chars.push(c);if(chars.length>limit)break;}
  if(chars.length<=limit)return {text,clipped:false};
  const marker=AI_CLIP_MARKER, cut=Math.max(0,limit-marker.length);
  let end=cut;
  if(TOKEN.test(chars[end-1]||'')&&TOKEN.test(chars[end]||''))while(end>0&&TOKEN.test(chars[end-1]))end--;
  return {text:chars.slice(0,end).join('')+marker.slice(0,limit),clipped:true};
}

// Whole identifiers, not substrings: ip-1 is not ip-10, and a plain account
// name isn't a different account's suffix. A sentence-ending dot is okay.
const ID_PART=/[\p{L}\p{N}_@-]/u;
const atCodePoint=(s,i)=>i>=0&&i<s.length?String.fromCodePoint(s.codePointAt(i)):'';
const beforeCodePoint=(s,i)=>{const low=s.charCodeAt(i-1);return atCodePoint(s,i-(low>=0xdc00&&low<=0xdfff?2:1));};
function wholeAt(text,start,length) {
  const end=start+length, before=beforeCodePoint(text,start), after=atCodePoint(text,end);
  return !ID_PART.test(before)&&!(before==='.'&&ID_PART.test(beforeCodePoint(text,start-1)))&&
    !ID_PART.test(after)&&!(after==='.'&&ID_PART.test(atCodePoint(text,end+1)));
}
function names(text,id) {
  if(!id)return false;
  for(let from=0,i;(i=text.indexOf(id,from))!==-1;from=i+id.length)if(wholeAt(text,i,id.length))return true;
  return false;
}
function literalIdentifiers(text) {
  const out=new Map(), six=[...ipv6Literals(text,true)];let ipv6At=0;
  for(const {literal,value} of six)out.set('ipv6:'+value,literal);
  for(const m of text.matchAll(IPV4)){
    // A dotted tail of a valid IPv6 literal is part of that address, not a
    // second independent IPv4 claim.
    while(ipv6At<six.length&&six[ipv6At].index+six[ipv6At].literal.length<=m.index)ipv6At++;
    const v=six[ipv6At];
    if(v&&m.index>=v.index&&m.index+m[0].length<=v.index+v.literal.length)continue;
    if(isAddress(m[0]))out.set('ipv4:'+m[0],m[0]);
  }
  for(const m of text.matchAll(EMAIL_ADDRESS))out.set('email:'+m[0],m[0]);
  return out;
}
const MAX_RANGE=2000, MAX_BAD=20;
const HEADING_LABELS=new Set(['header','summary','overview','evidence','findings','recommendations','next steps','what happened','what to check next','limitations','conclusion','assessment','benign explanations']);
const isHeading=p=>/^(?:#{1,6}\s+[^\n]+|[-*]\s*)$/.test(p)||HEADING_LABELS.has(p.replace(/^\*\*|\*\*$/g,'').replace(/:$/,'').replace(/\*\*$/,'').trim().toLowerCase());

/**
 * Check references and recognizable identifiers, not whether reasoning is
 * correct. Only actually supplied line numbers become clickable. Invalid
 * ranges or omitted rows cannot be silently truncated into a green check.
 */
export function checkCitations(text, sentLines, identifiers = [], pattern = null) {
  const aliasPattern=pattern||/\b(?:ip|user|host|secret)-\d+\b/g;
  const byN=new Map(sentLines.map(l=>{
    const text=String(l.text);
    // The transmitted clipping notice is metadata, not a log identifier.
    return [l.n,l.clipped&&text.endsWith(AI_CLIP_MARKER)?text.slice(0,-AI_CLIP_MARKER.length):text];
  })), literalByN=new Map();
  // Known account/host names complement literal IP/email and alias checks.
  // IPs and emails already have a whole-literal matcher.
  const known=[...new Set(identifiers.filter(id=>typeof id==='string'&&id&&!isAddress(id)&&!(id.includes('@')&&literalIdentifiers(id).has('email:'+id))))];
  return String(text).split(/\n{2,}/).map(p=>p.trim()).filter(Boolean).map(para=>{
    const refs=new Set(),unknown=new Set(),invalid=new Set(),ranges=new Set();let moreUnknown=false,moreInvalid=false;
    const badRange=value=>{const v=value.slice(0,80);if(invalid.size<MAX_BAD)invalid.add(v);else if(!invalid.has(v))moreInvalid=true;};
    // Require complete numerical tokens. An attempted but malformed range
    // (L12-Lx) is invalid, not a valid single-line citation.
    for(const m of para.matchAll(/\bL(\d+)\b(?:\s*[-–—]\s*L?(\d+)\b)?/g)){
      const suffix=para.slice(m.index+m[0].length), malformed=suffix.match(/^(?:\s*[-–—]\s*(?:L\w*|\d\w*|$)|\.\d+\w*)/);
      const a=Number(m[1]),b=m[2]===undefined?a:Number(m[2]);
      if(malformed||!Number.isSafeInteger(a)||!Number.isSafeInteger(b)||a<1||b<a||b-a+1>MAX_RANGE){
        badRange(m[0]+(malformed?.[0]||''));continue;
      }
      const key=a+':'+b;if(ranges.has(key))continue;ranges.add(key);
      for(let n=a;n<=b;n++){
        if(byN.has(n))refs.add(n);
        else if(unknown.size<MAX_BAD)unknown.add(n);
        else if(!unknown.has(n))moreUnknown=true;
      }
    }
    const actual=[...refs], missingLines=[...unknown], invalidRanges=[...invalid];
    if(!actual.length&&!missingLines.length&&!invalidRanges.length)return {para,status:isHeading(para)?'heading':'uncited',refs:[],missing:[],unknown:[],invalid:[]};
    const cited=actual.map(n=>byN.get(n)).join('\n'), answerIdentifiers=literalIdentifiers(para), citedIdentifiers=new Set();
    for(const n of actual){
      if(!literalByN.has(n))literalByN.set(n,literalIdentifiers(byN.get(n)));
      for(const key of literalByN.get(n).keys())citedIdentifiers.add(key);
    }
    const missing=new Set([...answerIdentifiers].filter(([key])=>!citedIdentifiers.has(key)).map(([,id])=>id));
    for(const id of known)if(names(para,id)&&!names(cited,id))missing.add(id);
    for(const m of para.matchAll(aliasPattern))if(wholeAt(para,m.index,m[0].length)&&!names(cited,m[0]))missing.add(m[0]);
    return {para,refs:actual,unknown:missingLines,invalid:invalidRanges,moreUnknown,moreInvalid,missing:[...missing],
      status:missingLines.length||invalidRanges.length?'unknown-lines':missing.size?'partial':'supported'};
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
