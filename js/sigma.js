// Signal — Sigma rule import (a practical subset).
// Supports: field matches with modifiers contains / startswith / endswith / re / all,
// lists (OR), maps (AND), keyword lists, and conditions using and / or / not,
// parentheses, "1 of x*", "all of x*", "1 of them", "all of them".
// Fields are mapped onto Signal's normalized events; unmapped fields fall back to
// matching the raw line, and the import reports which fields were mapped how.

// ---------- minimal YAML (enough for Sigma) ----------
function scalar(v) {
  v = v.trim();
  if (v === '' || v === '~' || v === 'null') return null;
  if (/^(['"]).*\1$/.test(v)) return v.slice(1, -1).replace(/''/g, "'");
  if (/^-?\d+(\.\d+)?$/.test(v)) return Number(v);
  if (v === 'true' || v === 'false') return v === 'true';
  if (v.startsWith('[') && v.endsWith(']')) return v.slice(1, -1).split(',').map(x => scalar(x)).filter(x => x !== null);
  return v;
}
const stripComment = l => { let q = null; for (let i = 0; i < l.length; i++) { const c = l[i]; if (q) { if (c === q) q = null; } else if (c === '"' || c === "'") q = c; else if (c === '#' && (i === 0 || /\s/.test(l[i - 1]))) return l.slice(0, i); } return l; };

export function parseYAML(text) {
  const lines = text.replace(/\t/g, '  ').split(/\r?\n/).map(stripComment).map(l => l.replace(/\s+$/, '')).filter(l => l.trim() && l.trim() !== '---');
  let i = 0;
  const indent = l => l.match(/^ */)[0].length;
  function block(min) {
    if (i >= lines.length) return null;
    const ind = indent(lines[i]);
    if (ind < min) return null;
    if (lines[i].trim().startsWith('- ') || lines[i].trim() === '-') {
      const arr = [];
      while (i < lines.length && indent(lines[i]) === ind && lines[i].trim().startsWith('-')) {
        const rest = lines[i].trim().slice(1).trim(); i++;
        if (!rest) arr.push(block(ind + 1));
        else if (/^[^'"[{][^:]*:\s/.test(rest) || /^[^'"[{][^:]*:$/.test(rest)) { lines.splice(i, 0, ' '.repeat(ind + 2) + rest); arr.push(block(ind + 1)); }
        else arr.push(scalar(rest));
      }
      return arr;
    }
    const obj = {};
    while (i < lines.length && indent(lines[i]) === ind && !lines[i].trim().startsWith('- ')) {
      const m = lines[i].trim().match(/^([^:]+?):(?:\s+(.*))?$/);
      if (!m) throw new Error(`Cannot read line: ${lines[i].trim()}`);
      i++;
      const key = m[1].trim().replace(/^(['"])(.*)\1$/, '$2');
      if (m[2] === undefined || m[2] === '') obj[key] = i < lines.length && indent(lines[i]) > ind ? block(ind + 1) : (i < lines.length && indent(lines[i]) === ind && lines[i].trim().startsWith('- ') ? block(ind) : null);
      else if (m[2] === '|' || m[2] === '>') { const parts = []; while (i < lines.length && indent(lines[i]) > ind) parts.push(lines[i++].trim()); obj[key] = parts.join(m[2] === '|' ? '\n' : ' '); }
      else obj[key] = scalar(m[2]);
    }
    return obj;
  }
  return block(0);
}

// ---------- field mapping ----------
const FIELD_MAP = {
  commandline: 'cmd', command: 'cmd', processcommandline: 'cmd', image: 'cmd', newprocessname: 'cmd',
  user: 'user', username: 'user', targetusername: 'user', subjectusername: 'user', accountname: 'user', 'cs-username': 'user',
  src_ip: 'src', srcip: 'src', sourceip: 'src', ipaddress: 'src', 'c-ip': 'src', clientip: 'src', source_ip: 'src', sourceaddress: 'src',
  'cs-uri-stem': 'path', 'cs-uri-query': 'path', 'c-uri': 'path', uri: 'path', url: 'path', 'cs-uri': 'path', request: 'path',
  'sc-status': 'status', status: 'status', status_code: 'status',
  eventid: 'event', eventcode: 'event', 'cs-method': 'method', method: 'method',
  'cs-user-agent': 'agent', 'c-useragent': 'agent', useragent: 'agent',
  destinationport: 'port', dst_port: 'port', dport: 'port', computer: 'host', hostname: 'host', computername: 'host'
};
const GET = {
  cmd: e => e.fields?.command ?? (e.category === 'process' || e.category === 'priv' ? e.raw : undefined), user: e => e.user, src: e => e.src,
  path: e => e.fields?.path, status: e => e.fields?.status, event: e => e.fields?.eventId, method: e => e.fields?.method,
  agent: e => e.fields?.agent, port: e => e.fields?.dport, host: e => e.host
};

function valueTest(mods, value) {
  const all = mods.includes('all'); const values = (Array.isArray(value) ? value : [value]).map(v => v === null ? '' : String(v));
  let one;
  if (mods.includes('re')) { const res = values.map(v => new RegExp(v, mods.includes('i') ? 'i' : '')); one = (s, k) => res[k].test(s); }
  else {
    const vs = values.map(v => v.toLowerCase());
    const op = mods.includes('contains') ? (s, v) => s.includes(v) : mods.includes('startswith') ? (s, v) => s.startsWith(v) : mods.includes('endswith') ? (s, v) => s.endsWith(v) : null;
    one = (s, k) => { const v = vs[k]; if (op) return op(s.toLowerCase(), v.replace(/^\*|\*$/g, '')); if (v.includes('*')) return new RegExp('^' + v.split('*').map(x => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$', 'i').test(s); return s.toLowerCase() === v; };
  }
  return s => { if (s === undefined || s === null) return false; s = String(s); const r = values.map((_, k) => one(s, k)); return all ? r.every(Boolean) : r.some(Boolean); };
}

function selectionTest(sel, notes) {
  if (Array.isArray(sel)) {
    if (sel.every(x => typeof x !== 'object' || x === null)) { const t = valueTest(['contains'], sel); notes.add('keywords → raw line'); return e => t(e.raw); }
    const parts = sel.map(x => selectionTest(x, notes)); return e => parts.some(p => p(e));
  }
  if (typeof sel !== 'object' || sel === null) { const t = valueTest(['contains'], sel); return e => t(e.raw); }
  const parts = Object.entries(sel).map(([k, v]) => {
    const [field, ...mods] = k.split('|'); const mapped = FIELD_MAP[field.toLowerCase()];
    notes.add(mapped ? `${field} → ${mapped}` : `${field} → raw line (not a Signal field)`);
    const t = valueTest(mods, v);
    return mapped ? e => t(GET[mapped](e)) : e => valueTest(['contains', ...mods.filter(m => m === 'all')], v)(e.raw);
  });
  return e => parts.every(p => p(e));
}

function conditionTest(cond, sels) {
  const tokens = String(cond).match(/\(|\)|[^\s()]+/g) || [];
  let p = 0;
  const peek = () => tokens[p]?.toLowerCase();
  const names = pat => { const re = new RegExp('^' + pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$'); const n = Object.keys(sels).filter(k => pat === 'them' ? true : re.test(k)); if (!n.length) throw new Error(`Condition names unknown selection "${pat}"`); return n.map(k => sels[k]); };
  function atom() {
    const t = peek();
    if (t === 'not') { p++; const a = atom(); return e => !a(e); }
    if (t === '(') { p++; const x = or(); if (peek() !== ')') throw new Error('Unbalanced parentheses in condition'); p++; return x; }
    if (t === '1' || t === 'all' || t === 'any') { p++; if (peek() !== 'of') throw new Error(`Expected "of" after "${t}"`); p++; const list = names(tokens[p++]); return t === 'all' ? e => list.every(f => f(e)) : e => list.some(f => f(e)); }
    const name = tokens[p++]; if (!sels[name]) throw new Error(`Condition names unknown selection "${name}"`); return sels[name];
  }
  function and() { let a = atom(); while (peek() === 'and') { p++; const b = atom(), x = a; a = e => x(e) && b(e); } return a; }
  function or() { let a = and(); while (peek() === 'or') { p++; const b = and(), x = a; a = e => x(e) || b(e); } return a; }
  const fn = or(); if (p < tokens.length) throw new Error(`Unsupported condition syntax near "${tokens[p]}"`); return fn;
}

const TACTIC_TAGS = { reconnaissance: 'Reconnaissance', discovery: 'Discovery', credential_access: 'Credential Access', initial_access: 'Initial Access', execution: 'Execution', privilege_escalation: 'Privilege Escalation', persistence: 'Persistence', defense_evasion: 'Defense Evasion', lateral_movement: 'Lateral Movement', collection: 'Collection', exfiltration: 'Exfiltration', impact: 'Impact' };
const LEVELS = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** Compile Sigma YAML into { meta, match(e), notes } or throw a readable error. */
export function compileSigma(yaml) {
  const doc = parseYAML(yaml);
  if (!doc || typeof doc !== 'object' || !doc.detection) throw new Error('Not a Sigma rule: no "detection" section');
  const { condition, timeframe, ...rest } = doc.detection;
  if (!condition) throw new Error('Sigma rule has no condition');
  const conds = Array.isArray(condition) ? condition : [condition];
  if (conds.some(c => String(c).includes('|'))) throw new Error('Aggregation conditions ("| count()") are not supported; use a Signal custom rule with a threshold instead');
  const notes = new Set(); const sels = Object.fromEntries(Object.entries(rest).map(([k, v]) => [k, selectionTest(v, notes)]));
  const tests = conds.map(c => conditionTest(c, sels)); const match = e => tests.some(t => t(e));
  const tags = (doc.tags || []).map(String);
  const tech = tags.map(t => t.match(/^attack\.(t\d{4}(?:\.\d{3})?)$/i)?.[1]).find(Boolean)?.toUpperCase();
  const tactic = tags.map(t => TACTIC_TAGS[t.replace(/^attack\./, '').toLowerCase()]).find(Boolean) || 'Discovery';
  return { match, notes: [...notes], meta: { title: String(doc.title || 'Sigma rule'), id: doc.id ? String(doc.id) : null, description: doc.description ? String(doc.description) : '', severity: LEVELS[String(doc.level || 'medium').toLowerCase()] ?? 2, technique: tech, tactic, falsepositives: (doc.falsepositives || []).map(String), logsource: doc.logsource || {} } };
}
