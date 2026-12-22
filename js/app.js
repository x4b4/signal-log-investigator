import { parseLogs, PARSERS, ipContext } from './parse.js';
import { RULES, DEFAULTS, SEVERITY, TACTIC_ORDER, runRules, buildStorylines, fmtSpan } from './rules.js';
import { SCENARIOS } from './samples.js';
import { toMarkdown, toJSON, download } from './report.js';

const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SETTINGS_KEY = 'signal.settings.v1';

const state = {
  cfg: { ...DEFAULTS }, enabled: {}, anchorYear: null,
  events: [], unparsed: [], lines: [], findings: [], storylines: [],
  verdicts: {}, notes: {}, caseNotes: '', scenario: null, openFinding: null, query: ''
};

// ---------- settings ----------
const SETTING_LABELS = {
  failThreshold: ['Failed logins to flag', 2, 100], windowMin: ['Time window (minutes)', 1, 1440], sprayUsers: ['Accounts for spraying', 2, 50],
  distributedSources: ['Sources for distributed attack', 2, 50], webBurst: ['Requests for a burst', 5, 10000], scan404: ['Missing paths for a scan', 3, 500], portSweep: ['Ports for a sweep', 3, 1000]
};
function loadSettings() {
  try { const s = JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}'); Object.assign(state.cfg, s.cfg || {}); state.enabled = s.enabled || {}; state.anchorYear = s.anchorYear ?? null; } catch {}
}
function saveSettings() { try { localStorage.setItem(SETTINGS_KEY, JSON.stringify({ cfg: state.cfg, enabled: state.enabled, anchorYear: state.anchorYear })); } catch {} }
function renderSettings() {
  $('settings').innerHTML = Object.entries(SETTING_LABELS).map(([k, [label, min, max]]) =>
    `<label><span>${label}</span><input type="number" data-cfg="${k}" min="${min}" max="${max}" value="${state.cfg[k]}"></label>`).join('');
  $('ruleToggles').innerHTML = '<p class="small"><strong>Rules</strong></p>' + RULES.map(r =>
    `<label class="check"><input type="checkbox" data-rule="${r.id}" ${state.enabled[r.id] === false ? '' : 'checked'}> ${esc(r.name)} <span class="muted">${r.attack.id}</span></label>`).join('');
  $('anchor').checked = state.anchorYear !== null; if (state.anchorYear) $('anchorYear').value = state.anchorYear;
}
$('settings').addEventListener('change', e => {
  const k = e.target.dataset.cfg; if (!k) return; const [, min, max] = SETTING_LABELS[k];
  const v = Math.max(min, Math.min(max, parseInt(e.target.value, 10) || DEFAULTS[k])); e.target.value = v; state.cfg[k] = v; saveSettings(); rerunIfOpen();
});
$('ruleToggles').addEventListener('change', e => { const id = e.target.dataset.rule; if (!id) return; state.enabled[id] = e.target.checked; saveSettings(); rerunIfOpen(); });
const anchorChanged = () => { state.anchorYear = $('anchor').checked ? (parseInt($('anchorYear').value, 10) || 2026) : null; saveSettings(); rerunIfOpen(); };
$('anchor').onchange = anchorChanged; $('anchorYear').onchange = anchorChanged;
$('resetSettings').onclick = () => { state.cfg = { ...DEFAULTS }; state.enabled = {}; state.anchorYear = null; saveSettings(); renderSettings(); rerunIfOpen(); };
function rerunIfOpen() { if (!$('workspace').hidden) analyze({ keepView: true }); }

// ---------- intake ----------
const logs = $('logs');
const updateCount = () => { const n = logs.value ? logs.value.split(/\r?\n/).filter(l => l.trim()).length : 0; $('count').textContent = `${n.toLocaleString()} line${n === 1 ? '' : 's'}`; };
logs.addEventListener('input', () => { state.scenario = null; updateCount(); });
$('clear').onclick = () => { logs.value = ''; state.scenario = null; updateCount(); logs.focus(); };
document.querySelector('.formats').innerHTML = PARSERS.map(p => `<li>${esc(p.name)}</li>`).join('');

async function addFiles(files) {
  const parts = [];
  for (const f of files) {
    if (f.size > 5_000_000) { alert(`${f.name} is larger than 5 MB and was skipped.`); continue; }
    parts.push((await f.text()).trimEnd());
  }
  if (parts.length) { logs.value = [logs.value.trimEnd(), ...parts].filter(Boolean).join('\n'); state.scenario = null; updateCount(); }
}
$('file').onchange = e => { addFiles([...e.target.files]); e.target.value = ''; };
const drop = $('drop');
['dragenter', 'dragover'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', e => addFiles([...e.dataTransfer.files]));

$('scenarioList').innerHTML = SCENARIOS.map(s => `<button class="scenario" data-scenario="${s.id}">
  <span class="level">${esc(s.level)}</span><strong>${esc(s.title)}</strong><span>${esc(s.blurb)}</span><span class="muted small">${s.text.split('\n').length} lines · ${s.questions.length} questions</span></button>`).join('');
$('scenarioList').addEventListener('click', e => {
  const b = e.target.closest('[data-scenario]'); if (!b) return;
  const s = SCENARIOS.find(x => x.id === b.dataset.scenario); logs.value = s.text; updateCount(); state.scenario = s; $('caseName').value = s.title; analyze();
});

// ---------- analysis ----------
function analyze({ keepView = false } = {}) {
  if (!logs.value.trim()) { logs.focus(); logs.placeholder = 'Add some log lines first — or choose a training scenario below.'; return; }
  const t0 = performance.now();
  const { events, unparsed, lines } = parseLogs(logs.value, { syslogYear: state.anchorYear ?? undefined });
  if (lines.length > 100000) { alert('Signal handles up to 100,000 lines per case in the browser.'); return; }
  Object.assign(state, { events, unparsed, lines });
  state.findings = runRules(events, state.cfg, state.enabled);
  state.storylines = buildStorylines(state.findings, events, state.cfg);
  state.ms = performance.now() - t0;
  if (!keepView) { state.verdicts = {}; state.notes = {}; state.query = ''; $('query').value = ''; }
  $('intake').hidden = true; $('workspace').hidden = false;
  renderAll();
  if (!keepView) selectTab('overview');
  window.scrollTo({ top: 0 });
}
$('analyze').onclick = () => analyze();
$('backBtn').onclick = () => { closeDrawer(); $('workspace').hidden = true; $('intake').hidden = false; logs.focus(); };

function renderAll() {
  const { events, findings, lines, unparsed } = state;
  const reviewed = findings.filter(f => state.verdicts[f.id]).length;
  $('caseMeta').textContent = `${lines.length.toLocaleString()} lines · analyzed in ${state.ms.toFixed(0)} ms`;
  const srcs = new Set(events.map(e => e.src).filter(Boolean)), users = new Set(events.map(e => e.user).filter(Boolean));
  const top = findings[0]?.severity ?? -1;
  $('metrics').innerHTML = [
    [findings.length, 'findings', top >= 0 ? `top: ${SEVERITY[top]}` : 'none', top >= 3 ? 'hot' : ''],
    [state.storylines.length, 'attack storylines', state.storylines[0] ? `${state.storylines[0].stages.length} stages max` : 'no chains', state.storylines.length ? 'hot' : ''],
    [`${reviewed}/${findings.length}`, 'reviewed', findings.length ? `${Math.round(reviewed / findings.length * 100)}%` : '—', ''],
    [events.length.toLocaleString(), 'events parsed', `${Math.round(events.length / Math.max(1, lines.length) * 100)}% coverage${unparsed.length ? ` · ${unparsed.length} unknown` : ''}`, ''],
    [srcs.size, 'sources', `${users.size} accounts`, '']
  ].map(([n, l, sub, cls]) => `<div class="metric ${cls}"><b>${n}</b><span>${l}</span><small>${esc(sub)}</small></div>`).join('');
  $('findingCount').textContent = findings.length; $('eventCount').textContent = events.length.toLocaleString();
  renderOverview(); renderFindings(); renderEvents(); renderEntities(); renderCoverage(); renderQuiz();
}

// ---------- overview ----------
function sevBadge(s) { return `<span class="sev sev-${s}">${SEVERITY[s]}</span>`; }
const fmtTime = e => e?.time ? new Date(e.time.time).toISOString().replace('T', ' ').slice(e.time.clock === 'local' ? 5 : 0, 19) + (e.time.clock === 'local' ? ' ?' : '') : '—';

function renderOverview() {
  const { findings, storylines } = state;
  const stories = storylines.length ? storylines.slice(0, 3).map(s => `
    <article class="story panel">
      <header><div><h3 class="mono">${esc(s.src)}</h3><span class="muted small">${ipContext(s.src)} address · ${s.stages.length} tactics · ${s.findings.length} findings${s.findings[0].first !== Infinity ? ' · ' + fmtSpan(Math.max(...s.findings.map(f => f.last)) - Math.min(...s.findings.map(f => f.first))) : ''}</span></div><button class="secondary small" data-entity="src:${esc(s.src)}">Open source</button></header>
      <ol class="kill-chain">${TACTIC_ORDER.map(t => `<li class="${s.stages.includes(t) ? 'on' : ''}">${t}</li>`).join('')}</ol>
      <ol class="story-steps">${s.findings.slice().sort((a, b) => a.first - b.first).map(f => `<li><span class="mono small muted">${f.first !== Infinity ? new Date(f.first).toISOString().slice(11, 19) : '—'}</span><button class="step" data-finding="${esc(f.id)}">${sevBadge(f.severity)}<span><small>${esc(f.rule.attack.tactic)} · ${esc(f.rule.attack.id)}</small>${esc(f.title)}</span></button></li>`).join('')}</ol>
    </article>`).join('')
    : `<div class="panel quiet"><h3>No multi-stage storylines</h3><p class="muted">Storylines appear when one source shows up in two or more ATT&amp;CK tactics, for example scanning and then a successful login.</p></div>`;
  $('view-overview').innerHTML = `
    <div class="grid-2">
      <section><h2 class="section">Attack storylines</h2>${stories}</section>
      <section><h2 class="section">Activity</h2><div class="panel">${histogram()}</div>
        <h2 class="section">Top findings</h2><div class="panel list">${findings.slice(0, 6).map(findingRow).join('') || '<p class="muted">No rules matched. That does not mean nothing happened; check Coverage.</p>'}</div>
        <h2 class="section">Case notes</h2><textarea id="caseNotes" class="notes" placeholder="Your working theory, open questions, next steps…">${esc(state.caseNotes)}</textarea>
      </section>
    </div>`;
  $('caseNotes').oninput = e => { state.caseNotes = e.target.value; };
}

function findingRow(f) {
  const v = state.verdicts[f.id];
  return `<button class="finding-row ${v ? 'v-' + v : ''}" data-finding="${esc(f.id)}">${sevBadge(f.severity)}<span class="fr-title">${esc(f.title)}</span><span class="fr-meta">${esc(f.rule.attack.id)} · ${f.evidence.length} lines${v ? ' · ' + v : ''}</span></button>`;
}

function histogram() {
  const evs = state.events.filter(e => e.time);
  if (!evs.length) return '<p class="muted">No timestamps to chart.</p>';
  const clock = evs.filter(e => e.time.clock === 'abs').length >= evs.length / 2 ? 'abs' : 'local';
  const pts = evs.filter(e => e.time.clock === clock);
  const min = Math.min(...pts.map(e => e.time.time)), max = Math.max(...pts.map(e => e.time.time));
  const N = 48, step = Math.max(1000, (max - min) / N || 1000);
  const cats = ['auth', 'web', 'network', 'priv', 'account', 'other'];
  const bins = Array.from({ length: N }, () => Object.fromEntries(cats.map(c => [c, 0])));
  for (const e of pts) { const i = Math.min(N - 1, Math.floor((e.time.time - min) / step)); const c = cats.includes(e.category) ? e.category : 'other'; bins[i][c]++; }
  const flagged = new Set(state.findings.flatMap(f => f.evidence.map(e => e.n)));
  const hot = Array(N).fill(0); for (const e of pts) if (flagged.has(e.n)) hot[Math.min(N - 1, Math.floor((e.time.time - min) / step))]++;
  const peak = Math.max(1, ...bins.map(b => cats.reduce((s, c) => s + b[c], 0)));
  const W = 600, H = 140, bw = W / N;
  const bars = bins.map((b, i) => { let y = H; return cats.map(c => { const h = b[c] / peak * (H - 14); y -= h; return h ? `<rect x="${(i * bw + 1).toFixed(1)}" y="${y.toFixed(1)}" width="${(bw - 2).toFixed(1)}" height="${h.toFixed(1)}" class="c-${c}"><title>${b[c]} ${c} · ${new Date(min + i * step).toISOString().slice(11, 19)}</title></rect>` : ''; }).join('') + (hot[i] ? `<circle cx="${(i * bw + bw / 2).toFixed(1)}" cy="6" r="3" class="hotdot"><title>${hot[i]} flagged events</title></circle>` : ''); }).join('');
  const lab = t => clock === 'abs' ? new Date(t).toISOString().slice(5, 16).replace('T', ' ') : new Date(t).toISOString().slice(5, 16).replace('T', ' ') + ' (no year)';
  return `<svg viewBox="0 0 ${W} ${H + 18}" class="hist" role="img" aria-label="Events over time by category">${bars}<text x="0" y="${H + 14}" class="axis">${lab(min)}</text><text x="${W}" y="${H + 14}" text-anchor="end" class="axis">${lab(max)}</text></svg>
    <div class="legend">${cats.map(c => `<span><i class="c-${c}"></i>${c}</span>`).join('')}<span><i class="hotdot-key"></i>flagged</span></div>
    ${pts.length < evs.length ? `<p class="muted small">${evs.length - pts.length} events on a different clock are not charted.</p>` : ''}`;
}

// ---------- findings ----------
function renderFindings() {
  const groups = [4, 3, 2, 1, 0].map(s => [s, state.findings.filter(f => f.severity === s)]).filter(([, l]) => l.length);
  $('view-findings').innerHTML = groups.length ? groups.map(([s, list]) => `<h2 class="section">${sevBadge(s)} ${list.length}</h2><div class="panel list">${list.map(findingRow).join('')}</div>`).join('')
    : '<div class="panel quiet"><h3>No findings</h3><p class="muted">These rules did not match. Review Coverage for lines Signal could not read, and remember that absence of a finding is not absence of an attack.</p></div>';
}

function openFinding(id) {
  const f = state.findings.find(x => x.id === id); if (!f) return;
  state.openFinding = id;
  const v = state.verdicts[id] || '';
  const others = state.findings.filter(x => x !== f && x.evidence.some(e => f.evidence.some(g => g.n === e.n)));
  $('drawerBody').innerHTML = `
    <p class="eyebrow">${sevBadge(f.severity)} <span>confidence: ${f.confidence}</span></p>
    <h2>${esc(f.title)}</h2>
    <p>${esc(f.summary)}</p>
    ${f.context ? `<p class="note">ℹ ${esc(f.context)}</p>` : ''}${f.linkedVia ? `<p class="note">⛓ Linked into a storyline because it ${esc(f.linkedVia)}.</p>` : ''}
    <div class="why panel">
      <h3>Why this fired</h3>
      <p><strong>${esc(f.rule.name)}:</strong> ${esc(f.rule.logic(state.cfg))}.</p>
      <p><a href="https://attack.mitre.org/techniques/${f.rule.attack.id.replace('.', '/')}/" target="_blank" rel="noopener">${esc(f.rule.attack.id)} · ${esc(f.rule.attack.name)}</a> <span class="muted">(${esc(f.rule.attack.tactic)})</span></p>
    </div>
    <h3>Evidence <span class="muted small">${f.evidence.length} line${f.evidence.length === 1 ? '' : 's'}${f.first !== Infinity && f.last > f.first ? ' over ' + fmtSpan(f.last - f.first) : ''}</span></h3>
    <div class="evidence">${f.evidence.slice(0, 40).map(e => `<div class="ev"><button class="link ln" data-line="${e.n}">L${e.n}</button><code>${highlight(e.raw, f)}</code></div>`).join('')}${f.evidence.length > 40 ? `<p class="muted small">+${f.evidence.length - 40} more lines in the report.</p>` : ''}</div>
    <div class="grid-2 tight">
      <div><h3>Could be benign if…</h3><ul>${f.rule.benign.map(b => `<li>${esc(b)}</li>`).join('')}</ul></div>
      <div><h3>Next steps</h3><ul>${f.rule.next.map(b => `<li>${esc(b)}</li>`).join('')}</ul></div>
    </div>
    ${others.length ? `<h3>Related findings</h3><div class="list">${others.map(findingRow).join('')}</div>` : ''}
    <h3>Your verdict</h3>
    <div class="verdicts" role="radiogroup" aria-label="Verdict">
      ${[['confirmed', 'Confirmed malicious', 'c'], ['benign', 'Benign / expected', 'b'], ['', 'Undecided', 'u']].map(([val, label, key]) => `<button role="radio" aria-checked="${v === val}" data-verdict="${val}" class="${v === val ? 'on' : ''} v-btn-${val || 'none'}">${label} <kbd>${key}</kbd></button>`).join('')}
    </div>
    <label class="small" for="fnote">Reasoning</label>
    <textarea id="fnote" class="notes" placeholder="What did you check? Why do you think so?">${esc(state.notes[id] || '')}</textarea>`;
  $('fnote').oninput = e => { state.notes[id] = e.target.value; };
  showDrawer();
}
function highlight(raw, f) {
  let h = esc(raw);
  const keys = [f.key, ...new Set(f.evidence.flatMap(e => [e.user]).filter(Boolean))].filter(k => k && k.length > 2);
  for (const k of keys) h = h.split(esc(k)).join(`<mark>${esc(k)}</mark>`);
  return h;
}
function setVerdict(val) {
  if (!state.openFinding) return;
  if (val) state.verdicts[state.openFinding] = val; else delete state.verdicts[state.openFinding];
  const id = state.openFinding; renderAll(); openFinding(id);
}

// ---------- events ----------
function parseQuery(q) {
  const terms = [...q.matchAll(/(-?)(?:(\w+):)?("([^"]*)"|\S+)/g)].map(m => ({ neg: !!m[1], field: m[2]?.toLowerCase(), value: (m[4] ?? m[3]).toLowerCase() }));
  const get = (e, f) => ({ src: e.src, ip: e.src, user: e.user, type: e.type, cat: e.category, category: e.category, outcome: e.outcome, host: e.host, parser: e.parser, line: String(e.n), status: e.fields?.status, path: e.fields?.path, port: e.fields?.dport }[f]);
  return e => terms.every(t => {
    const hit = t.field ? String(get(e, t.field) ?? '').toLowerCase().includes(t.value) : e.raw.toLowerCase().includes(t.value);
    return t.neg ? !hit : hit;
  });
}
function renderEvents() {
  const match = state.query ? parseQuery(state.query) : () => true;
  const flagged = new Map(); for (const f of state.findings) for (const e of f.evidence) if (!flagged.has(e.n) || flagged.get(e.n).severity < f.severity) flagged.set(e.n, f);
  const rows = state.events.filter(match);
  $('queryCount').textContent = `${rows.length.toLocaleString()} of ${state.events.length.toLocaleString()}`;
  const detail = e => e.fields?.path ? `${e.fields.method || ''} ${e.fields.path} → ${e.fields.status}` : e.fields?.command ? e.fields.command : e.fields?.dport ? `port ${e.fields.dport}/${e.fields.proto || ''}` : e.fields?.group ? `group ${e.fields.group}` : e.fields?.eventId ? `event ${e.fields.eventId}` : '';
  $('eventRows').innerHTML = rows.slice(0, 1000).map(e => { const f = flagged.get(e.n); return `<tr id="row-${e.n}" class="${f ? 'flag sev-row-' + f.severity : ''}">
    <td><button class="link" data-raw="${e.n}">${e.n}</button></td><td class="mono">${fmtTime(e)}</td><td>${f ? `<button class="link" data-finding="${esc(f.id)}" title="${esc(f.title)}">●</button> ` : ''}${esc(e.type)}</td>
    <td>${e.src ? `<button class="link" data-entity="src:${esc(e.src)}">${esc(e.src)}</button>` : ''}</td><td>${e.user ? `<button class="link" data-entity="user:${esc(e.user)}">${esc(e.user)}</button>` : ''}</td><td class="mono detail">${esc(detail(e))}</td></tr>`; }).join('')
    + (rows.length > 1000 ? `<tr><td colspan="6" class="muted">Showing the first 1,000 matches. Narrow the filter to see more.</td></tr>` : '');
}
let qTimer; $('query').addEventListener('input', e => { clearTimeout(qTimer); qTimer = setTimeout(() => { state.query = e.target.value; renderEvents(); }, 120); });
function filterEvents(q) { state.query = q; $('query').value = q; selectTab('events'); renderEvents(); }
function jumpToLine(n) { filterEvents(''); requestAnimationFrame(() => { const r = $('row-' + n); if (r) { r.scrollIntoView({ block: 'center' }); r.classList.add('pulse'); setTimeout(() => r.classList.remove('pulse'), 1600); } }); }

// ---------- entities ----------
function entityStats() {
  const ents = {};
  const add = (kind, k, e) => { if (!k) return; const x = ents[`${kind}:${k}`] ??= { kind, key: k, events: [], findings: new Set() }; x.events.push(e); };
  for (const e of state.events) { add('src', e.src, e); add('user', e.user, e); }
  for (const f of state.findings) { const ks = new Set([`${f.rule.entity}:${f.key}`, ...f.evidence.map(e => e.src && `src:${e.src}`), ...f.evidence.map(e => e.user && `user:${e.user}`)]); for (const k of ks) if (ents[k]) ents[k].findings.add(f); }
  for (const x of Object.values(ents)) x.risk = Math.round([...x.findings].reduce((s, f) => s + f.score, 0));
  return Object.values(ents).sort((a, b) => b.risk - a.risk || b.events.length - a.events.length);
}
function renderEntities() {
  const all = entityStats(); const maxRisk = Math.max(1, ...all.map(x => x.risk));
  const table = kind => { const list = all.filter(x => x.kind === kind); return list.length ? `<table class="ents"><thead><tr><th>${kind === 'src' ? 'Source' : 'Account'}</th><th>Risk</th><th>Events</th><th>Findings</th>${kind === 'src' ? '<th>Range</th>' : ''}</tr></thead><tbody>${list.slice(0, 200).map(x => `
    <tr><td><button class="link" data-entity="${kind}:${esc(x.key)}">${esc(x.key)}</button></td><td><span class="riskbar"><i style="width:${(x.risk / maxRisk * 100).toFixed(0)}%"></i></span> ${x.risk}</td><td>${x.events.length}</td><td>${x.findings.size}</td>${kind === 'src' ? `<td class="muted">${ipContext(x.key)}</td>` : ''}</tr>`).join('')}</tbody></table>` : '<p class="muted">None found.</p>'; };
  $('view-entities').innerHTML = `<div class="grid-2"><section><h2 class="section">Sources</h2><div class="panel">${table('src')}</div></section><section><h2 class="section">Accounts</h2><div class="panel">${table('user')}</div></section></div>`;
}
function openEntity(ref) {
  const [kind, ...rest] = ref.split(':'); const key = rest.join(':');
  const x = entityStats().find(e => e.kind === kind && e.key === key); if (!x) return;
  state.openFinding = null;
  const evs = x.events.slice().sort((a, b) => (a.time && b.time && a.time.clock === b.time.clock) ? a.time.time - b.time.time : a.n - b.n);
  const types = Object.entries(evs.reduce((m, e) => (m[e.type] = (m[e.type] || 0) + 1, m), {})).sort((a, b) => b[1] - a[1]);
  const related = [...new Set(evs.map(e => kind === 'src' ? e.user : e.src).filter(Boolean))];
  $('drawerBody').innerHTML = `
    <p class="eyebrow">${kind === 'src' ? `Source · ${ipContext(key)} address` : 'Account'}</p><h2 class="mono">${esc(key)}</h2>
    <p>${evs.length} events · risk ${x.risk} · first ${fmtTime(evs[0])} · last ${fmtTime(evs[evs.length - 1])}</p>
    <div class="chips">${types.map(([t, n]) => `<span class="chip">${esc(t)} <b>${n}</b></span>`).join('')}</div>
    ${related.length ? `<h3>${kind === 'src' ? 'Accounts used' : 'Seen from'}</h3><div class="chips">${related.slice(0, 30).map(r => `<button class="chip link" data-entity="${kind === 'src' ? 'user' : 'src'}:${esc(r)}">${esc(r)}</button>`).join('')}</div>` : ''}
    <h3>Findings</h3><div class="list">${[...x.findings].map(findingRow).join('') || '<p class="muted">No findings involve this entity.</p>'}</div>
    <h3>Timeline</h3><div class="timeline">${evs.slice(0, 200).map(e => `<div class="tl"><span class="mono small">${fmtTime(e)}</span><strong>${esc(e.type)}</strong><button class="link ln" data-line="${e.n}">L${e.n}</button><code>${esc(e.raw)}</code></div>`).join('')}</div>
    <button class="secondary" data-filter="${kind}:${esc(key)}">Show in event table</button>`;
  showDrawer();
}

// ---------- coverage ----------
function renderCoverage() {
  const byParser = state.events.reduce((m, e) => (m[e.parser] = (m[e.parser] || 0) + 1, m), {});
  const clocks = state.events.reduce((m, e) => { const k = e.time ? e.time.label : 'no timestamp'; m[k] = (m[k] || 0) + 1; return m; }, {});
  const pct = Math.round(state.events.length / Math.max(1, state.lines.length) * 100);
  $('view-coverage').innerHTML = `
    <div class="grid-2">
      <section><h2 class="section">What Signal could read</h2><div class="panel">
        <div class="cov-meter"><i style="width:${pct}%"></i></div><p><strong>${pct}%</strong> of ${state.lines.length.toLocaleString()} non-empty lines became events.</p>
        <table class="ents"><thead><tr><th>Parser</th><th>Lines</th></tr></thead><tbody>${PARSERS.map(p => `<tr><td>${esc(p.name)}</td><td>${byParser[p.id] || 0}</td></tr>`).join('')}</tbody></table>
        <h3>Timestamps</h3><table class="ents"><tbody>${Object.entries(clocks).map(([k, n]) => `<tr><td>${esc(k)}</td><td>${n}</td></tr>`).join('')}</tbody></table>
        <p class="muted small">Events are only correlated when their clocks match. Yearless syslog stays on its own clock unless you anchor it in Detection settings.</p>
      </div></section>
      <section><h2 class="section">Blind spots <span class="pill">${state.unparsed.length}</span></h2><div class="panel">
        ${state.unparsed.length ? `<p class="muted">These lines matched no parser, so no rule saw them. An attacker's activity could be here.</p><pre class="unparsed">${state.unparsed.slice(0, 500).map(l => `L${l.n}  ${esc(l.raw)}`).join('\n')}</pre>` : '<p>Every line was recognized.</p>'}
        <h3>Rules that ran</h3><ul class="small">${RULES.filter(r => state.enabled[r.id] !== false).map(r => `<li><strong>${esc(r.name)}</strong> · ${esc(r.logic(state.cfg))}</li>`).join('')}</ul>
      </div></section>
    </div>`;
}

// ---------- training quiz ----------
function renderQuiz() {
  const s = state.scenario;
  if (!s) { $('quiz').innerHTML = ''; return; }
  $('quiz').innerHTML = `<details class="quiz panel"><summary><strong>Scenario questions</strong> · ${esc(s.title)} <span class="muted small" id="quizScore"></span></summary>
    <ol>${s.questions.map((q, i) => `<li><label for="q${i}">${esc(q.q)}</label><span class="qa"><input id="q${i}" data-q="${i}" autocomplete="off"><span class="qres" id="qr${i}" aria-live="polite"></span></span></li>`).join('')}</ol>
    <button class="ghost small" id="reveal">Reveal answers</button></details>`;
  const score = () => { const ok = s.questions.filter((q, i) => $('q' + i).value.trim().toLowerCase() === q.a.toLowerCase()).length; $('quizScore').textContent = `${ok}/${s.questions.length} correct`; };
  $('quiz').querySelectorAll('input[data-q]').forEach(inp => inp.addEventListener('input', () => {
    const q = s.questions[inp.dataset.q]; const v = inp.value.trim().toLowerCase();
    $('qr' + inp.dataset.q).textContent = !v ? '' : v === q.a.toLowerCase() ? '✓ correct' : ''; score();
  }));
  $('reveal').onclick = () => s.questions.forEach((q, i) => { $('qr' + i).textContent = `answer: ${q.a}`; });
}

// ---------- drawer, tabs, delegation ----------
let lastFocus = null;
function showDrawer() { if ($('drawer').getAttribute('aria-hidden') === 'true') lastFocus = document.activeElement; $('drawer').setAttribute('aria-hidden', 'false'); document.body.classList.add('drawer-open'); $('drawer').scrollTop = 0; $('drawer').focus({ preventScroll: true }); }
function closeDrawer() { $('drawer').setAttribute('aria-hidden', 'true'); document.body.classList.remove('drawer-open'); state.openFinding = null; lastFocus?.focus?.(); }
$('drawerClose').onclick = closeDrawer;

const TABS = ['overview', 'findings', 'events', 'entities', 'coverage'];
function selectTab(name) { for (const t of TABS) { const on = t === name; $('tab-' + t).setAttribute('aria-selected', on); $('tab-' + t).tabIndex = on ? 0 : -1; $('view-' + t).hidden = !on; } }
document.querySelector('.tabs').addEventListener('click', e => { const b = e.target.closest('[role=tab]'); if (b) selectTab(b.id.slice(4)); });
document.querySelector('.tabs').addEventListener('keydown', e => {
  if (!['ArrowLeft', 'ArrowRight'].includes(e.key)) return; const cur = TABS.findIndex(t => $('tab-' + t).getAttribute('aria-selected') === 'true');
  const nxt = TABS[(cur + (e.key === 'ArrowRight' ? 1 : TABS.length - 1)) % TABS.length]; selectTab(nxt); $('tab-' + nxt).focus();
});

document.addEventListener('click', e => {
  const t = e.target.closest('[data-finding],[data-entity],[data-line],[data-raw],[data-verdict],[data-filter]'); if (!t) return;
  if (t.dataset.finding) openFinding(t.dataset.finding);
  else if (t.dataset.entity) openEntity(t.dataset.entity);
  else if (t.dataset.line || t.dataset.raw) { closeDrawer(); jumpToLine(Number(t.dataset.line || t.dataset.raw)); }
  else if (t.dataset.verdict !== undefined) setVerdict(t.dataset.verdict);
  else if (t.dataset.filter) { closeDrawer(); filterEvents(t.dataset.filter.replace(/^(\w+):(.*)$/, (_, k, v) => `${k}:"${v}"`)); }
});

document.addEventListener('keydown', e => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName);
  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); if (!$('intake').hidden) analyze(); return; }
  if (e.key === 'Escape') { if ($('drawer').getAttribute('aria-hidden') === 'false') { closeDrawer(); e.preventDefault(); } return; }
  if (typing || e.metaKey || e.ctrlKey || e.altKey || $('workspace').hidden) { if (e.key === '?' && !typing) $('help').showModal(); return; }
  if (e.key === '?') $('help').showModal();
  else if (/^[1-5]$/.test(e.key)) selectTab(TABS[Number(e.key) - 1]);
  else if (e.key === '/') { e.preventDefault(); selectTab('events'); $('query').focus(); }
  else if (e.key === 'j' || e.key === 'k') {
    const i = state.findings.findIndex(f => f.id === state.openFinding); const n = state.findings.length; if (!n) return;
    openFinding(state.findings[(i < 0 ? 0 : (i + (e.key === 'j' ? 1 : n - 1)) % n)].id);
  }
  else if (state.openFinding && 'cbu'.includes(e.key)) setVerdict({ c: 'confirmed', b: 'benign', u: '' }[e.key]);
});
$('helpBtn').onclick = () => $('help').showModal();

// ---------- export ----------
const caseData = () => ({ name: $('caseName').value || 'Untitled case', cfg: state.cfg, events: state.events, unparsed: state.unparsed, lines: state.lines, findings: state.findings, storylines: state.storylines, verdicts: state.verdicts, notes: state.notes, caseNotes: state.caseNotes });
const slug = () => ($('caseName').value || 'signal-case').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'signal-case';
$('exportMd').onclick = () => download(`${slug()}.md`, toMarkdown(caseData()), 'text/markdown');
$('exportJson').onclick = () => download(`${slug()}.json`, toJSON(caseData()), 'application/json');

// ---------- boot ----------
loadSettings(); renderSettings(); updateCount();
