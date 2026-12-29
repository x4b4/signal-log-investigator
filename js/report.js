import { INPUT_BOUNDARY } from './parse.js';
import { SEVERITY } from './rules.js';
import { narrate, responsePlan, attackSteps, stepTime, storyClock as comparableStoryClock, PHASES } from './narrative.js';
import { prevention } from './prevent.js';
import { shortAnswer, groupFindings, meaning, flowGapCount, flowGapText } from './plain.js';
import { clockGroup, inputCoverage, inputNumber } from './query.js';
import { reviewProofs } from './cases.js';

const CLOCK_LABELS = { abs: 'UTC', 'dated-local': 'Local (no time zone)', yearless: 'Local (no year or zone)' };
// Placeholder years and local times are sorting aids, not actual UTC times.
function clockTime(ms, group) {
  const t = new Date(ms).toISOString().replace('.000', '');
  return group === 'abs' ? t : t.slice(group === 'yearless' ? 5 : 0, -1);
}
function evidenceTimes(evidence) {
  const groups = new Map(), untimed = evidence.reduce((n, e) => {
    const group = clockGroup(e.time);
    if (!group) return n + 1;
    const w = groups.get(group) || { first: Infinity, last: -Infinity, lines: 0 };
    w.first = Math.min(w.first, e.time.time); w.last = Math.max(w.last, e.time.time); w.lines++;
    groups.set(group, w); return n;
  }, 0);
  const windows = Object.keys(CLOCK_LABELS).filter(k => groups.has(k)).map(group => {
    const w = groups.get(group);
    return { clockGroup: group, first: clockTime(w.first, group), last: clockTime(w.last, group), lines: w.lines };
  });
  return { windows, untimed };
}
function timeWindowText(evidence) {
  const { windows, untimed } = evidenceTimes(evidence);
  return [...windows.map(w => `${CLOCK_LABELS[w.clockGroup]}: ${w.first}${w.first === w.last ? '' : ' → ' + w.last}`),
    ...(untimed ? [`${untimed} line${untimed === 1 ? '' : 's'} without a known time`] : [])].join('; ') || 'No known time';
}
function reportAnswer(c) {
  const a = c.omittedBenign && !c.findings.length ? { level: 'clear', title: 'You explained everything Signal flagged', text: `${c.omittedBenign} harmless finding${c.omittedBenign === 1 ? ' was' : 's were'} omitted from this report.`, next: [], focus: null } : shortAnswer(c);
  if (a.story && !comparableStoryClock(a.story)) {
    const unread = c.unparsed.length ? ` Signal couldn't read ${c.unparsed.length} line(s); check them yourself.` : '';
    return { ...a, text: `Signal flagged ${attackSteps(a.story).length} suspicious things linked to ${a.story.src}. Their times cannot be put in one order. Check the evidence before drawing a sequence.${unread}${flowGapText(flowGapCount(c.events))}` };
  }
  return a;
}
const fence = s => s.replace(/`/g, 'ˋ');

/** Case titles may contain private information that is absent from the logs.
 * Hide them completely when exporting a redacted case, including filenames. */
export function exportCaseName(name, redacted = false) {
  if (redacted) return { title: 'Redacted case', filename: 'signal-case-redacted' };
  const title = name || 'Untitled case';
  const filename = String(name || 'signal-case').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'signal-case';
  return { title, filename };
}

const MESSAGE_STEPS = 10;
/** The short answer in pieces, for a message or a picture. Web addresses are broken on purpose (hxxp), so nobody
 *  opens an attacker's link by accident. Log text can't add lines of its own. `fn` hides names. */
export function answerParts(c, fn = s => s) {
  const a = reportAnswer(c), chronological = a.story && comparableStoryClock(a.story), safe = s => fn(String(s)).replace(/\s+/g, ' ').replace(/`/g, '').replace(/\bhttp(s?):\/\//gi, 'hxxp$1://').trim();
  const open = c.findings.filter(f => c.verdicts[f.id] !== 'benign'), steps = chronological ? narrate(a.story).filter(p => p.ids.length).map(p => p.text.replace(/^At (?:(an unknown time)|((?:\d\d-\d\d )?\d\d:\d\d)): /, (_, no, time) => no ? '' : `${time} `)) : groupFindings(open).map(g => g.title);
  const time = chronological && attackSteps(a.story).flatMap(f => f.evidence.map(e => e.time).filter(t => t && t.time === stepTime(f))).sort((x, y) => x.time - y.time)[0];
  const dated = steps.some(s => /^\d\d-\d\d /.test(s)); // over several days, each step has its own date
  const day = time ? ` (${dated ? '' : `${new Date(time.time).toISOString().slice(time.label?.includes('no year') ? 5 : 0, 10)}, `}${time.clock === 'abs' ? 'UTC' : 'time zone not in the logs'})` : '';
  return {
    name: c.name && c.name !== 'Untitled case' ? safe(c.name) : '', title: a.title, text: safe(a.text), level: a.level, story: chronological ? a.story : null,
    heading: `${chronological ? 'What happened' : 'What was flagged'}${day}${a.story && !chronological ? ' (time order not established)' : ''}`,
    steps: steps.slice(0, MESSAGE_STEPS).map(safe), more: Math.max(0, steps.length - MESSAGE_STEPS), next: a.next.map(safe),
    footer: 'From Signal, which can be wrong. Check the log lines before you act.'
  };
}
/** The short answer as plain text, to paste into an email, chat or ticket. */
export function toMessage(c, fn = s => s) {
  const a = answerParts(c, fn);
  return [`${a.name ? `${a.name}: ` : ''}${a.title}`, a.text,
    ...(a.steps.length ? ['', a.heading, ...a.steps.map(s => `- ${s}`), ...(a.more ? [`- and ${a.more} more`] : [])] : []),
    ...(a.next.length ? ['', 'Do this first', ...a.next.map((x, i) => `${i + 1}. ${x}`)] : []),
    '', a.footer].join('\n');
}

/** Snapshot the two deliberate share choices; the private case name is never included in the redacted text. */
export function summaryCopies(c, redact) {
  return { original: toMessage(c), redacted: toMessage({ ...c, name: exportCaseName(c.name, true).title }, redact) };
}

/** Capture an export from the open analysis. Event/finding records are replaced on a
 * recheck; the editable review maps and the arrays themselves need their own copy. */
export function snapshotCase(c) {
  return { ...c, cfg: { ...c.cfg }, plan: { ...c.plan }, verdicts: { ...c.verdicts }, notes: { ...c.notes },
    events: [...c.events], lines: [...c.lines], unparsed: [...c.unparsed], findings: [...c.findings],
    storylines: c.storylines.map(s => ({ ...s, findings: [...s.findings] })),
    ai: c.ai ? { ...c.ai, checks: [...c.ai.checks] } : null };
}

/** Only a case file or text report completes the case-export step, not a
 * partial artifact or opening a print dialog (which may be cancelled). */
export const isCaseExport = format => format === 'md' || format === 'json';

/** Scope the shared findings list, not the analyzed evidence or working story. */
export function exportFindingScope(c, keepBenign = false) {
  const findings = keepBenign ? c.findings : c.findings.filter(f => c.verdicts[f.id] !== 'benign');
  return { ...c, findings, omittedBenign: c.findings.length - findings.length };
}

// Input numbers are generated from separators, never filenames or hosts.
function reportInputs(c) {
  const groups = inputCoverage(c.events, c.unparsed);
  return groups.some(g => g.number > 1) ? groups : [];
}
const COVERAGE_PREVIEW = 200;

export function toMarkdown(c, redact = s => s) {
  const v = c.verdicts, counts = { confirmed: 0, benign: 0, open: 0 };
  for (const f of c.findings) counts[v[f.id] || 'open']++;
  const out = [], parts = [];
  // Redact all text that can contain log data or analyst notes. Generated,
  // numeric-only counts must remain exact even when an account name is "200".
  const flush = () => { if (out.length) parts.push(redact(out.splice(0).join('\n'))); };
  out.push(`# ${c.name}`, '', `_Generated by Signal on ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC. Detections are heuristics; verdicts are the analyst's._`, '');
  const a = reportAnswer(c);
  out.push('## The short answer', '', `**${a.title}.** ${a.text}`, '', ...(a.next.length ? ['Do this first:', '', ...a.next.map((x, i) => `${i + 1}. ${x}`), ''] : []));
  out.push('## Summary', ''); flush();
  parts.push([`| | |`, `|---|---|`,
    `| Lines reviewed | ${c.lines.length} |`, `| Events parsed | ${c.events.length} (${Math.round(c.events.length / Math.max(1, c.lines.length) * 100)}%) |`,
    `| Findings | ${c.findings.length} — ${counts.confirmed} confirmed, ${counts.benign} benign, ${counts.open} undecided${c.omittedBenign ? `, ${c.omittedBenign} benign omitted` : ''} |`,
    `| Attack storylines | ${c.storylines.length} |`, ''].join('\n'));
  if (c.caseNotes.trim()) out.push('## Analyst notes', '', c.caseNotes.trim(), '');
  if (c.storylines.length) {
    out.push('## Attack storylines', '');
    for (const s of c.storylines) {
      const clock = comparableStoryClock(s);
      out.push(`### ${s.src}`, '', `Stages: ${s.stages.join(clock ? ' → ' : ', ')}`, '');
      for (const f of s.findings) out.push(`${clock ? '1.' : '-'} **${f.rule.attack.tactic}** — ${f.title} (${f.rule.attack.id}, ${timeWindowText(f.evidence)})`);
      if (clock) out.push('', `#### What happened (${CLOCK_LABELS[clock]})`, '', ...narrate(s).map(p => p.caveat ? `_${p.text}_` : p.text).flatMap(t => [t, '']));
      else out.push('', '_Times cannot be put in one order across these findings. Check each finding’s evidence below._', '');
      const plan = responsePlan(s);
      out.push('#### Response plan', '');
      for (const [ph, label] of Object.entries(PHASES)) { const items = plan.map((p, i) => ({ ...p, i })).filter(p => p.phase === ph); if (items.length) out.push(`**${label}**`, '', ...items.map(p => `- [${c.plan?.[`${s.src}:${p.i}`] ? 'x' : ' '}] ${p.text}`), ''); }
      const safer = prevention(s, v);
      if (safer.length) out.push('#### Stop it next time', '', ...safer.map(p => `- ${p.text} (${p.finding.rule.name})`), '');
    }
  }
  if (c.ai) {
    const mark = { supported: '✓', partial: '◐', 'unknown-lines': '✕', uncited: '○', heading: '' };
    out.push('## AI second opinion', '', `_Sent ${c.ai.sent} lines${c.ai.shortened?', '+c.ai.shortened+' shortened':''}${c.ai.redacted ? ', redacted' : ''}${c.ai.model ? ` to ${c.ai.model}` : ''}. Each paragraph was checked against the lines it cites: ✓ references and recognized identifiers checked, ◐ names something not in the cited lines, ✕ invalid or unsent citation, ○ uncited. A check is not proof the reasoning is right._`, '');
    for (const x of c.ai.checks) out.push(`${mark[x.status] ? mark[x.status] + ' ' : ''}${x.para}`, '');
  }
  out.push('## Findings', '');
  for (const f of c.findings) {
    out.push(`### [${SEVERITY[f.severity].toUpperCase()}] ${f.title}`, '',
      `- **Verdict:** ${v[f.id] || 'undecided'}`, `- **Rule:** ${f.rule.name} — ${f.rule.logic(c.cfg)}`,
      `- **ATT&CK:** [${f.rule.attack.id} ${f.rule.attack.name}](https://attack.mitre.org/techniques/${f.rule.attack.id.replace('.', '/')}/) (${f.rule.attack.tactic})`,
      `- **Confidence:** ${f.confidence}`, `- **Window:** ${timeWindowText(f.evidence)}`, '', f.summary, '', `**In plain English:** ${meaning(f).join(' ')}`, '');
    if (c.notes[f.id]?.trim()) out.push(`> **Analyst reasoning:** ${c.notes[f.id].trim().replace(/\n/g, '\n> ')}`, '');
    out.push('```', ...f.evidence.slice(0, 50).map(e => `L${e.n}  ${fence(e.raw)}`), ...(f.evidence.length > 50 ? [`… ${f.evidence.length - 50} more lines`] : []), '```', '');
  }
  flush();
  const inputs = reportInputs(c);
  const coverage = ['## Coverage', '', `${c.unparsed.length} line(s) were not recognized by any parser and were not evaluated by any rule.`, ''];
  if (inputs.length) {
    coverage.push('### By input', '', '| Input | Read | Unread |', '|---|---|---|',
      ...inputs.slice(0, COVERAGE_PREVIEW).map(g => `| ${g.number} | ${g.read} | ${g.unread} |`), '');
    if (inputs.length > COVERAGE_PREVIEW) coverage.push(`Showing ${COVERAGE_PREVIEW} of ${inputs.length} inputs. The JSON case file has all counts.`, '');
  }
  if (c.unparsed.length > COVERAGE_PREVIEW) coverage.push(`First ${COVERAGE_PREVIEW} unread lines below; ${c.unparsed.length - COVERAGE_PREVIEW} more ${c.unparsed.length - COVERAGE_PREVIEW === 1 ? 'is' : 'are'} not shown. Save unread lines or export a JSON case file for the rest.`, '');
  parts.push(coverage.join('\n'));
  if (c.unparsed.length) out.push('<details><summary>Unrecognized lines</summary>', '', '```', ...c.unparsed.slice(0, COVERAGE_PREVIEW).map(l => `L${l.n}  ${fence(l.raw)}`), '```', '</details>', '');
  out.push('## Detection settings', '', ...Object.entries(c.cfg).map(([k, val]) => `- ${k}: ${val}`), '');
  flush();
  return parts.join('\n');
}

export function toJSON(c, { redacted = false, includeInputs = false } = {}) {
  // Baselines and pasted lists may contain sensitive data not in the log.
  // They are an explicit opt-in to original case files only, never redacted.
  const inputs = !redacted && includeInputs===true ? Object.fromEntries(
    ['baseline','badList'].filter(k=>typeof c[k]==='string'&&c[k].trim()).map(k=>[k,c[k]])) : {};
  const coverage = reportInputs(c);
  return JSON.stringify({
    tool: 'Signal', schema: 1, log: c.log, ...(Object.keys(inputs).length?{analysisInputs:inputs}:{}), generated: new Date().toISOString(), case: c.name, settings: c.cfg, notes: c.caseNotes,
    ...(redacted ? { redacted: true } : { reviewProofs: reviewProofs(c.findings, c.verdicts, true, c.log) }),
    stats: { lines: c.lines.length, events: c.events.length, unparsed: c.unparsed.length, ...(flowGapCount(c.events) ? { flowGaps: flowGapCount(c.events) } : {}), ...(coverage.length ? { inputCoverage: coverage } : {}) },
    findings: c.findings.map(f => {
      const { windows, untimed } = evidenceTimes(f.evidence);
      const single = windows.length === 1 && !untimed ? windows[0] : null;
      return { id: f.id, title: f.title, rule: f.rule.id, attack: f.rule.attack, severity: SEVERITY[f.severity], confidence: f.confidence,
        verdict: c.verdicts[f.id] || null, reasoning: c.notes[f.id] || null, first: single?.first ?? 'n/a', last: single?.last ?? 'n/a',
        clockGroup: single?.clockGroup ?? null, windows, untimedEvidence: untimed, summary: f.summary, evidenceLines: f.evidence.map(e => e.n) };
    }),
    storylines: c.storylines.map(s => ({ source: s.src, stages: s.stages, findings: s.findings.map(f => f.id), clockGroup: comparableStoryClock(s) })),
    events: c.events.map(({ n, type, category, outcome, src, user, host, parser, time, fields, inputPart }) => {
      const group = clockGroup(time);
      return { line: n, ...(coverage.length ? { input: inputNumber({ inputPart }) } : {}), type, category, outcome, src, user, host, parser, time: group ? clockTime(time.time, group) : null, clock: time?.clock, clockGroup: group, fields };
    })
  }, null, 2);
}

/** Preserve app-created input separators in exported logs even if a known name matches their words. */
export function redactInputLog(log, redact = s => s) {
  // Split only around the exact separator's physical line. Give each remaining chunk to the usual redactor whole.
  const marker = new RegExp(`(^|\\r?\\n)(${INPUT_BOUNDARY})(?=\\r?\\n|$)`, 'gm');
  const text = String(log); let from = 0, out = '';
  for (const m of text.matchAll(marker)) {
    const at = m.index + m[1].length;
    out += redact(text.slice(from, at)) + INPUT_BOUNDARY; from = at + INPUT_BOUNDARY.length;
  }
  return out + redact(text.slice(from));
}

/** Number selected log lines without truncating or changing text unless redaction is requested. */
export function numberedLogText(lines, redact = s => s) {
  return lines.map(e => `L${e.n}\t${redact(e.raw)}\n`).join('');
}
export function findingEvidenceText(f, redact) {
  return numberedLogText(f.evidence, redact);
}

/** Export only the selected numbered lines. A redacted file uses the generic scope name, not a case title. */
export function reviewEvidenceFile(proof, redacted, redact = s => s) {
  return { filename: `${redacted ? proof.redactedName + '-redacted' : proof.name}.txt`,
    text: numberedLogText(proof.evidence, redacted ? redact : s => s) };
}

export function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const escH = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const inline = s => escH(s)
  .replace(/`([^`]+)`/g, '<code>$1</code>')
  .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
  .replace(/(^|[\s(])_([^_]+)_(?=[\s).,]|$)/g, '$1<em>$2</em>')
  .replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2">$1</a>');

/** Render the subset of Markdown that toMarkdown produces. Everything is escaped first. */
export function mdToHtml(md) {
  const out = []; const L = md.split('\n'); let i = 0;
  while (i < L.length) {
    const l = L[i];
    if (l.startsWith('```')) { const buf = []; i++; while (i < L.length && !L[i].startsWith('```')) buf.push(L[i++]); i++; out.push(`<pre>${escH(buf.join('\n'))}</pre>`); continue; }
    const h = l.match(/^(#{1,6}) (.*)/); if (h) { out.push(`<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`); i++; continue; }
    if (l.startsWith('|')) { const rows = []; while (i < L.length && L[i].startsWith('|')) rows.push(L[i++]); const cells = r => r.slice(1, -1).split('|').map(c => c.trim());
      out.push(`<table>${rows.filter(r => !/^\|[\s|:-]+\|$/.test(r)).map(r => `<tr>${cells(r).map(c => `<td>${inline(c)}</td>`).join('')}</tr>`).join('')}</table>`); continue; }
    if (/^(\d+\.|-) /.test(l)) { const ordered = /^\d/.test(l); const items = []; while (i < L.length && /^(\d+\.|-) /.test(L[i])) items.push(L[i++].replace(/^(\d+\.|-) /, ''));
      out.push(`<${ordered ? 'ol' : 'ul'}>${items.map(x => `<li>${inline(x)}</li>`).join('')}</${ordered ? 'ol' : 'ul'}>`); continue; }
    if (l.startsWith('> ')) { out.push(`<blockquote>${inline(l.slice(2))}</blockquote>`); i++; continue; }
    if (l.trim()) {
      // Unsupported Markdown (e.g. #incident tags or seven hashes) is
      // ordinary text. Consume this line before looking for the next block.
      const buf = [L[i++]];
      while (i < L.length && L[i].trim() && !/^(#{1,6} |\||```|\d+\. |- |> )/.test(L[i])) buf.push(L[i++]);
      out.push(`<p>${inline(buf.join(' '))}</p>`); continue;
    }
    i++;
  }
  return out.join('\n');
}

export const PRINT_CSS = `body{font:13px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;color:#111;max-width:760px;margin:24px auto;padding:0 20px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:28px}h3{font-size:14px;margin:20px 0 6px;break-after:avoid}
table{border-collapse:collapse;width:100%;margin:8px 0}td{border:1px solid #ddd;padding:4px 8px;vertical-align:top}
pre{background:#f5f5f5;border:1px solid #ddd;padding:8px;white-space:pre-wrap;word-break:break-all;font:11px/1.5 ui-monospace,Menlo,monospace;break-inside:avoid}
code{font:11.5px ui-monospace,Menlo,monospace;background:#f2f2f2;padding:0 3px}a{color:#0645ad}blockquote{margin:8px 0;padding:4px 12px;border-left:3px solid #ccc;color:#444}
@page{margin:16mm}`;

/** A complete standalone HTML document for printing or saving as PDF. */
export function toHTML(c, md = toMarkdown(c)) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>${escH(md.match(/^# (.+)/m)?.[1] || 'Signal case')}</title><style>${PRINT_CSS}</style></head><body>${mdToHtml(md)}</body></html>`;
}

/** One CSV cell. Quotes when needed, and defuses spreadsheet formulas: log text is attacker-controlled. */
export function csvCell(v) {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Export clock groups separately. A yearless syslog date is a sorting aid, not a UTC date. */
function exportTime(e) {
  const t = e.time;
  if (!t || !Number.isFinite(t.time) || !Number.isFinite(new Date(t.time).getTime()))
    return { group: 3, sort: 0, utc: '', local: '', clock: 'unknown' };
  const date = new Date(t.time).toISOString();
  if (t.clock === 'abs') return { group: 0, sort: t.time, utc: date, local: '', clock: 'utc' };
  const yearless = t.label?.includes('no year');
  return { group: yearless ? 2 : 1, sort: t.time, utc: '', local: date.slice(yearless ? 5 : 0, -1), clock: yearless ? 'local (no year/zone)' : 'local (no zone)' };
}

/** Event timeline, one row per parsed event, with the findings each event supports. `fn` redacts. */
export function toCSV(c, fn = s => s, source = c) {
  // A filtered export can contain only input 1; keep the full case's input
  // column in that selection, including when later inputs were unreadable.
  const multiInput = source.events.some(e => inputNumber(e) > 1) || (source.unparsed || []).some(e => inputNumber(e) > 1);
  const by = new Map();
  for (const f of c.findings) for (const e of f.evidence) (by.get(e.n) ?? by.set(e.n, []).get(e.n)).push(f);
  const cols = ['line', ...(multiInput ? ['input'] : []), 'time_utc', 'clock', 'time_local', 'host', 'source', 'account', 'category', 'type', 'outcome', 'severity', 'findings', 'verdicts', 'attack', 'raw'];
  const sev = ['info', 'low', 'medium', 'high', 'critical'];
  const rows = c.events.map(e => ({ e, time: exportTime(e) }))
    .sort((a, b) => a.time.group - b.time.group || a.time.sort - b.time.sort || a.e.n - b.e.n).map(({ e, time }) => {
    const fs = by.get(e.n) || [];
    // Only redact content that can carry names or other private log data.
    // Generated evidence coordinates and schema labels must stay exact even
    // when a recorded account is named "12", "source" or "confirmed".
    const hide = v => fn(v ?? '');
    return [e.n, ...(multiInput ? [inputNumber(e)] : []), time.utc, time.clock, time.local, hide(e.host), hide(e.src), hide(e.user), e.category, e.type, e.outcome,
      fs.length ? sev[Math.max(...fs.map(f => f.severity))] : '', hide(fs.map(f => f.title).join(' | ')), fs.map(f => c.verdicts[f.id] || 'undecided').join(' | '),
      hide([...new Set(fs.map(f => f.rule.attack.id))].join(' ')), hide(e.raw)];
  });
  return '﻿' + [cols, ...rows].map(r => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}
