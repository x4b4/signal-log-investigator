import { countLogLines } from './parse.js';
import { prepare } from './collect.js';

/** A save is a snapshot of an investigation, not of its later edits. */
export function markCaseChanged(triage) {
  if (!triage) return;
  triage.revision = (triage.revision || 0) + 1;
  triage.saved = false;
}

/** An untouched practice example is replaceable; edited examples are not. */
export const needsUnsavedWarning = (triage, linked) =>
  Boolean(triage && !triage.saved && (!linked || triage.revision > 0));

/** The start page can still have an investigation available via Forward. */
export const caseReplacementNeedsWarning = (routeId, triage, linked) =>
  routeId != null && needsUnsavedWarning(triage, linked);

export const currentExport = (triage, snapshot, analysis) =>
  Boolean(triage && triage === snapshot.triage && (triage.revision || 0) === snapshot.revision && analysis === snapshot.analysis);

// Each investigation gets its own saved case. Only reopening that case can update it.
export function upsertSavedCase(cases, id, data, now = Date.now(), reservedId = null) {
  if (id == null) {
    const base = now.toString(36);
    id = base;
    // Two saves in the same millisecond (or a clock change) must not replace a case.
    let suffix = 1;
    while (id === reservedId || cases.some(c => c.id === id)) id = base + '-' + suffix++;
  }
  const saved = { ...data, id, saved: now };
  const next = [...cases];
  const i = next.findIndex(c => c.id === id);
  if (i >= 0) next[i] = saved; else next.unshift(saved);
  return { id, cases: next };
}

/** Save the current investigation under a fresh ID without changing any saved case. */
export function copySavedCase(cases, data, now = Date.now(), sourceId = null) {
  const names = new Set(cases.map(c => c.name));
  const base = data.name;
  let name = base;
  if (names.has(name)) {
    name = base + ' (copy)';
    let suffix = 2;
    while (names.has(name)) name = base + ' (copy ' + suffix++ + ')';
  }
  return upsertSavedCase(cases, null, { ...data, name }, now, sourceId);
}

// Keep the exact version opened or last saved in memory, not another stored copy.
export const savedCaseSnapshot = saved => JSON.stringify(saved);

export function savedCaseConflict(cases, id, snapshot) {
  if (id == null) return null;
  const current = cases.find(c => c.id === id);
  if (!current) return 'removed';
  return savedCaseSnapshot(current) === snapshot ? null : 'changed';
}

/** Review progress in the saved snapshot, not a live recheck of the logs. */
export function savedCaseSummary(c) {
  const findings = Number.isSafeInteger(c.findings) && c.findings >= 0 ? c.findings : null;
  const proofs = c.reviewProofs && typeof c.reviewProofs === 'object' ? c.reviewProofs : {};
  const reviewed = Object.entries(c.verdicts || {}).filter(([id, verdict]) =>
    ['confirmed', 'benign'].includes(verdict) && Object.hasOwn(proofs, id) && typeof proofs[id] === 'string' && proofs[id].length > 0).length;
  const count = findings === null ? null : Math.min(reviewed, findings);
  return { id: c.id, name: c.name, saved: c.saved, lines: c.lines, findings, reviewed: count,
    needsReview: findings === null || count < findings };
}

/** Search case names only, without touching the saved log or note text. */
export function filterSavedCases(cases, query, needsReview = false) {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return cases.filter(c => (!needsReview || c.needsReview) && words.every(word => String(c.name || 'Untitled case').toLowerCase().includes(word)));
}

// A rule/entity ID can survive a recheck even when its proof changes. Compare
// exact supporting rows (including the parsed clock) and what the finding says.
function proofOf(finding, includeRaw) {
  return JSON.stringify([
    finding.title, finding.summary, finding.severity, finding.confidence, finding.context,
    finding.first, finding.last,
    finding.evidence.map(e => [e.n, e.time?.time, e.time?.clock, e.time?.label,
      e.type, e.category, e.outcome, e.src, e.user, e.host, e.parser, e.fields,
      ...(includeRaw ? [e.raw] : [])])
  ]);
}

/** For saved cases the original log text is already stored, so don't duplicate raw rows. */
export function reviewProofs(findings, verdicts, includeRaw = false, savedText = null) {
  // A user can go back, edit the intake text, then return to an open case.
  // Never stamp a review against different raw lines in a newly saved case.
  const source = savedText == null ? null : savedText.split(/\r?\n/);
  return Object.fromEntries(findings.filter(f => verdicts[f.id] &&
    (!source || f.evidence.every(e => source[e.n - 1] === e.raw))).map(f => [f.id, proofOf(f, includeRaw)]));
}

/** Keep a decision only when the current proof matches the reviewed proof. */
export function recheckVerdicts(findings, verdicts, proofs, includeRaw = false) {
  const before = Object.entries(verdicts).filter(([, v]) => v);
  const current = reviewProofs(findings, verdicts, includeRaw);
  const kept = before.filter(([id]) => Object.hasOwn(current, id) && Object.hasOwn(proofs, id) && current[id] === proofs[id]);
  return { verdicts: Object.fromEntries(kept), cleared: before.length - kept.length };
}

/** Treat a case file as an earlier record, not as proof its decisions still apply. */
const isPortableCase = c => Boolean(c && c.tool === 'Signal' && typeof c.log === 'string' && Array.isArray(c.findings));
export function importedCase(c) {
  if (!isPortableCase(c)) return null;
  const rows = c.findings.filter(f => f && typeof f.id === 'string');
  const verdicts = Object.fromEntries(rows.filter(f => f.verdict === 'confirmed' || f.verdict === 'benign').map(f => [f.id, f.verdict]));
  const notes = Object.fromEntries(rows.filter(f => typeof f.reasoning === 'string' && f.reasoning.trim()).map(f => [f.id, f.reasoning]));
  // Earlier exports and redacted copies have no verifiable original proof.
  const proofs = !c.redacted && c.reviewProofs && typeof c.reviewProofs === 'object' ? c.reviewProofs : {};
  // Only explicitly included original text is restored. Do not apply file
  // settings, custom rules, flags or unrelated properties to this browser.
  const source=!c.redacted&&Object.hasOwn(c,'analysisInputs')&&c.analysisInputs&&typeof c.analysisInputs==='object'&&!Array.isArray(c.analysisInputs)?c.analysisInputs:null;
  const inputs={baseline:'',badList:''},missing=new Set();
  const labels={baseline:'baseline',badList:'known-bad list'};
  for(const k of Object.keys(inputs))if(source&&Object.hasOwn(source,k)){
    const value=source[k];
    try {
      if(typeof value!=='string'||countLogLines(k==='baseline'?prepare(value).text:value,100000)>100000)missing.add(labels[k]);
      else inputs[k]=value;
    } catch { missing.add(labels[k]); }
  }
  if(!inputs.baseline.trim()&&rows.some(f=>typeof f.rule==='string'&&f.rule.startsWith('baseline-')))missing.add(labels.baseline);
  if(!inputs.badList.trim()&&rows.some(f=>f.rule==='on-list'))missing.add(labels.badList);
  const inputNotice=missing.size?`Earlier ${[...missing].join(' and ')} not restored. Add the original inputs to recheck.`:'';
  return { name: typeof c.case === 'string' ? c.case : '', raw: c.log, ...inputs, inputNotice, verdicts, notes,
    caseNotes: typeof c.notes === 'string' ? c.notes : '', reviewProofs: proofs, reviewRaw: true,
    importedNotes: rows.filter(f => Object.hasOwn(notes, f.id)).map(f => ({ id: f.id, title: typeof f.title === 'string' ? f.title : 'Earlier finding', note: notes[f.id] })) };
}

// A case is a complete investigation, not an ordinary log in a selection.
export function portableCaseFile(text, name, standalone) {
  if (!/\.json$/i.test(name)) return null;
  try {
    const value = JSON.parse(text);
    if (!isPortableCase(value)) return null;
    return standalone ? { data: importedCase(value) } : { notice: `${name}: Select this case file on its own to reopen it.` };
  } catch { return null; }
}
