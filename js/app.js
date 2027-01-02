import { parseLogs, PARSERS, ipContext, INPUT_BOUNDARY, countLogLines } from './parse.js';
import { RULES, DEFAULTS, SEVERITY, TACTIC_ORDER, TACTICS, runRules, reviewedStorylines, fmtSpan, isPrivate, customRule, minOf, maxOf, buildBaseline, baselineReady, baselineComparisonRows, baselineComparisonStatus, nearMisses, decodePowerShell, lookupText } from './rules.js';
import { SCENARIOS } from './samples.js';
import { toMarkdown, summaryCopies, snapshotCase, exportFindingScope, isCaseExport, toJSON, download, toHTML, toCSV, reviewEvidenceFile, numberedLogText, exportCaseName, redactInputLog } from './report.js';
import { HUNTS, huntLeadMode, pageHuntRows, filterHuntRows, huntEvidenceSelection, resolveHuntEvidenceSelection } from './hunts.js';
import { labData, labRow, labVerdict, labNeedsReview } from './lab.js';
import { compile, splitMatches, orderEventRows, eventTableHostColumn, pageEvents, pageForLine, resolveLogLine, filterBlindSpots, baselineUnreadPage, unreadMatchNavigation, inputNumber, inputCoverage, filterFindings, entityFindingPage, findingFiltersActive, emptyFindingFilters, stepFinding, findingNavigation, nextReviewFinding, relatedFindingProof, selectEvents, eventFiltersActive, emptyEventFilters, entityTimeline, exactEntityQuery, recordedValueQuery, narrowEventQuery, eventTypePivot, findingActivityQuestions, entityTypeQuery, entityClockQuery, scopedEventEntity, entityRelatedGroups, relatedEntityQuery, pageRelatedEntities, relationshipEdges, entityStats, filterEntities, emptyEntityFilters, entityFiltersActive, pageEntities, adjacentLogLines, eventFieldFilter, eventFindingMarkers, allFindingEvidence, findingEvidenceSelection, resolveFindingEvidenceSelection, nearMissEvidenceSelection, resolveNearMissEvidenceSelection, findingContextRange, eventSourceFinding, nextEvidenceEvent, activityClocks, activityHistogram, activityBinRange, eventMatchNavigation, evidenceLineReturn, clockGroup, evidencePreview, findingEvidencePage } from './query.js';
import { preventionGroups, findingSafeguard } from './prevent.js';
import { says, narrate, untold, responsePlan, watchList, planProofFindings, PHASES, attackSteps, storyClock, storyFindingOrder, stagesSeen, planCompletionProofs, recheckPlanCompletions, storylinePage } from './narrative.js';
import { whoLoggedIn, loginRowQuery, ownerQuestionDetails } from './logins.js';
import { lineParts } from './lineparts.js';
import { drawPicture } from './picture.js';
import { compileSigma, toSigma } from './sigma.js';
import { attackPath, attackPace, shortName, pathStopPreview, pagePathItems } from './path.js';
import { commandOf, explainCommand, explainCommands, commandExplanationPage } from './explain.js';
import { STAGES, URGENCY, GLOSSARY, QUICK_FILTERS, meaning, describeEvent, shortAnswer, groupFindings, flowGapCount } from './plain.js';
import { unpack, MAX_BYTES, createImportBudget } from './archive.js';
import { prepare, prepareAnalysisInputs, decodeFile, planImportedLogs, planBaselineLogs, createImportQueue, SYSTEMS, guessSystem } from './collect.js';
import { desktopKey, startDesktop } from './desktop.js';
import { startRoutes, addressFor } from './route.js';
import { startPractice, LEVELS, KINDS, ofKind, isRight } from './practice.js';
import { startReplay } from './replay.js';
import { toNavigator, NAVIGATOR_URL } from './navigator.js';
import { makeRedactor, redactDeep, extractIndicators, indicatorEvidenceSelection, resolveIndicatorEvidenceSelection, filterIndicators, pageIndicators, checkCitations, copyRawLine, createEvidenceRequestGate, clipAiText, findingHighlightParts } from './evidence.js';
import { readBadList, badListCoverage, filterBadListCoverage } from './badlist.js';
import { recognize, recognizedWords } from './recognize.js';
import { upsertSavedCase, copySavedCase, savedCaseSnapshot, savedCaseConflict, savedCaseSummary, filterSavedCases, reviewProofs, recheckVerdicts, portableCaseFile, markCaseChanged, needsUnsavedWarning, caseReplacementNeedsWarning, currentExport } from './cases.js';

const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SETTINGS_KEY = 'signal.settings.v1';

const state = {
  cfg: { ...DEFAULTS }, enabled: {}, anchorYear: null,
  events: [], unparsed: [], lines: [], inputGroups: [], inputCoveragePage: 0, findings: [], storylines: [], storyPage: 0,
  verdicts: {}, notes: {}, plan: {}, caseNotes: '', scenario: null, openFinding: null, query: '', timeRange: null, evidenceFinding: null, eventPage: 0, lastFirst: false, blindPage: 0, blindQuery: '', baselineUnreadPage: 0, baselineUnreadQuery: '', baselineUnreadOpen: false, baselineProofOpen: false, baselineProofKind: '', baselineProofQuery: '', baselineProofPage: 0, findingFilter: 'all', findingSearch: '', entitySearch: '', entityRiskOnly: false, entityPages: {}, entitySorts: {}, indicatorPages: {}, indicatorQueries: {}, badListPage: 0, badListQuery: '', badListMatchedOnly: false, badListOpen: false, huntLeadsOnly: false, huntPages: {}, huntQueries: {}, custom: [], caseId: null, caseSnapshot: null, caseSaveConflict: null
};

// Use the browser's native leave-page warning only while a case is unsaved.
function warnBeforeLeaving(e) { e.preventDefault(); e.returnValue = ''; }
let exitWarning = false;
function syncExitWarning() {
  const warn = caseReplacementNeedsWarning(state.routeId, state.triage, state.linked);
  if (warn === exitWarning) return;
  exitWarning = warn;
  if (warn) window.addEventListener('beforeunload', warnBeforeLeaving);
  else window.removeEventListener('beforeunload', warnBeforeLeaving);
}
let lineReturn = null; // transient drawer navigation; never part of a saved case
let eventLineReturn = null; // return from Events to its originating proof or entity view
let replayProofOrigin = null; // exact replay step that opened full proof, never saved
let entityFindingOrigin = null; // exact entity view that opened a finding, never saved
const aiGate = createEvidenceRequestGate();
function caseChanged() { markCaseChanged(state.triage); renderTriage(); }
// The name is part of a saved case and any exported report.
$('caseName').addEventListener('input', caseChanged);

// ---------- simple / expert view ----------
const VIEW_KEY = 'signal.view.v1', EXPERT_TABS = ['entities', 'hunt', 'coverage', 'rules'];
let simple = true; try { simple = localStorage.getItem(VIEW_KEY) !== 'expert'; } catch {}
function applyView() {
  document.body.classList.toggle('simple', simple);
  for (const b of document.querySelectorAll('[data-view]')) b.setAttribute('aria-pressed', String((b.dataset.view === 'simple') === simple));
  $('tabFindingsLabel').textContent = simple ? 'What it found' : 'Findings'; $('tabEventsLabel').textContent = simple ? 'All log lines' : 'Events'; $('tabOverviewLabel').textContent = simple ? 'Answer' : 'Overview';
  $('detailHead').textContent = simple ? 'What it says' : 'Detail';
}
function setView(v, rerender = true) {
  if ((v === 'simple') === simple) return;
  simple = v === 'simple'; try { localStorage.setItem(VIEW_KEY, v); } catch {}
  applyView();
  if ($('workspace').hidden || !rerender) return;
  const id = state.openFinding; renderAll(); if (id) openFinding(id, null, 0, 0, replayProofOrigin, entityFindingOrigin);
  if (simple && EXPERT_TABS.some(t => !$('view-' + t).hidden)) selectTab('overview');
}

// ---------- settings ----------
const SETTING_LABELS = {
  failThreshold: ['Failed logins to flag', 2, 100], windowMin: ['Time window (minutes)', 1, 1440], sprayUsers: ['Accounts for spraying', 2, 50],
  distributedSources: ['Sources for distributed attack', 2, 50], webBurst: ['Requests for a burst', 5, 10000], scan404: ['Missing paths for a scan', 3, 500], portSweep: ['Ports for a sweep', 3, 1000], lateralHosts: ['Hosts for lateral movement', 2, 100], exfilMB: ['MB for a large transfer', 1, 100000], workStart: ['Working hours start (0–23)', 0, 23], workEnd: ['Working hours end (1–24)', 1, 24], utcOffset: ['Local time zone (UTC offset)', -12, 14]
};
function loadSettings() {
  try { const s = JSON.parse(localStorage.getItem(SETTINGS_KEY) || '{}'); Object.assign(state.cfg, s.cfg || {}); state.enabled = s.enabled || {}; state.anchorYear = s.anchorYear ?? null; state.custom = Array.isArray(s.custom) ? s.custom : []; } catch {}
}
function saveSettings() { try { localStorage.setItem(SETTINGS_KEY, JSON.stringify({ cfg: state.cfg, enabled: state.enabled, anchorYear: state.anchorYear, custom: state.custom })); } catch {} }
function renderSettings() {
  $('settings').innerHTML = Object.entries(SETTING_LABELS).map(([k, [label, min, max]]) =>
    `<label><span>${label}</span><input type="number" data-cfg="${k}" min="${min}" max="${max}" value="${state.cfg[k]}"></label>`).join('');
  $('anchor').checked = state.anchorYear !== null; if (state.anchorYear) $('anchorYear').value = state.anchorYear;
}
$('settings').addEventListener('change', e => {
  const k = e.target.dataset.cfg; if (!k) return; const [, min, max] = SETTING_LABELS[k];
  const n = parseInt(e.target.value, 10); const v = Math.max(min, Math.min(max, Number.isFinite(n) ? n : DEFAULTS[k])); e.target.value = v; state.cfg[k] = v; saveSettings(); rerunIfOpen();
});
document.addEventListener('change', e => {
  const k = e.target.dataset?.plan; if (!k) return;
  const changed = Boolean(state.plan[k]) !== e.target.checked;
  if (e.target.checked) state.plan[k] = true; else delete state.plan[k];
  if (changed) caseChanged();
  const box = e.target.closest('details.brief'), all = box.querySelectorAll('[data-plan]');
  box.querySelector('summary .small').textContent = `${[...all].filter(x => x.checked).length}/${all.length} steps done`;
});
document.addEventListener('change', e => { const id = e.target.dataset?.rule; if (!id) return; state.enabled[id] = e.target.checked; saveSettings(); rerunIfOpen(); });
const anchorChanged = () => { state.anchorYear = $('anchor').checked ? (parseInt($('anchorYear').value, 10) || 2026) : null; saveSettings(); rerunIfOpen(); };
$('anchor').onchange = anchorChanged; $('anchorYear').onchange = anchorChanged;
$('resetSettings').onclick = () => { state.cfg = { ...DEFAULTS }; state.anchorYear = null; saveSettings(); renderSettings(); rerunIfOpen(); };
function rerunIfOpen() { if (!$('workspace').hidden) analyze({ keepView: true }); else invalidateAi('Checks changed. Investigate again first.', true); }

// ---------- intake ----------
const logs = $('logs');
let naming; // waits for a pause in typing
const updateCount = () => { const n = logs.value ? logs.value.split(/\r?\n/).filter(l => l.trim() && l !== INPUT_BOUNDARY).length : 0; $('count').textContent = `${n.toLocaleString()} line${n === 1 ? '' : 's'}`;
  clearTimeout(naming); naming = setTimeout(() => { $('count').textContent += recognizedWords(recognize(logs.value)); }, 250); };
logs.addEventListener('input', () => { cancelImports('Pending files were canceled. Add them again if needed.'); state.scenario = null; state.own = state.desk = false; invalidateAi('Logs changed. Investigate again first.', true); updateCount(); });
const updateBaselineCount = () => { const n = countLogLines($('baselineLogs').value); $('baselineCount').textContent = n ? `· ${n.toLocaleString()} lines` : ''; };
$('baselineLogs').addEventListener('input', () => { cancelImports('Pending files were canceled. Add them again if needed.'); invalidateAi('Logs changed. Investigate again first.', true); updateBaselineCount(); });
const setBadList = text => { $('badList').value = text; updateBadListCount(); };
function updateBadListCount() { const { size, skipped } = readBadList($('badList').value); $('badListCount').textContent = size || skipped ? `· ${size.toLocaleString()} entr${size === 1 ? 'y' : 'ies'}${skipped ? `, ${skipped.toLocaleString()} line${skipped === 1 ? '' : 's'} not understood` : ''}` : ''; }
$('badList').addEventListener('input', () => { cancelImports('Pending files were canceled. Add them again if needed.'); invalidateAi('Your list changed. Investigate again first.', true); updateBadListCount(); });
$('clear').onclick = () => { const canceled = cancelImports(); logs.value = ''; $('baselineLogs').value = ''; setBadList(''); invalidateAi('Logs changed. Investigate again first.', true); updateBaselineCount(); state.scenario = null; state.own = state.desk = false; intakeNote(canceled ? 'Pending files were canceled.' : ''); updateCount(); logs.focus(); };
$('example').onclick = () => { if (allowExampleReplacement()) openExample('breach', null, false); };
$('glossaryList').innerHTML = GLOSSARY.map(([t, d]) => `<dt>${esc(t)}</dt><dd>${esc(d)}</dd>`).join('');
$('glossaryBtn').onclick = () => $('glossary').showModal();
const setIntakeNote = (id, text) => { $(id).textContent = text; $(id).hidden = !text; };
const intakeNote = text => { setIntakeNote('intakeNote', text); setIntakeNote('baselineImportNote', ''); };
let importNotes = [], importNoticeTarget = 'current';
// Keep one visible import status near the most recent chooser, including
// failures: a phone user should not have to scroll up to learn a file was skipped.
const importNote = text => {
  intakeNote(importNoticeTarget === 'baseline' ? '' : text);
  if (importNoticeTarget === 'baseline') setIntakeNote('baselineImportNote', text);
};
const importQueue = createImportQueue(count => importNote([...(count ? ['Reading files…'] : []), ...importNotes].join(' ')));
function cancelImports(message = '') {
  const count = importQueue.pending();
  if (!count) return 0;
  importNotes = [];
  importQueue.cancel();
  if (message) importNote(message);
  return count;
}
const canceledNotice = count => count ? 'Pending files were not added.' : '';


// ---------- check my own computer ----------
let system = guessSystem(navigator.userAgent);
function renderCollect() {
  const s = SYSTEMS.find(x => x.id === system);
  $('systems').innerHTML = SYSTEMS.map(x => `<button type="button" data-system="${x.id}" aria-pressed="${x.id === system}">${esc(x.name)}</button>`).join('');
  $('collectSteps').innerHTML = s.steps.map(([t, d], i) => `<li><b>${esc(t)}</b><span>${esc(d)}</span>${i === 1 ? `<div class="command"><code>${esc(s.command)}</code><button type="button" class="secondary small" id="copyCommand">Copy</button></div>` : ''}</li>`).join('');
  $('collectNote').textContent = s.note;
  $('copyCommand').onclick = async e => { try { await navigator.clipboard.writeText(s.command); flash(e.target, 'Copied'); } catch { getSelection().selectAllChildren($('collectSteps').querySelector('code')); } };
}
$('systems').onclick = e => { const b = e.target.closest('[data-system]'); if (b) { system = b.dataset.system; renderCollect(); $('systems').querySelector(`[data-system="${system}"]`).focus(); } };
$('own').onclick = () => { renderCollect(); $('collect').showModal(); };
$('ownFile').onchange = e => {
  const files = [...e.target.files]; e.target.value = ''; if (!files.length) return;
  $('collect').close();
  addFiles(files, 'replace-current');
};

function addFiles(files, target = 'current') {
  if (!files.length) return;
  // The computer-file chooser explicitly replaces the draft, while ordinary
  // Add files and drops append to their own input in selection order.
  const canceled = target === 'replace-current' ? cancelImports() : 0;
  if (!importQueue.pending()) importNotes = canceled ? ['Earlier pending files were canceled.'] : [];
  importNoticeTarget = target;
  importQueue.enqueue(async current => {
    try { return await readFiles(files, target, current); }
    catch {
      // An unexpected read failure should not look like a finished import.
      if (current()) importNotes.push((target === 'baseline' ? 'Baseline: ' : '') + 'Signal could not finish reading this selection. Try adding it again.');
      return false;
    }
  });
}
async function readFiles(files, target, current) {
  const baseline = target === 'baseline', replace = target === 'replace-current';
  const parts = [], budget = createImportBudget();
  // Every skipped file is named, and warnings survive the next selection.
  const say = text => {
    if (!current()) return;
    if (baseline) text = 'Baseline: ' + text;
    if (!importNotes.includes(text)) importNotes.push(text);
    importNote(['Reading files…', ...importNotes].join(' '));
  };
  for (const f of files) {
    if (!current()) return false;
    if (!budget.left) { say(`${f.name} was skipped because this selection reached the 40 MB import limit. Add it separately.`); continue; }
    if (f.size > MAX_BYTES) { say(`${f.name} is larger than 40 MB, so Signal skipped it. Try fewer days.`); continue; }
    let unpacked;
    try {
      const buffer = await f.arrayBuffer();
      if (!current()) return false;
      unpacked = await unpack(buffer, f.name, MAX_BYTES, budget);
    }
    catch { say(`Signal couldn't read ${f.name}, so it was skipped.`); continue; }
    if (!current()) return false;
    if (unpacked.problem) { say(unpacked.problem); continue; }
    if (unpacked.note) say(unpacked.note);
    const inside = unpacked.files ?? [{ name: f.name, buffer: unpacked.buffer }], several = files.length > 1 || inside.length > 1;
    for (const { name, buffer } of inside) {
      const opened = decodeFile(buffer);
      if (opened.problem) { say(several ? `${name}: ${opened.problem}` : opened.problem); continue; }
      // A case file must open on its own; do not discard other selected inputs.
      const portable = portableCaseFile(opened.text, name, !baseline && files.length === 1 && !unpacked.files && importQueue.pending() === 1);
      if (portable?.data) { openCase(portable.data, true); return false; }
      if (portable?.notice) { say(baseline ? `${name}: A saved case cannot be used as a baseline. Add its original logs instead.` : portable.notice); continue; }
      const { text, note } = opened.ready ? opened : prepare(opened.text); if (note) say(several ? `${name}: ${note}` : note);
      if (text.trim()) parts.push(text.trimEnd());
      else say(`${name} has no log text, so Signal skipped it.`);
    }
  }
  if (!current()) return false;
  if (baseline) {
    const input = $('baselineLogs'), plan = planBaselineLogs(input.value, parts);
    if (plan.problem) say(plan.problem);
    if (!plan.accepted) return false;
    input.value = plan.text;
    invalidateAi('Logs changed. Investigate again first.', true); updateBaselineCount();
    return true;
  }
  const plan = planImportedLogs(logs.value, parts, replace);
  if (plan.problem) say(plan.problem);
  if (!plan.accepted) return false;
  logs.value = plan.text;
  if (replace) { $('baselineLogs').value = ''; updateBaselineCount(); }
  state.scenario = null; state.own = state.desk = false; invalidateAi('Logs changed. Investigate again first.', true); updateCount();
  // Only auto-investigate an own-computer file when no other selection is
  // waiting. Otherwise leave all the ordered inputs on the start screen.
  if (replace && importQueue.pending() === 1) {
    const inputNotice = importNotes.join(' ');
    cancelImports();
    state.own = true; $('caseName').value = 'My computer'; analyze({ inputNotice });
  }
  return true;
}
$('file').onchange = e => { addFiles([...e.target.files]); e.target.value = ''; };
$('baselineFile').onchange = e => { addFiles([...e.target.files], 'baseline'); e.target.value = ''; };
const drop = $('drop');
['dragenter', 'dragover'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add('over'); }));
['dragleave', 'drop'].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove('over'); }));
drop.addEventListener('drop', e => addFiles([...e.dataTransfer.files]));

const practice = startPractice(SCENARIOS), typed = {}; // typed: unfinished answers, kept until you leave the page
let level = practice.level(), kind = ''; // kind: '' lists one level at a time instead
$('kindPick').innerHTML = ['', ...Object.keys(KINDS)].map(k => `<option value="${k}">${k || 'All logs'}</option>`).join('');
function renderPractice() {
  const n = practice.total();
  $('practiceNote').textContent = n === SCENARIOS.length ? 'You solved them all. Nice work.' : n ? `You've solved ${n} of ${SCENARIOS.length}.` : '';
  $('practiceReset').hidden = !practice.started();
  // Only offer this filter when there is something to hide; never change progress.
  $('unfinishedLabel').hidden = !n;
  if (!n) $('unfinishedPick').checked = false;
  const next = practice.resume(kind), resume = $('practiceResume');
  resume.hidden = !next;
  if (next) resume.setAttribute('aria-label', 'Continue practice: ' + next.title);
  else resume.removeAttribute('aria-label');
  $('kindPick').value = kind; $('levels').hidden = Boolean(kind);
  $('levels').innerHTML = LEVELS.map(l => { const all = SCENARIOS.filter(s => s.level === l), got = all.filter(practice.solved).length; return `<button data-level="${l}" aria-pressed="${l === level}">${l} <span class="muted">${got === all.length ? '✓' : got ? `${got}/${all.length}` : all.length}</span></button>`; }).join('');
  const cases = practice.visible(kind, level, $('unfinishedPick').checked);
  $('scenarioList').innerHTML = cases.map(s => {
    const total = s.questions.length, got = practice.count(s);
    return `<button class="scenario${practice.solved(s) ? ' solved' : ''}" data-scenario="${s.id}">
  <span class="level">${esc(s.system)}${kind ? ` · ${s.level}` : ''}</span><strong>${esc(s.title)}</strong><span>${esc(s.blurb)}</span><span class="muted small">${s.text.split('\n').length} lines · ${practice.solved(s) ? '<b class="solved-mark">✓ Solved</b>' : got ? `${got} of ${total} answered` : `${total} question${total === 1 ? '' : 's'}`}${s.baseline ? ' · includes a baseline' : ''}</span></button>`;
  }).join('') || '<p class="muted small" role="status">All examples here are solved.</p>';
}
$('unfinishedPick').onchange = renderPractice;
$('practiceReset').onclick = () => { if (!confirm('Clear your progress on the examples?')) return; practice.reset(); for (const k in typed) delete typed[k]; renderPractice(); $('practiceNote').textContent = 'Progress cleared.'; $('kindPick').focus(); };
$('practiceResume').onclick = () => {
  const next = practice.resume(kind); if (!next || !allowExampleReplacement()) return;
  const question = next.questions.findIndex((_, i) => !practice.answered(next, i));
  quizOpen = next.id;
  openExample(next.id);
  $('q' + question)?.focus();
};
renderPractice();
$('levels').addEventListener('click', e => {
  const b = e.target.closest('[data-level]'); if (!b) return;
  level = b.dataset.level; renderPractice(); $('levels').querySelector('[aria-pressed=true]').focus();
});
$('kindPick').onchange = e => { kind = e.target.value; renderPractice(); };
$('scenarioList').addEventListener('click', e => {
  const b = e.target.closest('[data-scenario]'); if (b && allowExampleReplacement()) openExample(b.dataset.scenario);
});
// Solving a case yourself runs no rules, so nothing on the page can give the answer away.
const SOLO_KEY = 'signal.solo.v1';
try { $('soloPick').checked = localStorage.getItem(SOLO_KEY) === 'yes'; } catch {}
$('soloPick').onchange = e => { try { localStorage.setItem(SOLO_KEY, e.target.checked ? 'yes' : 'no'); } catch {} };
let decided = null; // your decisions so far, put back when Signal's findings return
function setSolo(on) {
  closeDrawer(); if (on) { decided = { verdicts: state.verdicts, reviewProofs: reviewProofs(state.findings, state.verdicts, true), plan: state.plan, planProofs: planCompletionProofs(state.storylines, state.plan) }; state.verdicts = {}; state.plan = {}; }
  // Starting a hidden-answer practice session deliberately opens the original logs;
  // a selected finding, indicator or near-miss scope cannot remain active when findings are hidden.
  if (on && ['finding-selection', 'indicator-selection', 'near-miss-selection'].includes(state.evidenceFinding?.kind)) {
    eventLineReturn = null; clearTimeout(qTimer); Object.assign(state, emptyEventFilters()); $('query').value = '';
  }
  state.solo = on; if (analyze({ keepView: true })) routes.updatePractice(state.linked, on);
  if (!on && decided) {
    const reviews = recheckVerdicts(state.findings, decided.verdicts, decided.reviewProofs, true);
    state.verdicts = reviews.verdicts; state.reviewNotice = reviews.cleared;
    state.storylines = reviewedStorylines(state.findings, state.events, state.analysisInput.cfg, state.verdicts);
    const restored = recheckPlanCompletions(state.storylines, decided.plan, decided.planProofs);
    state.plan = restored.plan; state.planNotice = restored.cleared; decided = null; renderAll();
  }
  selectTab(on ? 'events' : 'overview'); window.scrollTo({ top: 0 }); $(on ? 'q0' : 'tab-overview').focus({ preventScroll: true });
}
// Explicit practice navigation replaces a case just like opening saved logs.
function allowExampleReplacement() {
  return !caseReplacementNeedsWarning(state.routeId, state.triage, state.linked) ||
    confirm("This case isn't saved. Open an example anyway?");
}
function openExample(id, step = null, solo = step === null && $('soloPick').checked) {
  const inputNotice = canceledNotice(cancelImports());
  replay.close();
  const s = SCENARIOS.find(x => x.id === id); logs.value = s.text; $('baselineLogs').value = s.baseline || ''; updateBaselineCount(); setBadList(''); updateCount(); state.scenario = s; state.own = state.desk = false; intakeNote(''); $('caseName').value = s.title; analyze({ link: true, solo, inputNotice });
  if (step !== null) openReplay(step);
}

// ---------- analysis ----------
// Evenings and weekends are normal on your own computer, so the work-hours check stays off there.
const enabledNow = () => state.own ? { 'off-hours': false, ...state.enabled } : state.enabled;
const inputLimitMessage = problem => problem === 'baseline' ? 'Signal handles up to 100,000 baseline lines.' : 'Signal handles up to 100,000 lines per case in the browser.';
function analyze({ keepView = false, stay = false, link = false, solo = false, inputNotice = '', confirmReplacement = false, preparedInputs = null } = {}) {
  if (importQueue.pending()) { intakeNote('Files are still loading. Wait before investigating.'); return false; }
  if (!logs.value.trim()) { logs.focus(); logs.placeholder = 'Paste some log lines here first, or press "Show me an example".'; return false; }
  const { ready, baseRaw, problem } = preparedInputs ?? prepareAnalysisInputs(logs.value, $('baselineLogs').value);
  if (problem) {
    const baseline = problem === 'baseline';
    const message = inputLimitMessage(problem);
    alert(message);
    // A previous analysis may still be visible (for example on a settings
    // rerun). Only focus the editable draft when its intake is showing.
    if (!$('intake').hidden) {
      if (baseline) $('baselineBox').open = true;
      (baseline ? $('baselineLogs') : logs).focus();
    }
    return false;
  }
  if (ready.text !== logs.value) { logs.value = ready.text; updateCount(); } if (ready.note) intakeNote(ready.note);
  const t0 = performance.now();
  const prior = keepView ? reviewProofs(state.findings, state.verdicts, true) : null;
  const priorPlan = keepView ? planCompletionProofs(state.storylines, state.plan) : null;
  const { events, unparsed, lines } = parseLogs(logs.value, { syslogYear: state.anchorYear ?? undefined });
  if (lines.length > 100000) { alert('Signal handles up to 100,000 lines per case in the browser.'); return false; }
  // Back leaves the previous investigation recoverable. An explicit new
  // investigation replaces it, whereas editing intake alone does not.
  if (confirmReplacement && caseReplacementNeedsWarning(state.routeId, state.triage, state.linked) &&
      !confirm("This case isn't saved. Start another investigation anyway?")) return false;
  if (!keepView) { state.storyPage = 0; state.solo = solo; state.inputNotice = inputNotice; decided = null; }
  state.aiDirty = false;
  invalidateAi(keepView ? 'Logs or checks changed. Ask again for a current opinion.' : '');
  lineReturn = eventLineReturn = entityFindingOrigin = null;
  Object.assign(state, { events, unparsed, lines, inputGroups: inputCoverage(events, unparsed) });
  $('lineJump').reset(); clearLineJumpStatus();
  // A new baseline has its own physical lines, even during a kept view.
  if (!keepView || $('baselineLogs').value !== state.analysisInput?.baseline) {
    state.baselineUnreadPage = 0; state.baselineUnreadQuery = ''; state.baselineUnreadOpen = false;
    state.baselineProofOpen = false; state.baselineProofKind = ''; state.baselineProofQuery = ''; state.baselineProofPage = 0;
  }
  state.baselineParsed = baseRaw ? parseLogs(baseRaw, { syslogYear: state.anchorYear ?? undefined }) : null;
  state.baseline = state.baselineParsed ? buildBaseline(state.baselineParsed.events) : null;
  const badList = readBadList($('badList').value); state.badListEntered = badList; state.badList = badList.size && enabledNow()['on-list'] !== false && !state.solo ? badList : null;
  state.findings = state.solo ? [] : runRules(events, { ...state.cfg, baseline: state.baseline, badList: state.badList }, enabledNow(), state.custom.filter(r => state.enabled['custom-' + r.id] !== false));
  for (const f of state.findings) f.says = says(f);
  if (prior) {
    const checked = recheckVerdicts(state.findings, state.verdicts, prior, true);
    state.verdicts = checked.verdicts;
    if (checked.cleared) state.reviewNotice = checked.cleared;
  } else { state.reviewNotice = 0; if (!keepView) state.verdicts = {}; }
  state.storylines = reviewedStorylines(state.findings, events, state.cfg, state.verdicts);
  if (priorPlan) {
    const checked = recheckPlanCompletions(state.storylines, state.plan, priorPlan);
    state.plan = checked.plan;
    if (checked.cleared) state.planNotice = checked.cleared;
  } else state.planNotice = 0;
  state.near = state.solo ? [] : nearMisses(events, { ...state.cfg, baseline: null }, enabledNow(), state.findings);
  // The intake remains editable when returning via browser Back. The open
  // analysis must keep its own exact inputs and settings rather than that draft.
  if (keepView) markCaseChanged(state.triage);
  if (!keepView || $('badList').value !== state.analysisInput?.badList) {
    state.badListPage = 0; state.badListQuery = ''; state.badListMatchedOnly = false;
  }
  state.analysisInput = { raw: logs.value, baseline: $('baselineLogs').value, badList: $('badList').value,
    cfg: { ...state.cfg }, scenario: state.scenario?.id || null, own: Boolean(state.own) };
  state.ms = performance.now() - t0;
  if (!keepView) { state.caseId = state.caseSnapshot = state.caseSaveConflict = null; state.triage = { seen: {}, saved: false, near: false, revision: 0 }; state.ai = null; state.verdicts = {}; state.notes = {}; state.plan = {}; state.caseNotes = ''; clearTimeout(qTimer); Object.assign(state, emptyEventFilters()); state.chartClock = null; state.lastFirst = false; state.blindPage = 0; state.blindQuery = ''; state.inputCoveragePage = 0; Object.assign(state, emptyFindingFilters()); Object.assign(state, emptyEntityFilters()); state.entitySorts = {}; state.indicatorPages = {}; state.indicatorQueries = {}; state.badListPage = 0; state.badListOpen = false; state.huntLeadsOnly = false; state.huntPages = {}; state.huntQueries = {}; $('query').value = ''; }
  if (!keepView || !$('intake').hidden) {
    if (!$('intake').hidden) startScroll = scrollY;
    state.linked = link ? state.scenario.id : null; state.routeId = routes.opened(state.linked, !$('intake').hidden, state.solo);
    $('copyLink').hidden = !state.linked || Boolean(deskKey);
  }
  $('intake').hidden = true; $('workspace').hidden = false;
  renderAll();
  if (keepView && state.openFinding) {
    if (state.findings.some(f => f.id === state.openFinding)) openFinding(state.openFinding); else closeDrawer();
  }
  if (!keepView) selectTab('overview');
  $('deskBar').hidden = !state.desk;
  if (!stay) window.scrollTo({ top: 0 });
  return true;
}
$('analyze').onclick = () => analyze({ confirmReplacement: true });
// The start page and the open case each get a place in the browser's history, so Back works.
let startScroll = 0;
const routes = startRoutes({
  ids: SCENARIOS.map(s => s.id), openExample,
  showStart() {
    if ($('workspace').hidden) return;
    replay.close(); closeDrawer(); const seen = SCENARIOS.find(s => s.id === state.linked);
    if (seen) { level = seen.level; if (kind && !ofKind([seen], kind).length) kind = ''; }
    renderPractice(); $('workspace').hidden = true; $('intake').hidden = false; renderSaved(); window.scrollTo({ top: startScroll, behavior: 'instant' });
    if (wantNewer) { startNewer(wantNewer); wantNewer = null; return; }
    if (wantKinds) { wantKinds = false; $('logKinds').open = true; $('logKinds').scrollIntoView({ block: 'center' }); $('logKinds').querySelector('summary').focus({ preventScroll: true }); return; }
    const card = document.querySelector(`[data-scenario="${state.linked}"]`);
    // A just-solved card may have disappeared from the unfinished list.
    if (!card && seen && $('unfinishedPick').checked) {
      ($('scenarioList').querySelector('[data-scenario]') ?? $('unfinishedPick')).focus();
    } else (card ?? logs).focus({ preventScroll: true });
  },
  showCase(id) {
    if (id !== state.routeId) return false;
    if ($('workspace').hidden) {
      const canceled = canceledNotice(cancelImports());
      startScroll = scrollY; $('intake').hidden = true; $('workspace').hidden = false; window.scrollTo({ top: 0, behavior: 'instant' });
      if (canceled && !state.inputNotice.includes(canceled)) { state.inputNotice = [state.inputNotice, canceled].filter(Boolean).join(' '); renderAll(); }
    }
    return true;
  },
  missing() { intakeNote('That link is for an example that doesn\'t exist. Pick one from the list below.'); }
});
$('backBtn').onclick = () => routes.back();
let wantKinds = false; // go back to the list of logs Signal can read, not to the box
$('view-overview').addEventListener('click', e => {
  if (e.target.closest('[data-log-kinds]')) { wantKinds = true; routes.back(); }
  if (e.target.closest('[data-all-storylines]')) {
    state.storyPage = 0;
    setView('expert');
    $('storylinesHeading')?.focus({ preventScroll: true });
    $('storylinesHeading')?.scrollIntoView({ block: 'start' });
    return;
  }
  if (e.target.closest('[data-save-unread]')) openReviewEvidenceExport(state.unparsed, `${slug()}-unread-lines`, 'unread', 'signal-case-unread-lines');
});
// Look for the same attacker in logs from after the attack: their addresses go on the known-bad list.
let wantNewer = null;
$('view-overview').addEventListener('click', e => {
  const story = state.storylines[e.target.closest('[data-watch]')?.dataset.watch]; if (!story) return;
  if (needsUnsavedWarning(state.triage, state.linked) && !confirm('This case isn\'t saved. Leave it and check newer logs?')) return;
  wantNewer = watchList(story); routes.back();
});
function startNewer(found) {
  const known = readBadList($('badList').value), more = found.filter(x => !known.ips.has(x) && !known.names.has(x));
  if (state.scenario) $('baselineLogs').value = '';
  logs.value = ''; setBadList([$('badList').value.trimEnd(), ...more].filter(Boolean).join('\n')); $('badListBox').open = true;
  invalidateAi('Logs changed. Investigate again first.', true); updateBaselineCount(); updateCount();
  state.scenario = null; state.desk = false; state.routeId = null; // the old case's logs are gone from the box
  syncExitWarning();
  $('caseName').value = `${$('caseName').value || 'Untitled case'}: newer logs`.replace(/(: newer logs)+$/, ': newer logs');
  intakeNote(`Add newer logs. Signal looks for ${found.length > 3 ? `these ${found.length} addresses` : found.join(', ').replace(/, ([^,]*)$/, ' and $1')} in them.`);
  $('drop').scrollIntoView({ block: 'center' }); logs.focus({ preventScroll: true });
}
async function copyLink(button, step) {
  const link = location.origin + addressFor(location.pathname, state.linked, step, state.solo);
  try { await navigator.clipboard.writeText(link); flash(button, 'Copied ✓'); } catch { prompt('Copy this link:', link); }
}
$('copyLink').onclick = e => copyLink(e.target);

function renderAll() {
  syncExitWarning();
  document.body.classList.toggle('solo', Boolean(state.solo));
  const { events, findings, lines, unparsed } = state;
  const reviewed = findings.filter(f => state.verdicts[f.id]).length;
  $('saveCaseCopy').hidden = state.caseId === null;
  renderSaveConflict();
  const notices = [];
  if (state.inputNotice) notices.push(state.inputNotice);
  if (state.baselineParsed && !state.solo) {
    const unread = state.baselineParsed.unparsed.length;
    if (!state.baselineParsed.events.length) notices.push('Signal could not read the baseline. Baseline comparisons are off.');
    else if (unread) notices.push(`${unread} baseline line${unread === 1 ? '' : 's'} could not be read. Comparisons may be incomplete.`);
  }
  if (state.reviewNotice) notices.push(`${state.reviewNotice} earlier decision${state.reviewNotice === 1 ? '' : 's'} cleared because the current proof could not be verified. Your notes are kept.`);
  if (state.planNotice) notices.push(`${state.planNotice} response-plan checkmark${state.planNotice === 1 ? '' : 's'} cleared. Review the updated plan.`);
  $('reviewNotice').hidden = !notices.length; $('reviewNotice').textContent = notices.join(' ');
  $('caseMeta').textContent = `${lines.length.toLocaleString()} lines · analyzed in ${state.ms.toFixed(0)} ms${state.own ? ' · work-hours check off' : ''}`;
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
  renderOverview(); renderFindings(); renderEvents(); renderEntities(); renderHunt(); renderCoverage(); renderRules(); renderQuiz();
}

// ---------- overview ----------
function sevBadge(s) { return `<span class="sev sev-${s}">${simple ? URGENCY[s] : SEVERITY[s]}</span>`; }
const fmtTime = e => {
  const group = clockGroup(e?.time);
  return group ? new Date(e.time.time).toISOString().replace('T', ' ').slice(group === 'yearless' ? 5 : 0, 19) + (group === 'abs' ? 'Z' : ' ?') : '—';
};

function storyBrief(s, si) {
  const cite = ids => ids.map(id => `<button class="link cite" data-finding="${esc(id)}" title="Open the finding">${esc(state.findings.find(f => f.id === id)?.rule.attack.id || 'evidence')}</button>`).join(' ');
  const plan = responsePlan(s);
  const done = plan.filter((p, i) => state.plan[`${s.src}:${i}`]).length;
  return `<details class="brief" id="plan-${si}"${si === 0 ? ' open' : ''}><summary>What happened, and what to do <span class="muted small">${done}/${plan.length} steps done</span></summary>
    <div class="narrative">${narrate(s).map(p => `<p class="${p.caveat ? 'caveat' : ''}">${esc(p.text).replace(/`([^`]+)`/g, '<code>$1</code>')} ${cite(p.ids)}</p>`).join('')}</div>
    <h4>Response plan <span class="muted small">a draft from the evidence: adapt it to your environment</span></h4>
    ${Object.entries(PHASES).map(([ph, label]) => { const items = plan.map((p, i) => ({ ...p, i })).filter(p => p.phase === ph); return items.length ? `<p class="phase">${label}</p><ul class="plan">${items.map(p => `<li><label><input type="checkbox" data-plan="${esc(s.src)}:${p.i}" ${state.plan[`${s.src}:${p.i}`] ? 'checked' : ''}> <span>${esc(p.text)}</span></label>${planProofHtml(p, s.findings)}${commandHtml(p)}${watchHtml(p, si)}</li>`).join('')}</ul>` : ''; }).join('')}
    ${preventHtml(s, '<h4>Stop it next time</h4>', cite)}
  </details>`;
}

const preventHtml = (s, heading, proof, cls = '') => {
  const { top, more } = preventionGroups(s, state.verdicts);
  const list = items => `<ul class="prevent${cls}">${items.map(p => `<li><span>${esc(p.text)}</span> ${proof([p.finding.id])}${commandHtml(p, 'Show checks')}</li>`).join('')}</ul>`;
  return top.length ? `${heading}${list(top)}${more.length ? `<details class="more-safeguards"><summary>Show ${more.length} more safeguard${more.length === 1 ? '' : 's'}</summary>${list(more)}</details>` : ''}` : '';
};
const planProofHtml = (step, findings) => {
  const cited = planProofFindings(step, findings);
  if (!cited.length) return '';
  const link = (f, label) => `<button type="button" class="link small plan-proof-link" data-plan-proof data-finding="${esc(f.id)}" aria-label="Open proof: ${esc(plainName(f))}" title="${esc(plainName(f))}">${esc(label)}</button>`;
  if (cited.length === 1) return link(cited[0], 'Proof');
  return `<details class="plan-proof"><summary>Proof (${cited.length})</summary><div class="plan-proof-links">${cited.map(f => link(f, plainName(f))).join('')}</div></details>`;
};
const commandHtml = (p, caption = 'Show command') => p.commands.length ? `<details class="plan-command"><summary>${esc(caption)}</summary>${p.commands.map(c => `<p class="muted small">${esc(c.system)}</p><div><pre tabindex="0" aria-label="${esc(c.system)} command">${esc(c.text)}</pre><button class="secondary small" data-copy-command aria-label="Copy the ${esc(c.system)} command">Copy</button></div>`).join('')}</details>` : '';
const watchHtml = (p, si) => p.watch?.length ? `<button type="button" class="secondary small plan-watch" data-watch="${si}">Check newer logs</button>` : '';
/** What the Simple view calls a finding: the sentence the Answer page uses. */
const plainName = f => ((simple && f.says) || f.title).replaceAll('`', '');
const code = t => esc(t).replace(/`([^`]+)`/g, '<code>$1</code>');
const answer = () => shortAnswer({ ...state, listed: state.badList?.size });
function answerHtml() {
  const a = answer(), gaps = flowGapCount(state.events);
  return `<section class="answer panel lv-${a.level}" aria-label="The short answer"><p class="eyebrow">The short answer</p><h2>${esc(a.title)}</h2><p class="answer-text">${esc(a.text)}</p>
    ${a.next.length ? `<h3>Do this first</h3><ol>${a.next.map(x => `<li>${esc(x)}</li>`).join('')}</ol>` : ''}
    <div class="row">${a.focus ? `<button class="primary" data-finding="${esc(a.focus)}">Show me the proof</button>` : ''}${a.level === 'unread' ? '<button class="primary" data-log-kinds>What logs can I use?</button>' : '<button class="secondary" id="copySummary" aria-haspopup="dialog" title="Copy a short version to send to someone">Copy summary</button>'}${gaps ? '<button class="secondary" data-filter="flowstatus:SKIPDATA">See missing traffic</button>' : ''}</div></section>`;
}
const STOP = { user: ['Account', '<circle cx="8" cy="5" r="3"/><path d="M2.5 14c.6-3 2.8-4.5 5.5-4.5s4.9 1.5 5.5 4.5"/>'], host: ['Computer', '<rect x="1.5" y="2.5" width="13" height="8.5" rx="1.5"/><path d="M5 14h6M8 11v3"/>'], web: ['Website', '<rect x="1.5" y="2.5" width="13" height="11" rx="1.5"/><path d="M1.5 6h13"/>'], src: ['Address', '<circle cx="8" cy="8" r="6.5"/><path d="M1.5 8h13M8 1.5c4 4 4 9 0 13M8 1.5c-4 4-4 9 0 13"/>'] };
const pathStop = (kind, { name, did }) => {
  const [label, icon] = STOP[kind], where = kind === 'src' ? (isPrivate(name) ? 'Inside' : 'Outside') : '', text = esc(shortName(name));
  return `<div class="stop"><svg viewBox="0 0 16 16" role="img" aria-label="${label}">${icon}</svg><div>${kind === 'web' ? `<b>${text}</b>` : `<button class="link mono" data-entity="${kind}:${esc(name)}" title="${esc(name)}">${text}</button>`}
    ${where ? `<span class="did muted">${where}</span>` : ''}${did.map(d => `<button class="did${d.severity > 2 ? ' hot' : ''}" data-finding="${esc(d.id)}">${esc(d.text)}</button>`).join('')}</div></div>`;
};
/** Show the compact path first, with a disclosure for every other recorded stop. */
const pathHtml = (stops, pace, button, folded) => `<section class="path"><div class="path-head"><h2 class="section">The path</h2>${button}</div><div class="panel"><ol>${stops.map(({ kind, items }) => {
  const { shown, rest } = pathStopPreview(items);
  const extra = rest.length ? `<details class="path-more" data-path-more="${folded.push({kind, items:rest}) - 1}"><summary>Show ${rest.length.toLocaleString()} more ${kind === 'host' ? 'computers' : 'stops'}</summary><div class="path-extra"></div></details>` : '';
  return `<li>${shown.map(i => pathStop(kind, i)).join('')}${extra}</li>`;
}).join('')}</ol>${pace.length ? `<p class="pace">${pace.map(p => `<span><b>${p.time}</b> ${p.text}</span>`).join('')}</p>` : ''}</div></section>`;
function bindFoldedPaths(folded) {
  for (const detail of $('view-overview').querySelectorAll('[data-path-more]')) {
    const { kind, items } = folded[+detail.dataset.pathMore], box = detail.querySelector('.path-extra');
    const draw = requested => {
      const page = pagePathItems(items, requested);
      box.innerHTML = page.rows.map(i => pathStop(kind, i)).join('') +
        (page.count > 1 ? `<div class="row event-pager" role="group" aria-label="Browse remaining path stops"><button type="button" class="secondary small" data-path-step="-1" aria-label="Previous stops" ${page.index === 0 ? 'disabled' : ''}>← Previous</button><span class="muted small" role="status">${page.start + 1}–${page.end} of ${items.length.toLocaleString()}</span><button type="button" class="secondary small" data-path-step="1" aria-label="Next stops" ${page.index + 1 >= page.count ? 'disabled' : ''}>Next →</button></div>` : '');
      box.onclick = e => {
        const button = e.target.closest('[data-path-step]');
        if (!button) return;
        draw(page.index + Number(button.dataset.pathStep));
        (box.querySelector(`[data-path-step="${button.dataset.pathStep}"]:not(:disabled)`) || box.querySelector('[data-path-step]:not(:disabled)'))?.focus({ preventScroll: true });
      };
    };
    // Avoid rendering potentially thousands of extra stops while the panel is closed.
    detail.addEventListener('toggle', () => { if (detail.open && !box.hasChildNodes()) draw(0); });
  }
}
const replayBtn = (s, si) => storyClock(s) && attackSteps(s).length > 1 ? `<button class="secondary small" data-replay="${si}" aria-haspopup="dialog"><span aria-hidden="true">▶</span> Replay it</button>` : '';
let replayed = 0;
const replay = startReplay({
  dialog: $('replay'), esc, code, line: (e, id) => highlight(e.raw, state.findings.find(f => f.id === id)),
  onProof: id => { lineReturn = null; openFinding(id, null, 0, 0, { story: state.storylines[replayed], id }); },
  onPlan: () => { const p = $('plan-' + replayed); if (!p) return; if (p.tagName === 'DETAILS') p.open = true; p.scrollIntoView({ block: 'start' }); (p.querySelector('summary') || p).focus({ preventScroll: true }); },
  canShare: id => Boolean(state.linked) && !deskKey && !id.startsWith('custom-'), // your own rules aren't in anyone else's copy
  onShare: (id, button) => copyLink(button, id)
});
/** For links: the whole replay, or the step for one finding. A step that isn't there just leaves the case open. */
function openReplay(id) {
  const i = id ? state.storylines.findIndex(s => attackSteps(s).some(f => f.id === id)) : 0;
  if (state.storylines[i]) { replayed = i; replay.open(state.storylines[i], id); }
}
const UNREAD_SHOWN = 5;
const blindLine = (l, unreadMatch = false) => `<div class="blind-line"><button class="link" data-inspect="${l.n}"${unreadMatch === true ? ' data-unread-inspect' : ''} aria-label="Inspect unread line ${l.n}">L${l.n}</button><span>${esc(l.raw)}</span></div>`;
const unreadHtml = lines => lines.length ? `<h2 class="section">Lines it couldn't read</h2><div class="panel"><div class="blind-lines">${lines.slice(0, UNREAD_SHOWN).map(blindLine).join('')}</div><div class="row"><button class="secondary small" type="button" data-save-unread aria-haspopup="dialog">Save unread lines</button>${lines.length > UNREAD_SHOWN ? `<button class="ghost small" data-tab="coverage">See all ${lines.length.toLocaleString('en-US')}</button>` : ''}</div></div>` : '';
const simpleNotes = () => `<h2 class="section">Your notes</h2><textarea id="caseNotes" class="notes" aria-label="Your notes" placeholder="What do you think happened? What do you still need to check?">${esc(state.caseNotes)}</textarea>`;
function bindSimpleNotes() { $('caseNotes').oninput = e => { if (state.caseNotes !== e.target.value) { state.caseNotes = e.target.value; caseChanged(); } }; }
const LOGINS_SHOWN = 6;
const loginRow = a => {
  const question = a.flagged && ownerQuestionDetails(a.user, state.events, state.findings, state.verdicts);
  const from = a.sources.length ? `from ${a.sources[0]}${a.sources.length > 1 ? ` and ${a.sources.length - 1} more` : ''}` : 'Source not recorded';
  return `<button class="finding-row login-row" data-entity-type-filter="${esc(loginRowQuery(a.user))}"><span class="mono fr-title">${a.user ? esc(shortName(a.user)) : 'Account not recorded'}</span><span class="muted small">${esc(from)}</span><span class="fr-meta">${a.flagged ? `<b class="hot">${a.flaggedCount.toLocaleString('en-US')} flagged</b> · ` : ''}${a.count.toLocaleString('en-US')} login${a.count === 1 ? '' : 's'}</span></button>${question ? `<details class="plan-command ask-owner"><summary>Ask the owner</summary><p class="muted small">Call or ask in person. Someone else may be reading their messages.</p><div><pre tabindex="0" aria-label="What to ask about ${esc(shortName(a.user))}">${esc(question.text)}</pre><button class="secondary small" data-copy-command aria-label="Copy the question about ${esc(shortName(a.user))}">Copy</button></div><p class="muted small owner-proof">Proof: ${question.lines.map(n => `<button type="button" class="link" data-inspect="${esc(n)}" aria-label="Inspect questioned login line ${esc(n)}">L${esc(n)}</button>`).join(' · ')}${question.lines.length < question.total ? ` · ${question.lines.length} of ${question.total} flagged login lines${question.untimed ? `, ${question.untimed} without a known time` : ''}. Check the others separately.` : ''}</p></details>` : ''}`;
};
const loginsHtml = all => all.length ? `<h2 class="section">Who logged in</h2><div class="panel list"><p class="muted small login-hint">Do you know them all?</p>${all.slice(0, LOGINS_SHOWN).map(loginRow).join('')}${all.length > LOGINS_SHOWN ? `<button class="ghost small" data-entity-type-filter="${esc(exactEntityQuery('type', 'Successful login'))}">See all logins</button>` : ''}</div>` : '';
function renderSimpleOverview() {
  const { findings, storylines } = state;
  const folded = [];
  const proof = ids => ids.length ? `<button class="link proof" data-finding="${esc(ids[0])}">Proof</button>` : '';
  const stories = storylines.slice(0, 3).map((s, si) => {
    const ordered = storyClock(s), steps = narrate(s).slice(1), plan = responsePlan(s), done = plan.filter((p, i) => state.plan[`${s.src}:${i}`]).length;
    const path = attackPath(s);
    const prevent = preventHtml(s, '<h2 class="section">Stop it next time</h2>', proof, ' panel');
    const missing = ['Persistence', 'Exfiltration'].filter(t => !stagesSeen(s).has(t)).map(t => ({ Persistence: 'leaving a way back in', Exfiltration: 'sending data out' })[t]);
    return `${path.length ? pathHtml(path, attackPace(s), replayBtn(s, si), folded) : ''}<div class="grid-2 plain-story"><section data-col="0"><h2 class="section">${ordered ? 'What happened' : 'What was flagged'}</h2><div class="panel">
        ${path.length ? '' : `<div class="who-row"><p class="who">${ordered ? 'All of this traces back to' : 'Related findings from'} <button class="link mono" data-entity="src:${esc(s.src)}">${esc(s.src)}</button>${s.also.length ? `${ordered ? ', then ' : ', also '}${s.also.map(x => `<button class="link mono" data-entity="src:${esc(x)}">${esc(x)}</button>`).join(', ')}` : ''}.</p>${replayBtn(s, si)}</div>
        <p class="stages">${s.stages.map(t => `<span title="${esc(t)}">${esc(STAGES[t] || t)}</span>`).join('')}</p>`}
        ${ordered ? '' : '<p class="muted small">Times cannot be put in one order.</p>'}
        <${ordered ? 'ol' : 'ul'} class="plain-steps">${steps.filter(p => !p.caveat).map(p => { const m = p.text.match(/^At ((?:\d\d-\d\d )?\d\d:\d\d): (.*)$/s); return `<li><span class="mono small muted">${m ? esc(m[1]) : ''}</span><span>${code(m ? m[2] : p.text)}</span>${proof(p.ids)}</li>`; }).join('')}</${ordered ? 'ol' : 'ul'}>
        ${missing.length ? `<p class="muted small">Not seen in these logs: ${missing.join(' or ')}. Signal can only see what the logs recorded.</p>` : ''}
      </div></section>
      <section id="plan-${si}" data-col="1" tabindex="-1"><h2 class="section">What to do next</h2><div class="panel"><details class="brief flat" open><summary>Response plan <span class="muted small">${done}/${plan.length} steps done</span></summary>
        ${Object.entries(PHASES).map(([ph, label]) => { const items = plan.map((p, i) => ({ ...p, i })).filter(p => p.phase === ph); return items.length ? `<p class="phase">${label}</p><ul class="plan">${items.map(p => `<li><label><input type="checkbox" data-plan="${esc(s.src)}:${p.i}" ${state.plan[`${s.src}:${p.i}`] ? 'checked' : ''}> <span>${esc(p.text)}</span></label>${planProofHtml(p, s.findings)}${commandHtml(p)}${watchHtml(p, si)}</li>`).join('')}</ul>` : ''; }).join('')}
      </details><p class="muted small">This is a draft. Check with whoever runs these computers before you block or remove anything.</p></div></section>${prevent ? `<section data-col="0">${prevent}</section>` : ''}`;
  }).join('</div>') || '<div class="grid-2">';
  // The storylines above already tell their own findings.
  const rest = untold(findings, storylines.slice(0, 3)), groups = groupFindings(rest);
  const flagged = rest.length ? `<h2 class="section">${rest.length < findings.length ? 'Also flagged' : 'Everything it flagged'}</h2><div class="panel list">${groups.slice(0, 6).map(groupRow).join('')}${groups.length > 6 || rest.length > 6 ? `<button class="ghost small" data-tab="findings">See all ${findings.length}</button>` : ''}</div>` : '';
  const { events, unparsed } = state;
  if (!events.length) {
    state.hist = null; answerParts = [];
    $('view-overview').innerHTML = answerHtml() + unreadHtml(unparsed) + simpleNotes();
    bindSimpleNotes();
    return;
  }
  const moreStories = storylines.length > 3 ? `<button class="secondary small" data-all-storylines>All ${storylines.length.toLocaleString()} storylines (Expert)</button>` : '';
  const left = moreStories + flagged + loginsHtml(whoLoggedIn(events, findings, state.verdicts)) + unreadHtml(unparsed);
  $('view-overview').innerHTML = `${answerHtml()}${stories}${left ? `<section data-col="0">${left}</section>` : ''}
      <section data-col="1"><h2 class="section">When it happened</h2><div class="panel" id="activityChart">${histogram()}</div>
        ${simpleNotes()}</section></div>`;
  bindSimpleNotes();
  bindFoldedPaths(folded);
  answerParts = [...$('view-overview').querySelectorAll('.grid-2')].map(grid => [grid, [...grid.children]]);
  arrangeAnswer();
}
/** Each column stacks on its own, so a tall panel leaves no gap beside it. On a narrow screen the parts keep their reading order. */
let answerParts = [];
const wide = matchMedia('(min-width: 981px)');
function arrangeAnswer() {
  for (const [grid, parts] of answerParts) {
    if (!wide.matches || parts.length < 2) { grid.replaceChildren(...parts); continue; }
    const cols = [0, 1].map(() => document.createElement('div'));
    for (const part of parts) cols[part.dataset.col].append(part);
    grid.replaceChildren(...cols);
  }
}
wide.addEventListener('change', arrangeAnswer);

function drawExpertStorylines() {
  const box = $('expertStorylines'), stories = state.storylines, page = storylinePage(stories, state.storyPage);
  state.storyPage = page.index;
  const html = stories.length ? page.rows.map((s, i) => { const si = page.start + i, ordered = storyClock(s); return `
    <article class="story panel">
      <header><div><h3 class="mono">${esc(s.src)}${s.also.length ? ` <span class="handoff">${ordered ? '→ ' : ', '}${s.also.map(esc).join(ordered ? ' → ' : ', ')}</span>` : ""}</h3><span class="muted small">${ipContext(s.src)} address · ${s.stages.length} tactics · ${s.findings.length} findings${ordered ? ' · ' + fmtSpan(maxOf(attackSteps(s).map(f => f.last)) - minOf(attackSteps(s).map(f => f.first))) : ' · Time order unknown'}</span></div><span class="story-actions">${replayBtn(s, si)}<button class="secondary small" data-entity="src:${esc(s.src)}">Open source</button></span></header>
      <div class="chain" role="img" aria-label="ATT&CK tactics reached: ${esc(s.stages.join(', '))}">${TACTIC_ORDER.map(t => `<i class="${s.stages.includes(t) ? 'on' : ''}" title="${t}"></i>`).join('')}</div>
      <p class="chain-path">${s.stages.map(t => `<span>${esc(t)}</span>`).join(ordered ? '<b>→</b>' : ' ')}</p>
      ${(ordered ? s.handoffs : []).map(h => `<p class="note small">⛓ Continues at ${esc(h.to)} as <code>${esc(h.via)}</code>${h.kind === 'pivot' ? ', the account whose password was guessed earlier in this storyline, now used from inside the network' : ', an account created earlier in this storyline'}.</p>`).join('')}
      <${ordered ? 'ol' : 'ul'} class="story-steps">${storyFindingOrder(s, f => f.first).map(f => `<li><span class="mono small muted">${ordered && f.first !== Infinity ? new Date(f.first).toISOString().slice(11, 19) : '—'}</span><button class="step" data-finding="${esc(f.id)}">${sevBadge(f.severity)}<span><small>${esc(f.rule.attack.tactic)} · ${esc(f.rule.attack.id)}</small>${esc(f.title)}</span></button></li>`).join('')}</${ordered ? 'ol' : 'ul'}>
      ${storyBrief(s, si)}
    </article>`; }).join('')
    : `<div class="panel quiet"><h3>No multi-stage storylines</h3><p class="muted">Storylines appear when one source shows up in two or more ATT&amp;CK tactics, for example scanning and then a successful login.</p></div>`;
  box.innerHTML = `${page.count > 1 ? `<div class="row event-pager" role="group" aria-label="Browse attack storylines">
      <button type="button" class="secondary small" data-story-page="-1" aria-label="Previous storylines" ${page.index === 0 ? 'disabled' : ''}>← Previous</button>
      <span class="muted small" role="status">${page.start + 1}–${page.end} of ${stories.length.toLocaleString()}</span>
      <button type="button" class="secondary small" data-story-page="1" aria-label="Next storylines" ${page.index + 1 >= page.count ? 'disabled' : ''}>Next →</button></div>` : ''}${html}`;
  box.onclick = e => {
    const button = e.target.closest('[data-story-page]');
    if (!button) return;
    const direction = Number(button.dataset.storyPage);
    state.storyPage += direction;
    drawExpertStorylines();
    (box.querySelector(`[data-story-page="${direction}"]:not(:disabled)`) || box.querySelector('[data-story-page]:not(:disabled)'))?.focus({ preventScroll: true });
  };
}
function renderOverview() {
  if (simple) return renderSimpleOverview();
  const { findings } = state;
  $('view-overview').innerHTML = `${answerHtml()}
    <div class="grid-2">
      <section><h2 class="section" id="storylinesHeading" tabindex="-1">Attack storylines</h2><div id="expertStorylines"></div></section>
      <section><h2 class="section">Triage checklist <span class="muted small" id="triageScore" style="text-transform:none;letter-spacing:0"></span></h2><div class="panel" id="triage"></div>
        <h2 class="section">Activity</h2><div class="panel" id="activityChart">${histogram()}</div>
        <h2 class="section">Top findings</h2><div class="panel list">${findings.slice(0, 6).map(f => findingRow(f)).join('') || '<p class="muted">No rules matched. That does not mean nothing happened; check Coverage.</p>'}</div>
        <h2 class="section">Case notes</h2><textarea id="caseNotes" class="notes" placeholder="Your working theory, open questions, next steps…">${esc(state.caseNotes)}</textarea>
        <h2 class="section">AI second opinion <span class="pill">optional</span></h2>
        <div class="panel ai">
          <p class="muted small">Sends evidence to the local helper (<code>tools/ai_helper.py</code>), which forwards it to Claude (Anthropic's API). Requests are billed to your Anthropic account. Signal checks every paragraph's citations against the lines it sent.</p>
          <div class="ai-opts">
            <label class="check"><input type="checkbox" id="aiRedact" checked> Hide recognized private details before sending</label>
            <label class="check"><input type="radio" name="aiScope" value="flagged" checked> Flagged evidence only (${new Set(state.findings.flatMap(f => f.evidence.map(e => e.n))).size} lines)</label>
            <label class="check"><input type="radio" name="aiScope" value="all"> All lines (${state.lines.length})</label>
          </div>
          <button class="secondary" id="aiBtn" ${aiGate.pending() || state.aiDirty ? 'disabled' : ''}>Ask for a second opinion</button>
          <div id="aiOut" aria-live="polite">${aiPanelHtml()}</div>
        </div>
      </section>
    </div>`;
  drawExpertStorylines();
  $('caseNotes').oninput = e => { if (state.caseNotes !== e.target.value) { state.caseNotes = e.target.value; caseChanged(); } };
  renderTriage();
  $('aiBtn').onclick = askAI;
}

function findingRow(f, { shared } = {}) {
  const v = state.verdicts[f.id], lines = shared ?? f.evidence.length;
  const proof = `${lines.toLocaleString('en-US')}${shared == null ? '' : ' shared'} line${lines === 1 ? '' : 's'}`;
  return `<button class="finding-row ${v ? 'v-' + v : ''}" data-finding="${esc(f.id)}">${sevBadge(f.severity)}<span class="fr-title${simple ? ' says' : ''}">${simple && f.says ? code(f.says) : esc(f.title)}</span><span class="fr-meta">${simple ? '' : esc(f.rule.attack.id) + ' · '}${proof}${v ? ' · ' + (simple ? { confirmed: 'real problem', benign: 'harmless' }[v] : v) : ''}</span></button>`;
}

/** Many findings from one rule, as one row that opens the full list. */
function groupRow({ title, findings: all }) {
  if (all.length === 1) return findingRow(all[0]);
  const lines = new Set(all.flatMap(f => f.evidence.map(e => e.n))).size, harmless = all.every(f => state.verdicts[f.id] === 'benign');
  return `<button class="finding-row${harmless ? ' v-benign' : ''}" data-rule-findings="${esc(all[0].rule.id)}">${sevBadge(Math.max(...all.map(f => f.severity)))}<span class="fr-title">${esc(title)}</span><span class="fr-meta">${lines.toLocaleString('en-US')} lines${harmless ? ' · harmless' : ''}</span></button>`;
}

const CATEGORY_WORDS = { auth: 'logins', web: 'website visits', network: 'network', priv: 'admin commands', account: 'account changes', data: 'files and data', cloud: 'cloud activity', mail: 'email', defense: 'security settings', other: 'other' };
const CLOCK_NAMES = { abs: 'UTC', 'dated-local': 'Local · no zone', yearless: 'Local · no year or zone', untimed: 'No known timestamp' };
const chartTime = (time, group) => new Date(time).toISOString().slice(group === 'yearless' ? 5 : 0, time % 1000 ? 23 : 19).replace('T', ' ');
const chartRangeLabel = range => {
  const from = chartTime(range.from, range.group), to = chartTime(range.to, range.group);
  return from + '–' + (from.split(' ')[0] === to.split(' ')[0] ? to.split(' ')[1] : to);
};
function histogram() {
  const { groups, untimed } = activityClocks(state.events);
  const untimedButton = untimed ? `<button type="button" class="secondary small" id="untimedEvents">${untimed.toLocaleString()} without a known timestamp</button>` : '';
  if (!groups.length) { state.hist = null; return '<p class="muted">No timestamps to chart.</p>' + untimedButton; }
  const group = groups.find(g => g.id === state.chartClock) ||
    groups.reduce((largest, g) => g.events.length > largest.events.length ? g : largest);
  state.chartClock = group.id;
  const chart = state.hist = activityHistogram(group);
  const { min, bins: data } = chart;
  const cats = ['auth', 'web', 'network', 'priv', 'account', 'data', 'cloud', 'mail', 'defense', 'other'];
  const bins = data.map(rows => {
    const counts = Object.fromEntries(cats.map(c => [c, 0]));
    for (const e of rows) counts[cats.includes(e.category) ? e.category : 'other']++;
    return counts;
  });
  const flagged = new Set(state.findings.flatMap(f => f.evidence.map(e => e.n)));
  const hot = data.map(rows => rows.filter(e => flagged.has(e.n)).length);
  const peak = Math.max(1, ...data.map(rows => rows.length));
  const W = 600, H = 140, bw = W / bins.length;
  const bars = bins.map((b, i) => {
    if (!data[i].length) return '';
    let y = H;
    const range = activityBinRange(chart, i);
    return `<g class="bin" data-bin="${i}" role="button" tabindex="0" aria-label="${data[i].length} events · ${chartTime(range.from, chart.group)} · ${CLOCK_NAMES[chart.group]}"><rect class="hit" x="${(i * bw).toFixed(1)}" y="0" width="${bw.toFixed(1)}" height="${H}"></rect>` + cats.map(c => { const h = b[c] / peak * (H - 14); y -= h; return h ? `<rect x="${(i * bw + 1).toFixed(1)}" y="${y.toFixed(1)}" width="${(bw - 2).toFixed(1)}" height="${h.toFixed(1)}" class="c-${c}"><title>${b[c]} ${c} · ${chartTime(range.from, chart.group)}</title></rect>` : ''; }).join('') + (hot[i] ? `<circle cx="${(i * bw + bw / 2).toFixed(1)}" cy="6" r="3" class="hotdot"><title>${hot[i]} flagged events</title></circle>` : '') + '</g>';
  }).join('');
  const second = t => chartTime(Math.floor(t / 1000) * 1000, chart.group), startLabel = second(min), endLabel = second(chart.max);
  const endShort = startLabel.split(' ')[0] === endLabel.split(' ')[0] ? endLabel.split(' ')[1] : endLabel;
  const clockControl = groups.length > 1
    ? `<label class="chart-clock"><span class="sr-only">Chart clock</span><select id="chartClock">${groups.map(g => `<option value="${g.id}" ${g.id === group.id ? 'selected' : ''}>${g.label} · ${g.events.length.toLocaleString()}</option>`).join('')}</select></label>`
    : `<p class="muted small chart-clock">${group.label} · ${group.events.length.toLocaleString()} events</p>`;
  return `${clockControl}<svg viewBox="0 0 ${W} ${H}" class="hist" role="group" aria-label="Events over time by category. Select a bar to see its events.">${bars}</svg><div class="hist-axis"><span>${startLabel}</span><span>${endShort}</span></div>
    <div class="legend">${cats.filter(c => bins.some(b => b[c])).map(c => `<span><i class="c-${c}"></i>${simple ? CATEGORY_WORDS[c] : c}</span>`).join('')}${hot.some(Boolean) ? '<span><i class="hotdot-key"></i>flagged</span>' : ''}</div>
    <p class="muted small">Select a bar to see its events.</p>${untimedButton}`;
}
$('view-overview').addEventListener('change', e => {
  if (e.target.id !== 'chartClock') return;
  state.chartClock = e.target.value;
  $('activityChart').innerHTML = histogram();
  $('chartClock')?.focus({ preventScroll: true });
});

// ---------- AI second opinion ----------
const AI_URL = 'http://127.0.0.1:8766/analyze';
const STATUS = { supported: ['✓', 'References and recognized identifiers checked', 'references checked'], partial: ['◐', 'Names something not in the cited lines', 'identifier mismatch'], 'unknown-lines': ['✕', 'Invalid or unsent citation', 'unverified citation'], uncited: ['○', 'No citation', 'uncited'], heading: ['', '', ''] };
function aiHtml(ai) {
  const counts = ai.checks.reduce((m, c) => (m[c.status] = (m[c.status] || 0) + 1, m), {});
  const badge=c=>[STATUS[c.status][1],c.missing.length?'Not in cited lines: '+c.missing.join(', '):'',c.unknown.length?'Not sent: L'+c.unknown.join(', L')+(c.moreUnknown?'…':''):'',c.invalid?.length?'Invalid range or line: '+c.invalid.join(', ')+(c.moreInvalid?'…':''):''].filter(Boolean).join('. ');
  const linkify = c => esc(c.para).replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>').replace(/\bL(\d+)\b/g, (m, n) => c.refs.includes(Number(n)) && !c.unknown.includes(Number(n)) ? `<button class="link ln" data-line="${n}">L${n}</button>` : m);
  return `<p class="small ai-sum">${['supported', 'partial', 'unknown-lines', 'uncited'].filter(k => counts[k]).map(k => `<span class="ai-${k}">${STATUS[k][0]} ${counts[k]} ${STATUS[k][2]}</span>`).join(' · ')} <span class="muted">· ${ai.redacted ? 'sent redacted' : 'sent unredacted'}, ${ai.sent} lines${ai.shortened?' · '+ai.shortened+' shortened':''} · ${new Date(ai.at).toLocaleTimeString()}</span></p>
    ${ai.checks.map(c => `<div class="ai-para ai-${c.status}">${c.status !== 'heading' ? `<span class="ai-badge" title="${esc(badge(c))}" aria-label="${esc(badge(c))}">${STATUS[c.status][0]}</span>` : ''}<p>${linkify(c)}</p></div>`).join('')}
    <p class="muted small">✓ checks cited lines and recognizable identifiers, not the reasoning.</p>`;
}
function aiPanelHtml() {
  if (aiGate.pending()) return '<p class="muted">Waiting for the local helper…</p>';
  if (state.ai) return aiHtml(state.ai);
  if (state.aiError) return `<p class="note">Helper unavailable: ${esc(state.aiError)}. Install it with <code>pip install anthropic</code>, sign in with <code>ant auth login</code> (or set <code>ANTHROPIC_API_KEY</code>), then run <code>python3 tools/ai_helper.py</code>. See the README.</p>`;
  return state.aiNotice ? `<p class="muted">${esc(state.aiNotice)}</p>` : '';
}
function syncAiPanel() {
  if ($('aiBtn')) $('aiBtn').disabled = aiGate.pending() || Boolean(state.aiDirty);
  if ($('aiOut')) $('aiOut').innerHTML = aiPanelHtml();
}
function invalidateAi(reason, dirty = false) {
  const pending = aiGate.invalidate();
  if (dirty) state.aiDirty = true;
  const had = pending || Boolean(state.ai) || Boolean(state.aiNotice) || dirty;
  state.ai = null; state.aiError = '';
  state.aiNotice = had ? reason : '';
  syncAiPanel();
}
async function askAI() {
  if (aiGate.pending() || state.aiDirty) return;
  const redact = $('aiRedact').checked; const scope = document.querySelector('[name=aiScope]:checked').value;
  const flagged = new Set(state.findings.flatMap(f => f.evidence.map(e => e.n)));
  const chosen = state.lines.filter(l => scope === 'all' || flagged.has(l.n)).slice(0, 2000);
  state.ai = null; state.aiError = ''; state.aiNotice = '';
  if (!chosen.length) { state.aiNotice = 'No flagged lines to send. Choose "All lines" instead.'; syncAiPanel(); return; }
  const fn = redact ? redactor() : x => x;
  const context = state.findings.map(f => `- [${SEVERITY[f.severity]}] ${f.title}: ${f.summary} (${f.rule.attack.id}; lines ${f.evidence.slice(0, 30).map(e => 'L' + e.n).join(', ')})${state.verdicts[f.id] ? ' analyst verdict: ' + state.verdicts[f.id] : ''}`).join('\n');
  const ticket = aiGate.begin();
  syncAiPanel();
  try {
    let shortened=0;
    const sent=chosen.map(l=>{const cut=clipAiText(fn(l.raw),2000);if(cut.clipped)shortened++;return {line:l.n,text:cut.text,clipped:cut.clipped};});
    const payload=JSON.stringify({lines:sent.map(({line,text})=>({line,text})),context:clipAiText(fn(context),8000).text});
    const ids=redact?[...fn.map.values()]:[...new Set(state.events.flatMap(e=>[e.src,e.user,e.host]).filter(x=>x&&x.length>2))];
    const res = await fetch(AI_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: payload });
    const data = await res.json(); if (!aiGate.current(ticket)) return;
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    const checks = checkCitations(data.summary, sent.map(l => ({ n: l.line, text: l.text, clipped:l.clipped })), ids, redact ? /\b(?:ip|user|host|secret)-\d+\b/g : null).map(c => ({ ...c, para: redact ? fn.reverse(c.para) : c.para }));
    state.ai = { checks, redacted: redact, sent: sent.length, shortened, at: Date.now(), model: data.model, text: redact ? fn.reverse(data.summary) : data.summary };
  } catch (e) {
    if (aiGate.current(ticket)) state.aiError = e.message;
  } finally {
    if (aiGate.finish(ticket)) syncAiPanel();
  }
}

// ---------- findings ----------
const LABEL = { failThreshold: 'failed-login threshold', sprayUsers: 'spray account count', distributedSources: 'distributed source count', scan404: 'scan threshold', webBurst: 'request burst size', portSweep: 'port sweep size', lateralHosts: 'lateral host count', exfilMB: 'large-transfer size (MB)' };
function renderFindingResults() {
  const matches = filterFindings(state.findings, state.verdicts, 'all', state.findingSearch);
  const visible = filterFindings(matches, state.verdicts, state.findingFilter);
  for (const b of $('view-findings').querySelectorAll('[data-find-filter]')) {
    b.setAttribute('aria-pressed', String(state.findingFilter === b.dataset.findFilter));
    b.querySelector('b').textContent = filterFindings(matches, state.verdicts, b.dataset.findFilter).length;
  }
  const count = $('findingSearchCount');
  if (count) count.textContent = `${visible.length} of ${state.findings.length}`;
  const clear = $('clearFindingFilters');
  const filtered = findingFiltersActive(state.findingFilter, state.findingSearch);
  if (clear) clear.hidden = !filtered;
  const view = $('viewMatchingEvidence');
  if (view) {
    view.hidden = !filtered || !visible.length;
    view.setAttribute('aria-label', `View evidence for ${visible.length} matching finding${visible.length === 1 ? '' : 's'}`);
  }
  const groups = [4, 3, 2, 1, 0].map(s => [s, visible.filter(f => f.severity === s)]).filter(([, l]) => l.length);
  $('findingResults').innerHTML = groups.length ? groups.map(([s, list]) => `<h2 class="section">${sevBadge(s)} ${list.length}</h2><div class="panel list">${list.map(f => findingRow(f)).join('')}</div>`).join('')
    : state.findings.length ? '<p class="muted">No findings match these filters.</p>' : '<div class="panel quiet"><h3>No findings</h3><p class="muted">These rules did not match. Review Coverage for lines Signal could not read, and remember that absence of a finding is not absence of an attack.</p></div>';
}
function renderFindings() {
  const nearOpen = document.querySelector('details.near')?.open;
  const filters = [['all', 'All'], ['pending', 'Unreviewed'], ['priority', 'Priority review'], ['confirmed', simple ? 'Real problem' : 'Confirmed'], ['benign', simple ? 'Harmless' : 'Benign']];
  const controls = state.findings.length ? `<div class="chips finding-filters" role="group" aria-label="Filter findings by review status">${filters.map(([id, label]) => `<button class="chip quick" data-find-filter="${id}"${id === 'priority' ? ` title="Unreviewed ${simple ? 'important and urgent' : 'high and critical'} findings"` : ''}>${label} <b></b></button>`).join('')}</div>
    <div class="query-row finding-search"><label class="sr-only" for="findingSearch">Search findings</label><input id="findingSearch" type="search" placeholder="${simple ? 'Search, such as password' : 'Search titles, entities or techniques'}" value="${esc(state.findingSearch)}"><span id="findingSearchCount" class="muted small" role="status"></span><button class="secondary small" id="clearFindingFilters" type="button" hidden>Clear filters</button><button class="secondary small" id="viewMatchingEvidence" type="button" hidden>View evidence</button></div>` : '';
  $('view-findings').innerHTML = controls + '<div id="findingResults"></div>';
  $('view-findings').querySelectorAll('[data-find-filter]').forEach(b => { b.onclick = () => {
    state.findingFilter = b.dataset.findFilter; renderFindingResults();
  }; });
  const search = $('findingSearch');
  if (search) search.oninput = () => { state.findingSearch = search.value; renderFindingResults(); };
  const clear = $('clearFindingFilters');
  if (clear) clear.onclick = () => {
    Object.assign(state, emptyFindingFilters());
    search.value = '';
    renderFindingResults();
    search.focus();
  };
  const view = $('viewMatchingEvidence');
  if (view) view.onclick = () => {
    const selection = findingEvidenceSelection(state.findings, state.verdicts, state.findingFilter, state.findingSearch);
    if (selection) showEvidenceScope(selection);
  };
  renderFindingResults();
  const near = state.near ??= nearMisses(state.events, { ...state.cfg, baseline: null }, enabledNow(), state.findings);
  if (near.length) queueMicrotask(() => document.querySelector('details.near')?.addEventListener('toggle', () => { state.triage.near = true; renderTriage(); }, { once: true }));
  if (near.length) $('view-findings').insertAdjacentHTML('beforeend', `<details class="near"${nearOpen ? " open" : ""}><summary><h2 class="section" style="display:inline">Near misses <span class="pill">${near.length}</span></h2> <span class="muted small">would fire with thresholds one notch lower</span></summary>
    <p class="muted small">Not findings. Thresholds trade missed attacks for noise; these show what sits just below yours. Lower a threshold in Detection settings if any of these matter.</p>
    <div class="panel list">${near.map((f, i) => `<div class="row near-row"><span class="sev s0">near</span><div><strong>${esc(f.title)}</strong><p class="muted small">${esc(f.summary)}${f.near.length ? ` <em>Fires at ${f.near.map(x => `${LABEL[x.k] || x.k} = ${x.to} (yours: ${x.from})`).join(' or ')}.</em>` : ''}</p>${f.evidence.length ? `<details class="near-evidence" data-near-evidence="${i}"><summary class="small">Review ${f.evidence.length.toLocaleString()} log line${f.evidence.length === 1 ? '' : 's'}</summary><div></div></details>` : ''}</div>${f.near.length ? `<button class="secondary small" data-relax="${f.near[0].k}:${f.near[0].to}">Lower to ${f.near[0].to}</button>` : ''}</div>`).join('')}</div></details>`);
  // Reviewing the lines is separate from applying a threshold change. Render
  // the raw preview only when opened to keep large lists cheap to display.
  $('view-findings').querySelectorAll('[data-near-evidence]').forEach(detail => {
    detail.addEventListener('toggle', () => {
      if (!detail.open || detail.dataset.loaded) return;
      const f = near[Number(detail.dataset.nearEvidence)];
      const { rows, remaining } = evidencePreview(f.evidence);
      const content = detail.lastElementChild;
      content.innerHTML = `<div class="row"><button type="button" class="secondary small" data-view-near>View all matching lines</button></div><div class="evidence">${rows.map(e => `<div class="ev"><button class="link ln" data-inspect="${e.n}" aria-label="Inspect line ${e.n}">L${e.n}</button><code>${esc(e.raw)}</code></div>`).join('')}</div>
        ${remaining ? `<div class="row"><span class="muted small">+${remaining.toLocaleString()} more lines.</span><button class="secondary small" data-save-near>Save all lines (.txt)</button></div>` : ''}`;
      content.querySelector('[data-view-near]').onclick = () => {
        const scope = nearMissEvidenceSelection(f, state.near ?? []);
        if (scope) showEvidenceScope(scope);
      };
      const save = content.querySelector('[data-save-near]');
      if (save) save.onclick = () => openReviewEvidenceExport(f.evidence, `signal-near-miss-${Number(detail.dataset.nearEvidence) + 1}`, 'near-miss');
      detail.dataset.loaded = 'true';
    });
  });
}

function findingScope() {
  return $('view-findings').hidden ? { filter: 'all', search: '' } : { filter: state.findingFilter, search: state.findingSearch };
}
function summaryHtml(f, { known, unknown }) {
  if (!known.length && !unknown) return `<p>${esc(f.summary)}</p>`;
  // The risky-command summary already lists commands, so avoid repeating it
  // when every distinct explanation is visible on the first page.
  return `${f.rule.id === 'risky-sudo' && !unknown && commandExplanationPage(known).count === 1 ? '' : `<p>${esc(f.summary)}</p>`}
    <div class="plain-box panel"><h3>What the commands do</h3>
    ${known.length ? '<div id="commandExplanations"></div>' : ''}
    ${unknown ? `<p class="muted small">${unknown.toLocaleString()} distinct command${unknown === 1 ? '' : 's'} Signal could not explain.</p>` : ''}</div>`;
}
function drawCommandExplanations(known, requested = 0) {
  const box = $('commandExplanations');
  if (!box) return;
  const page = commandExplanationPage(known, requested);
  box.dataset.page = String(page.index);
  box.innerHTML = `<dl class="commands">${page.rows.map(c => `<dt><code>${esc(c.command.length > 160 ? c.command.slice(0, 157) + '…' : c.command)}</code>${c.firstLine !== null ? ` <button type="button" class="link ln" data-line="${c.firstLine}" aria-label="Show command evidence, line ${c.firstLine}">L${c.firstLine}</button>` : ''}${c.command.length > 160 ? `<details class="command-full"><summary>Full command</summary><code>${esc(c.command)}</code></details>` : ''}</dt><dd>${esc(c.says)}</dd>`).join('')}</dl>
    ${page.count > 1 ? `<div class="row event-pager" role="group" aria-label="Browse command explanations">
      <button type="button" class="secondary small" data-command-page="-1" aria-label="Previous explanations" ${page.index === 0 ? 'disabled' : ''}>← Previous</button>
      <span class="muted small" role="status">${page.start + 1}–${page.end} of ${known.length.toLocaleString()}</span>
      <button type="button" class="secondary small" data-command-page="1" aria-label="Next explanations" ${page.index + 1 >= page.count ? 'disabled' : ''}>Next →</button></div>` : ''}`;
  box.onclick = e => {
    const button = e.target.closest('[data-command-page]');
    if (!button) return;
    const direction = Number(button.dataset.commandPage);
    drawCommandExplanations(known, page.index + direction);
    (box.querySelector(`[data-command-page="${direction}"]:not(:disabled)`) || box.querySelector('[data-command-page]:not(:disabled)'))?.focus({ preventScroll: true });
  };
}
function drawFindingEvidence(f, requested = 0) {
  const box = $('findingEvidencePage');
  const page = findingEvidencePage(f.evidence, requested);
  box.dataset.page = String(page.index);
  box.innerHTML = `<div class="evidence">${page.rows.map(e => `<div class="ev"><button class="link ln" data-line="${e.n}">L${e.n}</button><code>${highlight(e.raw, f)}</code></div>`).join('')}</div>
    ${page.count > 1 ? `<div class="row event-pager" role="group" aria-label="Browse evidence lines">
      <button type="button" class="secondary small" data-proof-page="-1" aria-label="Previous evidence lines" ${page.index === 0 ? 'disabled' : ''}>← Previous</button>
      <span class="muted small" role="status">${page.start + 1}–${page.end} of ${f.evidence.length.toLocaleString()}</span>
      <button type="button" class="secondary small" data-proof-page="1" aria-label="Next evidence lines" ${page.index + 1 >= page.count ? 'disabled' : ''}>Next →</button></div>` : ''}`;
  box.onclick = e => {
    const button = e.target.closest('[data-proof-page]');
    if (!button) return;
    const direction = Number(button.dataset.proofPage);
    drawFindingEvidence(f, page.index + direction);
    (box.querySelector(`[data-proof-page="${direction}"]:not(:disabled)`) || box.querySelector('[data-proof-page]:not(:disabled)'))?.focus({ preventScroll: true });
  };
}
function openFinding(id, focusDirection = null, commandPage = 0, proofPage = 0, replayOrigin = null, entityOrigin = null) {
  const f = state.findings.find(x => x.id === id); if (!f) return;
  lineReturn = evidenceLineReturn(state.lines, lineReturn);
  entityFindingOrigin = entityOrigin?.findingId === id && entityOrigin.events === state.events ? entityOrigin : null;
  replayProofOrigin = replayOrigin?.id === id && state.storylines.includes(replayOrigin.story) ? replayOrigin : null;
  state.openFinding = id;
  const v = state.verdicts[id] || '';
  const safeguard = findingSafeguard(f, v);
  const { filter, search } = findingScope();
  const nav = findingNavigation(state.findings, state.verdicts, filter, id, search);
  const reviewNext = nextReviewFinding(state.findings, state.verdicts, filter, id, search);
  const says = lookupText(f), explanations = explainCommands(f.evidence);
  const contextRange = findingContextRange(f.evidence);
  const others = relatedFindingProof(state.findings, f);
  $('drawerBody').innerHTML = `
    <p class="eyebrow">${sevBadge(f.severity)} <span>confidence: ${f.confidence}</span></p>
    <h2>${simple && f.says ? code(f.says) : esc(f.title)}</h2>
    ${lineReturn ? `<div class="row"><button type="button" class="secondary small" id="backToInspectedLine">← Back to line ${lineReturn.line.n}</button></div>` : ''}
    ${replayProofOrigin ? '<div class="row"><button type="button" class="secondary small" id="backToReplay">← Back to replay</button></div>' : ''}
    ${entityFindingOrigin ? `<div class="row"><button type="button" class="secondary small" id="backToFindingEntity" aria-label="Back to ${esc(entityFindingOrigin.key)}">← Back to entity</button></div>` : ''}
    ${nav.previous || nav.next ? `<div class="row finding-nav" role="group" aria-label="Browse findings">
      <button type="button" class="secondary small" id="prevFinding" aria-label="Previous finding">← Previous</button>
      <span class="muted small">${nav.position ? `${nav.position} of ${nav.count}` : `${nav.count} matching`}</span>
      <button type="button" class="secondary small" id="nextFinding" aria-label="Next finding">Next →</button>
    </div>` : ''}
    <div class="plain-box panel"><h3>In plain English</h3><p>${esc(meaning(f)[0])}</p><p><strong>Why it matters:</strong> ${esc(meaning(f)[1])}</p></div>
    ${summaryHtml(f, explanations)}
    ${says ? `<div class="plain-box panel"><h3>What the names say</h3><p><code>${esc(says)}</code></p></div>` : ''}
    ${f.context ? `<p class="note">ℹ ${esc(f.context)}</p>` : ''}${f.linkedVia ? `<p class="note">⛓ Linked into a storyline because it ${esc(f.linkedVia)}.</p>` : ''}
    ${simple ? '<details class="advanced rule-why"><summary>How Signal spotted this</summary>' : ''}<div class="why panel">
      <h3>Why this fired</h3>
      <p><strong>${esc(f.rule.name)}:</strong> ${esc(f.rule.logic(state.cfg))}.</p>
      <p><a href="https://attack.mitre.org/techniques/${f.rule.attack.id.replace('.', '/')}/" target="_blank" rel="noopener">${esc(f.rule.attack.id)} · ${esc(f.rule.attack.name)}</a> <span class="muted">(${esc(f.rule.attack.tactic)})</span></p>
    </div>${simple ? '</details>' : ''}
    <h3>Evidence <span class="muted small">${f.evidence.length} line${f.evidence.length === 1 ? '' : 's'}${f.first !== Infinity && f.last > f.first ? ' over ' + fmtSpan(f.last - f.first) : ''}</span></h3>
    ${f.evidence.length ? `<div class="row"><button class="secondary small" id="showFindingEvidence">View evidence in Events</button>${contextRange ? '<button class="secondary small" id="showFindingContext" title="Show all events on the same clock, from 5 minutes before the evidence to 5 minutes after it">5 min before/after</button>' : ''}<button class="secondary small" id="downloadFindingEvidence" aria-haspopup="dialog">Save evidence…</button></div>` : ''}
    <div id="findingEvidencePage"></div>
    <div class="grid-2 tight">
      <div><h3>${simple ? 'It could be harmless if…' : 'Could be benign if…'}</h3><ul>${f.rule.benign.map(b => `<li>${esc(b)}</li>`).join('')}</ul></div>
      <div><h3>${simple ? 'What to check' : 'Next steps'}</h3><ul>${f.rule.next.map(b => `<li>${esc(b)}</li>`).join('')}</ul></div>
    </div>
    ${safeguard ? `<p class="note small" data-finding-safeguard><strong>Reduce repeat risk:</strong> ${v === 'confirmed' ? '' : 'If confirmed, consider: '}${esc(safeguard)} Check with the system owner before making changes.</p>` : ''}
    <h3>${simple ? 'Questions you might have' : 'Pivots'} <span class="muted small">${simple ? 'answered from these logs' : 'questions an analyst would ask next, answered from this case'}</span></h3>
    <div class="pivots">${pivots(f).map(p => `<div class="pivot"><span class="q">${esc(p.q)}</span><span class="a ${p.n ? '' : 'muted'}">${esc(p.a)}</span>${p.line ? `<button class="ghost small" data-line="${p.line}">Show L${p.line}</button>` : p.query ? `<button class="ghost small" data-filter-q="${esc(p.query)}">Show ${p.n}</button>` : ''}</div>`).join('')}</div>
    ${others.length ? `<h3>Related findings</h3><div class="list related-findings">${others.map(({ finding, shared }) => findingRow(finding, { shared })).join('')}</div>` : ''}
    <h3>${simple ? 'What do you think?' : 'Your verdict'}</h3>
    <div class="verdicts" role="radiogroup" aria-label="Verdict">
      ${[['confirmed', simple ? 'Real problem' : 'Confirmed malicious', 'c'], ['benign', simple ? 'Harmless' : 'Benign / expected', 'b'], ['', simple ? 'Not sure yet' : 'Undecided', 'u']].map(([val, label, key]) => `<button role="radio" aria-checked="${v === val}" data-verdict="${val}" class="${v === val ? 'on' : ''} v-btn-${val || 'none'}">${label} <kbd>${key}</kbd></button>`).join('')}
    </div>
    <label class="small" for="fnote">Reasoning</label>
    <textarea id="fnote" class="notes" placeholder="What did you check? Why do you think so?">${esc(state.notes[id] || '')}</textarea>
    ${reviewNext ? '<div class="row"><button type="button" class="secondary" id="nextReview" title="Open next matching unreviewed finding">Next to review →</button></div>' : ''}`;
  const entityBack = $('backToFindingEntity'), entityContext = entityFindingOrigin;
  if (entityBack) entityBack.onclick = () => {
    if (entityFindingOrigin !== entityContext || entityContext.events !== state.events || state.openFinding !== id) return;
    openEntity(entityContext.entityRef, entityContext);
    const target = [...$('entityFindingList')?.querySelectorAll('[data-finding]') || []].find(b => b.dataset.finding === id);
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: 'nearest' });
  };
  const back = $('backToInspectedLine'), origin = lineReturn;
  if (back) back.onclick = () => {
    // The originating line and its match context belong to this analysis,
    // even if verdicts or the finding itself have changed inside the drawer.
    if (lineReturn !== origin || !evidenceLineReturn(state.lines, origin)) return;
    inspectLine(origin.line.n, null, origin.inMatches, origin.inUnreadMatches);
    const target = [...$('lineEvidenceFindings')?.querySelectorAll('[data-finding]') || []]
      .find(button => button.dataset.finding === origin.findingId);
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: 'nearest' });
  };
  const replayBack = $('backToReplay'), replayContext = replayProofOrigin;
  if (replayBack) replayBack.onclick = () => {
    if (replayProofOrigin !== replayContext || state.openFinding !== replayContext.id) return;
    const index = state.storylines.indexOf(replayContext.story);
    if (index < 0) return;
    closeDrawer(); replayed = index; replay.open(replayContext.story, replayContext.id);
  };
  if (reviewNext) $('nextReview').onclick = () => openFinding(reviewNext);
  $('fnote').oninput = e => { if ((state.notes[id] || '') !== e.target.value) { state.notes[id] = e.target.value; caseChanged(); } };
  for (const [buttonId, target] of [['prevFinding', nav.previous], ['nextFinding', nav.next]]) {
    const button = $(buttonId);
    if (button) { button.disabled = !target; button.onclick = () => openFinding(target, buttonId); }
  }
  drawCommandExplanations(explanations.known, commandPage);
  drawFindingEvidence(f, proofPage);
  const viewEvidence = $('showFindingEvidence');
  if (viewEvidence) viewEvidence.onclick = () => showFindingEvents(id);
  const viewContext = $('showFindingContext');
  if (viewContext) viewContext.onclick = () => showFindingContext(id, contextRange);
  const saveEvidence = $('downloadFindingEvidence');
  if (saveEvidence) saveEvidence.onclick = () => openEvidenceExport(f);
  showDrawer();
  if (focusDirection) $(focusDirection)?.focus({ preventScroll: true });
}
function highlight(raw, f) {
  return findingHighlightParts(raw, f).map((part, i) => i % 2 ? `<mark>${esc(part)}</mark>` : esc(part)).join('');
}
function renderTriage() {
  syncExitWarning();
  const el = $('triage'); if (simple || !el || !state.triage) return;
  const T = state.triage, urgent = state.findings.filter(f => f.severity >= 3), decided = urgent.filter(f => state.verdicts[f.id]);
  const near = state.near ?? [];
  const steps = [
    { done: T.seen.coverage, label: 'Check what Signal could not read', hint: state.unparsed.length ? `${state.unparsed.length} unparsed line(s) in Coverage` : 'Coverage: every line parsed', go: 'coverage' },
    { done: urgent.length === decided.length, label: 'Decide every critical and high finding', hint: urgent.length ? `${decided.length} of ${urgent.length} decided · open one and press c or b` : 'none in this case', go: 'priority', priority: true },
    { done: !near.length || T.near, label: 'Look at the near misses', hint: near.length ? `${near.length} just below your thresholds` : 'none', go: 'findings' },
    { done: T.seen.events || T.seen.entities, label: 'Pivot through the raw events', hint: 'check what happened around each finding', go: 'events' },
    { done: state.caseNotes.trim().length >= 20, label: 'Write down what happened', hint: 'case notes, below: your theory in your words' },
    { done: T.saved, label: 'Save or export the case', hint: 'save here, or download a case file or text report' }
  ];
  const n = steps.filter(x => x.done).length;
  $('triageScore').textContent = `${n}/${steps.length}`;
  el.innerHTML = `<ol class="triage">${steps.map(x => `<li class="${x.done ? 'done' : ''}"><span class="tick" aria-hidden="true">${x.done ? '✓' : ''}</span><div>${x.go && !x.done ? `<button class="link" ${x.priority ? 'data-priority-review' : `data-tab="${x.go}"`}>${esc(x.label)}</button>` : esc(x.label)}<small>${esc(x.hint)}</small></div><span class="sr-only">${x.done ? 'done' : 'to do'}</span></li>`).join('')}</ol>`;
}

function setVerdict(val) {
  if (!state.openFinding) return;
  // Reviewing redraws the case and the drawer. Keep the review and reasoning
  // where the person was working instead of sending them back to the evidence.
  const drawer = $('drawer'), top = drawer.scrollTop, active = document.activeElement;
  const activeId = drawer.contains(active) ? active.id : '';
  const activeVerdict = drawer.contains(active) && active.matches('[data-verdict]');
  const whyOpen = drawer.querySelector('details.rule-why')?.open;
  const commandPage = Number($('commandExplanations')?.dataset.page || 0);
  const proofPage = Number($('findingEvidencePage')?.dataset.page || 0);
  const row = drawer.querySelector('.verdicts').getBoundingClientRect(), view = drawer.getBoundingClientRect();
  const anchor = row.top < view.bottom && row.bottom > view.top ? row.top : null;
  const previous = state.verdicts[state.openFinding] || '';
  if (previous !== val) {
    markCaseChanged(state.triage);
    invalidateAi('Decisions changed. Ask again for a current opinion.');
  }
  const rebuild = (previous === 'benign') !== (val === 'benign'), proofs = rebuild ? planCompletionProofs(state.storylines, state.plan) : null;
  if (val) state.verdicts[state.openFinding] = val; else delete state.verdicts[state.openFinding];
  if (rebuild) {
    state.storylines = reviewedStorylines(state.findings, state.events, state.analysisInput.cfg, state.verdicts);
    const checked = recheckPlanCompletions(state.storylines, state.plan, proofs);
    state.plan = checked.plan; state.planNotice = checked.cleared;
  }
  const id = state.openFinding; renderAll(); openFinding(id, null, commandPage, proofPage, replayProofOrigin, entityFindingOrigin);
  if (whyOpen) drawer.querySelector('details.rule-why')?.setAttribute('open', '');
  drawer.scrollTop = top;
  // The safeguard text may have changed above the review controls.
  if (anchor !== null) drawer.scrollTop += drawer.querySelector('.verdicts').getBoundingClientRect().top - anchor;
  const target = activeVerdict ? [...drawer.querySelectorAll('[data-verdict]')].find(b => b.dataset.verdict === val) : activeId ? $(activeId) : null;
  if (target && drawer.contains(target) && !target.disabled) target.focus({ preventScroll: true });
}

// ---------- pivots ----------
function pivots(f) {
  const out = findingActivityQuestions(f, state.events);
  if (f.evidence.some(e => e.time)) {
    const after = nextEvidenceEvent(f.evidence, state.events);
    const a = after.status === 'next' ? `Next recorded event ${fmtSpan(after.elapsed)} later on the same clock (L${after.event.n})` :
      after.status === 'mixed' ? 'Evidence uses different clocks; the gap is unknown.' :
      after.status === 'untimed' ? 'Some evidence has no usable timestamp; the gap is unknown.' :
      'No later recorded event on this clock. Activity may continue beyond these logs.';
    out.push({ q: 'What happened next in the logs?', a, n: after.status === 'next' ? 1 : 0, line: after.event?.n });
  }
  return out;
}

// ---------- events ----------
const ALL_EVIDENCE = Symbol('all finding evidence');
// The Simple view also finds the words it shows, such as "failed login". Expert searches only the raw line, as rules do.
const shownText = new WeakMap();
function plainText(e) {
  if (!shownText.has(e)) shownText.set(e, `${e.raw}\n${e.type}\n${describeEvent(e)}`.toLowerCase());
  return shownText.get(e);
}
const QUERY_HINTS = [$('query').placeholder, 'Search, such as failed login'];
const markQueryText = (text, terms, raw = false) => splitMatches(text, terms, raw).map((part, i) => i % 2 ? `<mark>${esc(part)}</mark>` : esc(part)).join('');
function eventSelection() {
  const tr = state.timeRange;
  const scope = state.evidenceFinding;
  const finding = scope === ALL_EVIDENCE ? allFindingEvidence(state.findings) : scope?.kind === 'finding-selection' ? resolveFindingEvidenceSelection(scope, state.findings) : scope?.kind === 'indicator-selection' ? resolveIndicatorEvidenceSelection(scope, state.findings, state.verdicts) : scope?.kind === 'hunt-selection' ? resolveHuntEvidenceSelection(scope, state.events) : scope?.kind === 'near-miss-selection' ? resolveNearMissEvidenceSelection(scope, state.near ?? []) : state.findings.find(f => f.id === scope);
  if (!finding) state.evidenceFinding = null;
  return { tr, finding, ...selectEvents(state.events, state.query, tr, finding, simple ? plainText : undefined) };
}
function syncClearEventFilters() {
  $('clearEventFilters').hidden = !eventFiltersActive($('query').value, state.timeRange, state.evidenceFinding);
}
function renderEvents() {
  const { q, tr, finding, scoped, timeScoped, rows } = eventSelection();
  syncClearEventFilters();
  const allEvidence = state.evidenceFinding === ALL_EVIDENCE;
  const selection = state.evidenceFinding?.kind === 'finding-selection' ? state.evidenceFinding : null;
  const indicator = state.evidenceFinding?.kind === 'indicator-selection' ? state.evidenceFinding : null;
  const hunt = state.evidenceFinding?.kind === 'hunt-selection' ? state.evidenceFinding : null;
  const near = state.evidenceFinding?.kind === 'near-miss-selection' ? state.evidenceFinding : null;
  const origin = state.findings.includes(eventLineReturn?.finding) ? eventLineReturn : null;
  const entityOrigin = eventLineReturn?.entityRef && eventLineReturn.events === state.events ? eventLineReturn : null;
  const entityListOrigin = eventLineReturn?.entityListRef && eventLineReturn.events === state.events ? eventLineReturn : null;
  const source = selection || indicator || hunt || near ? null : eventSourceFinding(state.findings, state.evidenceFinding, tr) || origin?.finding;
  const returnOrigin = source && source === origin?.finding ? origin : null;
  const entity = scopedEventEntity(rows, q.terms, tr, state.evidenceFinding);
  const entityLabel = entity && ({ src: 'source', user: 'account', host: 'host' })[entity.kind];
  $('queryHint').innerHTML = (q.unknownFields.length ? `Unknown field${q.unknownFields.length > 1 ? 's' : ''}: ${esc(q.unknownFields.join(', '))} (matched as text). ` : '')
    + (tr ? `<span class="chip">${CLOCK_NAMES[tr.group] || "Time"}${tr.group === 'untimed' ? '' : ' · ' + chartRangeLabel(tr)} <button class="link" id="clearTime" aria-label="Clear time filter">✕</button></span>` : '')
    + (indicator ? `<span class="chip indicator-evidence" title="${esc(indicator.value)}">Indicator <span class="indicator-value">${esc(indicator.value)}</span> · ${scoped.length.toLocaleString()} lines <button class="link" id="clearFindingEvidence" aria-label="Clear indicator evidence filter">✕</button></span>`
      : near ? `<span class="chip" title="${esc(finding.title)}">${finding.available ? 'Near miss · not a finding' : 'Near miss no longer available'} · ${scoped.length.toLocaleString()} lines <button class="link" id="clearFindingEvidence" aria-label="Clear near-miss evidence filter">✕</button></span>`
      : finding ? `<span class="chip" title="${esc(plainName(finding))}">${hunt ? 'Hunt evidence' + (hunt.clock ? ' · ' + CLOCK_NAMES[hunt.clock] : '') : allEvidence ? 'All finding evidence' : selection ? 'Selected evidence' : 'Finding evidence'} · ${scoped.length.toLocaleString()} lines <button class="link" id="clearFindingEvidence" aria-label="Clear ${hunt ? 'hunt' : 'finding'} evidence filter">✕</button></span>` : '')
    + (source ? `<button type="button" class="secondary small" id="returnToFinding" title="${esc(plainName(source))}" aria-label="Back to finding: ${esc(plainName(source))}">← Back to finding</button>` : '')
    + (entityOrigin ? `<button type="button" class="secondary small" id="returnToEntityTimeline" aria-label="Back to ${entityOrigin.n ? 'timeline' : 'entity'} for ${esc(entityOrigin.key)}">← Back to ${entityOrigin.n ? 'timeline' : 'entity'}</button>` : '')
    + (entityListOrigin ? '<button type="button" class="secondary small" id="returnToEntityList">← Back to entities</button>' : '')
    + (selection ? '<button type="button" class="secondary small" id="returnToFindingSelection">← Back to findings</button>' : '')
    + (indicator ? '<button type="button" class="secondary small" id="returnToIndicator">← Back to indicators</button>' : '')
    + (hunt ? '<button type="button" class="secondary small" id="returnToHunt">← Back to hunt</button>' : '')
    + (near ? '<button type="button" class="secondary small" id="returnToNearMiss">← Back to near misses</button>' : '')
    + (entity ? `<button type="button" class="secondary small" id="openEventEntity" data-entity="${entity.kind}:${esc(entity.key)}" aria-label="Open ${entityLabel}: ${esc(entity.key)}">Open ${entityLabel}</button>` : '');
  if (source) $('returnToFinding').onclick = () => {
    if (!returnOrigin) { openFinding(source.id); return; }
    if (eventLineReturn !== returnOrigin || !state.findings.includes(returnOrigin.finding)) return;
    openFinding(source.id, null, returnOrigin.commandPage, returnOrigin.proofPage, null, returnOrigin.entityFindingOrigin);
    const button = returnOrigin.controlId ? $(returnOrigin.controlId) : $(returnOrigin.section)?.querySelector(`[data-line="${returnOrigin.n}"]`);
    button?.focus({ preventScroll: true }); button?.scrollIntoView({ block: 'nearest' });
  };
  if (entityOrigin) $('returnToEntityTimeline').onclick = () => {
    if (eventLineReturn !== entityOrigin || state.events !== entityOrigin.events) return;
    openEntity(entityOrigin.entityRef, entityOrigin);
    const button = entityOrigin.n
      ? $('entityTimeline')?.querySelector(`[data-line="${entityOrigin.n}"]`)
      : [...$('drawerBody').querySelectorAll('[data-entity-type-filter], [data-filter]')].find(b =>
          (b.dataset.entityTypeFilter ?? b.dataset.filter) === entityOrigin.pivot);
    button?.focus({ preventScroll: true }); button?.scrollIntoView({ block: 'nearest' });
  };
  if (entityListOrigin) $('returnToEntityList').onclick = () => {
    if (eventLineReturn !== entityListOrigin || state.events !== entityListOrigin.events) return;
    const { search, riskOnly, pages, sorts, entityListRef } = entityListOrigin;
    Object.assign(state, { entitySearch: search, entityRiskOnly: riskOnly, entityPages: { ...pages }, entitySorts: { ...sorts } });
    selectTab('entities'); renderEntities();
    const button = [...$('entityResults').querySelectorAll('[data-entity-events]')].find(b => b.dataset.entityEvents === entityListRef);
    (button || $('entitySearch') || $('tab-entities')).focus({ preventScroll: true });
    button?.scrollIntoView({ block: 'nearest' });
  };
  if (selection) $('returnToFindingSelection').onclick = () => {
    state.findingFilter = selection.filter; state.findingSearch = selection.search;
    selectTab('findings'); renderFindings();
    const button = $('viewMatchingEvidence');
    (button && !button.hidden ? button : $('findingSearch') || $('tab-findings')).focus({ preventScroll: true });
  };
  if (indicator) $('returnToIndicator').onclick = () => {
    selectTab('entities');
    const values = indicators()[indicator.group];
    const matches = filterIndicators(values, state.indicatorQueries[indicator.group]);
    const index = matches.indexOf(indicator.value);
    if (index >= 0) state.indicatorPages[indicator.group] = Math.floor(index / pageIndicators(matches).rows.length);
    renderEntities();
    const group = $('iocGroups').querySelector(`[data-ioc-group="${indicator.group}"]`);
    (group?.querySelector(`[data-ioc-item="${values.indexOf(indicator.value)}"]`)
      || group?.querySelector('input') || $('tab-entities')).focus();
  };
  if (hunt) $('returnToHunt').onclick = () => {
    selectTab('hunt');
    const detail = [...$('view-hunt').querySelectorAll('[data-hunt-id]')].find(d => d.dataset.huntId === hunt.hunt);
    if (detail && !detail.hidden) detail.open = true;
    const button = [...detail?.querySelectorAll('[data-hunt-key]') || []].find(b => b.dataset.huntKey === JSON.stringify(hunt.key));
    (!detail?.hidden && (button || detail?.querySelector('summary')) || $('tab-hunt')).focus();
  };
  if (near) $('returnToNearMiss').onclick = () => {
    // Near misses live in Expert. The evidence remains usable in Simple.
    if (simple) setView('expert');
    selectTab('findings');
    const list = $('view-findings').querySelector('details.near');
    if (list) list.open = true;
    const index = (state.near ?? []).indexOf(near.candidate);
    const detail = index >= 0 ? list?.querySelector(`[data-near-evidence="${index}"]`) : null;
    if (detail) detail.open = true;
    (detail?.querySelector('[data-view-near]') || detail?.querySelector('summary') || list?.querySelector('summary') || $('tab-findings')).focus();
  };
  if (finding) $('clearFindingEvidence').onclick = () => { state.evidenceFinding = null; state.eventPage = 0; renderEvents(); resetTableScroll(); $('tab-events').focus({ preventScroll: true }); };
  if (tr) $('clearTime').onclick = () => { state.timeRange = null; state.eventPage = 0; renderEvents(); resetTableScroll(); $('query').focus(); };
  const flagged = eventFindingMarkers(state.findings, state.verdicts);
  const page = pageEvents(orderEventRows(rows, state.lastFirst), state.eventPage);
  $('lastFirst').setAttribute('aria-pressed', String(state.lastFirst));
  state.eventPage = page.index;
  $('eventPager').hidden = page.count < 2;
  $('eventPrev').disabled = page.index === 0;
  $('eventNext').disabled = page.index + 1 >= page.count;
  $('eventPageStatus').textContent = rows.length ? `Showing ${(page.start + 1).toLocaleString()}–${page.end.toLocaleString()} of ${rows.length.toLocaleString()} matches · Page ${page.index + 1} of ${page.count}` : 'No matches';
  // Evidence is a scope, not a finding verdict or a text query.
  const evidenceCount = allEvidence ? timeScoped.length : timeScoped.filter(e => flagged.has(e.n)).length;
  const evidenceToggle = (!finding || allEvidence) && (evidenceCount || allEvidence)
    ? `<button class="chip quick" id="allEvidenceToggle" aria-pressed="${allEvidence}">Evidence only <b>${evidenceCount.toLocaleString()}</b></button>` : '';
  $('quickFilters').innerHTML = evidenceToggle + [[selection || indicator || hunt || near ? 'Selected lines' : finding ? 'All evidence' : tr ? 'All in range' : 'Everything', ''], ...QUICK_FILTERS].map(([label, fq]) => [label, fq, fq ? timeScoped.filter(compile(fq)).length : timeScoped.length]).filter(x => x[2]).map(([label, fq, c]) => `<button class="chip quick" data-filter-q="${esc(fq)}" aria-pressed="${state.query === fq}">${label} <b>${c.toLocaleString()}</b></button>`).join('');
  const toggle = $('allEvidenceToggle');
  if (toggle) toggle.onclick = () => {
    clearTimeout(qTimer); state.query = $('query').value; state.eventPage = 0;
    state.evidenceFinding = allEvidence ? null : ALL_EVIDENCE;
    renderEvents(); resetTableScroll();
    ($('allEvidenceToggle') || $('query')).focus({ preventScroll: true });
  };
  $('queryCount').textContent = `${rows.length.toLocaleString()} of ${scoped.length.toLocaleString()}`;
  const webResult = e => {
    const f = e.fields;
    if (e.parser !== 'w3c' || e.type !== 'Web request') return f.status ? ` → ${f.status}` : '';
    const label = f.status === 0 ? '000' : f.status;
    return ` → ${label}${f.substatus !== undefined ? '.' + f.substatus : ''}${f.edgeResult ? ' · ' + f.edgeResult : ''}`;
  };
  const detail = e => (e.parser === 'dns' || e.parser === 'ids') && e.fields?.name ? [e.fields.kind, e.fields.name].filter(Boolean).join(' ') : e.fields?.alert ? e.fields.alert : e.fields?.page ? e.fields.page : e.fields?.path ? `${e.fields.method || ''} ${e.fields.path}${webResult(e)}`.trim() : e.fields?.value ? e.fields.value : e.fields?.command ? e.fields.command : e.fields?.dport ? `port ${e.fields.dport}/${e.fields.proto || ''}` : e.fields?.group ? `group ${e.fields.group}` : e.fields?.eventId ? `event ${e.fields.eventId}` : '';
  $('query').placeholder = QUERY_HINTS[Number(simple)];
  const marked = text => simple ? markQueryText(text, q.terms) : esc(text);
  const showHost = eventTableHostColumn(rows, simple);
  $('hostHead').hidden = !showHost;
  const typePivots = new Map();
  const eventType = type => {
    if (simple) return `<span class="ev-type">${marked(type)}</span>`;
    if (!typePivots.has(type)) typePivots.set(type, eventTypePivot(state.query, type));
    return typePivots.get(type) === null ? `<span class="ev-type">${esc(type)}</span>`
      : `<button type="button" class="link ev-type event-type-pivot" data-event-type="${esc(type)}" aria-label="Narrow to ${esc(type)}" title="Narrow current matches to this type">${esc(type)}</button>`;
  };
  $('eventRows').innerHTML = !rows.length ? '<tr role="row"><td role="cell" colspan="6" class="no-lines">No matching lines.</td></tr>' : page.rows.map(e => {
    const marker = flagged.get(e.n), f = marker?.finding;
    const reviewed = marker?.harmless ? (simple ? 'Harmless finding' : 'Benign finding') : '';
    const label = f && `Open ${reviewed ? reviewed.toLowerCase() : 'finding'}: ${plainName(f)}`;
    return `<tr role="row" id="row-${e.n}" class="${reviewed ? 'reviewed-evidence' : f ? 'flag sev-row-' + f.severity : ''}">
    <td role="cell"><button class="link" data-inspect="${e.n}" data-match-inspect title="How Signal read this line">${e.n}</button></td><td role="cell" class="mono">${fmtTime(e)}</td><td role="cell">${f ? `<button type="button" class="link event-finding-marker" data-finding="${esc(f.id)}" aria-label="${esc(label)}" title="${esc(label)}">${reviewed || '●'}</button> ` : ''}${eventType(e.type)}</td>
    <td role="cell">${e.src ? `<button class="link" data-entity="src:${esc(e.src)}">${marked(e.src)}</button>` : ''}</td><td role="cell">${e.user ? `<button class="link" data-entity="user:${esc(e.user)}">${marked(e.user)}</button>` : ''}</td>${showHost ? `<td role="cell" class="event-host">${e.host ? `<span class="event-host-label" aria-hidden="true">Host </span><button type="button" class="link" data-entity="host:${esc(e.host)}" aria-label="Open host: ${esc(e.host)}">${esc(e.host)}</button>` : ''}</td>` : ''}<td role="cell" class="${simple ? 'says' : 'mono detail'}">${marked(simple ? describeEvent(e) : detail(e))}</td></tr>`; }).join('');
}
function resetTableScroll() { $('eventRows').closest('.table-wrap').scrollTop = 0; }
function moveEventPage(delta) {
  const focused = document.activeElement;
  state.eventPage += delta; renderEvents(); resetTableScroll();
  if (focused?.disabled) (delta > 0 ? $('eventPrev') : $('eventNext')).focus({ preventScroll: true });
}
$('lastFirst').onclick = () => {
  clearTimeout(qTimer); state.query = $('query').value;
  state.lastFirst = !state.lastFirst; state.eventPage = 0;
  renderEvents(); resetTableScroll();
};
$('eventPrev').onclick = () => moveEventPage(-1);
$('eventNext').onclick = () => moveEventPage(1);
function clearLineJumpStatus() {
  $('lineJumpStatus').textContent = ''; $('lineJumpInput').removeAttribute('aria-invalid');
}
$('lineJump').onsubmit = e => {
  e.preventDefault();
  const input = $('lineJumpInput');
  const n = resolveLogLine(state.lines, input.value);
  if (n === null) {
    $('lineJumpStatus').textContent = 'Line not in this log';
    input.setAttribute('aria-invalid', 'true'); input.focus(); return;
  }
  clearLineJumpStatus(); input.value = ''; jumpToLine(n);
};
$('lineJumpInput').oninput = clearLineJumpStatus;
let qTimer; $('query').addEventListener('input', e => {
  clearTimeout(qTimer); syncClearEventFilters();
  // Do not offer the previous entity while a newer query is being typed.
  if ($('openEventEntity')) $('openEventEntity').hidden = true;
  $('eventRows').querySelectorAll('[data-event-type]').forEach(button => { button.disabled = true; });
  qTimer = setTimeout(() => { state.query = e.target.value; state.eventPage = 0; renderEvents(); resetTableScroll(); }, 120);
});
$('clearEventFilters').onclick = () => {
  eventLineReturn = null; clearTimeout(qTimer); Object.assign(state, emptyEventFilters()); $('query').value = '';
  renderEvents(); resetTableScroll(); $('query').focus({ preventScroll: true });
};
function filterEvents(q, keepEvidence = false, origin = null) { clearTimeout(qTimer); if (!keepEvidence) { state.evidenceFinding = null; eventLineReturn = origin; } state.query = q; state.eventPage = 0; $('query').value = q; selectTab('events'); renderEvents(); resetTableScroll(); }
function entityFindingReturn(id, controlId) {
  const finding = entityFindingOrigin?.events === state.events && entityFindingOrigin.findingId === id
    ? state.findings.find(f => f.id === id) : null;
  return finding ? { finding, entityFindingOrigin, controlId, commandPage: Number($('commandExplanations')?.dataset.page || 0),
    proofPage: Number($('findingEvidencePage')?.dataset.page || 0) } : null;
}
function showFindingEvents(id) { showEvidenceScope(id, entityFindingReturn(id, 'showFindingEvidence')); }
function showEvidenceScope(scope, origin = null) {
  eventLineReturn = origin; closeDrawer(); clearTimeout(qTimer); state.evidenceFinding = scope;
  state.query = ''; state.timeRange = null; state.eventPage = 0; $('query').value = '';
  selectTab('events'); renderEvents(); resetTableScroll(); $('tab-events').focus({ preventScroll: true });
}
function showFindingContext(id, range) {
  eventLineReturn = entityFindingReturn(id, 'showFindingContext'); closeDrawer(); clearTimeout(qTimer); state.evidenceFinding = null;
  state.query = ''; state.timeRange = { ...range, findingId: id }; state.eventPage = 0; $('query').value = '';
  selectTab('events'); renderEvents(); resetTableScroll(); $('tab-events').focus({ preventScroll: true });
}
function jumpToLine(n, preserveSelection = false, origin = null) {
  eventLineReturn = null;
  // Evidence is a physical log line, not its filtered-table index. Bring it
  // into view even if it was past the first page or outside a time slice.
  const page = pageForLine(orderEventRows(preserveSelection ? eventSelection().rows : state.events, state.lastFirst), n);
  if (page === null) { if (state.lines.some(l => l.n === n)) inspectLine(n); return; }
  clearTimeout(qTimer);
  if (!preserveSelection) { Object.assign(state, emptyEventFilters()); $('query').value = ''; }
  state.eventPage = page; eventLineReturn = origin;
  selectTab('events'); renderEvents(); resetTableScroll();
  requestAnimationFrame(() => {
    const r = $('row-' + n); if (!r) return;
    r.scrollIntoView({ block: 'center' });
    r.querySelector('[data-inspect]')?.focus({ preventScroll: true });
    r.classList.add('pulse'); setTimeout(() => r.classList.remove('pulse'), 1600);
  });
}

// ---------- entities ----------
function renderEntities() {
  const recordedEvents = state.events;
  const all = entityStats(state.events, state.findings, state.verdicts); const maxRisk = Math.max(1, maxOf(all.map(x => x.risk)));
  const mixedRisk = all.some(x => x.risk > 0) && all.some(x => x.risk === 0);
  const table = (kind, matches) => {
    const sort = state.entitySorts[kind] || 'risk';
    const page = pageEntities(matches, kind, state.entityPages[kind], sort);
    state.entityPages[kind] = page.index;
    const label = { src: 'sources', user: 'accounts', host: 'hosts' }[kind];
    const head = (key, name) => {
      const active = sort === key;
      const dir = key === 'name' ? 'ascending' : 'descending';
      return `<th${active ? ' aria-sort="' + dir + '"' : ''}>${page.total > 1 ? `<button type="button" class="link entity-sort" data-entity-sort="${key}" data-sort-kind="${kind}" aria-label="Sort ${label} by ${key}" title="${key === 'name' ? 'A–Z' : 'Highest first'}">${name}${active ? ` <span aria-hidden="true">${dir === 'ascending' ? '↑' : '↓'}</span>` : ''}</button>` : name}</th>`;
    };
    const pager = page.count > 1 ? `<div class="row event-pager" role="group" aria-label="Browse ${label}">
      <button type="button" class="secondary small" data-entity-page="${kind}" data-step="-1" aria-label="Previous ${label} page" ${page.index === 0 ? 'disabled' : ''}>← Previous</button>
      <span class="muted small" role="status">${(page.start + 1).toLocaleString()}–${page.end.toLocaleString()} of ${page.total.toLocaleString()}</span>
      <button type="button" class="secondary small" data-entity-page="${kind}" data-step="1" aria-label="Next ${label} page" ${page.index + 1 === page.count ? 'disabled' : ''}>Next →</button>
    </div>` : '';
    return page.rows.length ? pager + `<table class="ents"><thead><tr>${head('name', { src: 'Source', user: 'Account', host: 'Host' }[kind])}${head('risk', 'Risk')}${head('events', 'Events')}${head('findings', 'Findings')}${kind === 'src' ? '<th>Range</th>' : ''}</tr></thead><tbody>${page.rows.map(x => `
    <tr><td><button class="link" data-entity="${kind}:${esc(x.key)}">${esc(x.key)}</button></td><td><span class="riskbar"><i style="width:${(x.risk / maxRisk * 100).toFixed(0)}%"></i></span> ${x.risk}</td><td><button type="button" class="link entity-event-count" data-entity-events="${kind}:${esc(x.key)}" aria-label="Show ${x.events.length.toLocaleString()} events for ${esc(x.key)}" title="Show these events">${x.events.length.toLocaleString()}</button></td><td>${x.findings.size ? `<button type="button" class="link entity-finding-count" data-entity-findings="${kind}:${esc(x.key)}" aria-label="Show ${x.findings.size.toLocaleString()} finding${x.findings.size === 1 ? '' : 's'} for ${esc(x.key)}" title="Show these findings">${x.findings.size.toLocaleString()}</button>` : '0'}</td>${kind === 'src' ? `<td class="muted">${ipContext(x.key)}</td>` : ''}</tr>`).join('')}</tbody></table>` : '<p class="muted">None found.</p>';
  };
  const ioc = indicators(); const labels = { addresses: 'External addresses', urls: 'URLs', files: 'Files', accounts: 'Accounts of interest', agents: 'User agents' };
  const indicatorRows = (key, values) => {
    const matches = filterIndicators(values, state.indicatorQueries[key]);
    const page = pageIndicators(matches, state.indicatorPages[key]);
    state.indicatorPages[key] = page.index;
    const status = matches.length ? `${page.start + 1}–${page.end} of ${matches.length.toLocaleString()}` : 'No matches';
    const browse = page.count > 1;
    return `${browse || matches.length !== values.length ? `<div class="row event-pager ioc-pager" role="group" aria-label="Browse ${labels[key]}">
        ${browse ? `<button type="button" class="secondary small" data-ioc-step="-1" aria-label="Previous ${labels[key]} page" ${page.index === 0 ? 'disabled' : ''}>←</button>` : ''}
        <span class="muted small" role="status">${status}</span>
        ${browse ? `<button type="button" class="secondary small" data-ioc-step="1" aria-label="Next ${labels[key]} page" ${page.index + 1 === page.count ? 'disabled' : ''}>→</button>` : ''}
      </div>` : ''}
      <ul>${page.rows.map(x => `<li class="mono"><button type="button" class="link ioc-evidence" data-ioc-item="${values.indexOf(x)}" title="Show indicator evidence" aria-label="Show evidence for ${esc(x)}">${esc(x)}</button></li>`).join('')}</ul>`;
  };
  const indicatorGroup = (key, values) => {
    const query = state.indicatorQueries[key] || '';
    return `<h3>${labels[key]} <span class="pill">${values.length.toLocaleString()}</span></h3>
      ${pageIndicators(values).count > 1 || query ? `<div class="query-row ioc-search"><label class="sr-only" for="ioc-${key}">Find ${labels[key].toLowerCase()}</label><input type="search" id="ioc-${key}" placeholder="Find ${labels[key].toLowerCase()}" value="${esc(query)}" autocomplete="off" spellcheck="false"></div>` : ''}
      <div class="ioc-results">${indicatorRows(key, values)}</div>`;
  };
  const iocHtml = Object.entries(ioc).filter(([, v]) => v.length).map(([k, v]) => `<div class="ioc" data-ioc-group="${k}">${indicatorGroup(k, v)}</div>`).join('');
  $('view-entities').innerHTML = `<h2 class="section">Indicators <span class="muted small" style="text-transform:none;letter-spacing:0">from findings not marked benign</span> ${iocHtml ? '<button class="ghost small" id="copyIoc">Copy all</button>' : ''}</h2>
    <div class="panel ioc-grid" id="iocGroups">${iocHtml || '<p class="muted">No indicators: every finding is benign or there are no findings.</p>'}</div>
    <h2 class="section">Relationship map <span class="muted small" style="text-transform:none;letter-spacing:0">select a node or link</span></h2>
    <div class="panel">${relationMap(all)}</div>
    ${all.length ? `<div class="query-row finding-search"><label class="sr-only" for="entitySearch">Search sources, accounts and hosts</label><input type="search" id="entitySearch" placeholder="Find a source, account or host" value="${esc(state.entitySearch)}"><span id="entitySearchCount" class="muted small" role="status"></span>${mixedRisk || state.entityRiskOnly ? '<button class="chip quick" id="entityRiskOnly" type="button" aria-pressed="false" title="Only entities with a positive finding risk score">Risk only</button>' : ''}<button class="secondary small" id="clearEntityFilters" type="button" hidden>Clear filters</button></div>` : ''}
    <div id="entityResults"></div>`;
  $('iocGroups').onclick = e => {
    const item = e.target.closest('[data-ioc-item]');
    if (item) {
      const group = item.closest('[data-ioc-group]').dataset.iocGroup;
      const value = ioc[group][Number(item.dataset.iocItem)];
      const scope = indicatorEvidenceSelection(state.findings, state.verdicts, group, value);
      if (scope) showEvidenceScope(scope);
      return;
    }
    const button = e.target.closest('[data-ioc-step]');
    if (!button) return;
    const group = button.closest('[data-ioc-group]'), key = group.dataset.iocGroup, step = Number(button.dataset.iocStep);
    state.indicatorPages[key] += step;
    group.querySelector('.ioc-results').innerHTML = indicatorRows(key, ioc[key]);
    (group.querySelector(`[data-ioc-step="${step}"]:not(:disabled)`) || group.querySelector('[data-ioc-step]:not(:disabled)'))?.focus({ preventScroll: true });
  };
  $('iocGroups').oninput = e => {
    const search = e.target.closest('.ioc-search input');
    if (!search) return;
    const group = search.closest('[data-ioc-group]'), key = group.dataset.iocGroup;
    state.indicatorQueries[key] = search.value;
    state.indicatorPages[key] = 0;
    group.querySelector('.ioc-results').innerHTML = indicatorRows(key, ioc[key]);
  };
  const renderResults = () => {
    const matches = filterEntities(all, state.entitySearch, state.entityRiskOnly);
    const toggle = $('entityRiskOnly');
    if (toggle) {
      toggle.setAttribute('aria-pressed', String(state.entityRiskOnly));
      toggle.hidden = !mixedRisk && !state.entityRiskOnly;
    }
    const count = $('entitySearchCount');
    if (count) count.textContent = `${matches.length.toLocaleString()} of ${all.length.toLocaleString()}`;
    const clear = $('clearEntityFilters');
    if (clear) clear.hidden = !entityFiltersActive(state.entitySearch, state.entityRiskOnly);
    if (!matches.length) {
      $('entityResults').innerHTML = `<div class="panel"><p class="muted">${all.length ? 'No matching sources, accounts or hosts.' : 'No sources, accounts or hosts were recorded.'}</p></div>`;
      return;
    }
    $('entityResults').innerHTML = `<div class="grid-2"><section><h2 class="section">Sources</h2><div class="panel">${table('src', matches)}</div></section><section><h2 class="section">Accounts</h2><div class="panel">${table('user', matches)}</div></section></div>
      <section><h2 class="section">Hosts</h2><div class="panel">${table('host', matches)}</div></section>`;
  };
  const search = $('entitySearch');
  if (search) search.oninput = () => { state.entitySearch = search.value; state.entityPages = {}; renderResults(); };
  const risk = $('entityRiskOnly');
  if (risk) risk.onclick = () => {
    state.entityRiskOnly = !state.entityRiskOnly; state.entityPages = {}; renderResults();
    if (risk.hidden) search?.focus();
  };
  const clear = $('clearEntityFilters');
  if (clear) clear.onclick = () => {
    Object.assign(state, emptyEntityFilters()); search.value = '';
    renderResults(); search.focus();
  };
  $('entityResults').onclick = e => {
    const findingButton = e.target.closest('[data-entity-findings]');
    if (findingButton) {
      if (recordedEvents !== state.events) { renderEntities(); return; }
      const ref = findingButton.dataset.entityFindings;
      if (!all.some(x => x.kind + ':' + x.key === ref && x.findings.size)) return;
      openEntity(ref, null, null, true);
      return;
    }
    const eventButton = e.target.closest('[data-entity-events]');
    if (eventButton) {
      if (recordedEvents !== state.events) { renderEntities(); return; }
      const entityListRef = eventButton.dataset.entityEvents;
      const [kind, ...parts] = entityListRef.split(':');
      const key = parts.join(':');
      if (!all.some(x => x.kind === kind && x.key === key)) return;
      const origin = { entityListRef, events: recordedEvents, search: state.entitySearch, riskOnly: state.entityRiskOnly,
        pages: { ...state.entityPages }, sorts: { ...state.entitySorts } };
      state.timeRange = null;
      filterEvents(recordedValueQuery(kind, key), false, origin);
      $('tab-events').focus({ preventScroll: true });
      return;
    }
    const sortButton = e.target.closest('[data-entity-sort]');
    if (sortButton) {
      const kind = sortButton.dataset.sortKind, sort = sortButton.dataset.entitySort;
      state.entitySorts[kind] = sort; state.entityPages[kind] = 0;
      renderResults();
      $('entityResults').querySelector(`[data-sort-kind="${kind}"][data-entity-sort="${sort}"]`)?.focus({ preventScroll: true });
      return;
    }
    const button = e.target.closest('[data-entity-page]');
    if (!button) return;
    const kind = button.dataset.entityPage, step = Number(button.dataset.step);
    state.entityPages[kind] += step;
    renderResults();
    const target = $('entityResults').querySelector(`[data-entity-page="${kind}"][data-step="${step}"]:not(:disabled)`)
      || $('entityResults').querySelector(`[data-entity-page="${kind}"]:not(:disabled)`);
    target?.focus();
  };
  renderResults();
}
function openEntity(ref, restored = null, from = null, focusFindings = false) {
  lineReturn = entityFindingOrigin = null;
  const [kind, ...rest] = ref.split(':'); const key = rest.join(':');
  const x = entityStats(state.events, state.findings, state.verdicts).find(e => e.kind === kind && e.key === key); if (!x) return;
  state.openFinding = null;
  const evs = x.events;
  const resume = restored?.events === state.events && restored.entityRef === ref ? restored : null;
  const parent = resume?.parent ?? (from?.events === state.events ? from : null);
  let reverse = Boolean(resume?.reverse), pages = { ...resume?.pages };
  const relatedView = { ...resume?.relatedView };
  const entityFindings = [...x.findings];
  let findingSearch = entityFindings.length > 12 ? (resume?.findingSearch ?? '') : '', findingPage = resume?.findingPage ?? 0;
  const timeline = entityTimeline(evs, 200, reverse, pages);
  const displayTime = e => e?.time ? new Date(e.time.time).toISOString().replace('T', ' ').slice(e.time.label?.includes('no year') ? 5 : 0, 19) : '—';
  const types = Object.entries(evs.reduce((m, e) => (m[e.type] = (m[e.type] || 0) + 1, m), Object.create(null))).sort((a, b) => b[1] - a[1]);
  const related = entityRelatedGroups(evs, kind, key);
  const labels = { src: 'Sources', user: 'Accounts', host: 'Hosts' };
  const findingsFirst = Boolean(resume?.findingsFirst || focusFindings);
  const findingsSection = state.solo ? '' : `<h3 id="entityFindingHeading" tabindex="-1">Findings</h3>${entityFindings.length > 12 ? `<div class="query-row"><label class="sr-only" for="entityFindingSearch">Search this entity's findings</label><input type="search" id="entityFindingSearch" placeholder="Search findings" autocomplete="off" spellcheck="false"><span class="muted small" id="entityFindingCount" role="status"></span></div><div class="row event-pager" id="entityFindingPager" role="group" aria-label="Browse entity findings"><button type="button" class="secondary small" data-entity-finding-step="-1" aria-label="Previous entity findings page">← Previous</button><button type="button" class="secondary small" data-entity-finding-step="1" aria-label="Next entity findings page">Next →</button></div>` : ''}<div class="list" id="entityFindingList"></div>`;
  $('drawerBody').innerHTML = `
    <p class="eyebrow">${kind === 'src' ? `Source · ${ipContext(key)} address` : kind === 'host' ? 'Host' : 'Account'}</p><h2 class="mono">${esc(key)}</h2>
    ${parent ? `<div class="row"><button type="button" class="secondary small" id="backToRelatedEntity" aria-label="Back to ${esc(parent.key)}">← Back to entity</button></div>` : ''}
    <p>${evs.length} events${state.solo ? '' : ` · risk ${x.risk}`}</p>
    <div class="chips">${types.map(([t, n]) => `<button type="button" class="chip link" data-entity-type-filter="${esc(entityTypeQuery(kind, key, t))}" title="Show these events in the event table" aria-label="Show ${esc(t)} events for ${esc(key)}">${esc(t)} <b>${n}</b></button>`).join('')}</div>
    ${findingsFirst ? findingsSection : ''}
    ${related.map(g => `<section data-related-group="${g.kind}"><h3>${labels[g.kind]}</h3>
      ${pageRelatedEntities(g.values).count > 1 ? `<div class="query-row related-search"><label class="sr-only" for="related-${g.kind}">Find related ${labels[g.kind].toLowerCase()}</label><input type="search" id="related-${g.kind}" placeholder="Find related ${labels[g.kind].toLowerCase()}" autocomplete="off" spellcheck="false"></div>
        <div class="row event-pager related-pager" role="group" aria-label="Browse related ${labels[g.kind].toLowerCase()}">
          <button type="button" class="secondary small" data-related-step="-1" aria-label="Previous related ${labels[g.kind].toLowerCase()} page">← Previous</button>
          <span class="muted small" role="status"></span>
          <button type="button" class="secondary small" data-related-step="1" aria-label="Next related ${labels[g.kind].toLowerCase()} page">Next →</button>
        </div>` : ''}
      <div class="chips related-results"></div></section>`).join('')}
    ${findingsFirst ? '' : findingsSection}
    <h3>Timeline</h3><div class="row"><button class="secondary" data-filter="${kind}:${esc(key)}">Show in event table</button>
    ${timeline.some(g => g.count > 1) ? '<button class="secondary order-toggle" id="entityReverse" type="button" aria-pressed="' + reverse + '" title="Reverse each clock separately; untimed events follow line order">Last first</button>' : ''}</div>
    <div id="entityTimeline"></div>`;
  // Each related group has its own page and name search; only large groups
  // need controls. The name and count still open the exact entity or pair.
  const recordedEvents = state.events;
  const stillCurrent = () => {
    if (state.events === recordedEvents) return true;
    if (state.events.some(e => e[kind] === key)) openEntity(ref); else closeDrawer();
    return false;
  };
  const entityView = () => ({ entityRef: ref, key, events: recordedEvents, reverse, pages: { ...pages }, relatedView: { ...relatedView }, findingSearch, findingPage, findingsFirst, parent });
  const findingList = $('entityFindingList');
  if (findingList) {
    const search = $('entityFindingSearch'), pager = $('entityFindingPager');
    const prev = pager?.querySelector('[data-entity-finding-step="-1"]'), next = pager?.querySelector('[data-entity-finding-step="1"]');
    if (search) search.value = findingSearch;
    const drawFindings = () => {
      const page = entityFindingPage(entityFindings, state.verdicts, findingSearch, findingPage);
      findingPage = page.index;
      if (search) {
        $('entityFindingCount').textContent = page.matched ? `${page.start + 1 === page.end ? page.end : (page.start + 1) + "–" + page.end} of ${page.matched}${page.matched !== page.total ? ' · ' + page.total + ' total' : ''}` : `0 of ${page.total}`;
        pager.hidden = page.count === 1;
        prev.disabled = page.index === 0; next.disabled = page.index + 1 >= page.count;
      }
      findingList.innerHTML = page.rows.map(f => findingRow(f)).join('') || `<p class="muted">${entityFindings.length ? 'No matching findings.' : 'No findings involve this entity.'}</p>`;
    };
    if (search) {
      search.oninput = () => {
        if (!stillCurrent()) return;
        findingSearch = search.value; findingPage = 0; drawFindings();
      };
      pager.onclick = e => {
        const button = e.target.closest('[data-entity-finding-step]');
        if (!button || button.disabled || !stillCurrent()) return;
        findingPage += Number(button.dataset.entityFindingStep); drawFindings();
        if (button.disabled) (button === prev ? next : prev).focus({ preventScroll: true });
      };
    }
    findingList.onclick = e => {
      const button = e.target.closest('[data-finding]');
      if (!button) return;
      e.stopPropagation();
      if (!stillCurrent()) return;
      openFinding(button.dataset.finding, null, 0, 0, null, { ...entityView(), findingId: button.dataset.finding });
    };
    drawFindings();
  }
  const back = $('backToRelatedEntity');
  if (back) back.onclick = () => {
    if (!stillCurrent() || parent.events !== state.events) return;
    openEntity(parent.entityRef, parent);
    const target = [...$('drawerBody').querySelectorAll('[data-related-group] [data-entity]')]
      .find(button => button.dataset.entity === parent.returnRef);
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: 'nearest' });
  };
  const pivotEvents = (event, button) => {
    event.stopPropagation();
    if (!stillCurrent()) return;
    const pivot = button.dataset.entityTypeFilter ?? button.dataset.filter;
    const origin = { ...entityView(), pivot };
    closeDrawer(); state.timeRange = null;
    filterEvents(button.dataset.entityTypeFilter ?? recordedValueQuery(kind, key), false, origin);
    $('tab-events').focus({ preventScroll: true });
  };
  for (const g of related) {
    const group = $('drawerBody').querySelector(`[data-related-group="${g.kind}"]`);
    const search = group.querySelector('input'), results = group.querySelector('.related-results');
    const label = labels[g.kind].toLowerCase();
    const prev = group.querySelector('[data-related-step="-1"]'), next = group.querySelector('[data-related-step="1"]');
    const status = group.querySelector('[role="status"]');
    let pageIndex = relatedView[g.kind]?.page ?? 0;
    if (search) search.value = relatedView[g.kind]?.query ?? '';
    const renderRelated = () => {
      const page = pageRelatedEntities(g.values, search?.value, pageIndex);
      pageIndex = page.index;
      relatedView[g.kind] = { page: pageIndex, query: search?.value ?? '' };
      if (search) {
        prev.hidden = next.hidden = page.count === 1;
        prev.disabled = page.index === 0; next.disabled = page.index + 1 === page.count;
        status.textContent = (!page.total ? `No matching ${label}` : `${(page.start + 1).toLocaleString()}–${page.end.toLocaleString()} of ${page.total.toLocaleString()}`)
          + (page.total !== g.values.length ? ` · ${g.values.length.toLocaleString()} total` : '');
      }
      results.innerHTML = page.rows.map(r => `<span class="chip related-chip"><button type="button" class="link" data-entity="${g.kind}:${esc(r.key)}" aria-label="Open ${esc(r.key)}">${esc(r.key)}</button><button type="button" class="link related-count" data-entity-type-filter="${esc(relatedEntityQuery(kind, key, g.kind, r.key))}" aria-label="Show ${r.count.toLocaleString()} shared event${r.count === 1 ? '' : 's'} with ${esc(r.key)}" title="Show shared events">${r.count.toLocaleString()}</button></span>`).join('');
    };
    if (search) search.oninput = () => {
      if (!stillCurrent()) return;
      pageIndex = 0; renderRelated();
    };
    group.onclick = e => {
      // A desktop watch can replace the analysis while the drawer is open.
      // Refresh instead of applying a relationship/count from the old import.
      if (!stillCurrent()) { e.stopPropagation(); return; }
      const pivot = e.target.closest('[data-entity-type-filter]');
      if (pivot) { pivotEvents(e, pivot); return; }
      const entity = e.target.closest('[data-entity]');
      if (entity) {
        e.stopPropagation();
        openEntity(entity.dataset.entity, null, { ...entityView(), returnRef: entity.dataset.entity });
        return;
      }
      const button = e.target.closest('[data-related-step]');
      if (!button || button.disabled) return;
      const step = Number(button.dataset.relatedStep);
      pageIndex += step; renderRelated();
      if (button.disabled) (step > 0 ? prev : next).focus({ preventScroll: true });
    };
    renderRelated();
  }
  const renderTimeline = groups => {
    $('entityTimeline').innerHTML = groups.map(g => `<section class="entity-clock" data-clock-id="${g.id}"><h3>${g.label} <span class="muted small"><button type="button" class="link clock-count" data-entity-type-filter="${esc(entityClockQuery(kind, key, g.id))}" aria-label="Show all ${g.count.toLocaleString()} ${g.label} events for ${esc(key)}" title="Show all events in this clock">${g.count.toLocaleString()} events</button></span></h3>
      ${g.first && g.pageCount > 1 ? `<p class="muted small">${reverse ? 'First: ' + displayTime(g.first) : 'Last: ' + displayTime(g.last)}</p>` : ''}
      ${g.pageCount > 1 ? `<div class="row event-pager" role="group" aria-label="Browse ${g.label} timeline">
        <button type="button" class="secondary small" data-clock-step="-1" aria-label="Previous timeline page" ${g.pageIndex === 0 ? 'disabled' : ''}>← Previous</button>
        <span class="muted small" role="status">${(g.start + 1).toLocaleString()}–${g.end.toLocaleString()} of ${g.count.toLocaleString()}</span>
        <button type="button" class="secondary small" data-clock-step="1" aria-label="Next timeline page" ${g.pageIndex + 1 === g.pageCount ? 'disabled' : ''}>Next →</button>
      </div>` : ''}
      <div class="timeline">${g.rows.map(e => `<div class="tl"><span class="mono small">${g.first ? displayTime(e) : '—'}</span><strong>${esc(e.type)}</strong><button class="link ln" data-line="${e.n}">L${e.n}</button><code>${esc(e.raw)}</code></div>`).join('')}</div></section>`).join('');
    for (const g of groups) pages[g.id] = g.pageIndex;
  };
  renderTimeline(timeline);
  $('entityTimeline').onclick = event => {
    const line = event.target.closest('[data-line]');
    if (line) {
      event.stopPropagation();
      if (!stillCurrent()) return;
      const n = Number(line.dataset.line);
      const origin = { ...entityView(), n };
      closeDrawer(); jumpToLine(n, false, origin);
      return;
    }
    const pivot = event.target.closest('[data-entity-type-filter]');
    if (pivot) { pivotEvents(event, pivot); return; }
    const button = event.target.closest('[data-clock-step]');
    if (!button) return;
    if (!stillCurrent()) { event.stopPropagation(); return; }
    const id = button.closest('[data-clock-id]').dataset.clockId, step = Number(button.dataset.clockStep);
    pages[id] += step;
    renderTimeline(entityTimeline(evs, 200, reverse, pages));
    const section = $('entityTimeline').querySelector(`[data-clock-id="${id}"]`);
    (section.querySelector(`[data-clock-step="${step}"]:not(:disabled)`) || section.querySelector('[data-clock-step]:not(:disabled)'))?.focus({ preventScroll: true });
  };
  for (const button of $('drawerBody').querySelectorAll(':scope > .chips > [data-entity-type-filter], :scope > .row > [data-filter]')) button.onclick = e => pivotEvents(e, button);
  const order = $('entityReverse');
  if (order) order.onclick = () => {
    if (!stillCurrent()) return;
    reverse = !reverse; pages = {};
    order.setAttribute('aria-pressed', String(reverse));
    renderTimeline(entityTimeline(evs, 200, reverse, pages));
  };
  showDrawer();
  if (focusFindings) $('entityFindingHeading')?.focus();
}

function relationMap(all) {
  const top = (kind, n) => all.filter(x => x.kind === kind).slice(0, n);
  const srcs = top('src', 10), users = top('user', 10);
  const hosts = top('host', 6);
  if (!srcs.length && !users.length && !hosts.length) return '<p class="muted">No sources, accounts or hosts to map.</p>';
  const W = 760, rows = Math.max(srcs.length, users.length, hosts.length, 1), H = Math.max(140, rows * 38 + 30);
  const cols = { src: 130, user: 390, host: 640 };
  const place = (list, kind) => list.map((x, i) => ({ ...x, x: cols[kind], y: 30 + (i + .5) * ((H - 40) / list.length) }));
  const S = place(srcs, 'src'), U = place(users, 'user'), Hn = place(hosts, 'host');
  const points = { src: S, user: U, host: Hn };
  const edges = relationshipEdges(state.events, S, U, Hn);
  const maxR = Math.max(1, maxOf(all.map(x => x.risk)));
  const path = (a, b) => { const mx = (a.x + b.x) / 2; return `M${a.x + 10},${a.y} C${mx},${a.y} ${mx},${b.y} ${b.x - 10},${b.y}`; };
  const edgeSvg = edges.map(x => {
    const a = points[x.fromKind].find(p => p.key === x.from), b = points[x.toKind].find(p => p.key === x.to);
    const n = x.ok + x.bad + x.unknown, cls = x.ok && x.bad ? 'mixed' : x.ok ? 'ok' : x.bad ? 'bad' : 'unknown';
    const label = `${x.from} → ${x.to}: ${x.ok} success, ${x.bad} failure, ${x.unknown} other/unknown`;
    const d = path(a, b);
    return `<g class="map-link" tabindex="0" role="button" aria-label="Show ${esc(label)}" data-entity-type-filter="${esc(x.query)}"><title>${esc(label)}</title><path d="${d}" class="edge-hit"></path><path d="${d}" class="edge e-${cls}" stroke-width="${(1 + Math.log2(n) * 1.2).toFixed(1)}"></path></g>`;
  }).join('');
  const node = (x, anchor) => { const r = 6 + (x.risk / maxR) * 8; const attr = `data-entity="${x.kind}:${esc(x.key)}"`;
    return `<g class="node ${x.risk ? 'risky' : ''}" ${attr} tabindex="0" role="button" aria-label="${x.kind} ${esc(x.key)}"><circle cx="${x.x}" cy="${x.y}" r="${r.toFixed(1)}"></circle><text x="${x.x + (anchor === 'end' ? -r - 6 : r + 6)}" y="${x.y + 4}" text-anchor="${anchor}">${esc(x.key.length > 22 ? x.key.slice(0, 21) + '…' : x.key)}</text></g>`; };
  return `<svg viewBox="0 0 ${W} ${H}" class="relmap" role="group" aria-label="Map of sources, accounts and hosts">
    <text x="${cols.src}" y="14" class="colhead" text-anchor="middle">SOURCES</text><text x="${cols.user}" y="14" class="colhead" text-anchor="middle">ACCOUNTS</text><text x="${cols.host}" y="14" class="colhead" text-anchor="middle">HOSTS</text>
    ${edgeSvg}${S.map(x => node(x, 'end')).join('')}${U.map(x => node(x, 'start')).join('')}${Hn.map(x => node(x, 'start')).join('')}</svg>
    <div class="legend"><span><i class="lg-ok"></i>successful</span><span><i class="lg-bad"></i>failed</span><span><i class="lg-mixed"></i>both</span><span><i class="lg-unknown"></i>other/unknown only</span><span>node size = risk (excludes benign findings) · line width = event count</span></div>`;
}

// ---------- event inspector ----------
function inspectLine(n, direction = null, inMatches = false, inUnreadMatches = false) {
  lineReturn = null;
  const e = state.events.find(x => x.n === n), line = state.lines.find(l => l.n === n), raw = line?.raw;
  const used = state.findings.filter(f => f.evidence.some(x => x.n === n));
  const fields = e ? Object.entries({ type: e.type, category: e.category, outcome: e.outcome, source: e.src, account: e.user, host: e.host, time: clockGroup(e.time) ? `${clockGroup(e.time) === 'abs' ? new Date(e.time.time).toISOString() : fmtTime(e)} (${e.time.label}${e.time.clock === 'local' ? ', not comparable with zoned clocks' : ''})` : 'none found', parser: PARSERS.find(p => p.id === e.parser)?.name, ...Object.fromEntries(Object.entries(e.fields || {}).filter(([, v]) => v !== undefined && v !== '' && v !== false)), decoded: decodePowerShell(e.fields?.command) || undefined }).filter(([, v]) => v !== undefined && v !== null) : [];
  const does = explainCommand(commandOf(e));
  const scoped = Boolean(inMatches && (state.query.trim() || state.timeRange || state.evidenceFinding));
  const unread = inUnreadMatches ? unreadMatchNavigation(state.unparsed, state.blindQuery, n) : null;
  const matches = unread || (inMatches && (scoped || state.lastFirst)
    ? eventMatchNavigation(orderEventRows(eventSelection().rows, state.lastFirst), n) : null);
  const terms = !unread && matches && state.query.trim() ? compile(state.query).terms : [];
  // Search highlights win over labels, so a match is never split.
  const searched = typeof raw === 'string' && splitMatches(raw, terms, true).length > 1;
  const rawText = typeof raw !== 'string' ? esc(raw) : searched || !e ? markQueryText(raw, terms, true)
    : lineParts(raw, e, { syslogYear: state.anchorYear ?? undefined }).map(p => p.kind ? `<span class="part p-${p.kind}" data-label="${p.label}">${esc(p.text)}</span>` : esc(p.text)).join('');
  const explanation = e && describeEvent(e);
  const explained = simple ? markQueryText(explanation, terms) : esc(explanation);
  const dns = e?.parser === 'dns' || (e?.parser === 'ids' && e.type === 'Name looked up');
  const alert = ['ids', 'fortigate', 'paloalto'].includes(e?.parser) && e.type === 'Network alert';
  const forti = e?.parser === 'fortigate', palo = e?.parser === 'paloalto', vpc = e?.parser === 'aws' && e.category === 'network';
  const fieldLabels = { through: 'Access via', substatus: 'HTTP substatus', winstatus: 'Win32 status', edgeLocation: 'Edge location', edgeResult: 'Edge result', edgeResponse: 'Edge response result', edgeDetail: 'Edge detailed result', queue: 'Mail queue ID', submission: 'Submission line', dbSession: 'Authorization line', pfRule: 'Rule number', pfTracker: 'Tracker ID', pfInterface: 'Interface', pfDirection: 'Direction', vpnLease: 'VPN address assignment', paloVpnLease: 'VPN address assignment', paloTunnelIPv6: 'Tunnel IPv6 address', paloVpnResult: 'VPN result', flowStatus: 'Flow log status', targetStatus: 'Target HTTP status', balancer: 'Load balancer', flowEnd: 'Period end (UTC)', awsSourcePort: 'Source port', awsPacketSrc: 'Packet source', awsPacketDst: 'Packet destination', awsDirection: 'Flow direction', paloConfigResult: 'Configuration result', paloConfigCommand: 'Configuration command', paloSerial: 'Firewall serial', paloVsys: 'Virtual system', paloFromZone: 'Source zone', paloToZone: 'Destination zone' };
  const fieldLabel = k => dns && k === 'name' ? 'DNS name' : dns && k === 'kind' ? 'Record type' :
    alert && k === 'alert' ? 'Alert name' : alert && k === 'kind' ? 'Alert class' :
    alert && k === 'priority' ? 'Priority' : (forti || palo) && alert && k === 'severity' ? 'Alert severity' :
    forti && k === 'policy' ? 'Policy ID' : palo && k === 'policy' ? 'Firewall rule' : palo && k === 'app' ? 'Application' : e?.parser === 'aws' && k === 'interface' ? 'Network interface' : vpc && k === 'source' ? 'Recorded source' : vpc && k === 'dst' ? 'Recorded destination' : vpc && k === 'dport' ? 'Destination port' : e?.parser === 'aws' && e.fields?.balancer && k === 'status' ? 'Load balancer HTTP status' : Object.hasOwn(fieldLabels, k) ? fieldLabels[k] : k;
  const fieldCell = (k, v) => {
    const value = esc(typeof v === 'object' ? JSON.stringify(v) : v);
    if (k === 'vpnLease' && Number.isSafeInteger(v) && state.events.some(x => x.n === v && x.parser === 'openvpn' && x.type === 'Successful login' && x.fields?.address === e.src))
      return `<button class="link" data-inspect="${v}" aria-label="Inspect VPN address assignment, line ${v}">L${v}</button>`;
    if (k === 'paloVpnLease' && Number.isSafeInteger(v) && state.events.some(x => x.n === v && x.parser === 'paloalto' && x.paloVpnChange === 'connect' && x.paloTunnelIps?.includes(e.src)))
      return `<button class="link" data-inspect="${v}" aria-label="Inspect VPN address assignment, line ${v}">L${v}</button>`;
    const filter = eventFieldFilter(e, k, v);
    if (!filter) return value;
    const narrow = scoped && matches;
    // Never replace an active scope merely because a query is incomplete.
    if (narrow && narrowEventQuery(state.query, filter) === null) return value;
    return `<button class="link" ${narrow ? 'data-narrow-filter' : 'data-filter'}="${esc(filter)}" aria-label="${narrow ? 'Narrow matches' : 'Filter events'} by ${esc(fieldLabel(k))}: ${value}" title="${narrow ? 'Narrow current matches by' : 'Show all events for'} this ${esc(fieldLabel(k))}">${value}</button>`;
  };
  const neighbors = adjacentLogLines(state.lines, n);
  const matchSource = inUnreadMatches ? ' data-unread-inspect' : inMatches ? ' data-match-inspect' : '';
  const matchButton = (key, label) => `<button type="button" class="secondary small" data-match-neighbor="${key}" aria-describedby="matchPosition" ${matches[key] === null ? 'disabled' : `data-inspect="${matches[key]}"${matchSource} aria-label="${label}, line ${matches[key]}"`}>${label}</button>`;
  const matchNav = matches ? `<nav class="row log-neighbors" aria-label="${unread ? 'Matching unread lines' : 'Matching events'}"><span class="small muted match-position" id="matchPosition">${unread ? 'Unread match' : 'Match'} ${matches.position.toLocaleString()} of ${matches.count.toLocaleString()}</span>${matchButton('previous', '← Previous match')}${matchButton('next', 'Next match →')}</nav>` : '';
  const neighborButton = (key, label) => `<button type="button" class="secondary small" aria-describedby="inspectedLine" data-log-neighbor="${key}"${matchSource} ${neighbors[key] === null ? 'disabled' : `data-inspect="${neighbors[key]}" aria-label="${label}, line ${neighbors[key]}"`}>${label}</button>`;
  const neighborNav = neighbors.previous !== null || neighbors.next !== null
    ? `<nav class="row log-neighbors" aria-label="Nearby lines in log order">${neighborButton('previous', '← Previous line')}${neighborButton('next', 'Next line →')}</nav>` : '';
  const input = line && state.inputGroups.some(g => g.number > 1) ? ` · Input ${e ? fieldCell('input', inputNumber(e)) : inputNumber(line)}` : '';
  $('drawerBody').innerHTML = `<p class="eyebrow" id="inspectedLine">Line ${n}${input}</p><h2>${simple ? 'What this line says' : 'How Signal read this line'}</h2>
    ${matchNav}${neighborNav}
    ${e ? `<div class="plain-box panel">${simple ? '' : '<h3>In plain English</h3>'}<p>${explained}</p>${does ? `<p><strong>What it does:</strong> ${esc(does)}</p>` : ''}</div>` : ''}
    ${typeof raw === 'string' ? '<div class="row rawline-actions"><button type="button" class="secondary small" id="copyRawLine">Copy line</button><span class="muted small" id="copyRawStatus" role="status"></span></div>' : ''}
    <pre class="rawline" id="inspectedRaw">${rawText}</pre>
    ${scoped && matches ? '<p class="muted small">Field links narrow your current matches.</p>' : ''}
    ${e ? `<table class="ents kv"><tbody>${fields.map(([k, v]) => `<tr><th scope="row">${esc(fieldLabel(k))}</th><td class="mono">${fieldCell(k, v)}</td></tr>`).join('')}</tbody></table>` : '<p class="note">No parser recognized this line, so no rule evaluated it. It appears under Coverage → Blind spots.</p>'}
    ${state.solo ? '' : `<h3>Used as evidence by</h3><div class="list" id="lineEvidenceFindings">${used.map(f => findingRow(f)).join('') || '<p class="muted">No finding uses this line.</p>'}</div>`}
    ${unread ? '<button type="button" class="secondary" id="showUnreadMatch">Show in unread matches</button>' : e ? `<button class="secondary" data-line="${n}"${matches ? ' data-show-match' : ''}>${matches ? 'Show in matches' : 'Show in event table'}</button>` : ''}`;
  $('lineEvidenceFindings')?.addEventListener('click', event => {
    const button = event.target.closest('[data-finding]');
    if (!button || !line) return;
    event.stopPropagation();
    lineReturn = { line, findingId: button.dataset.finding, inMatches, inUnreadMatches };
    openFinding(button.dataset.finding);
  });
  if (unread) $('showUnreadMatch').onclick = () => showUnreadMatch(n);
  const copy = $('copyRawLine');
  if (copy) copy.onclick = async () => {
    const status = $('copyRawStatus'), source = $('inspectedRaw');
    const copied = await copyRawLine(raw, navigator.clipboard);
    if (!source.isConnected || $('drawer').getAttribute('aria-hidden') === 'true') return;
    if (copied) status.textContent = 'Copied';
    else {
      getSelection()?.selectAllChildren(source);
      status.textContent = 'Copy the selected text manually';
    }
  };
  state.openFinding = null; showDrawer();
  if (direction) {
    const attribute = direction.startsWith('match-') ? 'data-match-neighbor' : 'data-log-neighbor';
    const key = direction.replace(/^match-/, '');
    const target = $('drawerBody').querySelector(`[${attribute}="${key}"]:not(:disabled)`) ||
      $('drawerBody').querySelector(`[${attribute}]:not(:disabled)`);
    target?.focus({ preventScroll: true });
  }
}

// ---------- hunting ----------
function renderHunt() {
  const results = HUNTS.map(h => { let r; try { r = h.run(state.events); } catch { r = { rows: [], note: 'This hunt could not run on these events.' }; } return { h, r }; });
  const mode = huntLeadMode(results, state.huntLeadsOnly);
  state.huntLeadsOnly = mode.onlyLeads;
  for (const { h, r } of results) {
    if (pageHuntRows(r.rows).count === 1) delete state.huntQueries[h.id];
  }
  $('huntCount').textContent = mode.count;
  $('view-hunt').innerHTML = `<p class="muted hunt-intro">Hunts look for patterns beyond the rules. A result is a lead, not a finding.</p>
    <div class="row" style="margin-bottom:12px"><span class="muted small" id="huntLeadCount" role="status"></span>${mode.canFilter ? '<button type="button" class="secondary small" id="huntLeadsOnly" aria-pressed="false">Only leads</button>' : ''}</div>
    <div class="hunts">${results.map(({ h, r }) => `<details class="hunt panel" data-hunt-id="${esc(h.id)}" ${r.rows.length ? '' : ' data-empty'}>
      <summary><span class="hunt-n ${r.rows.length ? 'has' : ''}">${r.rows.length}</span><span><strong>${esc(h.title)}</strong><small>${esc(h.tactic)}</small></span></summary>
      <dl class="hunt-why"><dt>Hypothesis</dt><dd>${esc(h.hypothesis)}</dd><dt>Method</dt><dd>${esc(h.method)}</dd><dt>Innocent explanations</dt><dd>${esc(h.innocent)}</dd></dl>
      ${r.rows.length ? `${pageHuntRows(r.rows).count > 1 ? `<label class="sr-only" for="hunt-query-${h.id}">Search leads: ${esc(h.title)}</label><input class="blind-query" id="hunt-query-${h.id}" data-hunt-query type="search" autocomplete="off" spellcheck="false" placeholder="Search leads" value="${esc(state.huntQueries[h.id] || '')}">` : ''}<div data-hunt-rows></div>` : `<p class="muted small">${esc(r.note || 'Nothing stood out for this question in these logs.')}</p>`}
    </details>`).join('')}</div>`;
  const byHunt = new Map(results.map(({ h, r }) => [h.id, r.rows]));
  const drawRows = detail => {
    const id = detail.dataset.huntId, allRows = byHunt.get(id);
    const query = state.huntQueries[id] || '';
    const rows = filterHuntRows(allRows, query);
    const box = detail.querySelector('[data-hunt-rows]');
    if (!box) return;
    const page = pageHuntRows(rows, state.huntPages[id]);
    state.huntPages[id] = page.index;
    box.innerHTML = `${page.count > 1 ? `<div class="row event-pager" role="group" aria-label="Browse hunt leads">
      <button type="button" class="secondary small" data-hunt-page="-1" aria-label="Previous hunt page" ${page.index === 0 ? 'disabled' : ''}>← Previous</button>
      <span class="muted small" role="status">${page.start + 1}–${page.end} of ${rows.length.toLocaleString()}${query.trim() ? ' matches · ' + allRows.length.toLocaleString() + ' leads' : ''}</span>
      <button type="button" class="secondary small" data-hunt-page="1" aria-label="Next hunt page" ${page.index + 1 >= page.count ? 'disabled' : ''}>Next →</button></div>` : query.trim() ? `<p class="muted small" role="status">${rows.length.toLocaleString()} of ${allRows.length.toLocaleString()} leads</p>` : ''}
      ${rows.length ? `<table class="ents"><tbody>${page.rows.map(x => `<tr><td class="mono">${esc(x.label)}</td><td class="small">${esc(x.detail)}</td><td><button type="button" class="link small" data-hunt-key="${esc(JSON.stringify(x.key))}" aria-label="View all ${x.evidence.length} supporting lines: ${esc(x.label)}${x.clockLabel ? ' · ' + esc(x.clockLabel) : ''}">Events →</button></td></tr>`).join('')}</tbody></table>` : '<p class="muted small">No matching leads.</p>'}`;
    box.onclick = e => {
      const step = e.target.closest('[data-hunt-page]');
      if (step) {
        state.huntPages[id] += Number(step.dataset.huntPage);
        drawRows(detail);
        (box.querySelector(`[data-hunt-page="${step.dataset.huntPage}"]:not(:disabled)`) || box.querySelector('[data-hunt-page]:not(:disabled)'))?.focus({ preventScroll: true });
        return;
      }
      const button = e.target.closest('[data-hunt-key]');
      if (button) {
        const row = page.rows.find(x => JSON.stringify(x.key) === button.dataset.huntKey);
        if (row) showEvidenceScope(huntEvidenceSelection(id, row));
      }
    };
  };
  for (const detail of $('view-hunt').querySelectorAll('[data-hunt-id]')) {
    drawRows(detail);
    const search = detail.querySelector('[data-hunt-query]');
    if (search) search.oninput = () => {
      state.huntQueries[detail.dataset.huntId] = search.value;
      state.huntPages[detail.dataset.huntId] = 0;
      drawRows(detail);
    };
  }
  const sync = () => {
    for (const detail of $('view-hunt').querySelectorAll('.hunt[data-empty]')) detail.hidden = state.huntLeadsOnly;
    const toggle = $('huntLeadsOnly');
    if (toggle) toggle.setAttribute('aria-pressed', String(state.huntLeadsOnly));
    $('huntLeadCount').textContent = state.huntLeadsOnly
      ? `${mode.count} of ${results.length} hunts shown`
      : `${mode.count} of ${results.length} hunts have leads`;
  };
  const toggle = $('huntLeadsOnly');
  if (toggle) toggle.onclick = () => { state.huntLeadsOnly = !state.huntLeadsOnly; sync(); };
  sync();
}

// ---------- coverage ----------
// Use the rule's exact findings and evidence. Missing entries are not a clean bill of health.
function listCoverageHtml() {
  const list = state.badListEntered;
  if (!list || !(list.size || list.skipped)) return '';
  const result = badListCoverage(list, state.findings, state.badList && state.events.length);
  const status = result.checked ? `${result.matched.toLocaleString()} of ${list.size.toLocaleString()} matched` : 'Not checked';
  const long = pageIndicators(result.rows).count > 1;
  const canMatch = long && result.checked && result.matched > 0 && result.matched < list.size;
  if (!canMatch) state.badListMatchedOnly = false;
  if (!long) state.badListQuery = '';
  return `<details id="listCoverage" class="advanced"${state.badListOpen ? ' open' : ''}><summary><strong>List check</strong> <span class="muted">· ${status}</span></summary>
    <p class="muted small">${result.checked ? 'Only readable log lines were checked.' : list.size ? 'The list rule is off or there are no readable logs.' : 'No valid list entries.'}${list.skipped ? ` ${list.skipped.toLocaleString()} list line${list.skipped === 1 ? '' : 's'} not understood.` : ''}</p>
    ${long ? `<label class="sr-only" for="listCoverageQuery">Search list entries</label><input class="blind-query" id="listCoverageQuery" type="search" autocomplete="off" spellcheck="false" placeholder="Search list entries" value="${esc(state.badListQuery)}">
      <div class="row event-pager">${canMatch ? `<button type="button" class="secondary small" id="listCoverageMatched" aria-pressed="${state.badListMatchedOnly}">Matched only</button>` : ''}<span id="listCoverageCount" class="muted small" role="status"></span></div>` : ''}
    <div id="listCoverageRows"></div></details>`;
}
function renderListCoverage() {
  const el = $('listCoverageRows');
  if (!el) return;
  const result = badListCoverage(state.badListEntered, state.findings, state.badList && state.events.length);
  const rows = filterBadListCoverage(result, state.badListQuery, state.badListMatchedOnly);
  const page = pageIndicators(rows, state.badListPage);
  if ($('listCoverageCount')) $('listCoverageCount').textContent = state.badListQuery.trim() || state.badListMatchedOnly
    ? `${rows.length.toLocaleString()} of ${result.rows.length.toLocaleString()} entries` : '';
  state.badListPage = page.index;
  el.innerHTML = `${page.count > 1 ? `<div class="row event-pager" role="group" aria-label="Browse list entries"><button class="secondary small" data-list-step="-1" aria-label="Previous list page" ${page.index === 0 ? 'disabled' : ''}>← Previous</button><span class="muted small" role="status">${page.start + 1}–${page.end} of ${rows.length.toLocaleString()}</span><button class="secondary small" data-list-step="1" aria-label="Next list page" ${page.index + 1 === page.count ? 'disabled' : ''}>Next →</button></div>` : ''}
    ${page.rows.length ? `<table class="ents list-check"><thead><tr><th>List entry</th><th>Result</th></tr></thead><tbody>${page.rows.map(r => `<tr><td class="mono">${esc(r.value)}</td><td>${r.finding ? `<button type="button" class="link" data-finding="${esc(r.finding)}" aria-label="View proof for ${esc(r.value)}">${r.lines.toLocaleString()} line${r.lines === 1 ? '' : 's'} →</button>` : `<span class="muted">${result.checked ? 'No match' : 'Not checked'}</span>`}</td></tr>`).join('')}</tbody></table>` : result.rows.length ? '<p class="muted small">No matching list entries.</p>' : ''}`;
}

function renderCoverage() {
  const byParser = state.events.reduce((m, e) => (m[e.parser] = (m[e.parser] || 0) + 1, m), {});
  const { groups, untimed } = activityClocks(state.events);
  const clocks = groups.map(g => ({ id: g.id, count: g.events.length }));
  if (untimed) clocks.push({ id: 'untimed', count: untimed });
  const pivot = (field, id, label, count) => count
    ? `<button type="button" class="link" data-filter="${esc(field + ':' + id)}" aria-label="Show ${count} events: ${esc(label)}">${esc(label)}</button>`
    : esc(label);
  const pct = Math.round(state.events.length / Math.max(1, state.lines.length) * 100), gaps = flowGapCount(state.events);
  $('view-coverage').innerHTML = `
    <div class="grid-2">
      <section><h2 class="section">What Signal could read</h2><div class="panel">
        <div class="cov-meter"><i style="width:${pct}%"></i></div><p><strong>${pct}%</strong> of ${state.lines.length.toLocaleString()} non-empty lines became events.</p>${gaps ? `<p class="note">AWS reports missing traffic in ${gaps.toLocaleString()} flow log record(s). ${pivot('flowstatus','SKIPDATA','See missing traffic',gaps)}</p>` : ''}
        ${state.inputGroups.some(g => g.number > 1) ? '<h3>Log inputs</h3><div id="inputCoverage"></div>' : ''}
        <table class="ents"><thead><tr><th>Parser</th><th>Lines</th></tr></thead><tbody>${PARSERS.map(p => `<tr><td>${pivot('parser', p.id, p.name, byParser[p.id] || 0)}</td><td>${byParser[p.id] || 0}</td></tr>`).join('')}</tbody></table>
        <h3>Timestamps</h3><table class="ents"><tbody>${clocks.map(({ id, count }) => `<tr><td>${pivot('clock', id, CLOCK_NAMES[id], count)}</td><td>${count}</td></tr>`).join('')}</tbody></table>
        <h3>Baseline</h3><p class="small" id="baselineCoverage">${state.baseline ? `${state.baseline.events} recognized events · ${state.baselineParsed.unparsed.length} unread lines. ${baselineComparisonStatus(state.baseline, enabledNow()).filter(r => r.status === 'active').length} of 3 comparisons active.` : 'None. Add known-good logs on the start screen to enable baseline comparisons.'}</p>
        ${baselineProofHtml()}
        ${baselineUnreadHtml()}
        ${listCoverageHtml()}
        <p class="muted small">Events are only correlated when their clocks match. Yearless syslog stays on its own clock unless you anchor it in Detection settings.</p>
      </div></section>
      <section><h2 class="section">Blind spots <span class="pill">${state.unparsed.length}</span></h2><div class="panel">
        ${state.unparsed.length ? `<p class="muted">These lines matched no parser, so no rule saw them. An attacker's activity could be here.</p><label class="small" for="blindQuery">Search unread lines (or enter line:123)</label>
        <input class="blind-query" id="blindQuery" type="search" autocomplete="off" spellcheck="false" value="${esc(state.blindQuery)}">
        <div class="row event-pager"><button class="secondary small" id="blindPrev">Previous</button><button class="secondary small" id="blindNext">Next</button><button class="secondary small" id="blindSave" type="button" aria-describedby="blindStatus blindSaveHint">Save matches (.txt)</button><span class="small muted" id="blindStatus" role="status"></span><span class="sr-only" id="blindSaveHint">Saves all matches, not only this page.</span></div>
        <div class="blind-lines" id="blindRows"></div>` : '<p>Every line was recognized.</p>'}
        <details class="ran"><summary><strong>Rules that ran</strong> <span class="muted">· ${RULES.filter(r => state.enabled[r.id] !== false && baselineReady(r, state.baseline) && (!r.needsList || state.badList)).length} of ${RULES.length} built-in, ${state.custom.length} custom</span></summary><ul class="small">${RULES.filter(r => state.enabled[r.id] !== false && baselineReady(r, state.baseline) && (!r.needsList || state.badList)).map(r => `<li><strong>${esc(r.name)}</strong> · ${esc(r.logic(state.cfg))}</li>`).join('')}</ul></details>
      </div></section>
    </div>
    <h2 class="section">ATT&amp;CK coverage <span class="muted small" style="text-transform:none;letter-spacing:0">what this setup can see, and what fired</span></h2>
    <div class="panel">${attackMatrix()}
      <div class="row nav-row"><button class="secondary small" id="navMap">Download this map</button><span class="muted small">Opens in <a href="${NAVIGATOR_URL}" target="_blank" rel="noopener">MITRE's ATT&amp;CK Navigator</a>: choose <b>Open Existing Layer</b>. It names the accounts and addresses in this case. For a redacted copy, use Export.</span></div></div>`;
  if ($('inputCoverage')) renderInputCoverage();
  bindBaselineProof();
  bindBaselineUnread();
  const listDetails = $('listCoverage');
  if (listDetails) {
    listDetails.ontoggle = () => { if (!listDetails.isConnected) return; state.badListOpen = listDetails.open; if (listDetails.open) renderListCoverage(); };
    if ($('listCoverageQuery')) $('listCoverageQuery').oninput = e => { state.badListQuery = e.target.value; state.badListPage = 0; renderListCoverage(); };
    if ($('listCoverageMatched')) $('listCoverageMatched').onclick = e => {
      state.badListMatchedOnly = !state.badListMatchedOnly;
      e.currentTarget.setAttribute('aria-pressed', String(state.badListMatchedOnly));
      state.badListPage = 0; renderListCoverage();
    };
    $('listCoverageRows').onclick = e => {
      const button = e.target.closest('[data-list-step]');
      if (!button) return;
      const step = Number(button.dataset.listStep);
      state.badListPage += step;
      renderListCoverage();
      ($('listCoverageRows').querySelector(`[data-list-step="${step}"]:not(:disabled)`) || $('listCoverageRows').querySelector('[data-list-step]:not(:disabled)'))?.focus({ preventScroll: true });
    };
    if (listDetails.open) renderListCoverage();
  }
  if ($('blindQuery')) {
    $('blindQuery').oninput = e => { state.blindQuery = e.target.value; state.blindPage = 0; renderBlindSpots(); };
    const move = delta => {
      const focused = document.activeElement; state.blindPage += delta; renderBlindSpots();
      if (focused?.disabled) (delta > 0 ? $('blindPrev') : $('blindNext')).focus({ preventScroll: true });
    };
    $('blindPrev').onclick = () => move(-1); $('blindNext').onclick = () => move(1);
    $('blindSave').onclick = () => {
      const matches = filterBlindSpots(state.unparsed, state.blindQuery);
      if (!matches.length) return;
      openReviewEvidenceExport(matches, `${slug()}-unread-matches`, 'unread', 'signal-case-unread-matches');
    };
    renderBlindSpots();
  }
  $('navMap').onclick = () => download(`${slug()}-attack-coverage.json`, JSON.stringify(toNavigator({ ...caseData(), rules: coverageRules().map(({ r, on }) => ({ rule: r, on })) }), null, 2), 'application/json');
}

// These are the local comparison inputs, not evidence from the current case.
const baselineGroupNames = { logins: 'Login pairs', cmds: 'Admin programs', egress: 'Destinations' };
const baselineGroupStatus = { active: 'Active', disabled: 'Off', missing: 'No examples' };
function baselineProofHtml() {
  if (!state.baseline) return '';
  const groups = baselineComparisonStatus(state.baseline, enabledNow());
  return `<details id="baselineProof" class="advanced"${state.baselineProofOpen ? ' open' : ''}><summary>Review comparisons</summary>
    <table class="ents"><thead><tr><th>Comparison</th><th>Known</th><th>Status</th></tr></thead><tbody>${groups.map(g => `<tr><th scope="row">${baselineGroupNames[g.kind]}</th><td>${g.count ? `<button type="button" class="link" data-baseline-proof="${g.kind}" aria-pressed="${state.baselineProofKind === g.kind}" aria-label="Review ${baselineGroupNames[g.kind].toLowerCase()} (${g.count} known)">${g.count.toLocaleString()}</button>` : '0'}</td><td>${baselineGroupStatus[g.status]}</td></tr>`).join('')}</tbody></table>
    <div id="baselineProofPanel"${state.baselineProofKind ? '' : ' hidden'}></div></details>`;
}
function renderBaselineProof() {
  const box = $('baselineProofPanel'), kind = state.baselineProofKind;
  if (!kind || !state.baseline?.[kind]?.size) {
    state.baselineProofKind = ''; box.hidden = true; box.replaceChildren(); return;
  }
  const raw = baselineComparisonRows(state.baselineParsed.events, kind);
  const rows = filterBlindSpots(raw, state.baselineProofQuery), page = pageEvents(rows, state.baselineProofPage);
  state.baselineProofPage = page.index;
  const multi = state.baselineParsed.lines.some(l => inputNumber(l) > 1);
  $('baselineProofPrev').disabled = page.index === 0;
  $('baselineProofNext').disabled = page.index + 1 >= page.count;
  $('baselineProofStatus').textContent = rows.length ? `${(page.start + 1).toLocaleString()}–${page.end.toLocaleString()} of ${rows.length.toLocaleString()} lines` : 'No matches';
  $('baselineProofRows').innerHTML = page.rows.map(l => `<div class="blind-line"><span class="muted">${multi ? `Input ${inputNumber(l)} · ` : ''}L${l.n}</span><span>${esc(l.raw)}</span></div>`).join('') || '<p class="muted small">No matching baseline lines.</p>';
  $('baselineProofRows').scrollTop = 0;
}
function openBaselineProofPanel() {
  const box = $('baselineProofPanel'), kind = state.baselineProofKind;
  if (!kind || !state.baseline?.[kind]?.size) { state.baselineProofKind = ''; box.hidden = true; box.replaceChildren(); return; }
  box.hidden = false;
  box.innerHTML = `<p class="small"><strong>${baselineGroupNames[kind]} · baseline lines</strong></p>
    <label class="small" for="baselineProofQuery">Search these lines (text, line:123 or input:2)</label>
    <input class="blind-query" id="baselineProofQuery" type="search" autocomplete="off" spellcheck="false" value="${esc(state.baselineProofQuery)}">
    <div class="row event-pager"><button type="button" class="secondary small" id="baselineProofPrev" aria-label="Previous comparison page">Previous</button><button type="button" class="secondary small" id="baselineProofNext" aria-label="Next comparison page">Next</button><span id="baselineProofStatus" class="small muted" role="status"></span></div>
    <div class="blind-lines" id="baselineProofRows" tabindex="0" role="region" aria-label="${baselineGroupNames[kind]} baseline lines"></div>`;
  $('baselineProofQuery').oninput = e => { state.baselineProofQuery = e.target.value; state.baselineProofPage = 0; renderBaselineProof(); };
  const move = delta => {
    const focused = document.activeElement; state.baselineProofPage += delta; renderBaselineProof();
    if (focused?.disabled) (delta > 0 ? $('baselineProofPrev') : $('baselineProofNext')).focus({ preventScroll: true });
  };
  $('baselineProofPrev').onclick = () => move(-1);
  $('baselineProofNext').onclick = () => move(1);
  renderBaselineProof();
}
function bindBaselineProof() {
  const detail = $('baselineProof');
  if (!detail) return;
  detail.ontoggle = () => { if (!detail.isConnected) return; state.baselineProofOpen = detail.open; if (detail.open) openBaselineProofPanel(); };
  detail.onclick = e => {
    const button = e.target.closest('[data-baseline-proof]');
    if (!button) return;
    const kind = button.dataset.baselineProof;
    if (kind === state.baselineProofKind) return;
    state.baselineProofKind = kind; state.baselineProofQuery = ''; state.baselineProofPage = 0;
    for (const b of detail.querySelectorAll('[data-baseline-proof]')) b.setAttribute('aria-pressed', String(b === button));
    openBaselineProofPanel();
  };
  if (detail.open) openBaselineProofPanel();
}

// Keep this optional review apart from current-case Blind spots, including
// its own search, pagination and labels. No line links or export actions.
function baselineUnreadHtml() {
  if (!state.baselineParsed?.unparsed.length) return '';
  return `<details id="baselineUnread" class="advanced"${state.baselineUnreadOpen ? ' open' : ''}><summary>Review unread baseline lines</summary>
    <label class="small" for="baselineUnreadQuery">Search baseline (text, line:123 or input:2)</label>
    <input class="blind-query" id="baselineUnreadQuery" type="search" autocomplete="off" spellcheck="false" value="${esc(state.baselineUnreadQuery)}">
    <div class="row event-pager"><button type="button" class="secondary small" id="baselineUnreadPrev" aria-label="Previous baseline page">Previous</button><button type="button" class="secondary small" id="baselineUnreadNext" aria-label="Next baseline page">Next</button><span class="small muted" id="baselineUnreadStatus" role="status"></span></div>
    <div class="blind-lines" id="baselineUnreadRows" tabindex="0" role="region" aria-label="Unread baseline lines"></div>
    </details>`;
}
function renderBaselineUnread() {
  const page = baselineUnreadPage(state.baselineParsed, state.baselineUnreadQuery, state.baselineUnreadPage);
  state.baselineUnreadPage = page.index;
  $('baselineUnreadPrev').disabled = page.index === 0;
  $('baselineUnreadNext').disabled = page.index + 1 >= page.count;
  $('baselineUnreadStatus').textContent = page.matched
    ? `${(page.start + 1).toLocaleString()}–${page.end.toLocaleString()} of ${page.matched.toLocaleString()}${page.matched !== page.total ? ` · ${page.total.toLocaleString()} unread total` : ''}`
    : 'No matches';
  const box = $('baselineUnreadRows');
  box.innerHTML = page.rows.map(l => `<div class="blind-line"><span class="muted">${page.multiInput ? `Input ${inputNumber(l)} · ` : ''}L${l.n}</span><span>${esc(l.raw)}</span></div>`).join('') || '<p class="muted small">No unread baseline lines match.</p>';
  box.scrollTop = 0;
}
function bindBaselineUnread() {
  const detail = $('baselineUnread');
  if (!detail) return;
  detail.ontoggle = () => { if (!detail.isConnected) return; state.baselineUnreadOpen = detail.open; if (detail.open) renderBaselineUnread(); };
  $('baselineUnreadQuery').oninput = e => { state.baselineUnreadQuery = e.target.value; state.baselineUnreadPage = 0; renderBaselineUnread(); };
  const move = delta => {
    const focused = document.activeElement;
    state.baselineUnreadPage += delta; renderBaselineUnread();
    if (focused?.disabled) (delta > 0 ? $('baselineUnreadPrev') : $('baselineUnreadNext')).focus({ preventScroll: true });
  };
  $('baselineUnreadPrev').onclick = () => move(-1);
  $('baselineUnreadNext').onclick = () => move(1);
  if (detail.open) renderBaselineUnread();
}

function renderInputCoverage() {
  const box = $('inputCoverage'), page = pageIndicators(state.inputGroups, state.inputCoveragePage);
  state.inputCoveragePage = page.index;
  box.innerHTML = (page.count > 1 ? `<div class="row event-pager" role="group" aria-label="Browse log inputs">
    <button type="button" class="secondary small" data-input-page="-1" ${page.index === 0 ? 'disabled' : ''}>← Previous</button>
    <span class="muted small" role="status">${page.start + 1}–${page.end} of ${state.inputGroups.length}</span>
    <button type="button" class="secondary small" data-input-page="1" ${page.index + 1 >= page.count ? 'disabled' : ''}>Next →</button></div>` : '') +
    `<table class="ents input-coverage-table"><thead><tr><th scope="col">Input</th><th scope="col">Read</th><th scope="col">Unread</th></tr></thead><tbody>${page.rows.map(g => `<tr><th scope="row">${g.number}</th><td>${g.read ? `<button type="button" class="link" data-filter="input:${g.number}" aria-label="Show ${g.read} read ${g.read === 1 ? 'line' : 'lines'} from input ${g.number}">${g.read.toLocaleString()}</button>` : '0'}</td><td>${g.unread ? `<button type="button" class="link" data-unread-input="${g.number}" aria-label="Show ${g.unread} unread ${g.unread === 1 ? 'line' : 'lines'} from input ${g.number}">${g.unread.toLocaleString()}</button>` : '0'}</td></tr>`).join('')}</tbody></table>`;
  box.onclick = e => {
    const unread = e.target.closest('[data-unread-input]');
    if (unread) {
      state.blindQuery = 'input:' + unread.dataset.unreadInput;
      $('blindQuery').value = state.blindQuery; state.blindPage = 0; renderBlindSpots();
      const first = $('blindRows').querySelector('[data-inspect]');
      first?.scrollIntoView({ block: 'center', behavior: 'instant' }); first?.focus({ preventScroll: true });
      return;
    }
    const stepButton = e.target.closest('[data-input-page]');
    if (!stepButton) return;
    const step = Number(stepButton.dataset.inputPage);
    state.inputCoveragePage += step; renderInputCoverage();
    (box.querySelector(`[data-input-page="${step}"]:not(:disabled)`) || box.querySelector('[data-input-page]:not(:disabled)'))?.focus({ preventScroll: true });
  };
}

function renderBlindSpots() {
  const matches = filterBlindSpots(state.unparsed, state.blindQuery), page = pageEvents(matches, state.blindPage);
  state.blindPage = page.index;
  $('blindPrev').disabled = page.index === 0; $('blindNext').disabled = page.index + 1 >= page.count;
  $('blindSave').disabled = matches.length === 0;
  $('blindStatus').textContent = matches.length
    ? `Showing ${(page.start + 1).toLocaleString()}–${page.end.toLocaleString()} of ${matches.length.toLocaleString()} matches · ${state.unparsed.length.toLocaleString()} unread total`
    : `No matches · ${state.unparsed.length.toLocaleString()} unread total`;
  $('blindRows').innerHTML = page.rows.map(l => blindLine(l, true)).join('') || '<p class="muted small">No unread lines match this search.</p>';
  $('blindRows').scrollTop = 0;
}

function showUnreadMatch(n) {
  const match = unreadMatchNavigation(state.unparsed, state.blindQuery, n);
  if (!match) return;
  closeDrawer();
  selectTab('coverage'); state.blindPage = match.page; renderBlindSpots();
  const button = $('blindRows').querySelector(`[data-inspect="${n}"]`);
  button?.scrollIntoView({ block: 'center' }); button?.focus({ preventScroll: true });
}

/** Every rule with whether it ran, as the coverage map and its download both show it. */
function coverageRules() {
  return [...RULES.map(r => ({ r, on: state.enabled[r.id] !== false && baselineReady(r, state.baseline) && (!r.needsList || state.badList) })),
    ...state.custom.map(c => { try { const r = customRule(c); return { r, on: state.enabled['custom-' + c.id] !== false }; } catch { return null; } }).filter(Boolean)];
}

function attackMatrix() {
  const rules = coverageRules();
  const fired = new Map();
  for (const f of state.findings) {
    const id = f.rule.attack.id.toLowerCase();
    fired.set(id, (fired.get(id) || 0) + 1);
  }
  const cols = TACTICS.map(t => {
    const techs = {};
    for (const { r, on } of rules) if (r.attack?.tactic === t) { const x = techs[r.attack.id] ??= { id: r.attack.id, name: r.attack.name, rules: [], on: false }; x.rules.push(r.name); x.on ||= on; }
    return { t, techs: Object.values(techs).sort((a, b) => a.id.localeCompare(b.id)) };
  });
  const gaps = cols.filter(c => !c.techs.length).map(c => c.t);
  const cell = x => {
    const count = fired.get(x.id.toLowerCase());
    const label = `<b>${esc(x.id)}</b>${esc(x.name.replace(/^[^:]+: /, ''))}`;
    return count
      ? `<button type="button" class="mcell fired" data-technique="${esc(x.id)}" aria-label="${esc(x.id)}: view ${count} finding${count === 1 ? '' : 's'}" title="${esc(x.rules.join(', '))} · view findings">${label}<small>${count} finding${count === 1 ? '' : 's'} →</small></button>`
      : `<a class="mcell ${x.on ? 'on' : 'off'}" href="https://attack.mitre.org/techniques/${esc(x.id.replace('.', '/'))}/" target="_blank" rel="noopener" title="${esc(x.rules.join(', '))}${x.on ? '' : ' · disabled, or needs a baseline or list'}">${label}</a>`;
  };
  return `<div class="matrix">${cols.map(c => `<div class="mcol"><h4>${esc(c.t)}</h4>${c.techs.map(cell).join('') || '<p class="mgap">No rules</p>'}</div>`).join('')}</div>
    <div class="legend"><span><i class="lg-fired"></i>fired · select to view findings</span><span><i class="lg-on"></i>rule active</span><span><i class="lg-off"></i>disabled, or needs a baseline or list</span></div>
    ${gaps.length ? `<p class="note small">No rule covers ${gaps.join(', ')}. Activity in those tactics would only show up through other findings or a custom rule.</p>` : ''}`;
}

// ---------- training quiz ----------
let quizOpen = null; // the example whose questions are open, so changing the view doesn't close them
function renderQuiz() {
  const s = state.scenario;
  if (!s) { $('quiz').innerHTML = ''; return; }
  const mine = typed[s.id] ??= {}, given = i => mine[i] ?? (practice.answered(s, i) ? s.questions[i].a : '');
  $('quiz').innerHTML = `<details class="quiz panel"${quizOpen === s.id || state.solo ? ' open' : ''}><summary><strong>${state.solo ? 'Solve it yourself' : simple ? 'Test yourself' : 'Scenario questions'}</strong> <span class="muted small" id="quizScore"></span></summary>
    <ol>${s.questions.map((q, i) => `<li><label for="q${i}">${esc(q.q)}</label><span class="qa"><input id="q${i}" data-q="${i}" autocomplete="off" autocapitalize="off" spellcheck="false" value="${esc(given(i))}" aria-describedby="qr${i}"><span class="qres" id="qr${i}" aria-live="polite"></span></span></li>`).join('')}</ol>
    <div class="quiz-end"><button class="secondary small" id="solo">${state.solo ? 'See what Signal found' : 'Solve it yourself'}</button><button class="ghost small" id="reveal">Reveal answers</button><button class="ghost small" id="retryQuiz" hidden>Retry questions</button><span id="quizDone" role="status"></span></div></details>`;
  const box = $('quiz').querySelector('details');
  box.ontoggle = () => { if (box.isConnected) quizOpen = box.open ? s.id : null; };
  let revealed = false;
  const syncRetry = () => { $('retryQuiz').hidden = !practice.count(s) && !Object.values(mine).some(value => value.trim()) && !revealed; };
  const result = (i, text, cls = '') => { $('qr' + i).textContent = text; $('qr' + i).className = `qres ${cls}`; };
  const check = (i, finished) => {
    const q = s.questions[i], value = $('q' + i).value;
    if (isRight(q, value)) { practice.record(s, i); result(i, `✓ Correct${q.why ? `. ${q.why}` : ''}`); }
    else result(i, finished && value.trim() ? 'Not quite. Look through the log lines again.' : '', 'wrong');
  };
  const score = () => {
    $('quizScore').textContent = `${practice.count(s)} of ${s.questions.length} answered`;
    syncRetry();
    if (practice.solved(s) && state.solo) $('solo').className = 'primary small';
    if (!practice.solved(s) || $('quizDone').innerHTML) return;
    const scope = kind && ofKind([s], kind).length ? kind : '';
    const next = practice.next(s, scope);
    $('quizDone').innerHTML = next ? `<b>Case solved.</b> Next: <button class="link" data-next-case="${next.id}">${esc(next.title)} →</button>` : scope ? '<b>Case solved.</b> All cases in this category are solved.' : '<b>Case solved.</b> That\'s all of them. Nice work.';
  };
  s.questions.forEach((q, i) => { if (given(i)) check(i, true); }); score();
  box.querySelectorAll('input[data-q]').forEach(inp => {
    const i = Number(inp.dataset.q);
    inp.addEventListener('input', () => { mine[i] = inp.value; check(i, false); score(); });
    inp.addEventListener('change', () => check(i, true));
  });
  $('solo').onclick = () => setSolo(!state.solo);
  $('reveal').onclick = () => {
    revealed = true;
    s.questions.forEach((q, i) => { if (!isRight(q, $('q' + i).value)) result(i, `Answer: ${q.a}${q.why ? `. ${q.why}` : ''}`); });
    syncRetry();
  };
  $('retryQuiz').onclick = () => {
    if (!confirm('Start these questions over? Other examples keep their progress.')) return;
    practice.resetCase(s); delete typed[s.id]; quizOpen = s.id;
    renderQuiz(); $('q0').focus();
  };
}
$('quiz').addEventListener('click', e => { const b = e.target.closest('[data-next-case]'); if (b && allowExampleReplacement()) { quizOpen = null; openExample(b.dataset.nextCase, null, state.solo || $('soloPick').checked); $('backBtn').focus({ preventScroll: true }); } });

// ---------- drawer, tabs, delegation ----------
let lastFocus = null;
function showDrawer() { if ($('drawer').getAttribute('aria-hidden') === 'true') lastFocus = document.activeElement; $('drawer').setAttribute('aria-hidden', 'false'); $('drawer').inert = false; document.body.classList.add('drawer-open'); $('drawer').scrollTop = 0; $('drawer').focus({ preventScroll: true }); }
function closeDrawer() { $('drawer').setAttribute('aria-hidden', 'true'); $('drawer').inert = true; document.body.classList.remove('drawer-open'); state.openFinding = null; lineReturn = null; replayProofOrigin = null; entityFindingOrigin = null; if (lastFocus?.isConnected) lastFocus.focus(); else if (!$('view-findings').hidden) $('view-findings').querySelector('[data-find-filter][aria-pressed="true"]')?.focus();
  else if (!$('view-entities').hidden && lastFocus?.classList.contains('entity-finding-count')) {
    const ref = lastFocus.dataset.entityFindings;
    const count = [...$('entityResults').querySelectorAll('[data-entity-findings]')].find(b => b.dataset.entityFindings === ref);
    (count || $('entitySearch') || $('tab-entities')).focus({ preventScroll: true });
  }
  else if (!$('view-events').hidden && lastFocus?.classList.contains('event-finding-marker')) {
    // A verdict rerenders the table and can change which finding the marker opens.
    const row = $(lastFocus.closest('tr')?.id);
    (row?.querySelector('.event-finding-marker') || $('query')).focus({ preventScroll: true });
  }
  else if (!$('view-coverage').hidden && lastFocus?.closest('#listCoverageRows')) {
    const proof = [...$('listCoverageRows')?.querySelectorAll('[data-finding]') || []].find(b => b.dataset.finding === lastFocus.dataset.finding);
    (proof || $('listCoverage')?.querySelector('summary'))?.focus();
  } }
$('drawerClose').onclick = closeDrawer;

const TABS = ['overview', 'findings', 'events', 'entities', 'hunt', 'coverage', 'rules'];
function selectTab(name) { if (state.solo) name = 'events'; if (simple && EXPERT_TABS.includes(name)) setView('expert'); if (state.triage) state.triage.seen[name] = true; if (name !== 'overview') queueMicrotask(renderTriage); for (const t of TABS) { const on = t === name; $('tab-' + t).setAttribute('aria-selected', on); $('tab-' + t).tabIndex = on ? 0 : -1; $('view-' + t).hidden = !on; } }
document.querySelector('.tabs').addEventListener('click', e => { const b = e.target.closest('[role=tab]'); if (b) selectTab(b.id.slice(4)); });
document.querySelector('.tabs').addEventListener('keydown', e => {
  if (!['ArrowLeft', 'ArrowRight'].includes(e.key)) return; const cur = TABS.findIndex(t => $('tab-' + t).getAttribute('aria-selected') === 'true');
  const L = simple ? TABS.filter(t => !EXPERT_TABS.includes(t)) : TABS, at = L.indexOf(TABS[cur]);
  const nxt = L[(at + (e.key === 'ArrowRight' ? 1 : L.length - 1)) % L.length]; selectTab(nxt); $('tab-' + nxt).focus();
});

document.addEventListener('click', e => {
  const rb = e.target.closest('[data-replay]'); if (rb) { replayed = Number(rb.dataset.replay); replay.open(state.storylines[replayed]); return; }
  const cc = e.target.closest('[data-copy-command]');
  if (cc) { const pre = cc.previousElementSibling; navigator.clipboard?.writeText(pre.textContent).then(() => flash(cc, 'Copied ✓'), () => getSelection().selectAllChildren(pre)); return; }
  const vb = e.target.closest('[data-view]'); if (vb) { setView(vb.dataset.view); return; }
  if (e.target.id === 'copySummary') { openSummaryCopy(); return; }
  if (e.target.id === 'copyIoc') { navigator.clipboard?.writeText(iocText(indicators())).then(() => flash(e.target, 'Copied ✓'), () => alert('Clipboard unavailable. Use Export → Indicator list.')); return; }
  const bin = e.target.closest('[data-bin]');
  if (bin || e.target.closest('#untimedEvents')) {
    const range = bin ? activityBinRange(state.hist, Number(bin.dataset.bin)) : { group: 'untimed' };
    if (!range) return;
    eventLineReturn = null; state.timeRange = range; clearTimeout(qTimer); state.query = ''; state.evidenceFinding = null; state.eventPage = 0; $('query').value = '';
    selectTab('events'); renderEvents(); resetTableScroll(); $('tab-events').focus({ preventScroll: true }); return;
  }
  const some = e.target.closest('[data-technique], [data-rule-findings]');
  if (some) {
    state.findingFilter = 'all';
    state.findingSearch = some.dataset.technique ? 'technique:=' + some.dataset.technique : 'rule:=' + some.dataset.ruleFindings;
    selectTab('findings'); renderFindings();
    $('tab-findings').focus(); return;
  }
  if (e.target.closest('[data-priority-review]')) {
    state.findingFilter = 'priority'; state.findingSearch = '';
    selectTab('findings'); renderFindings();
    $('tab-findings').focus({ preventScroll: true });
    const first = filterFindings(state.findings, state.verdicts, 'priority')[0];
    if (first) openFinding(first.id);
    return;
  }
  const typePivot = e.target.closest('[data-event-type]');
  if (typePivot) {
    // A row may still be visible during the query input debounce. Never
    // narrow an older result set or overwrite what the user just typed.
    if (typePivot.disabled || $('query').value !== state.query) return;
    const q = eventTypePivot(state.query, typePivot.dataset.eventType);
    if (q === null) return;
    filterEvents(q, true); $('query').focus({ preventScroll: true });
    return;
  }
  const t = e.target.closest('[data-to-sigma],[data-finding],[data-entity],[data-line],[data-raw],[data-verdict],[data-filter],[data-narrow-filter],[data-filter-q],[data-entity-type-filter],[data-inspect],[data-relax],[data-tab]'); if (!t) return;
  if (t.dataset.toSigma) { showSigma(state.custom.find(d => d.id === t.dataset.toSigma)); return; }
  if (t.dataset.tab) { selectTab(t.dataset.tab); $('tab-' + t.dataset.tab).focus(); if (t.dataset.tab === 'findings') document.querySelector('details.near')?.scrollIntoView({ block: 'start' }); return; }
  if (t.dataset.relax) { const [k, v] = t.dataset.relax.split(':'); state.cfg[k] = Number(v); saveSettings(); const inp = document.querySelector(`[data-cfg="${k}"]`); if (inp) inp.value = v; analyze({ keepView: true }); return; }
  if (t.dataset.inspect) inspectLine(Number(t.dataset.inspect), t.dataset.matchNeighbor ? 'match-' + t.dataset.matchNeighbor : t.dataset.logNeighbor, t.hasAttribute('data-match-inspect'), t.hasAttribute('data-unread-inspect'));
  else if (t.dataset.finding) { if (!t.closest('#drawerBody')) lineReturn = null; openFinding(t.dataset.finding); }
  else if (t.dataset.entity) openEntity(t.dataset.entity);
  else if (t.dataset.line || t.dataset.raw) {
    const n = Number(t.dataset.line || t.dataset.raw);
    const finding = t.closest('#drawerBody') && state.findings.find(f => f.id === state.openFinding);
    const origin = finding ? { finding, n, commandPage: Number($('commandExplanations')?.dataset.page || 0),
      proofPage: Number($('findingEvidencePage')?.dataset.page || 0),
      section: t.closest('#commandExplanations, #findingEvidencePage')?.id || 'drawerBody', entityFindingOrigin } : null;
    closeDrawer(); jumpToLine(n, t.hasAttribute('data-show-match'), origin);
  }
  else if (t.dataset.verdict !== undefined) setVerdict(t.dataset.verdict);
  else if (t.dataset.entityTypeFilter !== undefined) { closeDrawer(); state.timeRange = null; filterEvents(t.dataset.entityTypeFilter); $('tab-events').focus({ preventScroll: true }); }
  else if (t.dataset.narrowFilter !== undefined) {
    const q = narrowEventQuery(state.query, t.dataset.narrowFilter);
    if (q === null) return;
    closeDrawer(); filterEvents(q, true); $('tab-events').focus({ preventScroll: true });
  }
  else if (t.dataset.filterQ !== undefined) {
    const fromQuestion = Boolean(t.closest('.pivots'));
    // A finding question counts the whole case, not an earlier Events range.
    if (fromQuestion) state.timeRange = null;
    closeDrawer(); filterEvents(t.dataset.filterQ, Boolean(t.closest('#quickFilters')));
    if (fromQuestion) $('tab-events').focus({ preventScroll: true });
  }
  else if (t.dataset.filter) { closeDrawer(); state.timeRange = null; const [k, ...v] = t.dataset.filter.split(':'); filterEvents(recordedValueQuery(k, v.join(':'))); $('tab-events').focus({ preventScroll: true }); }
});

document.addEventListener('keydown', e => {
  if ($('findingEvidenceDlg').open || $('summaryDlg').open || $('exportDlg').open) return; // let the dialog handle Escape, and don't change the case behind it
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName);
  if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') { e.preventDefault(); if (!$('intake').hidden) analyze({ confirmReplacement: true }); return; }
  if (e.key === 'Escape') { if ($('drawer').getAttribute('aria-hidden') === 'false') { closeDrawer(); e.preventDefault(); } return; }
  if (typing || e.metaKey || e.ctrlKey || e.altKey || $('workspace').hidden) { if (e.key === '?' && !typing) $('help').showModal(); return; }
  if ((e.key === 'Enter' || e.key === ' ') && e.target.closest?.('.node, .bin, .map-link')) { e.preventDefault(); e.target.closest('.node, .bin, .map-link').dispatchEvent(new MouseEvent('click', { bubbles: true })); return; }
  if (e.key === '?') $('help').showModal();
  else if (/^[1-7]$/.test(e.key)) selectTab(TABS[Number(e.key) - 1]);
  else if (e.key === '/') { e.preventDefault(); selectTab('events'); $('query').focus(); }
  else if (e.key === 'j' || e.key === 'k') {
    const { filter, search } = findingScope();
    const next = stepFinding(state.findings, state.verdicts, filter, state.openFinding, e.key === 'j' ? 1 : -1, search);
    if (next) openFinding(next.id);
  }
  else if (state.openFinding && 'cbu'.includes(e.key)) setVerdict({ c: 'confirmed', b: 'benign', u: '' }[e.key]);
});
$('helpBtn').onclick = () => $('help').showModal();
const syncTheme = () => { const light = document.documentElement.dataset.theme === 'light'; $('themeBtn').textContent = light ? '☾' : '☀'; $('themeBtn').setAttribute('aria-label', `Switch to ${light ? 'dark' : 'light'} theme`); };
$('themeBtn').onclick = () => { const t = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light'; document.documentElement.dataset.theme = t; try { localStorage.setItem('signal.theme', t); } catch {} syncTheme(); };
syncTheme();
applyView();

// ---------- export, redaction, indicators ----------
const caseData = () => ({ name: $('caseName').value || 'Untitled case', cfg: state.analysisInput.cfg, events: state.events, unparsed: state.unparsed, lines: state.lines, findings: state.findings, storylines: state.storylines, plan: state.plan, verdicts: state.verdicts, notes: state.notes, caseNotes: state.caseNotes, listed: state.badList?.size || 0, log: state.analysisInput.raw, baseline: state.analysisInput.baseline, badList: state.analysisInput.badList, ai: state.ai });
const slug = () => exportCaseName($('caseName').value).filename;

const redactor = () => makeRedactor([...state.events, ...(state.baselineParsed?.events || [])], [...state.lines, ...(state.baselineParsed?.lines || [])]);
// A share preview is a snapshot of this investigation, even if the desktop
// watch refreshes the open case or its verdicts while the dialog is open.
let pendingSummary = null, summaryAttempt = 0, summaryWriting = false;
function summaryStatus(text = '') {
  $('summaryStatus').textContent = text; $('summaryStatus').hidden = !text;
}
function renderSummaryPreview() {
  if (!pendingSummary) return;
  ++summaryAttempt;
  $('summaryPreview').value = $('summaryRedact').checked ? pendingSummary.redacted : pendingSummary.original;
  $('summaryCopy').disabled = summaryWriting; summaryStatus();
}
function openSummaryCopy() {
  $('summaryRedact').checked = true; $('summaryRedact').disabled = false;
  try { pendingSummary = summaryCopies(caseData(), redactor()); renderSummaryPreview(); }
  catch {
    pendingSummary = null; ++summaryAttempt; $('summaryPreview').value = '';
    $('summaryRedact').disabled = true; $('summaryCopy').disabled = true;
    summaryStatus('Could not prepare a private summary. Try a smaller case.');
  }
  $('summaryDlg').showModal();
}
$('summaryRedact').onchange = renderSummaryPreview;
$('summaryCopy').onclick = async () => {
  const snapshot = pendingSummary, attempt = ++summaryAttempt;
  if (!snapshot || summaryWriting) return;
  const preview = $('summaryPreview'), button = $('summaryCopy'), text = preview.value;
  summaryWriting = true; button.disabled = true; $('summaryRedact').disabled = true;
  let clipboard; try { clipboard = navigator.clipboard; } catch {}
  const copied = await copyRawLine(text, clipboard);
  summaryWriting = false;
  if (pendingSummary && $('summaryDlg').open) { button.disabled = false; $('summaryRedact').disabled = false; }
  if (pendingSummary !== snapshot || summaryAttempt !== attempt || !$('summaryDlg').open) return;
  if (copied) summaryStatus('Copied ✓');
  else {
    preview.focus(); preview.select();
    summaryStatus('Clipboard unavailable. Copy the selected text manually.');
  }
};
$('summaryClose').onclick = () => $('summaryDlg').close();
$('summaryDlg').addEventListener('close', () => {
  pendingSummary = null; ++summaryAttempt; $('summaryPreview').value = ''; summaryStatus();
  $('copySummary')?.focus({ preventScroll: true });
});

// Snapshot the exact selected lines and case-wide aliases before showing the chooser.
let pendingEvidence = null;
function openEvidenceExport(f) {
  openReviewEvidenceExport(f.evidence, `signal-finding-${state.findings.indexOf(f) + 1}-evidence`, 'supporting');
}
function openReviewEvidenceExport(evidence, name, kind, redactedName = name) {
  if (!evidence.length) return;
  pendingEvidence = {
    name, redactedName,
    evidence: [...evidence],
    events: [...state.events, ...(state.baselineParsed?.events || [])],
    lines: [...state.lines, ...(state.baselineParsed?.lines || [])]
  };
  $('findingEvidenceCount').textContent = `${evidence.length} ${kind} log line${evidence.length === 1 ? '' : 's'}`;
  $('findingEvidenceForm').querySelector('[name="redact"]').checked = true;
  $('findingEvidenceDlg').returnValue = '';
  $('findingEvidenceDlg').showModal();
}
$('findingEvidenceDlg').addEventListener('close', () => {
  const proof = pendingEvidence; pendingEvidence = null;
  if (!proof || $('findingEvidenceDlg').returnValue !== 'go') return;
  const redact = new FormData($('findingEvidenceForm')).has('redact');
  const fn = redact ? makeRedactor(proof.events, proof.lines) : s => s;
  const file = reviewEvidenceFile(proof, redact, fn);
  download(file.filename, file.text, 'text/plain;charset=utf-8');
});
const indicators = (includeBenign = false) => extractIndicators(state.findings, state.verdicts, includeBenign);
const iocText = ioc => Object.entries(ioc).filter(([, v]) => v.length).map(([k, v]) => `# ${k}\n${v.join('\n')}`).join('\n\n') + '\n';

let pendingExport = null;
const BENIGN_FORMATS = new Set(['print', 'md', 'csv', 'matches', 'nav']);
const syncExport = () => {
  const picked = $('exportForm').querySelector('[name="fmt"]:checked');
  $('exportGo').textContent = picked.value === 'print' ? 'Print or save PDF' : 'Download';
  const matches = picked.value === 'matches' || picked.value === 'raw-matches';
  const extras=pendingExport?[['baseline','baseline'],['badList','known-bad list']].filter(([k])=>pendingExport.c[k]?.trim()).map(([,label])=>label):[];
  const redact=$('exportForm').querySelector('[name=redact]').checked, include=$('exportInputs').querySelector('[name=inputs]');
  const canInclude=picked.value==='json'&&extras.length>0&&!redact;
  $('exportInputs').hidden=!canInclude;include.disabled=!canInclude;
  if(!canInclude)include.checked=false;
  $('exportInputsText').textContent=`Include original ${extras.join(' and ')}`;
  if (pendingExport) {
    const count=matches?pendingExport.filtered?.events.length??0:pendingExport.c.lines.length;
    $('exportScope').textContent=`Snapshot: ${count.toLocaleString()} ${matches?'matching ':''}line${count===1?'':'s'}${picked.value==='json'&&extras.length&&redact?` · ${extras.join(' and ')} omitted in redacted copy`:''}`;
  }
  const harmless = pendingExport?.c.findings.filter(f => pendingExport.c.verdicts[f.id] === 'benign').length || 0;
  $('exportBenign').hidden = !harmless || !BENIGN_FORMATS.has(picked.value);
  $('exportBenign').querySelector('[name=benign]').disabled = !BENIGN_FORMATS.has(picked.value);
  if ($('exportMore').contains(picked)) $('exportMore').open = true;
};
$('exportForm').addEventListener('change', syncExport);
$('exportBtn').onclick = () => {
  // Finish any pending input debounce before capturing the visible selection.
  const inEvents = !$('view-events').hidden;
  if (inEvents && state.query !== $('query').value) {
    clearTimeout(qTimer); state.query = $('query').value; state.eventPage = 0; renderEvents(); resetTableScroll();
  }
  const { tr, finding, rows } = inEvents ? eventSelection() : { rows: [] };
  const available = inEvents && eventFiltersActive(state.query, tr, finding) && rows.length > 0;
  const option = $('exportMatchesOption');
  option.hidden = !available; $('exportMatches').disabled = !available;
  $('exportRawMatchesOption').hidden = !available; $('exportRawMatches').disabled = !available;
  $('exportMatchesCount').textContent = rows.length.toLocaleString();
  if (!available && ($('exportMatches').checked || $('exportRawMatches').checked)) $('exportForm').querySelector('[value="print"]').checked = true;
  // Capture the whole investigation and any filtered rows at the same instant.
  // A desktop recheck cannot swap evidence, names or reviews behind the chooser.
  const c = snapshotCase(caseData());
  pendingExport = {
    c, filtered: available ? { events: [...rows], findings: c.findings, verdicts: c.verdicts } : null,
    events: [...c.events, ...(state.baselineParsed?.events || [])],
    lines: [...c.lines, ...(state.baselineParsed?.lines || [])],
    analysis: state.analysisInput, triage: state.triage, revision: state.triage?.revision || 0
  };
  const harmless = c.findings.filter(f => c.verdicts[f.id] === 'benign').length;
  $('exportBenignText').textContent = `Include the ${harmless} you marked ${simple ? 'harmless' : 'benign'}`;
  $('exportBenign').querySelector('[name=benign]').checked = false;
  $('exportInputs').querySelector('[name=inputs]').checked=false;
  syncExport();
  $('exportDlg').returnValue = '';
  $('exportDlg').showModal();
};
$('exportDlg').addEventListener('close', () => {
  const snapshot = pendingExport; pendingExport = null; $('exportScope').textContent = '';
  if (!snapshot || $('exportDlg').returnValue !== 'go') return;
  const fd = new FormData($('exportForm')); const fmt = fd.get('fmt'), redact = fd.has('redact'), keepBenign = fmt === 'json' || BENIGN_FORMATS.has(fmt) && fd.has('benign');
  const { title, filename } = exportCaseName(snapshot.c.name, redact);
  const fn = redact ? makeRedactor(snapshot.events, snapshot.lines) : s => s;
  if (fmt === 'matches' || fmt === 'raw-matches') {
    const c = snapshot.filtered;
    if (!c) return; // Never substitute the complete case for an unavailable selection.
    if (fmt === 'raw-matches') {
      download(`${filename}-matches.txt`, numberedLogText(c.events, fn), 'text/plain;charset=utf-8');
      return;
    }
    if (!keepBenign) c.findings = c.findings.filter(f => c.verdicts[f.id] !== 'benign');
    download(`${filename}-matches.csv`, toCSV(c, fn, snapshot.c), 'text/csv');
    return;
  }
  const c = exportFindingScope({ ...snapshot.c, name: title }, keepBenign);
  if (fmt === 'md') download(`${filename}.md`, toMarkdown(c, fn), 'text/markdown');
  else if (fmt === 'json') {
    const { log, ...rest } = JSON.parse(toJSON(c, { redacted: redact, includeInputs: fd.has('inputs') }));
    download(`${filename}.json`, JSON.stringify({ ...redactDeep(rest, fn), log: redactInputLog(log, fn) }, null, 2), 'application/json');
  }
  else if (fmt === 'png') drawPicture(c, fn).then(png => download(`${filename}.png`, png, 'image/png'), () => alert('Your browser couldn\'t make the picture. Try the report.'));
  else if (fmt === 'print') printHTML(toHTML(c, toMarkdown(c, fn)));
  else if (fmt === 'nav') download(`${filename}-attack-layer.json`, JSON.stringify(toNavigator(c, fn), null, 2), 'application/json');
  else if (fmt === 'csv') download(`${filename}-timeline.csv`, toCSV(c, fn), 'text/csv');
  else download(`${filename}-indicators.txt`, fn(iocText(extractIndicators(c.findings, c.verdicts))), 'text/plain');
  // Sharing a partial artifact isn't saving the whole case. Neither is
  // opening a print dialog, or downloading an older snapshot after a recheck.
  if (isCaseExport(fmt) && currentExport(state.triage, snapshot, state.analysisInput)) {
    state.triage.saved = true;
    queueMicrotask(renderTriage);
  }
});
function printHTML(html) {
  const f = document.createElement('iframe'); f.className = 'print-frame'; f.setAttribute('aria-hidden', 'true'); f.srcdoc = html;
  f.onload = () => { f.contentWindow.focus(); f.contentWindow.print(); setTimeout(() => f.remove(), 60000); };
  document.body.append(f);
}

// ---------- saved cases (opt-in, this browser only) ----------
const CASES_KEY = 'signal.cases.v1';
function readCases() {
  const cases = JSON.parse(localStorage.getItem(CASES_KEY) ?? '[]');
  if (!Array.isArray(cases) || cases.some(c => !c || typeof c !== 'object' || Array.isArray(c))) throw Error('Invalid saved cases');
  return cases;
}
const loadCases = () => { try { return readCases(); } catch { return []; } };
function renderSaveConflict() {
  const status = $('saveNotice');
  const why = state.caseSaveConflict;
  const text = why === 'changed' ? 'The saved case changed. Save a copy to keep this version.'
    : why === 'removed' ? 'The saved case was removed. Save a copy to keep this version.'
      : why === 'unavailable' ? 'Saved cases could not be read. Export JSON to keep your work.' : '';
  status.hidden = !text;
  status.textContent = text;
}
function setSaveConflict(conflict) {
  if (conflict && state.caseSaveConflict !== conflict && state.triage) {
    state.triage.saved = false;
    syncExitWarning();
    if (!$('workspace').hidden) renderTriage();
  }
  state.caseSaveConflict = conflict;
  renderSaveConflict();
}
function syncSavedCase(cases) {
  const conflict = savedCaseConflict(cases, state.caseId, state.caseSnapshot);
  setSaveConflict(conflict);
  return conflict;
}
function saveCase(copy = false) {
  const { raw, baseline, badList, scenario, own } = state.analysisInput;
  // Keep input limitations with the saved evidence, not just the current view.
  const data = { name: $('caseName').value || 'Untitled case', raw, baseline, badList, inputNotice: state.inputNotice || '', verdicts: state.verdicts, notes: state.notes, plan: state.plan, planProofs: planCompletionProofs(state.storylines, state.plan), caseNotes: state.caseNotes, reviewProofs: reviewProofs(state.findings, state.verdicts, false, raw), scenario, own, lines: state.lines.length, findings: state.findings.length };
  let existing;
  try { existing = readCases(); }
  catch { setSaveConflict('unavailable'); return; }
  if (!copy && syncSavedCase(existing)) { $('saveCaseCopy').focus({ preventScroll: true }); renderSaved(existing); return; }
  const { id, cases } = copy ? copySavedCase(existing, data, Date.now(), state.caseId) : upsertSavedCase(existing, state.caseId, data);
  try {
    localStorage.setItem(CASES_KEY, JSON.stringify(cases));
    const saved = cases.find(c => c.id === id);
    state.caseId = id;
    state.caseSnapshot = savedCaseSnapshot(saved);
    setSaveConflict(null);
    if (copy) $('caseName').value = saved.name;
    $('saveCaseCopy').hidden = false;
    if (state.triage) state.triage.saved = true;
    renderTriage(); flash($(copy ? 'saveCaseCopy' : 'saveCase'), 'Saved ✓');
  }
  catch { alert('This case is too large for browser storage. Export it as JSON instead.'); }
  renderSaved();
}
function flash(btn, text) { const o = btn.textContent, had = document.activeElement === btn; btn.textContent = text; btn.disabled = true; setTimeout(() => { btn.textContent = o; btn.disabled = false; if (had && document.activeElement === document.body) btn.focus({ preventScroll: true }); }, 1400); }
function openCase(c, fromImport = false) {
  if (!c) return;
  // Validate before touching the intake, canceling queued imports or asking
  // to replace the existing investigation. A rejected file is not a new case.
  const reject = message => {
    if (fromImport) importNotes.push(message);
    else alert(message);
  };
  if (typeof c.raw !== 'string' || !c.raw.trim()) return reject('This case has no log text.');
  if (c.baseline != null && typeof c.baseline !== 'string') return reject('This case has invalid baseline logs.');
  // Match the newline normalization of the textareas used by analyze.
  const normalized = value => value.replace(/\r\n?/g, '\n');
  const preparedInputs = prepareAnalysisInputs(normalized(c.raw), normalized(c.baseline || ''));
  if (preparedInputs.problem) return reject(inputLimitMessage(preparedInputs.problem));
  if (!preparedInputs.ready.text.trim()) return reject('This case has no log text.');
  // Back preserves the open case. Opening a stored or imported case replaces it.
  if (caseReplacementNeedsWarning(state.routeId, state.triage, state.linked) &&
      !confirm("This case isn't saved. Open another case anyway?")) {
    if (fromImport) importNotes.push('Case not opened.');
    return;
  }
  const canceled = canceledNotice(Math.max(0, cancelImports() - (fromImport ? 1 : 0)));
  state.desk = false; state.own = c.own === true;
  logs.value = c.raw; $('baselineLogs').value = c.baseline || ''; updateBaselineCount(); setBadList(c.badList || ''); updateCount(); state.scenario = SCENARIOS.find(s => s.id === c.scenario) || null; $('caseName').value = c.name || 'Untitled case';
  if (!analyze({ preparedInputs })) return;
  state.inputNotice = [typeof c.inputNotice === 'string' ? c.inputNotice : '', canceled].filter(Boolean).join(' ');
  state.caseId = c.id || null; state.caseSnapshot = state.caseId === null ? null : savedCaseSnapshot(c); state.caseSaveConflict = null; state.verdicts = c.verdicts || {}; state.notes = c.notes || {}; state.caseNotes = c.caseNotes || '';
  // Older saves without proof cannot carry their decisions into a new analysis.
  const checked = recheckVerdicts(state.findings, state.verdicts,
    c.reviewProofs && typeof c.reviewProofs === 'object' ? c.reviewProofs : {}, c.reviewRaw === true);
  state.verdicts = checked.verdicts; state.reviewNotice = checked.cleared;
  state.storylines = reviewedStorylines(state.findings, state.events, state.analysisInput.cfg, state.verdicts);
  const plan = recheckPlanCompletions(state.storylines, c.plan, c.planProofs);
  state.plan = plan.plan; state.planNotice = plan.cleared;
  if (c.importedNotes?.length) {
    const current = new Set(state.findings.map(f => f.id));
    const missing = c.importedNotes.filter(n => !current.has(n.id));
    if (missing.length) state.caseNotes = [state.caseNotes, 'Notes from earlier findings:', ...missing.map(n => `${n.title}: ${n.note}`)].filter(Boolean).join('\n\n');
  }
  // A local case reopened without changed or rejected proof still has a save.
  // Imported files are not browser saves. Changed reviews need another save.
  if (state.caseId && !checked.cleared && !plan.cleared && c.findings === state.findings.length) state.triage.saved = true;
  renderAll();
}
let savedSummaries = [], savedReviewOnly = false;
function renderSavedMatches(focused = document.activeElement) {
  const query = $('savedSearch').value;
  const cases = filterSavedCases(savedSummaries, query, savedReviewOnly);
  const mixed = savedSummaries.some(c => c.needsReview) && savedSummaries.some(c => !c.needsReview);
  const toggle = $('savedReviewOnly');
  const hideSearch = savedSummaries.length < 2 && !query && !savedReviewOnly;
  $('savedSearchRow').hidden = hideSearch;
  toggle.hidden = !mixed && !savedReviewOnly;
  toggle.setAttribute('aria-pressed', String(savedReviewOnly));
  $('savedSearchCount').textContent = query.trim() || savedReviewOnly ? `${cases.length} of ${savedSummaries.length}` : '';
  $('savedList').innerHTML = cases.length ? cases.map(c => `
    <div class="saved-case"><button class="link" data-open-case="${esc(c.id)}"><strong>${esc(c.name || 'Untitled case')}</strong></button><span class="muted small">${new Date(c.saved).toLocaleString()} · ${esc(c.lines)} lines · ${c.findings === null ? 'Review status unknown' : `${c.reviewed}/${c.findings} reviewed`}</span><button class="ghost small" data-delete-case="${esc(c.id)}" aria-label="Delete ${esc(c.name || 'Untitled case')}">Delete</button></div>`).join('') : '<p class="muted small">No matching cases.</p>';
  if (hideSearch && (focused === $('savedSearch') || focused === toggle)) ($('savedList').querySelector('[data-open-case]') || logs).focus({ preventScroll: true });
  else if (toggle.hidden && focused === toggle) $('savedSearch').focus();
  else if (focused?.matches('[data-open-case],[data-delete-case]')) {
    const attr = focused.hasAttribute('data-open-case') ? 'data-open-case' : 'data-delete-case';
    const same = [...$('savedList').querySelectorAll('[' + attr + ']')].find(el => el.getAttribute(attr) === focused.getAttribute(attr));
    (same || ($('savedCases').hidden ? logs : hideSearch ? $('savedList').querySelector('[data-open-case]') || logs : $('savedSearch'))).focus({ preventScroll: true });
  }
}
function renderSaved(cases = loadCases()) {
  const focused = document.activeElement;
  // Keep only the small list fields for searching. Do not parse saved logs on every keystroke.
  savedSummaries = cases.map(savedCaseSummary);
  $('savedCases').hidden = !savedSummaries.length;
  if (!savedSummaries.length) { $('savedSearch').value = ''; savedReviewOnly = false; }
  renderSavedMatches(focused);
}
$('savedSearch').addEventListener('input', () => renderSavedMatches());
// Keyboard browsing follows only the visible, filtered case list. Opening a
// single result uses the same replacement warning as its ordinary button.
function savedCaseButtons() { return [...$('savedList').querySelectorAll('[data-open-case]')]; }
$('savedSearch').addEventListener('keydown', e => {
  if (e.isComposing || e.ctrlKey || e.altKey || e.metaKey || e.shiftKey) return;
  const buttons = savedCaseButtons();
  if (!buttons.length) return;
  if (e.key === 'Enter' && buttons.length === 1) {
    e.preventDefault(); buttons[0].click();
  } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault(); buttons[e.key === 'ArrowDown' ? 0 : buttons.length - 1].focus();
  }
});
$('savedList').addEventListener('keydown', e => {
  if (e.isComposing || e.ctrlKey || e.altKey || e.metaKey || e.shiftKey || !e.target.matches('[data-open-case]')) return;
  const buttons = savedCaseButtons(), i = buttons.indexOf(e.target);
  if (i < 0) return;
  if (e.key === 'Escape' && !$('savedSearchRow').hidden) {
    e.preventDefault(); $('savedSearch').focus(); return;
  }
  const next = e.key === 'ArrowDown' ? Math.min(i + 1, buttons.length - 1)
    : e.key === 'ArrowUp' ? Math.max(i - 1, 0)
    : e.key === 'Home' ? 0 : e.key === 'End' ? buttons.length - 1 : -1;
  if (next >= 0) { e.preventDefault(); buttons[next].focus(); }
});
$('savedReviewOnly').onclick = () => { savedReviewOnly = !savedReviewOnly; renderSavedMatches(); };
$('saveCase').onclick = () => saveCase();
$('saveCaseCopy').onclick = () => saveCase(true);
$('savedCases').addEventListener('click', e => {
  const o = e.target.closest('[data-open-case]'), d = e.target.closest('[data-delete-case]');
  if (o) {
    openCase(loadCases().find(c => c.id === o.dataset.openCase));
    if (e.detail === 0 && !$('workspace').hidden) $('tab-overview').focus({ preventScroll: true });
  }
  if (d) {
    try {
      const c = readCases().find(x => x.id === d.dataset.deleteCase);
      if (!c || !confirm(`Delete "${c.name}" from this browser? This cannot be undone.`)) return;
      const latest = readCases();
      if (savedCaseConflict(latest, c.id, savedCaseSnapshot(c))) {
        renderSaved(latest);
        alert('The saved case changed. Check the list before deleting it.');
        return;
      }
      const remaining = latest.filter(x => x.id !== c.id);
      localStorage.setItem(CASES_KEY, JSON.stringify(remaining));
      syncSavedCase(remaining);
      renderSaved(remaining);
    } catch { alert('The saved case could not be deleted.'); }
  }
});
window.addEventListener('storage', e => {
  if ((e.key !== CASES_KEY && e.key !== null) || e.storageArea !== localStorage) return;
  try {
    const latest = readCases();
    syncSavedCase(latest);
    renderSaved(latest);
  } catch { if (state.caseId !== null) setSaveConflict('unavailable'); }
});

// ---------- rules view ----------
$('tacticSelect').innerHTML = TACTICS.map(t => `<option>${t}</option>`).join('');
function labPreview(rule) {
  const row = labRow(rule, state.cfg), v = labVerdict(row);
  return `<br><span class="lab-line">Training data: ${row.map(c => `<span class="lab-chip ${c.n ? (c.harmless ? 'fp' : 'hit') : ''}" title="${esc(labData().find(s => s.id === c.id).title)}">${esc(c.id)} ${c.n ?? '!'}</span>`).join('')}</span> <span class="muted">${esc(v.text)}.</span>`;
}
let labReviewOnly = false;
function renderLab() {
  const box = $('labBox'); if (!box.open) { box.ontoggle = () => box.open && renderLab(); return; }
  const data = labData();
  const rules = [...RULES, ...state.custom.map(d => { try { return customRule(d); } catch { return null; } }).filter(Boolean)];
  const rows = rules.map(r => ({ r, row: labRow(r, state.cfg) }));
  $('lab').innerHTML = `<p class="muted small">Each cell counts the findings a rule produces on one scenario with your current thresholds. Attack scenarios should light up; the harmless scenario is the false-positive check, so anything there needs a reason. Rules that never fire may be broken, or may simply need data the scenarios don't include.</p>
    <div class="row lab-controls"><button class="secondary small order-toggle" type="button" id="labReviewOnly" aria-pressed="false">Needs review</button><span class="muted small" id="labRuleCount" role="status"></span></div>
    <div class="lab-wrap"><table class="lab-table"><thead><tr><th>Rule</th>${data.map(s => `<th class="${s.harmless ? 'harmless' : ''}" title="${esc(s.title)}">${esc(s.id)}</th>`).join('')}<th>Verdict</th></tr></thead><tbody>
    ${rows.map(({ r, row }) => { const v = labVerdict(row); return `<tr class="${r.custom ? 'custom' : ''}" data-lab-review="${labNeedsReview(v)}"><th scope="row">${esc(r.name)}${r.custom ? ' <span class="pill">yours</span>' : ''}</th>${row.map(c => `<td class="${c.n ? (c.harmless ? 'fp' : 'hit') : ''}" title="${esc(c.keys.join(', '))}">${c.n ?? '!'}</td>`).join('')}<td class="small ${v.falsePositives ? 'warn' : v.attacks ? '' : 'muted'}">${esc(v.text)}</td></tr>`; }).join('')}
    </tbody></table></div>`;
  const review = $('labReviewOnly');
  const rendered = [...$('lab').querySelectorAll('[data-lab-review]')];
  const sync = () => {
    review.setAttribute('aria-pressed', String(labReviewOnly));
    let visible = 0;
    for (const row of rendered) {
      row.hidden = labReviewOnly && row.dataset.labReview !== 'true';
      if (!row.hidden) visible++;
    }
    $('labRuleCount').textContent = labReviewOnly ? `${visible} of ${rendered.length} rules` : `${rendered.length} rules`;
  };
  review.onclick = () => { labReviewOnly = !labReviewOnly; sync(); };
  sync();
}

function showSigma(def) {
  if (!def) return;
  const { yaml, warnings } = toSigma(def, compile(def.query).terms);
  $('sigmaOut').textContent = yaml;
  $('sigmaWarn').innerHTML = warnings.map(w => `<li>${esc(w)}</li>`).join('');
  $('sigmaCopy').onclick = async () => { try { await navigator.clipboard.writeText(yaml); $('sigmaCopy').textContent = 'Copied'; setTimeout(() => $('sigmaCopy').textContent = 'Copy', 1500); } catch { $('sigmaCopy').textContent = 'Select and copy'; } };
  $('sigmaDl').onclick = () => download(`${(def.name || 'signal-rule').toLowerCase().replace(/[^a-z0-9]+/g, '-')}.yml`, yaml, 'application/yaml');
  $('sigmaClose').onclick = () => $('sigmaDlg').close();
  $('sigmaDlg').showModal();
}

function renderRules() {
  renderLab();
  const count = id => state.findings.filter(f => f.rule.id === id).length;
  $('ruleCatalog').innerHTML = RULES.map(r => `<div class="rule-item"><label class="check"><input type="checkbox" data-rule="${r.id}" ${state.enabled[r.id] === false ? '' : 'checked'}> <strong>${esc(r.name)}</strong></label>
    <span class="muted small">${esc(r.logic(state.cfg))}</span><span class="small"><a href="https://attack.mitre.org/techniques/${r.attack.id.replace('.', '/')}/" target="_blank" rel="noopener">${r.attack.id}</a> · ${esc(r.attack.tactic)} · ${sevBadge(r.severity)} · <b>${count(r.id)}</b> hit${count(r.id) === 1 ? '' : 's'}</span></div>`).join('');
  $('customList').innerHTML = state.custom.length ? `<h2 class="section">Your rules</h2><div class="panel">${state.custom.map(d => { const r = customRule(d); return `<div class="rule-item"><label class="check"><input type="checkbox" data-rule="${r.id}" ${state.enabled[r.id] === false ? '' : 'checked'}> <strong>${esc(r.name)}</strong></label><span class="muted small mono">${d.sigma ? (r.error ? '<span class="sigma-err">✕ ' + esc(r.error) + '</span>' : 'Sigma · ' + esc(r.notes.join(' · '))) : esc(d.query)}</span><span class="small">${d.sigma ? esc(r.attack.id) + ' · ' + esc(r.attack.tactic) : esc(r.logic())} · ${sevBadge(r.severity)} · <b>${count(r.id)}</b> hits${d.sigma ? '' : ` <button class="link" data-to-sigma="${esc(d.id)}">Sigma ↗</button>`} <button class="link" data-del-rule="${esc(d.id)}">Delete</button></span></div>`; }).join('')}</div>` : '';
}
const form = $('ruleForm');
form.addEventListener('input', () => {
  const q = form.query.value.trim(); if (!q) { $('rulePreview').textContent = 'Type a query to preview matches.'; return; }
  const m = compile(q); const n = state.events.filter(m).length;
  const f = Object.fromEntries(new FormData(form));
  const draft = customRule({ id: 'draft', name: f.name || 'Draft', query: q, groupBy: f.groupBy, threshold: Math.max(1, parseInt(f.threshold, 10) || 1), windowMin: Math.max(0, parseInt(f.windowMin, 10) || 0) });
  $('rulePreview').innerHTML = esc(`${n} event${n === 1 ? '' : 's'} in this case match${n === 1 ? 'es' : ''}.` + (m.unknownFields.length ? ` Unknown field: ${m.unknownFields.join(', ')}.` : '')) + labPreview(draft);
});
form.addEventListener('submit', e => {
  e.preventDefault(); const f = Object.fromEntries(new FormData(form));
  state.custom.push({ id: Date.now().toString(36), name: f.name.trim(), query: f.query.trim(), groupBy: f.groupBy, threshold: Math.max(1, parseInt(f.threshold, 10) || 1), windowMin: Math.max(0, parseInt(f.windowMin, 10) || 0), severity: Number(f.severity), tactic: f.tactic, technique: f.technique.trim() || undefined });
  saveSettings(); form.reset(); $('rulePreview').textContent = 'Rule added.'; analyze({ keepView: true }); selectTab('rules');
});
const SIGMA_EXAMPLE = `title: Remote script download with sudo
id: 6f2c1d7e-signal-example
status: experimental
description: A privileged command downloads content from a remote URL
level: high
tags:
  - attack.execution
  - attack.t1105
logsource:
  product: linux
  service: sudo
detection:
  selection:
    CommandLine|contains:
      - 'curl '
      - 'wget '
  filter_admin:
    User: admin
  condition: selection and not filter_admin
falsepositives:
  - Package or installer scripts run by administrators`;
$('sigmaExample').onclick = () => { $('sigmaText').value = SIGMA_EXAMPLE; $('sigmaText').dispatchEvent(new Event('input')); };
$('sigmaText').addEventListener('input', () => {
  const y = $('sigmaText').value.trim(); if (!y) return;
  try { const c = compileSigma(y); const n = state.events.filter(c.match).length;
    $('sigmaPreview').innerHTML = `<strong>${esc(c.meta.title)}</strong> · ${sevBadge(c.meta.severity)} · ${esc(c.meta.technique || 'no ATT&CK tag')} · <b>${n}</b> matching event${n === 1 ? '' : 's'} in this case<br><span class="mono">${esc(c.notes.join(' · '))}</span>${labPreview(customRule({ id: 'draft', sigma: y }))}`;
  } catch (err) { $('sigmaPreview').innerHTML = `<span class="sigma-err">✕ ${esc(err.message)}</span>`; }
});
$('sigmaForm').addEventListener('submit', e => {
  e.preventDefault(); const y = $('sigmaText').value.trim(); if (!y) return;
  try { const c = compileSigma(y); state.custom.push({ id: Date.now().toString(36), name: c.meta.title, sigma: y }); saveSettings(); $('sigmaText').value = ''; $('sigmaPreview').textContent = `Imported "${c.meta.title}".`; analyze({ keepView: true }); selectTab('rules'); }
  catch (err) { $('sigmaPreview').innerHTML = `<span class="sigma-err">✕ ${esc(err.message)}</span>`; }
});
$('view-rules').addEventListener('click', e => { const d = e.target.closest('[data-del-rule]'); if (d && confirm('Delete this rule?')) { state.custom = state.custom.filter(r => r.id !== d.dataset.delRule); saveSettings(); analyze({ keepView: true }); } });

// ---------- boot ----------
loadSettings(); renderSettings(); updateCount(); renderSaved();
const deskKey = desktopKey();
if (deskKey) startDesktop({
  key: deskKey, $, esc, findings: () => state.findings,
  canStart: () => !$('intake').hidden && !logs.value.trim() && !importQueue.pending(),
  isCurrent: set => { if (set !== undefined) state.desk = set; return Boolean(state.desk); },
  // A quiet recheck keeps their place, and waits if they're in the middle of typing.
  load(text, quiet) {
    if (quiet && text === state.deskText) return 'same';
    if (quiet && (importQueue.pending() || document.activeElement?.matches('textarea, input:not([type=checkbox])'))) return 'editing';
    // Check the prepared input before altering the open case or its raw text.
    const count = countLogLines(prepare(text).text, 100000);
    if (count > 100000) return 'too-large';
    if (!count) return 'empty';
    const inputNotice = canceledNotice(cancelImports());
    state.deskText = logs.value = text; if (!quiet) { $('baselineLogs').value = ''; updateBaselineCount(); $('caseName').value = 'My computer'; state.caseId = state.caseSnapshot = state.caseSaveConflict = null; }
    updateCount(); state.scenario = null; state.own = state.desk = true; analyze({ keepView: quiet, stay: quiet, inputNotice });
    return 'shown';
  }
});
routes.start();
