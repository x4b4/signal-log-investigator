// Detection lab: run rules against every training scenario, the way a detection engineer
// checks a rule against known-bad and known-good data before trusting it.
import { parseLogs } from './parse.js';
import { DEFAULTS, buildBaseline } from './rules.js';
import { SCENARIOS } from './samples.js';

let cache = null;
/** Parsed scenarios, once. The harmless scenario is the false-positive check. */
export function labData() {
  return cache ??= SCENARIOS.map(s => {
    const events = parseLogs(s.text, { syslogYear: 2026 }).events;
    const baseline = s.baseline ? buildBaseline(parseLogs(s.baseline).events) : null;
    return { id: s.id, title: s.title, harmless: s.id === 'benign', events, baseline };
  });
}

/** Hits per scenario for one rule object (built-in or compiled custom). */
export function labRow(rule, cfg = DEFAULTS) {
  return labData().map(s => {
    let hits = [];
    try { hits = rule.run(s.events, { ...cfg, baseline: s.baseline }) || []; } catch { hits = null; }
    return { id: s.id, harmless: s.harmless, n: hits ? hits.length : null, keys: hits ? hits.map(h => h.key) : [] };
  });
}

/** One-line verdict on a row: does it fire on attacks, and is it quiet on harmless activity? */
export function labVerdict(row) {
  const bad = row.filter(c => !c.harmless && c.n > 0).length, fp = row.find(c => c.harmless)?.n || 0;
  const errors = row.some(c => c.n === null);
  return { attacks: bad, falsePositives: fp, errors,
    text: errors ? 'error while running' : !bad && !fp ? 'never fires on the training data' : !bad ? `fires only on harmless activity (${fp}×)` : `fires in ${bad} attack scenario${bad === 1 ? '' : 's'}${fp ? `, and ${fp}× on harmless activity` : ', quiet on harmless activity'}` };
}

/** Review training errors, harmless hits, or rules not exercised by the attack cases. */
export function labNeedsReview(verdict) {
  return verdict.errors || verdict.falsePositives > 0 || verdict.attacks === 0;
}
