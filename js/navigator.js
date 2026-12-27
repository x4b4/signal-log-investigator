// MITRE's ATT&CK Navigator is a free map of attack techniques. This writes a case, or
// everything Signal can look for, as a layer file (format 4.5) that opens in it.
import { SEVERITY } from './rules.js';

// Signal's rules use ATT&CK 18's names. Version 19 replaced "Defense Evasion", so say which one this is.
const VERSIONS = { attack: '18', navigator: '5.0.0', layer: '4.5' };
const ID = /^T\d{4}(\.\d{3})?$/;
const FOUND = ['#dfe6ee', '#cfe0f5', '#ffe08a', '#ffb070', '#f58a86']; // by severity; all dark-text friendly
const WATCHED = '#dcefd0', OFF = '#e6e6e6', BENIGN = '#eceff3';
export const NAVIGATOR_URL = 'https://mitre-attack.github.io/attack-navigator/';

const lines = ev => { const n = ev.map(e => e.n).sort((a, b) => a - b); return `line${n.length === 1 ? '' : 's'} ${n.slice(0, 12).join(', ')}${n.length > 12 ? ` and ${n.length - 12} more` : ''}`; };

/**
 * `rules` is [{ rule, on }] and adds what Signal looked for without finding it. Leave it out for findings only.
 * `fn` redacts. It only sees text that can come from a case, so it can't damage technique IDs.
 */
export function toNavigator({ name, findings, verdicts = {}, rules = null }, fn = s => s) {
  const techs = new Map(), at = id => techs.get(id) ?? techs.set(id, { found: [], on: [], off: [] }).get(id);
  let unmapped = 0;
  for (const f of findings) if (ID.test(f.rule.attack.id)) at(f.rule.attack.id).found.push(f); else unmapped++;
  for (const { rule, on } of rules || []) if (ID.test(rule.attack.id)) at(rule.attack.id)[on ? 'on' : 'off'].push(rule);

  const used = new Set(); let hasBenignOnly = false;
  const techniques = [...techs].sort(([a], [b]) => a.localeCompare(b)).map(([techniqueID, t]) => {
    const base = { techniqueID, enabled: true };
    if (t.found.length) {
      const current = t.found.filter(f => verdicts[f.id] !== 'benign');
      const comment = fn(t.found.map(f => `${f.title} (${SEVERITY[f.severity]}, ${verdicts[f.id] || 'undecided'}): ${lines(f.evidence)}`).join('\n'));
      if (!current.length) { hasBenignOnly = true; return { ...base, color: BENIGN, comment }; }
      const score = Math.max(...current.map(f => f.severity)); used.add(score);
      return { ...base, score, color: FOUND[score], comment };
    }
    return t.on.length ? { ...base, color: WATCHED, comment: fn(`Not found in these logs. Checked by: ${t.on.map(r => r.name).join(', ')}`) }
      : { ...base, color: OFF, comment: fn(`Not checked. Turned off, or needs a baseline or list: ${t.off.map(r => r.name).join(', ')}`) };
  });
  const about = ['Made by Signal. Comments list the log lines behind each technique.',
    rules ? 'A technique that was not found, or is not colored, may still have happened.' : 'Active findings are scored; harmless-only review context is unscored. Anything else may still have happened.',
    ...(unmapped ? [`${unmapped} finding${unmapped === 1 ? ' is' : 's are'} not on the map because the rule has no ATT&CK technique.`] : [])];
  return {
    name: fn(name), versions: VERSIONS, domain: 'enterprise-attack', description: about.join(' '), sorting: 3,
    layout: { layout: 'side', showID: true, showName: true, expandedSubtechniques: 'annotated' },
    techniques, gradient: { colors: [FOUND[0], FOUND[4]], minValue: 0, maxValue: 4 },
    legendItems: [...[...used].sort((a, b) => b - a).map(s => ({ label: `Found: ${SEVERITY[s]}`, color: FOUND[s] })),
      ...(hasBenignOnly ? [{ label: 'Marked harmless', color: BENIGN }] : []),
      ...(rules ? [{ label: 'Checked, not found', color: WATCHED }, { label: 'Not checked', color: OFF }] : [])]
  };
}
