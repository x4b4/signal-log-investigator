// Each investigation gets its own saved case. Only reopening that case can update it.
export function upsertSavedCase(cases, id, data, now = Date.now()) {
  if (id == null) {
    const base = now.toString(36);
    id = base;
    // Two saves in the same millisecond (or a clock change) must not replace a case.
    let suffix = 1;
    while (cases.some(c => c.id === id)) id = base + '-' + suffix++;
  }
  const saved = { ...data, id, saved: now };
  const next = [...cases];
  const i = next.findIndex(c => c.id === id);
  if (i >= 0) next[i] = saved; else next.unshift(saved);
  return { id, cases: next };
}

/** Save the current investigation under a fresh ID without changing any saved case. */
export function copySavedCase(cases, data, now = Date.now()) {
  const names = new Set(cases.map(c => c.name));
  const base = data.name;
  let name = base;
  if (names.has(name)) {
    name = base + ' (copy)';
    let suffix = 2;
    while (names.has(name)) name = base + ' (copy ' + suffix++ + ')';
  }
  return upsertSavedCase(cases, null, { ...data, name }, now);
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
