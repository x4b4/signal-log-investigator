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
