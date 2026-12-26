import { exactEntityQuery } from './query.js';

// "Who logged in": every account that got in, so the person who knows them can spot a stranger. No DOM.
/**
 * One row per account: how often it logged in, from where, and whether a finding points at one of those logins.
 * Accounts and addresses behind a finding come first, then the busiest.
 */
export function whoLoggedIn(events, findings = [], verdicts = {}) {
  const flagged = new Set(findings.filter(f => f.severity >= 2 && verdicts[f.id] !== 'benign').flatMap(f => f.evidence.map(e => e.n)));
  const accounts = new Map();
  for (const e of events) {
    if (e.type !== 'Successful login') continue;
    const user = e.user || '', a = accounts.get(user) || { user, count: 0, sources: new Map(), odd: new Set(), flagged: false };
    a.count++;
    if (e.src) a.sources.set(e.src, (a.sources.get(e.src) || 0) + 1);
    if (flagged.has(e.n)) { a.flagged = true; a.odd.add(e.src); }
    accounts.set(user, a);
  }
  return [...accounts.values()]
    .map(({ odd, ...a }) => ({ ...a, sources: [...a.sources].sort((x, y) => odd.has(y[0]) - odd.has(x[0]) || y[1] - x[1]).map(([src]) => src) }))
    .sort((a, b) => b.flagged - a.flagged || b.count - a.count);
}

/** Open exactly the row's successful logins, including all unnamed accounts. */
export const loginRowQuery = user => `${exactEntityQuery('user', user, true)} ${exactEntityQuery('type', 'Successful login')}`;
