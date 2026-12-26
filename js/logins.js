import { exactEntityQuery, clockGroup } from './query.js';
import { shortName } from './path.js';

// "Who logged in": every account that got in, so the person who knows them can spot a stranger. No DOM.
/** The log lines behind findings worth checking. */
const flaggedLines = (findings, verdicts) => new Set(findings.filter(f => f.severity >= 2 && verdicts[f.id] !== 'benign').flatMap(f => f.evidence.map(e => e.n)));
/**
 * One row per account: how often it logged in, from where, and whether a finding points at one of those logins.
 * Accounts and addresses behind a finding come first, then the busiest.
 */
export function whoLoggedIn(events, findings = [], verdicts = {}) {
  const flagged = flaggedLines(findings, verdicts);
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

const ASKED = 3;
/** When and where one login was, as its owner would say it. */
function momentOf(e) {
  const clock = clockGroup(e.time), date = new Date(e.time.time), where = e.host || e.fields?.app;
  const day = date.toLocaleString('en-US', { timeZone: 'UTC', month: 'long', day: 'numeric', ...(clock === 'yearless' ? {} : { year: 'numeric' }) });
  return { where: where ? ` to ${where}` : '', when: `${day} at ${date.toISOString().slice(11, 16)}${clock === 'abs' ? ' UTC' : ''}` };
}
/**
 * What to ask an account's owner: did you make its flagged logins, the first from each address?
 * Null when the log has no name or time to ask about.
 */
export function ownerQuestion(user, events, findings, verdicts = {}) {
  if (!user) return null;
  const flagged = flaggedLines(findings, verdicts), firsts = new Map();
  for (const e of events) if (e.type === 'Successful login' && e.user === user && flagged.has(e.n) && clockGroup(e.time) && !firsts.has(e.src)) firsts.set(e.src, momentOf(e));
  const logins = [...firsts.values()].slice(0, ASKED), name = shortName(user), last = "Please don't tell me your password.";
  if (!logins.length) return null;
  if (logins.length === 1) return `Did you log in${logins[0].where} as ${name} on ${logins[0].when}? If so, where were you? ${last}`;
  return `Did you log in as ${name} each of these times?\n${logins.map(l => `- ${l.when}${l.where}`).join('\n')}\nIf so, where were you each time? ${last}`;
}
