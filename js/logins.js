import { exactEntityQuery, clockGroup } from './query.js';

// "Who logged in": every account that got in, so the person who knows them can spot a stranger. No DOM.
/** The login records to ask about, not context included only to explain a finding. */
const flaggedLines = (findings, verdicts) => new Set(findings.filter(f => f.severity >= 2 && verdicts[f.id] !== 'benign').flatMap(f => f.triggerLines ?? f.evidence.map(e => e.n)));
/**
 * One row per account: how often it logged in, from where, and how many are directly flagged by a finding.
 * Accounts and addresses behind a finding come first, then the busiest.
 */
export function whoLoggedIn(events, findings = [], verdicts = {}) {
  const flagged = flaggedLines(findings, verdicts);
  const accounts = new Map();
  for (const e of events) {
    if (e.type !== 'Successful login') continue;
    const user = e.user || '', a = accounts.get(user) || { user, count: 0, sources: new Map(), odd: new Set(), flagged: false, flaggedCount: 0 };
    a.count++;
    if (e.src) a.sources.set(e.src, (a.sources.get(e.src) || 0) + 1);
    if (flagged.has(e.n)) { a.flagged = true; a.flaggedCount++; a.odd.add(e.src); }
    accounts.set(user, a);
  }
  return [...accounts.values()]
    .map(({ odd, ...a }) => ({ ...a, sources: [...a.sources].sort((x, y) => odd.has(y[0]) - odd.has(x[0]) || y[1] - x[1]).map(([src]) => src) }))
    .sort((a, b) => b.flagged - a.flagged || b.count - a.count);
}

/** Open exactly the row's successful logins, including all unnamed accounts. */
export const loginRowQuery = user => `${exactEntityQuery('user', user, true)} ${exactEntityQuery('type', 'Successful login')}`;

const ASKED = 3;
const plainIdentifier = value => /[\u0000-\u001f\u007f]/.test(value) ? JSON.stringify(value) : String(value);
/** When and where one login was recorded. Unknown clock parts stay explicit. */
function momentOf(e) {
  const clock = clockGroup(e.time), date = new Date(e.time.time), where = e.host || e.fields?.app;
  const day = date.toLocaleString('en-US', { timeZone: 'UTC', month: 'long', day: 'numeric', ...(clock === 'yearless' ? {} : { year: 'numeric' }) });
  const zone = clock === 'abs' ? ' UTC' : clock === 'yearless' ? ' (log year and time zone unknown)' : ' (log time zone unknown)';
  return { where: where ? ` to ${plainIdentifier(where)}` : '', when: `${day} at ${date.toISOString().slice(11, 19)}${zone}` };
}
/**
 * Ask about a small sample of the account's login records connected to findings.
 * Prefer distinct recorded sources, hosts and clock types, then other times; a
 * yes about one sample must not be interpreted as clearing every flagged line.
 */
export function ownerQuestionDetails(user, events, findings, verdicts = {}) {
  if (!user) return null;
  const flagged = flaggedLines(findings, verdicts);
  const all = events.filter(e => e.type === 'Successful login' && e.user === user && flagged.has(e.n));
  const timed = all.filter(e => clockGroup(e.time));
  const selected = [], places = new Set(), moments = new Set();
  const choose = (e, distinctPlace) => {
    if (selected.length >= ASKED) return;
    const l = momentOf(e), place = JSON.stringify([e.src || '', l.where, clockGroup(e.time)]), moment = JSON.stringify([l.where, l.when]);
    // Don't ask identical questions about duplicate lines or indistinguishable recorded instants.
    if (moments.has(moment) || (distinctPlace && places.has(place))) return;
    selected.push({ ...l, n: e.n }); places.add(place); moments.add(moment);
  };
  for (const e of timed) choose(e, true);
  for (const e of timed) choose(e, false);
  if (!selected.length) return null;
  const name = plainIdentifier(user);
  const last = "Please don't tell me your password.";
  const text = selected.length === 1
    ? `Did you log in${selected[0].where} as ${name} on ${selected[0].when}? If so, where were you? ${last}`
    : `Did you log in as ${name} each of these times?\n${selected.map(l => `- ${l.when}${l.where}`).join('\n')}\nIf so, where were you each time? ${last}`;
  return { text, lines: selected.map(l => l.n), total: all.length, untimed: all.length - timed.length };
}

export const ownerQuestion = (...args) => ownerQuestionDetails(...args)?.text ?? null;
