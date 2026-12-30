// Practice progress for the example cases. It remembers which questions you've answered,
// in this browser only. It never holds log text, and your own logs have no questions.
const KEY = 'signal.practice.v1';
export const LEVELS = ['Beginner', 'Intermediate', 'Advanced'];
/** What the examples' logs come from, for the menu on the start page. */
export const KINDS = {
  Linux: ['Linux', 'Home server', 'Website', 'Database'],
  Windows: ['Windows', 'Windows web server', 'Windows and web'],
  Cloud: ['AWS', 'Google Cloud', 'Kubernetes'],
  'Online accounts': ['Microsoft 365', 'Microsoft Entra', 'Google Workspace', 'Okta', 'GitHub'],
  'Network and email': ['Cisco', 'FortiGate', 'Palo Alto', 'pfSense', 'MikroTik', 'OpenVPN', 'VPN', 'DNS', 'Suricata', 'Email server']
};
/** Every example of one kind, easiest first. */
export const ofKind = (scenarios, kind) => inOrder(scenarios).filter(s => KINDS[kind].includes(s.system));

/** Easiest first, the order the start page lists them in. */
export const inOrder = scenarios => scenarios.slice().sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level));

const tidy = s => String(s).trim().toLowerCase().replace(/^["'`“”‘’]+|["'`“”‘’]+$/g, '').replace(/(.)[.,;]$/, '$1').replace(/\s+/g, ' ');
/** Ignores capitals, quotes and a full stop, and accepts the other ways to write the answer in `also`. */
export const isRight = (question, typed) => tidy(typed) !== '' && [question.a, ...(question.also || [])].some(a => tidy(a) === tidy(typed));

/** Some browsers throw just for asking when storage is blocked. */
const browserStorage = () => { try { return globalThis.localStorage; } catch { return null; } };

export function startPractice(scenarios, storage = browserStorage()) {
  let done = {};
  try {
    const saved = JSON.parse(storage.getItem(KEY)) || {};
    // Skip anything that isn't a question today, so an old or edited save can't break the page.
    for (const s of scenarios) if (Array.isArray(saved[s.id])) done[s.id] = [...new Set(saved[s.id])].filter(i => Number.isInteger(i) && s.questions[i]);
  } catch {}
  const save = () => { try { storage.setItem(KEY, JSON.stringify(done)); } catch {} };
  const count = s => done[s.id]?.length || 0, solved = s => count(s) === s.questions.length;
  return {
    count, solved,
    /** The chosen level or kind of log, optionally hiding fully solved cases. */
    visible(kind, level, unfinishedOnly = false) {
      const all = kind ? ofKind(scenarios, kind) : scenarios.filter(s => s.level === level);
      return unfinishedOnly ? all.filter(s => !solved(s)) : all;
    },
    /** The level to show first: the easiest one with a case left to solve. */
    level: () => (inOrder(scenarios).find(s => !solved(s)) || inOrder(scenarios)[0]).level,
    answered: (s, i) => Boolean(done[s.id]?.includes(i)),
    total: () => scenarios.filter(solved).length,
    started: () => scenarios.some(count),
    /** Continue unfinished practice before starting an untouched case. */
    resume(kind = '') {
      const all = kind ? ofKind(scenarios, kind) : inOrder(scenarios);
      if (!all.some(count)) return null;
      const unfinished = all.filter(s => !solved(s));
      return unfinished.find(s => count(s) > 0) || unfinished[0] || null;
    },
    record(s, i) { if (!done[s.id]?.includes(i)) { done[s.id] = [...(done[s.id] || []), i]; save(); } },
    resetCase(s) { if (Object.hasOwn(done, s.id)) { delete done[s.id]; save(); } },
    reset() { done = {}; try { storage.removeItem(KEY); } catch {} },
    /** The next unsolved case after this one, starting again from the easiest. Null when all are solved. */
    next(s, kind = '') {
      const all = kind && ofKind([s], kind).length ? ofKind(scenarios, kind) : inOrder(scenarios);
      const at = all.findIndex(x => x.id === s.id);
      return [...all.slice(at + 1), ...all.slice(0, at)].find(x => !solved(x)) || null;
    }
  };
}
