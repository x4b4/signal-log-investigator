// Links to examples, practice mode and replays, and the browser's Back button.
// Only a public example ID and the practice flag or replay step go in a link.
// Anything about your own logs stays out of it.

/** 'breach' for #example=breach, '' for an example that doesn't exist, null when the link isn't about one. */
export function exampleIn(hash, ids) {
  const m = /^#example=([^&]*)/.exec(hash || ''); if (!m) return null;
  return ids.includes(m[1]) ? m[1] : '';
}

/** What a link says to replay: '' plays it all, a finding's id stops at that step, null means no replay. */
export function replayIn(hash) {
  const m = /^#example=[^&]*&replay(?:=([^&]*))?(?:&|$)/.exec(hash || ''); if (!m) return null;
  try { return decodeURIComponent(m[1] || ''); } catch { return null; } // a link that was cut in the middle of a character
}

/** A shared exercise starts without findings, independently of the recipient's preference. */
export const solveIn = hash => /^#example=[^&]+&solve$/.test(hash || '');

/** The address for what's on screen. `step` is a finding's id: steps are named, not numbered, so a link can't drift to another one. */
export const addressFor = (path, exampleId, step, solo = false) => !exampleId ? path : `${path}#example=${exampleId}${step ? `&replay=${encodeURIComponent(step).replace(/%3A/g, ':')}` : solo ? '&solve' : ''}`;

/**
 * Keeps one history entry for the start page and one for the open case.
 * `showCase(id)` brings back a case that's still loaded and returns false if it isn't.
 */
export function startRoutes({ ids, showStart, showCase, openExample, missing, win = globalThis }) {
  const { history, location } = win, path = location.pathname + location.search;
  const open = () => history.state?.signal === 'case';
  let next = Date.now();
  const entry = (example, solo) => ({ signal: 'case', id: ++next, example: example || null, ...(example ? { solo: Boolean(solo) } : {}) });

  function follow() { // the address already says which example to open
    const id = exampleIn(location.hash, ids);
    if (id === null) return false;
    if (id) {
      const step = replayIn(location.hash), saved = history.state;
      // A replay asks to see the findings. A practice link asks to hide them.
      // Otherwise honor the existing visit's choice (including after reload),
      // or leave a new ordinary link to the recipient's established preference.
      const solo = step !== null ? false : solveIn(location.hash) ? true :
        saved?.signal === 'case' && saved.example === id && typeof saved.solo === 'boolean' ? saved.solo : undefined;
      openExample(id, step, solo);
    } else { history.replaceState(null, '', path); showStart(); missing(); }
    return true;
  }
  win.addEventListener('popstate', () => {
    if (open()) {
      if (showCase(history.state.id)) return;
      if (!follow()) { history.replaceState(null, '', path); showStart(); }
    } else if (location.hash) follow(); // other # links, like "Skip to content", aren't pages
    else showStart();
  });

  return {
    /** A case is now on screen. Returns the id that brings it back. */
    opened(example, fromStart, solo = false) {
      const here = exampleIn(location.hash, ids);
      const state = entry(example, solo), way = !fromStart || (here && here === example) ? 'replaceState' : 'pushState';
      history[way](state, '', addressFor(path, example, null, solo)); return state.id;
    },
    /** Toggle only this visit's public example mode, with no new history entry. */
    updatePractice(example, solo) {
      const state = history.state;
      if (!example || state?.signal !== 'case' || state.example !== example || !ids.includes(example)) return;
      history.replaceState({ ...state, solo: Boolean(solo) }, '', addressFor(path, example, null, solo));
    },
    /** The page's own back button. */
    back() { if (open()) history.back(); else { history.pushState(null, '', path); showStart(); } },
    /** Run once at the start, for links and reloads. */
    start() {
      if (exampleIn(location.hash, ids) && !open()) { // put the start page behind a shared link, so Back has somewhere to go
        const link = location.hash; history.replaceState(null, '', path); history.pushState(null, '', path + link);
      }
      if (!follow() && open()) history.replaceState(null, '', path); // your own logs aren't kept after a reload
    }
  };
}
