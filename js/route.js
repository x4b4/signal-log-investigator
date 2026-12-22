// Links to examples, and the browser's Back button. Only an example's id ever goes
// in the address. Anything about your own logs stays out of it.

/** 'breach' for #example=breach, '' for an example that doesn't exist, null when the link isn't about one. */
export function exampleIn(hash, ids) {
  const m = /^#example=(.*)$/.exec(hash || ''); if (!m) return null;
  return ids.includes(m[1]) ? m[1] : '';
}

/** The address for what's on screen. */
export const addressFor = (path, exampleId) => exampleId ? `${path}#example=${exampleId}` : path;

/**
 * Keeps one history entry for the start page and one for the open case.
 * `showCase(id)` brings back a case that's still loaded and returns false if it isn't.
 */
export function startRoutes({ ids, showStart, showCase, openExample, missing, win = globalThis }) {
  const { history, location } = win, path = location.pathname + location.search;
  const open = () => history.state?.signal === 'case';
  let next = Date.now();
  const entry = example => ({ signal: 'case', id: ++next, example: example || null });

  function follow() { // the address already says which example to open
    const id = exampleIn(location.hash, ids);
    if (id === null) return false;
    if (id) openExample(id); else { history.replaceState(null, '', path); showStart(); missing(); }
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
    opened(example, fromStart) {
      const here = exampleIn(location.hash, ids);
      const state = entry(example), way = !fromStart || (here && here === example) ? 'replaceState' : 'pushState';
      history[way](state, '', addressFor(path, example)); return state.id;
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
