// Signal: the desktop version's permission screen. This only turns on when
// signal_desktop.py opened the page. The public website never shows it.

const KEY = 'signal.desktop', PICKS = 'signal.desktop.picks', EVERY = 10 * 60 * 1000;

/** The one-time key is in the link. Take it out of the address bar right away. */
export function desktopKey() {
  const m = location.hash.match(/^#desktop=([\w-]{20,})$/);
  try {
    if (m) { sessionStorage.setItem(KEY, m[1]); history.replaceState(null, '', location.pathname); }
    return sessionStorage.getItem(KEY);
  } catch { return m?.[1] ?? null; }
}

/** What a scan found, in one or two sentences. */
export function scanSummary(results) {
  const read = results.filter(r => r.lines), missed = results.filter(r => ['denied', 'error'].includes(r.status)), total = read.reduce((a, r) => a + r.lines, 0);
  const n = (c, w) => `${c.toLocaleString('en-US')} ${w}${c === 1 ? '' : 's'}`;
  return (total ? `Read ${n(total, 'line')} from ${n(read.length, 'log')}.` : missed.length ? 'No readable lines returned.' : 'Signal looked, but there was nothing to read.')
    + (missed.length ? ` It couldn't read ${missed.map(r => r.name.toLowerCase()).join(' or ')}.` : '')
    + (results.some(r => r.shortened) ? ' One was very long, so it only used the newest part.' : '');
}

// Opening the link again in the same tab only changes the part after #, so reload to pick up the new key.
globalThis.window?.addEventListener('hashchange', () => { if (/^#desktop=/.test(location.hash)) location.reload(); });

export function startDesktop({ key, $, esc, load, isCurrent, canStart, findings }) {
  let sources = [], timer = null, allowed = null, busy = false, fresh = 0, displayedAt = null, waitingInitial = false;
  const title = document.title, call = async (path, body) => {
    const r = await fetch(path, { method: body ? 'POST' : 'GET', headers: { 'X-Signal-Key': key, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body && JSON.stringify(body) }).catch(() => { throw Error('Signal\'s window was closed. Start it again to scan.'); });
    const d = await r.json(); if (!r.ok) throw Error(d.error || 'That didn\'t work.'); return d;
  };
  const picks = () => [...$('scanList').querySelectorAll('input:checked')].map(i => i.value);
  const say = text => { $('scanStatus').textContent = text; $('deskText').textContent = text; };
  const previous = () => isCurrent() && displayedAt ? ` Showing previous scan from ${displayedAt}.` : '';
  const buttons = () => { $('scanGo').disabled = busy || !picks().length; $('scanAgain').disabled = busy; $('scanGo').textContent = busy ? 'Reading your logs…' : 'Allow and scan'; };
  const details = results => results.map(r => `<li><b>${esc(r.name)}</b> <span class="muted">${r.lines ? `${r.lines.toLocaleString('en-US')} lines` : ''}${r.lines && r.message ? '. ' : ''}${esc(r.message || '')}</span></li>`).join('');

  async function scan(quiet = false) {
    if (busy || !allowed) return; const permission = allowed;
    if (!quiet && !isCurrent()) waitingInitial = canStart();
    busy = true; buttons(); if (!quiet) say('Reading your logs. This can take a minute or two…' + previous());
    try {
      const { results } = await call('api/scan', permission); if (allowed !== permission) return;
      const text = results.map(r => r.text).filter(Boolean).join('\n'), at = new Date().toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
      $('scanResults').innerHTML = details(results);
      const before = new Set(findings().map(f => f.id));
      if (quiet && !isCurrent() && !(waitingInitial && canStart())) return; // Don't replace another case or draft.
      const result = text.trim() ? load(text, quiet && isCurrent()) : 'empty';
      if (result === 'shown' || result === 'same') {
        displayedAt = at; waitingInitial = false;
        if (quiet) fresh += findings().filter(f => !before.has(f.id)).length; else fresh = 0;
      }
      const status = result === 'shown' || result === 'same' ? '' :
        (result === 'editing' ? ' Not updated while you type.' : result === 'too-large' ? ' More than 100,000 log lines; select fewer logs or days.' : result === 'empty' && text.trim() ? ' No log records to display.' : '') + previous();
      say(`${scanSummary(results)} Last checked at ${at}.${status}`);
      $('deskNew').hidden = !fresh; $('deskNew').textContent = fresh ? `${fresh} new thing${fresh === 1 ? '' : 's'} to look at` : '';
      document.title = fresh ? `(${fresh}) ${title}` : title;
    } catch (err) { if (allowed === permission && (!quiet || isCurrent() || waitingInitial && canStart())) say(err.message + previous()); }
    finally { busy = false; buttons(); $('deskBar').hidden = !allowed || !isCurrent(); }
  }
  const watch = on => { clearInterval(timer); timer = on ? setInterval(() => scan(true), EVERY) : null; $('scanWatch').checked = $('deskWatch').checked = on; };
  const stop = () => { allowed = null; fresh = 0; displayedAt = null; waitingInitial = false; isCurrent(false); document.title = title; watch(false); $('deskBar').hidden = true; $('deskNew').hidden = true; $('scanStatus').textContent = 'Stopped. Signal won\'t read your logs again unless you allow it.'; };

  $('scan').hidden = false; $('own').hidden = true;
  $('scanList').onchange = buttons;
  $('scanGo').onclick = () => {
    allowed = { allow: picks(), days: Number($('scanDays').value) };
    try { localStorage.setItem(PICKS, JSON.stringify(allowed)); } catch {}
    watch($('scanWatch').checked); return scan();
  };
  $('scanAgain').onclick = () => scan(); $('scanStop').onclick = stop;
  $('scanWatch').onchange = e => { if (allowed) watch(e.target.checked); };
  $('deskWatch').onchange = e => watch(e.target.checked);
  $('deskNew').onclick = () => { fresh = 0; $('deskNew').hidden = true; document.title = title; };

  return call('api/sources').then(d => {
    sources = d.sources; let last = null; try { last = JSON.parse(localStorage.getItem(PICKS)); } catch {}
    // Remember what was ticked, but still ask every time Signal starts.
    $('scanList').innerHTML = sources.map(s => `<li><label class="check"><input type="checkbox" value="${esc(s.id)}" ${s.found ? '' : 'disabled'} ${s.found && (last?.allow?.includes?.(s.id) ?? s.suggested) ? 'checked' : ''}><span><b>${esc(s.name)}</b><small>${esc(s.what)}${s.found ? '' : ' Not on this computer.'}</small></span></label>
      <details><summary>Exactly what it reads</summary><code>${esc(s.reads)}</code></details></li>`).join('');
    if (d.days.includes(last?.days)) $('scanDays').value = last.days;
    buttons(); window.scrollTo({ top: 0 }); // The box is added above everything else, so make sure it's what they see first.
  }).catch(err => { $('scanStatus').textContent = err.message; });
}
