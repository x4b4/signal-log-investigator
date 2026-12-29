// Step-by-step replay of a storyline: one attack step at a time, next to the log lines that prove it.
import { narrate, attackSteps, stepTime, storyClock } from './narrative.js';
import { fmtSpan } from './rules.js';
import { STAGES, describeEvent } from './plain.js';

const SHOWN = 4;
const clockOf = f => f.evidence.find(e => e.time && e.time.time === stepTime(f))?.time.clock;

/** The first and last lines of a finding: how it started and how it ended. The rest are counted, never dropped silently. */
export function pickLines(evidence, max = SHOWN) {
  if (evidence.length <= max) return { head: evidence, hidden: 0, tail: [] };
  const half = Math.ceil(max / 2);
  return { head: evidence.slice(0, half), hidden: evidence.length - max, tail: evidence.slice(-(max - half)) };
}

/** One frame per attack step, oldest first, with the same sentences as the written story. */
export function replayFrames(story) {
  if (!storyClock(story)) return [];
  const said = new Map(narrate(story).filter(p => p.ids.length).map(p => [p.ids[0], p.text]));
  const known = f => Number.isFinite(stepTime(f));
  const steps = attackSteps(story).filter(f => said.has(f.id)).sort((a, b) => known(a) && known(b) ? stepTime(a) - stepTime(b) : known(b) - known(a));
  return steps.map((f, i) => {
    const [, time = '', text] = said.get(f.id).match(/^At (?:an unknown time|((?:\d\d-\d\d )?\d\d:\d\d)): (.*)$/s) || [null, '', said.get(f.id)];
    const prev = steps[i - 1], gap = prev && known(f) && known(prev) && clockOf(f) && clockOf(f) === clockOf(prev) ? stepTime(f) - stepTime(prev) : null;
    return { id: f.id, time, text, stage: STAGES[f.rule.attack.tactic] || f.rule.attack.tactic, severity: f.severity,
      gap: gap === null ? '' : gap < 1000 ? 'at the same moment' : `${fmtSpan(gap)} later`, count: f.evidence.length, ...pickLines(f.evidence) };
  });
}

/** Long enough to read the sentence and glance at the lines. */
export const holdFor = frame => Math.min(11000, 4500 + frame.text.length * 35);

/** Runs the replay window. `line(event, id)` draws a log line, `onProof(id)` and `onPlan()` leave the replay.
 *  `canShare(id)` says if a step has a link, and `onShare(id, button)` copies it. */
export function startReplay({ dialog, esc, code, line, onProof, onPlan, canShare, onShare }) {
  const el = name => dialog.querySelector(`[data-r=${name}]`);
  let frames = [], at = 0, playing = false, timer = 0;
  const calm = () => matchMedia('(prefers-reduced-motion: reduce)').matches;

  function syncControls() {
    const f = frames[at], last = at === frames.length - 1;
    el('count').textContent = `Step ${at + 1} of ${frames.length}`;
    // Announce steps the person asked for; a running replay would talk over itself.
    el('body').setAttribute('aria-live', playing ? 'off' : 'polite');
    el('share').hidden = !canShare(f.id);
    el('back').disabled = at === 0;
    el('next').hidden = last; el('plan').hidden = !last;
    el('play').textContent = playing ? 'Pause' : last ? 'Play again' : 'Play';
  }
  function draw() {
    const f = frames[at];
    el('track').innerHTML = frames.map((x, i) => `<button type="button" data-step="${i}" class="${i < at ? 'done' : i === at ? 'now' : ''}" aria-label="Step ${i + 1}: ${esc(x.stage)}"${i === at ? ' aria-current="step"' : ''}></button>`).join('');
    syncControls();
    const lines = list => list.map(e => `<div class="ev"><span class="ln">L${e.n}</span><div>${/^\s*\{/.test(e.raw) ? `<p class="replay-says">${esc(describeEvent(e))}</p>` : ''}<code>${line(e, f.id)}</code></div></div>`).join('');
    el('body').innerHTML = `<div class="replay-step"><p class="replay-when"><b class="mono">${f.time ? esc(f.time) : 'Time unknown'}</b>${f.gap ? `<span class="muted">${esc(f.gap)}</span>` : ''}<span class="replay-stage">${esc(f.stage)}</span></p>
      <p class="replay-text">${code(f.text)}</p>
      <h3>${f.count === 1 ? 'The log line behind this' : `The ${f.count} log lines behind this`}</h3>
      <div class="evidence">${lines(f.head)}${f.hidden ? `<p class="muted small replay-more">${f.hidden} more line${f.hidden === 1 ? '' : 's'} in between</p>` : ''}${lines(f.tail)}</div></div>`;
    // A different step starts at its own heading, not the last step's scroll.
    el('body').scrollTop = 0;
  }
  function schedule() { clearTimeout(timer); if (playing) timer = setTimeout(() => { if (at < frames.length - 1) at++; if (at === frames.length - 1) playing = false; draw(); schedule(); }, holdFor(frames[at])); }
  function go(i, keepPlaying = false) {
    const had = dialog.contains(document.activeElement) ? document.activeElement : null, step = had?.dataset.step;
    const previous = at;
    at = Math.max(0, Math.min(frames.length - 1, i)); playing = keepPlaying && at < frames.length - 1;
    // Pause/resume and sharing the same step must not replace the evidence
    // the reader was inspecting, including its scroll position and selection.
    if (at === previous) syncControls(); else draw();
    schedule();
    // The control just used can disappear or be redrawn, so keep the keyboard somewhere useful.
    if (step !== undefined) el('track').children[at].focus(); else if (had && (had.hidden || had.disabled || !had.isConnected)) (el('plan').hidden ? el('next') : el('plan')).focus();
  }
  const toggle = () => playing ? go(at) : go(at === frames.length - 1 ? 0 : at, true);
  const body = el('body');
  const pauseForReading = () => {
    if (!playing || body.scrollHeight <= body.clientHeight) return;
    playing = false; schedule(); syncControls();
  };
  // Pause for deliberate scrolling, not a focus change or a scroll event
  // from resetting the view to the beginning of a different step.
  body.addEventListener('wheel', e => { if (e.deltaY && !e.ctrlKey) pauseForReading(); }, { passive: true });
  body.addEventListener('touchmove', pauseForReading, { passive: true });

  dialog.addEventListener('click', e => {
    const b = e.target.closest('button'); if (!b) return;
    if (b.dataset.step) go(Number(b.dataset.step));
    else if (b.dataset.r === 'play') toggle();
    else if (b.dataset.r === 'back') go(at - 1);
    else if (b.dataset.r === 'next') go(at + 1);
    else if (b.dataset.r === 'close') dialog.close();
    else if (b.dataset.r === 'share') { go(at); onShare(frames[at].id, b); el('body').focus(); } // stop here, so the link matches the screen; the button switches off for a moment, so move the keyboard
    else if (b.dataset.r === 'proof') { const id = frames[at].id; dialog.close(); onProof(id); }
    else if (b.dataset.r === 'plan') { dialog.close(); onPlan(); }
  });
  dialog.addEventListener('keydown', e => {
    e.stopPropagation(); // the page's own one-key shortcuts must not fire behind the window
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === 'ArrowRight') { e.preventDefault(); go(at + 1); } else if (e.key === 'ArrowLeft') { e.preventDefault(); go(at - 1); }
    else if (e.key === ' ' && !e.target.closest('button')) { e.preventDefault(); toggle(); }
    else if (e.target === body && ['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End'].includes(e.key)) pauseForReading();
  });
  dialog.addEventListener('close', () => { playing = false; clearTimeout(timer); });
  return {
    /** Plays from the start, or waits on the step for finding `id`. */
    open(story, id) {
      const list = replayFrames(story), start = id ? list.findIndex(f => f.id === id) : 0; if (!list[start]) return;
      frames = list; at = start; playing = !id && !calm() && frames.length > 1; draw(); if (!dialog.open) dialog.showModal(); el('play').focus(); schedule();
    },
    close() { if (dialog.open) dialog.close(); }
  };
}
