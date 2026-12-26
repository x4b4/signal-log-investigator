// The short answer, the path and the steps as one picture. Drawn in the browser, so nothing is uploaded.
import { attackPath, attackPace, shortName } from './path.js';
import { isPrivate } from './rules.js';
import { answerParts } from './report.js';

const WIDTH = 1200, PAD = 56, INNER = WIDTH - PAD * 2, SANS = 'system-ui, -apple-system, "Segoe UI", sans-serif', MONO = 'ui-monospace, "SF Mono", Menlo, Consolas, monospace';
const INK = '#13200e', MUTED = '#55645a', GREEN = '#33700f', RED = '#d92f42', ORANGE = '#c25a10', LINE = '#dce5d8';
const EDGE = { high: RED, medium: ORANGE };
const ICONS = {
  src: 'M1.5 8a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0-13 0M1.5 8h13M8 1.5c4 4 4 9 0 13M8 1.5c-4 4-4 9 0 13',
  user: 'M5 5a3 3 0 1 0 6 0a3 3 0 1 0-6 0M2.5 14c.6-3 2.8-4.5 5.5-4.5s4.9 1.5 5.5 4.5',
  host: 'M1.5 2.5h13v8.5h-13zM5 14h6M8 11v3',
  web: 'M1.5 2.5h13v11h-13zM1.5 6h13'
};
// Hidden characters in a log could make a line read backwards.
const clean = s => String(s).replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '');

/** Splits text to fit, breaking inside a word only when it's wider than the whole line. */
function wrap(text, font, width, measure) {
  const lines = []; let line = '';
  for (let word of clean(text).split(' ')) {
    if (line && measure(`${line} ${word}`, font) > width) { lines.push(line); line = ''; }
    while (measure(word, font) > width) { let n = word.length - 1; while (n > 1 && measure(word.slice(0, n), font) > width) n--; lines.push(word.slice(0, n)); word = word.slice(n); }
    line = line ? `${line} ${word}` : word;
  }
  return line ? [...lines, line] : lines;
}
function clip(text, font, width, measure) {
  let s = clean(text); if (measure(s, font) <= width) return s;
  while (s && measure(`${s}…`, font) > width) s = s.slice(0, -1);
  return `${s}…`;
}

/**
 * Where everything goes: { width, height, edge, ops }. `measure(text, font)` gives a width in pixels, and `fn` hides names.
 * Each op is text { s, x, y, font, color }, a rule { rule: y }, a dot { dot: [x, y] } or an icon { icon, x, y }.
 */
export function layoutPicture(c, measure, fn = s => s) {
  const a = answerParts(c, fn), ops = []; let y = PAD;
  const put = (s, x, base, font, color = INK) => ops.push({ s, x, y: base, font, color });
  const para = (text, size, { weight = 400, color = INK, x = PAD, gap = 1.45 } = {}) => {
    const font = `${weight} ${size}px ${SANS}`;
    for (const s of wrap(text, font, WIDTH - PAD - x, measure)) { put(s, x, y + size, font, color); y += size * gap; }
  };
  const heading = text => { y += 26; ops.push({ rule: y }); y += 24; para(text, 17, { weight: 700, color: MUTED }); y += 10; };

  if (a.name) { para(a.name, 20, { color: MUTED }); y += 6; }
  para(a.title, 46, { weight: 800, gap: 1.2 }); y += 10;
  para(a.text, 22, { gap: 1.4 });

  const stops = a.story ? attackPath(a.story) : [];
  if (stops.length) {
    heading('The path');
    const NAME = `600 18px ${MONO}`, DID = `600 16px ${SANS}`, GAP = 58; let x = PAD, tall = 0;
    for (const [i, { kind, items }] of stops.entries()) {
      const shown = items.length > 5 ? items.slice().sort((p, q) => q.did.length - p.did.length).slice(0, 4) : items;
      const blocks = shown.map(({ name, did }) => ({ name: clip(shortName(fn(name)), NAME, 300, measure), did: did.map(d => ({ s: d.text, hot: d.severity > 2 })), where: kind === 'src' ? (isPrivate(name) ? 'Inside' : 'Outside') : '' }));
      const more = items.length - shown.length, wide = 54 + Math.max(...blocks.flatMap(b => [measure(b.name, NAME), ...b.did.map(d => measure(d.s, DID) + 16), measure(b.where, DID)]));
      if (i && x + wide > WIDTH - PAD) { x = PAD + GAP; y += tall + 26; tall = 0; }
      if (i) put('→', x - 40, y + 30, `400 26px ${SANS}`, ORANGE);
      let top = y;
      for (const b of blocks) {
        ops.push({ icon: kind, x, y: top }); put(b.name, x + 54, top + 19, NAME, GREEN);
        let row = top + 19;
        if (b.where) put(b.where, x + 54, row += 23, DID, MUTED);
        for (const d of b.did) { row += 23; if (d.hot) ops.push({ dot: [x + 58, row - 6] }); put(d.s, x + (d.hot ? 70 : 54), row, DID, d.hot ? INK : MUTED); }
        top = Math.max(row + 8, top + 42) + 14;
      }
      if (more > 0) { put(`and ${more} more`, x + 54, top + 12, DID, MUTED); top += 26; }
      tall = Math.max(tall, top - y - 14); x += wide + GAP;
    }
    y += tall;
    const pace = attackPace(a.story).map(p => `${p.time} ${p.text}`).join(' · ');
    if (pace) { y += 16; para(pace, 18, { weight: 600, color: MUTED }); }
  }
  if (a.steps.length) {
    heading(a.heading);
    const TIME = `400 17px ${MONO}`, times = a.steps.map(s => /^((?:\d\d-\d\d )?\d\d:\d\d) (.*)$/s.exec(s)), column = Math.max(0, ...times.map(t => t ? measure(t[1], TIME) + 20 : 0));
    a.steps.forEach((s, i) => { if (times[i]) put(times[i][1], PAD, y + 19, TIME, MUTED); para(times[i]?.[2] ?? s, 19, { x: PAD + column }); y += 7; });
    if (a.more) para(`and ${a.more} more`, 19, { x: PAD + column, color: MUTED });
  }
  if (a.next.length) { heading('Do this first'); a.next.forEach((s, i) => { put(`${i + 1}.`, PAD, y + 19, `400 19px ${SANS}`); para(s, 19, { x: PAD + 28 }); y += 7; }); }
  y += 22; para(a.footer, 16, { color: MUTED });
  return { width: WIDTH, height: Math.ceil(y + PAD - 12), edge: EDGE[a.level] || GREEN, ops };
}

/** A PNG of the case, twice the size so it stays sharp. */
export function drawPicture(c, fn) {
  const canvas = document.createElement('canvas'), g = canvas.getContext('2d');
  const { width, height, edge, ops } = layoutPicture(c, (s, font) => { g.font = font; return g.measureText(s).width; }, fn);
  canvas.width = width * 2; canvas.height = height * 2; g.scale(2, 2);
  g.fillStyle = '#fff'; g.fillRect(0, 0, width, height); g.fillStyle = edge; g.fillRect(0, 0, 10, height);
  for (const o of ops) {
    if (o.rule) { g.fillStyle = LINE; g.fillRect(PAD, o.rule, INNER, 1); }
    else if (o.dot) { g.fillStyle = RED; g.beginPath(); g.arc(...o.dot, 4, 0, 7); g.fill(); }
    else if (o.icon) {
      g.save(); g.translate(o.x, o.y); g.fillStyle = '#eef3eb'; g.strokeStyle = LINE; g.beginPath(); g.arc(21, 21, 21, 0, 7); g.fill(); g.stroke();
      g.translate(11, 11); g.scale(1.25, 1.25); g.strokeStyle = INK; g.lineWidth = 1.2; g.lineCap = g.lineJoin = 'round'; g.stroke(new Path2D(ICONS[o.icon])); g.restore();
    } else { g.font = o.font; g.fillStyle = o.color; g.fillText(o.s, o.x, o.y); }
  }
  return new Promise((done, fail) => canvas.toBlob(blob => blob ? done(blob) : fail(new Error('No picture')), 'image/png'));
}
