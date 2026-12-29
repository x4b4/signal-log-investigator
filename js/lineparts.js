// Labels the parts of an original log line that Signal read: when, from where, which account.
// Only exact, whole values are labeled. If it isn't clear which one was read, nothing is.
import { parseTimestamp, webTime } from './parse.js';

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
// Cisco writes "Dec 22 2026 14:02:10.317".
const yearTime = text => { const m = text.match(/^(\w{3}) +(\d+) (\d{4}) (.+)$/); return parseTimestamp(`${m[3]}-${String(MONTHS.indexOf(m[1]) + 1).padStart(2, '0')}-${m[2].padStart(2, '0')} ${m[4]}`); };
// Apache's error log writes "Dec 04 14:02:10.317 2026".
const lastYear = text => { const [month, day, clock, year] = text.split(/ +/); return yearTime(`${month} ${day} ${year} ${clock}`); };
const TIMES = [
  [/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4}(?=\])/g, lastYear],
  [/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} \d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?/g, yearTime],
  [/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/g, parseTimestamp],
  [/\d{2}\/\w{3}\/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}/g, webTime],
  [/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} \d{2}:\d{2}:\d{2}/g, parseTimestamp],
  [/\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}/g, text => parseTimestamp(text.replaceAll('/', '-'))],
  [/(?<![\d.])\d{10}(?:\.\d{1,6})?(?![\d.])/g, parseTimestamp],
];
// Words that name an account or computer just before its value, for lines that repeat the value.
const CUES = {
  user: /(?:\bfor|\buser|user_?name|\bacct|\baccount|\blogin)["'\s:=\[(<]+$/i,
  host: /(?:\bhost|host_?name|\bcomputer|devname)["'\s:=>]+$/i,
};
const LONGEST = 20000;

function findTime(raw, time, cfg) {
  if (!time) return null;
  for (const [shape, read] of TIMES) for (const m of raw.matchAll(shape)) {
    const got = read(m[0], cfg);
    if (got?.time === time.time) return [m.index, m.index + m[0].length];
  }
  return null;
}

const DOMAIN = /user(?:_?name)?["'\s:=]+[\w.-]+\\$/i; // User="OFFICE\ana"

function findWhole(raw, value, kind) {
  const loose = kind === 'what';
  const before = loose ? /[\s"'=>]/ : /[^\w.@\\/-]/, after = loose ? /[\s"'<]/ : /[^\w@\\-]/, spots = [];
  for (let at = raw.indexOf(value); at >= 0; at = raw.indexOf(value, at + value.length)) {
    const end = at + value.length;
    if (at && !before.test(raw[at - 1]) && !(kind === 'user' && DOMAIN.test(raw.slice(Math.max(0, at - 80), at)))) continue;
    // A dot or colon may end a sentence or start a port, but "web.shop" and "2001:db8::1:2" are other values.
    if (end < raw.length && (!after.test(raw[end]) || (raw[end] === '.' && /\w/.test(raw[end + 1] || '')) || (raw[end] === ':' && value.includes(':')))) continue;
    spots.push([at, end]);
  }
  return spots;
}

/** The line cut into pieces, in order. Pieces Signal read carry a `kind` and a short `label`. */
export function lineParts(raw, e, cfg = {}) {
  raw = String(raw ?? '');
  if (!e || raw.length > LONGEST) return [{ text: raw }];
  const f = e.fields || {}, web = e.category === 'web', taken = [];
  const add = (kind, label, [start, end]) => { if (!taken.some(t => start < t.end && end > t.start)) taken.push({ kind, label, start, end }); };
  const time = findTime(raw, e.time, cfg);
  if (time) add('time', 'When', time);
  const wanted = [['src', 'From', e.src], ['dst', 'To', f.dst], ['user', 'Account', e.user], ['host', 'Computer', e.host],
    ['what', 'Command', f.command], ...(web ? [['what', 'Page', f.path], ['result', 'Result', f.status]] : [])]
    .map(([kind, label, value]) => [kind, label, String(value ?? '')]).filter(([, , value]) => value && value !== '-');
  for (const [kind, label, value] of wanted) {
    if (wanted.filter(w => w[2] === value).length > 1) continue;
    let spots = findWhole(raw, value, kind).filter(([start, end]) => !taken.some(t => start < t.end && end > t.start));
    if (spots.length > 1 && CUES[kind]) {
      // Syslog writes the computer straight after the time.
      const header = kind === 'host' && time && spots.find(([start]) => start === time[1] + 1);
      spots = header ? [header] : spots.filter(([start]) => CUES[kind].test(raw.slice(Math.max(0, start - 24), start)));
    }
    if (spots.length === 1 || kind === 'src' || kind === 'dst') spots.slice(0, 20).forEach(spot => add(kind, label, spot));
  }
  const parts = []; let at = 0;
  for (const t of taken.sort((a, b) => a.start - b.start)) {
    if (t.start > at) parts.push({ text: raw.slice(at, t.start) });
    parts.push({ text: raw.slice(t.start, t.end), kind: t.kind, label: t.label }); at = t.end;
  }
  if (at < raw.length || !parts.length) parts.push({ text: raw.slice(at) });
  return parts;
}
