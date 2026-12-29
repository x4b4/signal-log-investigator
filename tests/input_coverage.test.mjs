import { test } from 'node:test';
import assert from 'node:assert/strict';
import { INPUT_BOUNDARY, joinLogInputs, parseLogs } from '../js/parse.js';
import { compile, eventFieldFilter, filterBlindSpots, inputCoverage, inputNumber, narrowEventQuery, recordedValueQuery, selectEvents, unreadMatchNavigation } from '../js/query.js';

const login = '2026-12-01T10:00:01Z training sshd[1]: Failed password for ana from 203.0.113.80 port 1234 ssh2';
const header = '#Fields: date time c-ip cs-method cs-uri-stem sc-status';
const web = '2026-12-01 10:00:01 203.0.113.80 GET /training 200';

test('anonymous input counts partition every physical log line, excluding headings and separators', () => {
  const first = [login, 'unread one', '', login].join('\n');
  const second = [header, web, 'unread two', 'unread two again'].join('\n');
  const third = 'unread three';
  const fourth = header; // A heading-only input is not log evidence.
  const fifth = login;
  const p = parseLogs(joinLogInputs([first, second, third, fourth, fifth]));
  const groups = inputCoverage(p.events, p.unparsed);
  assert.deepEqual(groups, [
    { number: 1, read: 2, unread: 1 },
    { number: 2, read: 1, unread: 2 },
    { number: 3, read: 0, unread: 1 },
    { number: 5, read: 1, unread: 0 }
  ]);
  assert.equal(groups.reduce((n, g) => n + g.read + g.unread, 0), p.lines.length);
  assert.deepEqual(p.lines.map(l => [l.n, inputNumber(l)]), [[1,1],[2,1],[4,1],[7,2],[8,2],[9,2],[11,3],[15,5]]);
  assert.deepEqual(p.events.map(e => [e.n, inputNumber(e)]), [[1,1],[4,1],[7,2],[15,5]]);
  assert.deepEqual(p.unparsed.map(l => [l.n, inputNumber(l)]), [[2,1],[8,2],[9,2],[11,3]]);
  assert.ok(p.lines.every(l => l.raw !== INPUT_BOUNDARY && l.raw !== header));
  assert.deepEqual(inputCoverage(parseLogs(login).events, []), [{ number: 1, read: 1, unread: 0 }]);
});

test('input pivots distinguish inputs 1 and 10 and preserve current evidence and text filters', () => {
  const p = parseLogs(joinLogInputs(Array.from({ length: 10 }, (_, i) => login + '\nunknown ' + i)));
  assert.deepEqual(p.events.filter(compile(recordedValueQuery('input', 1))).map(e => e.n), [1]);
  assert.deepEqual(p.events.filter(compile('input:=10')).map(e => e.n), [28]);
  assert.deepEqual(filterBlindSpots(p.unparsed, 'input:1').map(l => l.n), [2]);
  assert.deepEqual(filterBlindSpots(p.unparsed, 'input:10').map(l => l.n), [29]);
  assert.deepEqual(filterBlindSpots(p.unparsed, 'input:11'), []);
  assert.deepEqual(filterBlindSpots(p.unparsed, 'line:29').map(l => l.n), [29]);
  assert.deepEqual(filterBlindSpots(p.unparsed, 'unknown 9').map(l => l.n), [29]);
  assert.deepEqual(unreadMatchNavigation(p.unparsed, 'input:10', 29), { position:1, count:1, previous:null, next:null, page:0 });
  const pivot = eventFieldFilter(p.events.at(-1), 'input', 10);
  assert.equal(pivot, 'input:10');
  const q = narrowEventQuery('type:="Failed login"', pivot);
  const evidence = { evidence: [p.events[0], p.events.at(-1)] };
  const matching = selectEvents(p.events, q, null, evidence);
  assert.deepEqual(matching.rows.map(e => e.n), [28]);
  assert.equal(eventFieldFilter(p.events.at(-1), 'input', 1), null);
  assert.equal(narrowEventQuery(q,pivot),q);
});

test('unread matches navigate only the selected input across pages', () => {
  const p = parseLogs(joinLogInputs(['unread elsewhere', Array.from({ length: 251 }, (_, i) => 'unknown line ' + i).join('\n'), 'another unread']));
  assert.deepEqual(inputCoverage(p.events,p.unparsed).map(g=>[g.number,g.read,g.unread]),[[1,0,1],[2,0,251],[3,0,1]]);
  assert.deepEqual(unreadMatchNavigation(p.unparsed, 'input:2', 252), { position:250,count:251,previous:251,next:253,page:0 });
  assert.deepEqual(unreadMatchNavigation(p.unparsed, 'input:2', 253), { position:251,count:251,previous:252,next:null,page:1 });
});
