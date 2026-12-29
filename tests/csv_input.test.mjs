import test from 'node:test';
import assert from 'node:assert/strict';
import { joinLogInputs, parseLogs } from '../js/parse.js';
import { makeRedactor } from '../js/evidence.js';
import { toCSV } from '../js/report.js';

const line = (second, user) => `2026-12-29T13:00:${second}Z synthetic-host sshd[1]: Accepted password for ${user} from 192.0.2.1 port 1234 ssh2`;
const asCase = raw => ({ ...parseLogs(raw), findings: [], verdicts: {} });
const rows = csv => csv.slice(1).trimEnd().split('\r\n').map(row => row.split(','));

test('multi-input CSV keeps generated input ordinals in time order and in redacted first-input selections', () => {
  const c = asCase(joinLogInputs([line('03','12'), ...Array(10).fill('#Fields: date time c-ip cs-method cs-uri-stem sc-status'), line('01','input')]));
  const expected = c.events.slice().reverse().map(e => [String(e.n), String((e.inputPart ?? 0) + 1)]);
  assert.deepEqual(expected.map(e => e[1]), ['12', '1']);
  const hide = makeRedactor(c.events, c.lines);
  assert.notEqual(hide('12'), '12'); assert.notEqual(hide('input'), 'input');
  for (const fn of [s => s, hide]) {
    const all = rows(toCSV(c, fn));
    assert.deepEqual(all[0].slice(0, 3), ['line', 'input', 'time_utc']);
    assert.deepEqual(all.slice(1).map(row => row.slice(0, 2)), expected);
    const filtered = rows(toCSV({ events: [c.events[0]], findings: [], verdicts: {} }, fn, c));
    assert.deepEqual(filtered[0], all[0]);
    assert.deepEqual(filtered[1].slice(0, 2), expected[1]);
    assert.equal(filtered.length, 2);
  }
  assert.doesNotMatch(toCSV(c, hide), /synthetic-host|192\.0\.2\.1/);
});

test('single input stays compatible; later unread input still creates anonymous CSV column', () => {
  const raw = line('01', 'testuser'), single = asCase(raw), mixed = asCase(joinLogInputs([raw, 'unrecognized synthetic line']));
  assert.deepEqual(rows(toCSV(single))[0].slice(0, 2), ['line', 'time_utc']);
  assert.equal(mixed.events.length, 1); assert.equal(mixed.unparsed.length, 1);
  assert.deepEqual(rows(toCSV(mixed))[0].slice(0, 3), ['line', 'input', 'time_utc']);
  assert.deepEqual(rows(toCSV(mixed))[1].slice(0, 2), ['1','1']);
});
