import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs } from '../js/parse.js';
import { makeRedactor } from '../js/evidence.js';
import { toCSV } from '../js/report.js';

const users = ['source', '12', 'auth', 'success', 'confirmed', 'Successful', 'local', 'high', '2026', 'line', 'testuser', 'testuser'];
const log = users.map((user,i) => `Dec 29 15:35:${String(i).padStart(2,'0')} synthetic-host sshd[913]: Accepted password for ${user} from 192.0.2.1 port 12344 ssh2`).join('\n');
const columns = 'line,time_utc,clock,time_local,host,source,account,category,type,outcome,severity,findings,verdicts,attack,raw';

test('redacted CSV keeps exact headers, physical line numbers, clocks and review labels', () => {
  const c = parseLogs(log), f = { id: 'f', title: 'source synthetic-host credit for testuser', evidence: c.events, severity: 3, rule: { attack: { id: 'testuser' } } };
  assert.equal(c.events.length, 12);
  // Include a dated event and a custom rule technique as deliberately untrusted text.
  c.events[0].time = { time: Date.UTC(2026,11,29,15,35,0), clock: 'abs' };
  const redact = makeRedactor(c.events,c.lines), data = { ...c, findings: [f], verdicts: { f: 'confirmed' } };
  const original = toCSV(data).slice(1).trimEnd().split('\r\n').map(row => row.split(','));
  const hidden = toCSV(data,redact).slice(1).trimEnd().split('\r\n').map(row => row.split(','));
  assert.equal(hidden[0].join(','),columns);
  for (const [i,row] of hidden.slice(1).entries()) {
    const before = original[i+1];
    for (const col of [0,1,2,3,7,8,9,10,12]) assert.equal(row[col],before[col],`column ${col}, line ${i+1}`);
    for (const col of [4,5,6,11,13,14]) assert.notEqual(row[col],before[col],`private column ${col}, line ${i+1}`);
    assert.equal(row[0], String(i+1));
    assert.match(row[4],/^host-\d+$/);
    assert.match(row[5],/^ip-\d+$/);
    assert.match(row[6],/^user-\d+$/);
    assert.doesNotMatch(row[14], /synthetic-host|192\.0\.2\.1|testuser/);
  }
  // Filtered exports keep the same physical coordinates, never row-relative ones.
  const only = toCSV({...data, events: [c.events[11]]},redact);
  assert.ok(only.startsWith('\ufeff'+columns+'\r\n12,'));
  assert.match(only, /,confirmed,/);
});

test('CSV formula protection remains active after selective redaction', () => {
  const data = { events: [{n: 1, raw: '=private text', user: '@formula', host: 'synthetic-host'}], findings: [], verdicts: {} };
  const original = toCSV(data), hidden = toCSV(data,makeRedactor(data.events,[]));
  assert.match(original, /,'@formula,/);
  assert.match(original, /,'=private text\r\n/);
  assert.match(hidden, /,user-\d+,/);
  assert.match(hidden, /,'=private text\r\n/);
});
