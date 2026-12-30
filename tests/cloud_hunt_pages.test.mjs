import test from 'node:test';
import assert from 'node:assert/strict';
import { runHunt, pageHuntRows, huntEvidenceSelection, resolveHuntEvidenceSelection } from '../js/hunts.js';

test('once-only cloud calls keep every qualifying tuple, with exact later-page evidence', () => {
  const call = (n, user, action = 'ListBuckets') => ({ n, raw: 'fictional line ' + n, user, fields: { service: 's3', action } });
  const events = Array.from({length: 34}, (_, i) => call(i + 1, 'tester' + (i + 1)));
  events.push(call(35, 'tester3'), call(36, 'tester21', 'GetObject'), call(37, undefined));
  const rows = runHunt('rare-api', events).rows;
  assert.equal(rows.length, 34);
  assert.equal(rows.some(r => r.label === 'tester3 · s3:ListBuckets'), false);
  const allPages = [0,1,2].flatMap(i => pageHuntRows(rows,i).rows);
  assert.deepEqual(allPages, rows);
  const last = pageHuntRows(rows, 100);
  assert.equal(last.count, 3);
  assert.equal(last.index, 2);
  assert.deepEqual([last.start,last.end], [30,34]);
  for (const row of last.rows) {
    assert.deepEqual(resolveHuntEvidenceSelection(huntEvidenceSelection('rare-api', row), events).evidence, row.evidence);
    assert.equal(row.evidence.length, 1);
  }
  assert.equal(pageHuntRows(rows, -42).index, 0);
  assert.deepEqual(pageHuntRows([], 4), { count:1, index:0, start:0, end:0, rows:[] });
  assert.equal(pageHuntRows(rows.slice(0, 15)).count, 1);
});
