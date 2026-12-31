import test from 'node:test';
import assert from 'node:assert/strict';
import { entityFindingPage } from '../js/query.js';

test('entity finding pages retain exact matching records and original order', () => {
  const records = Array.from({length: 20}, (_, i) => ({
    id: String(i), title: 'Failed password', evidence: [{user: 'user' + i, raw: 'not-searchable'}],
    rule: {id: 'brute-force', attack: {id: 'T1110'}}
  }));
  const page = entityFindingPage(records, {}, 'failed password', 1);
  assert.deepEqual(page.rows, records.slice(12));
  assert.deepEqual([page.index, page.start, page.end, page.matched, page.total], [1, 12, 20, 20, 20]);
  assert.deepEqual(entityFindingPage(records, {}, 'user19', 20).rows, [records[19]]);
  assert.equal(entityFindingPage(records, {}, 'not-searchable', 1).matched, 0);
  assert.equal(entityFindingPage(records, {'19':'benign'}, 'user19').matched, 1);
  assert.equal(entityFindingPage(records, {}, 'rule:=brute-force', -1).index, 0);
  assert.deepEqual(entityFindingPage([], {}, '').rows, []);
});
