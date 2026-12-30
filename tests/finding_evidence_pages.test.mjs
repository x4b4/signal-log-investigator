import test from 'node:test';
import assert from 'node:assert/strict';
import { findingEvidencePage } from '../js/query.js';

test('complete finding proof is reachable in order, including duplicated raw text', () => {
  const lines = Array.from({length: 85}, (_, i) => ({n: 2 * i + 1, raw: 'same log line'}));
  const pages = [0, 1, 2].map(i => findingEvidencePage(lines, i));
  assert.deepEqual(pages.map(p => [p.start, p.end, p.count]), [[0,40,3],[40,80,3],[80,85,3]]);
  assert.deepEqual(pages.flatMap(p => p.rows), lines);
  assert.equal(findingEvidencePage(lines, 99).index, 2);
  assert.equal(findingEvidencePage(lines, -1).index, 0);
  assert.equal(findingEvidencePage(lines, NaN).index, 0);
  assert.equal(findingEvidencePage(lines.slice(0, 40)).count, 1);
  assert.deepEqual(findingEvidencePage([]).rows, []);
});
