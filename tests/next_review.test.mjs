import test from 'node:test';
import assert from 'node:assert/strict';
import { nextReviewFinding } from '../js/query.js';
const findings = [
  { id: 'a', severity: 4, title: 'Alice' },
  { id: 'b', severity: 3, title: 'Bob' },
  { id: 'c', severity: 2, title: 'Alice' },
  { id: 'd', severity: 3, title: 'Alice' },
  { id: 'e', severity: 4, title: 'Alice' }
];
test('next review waits for a verdict and keeps priority/search without changing decisions', () => {
  const verdicts = { d: 'confirmed' };
  assert.equal(nextReviewFinding(findings, verdicts, 'priority', 'a', 'alice'), null);
  verdicts.a = 'benign';
  const snapshot = JSON.stringify(verdicts);
  assert.equal(nextReviewFinding(findings, verdicts, 'priority', 'a', 'alice'), 'e');
  assert.equal(nextReviewFinding(findings, verdicts, 'pending', 'a', 'alice'), 'c');
  assert.equal(nextReviewFinding(findings, verdicts, 'all', 'a', ''), 'b');
  assert.equal(nextReviewFinding(findings, verdicts, 'confirmed', 'd', ''), null);
  assert.equal(nextReviewFinding(findings, verdicts, 'benign', 'a', ''), null);
  assert.equal(JSON.stringify(verdicts), snapshot);
  verdicts.e = 'confirmed';
  assert.equal(nextReviewFinding(findings, verdicts, 'priority', 'e', 'alice'), null);
  assert.equal(nextReviewFinding(findings, verdicts, 'priority', 'e', ''), 'b', 'wrap to unfinished case');
  assert.equal(nextReviewFinding(findings, verdicts, 'all', 'e', 'alice'), 'c');
  assert.equal(nextReviewFinding(findings, {...verdicts, z: 'confirmed'}, 'all', 'z'), null);
});
