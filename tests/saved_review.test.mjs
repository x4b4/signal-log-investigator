import { test } from 'node:test';
import assert from 'node:assert/strict';
import { savedCaseSummary, filterSavedCases } from '../js/cases.js';

test('saved review filter uses the saved proof snapshot, not notes or unexplained verdict keys', () => {
  const saved = [
    { id: 'all', name: 'North checked', findings: 2, verdicts: { a: 'confirmed', b: 'benign' }, reviewProofs: { a: 'proof A', b: 'proof B' } },
    { id: 'some', name: 'North pending', findings: 3, verdicts: { a: 'confirmed', b: 'benign', c: 'invalid' }, reviewProofs: { a: 'proof A', c: 'proof C' }, raw: 'private', caseNotes: 'secret' },
    { id: 'legacy', name: 'South earlier', findings: 1, verdicts: { a: 'confirmed' } },
    { id: 'zero', name: 'North empty', findings: 0 },
    { id: 'unknown', name: 'Unknown old case' },
  ].map(savedCaseSummary);
  assert.deepEqual(saved.map(c => [c.reviewed, c.needsReview]), [[2, false], [1, true], [0, true], [0, false], [null, true]]);
  assert.deepEqual(filterSavedCases(saved, '', true).map(c => c.id), ['some', 'legacy', 'unknown']);
  assert.deepEqual(filterSavedCases(saved, 'north', true).map(c => c.id), ['some']);
  assert.deepEqual(filterSavedCases(saved, 'private', true), []);
  assert.deepEqual(filterSavedCases(saved, 'secret', true), []);
  assert.deepEqual(filterSavedCases(saved, 'north').map(c => c.id), ['all', 'some', 'zero']);
  assert.ok(!Object.hasOwn(saved[1], 'raw') && !Object.hasOwn(saved[1], 'caseNotes'));
});
