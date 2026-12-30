import { test } from 'node:test';
import assert from 'node:assert/strict';
import { upsertSavedCase, copySavedCase, savedCaseSnapshot, savedCaseConflict, caseReplacementNeedsWarning } from '../js/cases.js';

test('a saved case can update only the exact original snapshot, including same-millisecond edits', () => {
  const original = upsertSavedCase([], null, { name: 'Training', raw: 'fictional log', notes: { n: 'original' } }, 1);
  const { id, cases } = original;
  const opened = JSON.parse(JSON.stringify(cases[0]));
  const snapshot = savedCaseSnapshot(opened);
  assert.equal(savedCaseConflict(cases, id, snapshot), null);
  // Changes to the in-memory draft do not change the original snapshot.
  opened.notes.n = 'draft';
  assert.equal(savedCaseConflict(cases, id, snapshot), null);
  // Another tab can save at the same timestamp. The actual saved data matters.
  const newer = upsertSavedCase(cases, id, { ...cases[0], notes: { n: 'newer' } }, 1);
  assert.equal(savedCaseConflict(newer.cases, id, snapshot), 'changed');
  assert.equal(savedCaseConflict([], id, snapshot), 'removed');
  assert.equal(savedCaseConflict(cases, id, null), 'changed');
  assert.equal(savedCaseConflict(cases, null, null), null);
  const latestSnapshot = savedCaseSnapshot(newer.cases.find(c => c.id === id));
  assert.equal(savedCaseConflict(newer.cases, id, latestSnapshot), null);
  const otherCase = upsertSavedCase(newer.cases, null, { name: 'Unrelated', raw: 'other made-up line' }, 2);
  assert.equal(savedCaseConflict(otherCase.cases, id, latestSnapshot), null);
});

test('explicit copy preserves another tab’s newer version, with a different ID even if the source was deleted', () => {
  const initial = upsertSavedCase([], null, { name: 'Training', raw: 'fictional', caseNotes: 'original' }, 1000);
  const newer = upsertSavedCase(initial.cases, initial.id, { ...initial.cases[0], caseNotes: 'newer' }, 1000);
  const draft = { ...initial.cases[0], caseNotes: 'older tab draft' };
  const fork = copySavedCase(newer.cases, draft, 1000, initial.id);
  assert.notEqual(fork.id, initial.id);
  assert.equal(fork.cases.find(c => c.id === initial.id).caseNotes, 'newer');
  assert.equal(fork.cases.find(c => c.id === fork.id).caseNotes, 'older tab draft');
  assert.equal(fork.cases.find(c => c.id === fork.id).name, 'Training (copy)');
  const deleted = copySavedCase([], draft, 1000, initial.id);
  assert.notEqual(deleted.id, initial.id);
  assert.equal(deleted.cases.length, 1);
  assert.equal(deleted.cases[0].caseNotes, 'older tab draft');
});

test('replacing a case warns only when a recoverable investigation would be lost', () => {
  const edited = { saved: false, revision: 1 };
  const untouched = { saved: false, revision: 0 };
  assert.equal(caseReplacementNeedsWarning(1, edited, null), true);
  assert.equal(caseReplacementNeedsWarning(1, edited, 'breach'), true);
  assert.equal(caseReplacementNeedsWarning(1, untouched, null), true);
  assert.equal(caseReplacementNeedsWarning(1, untouched, 'breach'), false);
  assert.equal(caseReplacementNeedsWarning(1, { saved: true, revision: 1 }, null), false);
  assert.equal(caseReplacementNeedsWarning(null, edited, null), false);
  assert.equal(caseReplacementNeedsWarning(undefined, undefined, null), false);
});
