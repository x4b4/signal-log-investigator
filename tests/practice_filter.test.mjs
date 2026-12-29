import test from 'node:test';
import assert from 'node:assert/strict';
import { startPractice, KINDS, ofKind } from '../js/practice.js';
import { SCENARIOS } from '../js/samples.js';

const memory = () => { const m = {}; return { m, getItem: k => m[k] ?? null, setItem: (k, v) => { m[k] = v; }, removeItem: k => { delete m[k]; } }; };

test('unfinished practice list combines with difficulty and kind without changing progress', () => {
  const store = memory(), p = startPractice(SCENARIOS, store), beginner = SCENARIOS.filter(s => s.level === 'Beginner');
  const complete = beginner[0], partial = beginner.find(s => s !== complete && s.questions.length > 1);
  complete.questions.forEach((_, i) => p.record(complete, i)); p.record(partial, 0);
  const before = JSON.stringify(store.m);
  assert.deepEqual(p.visible('', 'Beginner'), beginner);
  assert.deepEqual(p.visible('', 'Beginner', true), beginner.filter(s => s !== complete));
  assert.ok(p.visible('', 'Beginner', true).includes(partial));
  for (const kind of Object.keys(KINDS)) {
    const all = ofKind(SCENARIOS, kind);
    assert.deepEqual(p.visible(kind, 'Advanced'), all, 'kind takes precedence over difficulty');
    assert.deepEqual(p.visible(kind, 'Advanced', true), all.filter(s => !p.solved(s)));
  }
  assert.equal(JSON.stringify(store.m), before, 'filter does not write progress');
  beginner.forEach(s => s.questions.forEach((_, i) => p.record(s, i)));
  assert.deepEqual(p.visible('', 'Beginner', true), []);
  assert.deepEqual(p.visible('', 'Beginner'), beginner);
  p.resetCase(complete); assert.deepEqual(p.visible('', 'Beginner', true), [complete]);
  p.reset(); assert.deepEqual(p.visible('', 'Beginner', true), beginner);
});
