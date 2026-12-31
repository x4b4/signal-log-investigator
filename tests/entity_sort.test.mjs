import test from 'node:test';
import assert from 'node:assert/strict';
import { pageEntities, filterEntities } from '../js/query.js';

test('entity table ordering uses full filtered group, exact recorded counts and independent pages', () => {
  const make = (key, risk, count, findings = 0, kind = 'src') => ({
    kind, key, risk, events: Array.from({ length: count }, (_, n) => ({ n })),
    findings: new Set(Array.from({length: findings}, (_, i) => i))
  });
  const risk = make('host-2', 20, 2, 1);
  const long = make('host-201', 0, 5, 3);
  const tie = make('host-300', 0, 5, 1);
  const filler = Array.from({length: 201}, (_, i) => make('filler-' + i, 1, 1));
  const account = make('account', 25, 10, 3, 'user');
  const ranked = [account, risk, ...filler, long, tie];
  assert.equal(pageEntities(ranked, 'src', 0).rows[0], risk);
  assert.deepEqual(pageEntities(ranked, 'src', 0, 'events').rows.slice(0, 3), [long, tie, risk]);
  assert.deepEqual(pageEntities(ranked, 'src', 0, 'findings').rows.slice(0, 3), [long, risk, tie]);
  assert.deepEqual(pageEntities(filterEntities(ranked, 'host-'), 'src', 1, 'name').rows, [risk, long, tie]);
  assert.deepEqual(pageEntities(filterEntities(ranked, 'host-', true), 'src', 0, 'events').rows, [risk]);
  assert.deepEqual(pageEntities(ranked, 'user', 0, 'events').rows, [account]);
  assert.equal(ranked[1], risk);
});
