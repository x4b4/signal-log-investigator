import test from 'node:test';
import assert from 'node:assert/strict';
import { runHunt, pageHuntRows, huntEvidenceSelection, resolveHuntEvidenceSelection } from '../js/hunts.js';

const event = (n, user, src, type = 'Successful login') => ({
  n, raw: 'fictional line ' + n, type, category: 'auth', user, src,
});
test('all accounts used from more than one source are ranked and pageable', () => {
  const events = [];
  for (let i = 1; i <= 21; i++) {
    for (let j = 1; j <= (i === 21 ? 4 : 2); j++)
      events.push(event(events.length + 1, 'tester' + i, '192.0.2.' + j));
  }
  events.push(event(100, 'tester20', '192.0.2.1'), event(101,'ignored','192.0.2.9'),
    event(102,'ignored','192.0.2.10','Failed login'));
  const rows = runHunt('many-sources', events).rows;
  assert.equal(rows.length, 21);
  assert.equal(rows[0].label, 'tester21');
  assert.equal(rows[0].n, 4);
  const second = pageHuntRows(rows, 1);
  assert.equal(second.rows.length, 6);
  assert.equal(rows.some(r => r.label === 'ignored'), false);
  const target = second.rows.find(r => r.label === 'tester20');
  assert.equal(target.n, 2);
  assert.equal(target.evidence.length, 3);
  assert.deepEqual(resolveHuntEvidenceSelection(huntEvidenceSelection('many-sources', target), events).evidence,
    events.filter(e => e.user === 'tester20'));
});
test('all sources touching three or more accounts preserve exact login evidence', () => {
  const events = [];
  for (let i = 1; i <= 21; i++)
    for (let j = 1; j <= (i === 21 ? 4 : 3); j++)
      events.push(event(events.length + 1, 'tester' + j, '192.0.2.' + i, j === 3 ? 'Failed login' : undefined));
  events.push(event(100, 'tester1', '192.0.2.20'), event(101,'tester1','192.0.2.99'),
    event(102,'tester2','192.0.2.99'));
  const rows = runHunt('wide-sources', events).rows;
  assert.equal(rows.length, 21);
  assert.equal(rows[0].label, '192.0.2.21');
  assert.equal(rows[0].n, 4);
  const second = pageHuntRows(rows, 1);
  assert.equal(second.rows.length, 6);
  assert.equal(rows.some(r => r.label === '192.0.2.99'),false);
  const target = second.rows.find(r => r.label === '192.0.2.20');
  assert.equal(target.n, 3);
  assert.equal(target.evidence.length, 4);
  assert.deepEqual(resolveHuntEvidenceSelection(huntEvidenceSelection('wide-sources', target), events).evidence,
    events.filter(e => e.src === '192.0.2.20'));
});
