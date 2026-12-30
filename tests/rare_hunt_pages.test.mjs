import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs } from '../js/parse.js';
import { runHunt, pageHuntRows, huntEvidenceSelection, resolveHuntEvidenceSelection } from '../js/hunts.js';

test('all recorded user agents and programs remain ranked by frequency with exact proof', () => {
  const web = agent => `192.0.2.5 - - [30/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "${agent}"`;
  const sudo = command => `2026-12-30T10:00:00Z example sudo: user : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=${command}`;
  const lines = [];
  for (let i = 1; i <= 21; i++) lines.push(web('TrainingAgent-' + i), sudo('/opt/training-' + i));
  lines.push(web('TrainingAgent-1'), web('TrainingAgent-1'), sudo('/opt/training-1 arg'), sudo('/opt/training-1 other'));
  const {events} = parseLogs(lines.join('\n'));
  assert.equal(events.length, lines.length);
  for (const [id, label, proof] of [
    ['rare-agents', 'TrainingAgent-1', [1, 43, 44]],
    ['rare-commands', '/opt/training-1', [2, 45, 46]]
  ]) {
    const rows = runHunt(id, events).rows;
    assert.equal(rows.length, 21);
    assert.ok(rows.every((row, i) => !i || row.n >= rows[i - 1].n));
    assert.equal(pageHuntRows(rows, 0).rows.length, 15);
    const second = pageHuntRows(rows, 1);
    assert.equal(second.rows.length, 6);
    const target = second.rows.at(-1);
    assert.equal(target.label, label);
    assert.equal(target.n, 3);
    assert.deepEqual(resolveHuntEvidenceSelection(huntEvidenceSelection(id, target), events).evidence.map(e => e.n), proof);
  }
  assert.equal(runHunt('rare-agents', events.filter(e => e.fields?.agent === 'TrainingAgent-1')).rows.length, 0);
});
