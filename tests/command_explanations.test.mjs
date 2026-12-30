import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs } from '../js/parse.js';
import { explainCommands, commandExplanationPage } from '../js/explain.js';

test('every distinct known command can be read, and genuinely unknown ones stay counted separately', () => {
  const commands = Array.from({length: 19}, (_, i) => `/bin/cat /tmp/example-${i}`);
  const raw = [...commands, commands[0], '/opt/unknown-training-program'].map(c =>
    `Nov 30 08:22:41 h sudo: eve : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=${c}`).join('\n');
  const {events} = parseLogs(raw);
  const {known, unknown} = explainCommands(events);
  assert.equal(known.length, 19);
  assert.equal(unknown, 1);
  assert.deepEqual([0,1,2].flatMap(i => commandExplanationPage(known,i).rows.map(r => r.command)), commands);
  assert.equal(commandExplanationPage(known,99).index,2);
  assert.equal(commandExplanationPage(known,-5).index,0);
});
