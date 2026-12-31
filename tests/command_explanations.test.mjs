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
  assert.deepEqual(known.map(c => c.firstLine), commands.map((_, i) => i + 1));
  const reversed = explainCommands([...events].reverse()).known;
  assert.equal(reversed.find(c => c.command === commands[0]).firstLine, 1);
  assert.equal(commandExplanationPage(known,-5).index,0);
});

test('command proof is the exact first physical evidence line, not a matching substring', () => {
  const event = (n, command) => ({ n, type: 'Privileged command', fields: { command } });
  const { known, unknown } = explainCommands([
    event(20, '/bin/cat /tmp/example-long'), event(12, '/bin/cat /tmp/example'),
    event(3, '/bin/cat /tmp/example-long'), event(4, '/opt/unknown-training-program'),
    event(undefined, '/bin/id')
  ]);
  assert.equal(unknown, 1);
  assert.deepEqual(known.map(c => [c.command, c.firstLine]), [
    ['/bin/cat /tmp/example-long', 3], ['/bin/cat /tmp/example', 12], ['/bin/id', null]
  ]);
});
