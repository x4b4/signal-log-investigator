import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs } from '../js/parse.js';
import { runRules, DEFAULTS, reviewedStorylines } from '../js/rules.js';
import { storylinePage } from '../js/narrative.js';

test('all independent recorded storylines remain accessible in original order', () => {
  const raw = Array.from({length:7}, (_, i) => [
    ...Array.from({length:12}, (_,j) => `Dec 30 10:00:${String(j).padStart(2,'0')} demo${i} sshd[10]: Failed password for user${i} from 192.0.2.${i+20} port 1234 ssh2`),
    `Dec 30 10:01:00 demo${i} sshd[10]: Accepted password for user${i} from 192.0.2.${i+20} port 1234 ssh2`,
  ]).flat().join('\n');
  const { events } = parseLogs(raw), findings = runRules(events, DEFAULTS);
  const stories = reviewedStorylines(findings, events, DEFAULTS);
  assert.equal(stories.length,7);
  const pages = [0,1,2].map(i => storylinePage(stories, i));
  assert.deepEqual(pages.map(p => [p.start,p.end,p.count]), [[0,3,3],[3,6,3],[6,7,3]]);
  assert.deepEqual(pages.flatMap(p => p.rows), stories);
  assert.equal(storylinePage(stories,99).index,2);
  assert.equal(storylinePage(stories,-1).index,0);
  assert.equal(storylinePage(stories.slice(0,3)).count,1);
  assert.deepEqual(storylinePage([]).rows,[]);
});
