import test from 'node:test';
import assert from 'node:assert/strict';
import { planBaselineLogs, planImportedLogs, prepare } from '../js/collect.js';
import { parseLogs, countLogLines, INPUT_BOUNDARY } from '../js/parse.js';
import { runRules, buildBaseline, DEFAULTS } from '../js/rules.js';

const first = '2026-12-01T10:00:00Z lab.example sshd[1]: Accepted publickey for visitor from 192.0.2.7 port 53101 ssh2';
const second = '2026-12-01T10:05:00Z lab.example sshd[2]: Accepted publickey for visitor from 192.0.2.8 port 53102 ssh2';
const current = '2026-12-02T10:00:00Z lab.example sshd[3]: Accepted publickey for visitor from 198.51.100.6 port 53103 ssh2';

test('baseline appends maintain anonymous input boundaries and never use the current logs as comparison', () => {
  const empty = planBaselineLogs('', [first]);
  assert.deepEqual(empty, {text:first, accepted:true});
  const baseline = planBaselineLogs(empty.text, [second]);
  assert.equal(baseline.text, [first,INPUT_BOUNDARY,second].join('\n'));
  assert.equal(countLogLines(baseline.text), 2);
  assert.deepEqual(parseLogs(baseline.text).events.map(e=>e.raw), [first,second]);
  const active = planImportedLogs('', [current]);
  assert.equal(active.text,current);
  const before = buildBaseline(parseLogs(baseline.text).events);
  const findings = runRules(parseLogs(active.text).events, {...DEFAULTS, baseline:before});
  const login = findings.find(f=>f.rule.id==='baseline-login');
  assert.ok(login);
  assert.deepEqual(login.evidence.map(e=>e.raw),[current]);
  assert.ok(!runRules(parseLogs(active.text).events,{...DEFAULTS, baseline:buildBaseline(parseLogs(planBaselineLogs('', [current]).text).events)}).some(f=>f.rule.id==='baseline-login'));
});

test('empty, headings-only, and oversized baseline selections keep previous comparison intact', () => {
  assert.deepEqual(planBaselineLogs(first, ['  ']), {text:first,accepted:false});
  const headings = planBaselineLogs(first, [INPUT_BOUNDARY]);
  assert.equal(headings.text, first); assert.equal(headings.accepted,false);
  const edge = planBaselineLogs(first,['fictional unread line\n'.repeat(99999)]);
  assert.equal(edge.accepted,true);assert.equal(countLogLines(edge.text),100000);
  const large = planBaselineLogs(first,['fictional unread line\n'.repeat(100000)]);
  assert.equal(large.text,first);assert.equal(large.accepted,false);assert.match(large.problem,/100,000 baseline lines/);
});

test('the baseline reader counts prepared records, not multiline export formatting or separators', () => {
  const exportText = JSON.stringify([{message:'fictional one'},{message:'fictional two'}],null,2);
  const prepared = prepare(exportText);
  assert.equal(prepared.converted,2);
  const plan = planBaselineLogs(first,[prepared.text]);
  assert.equal(countLogLines(plan.text),3);
  assert.equal(plan.text.split(INPUT_BOUNDARY).length,2);
  const pastedThenFile = planBaselineLogs(exportText,[first]);
  assert.equal(pastedThenFile.text,[prepared.text,INPUT_BOUNDARY,first].join('\n'));
  assert.equal(countLogLines(pastedThenFile.text),3);
});
