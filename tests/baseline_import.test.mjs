import test from 'node:test';
import assert from 'node:assert/strict';
import { planBaselineLogs, planImportedLogs, prepare, prepareAnalysisInputs } from '../js/collect.js';
import { parseLogs, countLogLines, INPUT_BOUNDARY } from '../js/parse.js';
import { baselineUnreadPage, inputNumber } from '../js/query.js';
import { runRules, buildBaseline, baselineComparisonRows, baselineComparisonStatus, DEFAULTS } from '../js/rules.js';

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

test('adding current files rejects the entire selection when the combined prepared logs exceed the limit', () => {
  const draft = first + '  ';
  const atLimit = planImportedLogs(draft, ['fictional line\n'.repeat(99999)]);
  assert.equal(atLimit.accepted, true);
  assert.equal(countLogLines(atLimit.text), 100000);
  for (const parts of [['fictional line\n'.repeat(100000)], ['fictional line\n'.repeat(99999), second]]) {
    const rejected = planImportedLogs(draft, parts);
    assert.equal(rejected.accepted, false);
    assert.equal(rejected.text, draft);
    assert.match(rejected.problem, /100,000.*current logs were kept/);
  }
  assert.equal(planImportedLogs(draft, [INPUT_BOUNDARY]).accepted, false);
  assert.equal(planImportedLogs('', ['fictional line\n'.repeat(100001)]).accepted, false);
  const pasted = JSON.stringify([{message:'fictional one'},{message:'fictional two'}], null, 2);
  const valid = planImportedLogs(pasted, ['fictional line\n'.repeat(99998)]);
  assert.equal(valid.accepted, true);
  assert.equal(countLogLines(valid.text), 100000);
  const rejected = planImportedLogs(pasted, ['fictional line\n'.repeat(99999)]);
  assert.equal(rejected.accepted, false);
  assert.equal(rejected.text, pasted);
  assert.equal(planImportedLogs(draft, [second]).accepted, true);
});

test('pasted current and baseline logs are separately checked before parsing, at the exact prepared line limit', () => {
  const edge = 'fictional\n'.repeat(100000);
  const withHeading = INPUT_BOUNDARY + '\n' + edge;
  const over = edge + 'extra';
  const valid = prepareAnalysisInputs(withHeading, edge);
  assert.equal(valid.problem, undefined);
  assert.equal(countLogLines(valid.ready.text), 100000);
  assert.equal(countLogLines(valid.baseRaw), 100000);
  assert.deepEqual(prepareAnalysisInputs(over, first), {problem:'current'});
  assert.deepEqual(prepareAnalysisInputs(current, over), {problem:'baseline'});
  assert.deepEqual(prepareAnalysisInputs(over, over), {problem:'current'});
  const exportText = JSON.stringify([{message:'fictional one'},{message:'fictional two'}], null, 2);
  const prepared = prepareAnalysisInputs(exportText, exportText);
  assert.equal(prepared.ready.converted, 2);
  assert.equal(countLogLines(prepared.ready.text), 2);
  assert.equal(countLogLines(prepared.baseRaw), 2);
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

test('unread baseline review pages and searches only comparison lines, keeping anonymous input and physical line identities', () => {
  const text = planBaselineLogs(first + '\nunread anchor', [Array.from({length:251}, (_, i) => 'baseline unknown ' + (i + 1)).join('\n')]).text;
  const baseline = parseLogs(text), active = parseLogs('current unread\n' + current);
  const page = baselineUnreadPage(baseline);
  assert.equal(page.total, 252);
  assert.equal(page.matched, 252);
  assert.equal(page.multiInput, true);
  assert.equal(page.rows.length, 250);
  assert.deepEqual(page.rows[0], { n:2, raw:'unread anchor' });
  assert.equal(page.rows.at(-1).raw, 'baseline unknown 249');
  const tail = baselineUnreadPage(baseline, '', 1);
  assert.deepEqual(tail.rows.map(l => [l.n, inputNumber(l), l.raw]), [[253, 2, 'baseline unknown 250'], [254, 2, 'baseline unknown 251']]);
  assert.deepEqual(baselineUnreadPage(baseline, 'line:254', 1).rows, [tail.rows[1]]);
  assert.equal(baselineUnreadPage(baseline, 'input:2').total, 252);
  assert.equal(baselineUnreadPage(baseline, 'input:2').matched, 251);
  assert.equal(baselineUnreadPage(baseline, 'CURRENT UNREAD').matched, 0);
  assert.equal(baselineUnreadPage(baseline, 'BASELINE UNKNOWN 251').matched, 1);
  assert.equal(baselineUnreadPage(null).total, 0);
  assert.equal(baselineUnreadPage(parseLogs(first)).matched, 0);
  assert.equal(baselineUnreadPage(active).rows[0].raw, 'current unread');
  assert.deepEqual(baseline.events.map(e => e.raw), [first]);
  assert.deepEqual(active.events.map(e => e.raw), [current]);
});

test('comparison review exposes exactly the baseline records that contributed to each comparison set, including repeat lines', () => {
  const login = first;
  const failed = first.replace('Accepted publickey','Failed password');
  const cmd = '2026-12-01T10:00:01Z lab.example sudo: visitor : TTY=pts/1 ; PWD=/home/visitor ; USER=root ; COMMAND=/usr/bin/id -u';
  const fw = '2026-12-01T10:00:02Z lab.example kernel: [UFW ALLOW] IN= OUT=eth0 SRC=10.0.0.5 DST=192.0.2.9 PROTO=TCP SPT=51000 DPT=443';
  const inward = 'Dec 01 2026 10:00:03 fw1 : %ASA-6-302013: Built inbound TCP connection 7 for outside:203.0.113.9/50212 (203.0.113.9/50212) to inside:10.0.0.5/443 (192.0.2.2/443)';
  const baseline = parseLogs(planBaselineLogs([login, failed].join('\n'), [login, cmd, fw, inward, 'fictional unread']).text);
  assert.equal(baseline.events.length, 6);
  const b = buildBaseline(baseline.events);
  assert.deepEqual([...b.logins], ['visitor|192.0.2.7']);
  assert.deepEqual([...b.cmds], ['visitor|/usr/bin/id']);
  assert.deepEqual([...b.egress], ['192.0.2.9:443']);
  assert.deepEqual(baselineComparisonStatus(b), [
    {kind:'logins',count:1,status:'active'}, {kind:'cmds',count:1,status:'active'}, {kind:'egress',count:1,status:'active'}
  ]);
  assert.deepEqual(baselineComparisonStatus(b, {'baseline-login':false})[0], {kind:'logins',count:1,status:'disabled'});
  assert.deepEqual(baselineComparisonStatus(buildBaseline(parseLogs(first).events)).slice(1), [
    {kind:'cmds',count:0,status:'missing'}, {kind:'egress',count:0,status:'missing'}
  ]);
  assert.equal(baselineComparisonStatus(null, {'baseline-command':false})[1].status,'disabled');
  assert.deepEqual(baselineComparisonRows(baseline.events,'logins').map(l=>[l.n,inputNumber(l),l.raw]), [[1,1,login],[4,2,login]]);
  assert.deepEqual(baselineComparisonRows(baseline.events,'cmds').map(l=>[l.n,l.raw]), [[6,cmd]]);
  assert.deepEqual(baselineComparisonRows(baseline.events,'egress').map(l=>[l.n,l.raw]), [[8,fw]]);
  assert.deepEqual(baselineComparisonRows(baseline.events,'unknown'), []);
  const active = parseLogs(current);
  const findings = runRules(active.events, {...DEFAULTS,baseline:b}).filter(f=>f.rule.needsBaseline);
  assert.deepEqual(findings.map(f=>[f.rule.id,f.evidence.map(e=>e.raw)]), [['baseline-login',[current]]]);
});
