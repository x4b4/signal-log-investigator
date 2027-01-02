import test from 'node:test';
import assert from 'node:assert/strict';
import { planImportedLogs, prepare, prepareAnalysisInputs } from '../js/collect.js';
import { parseLogs, joinLogInputs, INPUT_BOUNDARY } from '../js/parse.js';

const first = 'Dec 30 02:00:00 training sshd[10]: Accepted publickey for student from 192.0.2.1 port 1234 ssh2';
const second = first.replace('192.0.2.1', '192.0.2.2');
const record = {eventTime:'2026-12-30T12:00:00Z',eventSource:'signin.amazonaws.com',eventName:'ConsoleLogin',sourceIPAddress:'192.0.2.10',userIdentity:{type:'IAMUser',userName:'student'},responseElements:{ConsoleLogin:'Success'}};
const cloud = JSON.stringify({Records:[record]},null,2);

test('adding a file to a pasted whole JSON export keeps all events and separate input boundaries', () => {
  const pasted = parseLogs(prepare(cloud).text);
  assert.equal(pasted.events.length, 1);
  const added = planImportedLogs(cloud, [first]);
  assert.equal(added.accepted, true);
  assert.equal(added.text, joinLogInputs([prepare(cloud).text, first]));
  const another = planImportedLogs(added.text, [second]);
  const ready = prepareAnalysisInputs(another.text, '');
  assert.equal(ready.problem, undefined);
  const actual = parseLogs(ready.ready.text);
  assert.deepEqual(actual.events.map(e => e.raw), [pasted.events[0].raw, first, second]);
  assert.equal(actual.unparsed.length, 0);
  assert.equal(another.text.split(INPUT_BOUNDARY).length, 3);
});

test('pasted array, Event Viewer XML and audit CSV conversions survive appending files', () => {
  const xml = '<Events><Event><System><EventID>4624</EventID><TimeCreated SystemTime="2026-12-30T12:00:00Z"/><Computer>lab.example</Computer></System><EventData><Data Name="TargetUserName">student</Data><Data Name="IpAddress">192.0.2.10</Data></EventData></Event></Events>';
  const audit = 'AuditData\n"' + JSON.stringify({Operation:'UserLoggedIn',CreationTime:'2026-12-30T12:00:00Z',UserId:'student@example.invalid',ClientIP:'192.0.2.10',Workload:'AzureActiveDirectory',ResultStatus:'Success'}).replaceAll('"','""') + '"';
  for (const raw of [JSON.stringify([record],null,2), xml, audit]) {
    const prepared = prepare(raw);
    assert.equal(prepared.converted,1);
    const appended = planImportedLogs(raw,[first,second]);
    assert.equal(appended.text, joinLogInputs([prepared.text,first,second]));
    const events = parseLogs(prepare(appended.text).text);
    assert.deepEqual(events.events.map(e=>e.raw),[...parseLogs(prepared.text).events.map(e=>e.raw),first,second]);
    assert.equal(events.unparsed.length, parseLogs(prepared.text).unparsed.length);
  }
});

test('empty additions and deliberate replacement preserve the existing draft behavior', () => {
  assert.deepEqual(planImportedLogs(cloud,['  ']),{text:cloud,accepted:false});
  assert.deepEqual(planImportedLogs(cloud,[first],true),{text:first,accepted:true});
  assert.equal(planImportedLogs(first,[second]).text,joinLogInputs([first,second]));
});

test('XML-shaped text inside a JSON log stays inside its actual record when preparing and appending', () => {
  const xml = "<Event><System><EventID>4624</EventID><TimeCreated SystemTime='2026-12-30T12:00:00Z'/><Computer>synthetic</Computer></System><EventData><Data Name='TargetUserName'>student</Data><Data Name='IpAddress'>192.0.2.99</Data></EventData></Event>";
  const outer = JSON.stringify({...record, additionalEventData:{note:xml, declaration:'<?xml version="1.0"?><Events></Events>'}});
  assert.equal(prepare(outer).text, outer);
  assert.equal(prepare(outer).converted, 0);
  assert.deepEqual(parseLogs(prepare(outer).text).events.map(e=>e.src), ['192.0.2.10']);
  const pasted = JSON.stringify({Records:[JSON.parse(outer)]}, null, 2);
  const added = planImportedLogs(pasted, [first]);
  const actual = parseLogs(prepareAnalysisInputs(added.text, '').ready.text);
  assert.deepEqual(actual.events.map(e => e.src), ['192.0.2.10', '192.0.2.1']);
  assert.equal(actual.events[0].raw, outer);
  const mixed = outer + '\n' + xml + '\n' + first;
  const prepared = prepare(mixed);
  assert.equal(prepared.converted, 1);
  assert.equal(prepared.text.split('\n')[0], outer);
  assert.deepEqual(parseLogs(prepared.text).events.map(e=>e.src), ['192.0.2.10', '192.0.2.99', '192.0.2.1']);
  const quoted = 'unrecognized message ' + xml;
  assert.equal(prepare(quoted).text, quoted);
  assert.equal(parseLogs(prepare(quoted).text).events.length, 0);
});

const googleRecord = {
  kind: 'admin#reports#activity',
  id: { time: '2027-01-02T02:00:00Z', applicationName: 'login', uniqueQualifier: 'synthetic' },
  actor: { email: 'student@example.invalid' }, ipAddress: '192.0.2.10',
  events: [{ name: 'login_success', parameters: [] }, { name: '2sv_disable', parameters: [] }]
};
test('single Google Workspace activity and JSON lines retain every event instead of only the first', () => {
  const expected = ['Successful login', 'Two-step sign-in turned off'];
  for (const raw of [JSON.stringify(googleRecord), '\uFEFF' + JSON.stringify(googleRecord, null, 2)]) {
    const prepared = prepare(raw);
    assert.equal(prepared.converted, 2);
    const parsed = parseLogs(prepared.text);
    assert.deepEqual(parsed.events.map(e => e.type), expected);
    assert.deepEqual(parsed.events.map(e => JSON.parse(e.raw).events), googleRecord.events.map(e => [e]));
    assert.deepEqual(parsed.events.map(e => e.n), [1, 2]);
    assert.equal(parsed.unparsed.length, 0);
    assert.equal(prepare(prepared.text).text, prepared.text, 'already expanded lines stay stable');
  }
  const mixed = first + '\r\n' + JSON.stringify(googleRecord) + '\r\n' + second;
  const ready = prepare(mixed);
  assert.equal(ready.converted, 2);
  assert.deepEqual(parseLogs(ready.text).events.map(e => e.type), ['Successful login', ...expected, 'Successful login']);
  assert.equal(ready.text.split(/\r?\n/)[0], first);
  assert.equal(ready.text.split(/\r?\n/).at(-1), second);
  const appended = planImportedLogs(JSON.stringify(googleRecord,null,2), [first]);
  const parsed = parseLogs(prepareAnalysisInputs(appended.text, '').ready.text);
  assert.deepEqual(parsed.events.map(e => [e.type, e.inputPart ?? 0]), [...expected.map(type => [type, 0]), ['Successful login', 1]]);
  const baseline = prepareAnalysisInputs(first, JSON.stringify(googleRecord,null,2));
  assert.deepEqual(parseLogs(baseline.baseRaw).events.map(e => e.type), expected);
});

test('Google Workspace expansion keeps unknown or invalid sibling evidence, not arbitrary nested activity text', () => {
  const raw = JSON.stringify({...googleRecord, events:[{name:'login_success'},null,{name:'unknown_action'}]});
  const prepared = prepare(raw);
  assert.equal(prepared.converted, 3);
  const result = parseLogs(prepared.text);
  assert.deepEqual(result.events.map(e=>e.type), ['Successful login','Other','Google Workspace activity']);
  assert.deepEqual(JSON.parse(result.events[1].raw).events,[null]);
  assert.equal(result.events[1].category,'system');
  for (const ordinary of [
    JSON.stringify({...record, additionalEventData:googleRecord}),
    JSON.stringify({...record, events:googleRecord.events}),
    JSON.stringify({...googleRecord,id:{applicationName:'login'}}),
    JSON.stringify({...googleRecord,events:[googleRecord.events[0]]})
  ]) {
    assert.equal(prepare(ordinary).text,ordinary);
    assert.equal(prepare(ordinary).converted,0);
  }
  const pretty = JSON.stringify({...googleRecord, events:[googleRecord.events[0]]},null,2);
  assert.deepEqual(parseLogs(prepare(pretty).text).events.map(e=>e.type), ['Successful login']);
});
