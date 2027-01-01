import test from 'node:test';
import assert from 'node:assert/strict';
import { prepare, planImportedLogs, prepareAnalysisInputs } from '../js/collect.js';
import { parseLogs } from '../js/parse.js';

const cloud = {eventTime:'2026-12-30T12:00:00Z',eventSource:'signin.amazonaws.com',eventName:'ConsoleLogin',sourceIPAddress:'192.0.2.10',userIdentity:{type:'IAMUser',userName:'student'},responseElements:{ConsoleLogin:'Success'}};
const sign = {createdDateTime:'2026-12-30T12:00:00Z',userDisplayName:'Student',userPrincipalName:'student@example.invalid',appDisplayName:'Office',ipAddress:'192.0.2.11',status:{errorCode:0}};
const signs = [sign, {...sign,status:{errorCode:50126}}];
const graph = {'@odata.context':'https://graph.example/x','@odata.nextLink':'https://graph.example/x?token="quoted"','@odata.count':2,value:signs};

test('pasted JSON with a leading Unicode BOM retains all exported records', () => {
  for (const [data, rows] of [[{Records:[cloud]},[cloud]], [signs,signs], [{value:signs},signs]]) {
    const input = '\uFEFF' + JSON.stringify(data,null,2);
    const ready = prepare(input);
    assert.equal(ready.converted,rows.length);
    assert.equal(ready.text, rows.map(r=>JSON.stringify(r)).join('\n'));
    assert.equal(parseLogs(ready.text).events.length,rows.length);
    assert.equal(parseLogs(ready.text).unparsed.length,0);
  }
});

test('escaped Graph metadata never hides sign-in events', () => {
  const input = JSON.stringify(graph,null,2);
  const ready = prepare(input);
  assert.equal(ready.converted,2);
  assert.equal(ready.text, signs.map(r=>JSON.stringify(r)).join('\n'));
  assert.deepEqual(parseLogs(ready.text).events.map(e=>e.type),['Successful login','Failed login']);
  const line = 'Dec 30 02:00:00 training sshd[10]: Accepted publickey for student from 192.0.2.1 port 1234 ssh2';
  const added = planImportedLogs('\uFEFF'+input,[line]);
  assert.equal(added.accepted,true);
  assert.equal(parseLogs(prepareAnalysisInputs(added.text,'').ready.text).events.length,3);
});

test('malformed or ordinary JSON and other raw log text remain untouched', () => {
  for(const input of ['\uFEFFordinary log', '\uFEFF{"Records":[]}', '\uFEFF{"Records":[null]}', '\uFEFF'+JSON.stringify(cloud), JSON.stringify(graph)+'\n'+JSON.stringify(sign), '{"value":[{"x":1}]} trailing']) {
    assert.equal(prepare(input).converted,0,input);
    assert.equal(prepare(input).text,input);
  }
});
