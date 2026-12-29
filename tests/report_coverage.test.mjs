import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs, joinLogInputs } from '../js/parse.js';
import { DEFAULTS } from '../js/rules.js';
import { makeRedactor, redactDeep } from '../js/evidence.js';
import { importedCase } from '../js/cases.js';
import { toMarkdown, toHTML, toJSON, redactInputLog } from '../js/report.js';

const login = '2026-12-01T10:00:01Z training sshd[1]: Failed password for 200 from 203.0.113.80 port 1234 ssh2';
const later = '2026-12-01T10:00:02Z training sshd[1]: Accepted password for baker from 203.0.113.81 port 1234 ssh2';
const heading = '#Fields: date time c-ip cs-method cs-uri-stem sc-status';
const unread = Array.from({length:250}, (_,i)=> 'unread fictional row ' + (i+1));
const asCase = log => ({ ...parseLogs(log), log, name:'Fictional report', cfg:DEFAULTS, findings:[], storylines:[], verdicts:{}, notes:{}, caseNotes:'Fictional note for 200', plan:{} });

test('report and case file show exact anonymous input coverage and label omitted unread lines', () => {
  const log = joinLogInputs([login+'\nunread first', heading, [later,...unread].join('\n')]);
  const c = asCase(log), md = toMarkdown(c), json = JSON.parse(toJSON(c));
  const expected = [{number:1,read:1,unread:1},{number:3,read:1,unread:250}];
  assert.equal(c.lines.length,253);
  assert.match(md, /\| Input \| Read \| Unread \|\n\|---\|---\|---\|\n\| 1 \| 1 \| 1 \|\n\| 3 \| 1 \| 250 \|/);
  assert.match(md, /First 200 unread lines below; 51 more are not shown\./);
  assert.equal(md.split('\n').filter(line => /^L\d+  /.test(line)).length,200);
  assert.match(md, /unread fictional row 199\n/);
  assert.doesNotMatch(md, /unread fictional row 200\n/);
  assert.deepEqual(json.stats.inputCoverage,expected);
  assert.deepEqual(json.events.map(e => [e.line,e.input]), [[1,1],[6,3]]);
  assert.equal(json.schema,1);
  assert.equal(json.log,log);
  assert.equal(importedCase(json).raw,log);
  const html=toHTML(c,md);
  assert.match(html, /<td>Input<\/td><td>Read<\/td><td>Unread<\/td>/);
  assert.match(html, /First 200 unread lines below; 51 more are not shown/);
});

test('redacted exports keep generated numeric counts while hiding private numeric accounts and log values', () => {
  const log=joinLogInputs([Array(200).fill(login).join('\n'), [...Array.from({length:200},(_,i)=>'fictional unknown '+(i+1)), 'password=fictional-secret'].join('\n')]);
  const c=asCase(log), redact=makeRedactor(c.events,c.lines);
  assert.notEqual(redact('200'),'200');
  const md=toMarkdown({...c,name:'Redacted case'},redact);
  assert.match(md,/\| 1 \| 200 \| 0 \|/);
  assert.match(md,/\| 2 \| 0 \| 201 \|/);
  assert.match(md,/First 200 unread lines below; 1 more is not shown\./);
  assert.match(md,/Fictional note for user-\d+/);
  assert.doesNotMatch(md,/203\.0\.113\.80|fictional-secret|Fictional note for 200/);
  const j=JSON.parse(toJSON({...c,name:'Redacted case'}, {redacted:true}));
  const {log:raw,...rest}=j, safe={...redactDeep(rest,redact),log:redactInputLog(raw,redact)};
  assert.deepEqual(safe.stats.inputCoverage,[{number:1,read:200,unread:0},{number:2,read:0,unread:201}]);
  assert.equal(safe.events[0].input,1);
  assert.doesNotMatch(JSON.stringify(safe),/203\.0\.113\.80|fictional-secret|Fictional note for 200/);
});

test('single-input case schema stays unchanged; text previews oversized input tables explicitly', () => {
  const single=asCase(login+'\nunread one'), singleJSON=JSON.parse(toJSON(single));
  assert.equal(Object.hasOwn(singleJSON.stats,'inputCoverage'),false);
  assert.equal(Object.hasOwn(singleJSON.events[0],'input'),false);
  assert.doesNotMatch(toMarkdown(single),/By input|more are not shown/);
  const many=asCase(joinLogInputs(Array.from({length:202},(_,i)=>'unknown input '+(i+1))));
  const md=toMarkdown(many), all=JSON.parse(toJSON(many)).stats.inputCoverage;
  assert.match(md,/Showing 200 of 202 inputs\. The JSON case file has all counts\./);
  assert.match(md,/\| 200 \| 0 \| 1 \|/);
  assert.doesNotMatch(md,/\| 201 \| 0 \| 1 \|/);
  assert.equal(all.length,202);
  assert.deepEqual(all.at(-1),{number:202,read:0,unread:1});
});
