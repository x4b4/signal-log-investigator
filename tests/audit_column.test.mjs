import test from 'node:test';
import assert from 'node:assert/strict';
import { prepare, planImportedLogs } from '../js/collect.js';
import { parseLogs } from '../js/parse.js';

const log = { Operation: 'UserLoggedIn', CreationTime: '2027-01-01T12:00:00Z', UserId: 'student@example.invalid', ClientIP: '192.0.2.10', Workload: 'AzureActiveDirectory', ResultStatus: 'Success' };
const encoded = JSON.stringify(log);
const cell = s => '"' + s.replaceAll('"', '""') + '"';
const other = JSON.stringify({ ...log, ClientIP: '192.0.2.99' });

test('audit CSV uses the exact named column, including quoted commas and neighboring JSON', () => {
  const row = [cell('a "quoted", ID'), cell(encoded), cell(other)].join(',');
  const result = prepare('\uFEFF"RecordId","AuditData","Metadata"\r\n' + row);
  assert.equal(result.text, encoded);
  assert.equal(result.converted, 1);
  assert.equal(parseLogs(result.text).events.length, 1);
  assert.doesNotMatch(result.text, /192\.0\.2\.99/);
  const appended = planImportedLogs('RecordId,AuditData,Metadata\n' + row, ['unrecognized training line']);
  assert.equal(parseLogs(appended.text).events.length, 1);
});

test('empty, malformed or ambiguous audit columns are not replaced with a neighboring record', () => {
  const rows = ['1,,' + cell(other), '2,' + cell('{"broken":') + ',' + cell(other),
    '3,' + cell(encoded) + ',"unclosed', '4,' + cell(encoded), '5,' + cell(encoded) + ',,extra'];
  const result = prepare('RecordId,AuditData,Metadata\n' + rows.join('\n'));
  assert.equal(result.text, rows.join('\n'));
  assert.equal(parseLogs(result.text).events.length, 0);
  const duplicate = 'AuditData,AuditData\n' + cell(encoded) + ',' + cell(other);
  assert.equal(prepare(duplicate).text, duplicate);
});

test('multiline quoted audit records and metadata stay within their own CSV record', () => {
  const pretty = JSON.stringify(log, null, 2).replaceAll('\n', '\r\n');
  const next = JSON.stringify({...log, ClientIP: '192.0.2.11'});
  const row = ['1', cell(pretty), cell('first line\r\nsecond line, with "quotes"')].join(',');
  const result = prepare('RecordId,AuditData,Metadata\r\n' + row + '\r\n2,' + cell(next) + ',');
  assert.equal(result.converted, 2);
  assert.equal(result.text.split('\n').length, 2);
  const events = parseLogs(result.text);
  assert.equal(events.unparsed.length, 0);
  assert.deepEqual(events.events.map(e => e.src), ['192.0.2.10', '192.0.2.11']);
  assert.deepEqual(JSON.parse(result.text.split('\n')[0]), log);
  const appended = planImportedLogs('RecordId,AuditData,Metadata\r\n' + row, [next]);
  assert.deepEqual(parseLogs(appended.text).events.map(e => e.src), ['192.0.2.10', '192.0.2.11']);
});

test('multiline neighboring metadata cannot supply a missing audit record', () => {
  const raw = ['1', '', cell('notes\n' + other + '\nend')].join(',');
  const result = prepare('RecordId,AuditData,Metadata\n' + raw + '\n2,' + cell(encoded) + ',');
  assert.equal(result.text, raw + '\n' + encoded);
  assert.deepEqual(parseLogs(result.text).events.map(e => e.src), ['192.0.2.10']);
});
