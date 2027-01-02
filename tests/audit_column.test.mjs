import test from 'node:test';
import assert from 'node:assert/strict';
import { prepare, planImportedLogs } from '../js/collect.js';
import { parseLogs, UNREAD_AUDIT } from '../js/parse.js';

const log = { Operation: 'UserLoggedIn', CreationTime: '2027-01-01T12:00:00Z', UserId: 'student@example.invalid', ClientIP: '192.0.2.10', Workload: 'AzureActiveDirectory', ResultStatus: 'Success' };
const encoded = JSON.stringify(log);
const cell = s => '"' + s.replaceAll('"', '""') + '"';
const decodedUnread = result => parseLogs(result.text).unparsed.map(row => {
  assert.ok(row.raw.startsWith(UNREAD_AUDIT));
  return JSON.parse(row.raw.slice(UNREAD_AUDIT.length));
});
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
  assert.deepEqual(decodedUnread(result), rows);
  assert.equal(parseLogs(result.text).events.length, 0);
  const duplicate = 'AuditData,AuditData\n' + cell(encoded) + ',' + cell(other);
  assert.deepEqual(decodedUnread(prepare(duplicate)), [cell(encoded) + ',' + cell(other)]);
  assert.equal(parseLogs(prepare(duplicate).text).events.length, 0);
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
  assert.deepEqual(decodedUnread(result), [raw]);
  assert.deepEqual(parseLogs(result.text).events.map(e => e.src), ['192.0.2.10']);
});

test('unread audit metadata cannot become unrelated log evidence or reset input context', () => {
  const ssh = '2027-01-01T12:00:00Z synthetic-host sshd[1]: Accepted password for trainee from 192.0.2.23 port 1234 ssh2';
  const xml = "<Event><EventID>4624</EventID><TimeCreated SystemTime='2027-01-01T12:00:00Z'/></Event>";
  const raw = ['1', '', cell(['notes', ssh, '# Signal: separate log input', xml].join('\n'))].join(',');
  const pasted = 'RecordId,AuditData,Metadata\n' + raw + '\n2,' + cell(encoded) + ',';
  const result = prepare(pasted);
  assert.equal(result.converted, 2);
  assert.deepEqual(decodedUnread(result), [raw]);
  assert.deepEqual(parseLogs(result.text).events.map(e => e.src), ['192.0.2.10']);
  const appended = planImportedLogs(pasted, [ssh.replace('192.0.2.23', '192.0.2.24')]);
  const parsed = parseLogs(prepare(appended.text).text);
  assert.deepEqual(parsed.events.map(e => [e.src, e.inputPart ?? 0]), [['192.0.2.10', 0], ['192.0.2.24', 1]]);
  assert.equal(parsed.unparsed.length, 1);
});

test('broken CSV quoting keeps complete records before damage and leaves the uncertain tail unread', () => {
  const before = '1,' + cell(encoded) + ',';
  const tail = ['2,,"unterminated', '3,' + cell(other) + ',', '2027-01-01T12:00:01Z training sshd[1]: Accepted password for trainee from 192.0.2.9 port 1234 ssh2'];
  const result = prepare('RecordId,AuditData,Metadata\n' + [before, ...tail].join('\n'));
  assert.deepEqual(decodedUnread(result), tail);
  assert.deepEqual(parseLogs(result.text).events.map(e => e.src), ['192.0.2.10']);
});


test('leading blank lines cannot hide the audit header or create evidence from metadata', () => {
  const ssh = '2027-01-01T12:00:00Z synthetic-host sshd[1]: Accepted password for trainee from 192.0.2.99 port 1234 ssh2';
  const raw = ['1', '', cell(['notes', ssh, '# Signal: separate log input', 'end'].join('\n'))].join(',');
  const good = '2,' + cell(encoded) + ',';
  const csv = 'RecordId,AuditData,Metadata\n' + raw + '\n' + good;
  for (const prefix of ['\n', ' \t\r\n\n', '\uFEFF\r\n\n', '\n \t\r\n\uFEFF']) {
    const pasted = prefix + csv;
    const ready = prepare(pasted);
    assert.equal(ready.converted, 2);
    assert.deepEqual(decodedUnread(ready), [raw]);
    assert.deepEqual(parseLogs(ready.text).events.map(e => [e.type, e.src]), [['Successful login', '192.0.2.10']]);
    const appended = planImportedLogs(pasted, [ssh.replace('192.0.2.99', '192.0.2.23')]);
    const parsed = parseLogs(prepare(appended.text).text);
    assert.deepEqual(parsed.events.map(e => [e.src, e.inputPart ?? 0]), [['192.0.2.10', 0], ['192.0.2.23', 1]]);
    assert.equal(parsed.unparsed.length, 1);
  }
  for (const input of ['\n ordinary log\n' + csv, '# Signal: separate log input\n' + csv, '\nordinary log']) {
    assert.equal(prepare(input).text, input);
    assert.equal(prepare(input).converted, 0);
  }
});
