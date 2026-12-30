import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs } from '../js/parse.js';
import { runRules, buildStorylines, DEFAULTS } from '../js/rules.js';
import { SCENARIOS } from '../js/samples.js';
import { shortAnswer, describeEvent } from '../js/plain.js';
import { commandsFor } from '../js/commands.js';
import { prevention } from '../js/prevent.js';
import { compile, eventFieldFilter, narrowEventQuery } from '../js/query.js';

const analyze = text => { const p = parseLogs(text), findings = runRules(p.events, DEFAULTS); return { ...p, findings, storylines: buildStorylines(findings, p.events, DEFAULTS) }; };
const one = line => { const { events } = parseLogs(line); assert.equal(events.length, 1, line); return events[0]; };
const see = line => { const e = one(line); return [e.parser, e.host, e.type, e.user, e.src]; };
const fail = 'login failure for user admin from 203.0.113.9 via ssh';

test('MikroTik: a login is read in every way the router writes it', () => {
  const want = host => ['mikrotik', host, 'Failed login', 'admin', '203.0.113.9'];
  for (const [line, host, clock] of [
    [`2026-10-02 17:35:45 system,error,critical ${fail}`, undefined, 'local'],
    [`Oct/02/2026 17:35:45 system,error,critical ${fail}`, undefined, 'local'],
    [`oct/02/2026 17:35:45 system,error,critical ${fail}`, undefined, 'local'],
    [`17:35:45 system,error,critical ${fail}`, undefined, undefined],
    [`system,error,critical ${fail}`, undefined, undefined],
    [`<27>Nov 18 10:43:49 MikroTik ${fail}`, 'MikroTik', 'local'],
    [`Aug  3 00:14:19 192.0.2.1 system,error,critical ${fail}`, '192.0.2.1', 'local'],
    [`2026-10-02T17:35:45+02:00 rb1 system,error,critical ${fail} app=ssh duser=admin outcome=failure src=203.0.113.9`, 'rb1', 'abs']
  ]) { assert.deepEqual(see(line), want(host), line); assert.equal(one(line).time?.clock, clock, line); }
  assert.equal(one(`Oct/02/2026 17:35:45 system,error,critical ${fail}`).time.time, Date.UTC(2026, 9, 2, 17, 35, 45));
  assert.deepEqual(see('system,info,account user admin logged in from 10.0.4.9 via winbox').slice(2), ['Successful login', 'admin', '10.0.4.9']);
  assert.equal(one('system,info,account user admin logged out from 10.0.4.9 via winbox').type, 'Session closed');
  assert.deepEqual(see('system,info,account user admin logged in via local').slice(2), ['Successful login', 'admin', undefined]);
  assert.equal(one('system,info,account user admin logged in from 02:00:5E:10:00:31 via winbox').src, undefined, 'a hardware address is not an IP address');
});

test('MikroTik: conflicting logout addresses do not identify the user', () => {
  const prefix = '2026-10-02T17:35:45+02:00 rb1 system,info,account user admin logged out from 10.0.4.9 via winbox';
  const suffix = ' app=winbox duser=admin outcome=success src=';
  const conflict = one(prefix + suffix + '203.0.113.9');
  assert.deepEqual([conflict.type, conflict.user, conflict.src, conflict.fields.through],
    ['Session closed', undefined, '203.0.113.9', 'winbox']);
  const consistent = one(prefix + suffix + '10.0.4.9');
  assert.deepEqual([consistent.type, consistent.user, consistent.src, consistent.fields.through],
    ['Session closed', 'admin', '10.0.4.9', 'winbox']);
  assert.equal(one(prefix).user, 'admin');
});

test('MikroTik: a typed name cannot fake its address', () => {
  assert.equal(one('system,error,critical login failure for user x from 10.0.0.1 via ssh from 203.0.113.9 via winbox').src, '203.0.113.9');
  const typed = 'x from 10.0.0.1 via ssh app=ssh duser=x outcome=failure src=10.0.0.1';
  assert.equal(one(`system,error,critical login failure for user ${typed} from 203.0.113.9 via ssh app=ssh duser=${typed} outcome=failure src=203.0.113.9`).src, '203.0.113.9');
  assert.equal(one('system,error,critical login failure for user a logged in from 203.0.113.9 via ssh').type, 'Failed login');
});

const wire = (prefix, ends, proto = 'TCP (SYN)') => `Feb  3 11:43:03 rb1 firewall,info ${prefix}input: in:ether1 out:(unknown 0), connection-state:new src-mac 02:00:5e:10:00:01, proto ${proto}, ${ends}, len 60`;
test('MikroTik: firewall lines count as blocked or allowed only when the prefix says so', () => {
  const show = line => { const e = one(line); return [e.type, e.src, e.fields.dst, e.fields.dport]; };
  const ends = '203.0.113.9:43277->192.0.2.2:22', rest = ['203.0.113.9', '192.0.2.2', 22];
  assert.deepEqual(show(wire('', ends)), ['Connection noted', ...rest]);
  for (const p of ['DROP ', 'v4_drop_4r409_in ', 'IP4-FWD-DROP: ']) assert.deepEqual(show(wire(p, ends)), ['Firewall deny', ...rest], p);
  assert.deepEqual(show(wire('accept-wan ', ends)), ['Firewall allow', ...rest]);
  assert.equal(show(wire('dropbox ', ends))[0], 'Connection noted');
  assert.equal(show(wire('drop-not-accept ', ends))[0], 'Connection noted');
  assert.deepEqual(show(wire('drop ', '203.0.113.9->192.0.2.2', 'ICMP (type 8, code 0)')), ['Firewall deny', '203.0.113.9', '192.0.2.2', undefined]);
  assert.deepEqual(show(wire('drop ', '[2001:db8::9]:43277->[2001:db8::2]:22')), ['Firewall deny', '2001:db8::9', '2001:db8::2', 22]);
  const nat = 'Feb  3 11:42:56 rb1 v4_drop_last forward: in:ether1_gw out:bridge1, connection-state:new,dnat src-mac 02:00:5e:10:00:01, proto UDP, 203.0.113.9:2842->10.0.4.19:123, NAT 203.0.113.9:2842->(192.0.2.2:123->10.0.4.19:123), len 36';
  assert.deepEqual(show(nat), ['Firewall deny', '203.0.113.9', '10.0.4.19', 123]);
  assert.equal(parseLogs(wire('drop ', '203.0.113.9:43277->')).unparsed.length, 1, 'a cut line is not guessed at');
  const c2 = (prefix, a) => analyze(wire(prefix, a)).findings.some(f => f.rule.id === 'c2-port');
  assert.equal(c2('accept ', '10.0.4.20:50000->198.51.100.200:4444'), true);
  assert.equal(c2('', '10.0.4.20:50000->198.51.100.200:4444'), false);
});

test('MikroTik: new accounts are findings; ordinary changes, jobs and unnamed accounts are not', () => {
  const made = said => analyze(`Aug  3 00:16:19 rb1 system,info ${said}`).findings.filter(f => f.rule.id === 'account-change').map(f => f.key);
  assert.deepEqual(made('ppp secret added by winbox-3.41/tcp-msg(winbox):admin@203.0.113.9 (*2 = /ppp secret add name=helper service=pptp)'), ['helper']);
  assert.deepEqual(made('user helper added by admin'), ['helper']);
  assert.deepEqual(made('ppp secret added by admin'), [], 'nobody is blamed when the router leaves the name out');
  assert.deepEqual(made('user helper removed by admin'), []);
  for (const change of [
    'user helper changed by admin',
    'user helper changed by admin (*2 = /user set name=helper disabled=yes)',
    'user helper changed by admin (*2 = /user set name=helper group=read)',
    'user helper changed by admin (*2 = /user set name=helper group=full)',
    'user helper changed by admin (*2 = /user set name=helper comment="Routine maintenance")',
  ]) {
    assert.deepEqual(made(change), [], change);
    const e = one('Aug  3 00:16:19 rb1 system,info ' + change);
    assert.equal(e.type, 'Router setting changed', change);
    assert.equal(e.user, 'admin', change);
    assert.match(e.fields.change, /^user helper changed/);
  }
  assert.deepEqual(made('user helper added by admin (*2 = /user add name=helper group=full)'), ['helper']);

  const job = one('2026-10-02 17:33:27 system,info static dns entry added by scheduler:add-nas-dns (*2 = /ip dns static add address=192.168.88.20 name=nas.lan)');
  assert.deepEqual([job.type, job.user], ['Router setting changed', undefined]);
  assert.deepEqual(see('system,info filter rule changed by ssh:admin@10.0.4.9').slice(2), ['Router setting changed', 'admin', '10.0.4.9']);
});

test('MikroTik: other lines stay out of the way, and other logs are left alone', () => {
  assert.equal(one('2026-10-02 17:34:34 interface,info lo link up').type, 'Other MikroTik event');
  for (const line of [`Nov 18 10:43:49 web-01 app[3]: ${fail}`, `Nov 18 10:43:49 web-01 app: user bob logged in from 10.0.0.1 now`, 'some,info text'])
    assert.ok(!parseLogs(line).events.some(e => e.parser === 'mikrotik'), line);
  for (const said of ['login failure for user ' + ' from 1.1.1.1 via ssh'.repeat(150), 'firewall,info ' + 'a in:b out:c, '.repeat(250), 'system,info ' + 'x added by '.repeat(300), 'system,'.repeat(500) + 'info x']) {
    const t = performance.now(); parseLogs(`Nov 18 10:43:49 rb1 ${said}`); parseLogs(`Nov 18 10:43:49 rb1 system,info ${said}`); assert.ok(performance.now() - t < 250, said.slice(0, 40));
  }
});

test("a guessed router password and a planted VPN account are one break-in", () => {
  const c = analyze(SCENARIOS.find(s => s.id === 'mikrotik').text), s = c.storylines[0];
  assert.deepEqual(c.unparsed, []); assert.ok(c.events.every(e => e.parser === 'mikrotik'));
  assert.equal(shortAnswer(c).title, 'This looks like a break-in'); assert.equal(s.src, '203.0.113.61');
  for (const id of ['port-sweep', 'success-after-fail', 'account-change']) assert.ok(s.findings.some(f => f.rule.id === id), id);
  assert.match(prevention(s)[0].text, /^Allow router logins only from/);
  for (const e of c.events) assert.doesNotMatch(describeEvent(e), /undefined/);
});

test('MikroTik commands need a plain name and never switch off admin', () => {
  const made = (target, path = 'ppp secret') => commandsFor('disable', target, [{ parser: 'mikrotik', fields: { target, path } }]).map(x => x.text);
  assert.deepEqual(made('helper'), ['/ppp secret disable [find name="helper"]\n/ppp active remove [find name="helper"]']);
  assert.deepEqual(made('helper', 'user'), ['/user disable [find name="helper"]']);
  assert.deepEqual(made('admin', 'user'), []); assert.deepEqual(made('x";/system reset'), []);
  assert.deepEqual(commandsFor('block', '203.0.113.9', [{ parser: 'mikrotik', fields: {} }]).map(x => x.text), ['/ip firewall raw add chain=prerouting src-address=203.0.113.9 action=drop']);
});

test('MikroTik: recorded access channels are exact, scoped inspector pivots', () => {
  const lines = [
    '2026-10-02 17:35:45 rb1 system,error,critical login failure for user admin from 203.0.113.9 via ssh',
    '2026-10-02 17:35:46 rb1 system,info,account user admin logged in from 192.0.2.9 via winbox',
    '2026-10-02 17:35:47 rb1 system,info,account user admin logged out from 192.0.2.9 via winbox',
    '2026-10-02 17:35:48 rb2 system,info,account user admin logged in from 192.0.2.9 via winbox',
    '2026-10-02 17:35:49 rb1 system,info,account user admin logged in via local',
    '2026-10-02 17:35:50 rb1 ppp,info,account helper logged out, 14 100 200 3 4',
  ];
  const c = analyze(lines.join('\n'));
  assert.deepEqual(c.unparsed, []);
  const [ssh, login, logout, otherRouter, local, vpn] = c.events;
  assert.deepEqual(c.events.map(e => e.raw), lines);
  assert.equal(logout.type, 'Session closed');
  assert.equal(logout.outcome, null);
  assert.equal(logout.fields.through, 'winbox');
  assert.equal(eventFieldFilter(ssh, 'through', 'ssh'), 'routeraccess:ssh');
  assert.equal(eventFieldFilter(login, 'through', 'winbox'), 'routeraccess:winbox');
  assert.equal(eventFieldFilter(logout, 'through', 'winbox'), 'routeraccess:winbox');
  assert.equal(eventFieldFilter(local, 'through', 'local'), 'routeraccess:local');
  assert.equal(eventFieldFilter(vpn, 'through', 'winbox'), null);
  const impostor = { ...login, parser: 'sshd' };
  assert.equal(eventFieldFilter(impostor, 'through', 'winbox'), null);
  assert.equal(eventFieldFilter(login, 'through', 'WINBOX'), null);
  assert.deepEqual(compile('routeraccess:=winbox').unknownFields, []);
  assert.deepEqual([...c.events, impostor].filter(compile('routeraccess:=winbox')).map(e => e.n), [login.n, logout.n, otherRouter.n]);
  const scoped = narrowEventQuery('host:=="rb1"', eventFieldFilter(logout, 'through', 'winbox'));
  assert.deepEqual(c.events.filter(compile(scoped)).map(e => e.n), [login.n, logout.n]);
  assert.deepEqual(c.events.filter(compile('routeraccess:=ssh')).map(e => e.n), [ssh.n]);
  assert.deepEqual(c.findings, []);
});
