import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs } from '../js/parse.js';
import { runRules, DEFAULTS } from '../js/rules.js';
import { compile } from '../js/query.js';
import { describeEvent } from '../js/plain.js';

const prefix = '2026/12/04 09:12:01 [error] 812#812: *44 ';
const message = 'user "visitor": password mismatch';
const withText = 'user "visitor, request: "GET /illustrative HTTP/1.1"": password mismatch';
const context = ', client: 203.0.113.9, server: shop.example';
const request = ', request: "GET /recorded?x=1 HTTP/1.1"';
const raw = (body, tail = context + request) => prefix + body + tail;
const event = line => parseLogs(line).events[0];

test('Nginx uses the complete recorded request after the client and server, not earlier message text', () => {
  for (const [line, expected] of [[raw(message), '/recorded?x=1'], [raw(withText), '/recorded?x=1'],
    [raw(message, context.replace('203.0.113.9', '2001:db8::9') + request.replace('HTTP/1.1', 'HTTP/2.0') + ', host: "shop.example"'), '/recorded?x=1']]) {
    const e = event(line); assert.equal(e.raw, line); assert.equal(e.parser, 'weberror'); assert.equal(e.type, 'Failed login');
    assert.equal(e.fields.path, expected); assert.match(describeEvent(e), /for \/recorded\?x=1/);
    assert.ok(compile('path:=/recorded?x=1')(e)); assert.ok(!compile('path:=/illustrative')(e));
  }
});

test('missing, ambiguous or incomplete Nginx request context does not invent a page', () => {
  const lines = [raw(withText, context), raw(message, context + ', request: "GET /incomplete'),
    raw(message, context + request + ', request: "GET /other HTTP/1.1"'),
    raw(message, context.replace('203.0.113.9', 'unknown') + request),
    raw(message, context + ', client: 198.51.100.9' + request),
    raw(message, ', client: 203.0.113.9, request: "GET /without-server HTTP/1.1"')];
  const parsed = parseLogs(lines.join('\n'));
  assert.equal(parsed.events.length, lines.length); assert.equal(parsed.unparsed.length, 0);
  parsed.events.forEach((e, i) => {
    assert.equal(e.type, 'Failed login'); assert.equal(e.outcome, 'failure'); assert.equal(e.raw, lines[i]);
    assert.equal(e.fields.path, undefined); assert.match(describeEvent(e), /for a protected page/);
  });
  for (const path of ['/illustrative', '/incomplete', '/recorded?x=1', '/other', '/without-server']) assert.equal(parsed.events.filter(compile('path:=' + path)).length, 0);
});

test('conservative Nginx request handling changes neither password-failure counts nor raw evidence', () => {
  const lines = Array.from({length: 12}, (_, i) => raw(withText, context).replace('09:12:01', `09:12:${String(i).padStart(2, '0')}`));
  const c = parseLogs(lines.join('\n')), findings = runRules(c.events, DEFAULTS);
  assert.equal(c.events.length, 12); assert.ok(c.events.every(e => e.type === 'Failed login' && !e.fields.path));
  assert.deepEqual(findings.map(f => f.rule.id), ['brute-force']);
  assert.deepEqual(findings[0].evidence.map(e => e.raw), lines);
});
