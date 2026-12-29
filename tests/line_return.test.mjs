import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs } from '../js/parse.js';
import { evidenceLineReturn } from '../js/query.js';

test('a finding return targets the exact inspected record and preserves match context', () => {
  const source = '2026/12/04 09:12:01 [error] 812#812: *44 user "visitor": password mismatch, client: 203.0.113.9, server: shop.example';
  const { lines } = parseLogs(source + '\n' + source);
  const origin = { line: lines[1], findingId: 'fictional-finding', inMatches: true, inUnreadMatches: false };
  assert.equal(evidenceLineReturn(lines, origin), origin);
  assert.equal(evidenceLineReturn([lines[0]], origin), null);
  assert.equal(evidenceLineReturn(parseLogs(source + '\n' + source).lines, origin), null);
  assert.equal(evidenceLineReturn(lines, null), null);
});
