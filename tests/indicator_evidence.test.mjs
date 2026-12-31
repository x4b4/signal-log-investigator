import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs } from '../js/parse.js';
import { DEFAULTS, runRules } from '../js/rules.js';
import { SCENARIOS } from '../js/samples.js';
import { selectEvents } from '../js/query.js';
import { extractIndicators, indicatorEvidenceSelection, resolveIndicatorEvidenceSelection, filterIndicators, pageIndicators } from '../js/evidence.js';

const analyze = text => { const p = parseLogs(text); return { ...p, findings: runRules(p.events, DEFAULTS) }; };

test('indicator evidence uses the exact extraction rules and physical lines, not text matches', () => {
  const made = (n, fields = {}) => ({ n, raw: 'training line ' + n, ...fields });
  const url = 'http://example.invalid/a', file = '/tmp/test', addr = '203.0.113.7', account = 'new@example.invalid', agent = 'Fake Test Agent';
  const rows = [
    made(1, { src: addr, category: 'web', fields: { path: url, agent } }),
    made(2, { type: 'Program connected out', fields: { dst: addr, command: 'echo ' + file } }),
    made(3, { src: addr + '7', category: 'web', fields: { path: url + 'b', agent: agent + ' 2' } }),
    made(4, { category: 'account', fields: { target: account }, user: 'admin@example.invalid' }),
    made(5, { type: 'Successful login', user: account }),
    made(6, { type: 'Failed login', user: account }),
    made(7, { user: 'mail@example.invalid', fields: { forwardTo: ['forward@outside.invalid'] } }),
    made(8, { raw: addr + ' ' + url + ' ' + file + ' ' + account + ' ' + agent }),
    made(9, { category: 'web', fields: { agent }, src: addr })
  ];
  const finding = (id, rule, evidence, key) => ({ id, rule: { id: rule }, evidence, key });
  const findings = [
    finding('web', 'test', [rows[0], rows[2], rows[7]]),
    finding('outbound', 'test', [rows[1], rows[0]]),
    finding('account', 'account-change', [rows[3]], account),
    finding('login', 'success-after-fail', [rows[5], rows[4]]),
    finding('mail', 'mail-forward', [rows[6]]),
    finding('benign', 'test', [rows[8]])
  ];
  const verdicts = { benign: 'benign' };
  const matches = (group, value) => {
    const scope = indicatorEvidenceSelection(findings, verdicts, group, value);
    return selectEvents(rows, '', null, resolveIndicatorEvidenceSelection(scope, findings, verdicts)).rows.map(e => e.n);
  };
  assert.deepEqual(matches('addresses', addr), [1, 2], 'source and explicit outward destination');
  assert.deepEqual(matches('urls', url), [1]);
  assert.deepEqual(matches('files', file), [2]);
  assert.deepEqual(matches('agents', agent), [1]);
  assert.deepEqual(matches('accounts', account), [4, 5], 'target and successful login only, not the failed login');
  assert.deepEqual(matches('accounts', 'forward@outside.invalid'), [7]);
  assert.equal(indicatorEvidenceSelection(findings, verdicts, 'files', file + 'x'), null);
  assert.equal(indicatorEvidenceSelection(findings, verdicts, 'wrong', addr), null);
  const scope = indicatorEvidenceSelection(findings, verdicts, 'addresses', addr);
  const replacement = made(1, { raw: 'changed log', src: addr });
  const newEvidence = made(10, { src: addr });
  const after = [finding('web', 'test', [replacement, newEvidence]), findings[1]];
  assert.deepEqual(resolveIndicatorEvidenceSelection(scope, after.slice(0, 1), {}).evidence, [], 'no introduced or rewritten physical lines');
  assert.deepEqual(resolveIndicatorEvidenceSelection(scope, findings, { ...verdicts, web: 'benign', outbound: 'benign' }).evidence, []);
  assert.deepEqual(selectEvents(rows, '', null, resolveIndicatorEvidenceSelection(scope, [], {})).rows, [], 'lost proof never widens to whole log');
});

test('all indicators from authored scenarios have exact selectable proof; export values stay distinct', () => {
  for (const scenario of SCENARIOS) {
    const { findings } = analyze(scenario.text);
    for (const [group, values] of Object.entries(extractIndicators(findings, {}))) {
      assert.deepEqual(values, [...new Set(values)].sort());
      for (const value of values) {
        const scope = indicatorEvidenceSelection(findings, {}, group, value);
        assert.ok(scope?.evidence.length, scenario.id + ': ' + group + ' ' + value);
        const proof = resolveIndicatorEvidenceSelection(scope, findings, {});
        assert.equal(new Set(proof.evidence.map(e => e.n)).size, proof.evidence.length);
      }
    }
  }
});


test('indicator search finds the tail without changing exact values or order', () => {
  const values = Array.from({ length: 121 }, (_, i) => 'https://example.invalid/Path-' + String(i).padStart(3, '0'));
  assert.equal(filterIndicators(values, '  PATH-120  ')[0], values[120]);
  assert.deepEqual(filterIndicators(values, 'path-01'), values.slice(10, 20));
  assert.deepEqual(pageIndicators(filterIndicators(values, 'path-'), 2).rows, values.slice(100));
  assert.deepEqual(filterIndicators(values, 'not found'), []);
  assert.equal(filterIndicators(values, ' '), values);
});
