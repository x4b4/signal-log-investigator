import test from 'node:test';
import assert from 'node:assert/strict';
import { relatedFindingProof } from '../js/query.js';
import { parseLogs } from '../js/parse.js';
import { runRules, DEFAULTS } from '../js/rules.js';

test('related findings count unique shared physical lines in the original finding order', () => {
  const proof = (...ns) => ns.map(n => ({ n, src: '192.0.2.5' }));
  const source = {id:'source', evidence:proof(1, 2, 2, 3)};
  const first = {id:'first', evidence:proof(2, 2, 4)};
  const no = {id:'same-address, no shared proof', evidence:proof(4, 5, 6)};
  const second = {id:'second', evidence:proof(1, 3, 5)};
  assert.deepEqual(relatedFindingProof([first, no, source, second], source), [
    {finding:first, shared:1}, {finding:second, shared:2}
  ]);
  assert.deepEqual(relatedFindingProof([first, no], {evidence:[]}), []);
});

test('real synthetic login findings distinguish shared failures from all evidence', () => {
  const lines = Array.from({length:9},(_,i)=>`Dec 30 10:00:0${i} example sshd[10]: Failed password for user${i} from 192.0.2.21 port 1234 ssh2`);
  lines.push('Dec 30 10:00:09 example sshd[10]: Accepted password for user8 from 192.0.2.21 port 1234 ssh2');
  const findings = runRules(parseLogs(lines.join('\n')).events, DEFAULTS);
  const spray = findings.find(f => f.rule.id === 'spray');
  const related = relatedFindingProof(findings, spray);
  assert.deepEqual(related.map(({finding, shared}) => [finding.rule.id, shared, finding.evidence.length]), [
    ['success-after-fail',9,10], ['brute-force',9,9]
  ]);
});
