import test from 'node:test';
import assert from 'node:assert/strict';
import { findingHighlightParts } from '../js/evidence.js';

test('finding decoration matches original text, literal terms and case', () => {
  const line = 'mark & amp <mark> 192.0.2.21 MARK a.b aXb';
  const finding = { key: '192.0.2.21', evidence: ['mark','amp','mark','a.b','192.0.2'].map(user => ({user})) };
  const parts = findingHighlightParts(line, finding);
  assert.equal(parts.join(''), line);
  assert.deepEqual(parts.filter((_, i) => i % 2), ['mark','amp','mark','192.0.2.21','a.b']);
  assert.deepEqual(findingHighlightParts('plain', {key:'x',evidence:[]}), ['plain']);
  assert.deepEqual(findingHighlightParts('abc', null), ['abc']);
});
test('large or numerous terms and repeated highlights leave the raw line intact', () => {
  const large = 'a'.repeat(4097);
  assert.deepEqual(findingHighlightParts(large,{key:large}), [large]);
  const many = Array.from({length:129}, (_,i)=>({user:'tester'+i}));
  assert.deepEqual(findingHighlightParts('tester128',{evidence:many}), ['tester128']);
  const line = 'mark '.repeat(1000);
  const parts = findingHighlightParts(line,{key:'mark'});
  assert.equal(parts.length,1001);
  assert.equal(parts.join(''),line);
});
