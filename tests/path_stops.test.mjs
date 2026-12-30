import test from 'node:test';
import assert from 'node:assert/strict';
import { pathStopPreview, pagePathItems } from '../js/path.js';
test('compact path retains actual prioritized stops and all others in source order', () => {
  const all = Array.from({length: 22}, (_,i)=>({ name: 'training-' + i, did: i === 20 ? [{}] : [] }));
  const {shown,rest}=pathStopPreview(all);
  assert.deepEqual(shown.map(x=>x.name), ['training-20','training-0','training-1','training-2']);
  assert.deepEqual(rest.map(x=>x.name), all.filter(x=>!shown.includes(x)).map(x=>x.name));
  assert.deepEqual([...pagePathItems(rest,0).rows,...pagePathItems(rest,1).rows], rest);
  assert.equal(pagePathItems(rest,9).index,1);
  assert.equal(pathStopPreview(all.slice(0,5)).rest.length,0);
  assert.equal(all[0].name,'training-0');
});
