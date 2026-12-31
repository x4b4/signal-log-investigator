import test from 'node:test';
import assert from 'node:assert/strict';
import {entityTimeline} from '../js/query.js';

test('entity timeline pages every clock independently, in both directions', () => {
  const events = [
    ...Array.from({length: 105}, (_, i) => ({n: i+1, time: {time: 1000, clock:'abs'}})),
    ...Array.from({length: 104}, (_, i) => ({n: i+106, time: {time: 500, clock:'local', label:'no zone'}})),
    ...Array.from({length: 7}, (_, i) => ({n: i+210, time: {time: 100, clock:'local', label:'no year or zone'}})),
    ...Array.from({length: 58}, (_, i) => ({n: i+217, time:null}))
  ];
  const original = events.map(e=>e.n);
  for (const reverse of [false,true]) {
    const initial = entityTimeline(events, 200, reverse);
    for (const g of initial) {
      const seen = [];
      for (let p=0; p<g.pageCount; p++) {
        const groups = entityTimeline(events, 200, reverse, {[g.id]:p});
        const page = groups.find(x=>x.id===g.id);
        assert.equal(page.pageIndex,p);
        assert.equal(page.count,g.count);
        assert.equal(page.start,seen.length);
        assert.equal(page.end,page.start+page.rows.length);
        assert.deepEqual(groups.filter(x=>x.id!==g.id),initial.filter(x=>x.id!==g.id));
        seen.push(...page.rows.map(e=>e.n));
      }
      const complete = entityTimeline(events, events.length*4, reverse).find(x=>x.id===g.id);
      assert.deepEqual(seen,complete.rows.map(e=>e.n));
      assert.equal(new Set(seen).size,g.count);
      assert.equal(entityTimeline(events,200,reverse,{[g.id]:999}).find(x=>x.id===g.id).pageIndex,g.pageCount-1);
    }
  }
  assert.deepEqual(events.map(e=>e.n),original);
});
