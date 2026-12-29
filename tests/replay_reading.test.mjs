import test from 'node:test';
import assert from 'node:assert/strict';
import { startReplay } from '../js/replay.js';
import { parseLogs } from '../js/parse.js';
import { runRules, buildStorylines, DEFAULTS } from '../js/rules.js';
import { SCENARIOS } from '../js/samples.js';

// A minimal event/DOM harness tests the real replay controller without
// waiting for its timer or needing a browser dependency.
function makeReplay() {
  const nodes = new Map(), handlers = new Map();
  const names = ['track','count','body','share','back','next','plan','play','proof','close'];
  let draws = 0, active = null;
  for (const name of names) {
    const events = new Map();
    let content = '';
    nodes.set(name, { dataset: {r:name}, isConnected: true, scrollHeight: 500, clientHeight: 250, scrollTop: 0,
      set innerHTML(html) { content = html; if (name === 'body') draws++; }, get innerHTML() { return content; },
      setAttribute(k,v) { this[k] = v; }, focus() { active = this; },
      addEventListener(k,fn) { events.set(k,fn); }, emit(k,event) { events.get(k)?.(event); } });
  }
  const dialog = { open: false, contains: node => [...nodes.values()].includes(node),
    querySelector: selector => nodes.get(selector.match(/data-r=(.+)\]/)[1]),
    addEventListener: (k,fn) => handlers.set(k,fn), showModal() { this.open = true; },
    close() { this.open = false; handlers.get('close')?.(); }
  };
  const click = name => handlers.get('click')({target:{closest:()=>nodes.get(name)}});
  const key = key => handlers.get('keydown')({ key, target: nodes.get('body'), stopPropagation(){}, preventDefault(){} });
  const body = nodes.get('body'), play = nodes.get('play'), count = nodes.get('count');
  const { events } = parseLogs(SCENARIOS.find(s => s.id === 'breach').text);
  const story = buildStorylines(runRules(events, DEFAULTS), events, DEFAULTS)[0];
  const replay = startReplay({dialog, esc:String, code:String, line:e=>e.raw, canShare:()=>true,
    onProof(){}, onPlan(){}, onShare(){}});
  return { replay, story, body, play, count, click, key, draws:()=>draws,
    document:{get activeElement(){return active;}} };
}

test('deliberate scrolling pauses a long replay step without redrawing; new steps start at the top', () => {
  const originalDocument = globalThis.document, originalMatchMedia = globalThis.matchMedia;
  let h;
  try {
    globalThis.matchMedia = () => ({matches:false});
    h = makeReplay(); globalThis.document = h.document;
    h.replay.open(h.story);
    assert.equal(h.play.textContent, 'Pause');
    const first = h.count.textContent, html = h.body.innerHTML;
    h.body.scrollTop = 80;
    h.body.focus(); // ordinary focus and programmatic scrolling do not pause
    h.body.emit('wheel',{deltaY:0});
    h.body.emit('wheel',{deltaY:12,ctrlKey:true});
    assert.equal(h.play.textContent, 'Pause');
    h.body.emit('wheel',{deltaY:12});
    assert.equal(h.play.textContent, 'Play');
    assert.equal(h.count.textContent, first); assert.equal(h.body.scrollTop,80);
    assert.equal(h.body.innerHTML,html); assert.equal(h.draws(),1);
    h.click('play'); assert.equal(h.play.textContent,'Pause'); assert.equal(h.draws(),1);
    h.body.emit('touchmove',{}); assert.equal(h.play.textContent,'Play');
    h.click('play'); h.key('PageDown'); assert.equal(h.play.textContent,'Play'); assert.equal(h.draws(),1);
    h.click('play'); h.body.clientHeight = 500;
    h.body.emit('wheel',{deltaY:12}); assert.equal(h.play.textContent,'Pause','no pause for a short step');
    h.click('play'); assert.equal(h.play.textContent,'Play'); assert.equal(h.body.scrollTop,80);
    h.click('next'); assert.notEqual(h.count.textContent,first); assert.equal(h.body.scrollTop,0);
    assert.equal(h.draws(),2); assert.equal(h.play.textContent,'Play');
    h.replay.close();
  } finally {
    h?.replay.close(); globalThis.document=originalDocument; globalThis.matchMedia=originalMatchMedia;
  }
});
