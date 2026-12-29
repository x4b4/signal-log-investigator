import test from 'node:test';
import assert from 'node:assert/strict';
import { addressFor, solveIn, replayIn, startRoutes } from '../js/route.js';

function fakeWindow(hash = '') {
  const list = [{ state: null, url: '/app/' + hash }]; let at = 0, onpop;
  return {
    urls: () => list.map(x => x.url), go(n) { at += n; onpop(); }, addEventListener(_, f) { onpop = f; },
    location: { pathname: '/app/', search: '', get hash() { return list[at].url.match(/#.*/)?.[0] ?? ''; } },
    history: {
      get state() { return list[at].state; }, back() { at--; onpop(); },
      pushState(state, _, url) { list.splice(++at, Infinity, { state, url }); }, replaceState(state, _, url) { list[at] = { state, url }; }
    }
  };
}
function page(win, pref = false) {
  const p = { on: 'start', loaded: null, missed: false };
  const routes = startRoutes({ win, ids: ['breach', 'noise'], missing: () => { p.missed = true; },
    showStart: () => { p.on = 'start'; }, showCase: id => id === p.id && Boolean(p.on = p.loaded),
    openExample(id, step, solo = step === null && pref) { p.open(id, id, solo); p.step = step; } });
  p.open = (name, example, solo = pref) => { p.id = routes.opened(example, p.on === 'start', solo); p.on = p.loaded = name; p.solo = solo; };
  p.toggle = solo => { p.solo = solo; routes.updatePractice(p.on, solo); };
  return Object.assign(p, { routes });
}

test('public links can explicitly share an unanswered exercise without logs or replay data', () => {
  assert.equal(addressFor('/app/', 'breach', null, true), '/app/#example=breach&solve');
  assert.equal(addressFor('/app/', null, 'private-step', true), '/app/');
  assert.equal(addressFor('/app/', 'breach', 'public-step', true), '/app/#example=breach&replay=public-step');
  assert.equal(solveIn('#example=breach&solve'), true);
  for (const hash of ['#solve', '#example=breach', '#example=breach&solve=no', '#example=breach&replay=public-step', '#example=breach&solve&replay=public-step']) assert.equal(solveIn(hash), false, hash);
  assert.equal(replayIn('#example=breach&solve'), null);
});

test('shared practice overrides recipient preference and keeps mode over reload, Back and Forward', () => {
  const w = fakeWindow('#example=breach&solve'), first = page(w, false); first.routes.start();
  assert.equal(first.solo, true); assert.equal(first.step, null);
  assert.deepEqual(w.urls(), ['/app/', '/app/#example=breach&solve']);
  const reload = page(w, false); reload.routes.start(); assert.equal(reload.solo, true);
  w.history.back(); assert.equal(reload.on, 'start'); w.go(1); assert.equal(reload.on, 'breach'); assert.equal(reload.solo, true);
  const visit = reload.id; reload.toggle(false);
  assert.equal(w.history.state.id, visit); assert.deepEqual(w.urls(), ['/app/', '/app/#example=breach']);
  const again = page(w, true); again.routes.start(); assert.equal(again.solo, false, 'explicit reveal remains revealed even with a hidden-mode preference');
  again.toggle(true);
  assert.deepEqual(w.urls(), ['/app/', '/app/#example=breach&solve']);
  w.history.back(); again.open('my own logs', null, true); again.routes.updatePractice(null, true);
  assert.deepEqual(w.urls(), ['/app/', '/app/']);
});

test('ordinary links retain local preference; replay stays revealed and strips the one-time step', () => {
  for(const pref of [true,false]) {
    const w = fakeWindow('#example=noise'), p = page(w,pref); p.routes.start(); assert.equal(p.solo,pref);
    assert.equal(w.location.hash, pref ? '#example=noise&solve' : '#example=noise');
    const wr=fakeWindow('#example=breach&replay=public-step'), r=page(wr,pref);r.routes.start();
    assert.equal(r.step,'public-step');assert.equal(r.solo,false);assert.equal(wr.location.hash,'#example=breach');
    const reload=page(wr,pref);reload.routes.start();assert.equal(reload.solo,false);assert.equal(reload.step,null);
  }
  const w=fakeWindow('#example=unlisted&solve'), p=page(w);p.routes.start();assert.equal(p.missed,true);assert.deepEqual(w.urls(),['/app/']);
});
