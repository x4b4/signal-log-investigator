import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createImportQueue } from '../js/collect.js';

const deferred = () => {
  let release;
  const waiting = new Promise(resolve => { release = resolve; });
  return { waiting, release };
};

test('separate file selections begin and publish in selection order', async () => {
  const steps = [], status = [], slow = deferred();
  const queue = createImportQueue(n => status.push(n));
  const first = queue.enqueue(async current => {
    steps.push('first read');
    await slow.waiting;
    assert.equal(current(), true);
    steps.push('first applied');
    return 'first';
  });
  const second = queue.enqueue(current => {
    assert.equal(current(), true);
    steps.push('second applied');
    return 'second';
  });
  await Promise.resolve();
  assert.deepEqual(steps, ['first read']);
  assert.equal(queue.pending(), 2);
  slow.release();
  assert.deepEqual(await Promise.all([first, second]), ['first', 'second']);
  assert.deepEqual(steps, ['first read', 'first applied', 'second applied']);
  assert.deepEqual(status, [1, 2, 1, 0]);
});

test('cancel skips a waiting selection and lets new intake run without waiting for stale read', async () => {
  const applied = [], status = [], slow = deferred();
  const queue = createImportQueue(n => status.push(n));
  const first = queue.enqueue(async current => {
    await slow.waiting;
    if (current()) applied.push('stale');
    return current();
  });
  const second = queue.enqueue(() => { applied.push('queued stale'); });
  await Promise.resolve();
  assert.equal(queue.cancel(), 2);
  assert.equal(queue.pending(), 0);
  await queue.enqueue(current => { assert.equal(current(), true); applied.push('fresh'); });
  assert.deepEqual(applied, ['fresh']);
  assert.equal(queue.pending(), 0);
  slow.release();
  assert.deepEqual(await Promise.all([first, second]), [false, false]);
  assert.deepEqual(applied, ['fresh']);
  assert.deepEqual(status, [1, 2, 0, 1, 0]);
});

test('a read error releases the selection and does not stall the next one', async () => {
  const status = [], queue = createImportQueue(n => status.push(n));
  const failed = queue.enqueue(() => { throw Error('fictional read error'); });
  const next = queue.enqueue(current => current() ? 'next' : 'canceled');
  await assert.rejects(failed, /fictional read error/);
  assert.equal(await next, 'next');
  assert.equal(queue.cancel(), 0);
  assert.deepEqual(status, [1, 2, 1, 0]);
});
