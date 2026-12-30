import test from 'node:test';
import assert from 'node:assert/strict';
import { parseLogs } from '../js/parse.js';
import { runHunt, pageHuntRows, huntEvidenceSelection, resolveHuntEvidenceSelection } from '../js/hunts.js';

const line = (host, second, { local = false, inbound = false, denied = false } = {}) =>
  `2026-12-30T10:00:${String(second).padStart(2, '0')}${local ? '' : 'Z'} example kernel: [UFW ${denied ? 'BLOCK' : 'ALLOW'}] IN=${inbound ? 'eth0' : ''} OUT=${inbound ? '' : 'eth0'} SRC=192.0.2.${host} DST=198.51.100.20 PROTO=TCP SPT=51000 DPT=443`;

test('every qualifying connection timing group remains ranked and pageable with exact proof', () => {
  const lines = [];
  for (let host = 1; host <= 21; host++) {
    // Most regular first, including the same destination and port across hosts.
    for (const second of (host === 21 ? [0, 1, 2, 3] : [0, 2, 4, 8]))
      lines.push(line(host, second));
  }
  lines.push(line(20, 10, { inbound: true }), line(20, 12, { denied: true }),
    line(20, 15, { local: true }), line(20, 17, { local: true }),
    line(22, 0), line(22, 1), line(22, 2));
  const { events } = parseLogs(lines.join('\n'));
  assert.equal(events.length, lines.length);
  const rows = runHunt('beacons', events).rows;
  assert.equal(rows.length, 21);
  assert.equal(rows[0].label, '192.0.2.21 → 198.51.100.20:443');
  assert.equal(rows[0].cv, 0);
  assert.ok(rows.every((r, i) => !i || r.cv >= rows[i - 1].cv));
  assert.equal(pageHuntRows(rows, 0).rows.length, 15);
  const second = pageHuntRows(rows, 1);
  assert.equal(second.rows.length, 6);
  const target = second.rows.find(r => r.label === '192.0.2.20 → 198.51.100.20:443');
  assert.equal(target.clock, 'abs');
  assert.equal(target.n, 4);
  assert.deepEqual(resolveHuntEvidenceSelection(huntEvidenceSelection('beacons', target), events).evidence.map(e => e.n),
    [77, 78, 79, 80]);
  assert.equal(rows.some(r => r.label.startsWith('192.0.2.22 ')), false);
  assert.equal(rows.some(r => r.clock !== 'abs'), false);
});
