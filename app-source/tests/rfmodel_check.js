// Run by tests/test_rfmodel.py with node. Every expected number is worked out by hand in the comments.
'use strict';
const assert = require('assert');
const path = require('path');
const RF = require(path.join(process.argv[2], 'rfmodel.js'));

const FREQ = { 24: 2437, 5: 5500, 6: 6175 };
const LOSS = { drywall: { 24: 3, 5: 4, 6: 5 }, concrete: { 24: 12, 5: 15, 6: 18 }, glass: { 24: 2, 5: 3, 6: 4 } };
const materialLoss = (m, b) => LOSS[m][b];
const near = (a, b, tol, msg) => assert.ok(Math.abs(a - b) <= tol, `${msg || ''} expected ${b} +/- ${tol}, got ${a}`);
const ap = (over = {}) => ({ id: 'a', x: 0, y: 0, eirp_24: 18, eirp_5: 21, eirp_6: 21, on_24: true, on_5: true, on_6: false, ...over });
const ctx = (walls = [], over = {}) => ({ pxPerM: 10, walls, exponent: 3, freqMHz: FREQ, materialLoss, ...over });
const wall = (x1, y1, x2, y2, material = 'concrete') => ({ id: 'w', x1, y1, x2, y2, material });
let checks = 0;
const test = (name, fn) => { fn(); checks += 1; };

test('free-space loss at 1 m: 20log10(2437) - 27.55 = 67.7371 - 27.55 = 40.1871 dB', () => {
  near(RF.fspl1m(2437), 40.1871, 0.001);
  near(RF.fspl1m(5500), 20 * Math.log10(5500) - 27.55, 1e-9);
});

test('RSSI at 10 m, 3.0 exponent, 18 dBm EIRP, no walls: 18 - 40.1871 - 30 = -52.1871', () => {
  near(RF.rssiAt(ap(), '24', 100, 0, ctx()), -52.1871, 0.001);          // 100 px at 10 px/m = 10 m
});

test('inside 1 m the loss is that of 1 m (no "gain" next to the AP)', () => {
  near(RF.rssiAt(ap(), '24', 5, 0, ctx()), 18 - 40.1871, 0.001);        // 0.5 m
  near(RF.rssiAt(ap(), '24', 0, 0, ctx()), 18 - 40.1871, 0.001);        // on top of the AP
});

test('each exponent step is 10*log10(d) dB: doubling the distance costs 3*3.01 = 9.03 dB at n=3', () => {
  const a = RF.rssiAt(ap(), '24', 100, 0, ctx()), b = RF.rssiAt(ap(), '24', 200, 0, ctx());
  near(a - b, 9.03, 0.01);
});

test('a wall in the way subtracts its band-specific loss; a wall off to the side does not', () => {
  const base = RF.rssiAt(ap(), '24', 100, 0, ctx());
  near(base - RF.rssiAt(ap(), '24', 100, 0, ctx([wall(50, -20, 50, 20)])), 12, 1e-9);      // concrete 2.4 GHz
  near(RF.rssiAt(ap(), '5', 100, 0, ctx([wall(50, -20, 50, 20)])), 21 - RF.fspl1m(5500) - 30 - 15, 0.001); // concrete 5 GHz
  assert.strictEqual(RF.rssiAt(ap(), '24', 100, 0, ctx([wall(50, 10, 50, 40)])), base);    // wall ends before the ray
  assert.strictEqual(RF.rssiAt(ap(), '24', 100, 0, ctx([wall(150, -20, 150, 20)])), base); // wall is beyond the point
  assert.strictEqual(RF.rssiAt(ap(), '24', 100, 0, ctx([wall(0, 5, 100, 5)])), base);      // parallel to the ray
});

test('two walls stack; different materials add their own loss', () => {
  const walls = [wall(30, -20, 30, 20, 'drywall'), wall(60, -20, 60, 20, 'glass')];
  near(RF.rssiAt(ap(), '24', 100, 0, ctx([])) - RF.rssiAt(ap(), '24', 100, 0, ctx(walls)), 3 + 2, 1e-9);
});

test('a ray through the shared corner of two connected walls is counted once', () => {
  const corner = [wall(50, -20, 50, 0), wall(50, 0, 50, 20)];       // one straight wall made of two segments, ray passes y=0
  near(RF.wallLoss(0, 0, 100, 0, corner, () => 12), 12, 1e-9);
  const elbow = [wall(50, -20, 50, 0), wall(50, 0, 80, 0)];          // elbow, ray travelling along y=0 touches both
  assert.ok(RF.wallLoss(0, 0, 100, 0, elbow, () => 12) <= 12);
});

test('a wall that starts exactly at the AP is ignored', () => {
  assert.strictEqual(RF.wallLoss(0, 0, 100, 0, [wall(0, -20, 0, 20)], () => 12), 0);
});

test('grid planning: never finer than 0.5 m, never more than 240 per side, always within the work budget', () => {
  let g = RF.planGrid(800, 600, 10, 2, 10);
  assert.ok(g.cellPx >= 5 && g.cols <= 240 && g.rows <= 240, JSON.stringify(g));
  g = RF.planGrid(8000, 6000, 10, 2, 10);
  assert.ok(g.cols <= 240 + 1 && g.rows <= 240 + 1, JSON.stringify(g));
  g = RF.planGrid(8000, 8000, 10, 600, 3000);
  assert.ok(g.cols * g.rows * 600 * 3000 <= 3e8, JSON.stringify(g));
  g = RF.planGrid(100, 100, 100, 0, 0);
  assert.ok(g.cols >= 1 && g.rows >= 1);
});

test('heat grid: best-of-APs, per-band layers, unused bands are null, disabled APs are ignored', () => {
  const input = { width: 400, height: 100, pxPerM: 10, walls: [], aps: [ap({ id: 'left', x: 20, y: 50 }), ap({ id: 'right', x: 380, y: 50, on_24: false, on_5: true })], exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 10 };
  const r = RF.computeHeat(input);
  assert.deepStrictEqual([r.cols, r.rows], [40, 10]);
  assert.strictEqual(r.bands[6], null);
  const at = (arr, x, y) => arr[Math.floor(y / 10) * r.cols + Math.floor(x / 10)];
  near(at(r.bands[24], 25, 55), RF.rssiAt(input.aps[0], '24', 25, 55, ctx()), 1e-3);       // only the left AP is on 2.4
  assert.ok(at(r.bands[5], 385, 55) > at(r.bands[5], 200, 55), 'the right AP lifts the 5 GHz layer near itself');
  near(at(r.bands[24], 385, 55), RF.rssiAt(input.aps[0], '24', 385, 55, ctx()), 1e-3);      // the right AP is off on 2.4: far end is the left AP's value
  assert.ok(at(r.any, 385, 55) >= at(r.bands[5], 385, 55));
  const off = RF.computeHeat({ ...input, aps: [ap({ on_24: false, on_5: false })] });
  assert.ok(off.any.every((v) => v === RF.FLOOR_DBM) && off.bands[24] === null && off.bands[5] === null);
});

test('two APs on the same band: the strongest wins at every cell, whatever order they are listed in', () => {
  const left = ap({ id: 'l', x: 20, y: 50 }), right = ap({ id: 'r', x: 380, y: 50 });
  for (const aps of [[left, right], [right, left]]) {
    const r = RF.computeHeat({ width: 400, height: 100, pxPerM: 10, walls: [], aps, exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 10 });
    near(r.bands[24][5 * r.cols + 2], RF.rssiAt(left, '24', 25, 55, ctx()), 1e-3, 'near the left AP');
    near(r.bands[24][5 * r.cols + 37], RF.rssiAt(right, '24', 375, 55, ctx()), 1e-3, 'near the right AP');
    assert.ok(r.any[5 * r.cols + 2] >= r.bands[24][5 * r.cols + 2]);
  }
});

test('walls shadow the far side of the plan', () => {
  const open = RF.computeHeat({ width: 400, height: 100, pxPerM: 10, walls: [], aps: [ap({ x: 20, y: 50 })], exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 10 });
  const walled = RF.computeHeat({ width: 400, height: 100, pxPerM: 10, walls: [wall(200, 0, 200, 100)], aps: [ap({ x: 20, y: 50 })], exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 10 });
  const cell = 5 * open.cols + 30;     // x ~ 305 px, behind the wall
  near(open.bands[24][cell] - walled.bands[24][cell], 12, 1e-3);
  assert.strictEqual(open.bands[24][5 * open.cols + 5], walled.bands[24][5 * open.cols + 5]);   // in front of it: unchanged
});

test('coverage share: one AP, 100 m x 100 m zone, target -67 dBm reaches 31.1 m, about 30% of the area', () => {
  // 18 - 40.1871 - 30*log10(d) = -67  ->  d = 10^(44.814/30) = 31.1 m;  pi*31.1^2 = 3039 m2 of 10000 m2.
  const zone = { id: 'z', name: 'big', kind: 'coverage', min_rssi: -67, band: '24', points: [[0, 0], [1000, 0], [1000, 1000], [0, 1000]] };
  const r = RF.computeHeat({ width: 1000, height: 1000, pxPerM: 10, walls: [], aps: [ap({ x: 500, y: 500 })], exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 5 });
  const s = RF.zoneStats(r, [zone], -67, '24');
  near(s.zones[0].passPct, 30.4, 1.5, 'zone pass %');
  near(s.overall.passPct, s.zones[0].passPct, 1e-9);
  assert.ok(s.zones[0].worst < -67 && s.zones[0].worst >= -120);
  const small = RF.zoneStats(r, [{ ...zone, points: [[400, 400], [600, 400], [600, 600], [400, 600]] }], -67, '24');   // 20 m x 20 m around the AP
  assert.strictEqual(small.zones[0].passPct, 100);
});

test('exclusion zones are left out of the overall figure; no zones means the whole plan', () => {
  const r = RF.computeHeat({ width: 1000, height: 1000, pxPerM: 10, walls: [], aps: [ap({ x: 500, y: 500 })], exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 10 });
  const whole = RF.zoneStats(r, [], -67, '24');
  assert.strictEqual(whole.overall.cells, 100 * 100);
  const left = { id: 'x', name: 'outdoor', kind: 'exclude', min_rssi: -67, band: 'any', points: [[0, 0], [500, 0], [500, 1000], [0, 1000]] };
  const half = RF.zoneStats(r, [left], -67, '24');
  assert.strictEqual(half.overall.cells, 50 * 100);
  assert.deepStrictEqual(half.zones, []);                                   // exclusion zones are not listed as coverage zones
});

test('a zone on a band nobody transmits on scores 0%', () => {
  const r = RF.computeHeat({ width: 200, height: 200, pxPerM: 10, walls: [], aps: [ap({ x: 100, y: 100 })], exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 10 });
  const s = RF.zoneStats(r, [{ id: 'z', name: 'six', kind: 'coverage', min_rssi: -67, band: '6', points: [[0, 0], [200, 0], [200, 200], [0, 200]] }], -67, 'any');
  assert.strictEqual(s.zones[0].passPct, 0);
});

test('overlap counts the APs that reach the threshold', () => {
  const aps = [ap({ id: '1', x: 100, y: 100 }), ap({ id: '2', x: 110, y: 100 })];
  const r = RF.computeHeat({ width: 200, height: 200, pxPerM: 10, walls: [], aps, exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 10 });
  assert.strictEqual(r.counts[10 * r.cols + 10], 2);
  const far = RF.computeHeat({ width: 4000, height: 100, pxPerM: 10, walls: [], aps: [aps[0]], exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 20 });
  assert.strictEqual(far.counts[far.cols - 1], 0);
});

test('colours: strong and weak differ, below -100 is transparent, NaN is safe, modes fill every cell', () => {
  assert.notDeepStrictEqual(RF.rampRGBA(-50), RF.rampRGBA(-80));
  assert.strictEqual(RF.rampRGBA(-101)[3], 0);
  assert.strictEqual(RF.rampRGBA(NaN)[3], 0);
  for (let d = -99; d <= -40; d += 1) { const c = RF.rampRGBA(d); assert.ok(c.length === 4 && c.every((v) => v >= 0 && v <= 255), `${d}`); }
  const r = RF.computeHeat({ width: 100, height: 100, pxPerM: 10, walls: [], aps: [ap({ x: 50, y: 50 })], exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 10 });
  for (const mode of ['signal', 'coverage', 'overlap']) {
    const px = RF.toPixels(r, mode, '24', -67);
    assert.strictEqual(px.length, r.cols * r.rows * 4);
    assert.ok(px[3] > 0, mode);
  }
  const none = RF.toPixels(r, 'signal', '6', -67);
  assert.ok(none.every((v) => v === 0), 'nothing to draw on a band without APs');
});

test('point in polygon: inside, outside, concave notch', () => {
  const square = [[0, 0], [10, 0], [10, 10], [0, 10]];
  assert.ok(RF.pointInPolygon(5, 5, square) && !RF.pointInPolygon(15, 5, square));
  const c = [[0, 0], [10, 0], [10, 10], [6, 10], [6, 4], [4, 4], [4, 10], [0, 10]];
  assert.ok(!RF.pointInPolygon(5, 8, c) && RF.pointInPolygon(2, 8, c) && RF.pointInPolygon(5, 2, c));
});

test('performance: 150 x 100 m floor, 8 APs on 2 bands, 250 walls finishes well inside a few seconds', () => {
  const walls = [];
  for (let i = 0; i < 250; i += 1) walls.push(wall((i * 37) % 1500, (i * 91) % 1000, ((i * 37) % 1500) + 60, ((i * 91) % 1000) + (i % 2 ? 40 : 0), 'drywall'));
  const aps = Array.from({ length: 8 }, (_, i) => ap({ id: String(i), x: 100 + i * 180, y: 200 + (i % 3) * 250, on_5: true }));
  const started = Date.now();
  const r = RF.computeHeat({ width: 1500, height: 1000, pxPerM: 10, walls, aps, exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70 });
  const ms = Date.now() - started;
  assert.ok(r.cols * r.rows > 10000);
  assert.ok(ms < 8000, `took ${ms} ms`);
});

console.log(`rfmodel: ${checks} checks passed`);
