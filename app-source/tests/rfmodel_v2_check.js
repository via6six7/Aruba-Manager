// Run by tests/test_rfmodel.py with node (heat map v2). Expected numbers are worked out by hand in the comments.
'use strict';
const assert = require('assert');
const path = require('path');
const RF = require(path.join(process.argv[2], 'rfmodel.js'));

const FREQ = { 24: 2437, 5: 5500, 6: 6175 };
const LOSS = { drywall: { 24: 3, 5: 4, 6: 5 }, concrete: { 24: 12, 5: 15, 6: 18 } };
const materialLoss = (m, b) => LOSS[m][b];
const near = (a, b, tol, msg) => assert.ok(Math.abs(a - b) <= tol, `${msg || ''} expected ${b} +/- ${tol}, got ${a}`);
const ap = (over = {}) => ({ id: 'a', x: 0, y: 0, eirp_24: 18, eirp_5: 21, eirp_6: 21, on_24: true, on_5: true, on_6: false, ...over });
const ctx = (walls = [], over = {}) => ({ pxPerM: 10, walls, exponent: 3, freqMHz: FREQ, materialLoss, ...over });
const input = (aps, over = {}) => ({ width: 400, height: 40, pxPerM: 10, walls: [], aps, exponent: 3, freqMHz: FREQ, materialLoss, overlapDbm: -70, cellPx: 20, ...over });
let checks = 0;
const test = (name, fn) => { try { fn(); } catch (e) { e.message = `${name}: ${e.message}`; throw e; } checks += 1; };

test('a mounting height adds the vertical part of the distance: 10 m across and 2 m up (3 m AP, 1 m client) is sqrt(104) = 10.198 m, 30*log10(10.198/10) = 0.256 dB more loss at n=3', () => {
  const flat = RF.rssiAt(ap(), '24', 100, 0, ctx());
  const high = RF.rssiAt(ap({ height_m: 3 }), '24', 100, 0, ctx());
  near(flat - high, 30 * Math.log10(Math.sqrt(104) / 10), 1e-9);
  near(flat - high, 0.2556, 0.001);
});

test('directly under a 3 m AP the client is 2 m away: loss is 10*3*log10(2) = 9.031 dB beyond the 1 m reference', () => {
  near(RF.rssiAt(ap({ height_m: 3 }), '24', 0, 0, ctx()), 18 - 40.1871 - 9.0309, 0.001);
});

test('no height, or a height at or below the client, leaves the old result exactly', () => {
  const base = RF.rssiAt(ap(), '24', 100, 0, ctx());
  assert.strictEqual(RF.rssiAt(ap({ height_m: null }), '24', 100, 0, ctx()), base);
  assert.strictEqual(RF.rssiAt(ap({ height_m: 0 }), '24', 100, 0, ctx()), base);
  assert.strictEqual(RF.rssiAt(ap({ height_m: 1 }), '24', 100, 0, ctx()), base);
  assert.strictEqual(RF.rssiAt(ap({ height_m: 3 }), '24', 100, 0, ctx({}, { clientHeightM: 3 })), base);
});

test('channel overlap: equal channels collide fully, 5 and 6 GHz channels otherwise never, 2.4 GHz channels less than 5 apart partly (1 vs 2: 0.8*4/5 = 0.64; 1 vs 4: 0.32; 1 vs 6: 0)', () => {
  assert.strictEqual(RF.overlapFactor('5', 36, 36), 1);
  assert.strictEqual(RF.overlapFactor('5', 36, 40), 0);
  assert.strictEqual(RF.overlapFactor('6', 1, 5), 0);
  near(RF.overlapFactor('24', 1, 2), 0.64, 1e-9);
  near(RF.overlapFactor('24', 1, 4), 0.32, 1e-9);
  assert.strictEqual(RF.overlapFactor('24', 1, 6), 0);
  assert.strictEqual(RF.overlapFactor('24', 1, null), 1);        // an unknown channel could be anything
  assert.strictEqual(RF.overlapFactor('5', 0, 36), 1);
});

test('SINR on the SAME channel is the best RSSI over (the other AP + the noise floor) in mW; near the midpoint that is only a few dB', () => {
  const aps = [ap({ id: 'l', x: 100, y: 20, channel_5: 36 }), ap({ id: 'r', x: 300, y: 20, channel_5: 36 })];
  const heat = RF.computeHeat(input(aps));
  assert.ok(heat.sinr[5] && heat.channelsKnown[5]);
  const cell = 9;                                                   // row 0, column 9: centre x = 190, y = 10
  const best = RF.rssiAt(aps[0], '5', 190, 10, ctx()), other = RF.rssiAt(aps[1], '5', 190, 10, ctx());
  const expected = best - 10 * Math.log10(Math.pow(10, other / 10) + Math.pow(10, -95 / 10));
  near(heat.sinr[5][cell], expected, 1e-3);
  assert.ok(expected > 0 && expected < 3, `the two APs are 9.06 m and 11.05 m away: ${expected}`);   // 30*log10(11.05/9.06) = 2.6 dB
  near(expected, 30 * Math.log10(Math.hypot(110, 10) / Math.hypot(90, 10)), 0.01);
});

test('on different channels there is no interference: SINR equals SNR (best RSSI minus the -95 dBm noise floor)', () => {
  const aps = [ap({ id: 'l', x: 100, y: 20, channel_5: 36 }), ap({ id: 'r', x: 300, y: 20, channel_5: 40 })];
  const heat = RF.computeHeat(input(aps));
  for (let cell = 0; cell < heat.cols * heat.rows; cell += 1) near(heat.sinr[5][cell], heat.bands[5][cell] + 95, 1e-4);
});

test('SINR exists for a band only when EVERY access point on it has a channel', () => {
  const heat = RF.computeHeat(input([ap({ id: 'l', x: 100, y: 20, channel_5: 36 }), ap({ id: 'r', x: 300, y: 20 })]));
  assert.strictEqual(heat.sinr[5], null); assert.strictEqual(heat.channelsKnown[5], false);
  assert.strictEqual(heat.sinr[24], null);                                       // 2.4 GHz has no channels at all
});

test('the rewritten loop gives the same band, best and overlap-count results as before for a two-AP plan', () => {
  const aps = [ap({ id: 'l', x: 100, y: 20 }), ap({ id: 'r', x: 300, y: 20, on_24: false })];
  const heat = RF.computeHeat(input(aps, { overlapDbm: -60 }));
  const cx = 9, c = cx;                                                           // x = 190
  near(heat.bands[24][c], RF.rssiAt(aps[0], '24', 190, 10, ctx()), 1e-4);
  near(heat.bands[5][c], Math.max(RF.rssiAt(aps[0], '5', 190, 10, ctx()), RF.rssiAt(aps[1], '5', 190, 10, ctx())), 1e-4);
  near(heat.any[c], Math.max(heat.bands[24][c], heat.bands[5][c]), 1e-4);
  assert.strictEqual(heat.counts[c], 2);
});

test('SNR and SINR colours: 35+ dB is green, 20 dB yellow, 5 dB red, 0 or less transparent', () => {
  assert.deepStrictEqual(RF.snrRGBA(40), [30, 180, 90, 190]);
  assert.deepStrictEqual(RF.snrRGBA(20), [210, 215, 60, 190]);
  assert.deepStrictEqual(RF.snrRGBA(5), [220, 60, 70, 170]);
  assert.strictEqual(RF.snrRGBA(0)[3], 0); assert.strictEqual(RF.snrRGBA(NaN)[3], 0);
  const heat = RF.computeHeat(input([ap({ id: 'l', x: 100, y: 20, channel_5: 36 })]));
  const px = RF.toPixels(heat, 'snr', '5', -67);
  const bestCell = 4;                                                             // x = 90: 1 m from the AP, RSSI about -19.6, SNR 75 dB
  assert.deepStrictEqual([...px.slice(bestCell * 4, bestCell * 4 + 4)], [30, 180, 90, 190]);
  assert.strictEqual(RF.toPixels(heat, 'sinr', '24', -67)[3], 0);                 // no 2.4 GHz channel plan: transparent, never guessed
});

test('the weakest spots are the lowest counted cells, one per hole, never inside an exclusion zone', () => {
  const cols = 6, rows = 4, data = new Float32Array(cols * rows).fill(-50);
  data[1 * cols + 1] = -90; data[1 * cols + 2] = -88; data[3 * cols + 5] = -85; data[0] = -70;
  const result = { cols, rows, cellPx: 10, any: data, bands: { 24: data, 5: null, 6: null } };
  const spots = RF.weakestSpots(result, [], 'any', 2, 3);
  assert.strictEqual(spots.length, 2);
  assert.deepStrictEqual(spots.map((s) => s.dbm), [-90, -85]);                                        // -88 is next to -90: the same hole
  assert.deepStrictEqual([spots[0].x, spots[0].y], [15, 15]);
  const excluded = [{ id: 'z', kind: 'exclude', points: [[0, 0], [30, 0], [30, 30], [0, 30]] }];
  assert.strictEqual(RF.weakestSpots(result, excluded, 'any', 1, 3)[0].dbm, -85);                    // the holes in the excluded corner do not count
  assert.deepStrictEqual(RF.weakestSpots(result, [], '5', 3, 3), []);                                 // a band nobody transmits on
});

function neighbours(n, gap) { return Array.from({ length: n }, (_, i) => ap({ id: 'a' + i, x: 100 + i * gap, y: 20, on_24: false })); }

test('channel plan: three APs that hear each other well get three different channels', () => {
  const plan = RF.suggestChannels({ ...input(neighbours(3, 60)), band: '5' });
  const used = new Set(Object.values(plan.assignment));
  assert.strictEqual(used.size, 3);
  assert.ok(plan.after < plan.before || plan.before === 0);
  assert.strictEqual(plan.after, 0);                                                                    // 9 channels: nobody has to share
});

test('channel plan: starting from everyone on one channel it improves, and says by how much', () => {
  const aps = neighbours(3, 60).map((a) => ({ ...a, channel_5: 36 }));
  const plan = RF.suggestChannels({ ...input(aps), band: '5' });
  assert.ok(plan.before > 0 && plan.after === 0 && plan.improvementDb === Infinity);
  assert.strictEqual(plan.changes.length, 2);                                                           // one AP may keep 36
});

test('channel plan: four close APs on 2.4 GHz can only use 1, 6 and 11, so two must share, and the cost is the least possible', () => {
  const aps = neighbours(4, 40).map((a) => ({ ...a, on_5: false, on_24: true }));
  const plan = RF.suggestChannels({ ...input(aps), band: '24' });
  assert.ok(Object.values(plan.assignment).every((c) => [1, 6, 11].includes(c)));
  assert.ok(plan.after > 0 && plan.after <= plan.before || plan.before === 0);
  // brute force over all 3^4 assignments: the greedy + improvement result must be optimal for this small case
  const weights = aps.map((a, i) => aps.map((b, j) => (i === j ? 0 : Math.pow(10, Math.max(RF.rssiAt(a, '24', b.x, b.y, ctx()), RF.rssiAt(b, '24', a.x, a.y, ctx())) / 10))));
  let best = Infinity;
  for (let m = 0; m < 81; m += 1) { const asg = [m % 3, Math.floor(m / 3) % 3, Math.floor(m / 9) % 3, Math.floor(m / 27)].map((k) => [1, 6, 11][k]); best = Math.min(best, RF.planCost(weights, asg, '24')); }
  near(plan.after / best, 1, 1e-9);
});

test('channel plan: APs too far apart to hear each other cost nothing and the plan is deterministic', () => {
  const far = [ap({ id: 'a', x: 20, y: 20, on_24: false }), ap({ id: 'b', x: 3000, y: 20, on_24: false })];
  const one = RF.suggestChannels({ ...input(far, { width: 3100 }), band: '5' }), two = RF.suggestChannels({ ...input(far, { width: 3100 }), band: '5' });
  assert.strictEqual(one.after, 0); assert.deepStrictEqual(one.assignment, two.assignment);
  assert.strictEqual(RF.suggestChannels({ ...input([]), band: '5' }).considered, 0);
});

test('predicting at a point returns the strongest AP and the two numbers calibration uses: A (everything but the distance term) and L = log10(distance)', () => {
  const p = RF.predictAt(input([ap(), ap({ id: 'far', x: 1000 })]), '24', 100, 0);
  assert.strictEqual(p.apId, 'a'); near(p.L, 1, 1e-12); near(p.A, 18 - 40.1871, 0.001); near(p.dbm, p.A - 30, 1e-9);
  assert.strictEqual(RF.predictAt(input([ap()]), '6', 100, 0), null);
});

const synth = (n, c = 0) => [10, 20, 40, 80].map((d) => ({ measured: -30 - 10 * n * Math.log10(d) + c, A: -30, L: Math.log10(d) }));

test('calibration recovers the exponent that produced the measurements (exact data: n = 3.5, then 2.2)', () => {
  near(RF.fitModel(synth(3.5)).exponent, 3.5, 1e-9);
  near(RF.fitModel(synth(2.2)).exponent, 2.2, 1e-9);
  near(RF.fitModel(synth(3.5)).rmseAfter, 0, 1e-9);
});

test('with an offset allowed it recovers both (n = 3, offset -4 dB), and without one the offset is absorbed into a worse fit', () => {
  const fit = RF.fitModel(synth(3, -4), { withOffset: true });
  near(fit.exponent, 3, 1e-9); near(fit.offset, -4, 1e-9); near(fit.rmseAfter, 0, 1e-9);
  assert.ok(RF.fitModel(synth(3, -4)).rmseAfter > 0.5);
});

test('calibration refuses to guess: fewer than 3 points, or all at one distance', () => {
  assert.strictEqual(RF.fitModel(synth(3).slice(0, 2)).ok, false);
  assert.ok(RF.fitModel(synth(3).slice(0, 2)).reason.includes('at least 3'));
  const same = [10, 10, 10.1].map((d) => ({ measured: -60, A: -30, L: Math.log10(d) }));
  const r = RF.fitModel(same);
  assert.strictEqual(r.ok, false); assert.ok(r.reason.includes('same distance'));
  assert.strictEqual(RF.fitModel([]).ok, false);
  assert.strictEqual(RF.fitModel([{ measured: NaN, A: 0, L: 1 }, { measured: 1, A: 0, L: 2 }, { measured: 1, A: 0, L: 3 }]).count, 2);
});

test('an absurd exponent is held within 1.5 to 6 and flagged', () => {
  const fit = RF.fitModel(synth(9));
  assert.strictEqual(fit.exponent, 6); assert.strictEqual(fit.clamped, true);
  assert.strictEqual(RF.fitModel(synth(0.5)).exponent, 1.5);
});

test('calibrating from measurements on the plan: errors against the current exponent, and the fitted exponent matches what produced them', () => {
  const model = input([ap({ x: 0, y: 20 })], { exponent: 3 });
  const truth = (d) => 18 - RF.fspl1m(2437) - 10 * 2.5 * Math.log10(d);
  const measurements = [10, 20, 40].map((d) => ({ x: d * 10, y: 20, band: '24', dbm: truth(d) }));
  const out = RF.calibrate(model, measurements);
  assert.strictEqual(out.rows.length, 3);
  assert.ok(out.rows.every((r) => r.error > 0));                                                         // the real signal is stronger than a n=3 model says
  near(out.fit.exponent, 2.5, 1e-9); near(out.fit.rmseAfter, 0, 1e-9); assert.ok(out.rmseBefore > 1);
  const orphan = RF.calibrate(model, [...measurements, { x: 50, y: 20, band: '6', dbm: -60 }]);
  assert.strictEqual(orphan.rows[3].predicted, null); assert.strictEqual(orphan.fit.count, 3);
});

console.log(`rfmodel v2: ${checks} checks passed`);
