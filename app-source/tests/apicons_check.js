// Run by tests/test_apicons.py with node: argv[2] = static dir, argv[3] = a JSON file holding the server's rf model (with ap_models). Pure drawing against a recording context.
'use strict';
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const A = require(path.join(process.argv[2], 'apicons.js'));
const model = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
let checks = 0;
const test = (name, fn) => { try { fn(); } catch (e) { e.message = `${name}: ${e.message}`; throw e; } checks += 1; };

/* A context that records what is drawn, with only translate and scale (all the icons use) so every point can be put back in the icon's own units. */
function recorder() {
  const ops = []; let scale = 1, tx = 0, ty = 0; const stack = [];
  const ctx = {
    fillStyle: '', strokeStyle: '', lineWidth: 0, lineCap: '', lineJoin: '',
    save() { stack.push([scale, tx, ty]); ops.push({ op: 'save' }); }, restore() { [scale, tx, ty] = stack.pop(); ops.push({ op: 'restore' }); },
    translate(x, y) { tx += x * scale; ty += y * scale; }, scale(k) { scale *= k; },
    beginPath() { ops.push({ op: 'begin' }); },
    arc(x, y, r) { ops.push({ op: 'arc', x, y, r, fill: this.fillStyle, stroke: this.strokeStyle }); }, ellipse(x, y, rx, ry) { ops.push({ op: 'arc', x, y, r: Math.max(rx, ry) }); },
    moveTo(x, y) { ops.push({ op: 'pt', x, y }); }, lineTo(x, y) { ops.push({ op: 'pt', x, y }); }, arcTo(x1, y1, x2, y2) { ops.push({ op: 'pt', x: x1, y: y1 }, { op: 'pt', x: x2, y: y2 }); },
    closePath() {}, fillRect(x, y, w, h) { ops.push({ op: 'pt', x, y }, { op: 'pt', x: x + w, y: y + h }); },
    fill() { ops.push({ op: 'fill', style: this.fillStyle }); }, stroke() { ops.push({ op: 'stroke', style: this.strokeStyle, width: this.lineWidth }); },
  };
  return { ctx, ops, units: () => 1 / scale };
}
const drawn = (family, opts, radius = 12) => { const r = recorder(); A.draw(r.ctx, family, 100, 50, radius, opts); return r; };

test('every catalog form factor maps to the same picture on both sides (the server sends the family; this file maps it too)', () => {
  assert.ok(model.ap_models.length >= 90);
  model.ap_models.forEach((m) => assert.strictEqual(A.familyOf(m.form_factor), m.icon, `${m.model} (${m.form_factor})`));
  assert.deepStrictEqual([...new Set(model.ap_models.map((m) => m.icon))].sort(), ['bridge', 'ceiling', 'hazardous', 'outdoor', 'remote', 'rugged', 'wallplate']);
  model.ap_models.forEach((m) => assert.ok(A.KEYS.includes(m.icon)));
});

test('an unknown or missing form factor gets the generic picture, and every family has a label', () => {
  ['', null, undefined, 'spaceship', 'INDOOR '].forEach((v) => assert.strictEqual(A.familyOf(v), v === 'INDOOR ' ? 'ceiling' : 'generic', String(v)));
  A.KEYS.forEach((k) => assert.ok(A.familyLabel(k).length > 6, k));
  assert.strictEqual(A.familyLabel('nope'), A.familyLabel('generic'));
  assert.strictEqual(new Set(A.KEYS).size, A.KEYS.length);
});

test('each picture draws a disc and a glyph that stay inside the disc, with no invalid number', () => {
  A.KEYS.forEach((family) => {
    const r = drawn(family, { on: true });
    const circles = r.ops.filter((o) => o.op === 'arc');
    assert.ok(circles.length >= 2, `${family} draws a disc and something in it`);
    assert.strictEqual(r.ops.filter((o) => o.op === 'save').length, r.ops.filter((o) => o.op === 'restore').length, `${family} leaves the context as it found it`);
    const glyph = r.ops.slice(r.ops.findIndex((o) => o.op === 'stroke') + 1);          // everything after the disc and its ring
    assert.ok(glyph.some((o) => o.op === 'stroke' || o.op === 'fill'), family);
    glyph.forEach((o) => {
      ['x', 'y', 'r'].filter((k) => k in o).forEach((k) => assert.ok(Number.isFinite(o[k]), `${family} ${k}`));
      if (o.op === 'pt') assert.ok(Math.hypot(o.x, o.y) <= 10, `${family} point (${o.x}, ${o.y}) leaves the disc`);
      if (o.op === 'arc') assert.ok(Math.hypot(o.x, o.y) <= 8 && o.r <= 8, `${family} arc is placed or sized outside the disc's glyph area`);   // many are only part of a circle: the picture itself is checked by eye
    });
  });
});

test('the pictures are different from each other', () => {
  const fingerprint = (family) => JSON.stringify(drawn(family, { on: true }).ops);
  const prints = A.KEYS.map(fingerprint);
  assert.strictEqual(new Set(prints).size, A.KEYS.length);
});

test('the colours say what is true: blue with a radio on, grey with none, green ring when linked, white when planned, a halo when selected', () => {
  const fills = (r) => r.ops.filter((o) => o.op === 'fill').map((o) => o.style);
  const strokes = (r) => r.ops.filter((o) => o.op === 'stroke').map((o) => o.style);
  assert.strictEqual(fills(drawn('ceiling', { on: true }))[0], A.COLOURS.on);
  assert.strictEqual(fills(drawn('ceiling', { on: false }))[0], A.COLOURS.off);
  assert.strictEqual(strokes(drawn('ceiling', { on: true, linked: true }))[0], A.COLOURS.linked);
  assert.strictEqual(strokes(drawn('ceiling', { on: true, linked: false }))[0], A.COLOURS.planned);
  assert.strictEqual(strokes(drawn('ceiling', { on: true, selected: true }))[0], A.COLOURS.selected);
  assert.strictEqual(strokes(drawn('ceiling', { on: true, selected: true })).length, strokes(drawn('ceiling', { on: true })).length + 1);
  assert.strictEqual(fills(drawn('ceiling', {}))[0], A.COLOURS.on);                  // no options at all: drawn as a working AP
});

test('the size follows the radius that is asked for, and the icon is centred where it is asked', () => {
  const r = recorder(); const seen = [];
  const original = r.ctx.arc.bind(r.ctx);
  r.ctx.arc = (x, y, rad) => { seen.push([x, y, rad]); original(x, y, rad); };
  A.draw(r.ctx, 'outdoor', 200, 300, 24);
  const disc = seen[0];
  assert.deepStrictEqual([disc[0], disc[1], disc[2]], [0, 0, 12]);                    // drawn in icon units around the translated origin
  const probe = { calls: [], save() {}, restore() {}, beginPath() {}, arc() {}, ellipse() {}, moveTo() {}, lineTo() {}, arcTo() {}, closePath() {}, fillRect() {}, fill() {}, stroke() {}, translate(...a) { this.calls.push(['translate', ...a]); }, scale(...a) { this.calls.push(['scale', ...a]); } };
  A.draw(probe, 'outdoor', 200, 300, 24);           // a 24-unit radius on the 12-unit disc is a scale of 2, centred on (200, 300)
  assert.deepStrictEqual(probe.calls, [['translate', 200, 300], ['scale', 2, 2]]);
});

console.log(`apicons: ${checks} checks passed`);
