// Run by tests/test_heatreport.py with node: argv[2] = static dir. Pure functions only.
'use strict';
const assert = require('assert');
const path = require('path');
const R = require(path.join(process.argv[2], 'heatreport.js'));
let checks = 0;
const test = (name, fn) => { try { fn(); } catch (e) { e.message = `${name}: ${e.message}`; throw e; } checks += 1; };
const PNG = 'data:image/png;base64,iVBORw0KGgo=';
const base = { title: 'Lobby', where: 'HQ / Building A / Floor 1', generated: '2026-11-22 10:00', notice: 'estimate', layerLabel: 'Signal strength', band: '5', target: -67, pxPerM: 12.5, exponent: 3, noise: { 24: -95, 5: -95, 6: -95 }, clientHeightM: 1,
  overall: { passPct: 91.4, target: -67, band: '5', worst: -83.2 }, zones: [{ name: 'Open office', passPct: 88, target: -65, band: 'any', worst: -80 }], imageDataUrl: PNG,
  aps: [{ label: 'AP-1', linked: true, model: 'AP-325', height_m: 3, on_24: true, on_5: true, on_6: false, channel_24: 1, channel_5: 36, eirp_24: 18, eirp_5: 21 }, { label: 'AP-2', linked: false, on_24: false, on_5: true, on_6: false, eirp_5: 21 }, { label: 'AP-3', linked: false, on_24: true, on_5: false, on_6: false, eirp_24: 18 }],
  materials: [{ label: 'Drywall', loss: { 24: 3, 5: 4, 6: 5 } }], weakest: [{ xm: 12.34, ym: 5, dbm: -83.2 }] };

test('every value is escaped: a label that tries to be markup is shown as text', () => {
  const html = R.build({ ...base, title: '<script>alert(1)</script>', where: '"><img src=x onerror=alert(1)>', aps: [{ label: '<b onmouseover=x>', linked: true, model: "AP&'325", on_5: true, eirp_5: 21 }], zones: [{ name: '</td><script>x()</script>', passPct: 1, target: -67, band: '5', worst: null }],
    measurements: [{ note: '<i>', band: '5', dbm: -60, predicted: -62, error: 2 }] });
  assert.ok(!/<script/i.test(html.replace(/<style>[\s\S]*<\/style>/, '')), html);
  assert.ok(!/<b onmouse|<i>|<img src=x/.test(html));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;') && html.includes('AP&amp;&#39;325'));
});

test('only a PNG data URL is embedded as the picture', () => {
  assert.ok(R.build(base).includes(`src="${PNG}"`));
  for (const bad of ['javascript:alert(1)', 'data:text/html;base64,PHNjcmlwdD4=', 'https://evil.example/x.png', 'data:image/png;base64,AAA"onerror="x', 'data:image/svg+xml;base64,AAAA']) {
    const html = R.build({ ...base, imageDataUrl: bad });
    assert.ok(!html.includes(bad.split('"')[0]) || bad === 'data:image/png;base64,AAA"onerror="x' && !html.includes('onerror'), bad);
    assert.ok(html.includes('No picture was attached.'), bad);
  }
});

test('the bill of materials counts access points by model and never guesses a missing one', () => {
  assert.deepStrictEqual(R.billOfMaterials(base.aps), [{ model: 'Planned (model not chosen)', count: 2 }, { model: 'AP-325', count: 1 }]);
  assert.deepStrictEqual(R.billOfMaterials([]), []);
  assert.deepStrictEqual(R.billOfMaterials(null), []);
  const html = R.build(base);
  assert.ok(html.includes('<td>Planned (model not chosen)</td><td>2</td>') && html.includes('<td>AP-325</td><td>1</td>'));
});

test('the report states the assumptions, the radios and the coverage figures as the page computed them', () => {
  const html = R.build(base);
  for (const text of ['Path-loss exponent', '3.00', 'Noise floor', '5 GHz -95 dBm', 'Client height', '1.0 m', 'Wall: Drywall', '3 / 4 / 5 dB',
    '91%', '-83 dBm', 'Open office', '2.4 GHz ch 1 @ 18 dBm; 5 GHz ch 36 @ 21 dBm', 'Mounting height', '3.0 m', 'not stated', 'planned only', '12.3, 5.0', 'A planning estimate, not a survey.', 'scale 12.50 px per metre']) assert.ok(html.includes(text), text);
  assert.ok(html.startsWith('<!doctype html>') && !html.includes('<script') && !/https?:\/\//.test(html));      // self-contained: no script, no external reference
});

test('measurements appear with their error, and a calibration paragraph only when a fit exists', () => {
  const measurements = [{ note: 'by the window', band: '5', dbm: -58, predicted: -61.2, error: 3.2 }, { note: '', band: '6', dbm: -70, predicted: null, error: null }];
  const without = R.build({ ...base, measurements });
  assert.ok(without.includes('+3.2 dB') && without.includes('no AP on this band') && !without.includes('A fit to'));
  const withFit = R.build({ ...base, measurements, exponent: 2.6, calibration: { applied: true, rmseBefore: 4.5, fit: { ok: true, count: 5, exponent: 2.6, offset: 0, withOffset: false, rmseAfter: 1.2 } } });
  assert.ok(withFit.includes('A fit to 5 measurements') && withFit.includes('<strong>2.60</strong>') && withFit.includes('from 4.5 dB to 1.2 dB') && withFit.includes('(calibrated from measurements)'));
  assert.ok(!R.build({ ...base }).includes('Measurements and the model'));
});

test('an empty plan still produces a valid, honest report', () => {
  const html = R.build({ title: 'Empty', layerLabel: 'Signal strength', aps: [], zones: [], materials: [], noise: {} });
  assert.ok(html.includes('None placed.') && html.includes('No coverage figures yet.') && html.includes('No picture was attached.') && html.includes('</html>'));
});

console.log(`heatreport: ${checks} checks passed`);
