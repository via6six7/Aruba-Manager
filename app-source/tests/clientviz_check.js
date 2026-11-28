// Run by tests/test_clientviz.py with node: argv[2] = static dir. Pure functions only (no DOM).
'use strict';
const assert = require('assert');
const path = require('path');
const V = require(path.join(process.argv[2], 'clientviz.js'));
let checks = 0;
const test = (name, fn) => { try { fn(); } catch (e) { e.message = `${name}: ${e.message}`; throw e; } checks += 1; };

test('operating systems are grouped by what the AP printed', () => {
  const cases = { 'Windows 11': 'Windows', 'Microsoft Windows 10': 'Windows', iPhone: 'iOS', 'iPadOS 17': 'iOS', 'macOS 14': 'macOS', 'Mac OS X': 'macOS', 'Android 14': 'Android', 'Linux': 'Linux', 'Ubuntu 22.04': 'Linux', 'Chrome OS': 'ChromeOS', '': 'Unknown', '   ': 'Unknown', null: 'Unknown', 'PlayStation': 'Other' };
  Object.entries(cases).forEach(([text, want]) => assert.strictEqual(V.osFamily(text === 'null' ? null : text), want, JSON.stringify(text)));
  assert.strictEqual(V.osFamily(undefined), 'Unknown');
});

test('a signal is rated only from words the AP printed or a negative (dBm) number', () => {
  const b = (signal, signal_number) => V.signalBucket({ signal, signal_number });
  assert.strictEqual(b('47(good)', 47), 'good');
  assert.strictEqual(b('58(excellent)', 58), 'strong');
  assert.strictEqual(b('35(fair)', 35), 'fair');
  assert.strictEqual(b('12(poor)', 12), 'weak');
  assert.strictEqual(b('-52 dBm', -52), 'strong');
  assert.strictEqual(b('-65 dBm', -65), 'good');
  assert.strictEqual(b('-75', -75), 'fair');
  assert.strictEqual(b('-88 dBm', -88), 'weak');
  assert.strictEqual(b('47', 47), 'unrated');                 // a bare positive number: units unconfirmed, so not coloured
  assert.strictEqual(b('', null), 'unrated');
  assert.strictEqual(b(undefined, undefined), 'unrated');
  assert.strictEqual(b('-500', -500), 'unrated');             // not a plausible dBm value
});

test('summaries count each field, with a tail folded into "N others"', () => {
  const rows = [
    { essid: 'Corp', ap: 'Lobby', os: 'Windows 11', channel: '36', signal: '47(good)' },
    { essid: 'Corp', ap: 'Lobby', os: 'iPhone', channel: '36', signal: '58(excellent)' },
    { essid: 'Guest', ap: 'Lab', os: '', channel: '6', signal: '' },
  ];
  const s = V.summarize(rows);
  assert.strictEqual(s.total, 3);
  assert.deepStrictEqual(s.ssids, [['Corp', 2], ['Guest', 1]]);
  assert.deepStrictEqual(s.aps, [['Lobby', 2], ['Lab', 1]]);
  assert.deepStrictEqual(s.systems.map((e) => e[0]).sort(), ['Unknown', 'Windows', 'iOS']);
  assert.deepStrictEqual(s.channels, [['36', 2], ['6', 1]]);
  assert.deepStrictEqual(s.quality.map((q) => [q.key, q.count]), [['strong', 1], ['good', 1], ['fair', 0], ['weak', 0], ['unrated', 1]]);
  const many = Array.from({ length: 20 }, (_, i) => ({ essid: `ssid-${String(i).padStart(2, '0')}` }));
  const folded = V.summarize(many).ssids;
  assert.strictEqual(folded.length, 6);
  assert.deepStrictEqual(folded[5], ['15 others', 15]);
  assert.strictEqual(folded.reduce((n, e) => n + e[1], 0), 20);          // nothing is lost by folding
});

test('empty or odd input never throws and counts blanks honestly', () => {
  assert.strictEqual(V.summarize([]).total, 0);
  assert.strictEqual(V.summarize(null).total, 0);
  assert.strictEqual(V.summarize(undefined).total, 0);
  const s = V.summarize([{}, { essid: '  ', ap: null }]);
  assert.deepStrictEqual(s.ssids, [['(no SSID)', 2]]);
  assert.deepStrictEqual(s.aps, [['(unknown AP)', 2]]);
  assert.deepStrictEqual(s.channels, [['(not stated)', 2]]);
});

test('hostile text is just text for the counters and the search', () => {
  const rows = [{ name: '<img src=x onerror=alert(1)>', essid: '"><script>', mac: 'aa:bb' }];
  assert.strictEqual(V.summarize(rows).ssids[0][0], '"><script>');
  assert.strictEqual(V.search(rows, '<img').length, 1);
  assert.strictEqual(V.search(rows, '(((').length, 0);                    // no regular expression is built from what is typed
});

test('search matches any field, case-insensitively, and an empty search returns everything', () => {
  const rows = [{ name: 'Alice-Laptop', ip: '10.1.1.20' }, { name: 'tv', ip: '10.1.1.21' }];
  assert.strictEqual(V.search(rows, 'alice').length, 1);
  assert.strictEqual(V.search(rows, '10.1.1').length, 2);
  assert.strictEqual(V.search(rows, '').length, 2);
  assert.strictEqual(V.search(rows, '   ').length, 2);
});

test('topWithOthers keeps short lists as they are', () => {
  const e = [['a', 3], ['b', 2]];
  assert.deepStrictEqual(V.topWithOthers(e), e);
});

console.log(`clientviz: ${checks} checks passed`);
