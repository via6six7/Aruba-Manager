// Run by tests/test_help.py with node: argv[2] = static dir, argv[3] = JSON file with the real help content.
'use strict';
const assert = require('assert');
const path = require('path');
const fs = require('fs');
const HS = require(path.join(process.argv[2], 'helpsearch.js'));
const content = JSON.parse(fs.readFileSync(process.argv[3], 'utf-8'));
const index = HS.buildIndex(content.entries);
const top = (q, filters, n = 1) => HS.search(index, q, filters).results.slice(0, n).map((r) => r.entry.id);
const ids = (q, filters) => HS.search(index, q, filters).results.map((r) => r.entry.id);
let checks = 0;
const test = (name, fn) => { try { fn(); } catch (e) { e.message = `${name}: ${e.message}`; throw e; } checks += 1; };

test('an exact command finds that command first', () => {
  assert.strictEqual(top('show version')[0], 'c-version');
  assert.strictEqual(top('show summary')[0], 'c-summary');
  assert.strictEqual(top('show ap-env')[0], 'c-ap-env');
  assert.strictEqual(top('show swarm state')[0], 'c-swarm-state');
  assert.strictEqual(top('show running-config')[0], 'c-running-config');
});

test('a bare command word finds the command before anything that merely mentions it', () => {
  assert.strictEqual(top('version')[0], 'c-version');
  assert.strictEqual(top('about')[0], 'c-about');
  assert.strictEqual(top('aps')[0], 'c-aps');
});

test('tech support is found however it is typed', () => {
  for (const q of ['tech support', 'tech-support', 'techsupport', 'TECH-SUPPORT', 'show tech-support']) {
    const r = ids(q).slice(0, 6);
    assert.ok(r.includes('c-tech-support'), `${q}: ${r}`);
  }
  assert.strictEqual(top('show tech-support')[0], 'c-tech-support');
});

test('symptoms and concepts reach the right guide', () => {
  assert.ok(top('heat map', {}, 3).includes('g-heatmap'));
  assert.ok(top('heatmap', {}, 3).includes('g-heatmap'));
  assert.ok(top('fingerprint', {}, 3).includes('g-trust'));
  assert.ok(top('payload_empty', {}, 3).includes('t-image-server'));
  assert.ok(top('conductor key', {}, 3).includes('g-share-output'));
  assert.ok(top('reboot', {}, 4).includes('r-reboot'));
  assert.ok(top('radius', {}, 10).includes('x-auth-server'));
  assert.ok(top('snmp', {}, 10).includes('x-snmp'));
  assert.ok(top('syslog', {}, 10).includes('x-syslog'));
  assert.ok(top('identity mismatch', {}, 3).includes('t-identity'));
  assert.ok(top('scale', {}, 6).some((i) => ['g-sites', 'g-editor', 't-heatmap'].includes(i)));
  assert.ok(top('backup failing', {}, 3).includes('t-backup-failing'));
  assert.ok(top('upload png', {}, 3).includes('t-plan-upload'));
});

test('typing only the start of a word finds it (search as you type)', () => {
  assert.ok(top('diagnos', {}, 6).includes('g-health'));
  assert.ok(top('fingerpr', {}, 4).includes('g-trust'));
  assert.ok(top('tech-supp', {}, 4).includes('c-tech-support'));
  assert.ok(top('heatm', {}, 4).includes('g-heatmap'));
  assert.ok(ids('conduc').length > 0 && ids('radi').length > 0);
  assert.deepStrictEqual(ids('q'), ids('q'));                       // a single letter must not throw or be non-deterministic
});

test('the command index finds what the AP listed, with its own description', () => {
  assert.strictEqual(top('clients')[0], 'c-listed-clients');
  assert.ok(top('dynamic dns', {}, 5).includes('c-listed-clients'));       // the AP's own (odd) description is searchable
  assert.strictEqual(top('show cpu')[0], 'c-listed-cpu');
  assert.ok(ids('radio mode history').includes('c-listed-radio-mode-history'));
  assert.ok(ids('valid channels').includes('c-listed-valid-channels'));
});

test('every query word must match (AND), and nonsense finds nothing', () => {
  assert.ok(ids('tech support banner').length <= ids('tech support').length);
  assert.deepStrictEqual(ids('zzzqqqxxx'), []);
  assert.deepStrictEqual(ids('version zzzqqq'), []);
});

test('filters narrow by kind and by verification level', () => {
  const onlyObserved = HS.search(index, 'show', { levels: new Set(['observed']) }).results;
  assert.ok(onlyObserved.length > 0 && onlyObserved.every((r) => r.entry.verification === 'observed'));
  const onlyRecipes = HS.search(index, '', { kinds: new Set(['recipe']) }).results;
  assert.ok(onlyRecipes.length >= 5 && onlyRecipes.every((r) => r.entry.kind === 'recipe'));
  const both = HS.search(index, 'version', { kinds: new Set(['command']), levels: new Set(['observed']) }).results;
  assert.ok(both.length > 0 && both.every((r) => r.entry.kind === 'command' && r.entry.verification === 'observed'));
});

test('an empty or punctuation-only query browses everything: guides first, the command index last', () => {
  for (const q of ['', '   ', '???', '---', '!!!']) {
    const r = HS.search(index, q, {}).results;
    assert.strictEqual(r.length, content.entries.length, JSON.stringify(q));
  }
  const kinds = HS.search(index, '', {}).results.map((r) => r.entry.kind);
  assert.strictEqual(kinds[0], 'guide');
  const firstCommand = kinds.indexOf('command');
  assert.ok(kinds.slice(firstCommand).every((k) => k === 'command'), 'every command comes after every non-command');
  assert.ok(firstCommand <= 60, 'the non-command entries fit in the first screenful of results');
});

test('misspellings get a suggestion, and a good query does not', () => {
  assert.strictEqual(HS.search(index, 'diagnstics', {}).suggestion, 'diagnostics');
  assert.notStrictEqual(HS.search(index, 'heatt map', {}).suggestion, null);
  assert.strictEqual(HS.search(index, 'bakcup', {}).suggestion, 'backup');
  assert.strictEqual(HS.search(index, 'backup', {}).suggestion, null);
  assert.strictEqual(HS.search(index, 'zzzqqqxxx', {}).suggestion, null);
});

test('odd input never throws and never needs a regular expression', () => {
  for (const q of ['(', '[', '\\', '.*', '(?<=x)', '+++', 'a'.repeat(5000), '\u0000\u0001', 'é', 'ünï', '<script>', "' OR 1=1 --", '\n\t', '🙂', 'show ??', '$(rm -rf /)']) {
    const r = HS.search(index, q, {});
    assert.ok(Array.isArray(r.results));
    HS.highlight('some text here', HS.queryWords(q));
  }
  assert.strictEqual(HS.queryWords('a '.repeat(100)).length, 1);                 // duplicates collapse
  assert.ok(HS.queryWords(Array.from({ length: 50 }, (_, i) => `w${i}`).join(' ')).length <= 12);
  assert.deepStrictEqual(HS.queryWords('Café Ünï'), ['cafe', 'uni']);            // diacritics fold
});

test('highlight marks every occurrence, merges overlaps, and keeps all the text', () => {
  const segs = HS.highlight('Show the tech-support output for support cases', ['support', 'tech']);
  assert.strictEqual(segs.map((s) => s.text).join(''), 'Show the tech-support output for support cases');
  assert.deepStrictEqual(segs.filter((s) => s.hit).map((s) => s.text), ['tech', 'support', 'support']);
  assert.deepStrictEqual(HS.highlight('plain', []), [{ text: 'plain', hit: false }]);
  assert.deepStrictEqual(HS.highlight('plain', ['zzz']), [{ text: 'plain', hit: false }]);
  const merged = HS.highlight('abcdef', ['abc', 'cde']);
  assert.deepStrictEqual(merged.filter((s) => s.hit).map((s) => s.text), ['abcde']);
});

test('snippet shows the passage that matched, else the summary', () => {
  const e = content.entries.find((x) => x.id === 'c-version');
  assert.ok(HS.snippet(e, ['reboot']).toLowerCase().includes('reboot'));
  assert.strictEqual(HS.snippet(e, ['zzz']), e.summary);
});

test('distance function: substitution, insertion, transposition', () => {
  assert.strictEqual(HS.distance('backup', 'backup', 2), 0);
  assert.strictEqual(HS.distance('bakcup', 'backup', 2), 1);       // transposition
  assert.strictEqual(HS.distance('backp', 'backup', 2), 1);
  assert.ok(HS.distance('abc', 'xyz', 1) > 1);
});

test('performance: 200 mixed queries over the full content stay fast', () => {
  const qs = ['show', 'tech', 'a', 'radio', 'heat map', 'backup failing', 'conductor key', 'cpu memory', 'snmp v3', 'x'];
  const started = Date.now();
  for (let i = 0; i < 200; i += 1) HS.search(index, qs[i % qs.length], {});
  assert.ok(Date.now() - started < 4000, `took ${Date.now() - started} ms`);
});

console.log(`helpsearch: ${checks} checks passed over ${content.entries.length} entries`);
