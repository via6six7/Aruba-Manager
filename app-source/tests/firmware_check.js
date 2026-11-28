// Run by tests/test_firmware_page.py with node: argv[2] = static dir. Pure functions only (no DOM).
'use strict';
const assert = require('assert');
const path = require('path');
const F = require(path.join(process.argv[2], 'firmware.js'));
let checks = 0;
const test = (name, fn) => { try { fn(); } catch (e) { e.message = `${name}: ${e.message}`; throw e; } checks += 1; };

test('the class and version are read from a file name only when it follows the pattern, else left empty', () => {
  assert.deepStrictEqual(F.guessFromName('ArubaInstant_Hercules_10.4.1.9_93201'), { apClass: 'Hercules', version: '10.4.1.9', build: '93201' });
  assert.deepStrictEqual(F.guessFromName('ArubaInstant_Orion_8.12.0.2_90000.ari'), { apClass: 'Orion', version: '8.12.0.2', build: '90000' });
  assert.deepStrictEqual(F.guessFromName('firmware.bin'), { apClass: '', version: '', build: '' });
  assert.deepStrictEqual(F.guessFromName(''), { apClass: '', version: '', build: '' });
  assert.deepStrictEqual(F.guessFromName(null), { apClass: '', version: '', build: '' });
});

test('sizes read like a person would say them', () => {
  assert.strictEqual(F.formatSize(0), '0 B');
  assert.strictEqual(F.formatSize(1536), '1.5 KiB');
  assert.strictEqual(F.formatSize(150 * 1024 * 1024), '150.0 MiB');
  assert.strictEqual(F.formatSize(2 * 1024 ** 3), '2.00 GiB');
  assert.strictEqual(F.formatSize(-1), '—');
  assert.strictEqual(F.formatSize('x'), '—');
});

test('a hash is shortened for the table but the start and the end stay recognisable', () => {
  const sha = 'a'.repeat(30) + 'b'.repeat(34);
  assert.strictEqual(F.shortHash(sha), 'aaaaaaaaaaaa…bbbbbb');
  assert.strictEqual(F.shortHash(''), '—');
});

test('an upload is refused before a byte is sent when it is empty, too big, or would overfill the library', () => {
  const limits = { max_image_bytes: 100, library_bytes: 500, max_library_bytes: 1000 };
  assert.ok(F.uploadProblem(null, limits).includes('Choose'));
  assert.ok(F.uploadProblem({ size: 0 }, limits).includes('empty'));
  assert.ok(F.uploadProblem({ size: 101 }, limits).includes('limit for one image'));
  assert.ok(F.uploadProblem({ size: 90 }, { ...limits, library_bytes: 950 }).includes('library would pass'));
  assert.strictEqual(F.uploadProblem({ size: 90 }, limits), null);
  assert.strictEqual(F.uploadProblem({ size: 90 }, null), null);
});

test('what an AP is running is its own reading, or "not read yet"', () => {
  assert.strictEqual(F.runningText({ image: null }), 'not read yet');
  assert.strictEqual(F.runningText({ image: { primary: null } }), 'not read yet');
  assert.strictEqual(F.runningText({ image: { primary: { version: '10.4.1.9' }, backup: null } }), '10.4.1.9');
  assert.strictEqual(F.runningText({ image: { primary: { version: '10.4.1.9' }, backup: { version: '10.4.1.8' } } }), '10.4.1.9; other partition 10.4.1.8');
  assert.strictEqual(F.runningText({ image: { primary: { version: null, raw: '10.x weird' } } }), '10.x weird');
});

test('check severities map to tones and unknown ones stay neutral', () => {
  assert.strictEqual(F.checkTone({ severity: 'block' }), 'bad');
  assert.strictEqual(F.checkTone({ severity: 'warn' }), 'warn');
  assert.strictEqual(F.checkTone({ severity: 'ok' }), 'ok');
  assert.strictEqual(F.checkTone({ severity: 'odd' }), 'muted');
});

test('every outcome has words and only "upgraded" is good', () => {
  ['upgraded', 'blocked', 'failed', 'timeout', 'skipped'].forEach((s) => assert.ok(F.statusInfo(s).text.length > 5, s));
  assert.strictEqual(F.statusInfo('upgraded').tone, 'ok');
  ['blocked', 'failed', 'timeout'].forEach((s) => assert.strictEqual(F.statusInfo(s).tone, 'bad', s));
  assert.strictEqual(F.statusInfo('new-thing').text, 'new-thing');
});

test('the result of one AP lists before and after, what was fetched, the failed checks and the message; the always-present caution is not repeated', () => {
  const d = F.describeTarget({
    ap_name: 'Lobby', address: '10.0.0.5', canary: true, status: 'timeout', polls: 7,
    before: { primary: { version: '10.4.1.9' } }, after: { primary: { version: '10.4.1.9' } }, progress: { served_bytes: 1048576, size: 2097152 },
    checks: [{ code: 'unvalidated', severity: 'warn', text: 'never run' }, { code: 'downgrade', severity: 'warn', text: 'a downgrade' }, { code: 'class_mismatch', severity: 'block', text: 'wrong class' }],
    message: 'did not report 10.6.0.1 in time',
  });
  assert.strictEqual(d.name, 'Lobby'); assert.strictEqual(d.canary, true); assert.strictEqual(d.tone, 'bad');
  assert.deepStrictEqual(d.lines, ['Before: 10.4.1.9', 'Now: 10.4.1.9', 'The AP fetched 1.0 MiB of 2.0 MiB', '7 reading(s) of the AP while waiting', 'Note: a downgrade', 'Check failed: wrong class', 'did not report 10.6.0.1 in time']);
  assert.deepStrictEqual(F.describeTarget({ ap_id: 'x', status: 'skipped' }).lines, []);
});

test('the headline follows the job and shows the AP fetching while it runs', () => {
  assert.ok(F.overall({ status: 'queued' }).includes('Waiting'));
  assert.ok(F.overall({ status: 'running', result: { targets: [], current: { progress: { served_bytes: 1048576, size: 4194304 } } } }).includes('1.0 MiB of 4.0 MiB'));
  assert.ok(F.overall({ status: 'running', result: { targets: [{}] } }).includes('1 access point'));
  assert.ok(F.overall({ status: 'succeeded' }).startsWith('Done'));
  assert.ok(F.overall({ status: 'failed', error_message: 'Lobby: timeout: x' }).includes('Lobby: timeout: x'));
});

console.log(`firmware: ${checks} checks passed`);
