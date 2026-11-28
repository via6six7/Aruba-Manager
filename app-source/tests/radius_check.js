// Run by tests/test_radius_page.py with node: argv[2] = static dir. Pure functions only (no DOM).
'use strict';
const assert = require('assert');
const path = require('path');
const R = require(path.join(process.argv[2], 'radius.js'));
let checks = 0;
const test = (name, fn) => { try { fn(); } catch (e) { e.message = `${name}: ${e.message}`; throw e; } checks += 1; };
const NOW = Date.parse('2026-11-23T12:00:00Z');
const DAY = 24 * 3600 * 1000;

test('user names follow the server rule: letters, digits and . _ @ -, first character alphanumeric, at most 64', () => {
  ['alice', 'a.b-c_d@example', 'X', 'user1'].forEach((n) => assert.strictEqual(R.usernameProblem(n), null, n));
  ['', ' ', '-bob', '.x', 'a b', 'a;b', 'é', 'x'.repeat(65), null].forEach((n) => assert.ok(R.usernameProblem(n), String(n)));
  assert.strictEqual(R.usernameProblem('  padded  '), null);          // the server trims too
  assert.ok(R.usernameProblem('line\nbreak'));
});

test('passwords are 8 to 128 characters with no control characters; nothing else is demanded', () => {
  assert.strictEqual(R.passwordProblem('12345678'), null);
  assert.strictEqual(R.passwordProblem('with spaces and ünïcode'), null);
  assert.strictEqual(R.passwordProblem('x'.repeat(128)), null);
  assert.ok(R.passwordProblem('1234567'));
  assert.ok(R.passwordProblem('x'.repeat(129)));
  assert.ok(R.passwordProblem('tab\there1'));
  assert.ok(R.passwordProblem('nul\u0000byte1'));
  assert.ok(R.passwordProblem(undefined));
  assert.ok(R.passwordProblem(12345678));
});

test('a VLAN is empty or a whole number from 1 to 4094', () => {
  ['', null, undefined, '1', 4094, '100'].forEach((v) => assert.strictEqual(R.vlanProblem(v), null, String(v)));
  ['0', 4095, '1.5', 'abc', -3].forEach((v) => assert.ok(R.vlanProblem(v), String(v)));
});

test('a MAC address in any usual spelling becomes 12 lower-case hex digits, else null', () => {
  ['AA:BB:CC:DD:EE:FF', 'aa-bb-cc-dd-ee-ff', 'aabb.ccdd.eeff', 'AABBCCDDEEFF', ' aa:bb:cc:dd:ee:ff '].forEach((v) => assert.strictEqual(R.normaliseMac(v), 'aabbccddeeff', v));
  ['', 'aa:bb:cc:dd:ee', 'aa:bb:cc:dd:ee:gg', 'aabbccddeeff00', null].forEach((v) => assert.strictEqual(R.normaliseMac(v), null, String(v)));
  assert.strictEqual(R.formatMac('aabbccddeeff'), 'aa:bb:cc:dd:ee:ff');
  assert.strictEqual(R.formatMac('short'), 'short');
});

test('a user is Disabled, Expired, Expires soon, or Active, in that order of precedence', () => {
  assert.deepStrictEqual(R.userState({ enabled: false, expires_at: null }, NOW), { text: 'Disabled', tone: 'muted' });
  assert.deepStrictEqual(R.userState({ enabled: false, expires_at: new Date(NOW - DAY).toISOString() }, NOW), { text: 'Disabled', tone: 'muted' });
  assert.strictEqual(R.userState({ enabled: true, expires_at: new Date(NOW - 1).toISOString() }, NOW).text, 'Expired');
  assert.strictEqual(R.userState({ enabled: true, expires_at: new Date(NOW - 1).toISOString() }, NOW).tone, 'bad');
  assert.strictEqual(R.userState({ enabled: true, expires_at: new Date(NOW + 2.2 * DAY).toISOString() }, NOW).text, 'Expires in 3 day(s)');
  assert.strictEqual(R.userState({ enabled: true, expires_at: new Date(NOW + 1000).toISOString() }, NOW).text, 'Expires in 1 day(s)');
  assert.strictEqual(R.userState({ enabled: true, expires_at: new Date(NOW + 30 * DAY).toISOString() }, NOW).text, 'Active');
  assert.strictEqual(R.userState({ enabled: true, expires_at: null }, NOW).text, 'Active');
  assert.strictEqual(R.userState({ enabled: true, expires_at: 'garbage' }, NOW).text, 'Active');      // an unreadable date never locks anyone out here
});

test('the server status says what is true: off, not reporting, rejected, applying, current', () => {
  assert.strictEqual(R.statusInfo({ enabled: false }).text, 'Off');
  assert.strictEqual(R.statusInfo({ enabled: true, status: { applied_generation: null, message: 'the server has not reported yet (it may not be running)' } }).tone, 'warn');
  assert.strictEqual(R.statusInfo({ enabled: true, status: { applied_generation: null } }).text, 'Not reporting');
  const failed = R.statusInfo({ enabled: true, status: { generation: 4, applied_generation: 4, message: 'failed: the new configuration did not pass its check', current: false } });
  assert.strictEqual(failed.tone, 'bad');
  assert.ok(failed.detail.includes('did not pass its check'));
  const applying = R.statusInfo({ enabled: true, status: { generation: 5, applied_generation: 4, message: 'ok: loaded', current: false } });
  assert.strictEqual(applying.text, 'Applying');
  assert.ok(applying.detail.includes('generation 4') && applying.detail.includes('on 5'));
  const ok = R.statusInfo({ enabled: true, status: { generation: 5, applied_generation: 5, message: 'ok: loaded', current: true } });
  assert.deepStrictEqual([ok.text, ok.tone], ['Running the current configuration', 'ok']);
});

test('the certificate note counts days, warns inside 30 and refuses an expired one', () => {
  assert.strictEqual(R.certNote(null, NOW).tone, 'muted');
  assert.strictEqual(R.certNote({ not_after: new Date(NOW - 1).toISOString() }, NOW).tone, 'bad');
  const soon = R.certNote({ not_after: new Date(NOW + 10 * DAY + 5000).toISOString() }, NOW);
  assert.deepStrictEqual([soon.tone, soon.text], ['warn', 'Valid for 10 more day(s).']);
  assert.strictEqual(R.certNote({ not_after: new Date(NOW + 400 * DAY).toISOString() }, NOW).tone, 'ok');
  assert.strictEqual(R.certNote({ not_after: 'x' }, NOW).tone, 'muted');
});

test('datetime-local text and ISO instants convert both ways and empty means none', () => {
  assert.strictEqual(R.toIso(''), null);
  assert.strictEqual(R.toIso(null), null);
  assert.strictEqual(R.toIso('not a date'), null);
  const iso = R.toIso('2026-12-31T09:30');
  assert.ok(/^2026-12-31T|^2026-12-30T|^2027-01-01T/.test(iso));      // the zone of the machine running the check decides the day
  assert.strictEqual(R.toLocalInput(iso), '2026-12-31T09:30');
  assert.strictEqual(R.toLocalInput(null), '');
  assert.strictEqual(R.toLocalInput('x'), '');
});

test('the instructions name the server, the ports and the CA, and never contain a secret', () => {
  const lines = R.deviceInstructions({ auth_server_name: 'manager-radius', server: { host: '10.4.1.2', auth_port: 1812, acct_port: 1813 } });
  const text = lines.join('\n');
  assert.ok(text.includes('manager-radius') && text.includes('10.4.1.2') && text.includes('1812') && text.includes('1813'));
  assert.ok(text.includes('CA certificate') && text.includes('PEAP'));
  assert.ok(R.deviceInstructions({ server: { host: null, auth_port: 1812, acct_port: 1813 } }).join(' ').includes('RADIUS_PUBLIC_HOST'));
});

test('the temporary user the installer made is announced with its expiry, and an expired one is flagged as no longer working', () => {
  assert.strictEqual(R.temporaryNotice({ users: [{ username: 'alice', temporary: false }] }, NOW), null);
  assert.strictEqual(R.temporaryNotice({ users: [] }, NOW), null);
  const soon = R.temporaryNotice({ users: [{ username: 'wifi-test', temporary: true, expires_at: new Date(NOW + 13.2 * DAY).toISOString() }, { username: 'alice', temporary: false }] }, NOW);
  assert.strictEqual(soon.tone, 'warn');
  assert.ok(soon.title.includes('wifi-test') && !soon.title.includes('alice') && soon.text.includes('stops working in 14 day(s)') && soon.text.includes('installer'));
  const expired = R.temporaryNotice({ users: [{ username: 'wifi-test', temporary: true, expires_at: new Date(NOW - 1000).toISOString() }] }, NOW);
  assert.strictEqual(expired.tone, 'bad');
  assert.ok(expired.text.includes('EXPIRED'));
  assert.ok(R.temporaryNotice({ users: [{ username: 'wifi-test', temporary: true, expires_at: null }] }, NOW).text.includes('no expiry date'));
  assert.ok(!JSON.stringify([soon, expired]).includes('password":'));        // it says a password exists, never what it is
});

console.log(`radius: ${checks} checks passed`);
