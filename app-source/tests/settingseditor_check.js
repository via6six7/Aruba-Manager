// Run by tests/test_settings_editor.py with node: argv[2] = static dir. Pure functions only (no DOM).
'use strict';
const assert = require('assert');
const path = require('path');
const E = require(path.join(process.argv[2], 'settingseditor.js'));
let checks = 0;
const test = (name, fn) => { try { fn(); } catch (e) { e.message = `${name}: ${e.message}`; throw e; } checks += 1; };

test('a textarea becomes a clean list: trimmed, no blanks, no repeats, any line ending', () => {
  assert.deepStrictEqual(E.listFromText(' a.example \n\nb.example\r\na.example\n  '), ['a.example', 'b.example']);
  assert.deepStrictEqual(E.listFromText(''), []);
  assert.deepStrictEqual(E.listFromText(null), []);
});

test('only the syslog categories the user changed are sent', () => {
  const initial = { user: 'warn', network: 'warn', system: 'warn' };
  assert.deepStrictEqual(E.changedLevels(initial, { user: 'warn', network: 'notice', system: 'warn' }), { network: 'notice' });
  assert.deepStrictEqual(E.changedLevels(initial, { user: 'warn', network: 'warn', system: 'warn' }), {});
  assert.deepStrictEqual(E.changedLevels(undefined, { user: 'info' }), { user: 'info' });
  assert.deepStrictEqual(E.changedLevels(initial, { user: '' }), {});
});

test('an untouched SNMP form sends nothing; filled rows become the request the server expects', () => {
  assert.deepStrictEqual(E.snmpValues({ addCommunities: [''], removeCommunities: ['  '], addHosts: [{ address: '', name: '' }], addUsers: [{ name: '', auth: '', priv: '' }], removeHosts: [], removeUsers: [] }), {});
  const values = E.snmpValues({
    addCommunities: [' PublicComm ', ''], removeCommunities: ['OldComm'], removeHosts: ['192.0.2.60'], removeUsers: ['monitor'],
    addHosts: [{ address: ' 192.0.2.9 ', name: 'TrapComm' }, { address: '', name: '' }],
    addUsers: [{ name: 'ops', auth: 'AuthPass12345', priv: 'PrivPass12345' }],
  });
  assert.deepStrictEqual(values, {
    add_communities: ['PublicComm'], remove_communities: ['OldComm'], remove_hosts: ['192.0.2.60'], remove_users: ['monitor'],
    add_hosts: [{ address: '192.0.2.9', version: '2c', name: 'TrapComm' }],
    add_users: [{ name: 'ops', auth_password: 'AuthPass12345', priv_password: 'PrivPass12345' }],
  });
});

test('a half-filled row is still sent so the server can say what is missing', () => {
  const v = E.snmpValues({ addHosts: [{ address: '192.0.2.9', name: '' }], addUsers: [{ name: 'ops', auth: '', priv: '' }] });
  assert.strictEqual(v.add_hosts[0].name, '');
  assert.strictEqual(v.add_users[0].auth_password, '');
});

test('the overview cards describe what the backup holds, and say "not set" rather than guess', () => {
  const settings = {
    ntp: { server: '192.0.2.11' }, syslog: { server: null, levels: { user: 'warn', network: 'warn' } }, proxy: { host: 'p.example.net', port: 8080, exceptions: ['a', 'b'] },
    snmp: { communities: 2, hosts: [{ address: '192.0.2.60', version: '2c' }], users: [] }, time: { timezone: 'Pacific', hour: -8, minute: 0 },
    banner: { motd: null }, ap: { name: 'Lobby', led_off: true, telnet: true },
    auth_servers: { corp: { ip: '10.0.0.5', port: 1812, acctport: 1813, has_key: true, used_by: ['Staff'] }, spare: { ip: '10.0.0.6', port: 1645, acctport: null, has_key: true, used_by: [] } },
  };
  const cards = Object.fromEntries(E.summaries(settings).map((c) => [c.group, c.lines.join(' | ')]));
  assert.strictEqual(cards.ntp, 'Server 192.0.2.11');
  assert.strictEqual(cards.syslog, 'No server set | Every category at warn');
  assert.strictEqual(cards.proxy, 'p.example.net:8080 | 2 bypass host(s)');
  assert.strictEqual(cards.snmp, '2 community string(s) | 1 trap host(s), 0 v3 user(s)');
  assert.strictEqual(cards.time, 'Pacific UTC-8:00');
  assert.strictEqual(cards.banner, 'No banner set');
  assert.strictEqual(cards.ap, 'Name Lobby | LEDs off, Telnet ON');
  assert.strictEqual(cards.auth_server, '2 server profile(s) | corp: 10.0.0.5:1812 (in use) | spare: 10.0.0.6:1645');
  const empty = E.summaries(null);
  assert.strictEqual(empty.length, 8);
  assert.strictEqual(empty.find((c) => c.group === 'auth_server').lines[0], 'No RADIUS server profile');
  assert.ok(empty.every((c) => c.lines.length >= 1));
  assert.strictEqual(E.utcOffset({ timezone: 'India', hour: 5, minute: 30 }), 'UTC+5:30');
});

test('the RADIUS form sends only what was typed: empty rows dropped, empty ports left to the server default, the secret untouched', () => {
  assert.deepStrictEqual(E.authServerValues({ adds: [{ name: '', ip: '', port: '', acctport: '', key: '' }], removes: [] }), {});
  assert.deepStrictEqual(E.authServerValues({ adds: [{ name: ' radius1 ', ip: ' 10.1.1.1 ', port: '', acctport: '', key: ' spaced secret ' }], removes: [] }),
    { add: [{ name: 'radius1', ip: '10.1.1.1', key: ' spaced secret ' }] });                  // the secret is sent exactly as typed (the server decides what is allowed)
  assert.deepStrictEqual(E.authServerValues({ adds: [{ name: 'r', ip: 'h', port: '1645', acctport: '1646', key: 'abcdefgh' }], removes: ['old', ' ', ''] }),
    { add: [{ name: 'r', ip: 'h', key: 'abcdefgh', port: 1645, acctport: 1646 }], remove: ['old'] });
  assert.deepStrictEqual(E.authServerValues({ removes: ['a', 'b'] }), { remove: ['a', 'b'] });
  assert.deepStrictEqual(E.authServerValues({}), {});
  assert.strictEqual(E.authServerLines({ a: {}, b: {}, c: {}, d: {}, e: {} }).slice(-1)[0], 'and 2 more');
});

test('every outcome the server can report has words, and a failure is never shown as success', () => {
  ['applied', 'unchanged', 'rolled_back', 'rollback_failed', 'failed', 'blocked', 'skipped'].forEach((s) => assert.ok(E.statusInfo(s).text.length > 5, s));
  assert.strictEqual(E.statusInfo('applied').tone, 'ok');
  ['rolled_back', 'rollback_failed', 'failed', 'blocked'].forEach((s) => assert.strictEqual(E.statusInfo(s).tone, 'bad', s));
  assert.strictEqual(E.statusInfo('something-new').text, 'something-new');
});

test('the result view lists the commands (already masked), the differences and the notes, and marks the canary', () => {
  const d = E.describeTarget({ ap_id: 'x', ap_name: 'Lobby', address: '10.0.0.5', canary: true, status: 'rolled_back', commands: ['ntp-server pool.ntp.org'], differences: ['NTP server is not set, expected pool.ntp.org'], warnings: ['The AP keeps one NTP server'], message: 'the AP\'s configuration does not match what was asked for after the change' });
  assert.strictEqual(d.name, 'Lobby'); assert.strictEqual(d.canary, true); assert.strictEqual(d.tone, 'bad');
  assert.deepStrictEqual(d.lines.slice(0, 3), ['ntp-server pool.ntp.org', 'Difference: NTP server is not set, expected pool.ntp.org', 'Note: The AP keeps one NTP server']);
  assert.ok(d.lines[3].includes('does not match'));
  const same = E.describeTarget({ ap_id: 'y', status: 'unchanged', message: 'the AP already has these values' });
  assert.strictEqual(same.name, 'y'); assert.deepStrictEqual(same.lines, []);
});

test('the headline follows the job, and a failed job says why', () => {
  assert.ok(E.overall({ status: 'queued' }).includes('Waiting'));
  assert.ok(E.overall({ status: 'running', result: { targets: [{ status: 'applied' }, { status: 'skipped' }] } }).includes('1 access point'));
  assert.strictEqual(E.overall({ status: 'succeeded', result: { targets: [{ status: 'unchanged' }] } }), 'Nothing needed changing.');
  assert.ok(E.overall({ status: 'succeeded', result: { targets: [{ status: 'applied' }] } }).startsWith('Done'));
  assert.ok(E.overall({ status: 'failed', error_message: 'Lobby: rolled back: x' }).includes('Lobby: rolled back: x'));
});

console.log(`settingseditor: ${checks} checks passed`);
