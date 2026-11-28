/* Settings editor: change NTP, syslog, proxy, SNMP, time zone, login banner and a few AP options from the Network Services page.
 *
 * The page never builds a command. It sends VALUES for named settings to /api/v1/settings/{preview,apply}; the server validates every
 * value, generates the AP commands, applies them to the first access point (the canary) and then the others, reads each AP back and
 * rolls a change back that did not verify. This file draws the forms from the server's catalog, shows the preview (secrets masked by
 * the server) and then the per-AP outcome, with an Undo for what was applied.
 *
 * The first half is pure (tested under node); the second half builds DOM nodes with textContent only. It uses app.js helpers
 * ($, api, state, showToast, canWrite) only when called.
 */
const SettingsEditor = (() => {
  'use strict';

  const STATUS = {
    applied: { text: 'Applied and verified', tone: 'ok' },
    unchanged: { text: 'Already had these values', tone: 'ok' },
    rolled_back: { text: 'Did not verify - rolled back', tone: 'bad' },
    rollback_failed: { text: 'Did not verify - could NOT be rolled back', tone: 'bad' },
    failed: { text: 'Failed - nothing committed', tone: 'bad' },
    blocked: { text: 'Not allowed on this AP', tone: 'bad' },
    skipped: { text: 'Not attempted', tone: 'muted' },
  };

  function statusInfo(status) { return STATUS[status] || { text: String(status), tone: 'muted' }; }

  /* One value per non-empty line, trimmed, without duplicates. */
  function listFromText(text) {
    const seen = [];
    String(text == null ? '' : text).split(/\r?\n/).forEach((line) => { const v = line.trim(); if (v && !seen.includes(v)) seen.push(v); });
    return seen;
  }

  function toNumber(value) {
    if (value === '' || value == null) return undefined;
    const n = Number(value);
    return Number.isFinite(n) ? n : undefined;
  }

  /* Only the categories whose level the user changed are sent. */
  function changedLevels(initial, chosen) {
    const out = {};
    Object.keys(chosen).forEach((category) => { if (chosen[category] && chosen[category] !== (initial || {})[category]) out[category] = chosen[category]; });
    return out;
  }

  /* The SNMP form's raw inputs -> request values. Empty rows are dropped; nothing is sent for an untouched form. */
  function snmpValues(raw) {
    const clean = (list) => (list || []).map((v) => String(v).trim()).filter(Boolean);
    const values = {};
    const addC = clean(raw.addCommunities), rmC = clean(raw.removeCommunities), rmH = clean(raw.removeHosts), rmU = clean(raw.removeUsers);
    if (addC.length) values.add_communities = addC;
    if (rmC.length) values.remove_communities = rmC;
    const hosts = (raw.addHosts || []).filter((h) => String(h.address || '').trim() || String(h.name || '').trim())
      .map((h) => ({ address: String(h.address || '').trim(), version: '2c', name: String(h.name || '').trim() }));
    if (hosts.length) values.add_hosts = hosts;
    if (rmH.length) values.remove_hosts = rmH;
    const users = (raw.addUsers || []).filter((u) => String(u.name || '').trim() || u.auth || u.priv)
      .map((u) => ({ name: String(u.name || '').trim(), auth_password: u.auth || '', priv_password: u.priv || '' }));
    if (users.length) values.add_users = users;
    if (rmU.length) values.remove_users = rmU;
    return values;
  }

  /* The RADIUS form's raw inputs -> request values. Empty rows are dropped; a port left empty is left out (the server uses 1812 and 1813). */
  function authServerValues(raw) {
    const values = {};
    const adds = (raw.adds || []).filter((r) => ['name', 'ip', 'key'].some((k) => String(r[k] || '').trim()))
      .map((r) => {
        const item = { name: String(r.name || '').trim(), ip: String(r.ip || '').trim(), key: String(r.key || '') };
        if (String(r.port || '').trim() !== '') item.port = toNumber(r.port);
        if (String(r.acctport || '').trim() !== '') item.acctport = toNumber(r.acctport);
        return item;
      });
    if (adds.length) values.add = adds;
    const removes = (raw.removes || []).map((n) => String(n).trim()).filter(Boolean);
    if (removes.length) values.remove = removes;
    return values;
  }

  function utcOffset(time) {
    if (!time || time.timezone == null) return '';
    const sign = time.hour < 0 ? '-' : '+';
    return `UTC${sign}${Math.abs(time.hour)}:${String(time.minute || 0).padStart(2, '0')}`;
  }

  /* "2 server profile(s)" and each one as name, address and port; the shared secret is never shown (the AP keeps it hidden). */
  function authServerLines(servers) {
    const names = Object.keys(servers || {});
    if (!names.length) return ['No RADIUS server profile'];
    return [`${names.length} server profile(s)`, ...names.slice(0, 3).map((n) => `${n}: ${servers[n].ip || '?'}:${servers[n].port || '?'}${servers[n].used_by && servers[n].used_by.length ? ' (in use)' : ''}`), ...(names.length > 3 ? [`and ${names.length - 3} more`] : [])];
  }

  /* What each group currently holds, as short lines for the overview cards. `settings` is the server's parse of the newest backup. */
  function summaries(settings) {
    const s = settings || {};
    const ntp = s.ntp || {}, sl = s.syslog || { levels: {} }, px = s.proxy || { exceptions: [] }, sn = s.snmp || { hosts: [], users: [] };
    const tz = s.time || {}, ap = s.ap || {};
    const levels = Object.values(sl.levels || {});
    const same = levels.length > 0 && levels.every((l) => l === levels[0]);
    return [
      { group: 'ntp', title: 'NTP', lines: [ntp.server ? `Server ${ntp.server}` : 'No server set'] },
      { group: 'syslog', title: 'Syslog', lines: [sl.server ? `Server ${sl.server}` : 'No server set', levels.length ? (same ? `Every category at ${levels[0]}` : 'Levels differ by category') : 'Levels not read'] },
      { group: 'proxy', title: 'HTTP proxy', lines: [px.host ? `${px.host}${px.port ? `:${px.port}` : ''}` : 'No proxy set', `${(px.exceptions || []).length} bypass host(s)`] },
      { group: 'snmp', title: 'SNMP', lines: [`${sn.communities || 0} community string(s)`, `${(sn.hosts || []).length} trap host(s), ${(sn.users || []).length} v3 user(s)`] },
      { group: 'auth_server', title: 'RADIUS servers', lines: authServerLines(s.auth_servers) },
      { group: 'time', title: 'Time zone', lines: [tz.timezone ? `${tz.timezone} ${utcOffset(tz)}` : 'Not read'] },
      { group: 'banner', title: 'Login banner', lines: [ap && s.banner && s.banner.motd ? s.banner.motd : 'No banner set'] },
      { group: 'ap', title: 'This AP', lines: [ap.name ? `Name ${ap.name}` : 'Name not read', `LEDs ${ap.led_off ? 'off' : 'on'}, Telnet ${ap.telnet ? 'ON' : 'off'}`] },
    ];
  }

  /* Per-AP outcome lines for the result view. Never contains more than the server already masked. */
  function describeTarget(target) {
    const info = statusInfo(target.status);
    const lines = [];
    (target.commands || []).forEach((c) => lines.push(c));
    (target.differences || []).forEach((d) => lines.push(`Difference: ${d}`));
    (target.warnings || []).forEach((w) => lines.push(`Note: ${w}`));
    if (target.message && target.status !== 'unchanged') lines.push(target.message);
    return { name: target.ap_name || target.address || target.ap_id, address: target.address || '', canary: !!target.canary, text: info.text, tone: info.tone, lines };
  }

  function overall(job) {
    const targets = (job.result && job.result.targets) || [];
    if (job.status === 'queued') return 'Waiting for the worker...';
    if (job.status === 'running') return `Working... ${targets.filter((t) => t.status !== 'skipped').length} access point(s) handled so far.`;
    if (job.status === 'succeeded') return targets.every((t) => t.status === 'unchanged') ? 'Nothing needed changing.' : 'Done: every access point was read back and matches.';
    return `Stopped: ${job.error_message || 'a change did not verify'}`;
  }

  /* ---------------------------------------------------------------------------------------------- DOM */
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const ed = { catalog: null, group: null, apId: null, current: null, readers: {}, previewed: false, lastJob: null, busy: false };

  async function loadCatalog() {
    if (!ed.catalog) ed.catalog = (await api('/api/v1/settings/catalog')).groups;
    return ed.catalog;
  }

  function labelled(text, control, hint) {
    const label = el('label');
    label.append(el('span', null, text), control);
    if (hint) label.append(el('small', 'hint', hint));
    return label;
  }

  function fieldNode(spec, initial) {
    if (spec.kind === 'bool') {
      const box = el('input'); box.type = 'checkbox'; box.checked = !!initial;
      const label = el('label', 'check'); label.append(box, el('span', null, spec.label));
      if (spec.hint) label.append(el('small', 'hint', spec.hint));
      return { node: label, read: () => box.checked };
    }
    if (spec.kind === 'int') {
      const input = el('input'); input.type = 'number'; input.min = spec.min; input.max = spec.max; input.step = 1;
      input.value = initial == null ? (spec.default == null ? '' : spec.default) : initial;
      return { node: labelled(spec.label, input, spec.hint), read: () => toNumber(input.value) };
    }
    if (spec.kind === 'choice') {
      const select = el('select');
      spec.choices.forEach((c) => select.append(new Option(String(c), String(c))));
      select.value = String(initial == null ? (spec.default == null ? spec.choices[0] : spec.default) : initial);
      return { node: labelled(spec.label, select, spec.hint), read: () => toNumber(select.value) };
    }
    if (spec.kind === 'list') {
      const area = el('textarea'); area.rows = 3; area.value = (initial || []).join('\n'); area.spellcheck = false;
      return { node: labelled(spec.label, area, spec.hint), read: () => listFromText(area.value) };
    }
    if (spec.kind === 'levels') {
      const wrap = el('div', 'se-levels');
      wrap.append(el('span', 'se-levels-title', spec.label));
      const all = el('select');
      all.append(new Option('Set all categories to...', ''));
      spec.choices.forEach((c) => all.append(new Option(c, c)));
      const grid = el('div', 'se-levels-grid');
      const selects = {};
      spec.categories.forEach((category) => {
        const select = el('select'); spec.choices.forEach((c) => select.append(new Option(c, c)));
        select.value = (initial || {})[category] || 'warn'; selects[category] = select;
        grid.append(labelled(category, select));
      });
      all.addEventListener('change', () => { if (all.value) Object.values(selects).forEach((s) => { s.value = all.value; }); all.value = ''; });
      wrap.append(all, grid);
      if (spec.hint) wrap.append(el('small', 'hint', spec.hint));
      return { node: wrap, read: () => changedLevels(initial || {}, Object.fromEntries(Object.entries(selects).map(([k, s]) => [k, s.value]))) };
    }
    const input = el('input'); input.type = 'text'; input.value = initial == null ? '' : initial; input.autocomplete = 'off'; input.spellcheck = false;
    if (spec.placeholder) input.placeholder = spec.placeholder;
    if (spec.maxlength) input.maxLength = spec.maxlength;
    return { node: labelled(spec.label, input, spec.hint), read: () => input.value.trim() };
  }

  function secretRows(title, hint, placeholder, secret) {
    const box = el('fieldset', 'se-rows');
    box.append(el('legend', null, title));
    const rows = el('div');
    const add = () => {
      const input = el('input'); input.type = secret ? 'password' : 'text'; input.autocomplete = 'new-password'; input.spellcheck = false; input.placeholder = placeholder;
      rows.append(input);
    };
    add();
    const more = el('button', 'secondary small', 'Add another'); more.type = 'button'; more.addEventListener('click', add);
    box.append(rows, more);
    if (hint) box.append(el('small', 'hint', hint));
    return { node: box, read: () => [...rows.querySelectorAll('input')].map((i) => i.value) };
  }

  function snmpForm(settings) {
    const wrap = el('div', 'se-snmp');
    const sn = (settings && settings.snmp) || { hosts: [], users: [], communities: 0 };
    wrap.append(el('p', 'muted', `Now: ${sn.communities || 0} community string(s) (the AP keeps only a hash of each, so their names cannot be shown), ${sn.hosts.length} trap host(s), ${sn.users.length} SNMPv3 user(s).`));
    const addC = secretRows('Add community strings', '4 to 32 characters: letters, digits and . _ ~ @ # % ^ * + = : / , -', 'new community', true);
    const rmC = secretRows('Remove community strings', 'Type the name exactly. The AP cannot say whether it existed; only the count is checked, and a removed one cannot be put back by Undo.', 'community to remove', true);
    const hostsBox = el('fieldset', 'se-rows');
    hostsBox.append(el('legend', null, 'Trap hosts (SNMP v2c)'));
    const removeHosts = [];
    sn.hosts.forEach((host) => {
      const row = el('label', 'check'); const box = el('input'); box.type = 'checkbox'; box.value = host.address;
      row.append(box, el('span', null, `Remove ${host.address} (v${host.version})`)); hostsBox.append(row); removeHosts.push(box);
    });
    const hostRows = el('div');
    const addHostRow = () => {
      const row = el('div', 'se-host');
      const a = el('input'); a.placeholder = 'host address'; a.autocomplete = 'off'; a.spellcheck = false;
      const c = el('input'); c.type = 'password'; c.placeholder = 'community'; c.autocomplete = 'new-password';
      row.append(a, c); hostRows.append(row);
    };
    addHostRow();
    const moreHost = el('button', 'secondary small', 'Add another host'); moreHost.type = 'button'; moreHost.addEventListener('click', addHostRow);
    hostsBox.append(hostRows, moreHost, el('small', 'hint', 'Only v2c trap hosts are offered: it is the version that was checked on real hardware.'));
    const usersBox = el('fieldset', 'se-rows');
    usersBox.append(el('legend', null, 'Add an SNMPv3 user (SHA authentication, AES privacy)'));
    const un = el('input'); un.placeholder = 'user name'; un.autocomplete = 'off';
    const ap = el('input'); ap.type = 'password'; ap.placeholder = 'authentication password (8 to 64)'; ap.autocomplete = 'new-password';
    const pp = el('input'); pp.type = 'password'; pp.placeholder = 'privacy password (8 to 64)'; pp.autocomplete = 'new-password';
    usersBox.append(un, ap, pp);
    const rmU = el('div');
    sn.users.forEach((u) => { const row = el('label', 'check'); const box = el('input'); box.type = 'checkbox'; box.value = u.name; row.append(box, el('span', null, `Remove user ${u.name}`)); rmU.append(row); });
    usersBox.append(rmU, el('small', 'hint', 'A user\'s passwords are hashed by the AP: a removed user cannot be recreated by Undo.'));
    wrap.append(addC.node, rmC.node, hostsBox, usersBox);
    return {
      node: wrap,
      read: () => snmpValues({
        addCommunities: addC.read(), removeCommunities: rmC.read(), removeHosts: removeHosts.filter((b) => b.checked).map((b) => b.value),
        addHosts: [...hostRows.querySelectorAll('.se-host')].map((r) => ({ address: r.children[0].value, name: r.children[1].value })),
        addUsers: [{ name: un.value, auth: ap.value, priv: pp.value }],
        removeUsers: [...rmU.querySelectorAll('input')].filter((b) => b.checked).map((b) => b.value),
      }),
    };
  }

  function authServerForm(settings) {
    const wrap = el('div', 'se-auth');
    const servers = (settings && settings.auth_servers) || {};
    const names = Object.keys(servers);
    wrap.append(el('p', 'muted', names.length ? `Now: ${names.length} RADIUS server profile(s). The AP keeps each shared secret hidden, so none can be shown.` : 'Now: no RADIUS server profile.'));
    const removeBox = el('fieldset', 'se-rows');
    removeBox.append(el('legend', null, 'Existing profiles'));
    const removeInputs = [];
    names.forEach((name) => {
      const entry = servers[name];
      const used = entry.used_by && entry.used_by.length;
      const row = el('label', 'check'); const box = el('input'); box.type = 'checkbox'; box.value = name; box.disabled = !!used;
      row.append(box, el('span', null, `Remove ${name} (${entry.ip || '?'}:${entry.port || '?'}${used ? `; used by ${entry.used_by.join(', ')}, change those first` : ''})`));
      removeBox.append(row); removeInputs.push(box);
    });
    if (!names.length) removeBox.append(el('small', 'hint', 'None.'));
    const addBox = el('fieldset', 'se-rows');
    addBox.append(el('legend', null, 'Add or replace a profile'));
    const rows = el('div');
    const addRow = () => {
      const row = el('div', 'se-auth-row');
      const make = (placeholder, type, extra) => { const i = el('input'); i.type = type || 'text'; i.placeholder = placeholder; i.autocomplete = type === 'password' ? 'new-password' : 'off'; i.spellcheck = false; if (extra) Object.assign(i, extra); return i; };
      const fields = [make('profile name'), make('address'), make('port', 'number', { min: 1, max: 65535, title: 'Authentication port (empty means 1812)' }), make('acct port', 'number', { min: 1, max: 65535, title: 'Accounting port (empty means 1813)' }), make('shared secret', 'password', { title: '8 to 64 characters' })];
      ['Profile name', 'Server address', 'Authentication port', 'Accounting port', 'Shared secret'].forEach((label, i) => fields[i].setAttribute('aria-label', label));
      row.append(...fields);
      rows.append(row);
    };
    addRow();
    const more = el('button', 'secondary small', 'Add another profile'); more.type = 'button'; more.addEventListener('click', addRow);
    addBox.append(rows, more, el('small', 'hint', 'Profile name, address, authentication port, accounting port, shared secret (8 to 64 characters). An empty port means 1812 or 1813. A profile with the name of an existing one replaces it, and its old secret cannot be restored. To use this manager\'s own RADIUS server, use the RADIUS page: it makes a secret for the AP and writes it here.'));
    wrap.append(removeBox, addBox);
    return {
      node: wrap,
      read: () => authServerValues({
        adds: [...rows.querySelectorAll('.se-auth-row')].map((r) => ({ name: r.children[0].value, ip: r.children[1].value, port: r.children[2].value, acctport: r.children[3].value, key: r.children[4].value })),
        removes: removeInputs.filter((b) => b.checked).map((b) => b.value),
      }),
    };
  }

  function initialFor(group, key, settings) {
    const part = (settings || {})[group] || {};
    if (group === 'banner' && key === 'motd') return part.motd;
    return part[key];
  }

  function drawForm(spec) {
    const host = $('#settings-form');
    host.replaceChildren();
    ed.readers = {};
    if (spec.custom === 'snmp') {
      const form = snmpForm(ed.current.settings);
      host.append(form.node);
      ed.readers = { snmp: form };
      return;
    }
    if (spec.custom === 'auth_server') {
      const form = authServerForm(ed.current.settings);
      host.append(form.node);
      ed.readers = { custom: form };
      return;
    }
    spec.fields.forEach((field) => {
      const f = fieldNode(field, initialFor(spec.group, field.key, ed.current.settings));
      ed.readers[field.key] = f;
      host.append(f.node);
    });
  }

  function readValues(spec) {
    if (spec.custom === 'snmp') return ed.readers.snmp.read();
    if (spec.custom === 'auth_server') return ed.readers.custom.read();
    const values = {};
    spec.fields.forEach((field) => { const v = ed.readers[field.key].read(); if (v !== undefined) values[field.key] = v; });
    return values;
  }

  function targetIds() {
    const extra = [...document.querySelectorAll('#settings-targets input:checked')].map((i) => i.value);
    return [ed.apId, ...extra.filter((id) => id !== ed.apId)];
  }

  function drawTargets(group) {
    const box = $('#settings-targets');
    box.replaceChildren();
    const others = state.aps.filter((ap) => ap.id !== ed.apId && ap.capabilities && ap.capabilities.ssh_reachable && ap.ssh_trusted_at);
    $('#settings-targets-box').classList.toggle('hidden', !others.length || (group === 'ap'));
    others.forEach((ap) => {
      const label = el('label', 'check'); const input = el('input'); input.type = 'checkbox'; input.value = ap.id;
      input.addEventListener('change', resetPreview);
      label.append(input, el('span', null, `${ap.name || ap.address} (${ap.model || 'unknown model'})`)); box.append(label);
    });
  }

  function resetPreview() {
    ed.previewed = false;
    $('#settings-apply').disabled = true;
    $('#settings-preview').replaceChildren();
    $('#settings-error').textContent = '';
  }

  function targetCard(row) {
    const card = el('div', 'se-target');
    card.append(el('strong', null, `${row.ap_name || row.address} (${row.address})`));
    if (row.eligibility && !row.eligibility.writable) card.append(el('p', 'form-error', row.eligibility.reason));
    if (row.note) card.append(el('p', 'muted', row.note));
    if (row.commands && row.commands.length) { const pre = el('pre', 'se-commands', row.commands.join('\n')); card.append(pre); }
    (row.warnings || []).forEach((w) => card.append(el('p', 'se-warning', w)));
    return card;
  }

  async function preview() {
    const spec = ed.catalog.find((g) => g.group === ed.group);
    $('#settings-error').textContent = '';
    try {
      const out = await api('/api/v1/settings/preview', { method: 'POST', body: JSON.stringify({ group: ed.group, ap_ids: targetIds(), values: readValues(spec) }) });
      const host = $('#settings-preview');
      host.replaceChildren(el('h3', null, 'What will be sent (secrets hidden)'));
      out.targets.forEach((row, index) => { const card = targetCard(row); if (index === 0 && out.targets.length > 1) card.prepend(el('span', 'badge', 'canary: first')); host.append(card); });
      const changing = out.targets.some((row) => row.changed !== false && row.commands && row.commands.length) || out.targets.some((row) => row.changed === null);
      if (out.targets.length > 1) host.append(el('p', 'muted', 'The first access point goes first. If it does not end up exactly as asked, the others are not touched.'));
      const needAck = out.needs_acknowledgement;
      if (needAck) {
        const label = el('label', 'check'); const box = el('input'); box.type = 'checkbox'; box.id = 'settings-ack';
        box.addEventListener('change', () => { $('#settings-apply').disabled = !box.checked; });
        label.append(box, el('span', null, 'I understand that something this change removes cannot be restored by Undo.')); host.append(label);
      }
      ed.previewed = true;
      $('#settings-apply').disabled = !changing || needAck;
      if (!changing) host.append(el('p', 'muted', 'Nothing to change: the newest backup already has these values.'));
    } catch (error) {
      $('#settings-error').textContent = error.message;
    }
  }

  function showJob(job) {
    const host = $('#settings-preview');
    host.replaceChildren(el('h3', null, overall(job)));
    ((job.result && job.result.targets) || []).forEach((t) => {
      const d = describeTarget(t);
      const card = el('div', `se-target tone-${d.tone}`);
      const head = el('strong', null, `${d.name}${d.address ? ` (${d.address})` : ''}${d.canary ? ' - canary' : ''}`);
      card.append(head, el('span', `badge ${d.tone}`, d.text));
      if (d.lines.length) card.append(el('pre', 'se-commands', d.lines.join('\n')));
      host.append(card);
    });
  }

  async function follow(job) {
    ed.busy = true;
    $('#settings-apply').disabled = true;
    $('#settings-preview-button').disabled = true;
    try {
      let current = job;
      const deadline = Date.now() + 15 * 60 * 1000;
      for (;;) {
        current = await api(`/api/v1/jobs/${job.id}`);
        if ($('#settings-dialog').open) showJob(current);
        if (current.status === 'succeeded' || current.status === 'failed') break;
        if (Date.now() > deadline) throw new Error('The change is still running; follow it on the Jobs page.');
        await new Promise((resolve) => window.setTimeout(resolve, 1500));
      }
      ed.lastJob = current;
      const applied = ((current.result && current.result.targets) || []).some((t) => t.status === 'applied');
      $('#settings-undo').classList.toggle('hidden', !(applied && (current.payload || {}).mode === 'apply'));
      showToast(current.status === 'succeeded' ? 'Settings changed and verified.' : 'The change did not complete; see the result.', current.status !== 'succeeded');
      if (typeof nc !== 'undefined') { nc.loadedFor = null; nc.renderedKey = ''; }
    } catch (error) {
      $('#settings-error').textContent = error.message;
    } finally {
      ed.busy = false;
      $('#settings-preview-button').disabled = false;
    }
  }

  async function apply() {
    const spec = ed.catalog.find((g) => g.group === ed.group);
    $('#settings-error').textContent = '';
    $('#settings-undo').classList.add('hidden');
    try {
      const ack = $('#settings-ack');
      const job = await api('/api/v1/settings/apply', { method: 'POST', body: JSON.stringify({ group: ed.group, ap_ids: targetIds(), values: readValues(spec), acknowledge: !!(ack && ack.checked) }) });
      showJob(job);
      await follow(job);
    } catch (error) {
      $('#settings-error').textContent = error.message;
    }
  }

  async function undo() {
    if (!ed.lastJob) return;
    $('#settings-error').textContent = '';
    try {
      const job = await api(`/api/v1/settings/jobs/${ed.lastJob.id}/undo`, { method: 'POST' });
      showJob(job);
      await follow(job);
    } catch (error) {
      $('#settings-error').textContent = error.message;
    }
  }

  async function open(group, apId) {
    const catalog = await loadCatalog();
    const spec = catalog.find((g) => g.group === group);
    if (!spec) throw new Error('Unknown settings group.');
    ed.group = group; ed.apId = apId; ed.lastJob = null;
    ed.current = await api(`/api/v1/aps/${apId}/settings`);
    $('#settings-eyebrow').textContent = `${ed.current.access_point.name || ed.current.access_point.address}`;
    $('#settings-title').textContent = `Edit ${spec.title}`;
    $('#settings-lead').textContent = spec.hint;
    const eligibility = ed.current.eligibility;
    $('#settings-error').textContent = eligibility.writable ? '' : eligibility.reason;
    drawForm(spec);
    drawTargets(group);
    resetPreview();
    $('#settings-undo').classList.add('hidden');
    if (!eligibility.writable) $('#settings-error').textContent = eligibility.reason;
    $('#settings-preview-button').disabled = !eligibility.writable;
    $('#settings-dialog').showModal();
  }

  function wire() {
    $('#settings-preview-button').addEventListener('click', preview);
    $('#settings-apply').addEventListener('click', apply);
    $('#settings-undo').addEventListener('click', undo);
    $('#settings-form').addEventListener('input', resetPreview);
    $('#settings-form').addEventListener('change', resetPreview);
  }

  return { statusInfo, listFromText, changedLevels, snmpValues, authServerValues, authServerLines, summaries, describeTarget, overall, utcOffset, open, wire };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = SettingsEditor;
