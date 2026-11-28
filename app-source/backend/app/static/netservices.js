/* Security, Network Services and Guests & Clients pages: read-only views of one access point.
 *
 * Two independent sources per page: the newest stored BACKUP (configuration, analysed on the server with secrets masked)
 * and the newest LIVE READINGS (`show summary` facts and the `show clients` table, taken from the AP on demand).
 * A missing backup never hides the live readings, and the reverse.
 *
 * Loaded before app.js; uses its helpers ($, $$, api, state, showToast, canWrite, statusBadge, detailTile, formatDate,
 * relativeTime, waitForJob, loadPage) only when called. Everything is built with DOM APIs and textContent. The wording is
 * deliberately careful: "recognised" and "not read yet", never "not configured". Client signal and speed are shown exactly
 * as the AP printed them because their units have not been confirmed.
 */
const nc = { apId: null, data: null, error: null, settings: null, settingsError: null, obs: null, obsError: null, loadedFor: null, fetchedAt: 0, renderedKey: '', sort: { key: null, dir: 1 }, filter: '', view: ncStoredView() };

function ncStoredView() {
  try { return window.localStorage.getItem('nc.guests.view') === 'list' ? 'list' : 'overview'; } catch (_) { return 'overview'; }
}

const NC_PAGES = {
  security: { key: 'sec', render: ncRenderSecurity },
  netsvc: { key: 'nsv', render: ncRenderNetServices },
  guests: { key: 'gst', render: ncRenderGuests },
};
const NC_KEYS = ['sec', 'nsv', 'gst'];
const NC_UNSET = new Set(['', '0.0.0.0', '::', '--', 'none']);

async function loadNcPage(page) {
  const { key, render } = NC_PAGES[page];
  const select = $(`#${key}-ap`);
  if (!canWrite()) {
    select.replaceChildren();
    select.disabled = true;
    $(`#${key}-source`).textContent = '';
    ncMessage(key, 'These pages show device configuration and client details, so they are limited to administrators.');
    return;
  }
  if (!state.aps.length) state.aps = await api('/api/v1/aps');
  if (!state.aps.length) {
    ncMessage(key, 'No access points yet. Add one on the Access Points page.');
    $(`#${key}-source`).textContent = '';
    return;
  }
  NC_KEYS.forEach((k) => ncFillSelect($(`#${k}-ap`), state.aps));
  if (!nc.apId || !state.aps.some((ap) => ap.id === nc.apId)) nc.apId = (state.aps.find((ap) => ap.last_backup_at) || state.aps[0]).id;
  $$('#sec-ap, #nsv-ap, #gst-ap').forEach((el) => { el.value = nc.apId; });
  await ncFetch();
  // The page poller calls this every few seconds: do not rebuild the DOM (and lose a half-typed search) unless the data changed.
  const renderKey = `${page}|${nc.apId}|${nc.fetchedAt}`;
  if (renderKey === nc.renderedKey) return;
  nc.renderedKey = renderKey;
  ncRenderInto(page, key, render);
}

function ncFillSelect(select, aps) {
  const current = select.value;
  select.replaceChildren(...aps.map((ap) => new Option(`${ap.name || ap.address} (${ap.model || 'unknown model'})${ap.last_backup_at ? '' : ' - no backup yet'}`, ap.id)));
  select.disabled = false;
  if (current) select.value = current;
}

async function ncFetch(force = false) {
  if (!force && nc.loadedFor === nc.apId && Date.now() - nc.fetchedAt < 30000) return;
  nc.data = nc.error = nc.settings = nc.settingsError = nc.obs = nc.obsError = null;
  const [config, observations, settings] = await Promise.allSettled([api(`/api/v1/aps/${nc.apId}/network-config`), api(`/api/v1/aps/${nc.apId}/observations`), api(`/api/v1/aps/${nc.apId}/settings`)]);
  if (config.status === 'fulfilled') nc.data = config.value; else nc.error = config.reason.message;
  if (settings.status === 'fulfilled') nc.settings = settings.value; else nc.settingsError = settings.reason.message;
  if (observations.status === 'fulfilled') nc.obs = observations.value.observations; else nc.obsError = observations.reason.message;
  nc.loadedFor = nc.apId;
  nc.fetchedAt = Date.now();
}

function ncRenderInto(page, key, render) {
  const body = $(`#${key}-body`);
  body.replaceChildren();
  const ap = state.aps.find((item) => item.id === nc.apId);
  const label = ap ? (ap.name || ap.address) : 'this access point';
  const backupText = nc.data ? `backup taken ${formatDate(nc.data.backup.created_at)} (${relativeTime(nc.data.backup.created_at)})` : 'no usable backup yet';
  $(`#${key}-source`).textContent = `${label}: ${backupText}. In an Instant cluster the configuration is shared, so the conductor's data describes the cluster.`;
  $(`#${key}-notice`).textContent = key === 'gst'
    ? 'Client names, MAC addresses and IP addresses are personal data, shown to administrators only and kept as the newest reading, never as history. The list is a snapshot from the last refresh.'
    : nc.data
      ? nc.data.analysis.notice
      : 'Live readings come from the AP itself (show summary, show clients). The configuration sections need a backup: take one on the Backups page. Secret values are never shown.';
  body.append(ncLiveBar());
  render(body, nc.data ? nc.data.analysis : null, nc.obs || {});
  if (nc.data && page !== 'guests') body.append(ncOtherBlocks(nc.data.analysis));
}

/* The freshness bar: when the live readings were taken, and a button to take them now. */
function ncLiveBar() {
  const panel = document.createElement('section');
  panel.className = 'panel nc-live';
  const text = document.createElement('p');
  text.className = 'muted';
  const summary = nc.obs && nc.obs.summary, clients = nc.obs && nc.obs.clients;
  const bits = [summary ? `show summary read ${relativeTime(summary.collected_at)}` : 'show summary not read yet', clients ? `show clients read ${relativeTime(clients.collected_at)}` : 'show clients not read yet'];
  text.textContent = `Live readings: ${bits.join('; ')}. Each refresh replaces the previous reading; nothing is kept as history.`;
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'primary';
  button.textContent = 'Refresh from AP';
  button.addEventListener('click', ncRefreshFromAp);
  panel.append(text, button);
  return panel;
}

async function ncRefreshFromAp(event) {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const job = await api(`/api/v1/aps/${nc.apId}/observe`, { method: 'POST' });
    showToast('Reading from the access point...');
    const done = await waitForJob(job.id, { timeoutMs: 120000 });
    if (done.status !== 'succeeded') throw new Error(done.error_message || 'The access point could not be read.');
    showToast('Live readings updated.');
    await ncFetch(true);
    nc.renderedKey = '';
    loadPage(state.page, true);
  } catch (error) {
    showToast(error.message, true);
    button.disabled = false;
  }
}

function ncMessage(key, text) {
  const body = $(`#${key}-body`);
  const p = document.createElement('p');
  p.className = 'muted nc-empty';
  p.textContent = text;
  body.replaceChildren(p);
}

function ncPanel(eyebrow, title, subtitle) {
  const panel = document.createElement('section');
  panel.className = 'panel';
  const head = document.createElement('div');
  head.className = 'panel-heading';
  const left = document.createElement('div');
  const e = document.createElement('p');
  e.className = 'eyebrow';
  e.textContent = eyebrow;
  const h = document.createElement('h2');
  h.textContent = title;
  left.append(e, h);
  head.append(left);
  if (subtitle) { const s = document.createElement('p'); s.className = 'muted'; s.textContent = subtitle; head.append(s); }
  panel.append(head);
  return panel;
}

function ncEmpty(panel, text) {
  const p = document.createElement('p');
  p.className = 'muted nc-empty';
  p.textContent = text;
  panel.append(p);
}

function ncCell(content) {
  const td = document.createElement('td');
  if (content instanceof Node) td.append(content);
  else td.textContent = content == null || content === '' ? '—' : String(content);
  return td;
}

function ncTable(panel, headers, rows) {
  const wrap = document.createElement('div');
  wrap.className = 'table-wrap';
  const table = document.createElement('table');
  const thead = document.createElement('thead');
  const hr = document.createElement('tr');
  headers.forEach((h) => { const th = document.createElement('th'); th.textContent = h; hr.append(th); });
  thead.append(hr);
  const tbody = document.createElement('tbody');
  rows.forEach((cells) => { const tr = document.createElement('tr'); cells.forEach((c) => tr.append(ncCell(c))); tbody.append(tr); });
  table.append(thead, tbody);
  wrap.append(table);
  panel.append(wrap);
  return tbody;
}

function ncTags(values, className) {
  const box = document.createElement('div');
  box.className = 'nc-tags';
  if (!values.length) return document.createTextNode('—');
  values.forEach((v) => { const s = statusBadge(v); if (className) s.className = `status ${className}`; s.textContent = v; box.append(s); });
  return box;
}

function ncYesNo(value, yes = 'yes', no = 'no', missing = 'not recognised') {
  if (value === null || value === undefined) return document.createTextNode(missing);
  const badge = statusBadge(value ? 'ok' : 'info');
  badge.textContent = value ? yes : no;
  return badge;
}

function ncRaw(summaryText, lines) {
  const wrap = document.createElement('details');
  wrap.className = 'nc-raw';
  const summary = document.createElement('summary');
  summary.textContent = summaryText;
  const pre = document.createElement('pre');
  pre.textContent = lines.join('\n');
  wrap.append(summary, pre);
  return wrap;
}

function ncOtherBlocks(analysis) {
  const panel = ncPanel('Completeness', 'Other configuration blocks', `${analysis.summary.recognised_blocks} of ${analysis.summary.total_blocks} blocks were recognised on this page; the rest are listed here so nothing is hidden.`);
  if (!analysis.other_blocks.length) { ncEmpty(panel, 'Every block in this backup was recognised.'); return panel; }
  panel.append(ncRaw(`Show ${analysis.other_blocks.length}${analysis.other_blocks_truncated ? '+' : ''} unrecognised block headers`, analysis.other_blocks.map((b) => `${b.header}${b.lines > 1 ? `   (+${b.lines - 1} lines)` : ''}`)));
  return panel;
}

function ncNoBackup(body, what) {
  const panel = ncPanel('Configuration', what, 'From the stored backup');
  ncEmpty(panel, 'No usable backup of this access point yet, so nothing can be shown here. Take one on the Backups page.');
  body.append(panel);
}

/* ------------------------------------------------------------------ live readings (show summary) */

function ncSummary(obs) { return obs && obs.summary ? obs.summary : null; }
function ncValues(summary, label) { return summary.pairs.filter((p) => p.label.toLowerCase() === label.toLowerCase()).map((p) => p.value); }
function ncTableByTitle(summary, title) { return summary.tables.find((t) => (t.title || '').toLowerCase() === title.toLowerCase()) || null; }
function ncShown(value) { return NC_UNSET.has(String(value).trim().toLowerCase()) ? `${value || '(empty)'} (not set)` : value; }

function ncLivePanel(eyebrow, title, subtitle, summary, build) {
  const panel = ncPanel(eyebrow, title, subtitle);
  if (!summary) ncEmpty(panel, 'Not read from the AP yet. Choose Refresh from AP above; the data is also captured whenever the AP is discovered.');
  else build(panel, summary);
  return panel;
}

function ncSettingsRows(summary, labels) {
  const rows = [];
  labels.forEach((label) => ncValues(summary, label).forEach((v) => rows.push([label, ncShown(v)])));
  return rows;
}

function ncGenericTable(panel, table, emptyText) {
  if (!table) { ncEmpty(panel, emptyText); return; }
  if (!table.rows.length) { ncEmpty(panel, `The AP lists none (${emptyText.replace(/^.*?:\s*/, '')}).`); return; }
  ncTable(panel, table.headers, table.rows.map((r) => table.keys.map((k) => ncShown(r[k]))));
}

function ncRenderSecurity(body, a, obs) {
  const summary = ncSummary(obs);
  if (a) {
    const s = a.summary;
    const tiles = document.createElement('div');
    tiles.className = 'details-grid';
    tiles.append(
      detailTile('Auth servers', String(s.auth_servers)), detailTile('SSID profiles', String(s.ssids)), detailTile('Using 802.1X', String(s.ssids_dot1x)),
      detailTile('With MAC auth', String(s.ssids_mac_auth)), detailTile('Open (no encryption)', String(s.ssids_open)), detailTile('Access rules', String(s.access_rules)),
    );
    body.append(tiles);
  }

  body.append(ncLivePanel('Observed on the AP', 'Management plane and AP-side security', 'As printed by show summary: who can reach the AP, and how the AP itself authenticates.', summary, (panel, sm) => {
    const rows = ncSettingsRows(sm, ['Terminal Access', 'Telnet Server', 'Cluster-Security DTLS', 'AP1X', 'Content Filtering', 'Activate Disable', 'Disable ciphers', 'Managed Via']);
    if (rows.length) ncTable(panel, ['Setting', 'Value as printed'], rows); else ncEmpty(panel, 'None of these settings appeared in the reading.');
    const subnets = ncTableByTitle(sm, 'Restricted Management Access Subnets');
    const sub = document.createElement('div');
    sub.className = 'nc-subtable';
    const h = document.createElement('h3');
    h.textContent = 'Restricted management access subnets';
    sub.append(h);
    ncGenericTable(sub, subnets, 'not in this reading');
    panel.append(sub);
  }));

  body.append(ncLivePanel('Observed on the AP', 'RADIUS servers the AP reports', 'Shared secrets are never stored or shown.', summary, (panel, sm) => {
    ncGenericTable(panel, ncTableByTitle(sm, 'RADIUS Servers'), 'no RADIUS table in this reading');
  }));

  body.append(ncLivePanel('Observed on the AP', 'SSIDs the AP reports', 'The AP\'s own list of networks, with client counts, status and type.', summary, (panel, sm) => {
    ncGenericTable(panel, ncTableByTitle(sm, 'Network'), 'no network table in this reading');
  }));

  if (!a) { ncNoBackup(body, 'Auth servers, SSID authentication and access rules'); return; }

  const servers = ncPanel('Authentication (from the backup)', 'Auth servers', 'RADIUS and similar servers the configuration defines. Shared secrets are never shown.');
  if (!a.auth_servers.length) ncEmpty(servers, 'No auth server was recognised in this backup. That is not proof none is configured.');
  else {
    const usedBy = (name) => a.ssids.filter((ssid) => ssid.auth_servers.includes(name)).map((ssid) => ssid.profile);
    ncTable(servers, ['Name', 'Address', 'Port', 'Accounting port', 'NAS IP', 'Shared secret', 'Used by SSID profiles'],
      a.auth_servers.map((x) => [x.name, x.address, x.port, x.accounting_port, x.nas_ip, x.has_shared_secret ? 'stored (masked)' : 'not recognised', ncTags(usedBy(x.name))]));
    servers.append(ncRaw('Show every recognised setting (secrets masked)', a.auth_servers.flatMap((x) => [`# ${x.name}`, ...x.settings])));
  }
  body.append(servers);

  const ssids = ncPanel('Authentication settings (from the backup)', 'How each SSID authenticates', 'The security label is derived from the wording the AP used, which is shown beneath it.');
  if (!a.ssids.length) ncEmpty(ssids, 'No SSID profile was recognised in this backup.');
  else {
    ncTable(ssids, ['SSID profile', 'ESSID / type', 'Security (derived)', '802.1X', 'MAC authentication', 'Auth servers', 'Captive portal', 'Role derivation'],
      a.ssids.map((x) => {
        const sec = document.createElement('div');
        sec.append(document.createTextNode(x.authentication || 'unrecognised wording'));
        if (x.opmode) { const raw = document.createElement('small'); raw.className = 'nc-raw-word'; raw.textContent = `as written: ${x.opmode}`; sec.append(raw); }
        const name = document.createElement('div');
        name.append(document.createTextNode(x.essid || '—'));
        if (x.type) { const t = document.createElement('small'); t.className = 'nc-raw-word'; t.textContent = x.type; name.append(t); }
        return [x.profile, name, sec, ncYesNo(x.dot1x, 'yes', 'no'), ncYesNo(x.mac_authentication, 'on', 'off', 'no line in backup'), ncTags(x.auth_servers), x.captive_portal || (x.captive_portal_off ? 'off' : '—'), x.role_derivation.join(', ')];
      }));
    ssids.append(ncRaw('Show every recognised SSID setting (secrets masked)', a.ssids.flatMap((x) => [`# ${x.profile}`, ...x.settings])));
  }
  body.append(ssids);

  const rules = ncPanel('Access control (from the backup)', 'Access rules (roles)', 'Rules are evaluated in the order shown. The wording is the AP\'s own.');
  if (!a.access_rules.length) ncEmpty(rules, 'No access rule was recognised in this backup.');
  else {
    ncTable(rules, ['Rule set', 'Rules'], a.access_rules.map((r) => [r.name, String(r.rule_count)]));
    rules.append(ncRaw('Show the rules', a.access_rules.flatMap((r) => [`# ${r.name}`, ...r.rules, ...(r.rules.length ? [] : r.settings)])));
  }
  body.append(rules);
}

/* The editable settings: one card per group with its current value (from the newest backup) and an Edit button. */
function ncRenderEditable(body) {
  const panel = ncPanel('Settings you can change', 'Edit this access point', 'Each change is previewed, applied, read back from the AP and rolled back if it does not match. A backup is taken before and after.');
  if (!nc.settings) { ncEmpty(panel, nc.settingsError || 'The current settings could not be read: take a backup of this access point first.'); body.append(panel); return; }
  const elig = nc.settings.eligibility || { writable: false, reason: '' };
  if (!elig.writable) ncEmpty(panel, `Read-only: ${elig.reason}`);
  const grid = document.createElement('div');
  grid.className = 'se-cards';
  SettingsEditor.summaries(nc.settings.settings).forEach((card) => {
    const item = document.createElement('article');
    item.className = 'se-card';
    const title = document.createElement('h3'); title.textContent = card.title;
    item.append(title);
    card.lines.forEach((line) => { const p = document.createElement('p'); p.textContent = line; item.append(p); });
    const button = document.createElement('button');
    button.type = 'button'; button.className = 'secondary'; button.textContent = 'Edit...'; button.disabled = !elig.writable;
    button.addEventListener('click', () => SettingsEditor.open(card.group, nc.apId).catch((error) => showToast(error.message, true)));
    item.append(button);
    grid.append(item);
  });
  panel.append(grid);
  body.append(panel);
}

function ncRenderNetServices(body, a, obs) {
  ncRenderEditable(body);
  const summary = ncSummary(obs);
  body.append(ncLivePanel('Observed on the AP', 'Time, DNS and addressing', 'As printed by show summary.', summary, (panel, sm) => {
    const rows = ncSettingsRows(sm, ['NTP Server', 'VC IP Address', 'VC Mask', 'VC Gateway', 'VC DNS', 'VC VLAN', 'IP Mode', 'Domain']);
    const domain = rows.find((r) => r[0] === 'Domain');
    if (domain) domain[0] = 'Domain (as printed; its meaning is unconfirmed)';
    if (rows.length) ncTable(panel, ['Setting', 'Value as printed'], rows); else ncEmpty(panel, 'None of these settings appeared in the reading.');
  }));
  body.append(ncLivePanel('Observed on the AP', 'Syslog', 'Where the AP sends logs. 0.0.0.0 means the slot is not set.', summary, (panel, sm) => {
    const servers = ncValues(sm, 'Syslog Server');
    const rows = [...servers.map((v, i) => [`Syslog server ${i + 1}`, ncShown(v)]), ...ncValues(sm, 'Syslog Level').map((v) => ['Syslog level', v])];
    if (rows.length) ncTable(panel, ['Setting', 'Value as printed'], rows); else ncEmpty(panel, 'No syslog lines appeared in the reading.');
    if (servers.length && servers.every((v) => NC_UNSET.has(v.trim()))) ncEmpty(panel, 'Every syslog server slot is unset: logs stay on the AP.');
  }));

  if (!a) { ncNoBackup(body, 'SNMP, logging and proxy settings'); return; }

  const snmp = ncPanel('Management (from the backup)', 'SNMP', 'Community strings and passphrases are never shown.');
  if (!a.snmp.recognised) ncEmpty(snmp, 'No SNMP setting was recognised in this backup. That is not proof SNMP is off.');
  else {
    const tiles = document.createElement('div');
    tiles.className = 'details-grid';
    tiles.append(detailTile('Versions seen', a.snmp.versions.join(', ') || '—'), detailTile('Community strings', String(a.snmp.community_count)), detailTile('Trap/notify hosts', String(a.snmp.hosts.length)), detailTile('SNMPv3 users', String(a.snmp.users.length)));
    snmp.append(tiles);
    if (a.snmp.hosts.length) ncTable(snmp, ['Host', 'Version'], a.snmp.hosts.map((h) => [h.address, h.version || 'not stated']));
    if (a.snmp.users.length) ncTable(snmp, ['SNMPv3 user', 'As recorded (secrets masked)'], a.snmp.users.map((u) => [u.name, u.line]));
    const extra = [...a.snmp.communities, ...(a.snmp.engine_id ? [`engine-id ${a.snmp.engine_id}`] : []), ...a.snmp.other];
    if (extra.length) snmp.append(ncRaw('Show the other SNMP lines (masked)', extra));
  }
  body.append(snmp);

  const logging = ncPanel('Management (from the backup)', 'Logging (syslog)', 'Where the AP sends its logs, and at what level.');
  if (!a.syslog.recognised) ncEmpty(logging, 'No syslog setting was recognised in this backup. That is not proof logging is local-only.');
  else {
    if (a.syslog.servers.length) ncTable(logging, ['Syslog server'], a.syslog.servers.map((x) => [x.address]));
    const lines = [...a.syslog.levels, ...a.syslog.facilities, ...a.syslog.other];
    if (lines.length) logging.append(ncRaw('Show levels and facilities', lines));
  }
  body.append(logging);

  const proxy = ncPanel('Network (from the backup)', 'HTTP proxy', 'Credentials, if any, are masked.');
  if (!a.proxy.recognised) ncEmpty(proxy, 'No proxy setting was recognised in this backup. That is not proof no proxy is used.');
  else {
    if (a.proxy.server) ncTable(proxy, ['Proxy host', 'Port'], [[a.proxy.server.host, a.proxy.server.port]]);
    proxy.append(ncRaw('Show the proxy lines (masked)', a.proxy.lines));
  }
  body.append(proxy);
}

/* ------------------------------------------------------------------ Guests & clients */

const NC_CLIENT_ORDER = ['name', 'mac', 'ip', 'ipv6', 'os', 'essid', 'ap', 'channel', 'type', 'role', 'signal', 'speed'];

function ncClientCell(row, col) {
  const v = row[col.key];
  if (v == null || v === '') return '—';
  return v;
}

function ncRenderGuests(body, a, obs) {
  const clients = obs.clients;
  const panel = ncPanel('Live from the AP', 'Connected clients', 'As printed by show clients. Signal and speed are shown exactly as the AP printed them: their units have not been confirmed.');
  body.append(panel);
  if (!clients) {
    ncEmpty(panel, nc.obsError ? nc.obsError : 'Clients have not been read yet. Choose Refresh from AP above. The reading asks the AP to run show clients, whose output layout has not been seen before.');
  } else if (!clients.parsed) {
    ncEmpty(panel, clients.error
      ? `The AP did not give a client table: ${clients.error}`
      : 'The AP answered, but no table with a MAC address column was recognised, so nothing is guessed. Its answer is shown below as printed. If it contains clients, please share it so the layout can be supported.');
    if (clients.raw) panel.append(ncRaw('Show what the AP printed', clients.raw.split('\n')));
  } else {
    ncRenderClientTable(panel, clients);
  }

  // Guest networks: from the configuration (type guest, captive portal) and from the AP's own network table.
  const guests = ncPanel('Guest networks', 'Networks that look like guest access', 'An SSID counts here when its type is guest or it has a captive portal. Client counts come from the clients reading above.');
  const rows = [];
  const clientRows = clients && clients.parsed ? clients.rows : [];
  const countFor = (essid) => (essid && clients && clients.parsed ? clientRows.filter((r) => (r.essid || '') === essid).length : null);
  const seen = new Set();
  if (a) {
    a.ssids.filter((s) => (s.type || '').toLowerCase() === 'guest' || s.captive_portal).forEach((s) => {
      seen.add((s.essid || s.profile).toLowerCase());
      rows.push([s.profile, s.essid, s.type || '—', s.authentication || 'unrecognised wording', s.captive_portal || '—', countFor(s.essid) == null ? 'not read' : String(countFor(s.essid)), 'configuration backup']);
    });
  }
  const summary = ncSummary(obs);
  const network = summary ? ncTableByTitle(summary, 'Network') : null;
  if (network) {
    network.rows.filter((r) => (r.type || '').toLowerCase() === 'guest').forEach((r) => {
      if (seen.has((r.essid || r.profile_name || '').toLowerCase())) return;
      rows.push([r.profile_name, r.essid, r.type, '—', '—', countFor(r.essid) == null ? (r.clients || '—') : String(countFor(r.essid)), 'show summary']);
    });
  }
  if (rows.length) ncTable(guests, ['Profile', 'ESSID', 'Type', 'Security (derived)', 'Captive portal', 'Clients now', 'Source'], rows);
  else ncEmpty(guests, (a || network) ? 'No guest-type or captive-portal SSID was recognised. That is not proof there is none.' : 'Nothing to go on yet: take a backup and/or refresh from the AP.');
  body.append(guests);

  const note = ncPanel('Not available', 'Guest accounts and portals', null);
  ncEmpty(note, 'Guest user accounts, sponsors and captive-portal pages are not read: no command that shows them has been seen on your access points. See the help entry on guests and clients.');
  body.append(note);
}

function ncRenderClientTable(panel, clients) {
  const rows = clients.rows;
  const columns = [...clients.columns].sort((x, y) => {
    const ix = NC_CLIENT_ORDER.indexOf(x.key), iy = NC_CLIENT_ORDER.indexOf(y.key);
    return (ix < 0 ? 99 : ix) - (iy < 0 ? 99 : iy);
  });
  const count = (field) => new Set(rows.map((r) => r[field]).filter((v) => v)).size;
  const tiles = document.createElement('div');
  tiles.className = 'details-grid';
  tiles.append(detailTile('Clients', String(clients.count)), detailTile('SSIDs seen', String(count('essid'))), detailTile('Operating systems', String(count('os'))), detailTile('Access points', String(count('ap'))));
  panel.append(tiles);
  if (clients.reported_count != null && clients.reported_count !== clients.count) {
    ncEmpty(panel, `The AP reports ${clients.reported_count} client(s) but ${clients.count} row(s) were read. Trust the AP's own count and share the raw output if this persists.`);
  }
  if (!rows.length) {
    ncEmpty(panel, clients.reported_count === 0
      ? 'The AP reports 0 connected clients, so there is nothing to list. Connect a device to the AP and refresh to see a row.'
      : 'The table the AP printed has no client rows.');
    return;
  }
  if (clients.truncated_rows) ncEmpty(panel, 'More clients were listed than this page keeps; the first rows are shown.');

  // Overview (charts and cards) is the default; the table is one click away and the choice is remembered.
  const switcher = document.createElement('div');
  switcher.className = 'cv-switch';
  switcher.setAttribute('role', 'tablist');
  const holder = document.createElement('div');
  const buttons = {};
  [['overview', 'Overview'], ['list', 'List']].forEach(([key, label]) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.dataset.view = key;
    b.setAttribute('role', 'tab');
    b.textContent = label;
    b.addEventListener('click', () => {
      nc.view = key;
      try { window.localStorage.setItem('nc.guests.view', key); } catch (_) { /* a blocked store only loses the preference */ }
      drawView();
    });
    buttons[key] = b;
    switcher.append(b);
  });
  panel.append(switcher, holder);
  function drawView() {
    Object.entries(buttons).forEach(([key, b]) => { b.classList.toggle('active', key === nc.view); b.setAttribute('aria-selected', key === nc.view ? 'true' : 'false'); });
    holder.replaceChildren();
    if (nc.view === 'list') ncRenderClientList(holder, clients, rows, columns);
    else {
      try {
        ClientViz.render(holder, rows, { filter: nc.filter, onFilter: (v) => { nc.filter = v; } });
      } catch (error) {
        // A drawing problem must never hide the clients: say so and show the table instead.
        holder.replaceChildren();
        ncEmpty(holder, `The overview could not be drawn (${error && error.message ? error.message : 'unknown error'}); the list is shown instead.`);
        ncRenderClientList(holder, clients, rows, columns);
      }
    }
  }
  drawView();
}

function ncRenderClientList(panel, clients, rows, columns) {
  const bar = document.createElement('div');
  bar.className = 'nc-clientbar';
  const input = document.createElement('input');
  input.type = 'search';
  input.placeholder = 'Filter clients: MAC, name, IP, OS, SSID...';
  input.value = nc.filter;
  input.setAttribute('aria-label', 'Filter clients');
  const shown = document.createElement('span');
  shown.className = 'muted';
  bar.append(input, shown);
  panel.append(bar);

  const wrap = document.createElement('div');
  wrap.className = 'table-wrap';
  const table = document.createElement('table');
  const thead = document.createElement('thead');
  const hr = document.createElement('tr');
  const tbody = document.createElement('tbody');
  columns.forEach((col) => {
    const th = document.createElement('th');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'nc-sort';
    const unit = (col.key === 'signal' || col.key === 'speed') ? ' (as printed)' : '';
    button.textContent = `${col.header}${unit}${nc.sort.key === col.key ? (nc.sort.dir > 0 ? ' ▲' : ' ▼') : ''}`;
    button.addEventListener('click', () => { nc.sort = { key: col.key, dir: nc.sort.key === col.key ? -nc.sort.dir : 1 }; paint(); thead.querySelectorAll('.nc-sort').forEach((b, i) => { const c = columns[i]; const u = (c.key === 'signal' || c.key === 'speed') ? ' (as printed)' : ''; b.textContent = `${c.header}${u}${nc.sort.key === c.key ? (nc.sort.dir > 0 ? ' ▲' : ' ▼') : ''}`; }); });
    th.append(button);
    hr.append(th);
  });
  thead.append(hr);
  table.append(thead, tbody);
  wrap.append(table);
  panel.append(wrap);

  function paint() {
    const needle = nc.filter.trim().toLowerCase();
    let list = rows.filter((r) => !needle || Object.values(r).some((v) => String(v).toLowerCase().includes(needle)));
    if (nc.sort.key) {
      const k = nc.sort.key === 'signal' ? 'signal_number' : nc.sort.key;
      list = [...list].sort((x, y) => {
        const a = x[k], b = y[k];
        if (typeof a === 'number' || typeof b === 'number') return ((a ?? -Infinity) - (b ?? -Infinity)) * nc.sort.dir;
        return String(a ?? '').localeCompare(String(b ?? ''), undefined, { numeric: true }) * nc.sort.dir;
      });
    }
    tbody.replaceChildren();
    list.forEach((r) => {
      const tr = document.createElement('tr');
      columns.forEach((col) => tr.append(ncCell(ncClientCell(r, col))));
      tbody.append(tr);
    });
    shown.textContent = `${list.length} of ${rows.length} shown`;
  }
  input.addEventListener('input', () => { nc.filter = input.value; paint(); });
  paint();
}

function wireNetservices() {
  NC_KEYS.forEach((key) => {
    $(`#${key}-ap`).addEventListener('change', (event) => { nc.apId = event.target.value; nc.loadedFor = null; nc.renderedKey = ''; nc.filter = ''; loadPage(state.page); });
  });
  [['#refresh-security-button', 'security'], ['#refresh-netsvc-button', 'netsvc'], ['#refresh-guests-button', 'guests']].forEach(([selector, page]) => {
    $(selector).addEventListener('click', () => { nc.loadedFor = null; nc.renderedKey = ''; loadPage(page); });
  });
}
