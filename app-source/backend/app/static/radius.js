/* RADIUS page: the hosted RADIUS server (users, MAC allow-list, access points as clients, the certificate).
 *
 * Everything the server decides (what a password may be, what a MAC looks like, the lockout on showing a shared secret, the generated files) happens on the
 * server; this file draws the state, asks for the typed values, and shows what came back. The first half is pure (tested under node). No password and no
 * shared secret is ever kept in the page: a password field is emptied as soon as it is sent, and a revealed secret is hidden again after 30 seconds or when
 * its window closes. Built with DOM nodes and textContent only. Uses app.js helpers ($, api, state, showToast, canWrite, formatDate, relativeTime,
 * waitForJob) only when called.
 */
const Radius = (() => {
  'use strict';

  const USERNAME = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$/;
  const DAY_MS = 24 * 3600 * 1000;

  /* The same rules as the server's (the server decides; these only give an answer before the request). */
  function usernameProblem(value) {
    return USERNAME.test(String(value || '').trim()) ? null : 'User name: 1 to 64 characters, letters, digits and . _ @ - (starting with a letter or digit).';
  }

  function passwordProblem(value) {
    const text = typeof value === 'string' ? value : '';
    if (text.length < 8 || text.length > 128) return 'Password: 8 to 128 characters.';
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u001f\u007f]/.test(text)) return 'Password: no control characters.';
    return null;
  }

  function vlanProblem(value) {
    if (value === '' || value == null) return null;
    const n = Number(value);
    return Number.isInteger(n) && n >= 1 && n <= 4094 ? null : 'VLAN: a whole number from 1 to 4094, or empty for none.';
  }

  /* Any usual spelling of a MAC address as 12 lower-case hex digits, or null. */
  function normaliseMac(value) {
    const text = String(value || '').replace(/[:\-.\s]/g, '').toLowerCase();
    return /^[0-9a-f]{12}$/.test(text) ? text : null;
  }

  const formatMac = (mac) => (mac && mac.length === 12 ? mac.match(/../g).join(':') : String(mac || ''));

  /* A user: disabled, expired, about to expire, or fine. */
  function userState(user, nowMs) {
    if (!user.enabled) return { text: 'Disabled', tone: 'muted' };
    if (user.expires_at) {
      const left = Date.parse(user.expires_at) - nowMs;
      if (Number.isFinite(left)) {
        if (left <= 0) return { text: 'Expired', tone: 'bad' };
        if (left < 7 * DAY_MS) return { text: `Expires in ${Math.max(1, Math.ceil(left / DAY_MS))} day(s)`, tone: 'warn' };
      }
    }
    return { text: 'Active', tone: 'ok' };
  }

  /* What the server reported about the files it was given. */
  function statusInfo(overview) {
    if (!overview.enabled) return { text: 'Off', tone: 'muted', detail: 'The RADIUS server is not turned on: it answers nobody.' };
    const s = overview.status || {};
    if (s.applied_generation == null) return { text: 'Not reporting', tone: 'warn', detail: s.message || 'The server has not reported yet (it may not be running).' };
    if (/^failed/.test(s.message || '')) return { text: 'Rejected the new configuration', tone: 'bad', detail: s.message };
    if (s.current) return { text: 'Running the current configuration', tone: 'ok', detail: s.message || '' };
    return { text: 'Applying', tone: 'warn', detail: `The server runs generation ${s.applied_generation}; the manager is on ${s.generation}.` };
  }

  /* Certificate validity as a sentence: days left, or expired. */
  function certNote(cert, nowMs) {
    if (!cert) return { text: 'No certificate yet.', tone: 'muted' };
    const left = Date.parse(cert.not_after) - nowMs;
    if (!Number.isFinite(left)) return { text: 'Validity unknown.', tone: 'muted' };
    if (left <= 0) return { text: 'Expired: devices will refuse it. Rotate it.', tone: 'bad' };
    const days = Math.floor(left / DAY_MS);
    return { text: `Valid for ${days} more day(s).`, tone: days < 30 ? 'warn' : 'ok' };
  }

  /* datetime-local text ("2026-12-31T09:00") to an ISO instant, or null for empty. */
  function toIso(local) {
    if (!local) return null;
    const t = new Date(local);
    return Number.isNaN(t.getTime()) ? null : t.toISOString();
  }

  /* The ISO instant back to what a datetime-local input shows (in the browser's zone). */
  function toLocalInput(iso) {
    if (!iso) return '';
    const t = new Date(iso);
    if (Number.isNaN(t.getTime())) return '';
    const pad = (n) => String(n).padStart(2, '0');
    return `${t.getFullYear()}-${pad(t.getMonth() + 1)}-${pad(t.getDate())}T${pad(t.getHours())}:${pad(t.getMinutes())}`;
  }

  /* The installer's temporary first-login user(s): what to tell the administrator, and when it stops working. */
  function temporaryNotice(overview, nowMs) {
    const temp = (overview.users || []).filter((u) => u.temporary);
    if (!temp.length) return null;
    const names = temp.map((u) => u.username).join(', ');
    const soonest = temp.map((u) => (u.expires_at ? Date.parse(u.expires_at) : NaN)).filter(Number.isFinite).sort((a, b) => a - b)[0];
    let when = 'it has no expiry date';
    let tone = 'warn';
    if (soonest !== undefined) {
      const left = soonest - nowMs;
      if (left <= 0) { when = 'it has EXPIRED and no longer signs anyone in (edit it to set a new expiry, or delete it)'; tone = 'bad'; }
      else { const days = Math.max(1, Math.ceil(left / DAY_MS)); when = `it stops working in ${days} day(s)`; }
    }
    return { tone, title: `Temporary first-login user: ${names}`, text: `Created by the installer so you can try your first 802.1X SSID (the password was shown on the installer's page and in its recovery note); ${when}. Replace it with real users, or give it a new password, before you rely on this server.` };
  }

  /* What to set on the Wi-Fi side, in plain words. */
  function deviceInstructions(overview) {
    const host = overview.server && overview.server.host ? overview.server.host : '(set RADIUS_PUBLIC_HOST)';
    return [
      `Access point: a RADIUS server named ${overview.auth_server_name || 'manager-radius'} at ${host}, ports ${overview.server ? overview.server.auth_port : 1812} (authentication) and ${overview.server ? overview.server.acct_port : 1813} (accounting). Use "Write to the access point" below: it adds that server with this access point's own shared secret.`,
      `Wireless profile: WPA2-Enterprise (or WPA3-Enterprise) naming the server ${overview.auth_server_name || 'manager-radius'}.`,
      'Devices: PEAP with MSCHAPv2, user name and password from the list below. Install the CA certificate (Download CA certificate) on each device and tell it to validate the server against it, or it can be fooled by anyone offering a server of the same name.',
      'MAC allow-list: an address listed below is accepted by MAC authentication, with its own VLAN if you give one.',
    ];
  }

  /* ---------------------------------------------------------------------------------------------- DOM */
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const rd = { data: null, aps: [], secretTimer: null, form: null };

  function button(text, cls, onClick) { const b = el('button', cls, text); b.type = 'button'; b.addEventListener('click', onClick); return b; }

  function table(headers, rows) {
    const t = el('table');
    const head = el('thead'); const hr = el('tr');
    headers.forEach((h) => hr.append(el('th', null, h)));
    head.append(hr); t.append(head);
    const body = el('tbody');
    rows.forEach((cells) => { const tr = el('tr'); cells.forEach((c) => { const td = el('td'); if (c instanceof Node) td.append(c); else td.textContent = c == null ? '' : String(c); tr.append(td); }); body.append(tr); });
    t.append(body);
    const wrap = el('div', 'table-wrap'); wrap.append(t);
    return wrap;
  }

  function panel(eyebrow, title, extra) {
    const section = el('section', 'panel');
    const head = el('div', 'panel-heading'); const left = el('div');
    left.append(el('p', 'eyebrow', eyebrow), el('h2', null, title));
    head.append(left);
    if (extra) head.append(extra);
    section.append(head);
    return section;
  }

  async function load() {
    const body = $('#rd-body');
    if (!canWrite()) { body.replaceChildren(el('p', 'muted nc-empty', 'The RADIUS server is managed by administrators only.')); return; }
    const [data, aps] = await Promise.all([api('/api/v1/radius'), api('/api/v1/aps')]);
    rd.data = data; rd.aps = aps;
    draw();
  }

  async function post(path, payload, message) {
    try {
      const out = await api(path, { method: 'POST', body: payload === undefined ? undefined : JSON.stringify(payload) });
      if (message) showToast(message);
      await load();
      return out;
    } catch (error) { showToast(error.message, true); return null; }
  }

  async function call(path, method, payload, message) {
    try {
      await api(path, { method, body: payload === undefined ? undefined : JSON.stringify(payload) });
      if (message) showToast(message);
      await load();
      return true;
    } catch (error) { showToast(error.message, true); return false; }
  }

  /* The CA certificate is public. The server sends it as an attachment; the page only asks for it as a file. */
  function downloadCa() {
    const a = document.createElement('a');
    a.href = '/api/v1/radius/ca.pem'; a.download = 'aruba-manager-radius-ca.pem';
    document.body.append(a); a.click(); a.remove();
  }

  function drawServer() {
    const d = rd.data;
    const info = statusInfo(d);
    const section = panel('Server', d.enabled ? 'FreeRADIUS on this VM' : 'Not turned on');
    const box = el('div', 'rd-box');
    const chip = el('span', `badge ${info.tone}`, info.text);
    const lines = el('p', 'muted');
    lines.append(chip, document.createTextNode(` ${info.detail || ''}`));
    box.append(lines);
    if (!d.enabled) {
      box.append(el('p', 'muted', 'Turning it on creates a private certificate authority and a server certificate on this manager and starts answering the access points you list below. The container must exist on the VM (the installer builds it when it can reach Docker Hub); the status above says whether it is running.'));
      const label = el('label'); label.append('Server name (put in the certificate)');
      const input = el('input'); input.id = 'rd-server-name'; input.maxLength = 253; input.value = d.server.host || ''; input.placeholder = 'radius.example.local';
      label.append(input, el('small', 'hint', 'Devices that check the server compare this name. Use a DNS name, or the VM address if you have no name.'));
      box.append(label);
      box.append(button('Turn on the RADIUS server', 'primary', () => {
        const name = input.value.trim();
        if (!name) { showToast('Type the server name first.', true); return; }
        post('/api/v1/radius/enable', { server_name: name }, 'RADIUS server turned on.');
      }));
    } else {
      const facts = [
        ['Name in the certificate', d.server_name],
        ['Address for the access points', d.server.host ? `${d.server.host}  UDP ${d.server.auth_port} (authentication), ${d.server.acct_port} (accounting)` : 'not set: the installer sets RADIUS_PUBLIC_HOST'],
        ['Server certificate', d.certificate ? `${certNote(d.certificate, Date.now()).text} Expires ${formatDate(d.certificate.not_after)}.` : '—'],
        ['CA certificate', d.ca ? `SHA-256 ${d.ca.sha256}` : '—'],
        ['Generation', `${d.status.generation} (the server reported ${d.status.applied_generation == null ? 'nothing yet' : d.status.applied_generation})`],
      ];
      const list = el('dl', 'rd-facts');
      facts.forEach(([k, v]) => { list.append(el('dt', null, k), el('dd', null, v == null ? '—' : String(v))); });
      box.append(list);
      const actions = el('div', 'row-actions');
      actions.append(button('Download CA certificate', 'secondary', downloadCa));
      actions.append(button('Rotate server certificate', 'secondary', () => { if (window.confirm('Issue a new server certificate? Devices that trust the CA keep working.')) post('/api/v1/radius/rotate-certificate', undefined, 'Certificate rotated.'); }));
      actions.append(button('Turn off', 'danger-button', () => { if (window.confirm('Turn the RADIUS server off? It stops answering every device; users, MAC addresses and secrets are kept.')) post('/api/v1/radius/disable', undefined, 'RADIUS server turned off.'); }));
      box.append(actions);
      const how = el('ul', 'cl-findings');
      deviceInstructions(d).forEach((line) => how.append(el('li', 'cl-f-info', line)));
      box.append(how);
    }
    section.append(box);
    return section;
  }

  function drawUsers() {
    const d = rd.data;
    const add = button('Add user…', 'primary', () => openUserForm(null));
    const section = panel('Users', `${d.users.length} user${d.users.length === 1 ? '' : 's'} (PEAP / MSCHAPv2)`, add);
    if (!d.users.length) { section.append(el('p', 'muted nc-empty', 'No users yet. Passwords are stored only as an encrypted NT hash: nobody, including administrators, can read one back.')); return section; }
    section.append(table(['User', 'State', 'VLAN', 'Expires', 'Notes', ''], d.users.map((u) => {
      const st = userState(u, Date.now());
      const actions = el('div', 'row-actions');
      actions.append(button('Edit…', 'secondary', () => openUserForm(u)), button(u.enabled ? 'Disable' : 'Enable', 'secondary', () => call(`/api/v1/radius/users/${u.id}`, 'PATCH', { enabled: !u.enabled }, u.enabled ? 'User disabled.' : 'User enabled.')),
        button('Delete', 'danger-button', () => { if (window.confirm(`Delete the user ${u.username}?`)) call(`/api/v1/radius/users/${u.id}`, 'DELETE', undefined, 'User deleted.'); }));
      return [u.username, el('span', `badge ${st.tone}`, st.text), u.vlan == null ? '—' : u.vlan, u.expires_at ? formatDate(u.expires_at) : 'never', u.notes || '', actions];
    })));
    return section;
  }

  function drawMacs() {
    const d = rd.data;
    const section = panel('MAC allow-list', `${d.macs.length} address${d.macs.length === 1 ? '' : 'es'}`, button('Add MAC address…', 'primary', () => openMacForm()));
    if (!d.macs.length) { section.append(el('p', 'muted nc-empty', 'No addresses yet. A MAC address is not a secret and can be copied: use this only for devices that cannot do 802.1X.')); return section; }
    section.append(table(['MAC', 'Description', 'VLAN', 'State', ''], d.macs.map((m) => {
      const actions = el('div', 'row-actions');
      actions.append(button(m.enabled ? 'Disable' : 'Enable', 'secondary', () => call(`/api/v1/radius/macs/${m.id}`, 'PATCH', { enabled: !m.enabled }, m.enabled ? 'Address disabled.' : 'Address enabled.')),
        button('Delete', 'danger-button', () => { if (window.confirm(`Remove ${formatMac(m.mac)} from the list?`)) call(`/api/v1/radius/macs/${m.id}`, 'DELETE', undefined, 'Address removed.'); }));
      return [formatMac(m.mac), m.description || '', m.vlan == null ? '—' : m.vlan, el('span', `badge ${m.enabled ? 'ok' : 'muted'}`, m.enabled ? 'Active' : 'Disabled'), actions];
    })));
    return section;
  }

  function drawClients() {
    const d = rd.data;
    const taken = new Set(d.clients.map((c) => c.access_point_id));
    const free = rd.aps.filter((a) => !taken.has(a.id));
    const head = el('div', 'row-actions');
    const select = el('select'); select.id = 'rd-ap'; select.setAttribute('aria-label', 'Access point to add');
    free.forEach((a) => select.append(new Option(`${a.name || a.address} (${a.address})`, a.id)));
    const add = button('Add access point', 'primary', () => { if (select.value) post('/api/v1/radius/clients', { access_point_id: select.value }, 'Access point added; it has its own shared secret.'); });
    add.disabled = !free.length;
    if (free.length) head.append(select);
    head.append(add);
    const section = panel('Access points', `${d.clients.length} client${d.clients.length === 1 ? '' : 's'} of this server`, head);
    section.append(el('p', 'muted nc-empty', 'Each access point that may ask this server has its own random shared secret, generated here. The secret is stored encrypted and is shown only to you, after you type your own password again.'));
    if (d.clients.length) {
      section.append(table(['Access point', 'Address', ''], d.clients.map((c) => {
        const actions = el('div', 'row-actions');
        actions.append(button('Show secret…', 'secondary', () => openSecret(c)), button('Write to the access point…', 'secondary', () => writeToAp(c)),
          button('Remove', 'danger-button', () => { if (window.confirm(`Remove ${c.access_point_name || c.address} as a client? Its shared secret is deleted; the AP keeps what was written to it.`)) call(`/api/v1/radius/clients/${c.id}`, 'DELETE', undefined, 'Client removed.'); }));
        return [c.access_point_name || '(access point removed)', c.address, actions];
      })));
    }
    return section;
  }

  function draw() {
    const body = $('#rd-body');
    const notice = temporaryNotice(rd.data, Date.now());
    const banner = [];
    if (notice) {
      const box = el('p', `callout nc-notice rd-temp tone-${notice.tone}`);
      box.append(el('strong', null, notice.title), el('span', null, notice.text));
      banner.push(box);
    }
    body.replaceChildren(...banner, drawServer(), drawUsers(), drawMacs(), drawClients());
  }

  /* ---- the one form dialog (add or edit a user, add a MAC address) */
  function openForm({ eyebrow, title, fields, submitText, onSubmit }) {
    rd.form = { fields, onSubmit };
    $('#rdform-eyebrow').textContent = eyebrow; $('#rdform-title').textContent = title;
    $('#rdform-submit').textContent = submitText;
    $('#rdform-error').textContent = '';
    const host = $('#rdform-fields'); host.replaceChildren();
    fields.forEach((f) => {
      const label = el('label'); label.append(f.label);
      const input = el('input'); input.type = f.type || 'text'; input.id = `rdf-${f.key}`; input.value = f.value == null ? '' : f.value;
      if (f.maxLength) input.maxLength = f.maxLength;
      if (f.placeholder) input.placeholder = f.placeholder;
      if (f.autocomplete) input.autocomplete = f.autocomplete;
      if (f.required) input.required = true;
      label.append(input);
      if (f.hint) label.append(el('small', 'hint', f.hint));
      host.append(label);
    });
    $('#rdform-dialog').showModal();
    const first = host.querySelector('input'); if (first) first.focus();
  }

  const fieldValue = (key) => $(`#rdf-${key}`).value;

  async function submitForm(event) {
    event.preventDefault();
    if (!rd.form) return;
    $('#rdform-error').textContent = '';
    try {
      const done = await rd.form.onSubmit();
      if (done === false) return;
      for (const f of rd.form.fields) if (f.type === 'password') $(`#rdf-${f.key}`).value = '';
      $('#rdform-dialog').close();
      await load();
    } catch (error) { $('#rdform-error').textContent = error.message; }
  }

  function openUserForm(user) {
    const editing = Boolean(user);
    openForm({
      eyebrow: 'RADIUS user', title: editing ? `Edit ${user.username}` : 'Add a user', submitText: editing ? 'Save' : 'Add user',
      fields: [
        ...(editing ? [] : [{ key: 'username', label: 'User name', maxLength: 64, required: true, autocomplete: 'off', hint: 'Letters, digits and . _ @ - ' }]),
        { key: 'password', label: editing ? 'New password (leave empty to keep the current one)' : 'Password', type: 'password', maxLength: 128, required: !editing, autocomplete: 'new-password', hint: '8 to 128 characters. Stored only as an encrypted NT hash; it cannot be shown again.' },
        { key: 'vlan', label: 'VLAN (optional)', type: 'number', value: editing && user.vlan != null ? user.vlan : '', placeholder: 'none', hint: 'Put this user on this VLAN (1 to 4094).' },
        { key: 'expires', label: 'Expires (optional)', type: 'datetime-local', value: editing ? toLocalInput(user.expires_at) : '', hint: 'After this the user is refused. Empty means never.' },
        { key: 'notes', label: 'Notes (optional)', maxLength: 200, value: editing ? user.notes || '' : '' },
      ],
      async onSubmit() {
        const name = editing ? user.username : fieldValue('username').trim();
        const checks = [];
        if (!editing) checks.push(usernameProblem(name));
        if (!editing || fieldValue('password')) checks.push(passwordProblem(fieldValue('password')));
        checks.push(vlanProblem(fieldValue('vlan')));
        const problem = checks.find(Boolean);
        if (problem) throw new Error(problem);
        const vlan = fieldValue('vlan') === '' ? null : Number(fieldValue('vlan'));
        const expires = toIso(fieldValue('expires'));
        const notes = fieldValue('notes').trim();
        if (!editing) {
          await api('/api/v1/radius/users', { method: 'POST', body: JSON.stringify({ username: name, password: fieldValue('password'), vlan, expires_at: expires, notes: notes || null }) });
          showToast('User added.');
          return true;
        }
        const patch = { vlan, clear_vlan: vlan === null, expires_at: expires, clear_expires: expires === null, notes };
        if (fieldValue('password')) patch.password = fieldValue('password');
        await api(`/api/v1/radius/users/${user.id}`, { method: 'PATCH', body: JSON.stringify(patch) });
        showToast('User saved.');
        return true;
      },
    });
  }

  function openMacForm() {
    openForm({
      eyebrow: 'MAC allow-list', title: 'Add a MAC address', submitText: 'Add',
      fields: [
        { key: 'mac', label: 'MAC address', maxLength: 17, required: true, placeholder: 'aa:bb:cc:dd:ee:ff', hint: 'Any usual spelling.' },
        { key: 'description', label: 'Description (optional)', maxLength: 100 },
        { key: 'vlan', label: 'VLAN (optional)', type: 'number', placeholder: 'none' },
      ],
      async onSubmit() {
        if (!normaliseMac(fieldValue('mac'))) throw new Error('That is not a MAC address: 12 hex digits, for example aa:bb:cc:dd:ee:ff.');
        const problem = vlanProblem(fieldValue('vlan'));
        if (problem) throw new Error(problem);
        await api('/api/v1/radius/macs', { method: 'POST', body: JSON.stringify({ mac: fieldValue('mac'), description: fieldValue('description').trim() || null, vlan: fieldValue('vlan') === '' ? null : Number(fieldValue('vlan')) }) });
        showToast('Address added.');
        return true;
      },
    });
  }

  /* ---- showing an access point's shared secret (own password, audited, hidden again after 30 s) */
  function clearSecret() {
    window.clearTimeout(rd.secretTimer);
    $('#rsecret-value').textContent = '';
    $('#rsecret-password').value = '';
    $('#rsecret-result').classList.add('hidden');
  }

  function openSecret(client) {
    clearSecret();
    $('#rsecret-id').value = client.id;
    $('#rsecret-error').textContent = '';
    $('#rsecret-lead').textContent = `${client.access_point_name || client.address} (${client.address}). Type your own password to show the shared secret for this access point. This is recorded in the audit log.`;
    $('#rsecret-dialog').showModal();
  }

  async function revealSecret(event) {
    event.preventDefault();
    $('#rsecret-error').textContent = '';
    try {
      const out = await api(`/api/v1/radius/clients/${$('#rsecret-id').value}/reveal`, { method: 'POST', body: JSON.stringify({ current_password: $('#rsecret-password').value }) });
      $('#rsecret-password').value = '';
      $('#rsecret-value').textContent = out.secret;
      $('#rsecret-result').classList.remove('hidden');
      window.clearTimeout(rd.secretTimer);
      rd.secretTimer = window.setTimeout(clearSecret, 30000);
    } catch (error) { $('#rsecret-error').textContent = error.message; }
  }

  async function copySecret() {
    const text = $('#rsecret-value').textContent;
    if (!text) return;
    try { await navigator.clipboard.writeText(text); showToast('Secret copied.'); } catch (_) { showToast('Select the secret and press Ctrl+C.'); }
  }

  /* ---- write this server into an access point through the previewed, verified, undoable settings path */
  async function writeToAp(client) {
    const where = client.access_point_name || client.address;
    if (!window.confirm(`Add this RADIUS server to ${where} as "${rd.data.auth_server_name}"? It is written in one guarded step, read back, and rolled back if it does not match; a backup is taken before and after.`)) return;
    try {
      const job = await api(`/api/v1/radius/clients/${client.id}/apply`, { method: 'POST' });
      showToast(`Writing to ${where}...`);
      const done = await waitForJob(job.id, { timeoutMs: 180000 });
      showToast(done.status === 'succeeded' ? `${where}: the server was added and verified.` : `${where}: not changed (${done.error_message || 'see the Jobs page'}).`, done.status !== 'succeeded');
    } catch (error) { showToast(error.message, true); }
  }

  /* A password typed into the add/edit form is emptied when the form is dismissed as well as when it is used. */
  function clearForm() {
    document.querySelectorAll('#rdform-fields input[type="password"]').forEach((i) => { i.value = ''; });
  }

  function wire() {
    $('#rdform-dialog').addEventListener('close', clearForm);
    $('#rdform-form').addEventListener('submit', submitForm);
    $('#rsecret-form').addEventListener('submit', revealSecret);
    $('#rsecret-copy').addEventListener('click', copySecret);
    $('#rsecret-dialog').addEventListener('close', clearSecret);
  }

  return { usernameProblem, passwordProblem, vlanProblem, normaliseMac, formatMac, userState, statusInfo, certNote, temporaryNotice, toIso, toLocalInput, deviceInstructions, clearSecret, clearForm, load, wire };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = Radius;
