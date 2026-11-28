/* Clusters page: access points grouped by the conductor address each reports (read-only).
 *
 * The grouping happens on the server (app/services/clusters.py) from the newest `show summary` reading of each AP. This file only draws it:
 * DOM nodes and textContent, no HTML strings. Uses app.js helpers ($, api, state, showToast, canWrite, statusBadge, formatDate, relativeTime,
 * waitForJob, loadPage) only when called.
 */
const Clusters = (() => {
  'use strict';
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

  const ROLE = { conductor: 'Conductor', member: 'Member', unknown: 'Role not reported' };

  /* "3 access points, conductor 10.0.0.1" / "1 access point (standalone)". Pure. */
  function headline(cluster) {
    const n = cluster.size;
    const what = `${n} access point${n === 1 ? '' : 's'}`;
    if (!cluster.conductor_ip) return `${what} (standalone: no conductor address reported)`;
    return `${what}, conductor ${cluster.conductor_ip}${cluster.vc_ip ? `, cluster IP ${cluster.vc_ip}` : ''}`;
  }

  function worst(findings) {
    if (findings.some((f) => f.severity === 'warning')) return 'warning';
    return findings.length ? 'info' : 'ok';
  }

  function card(cluster) {
    const tone = worst(cluster.findings);
    const box = el('section', `panel cl-card cl-${tone}`);
    const head = el('div', 'panel-heading');
    const left = el('div');
    left.append(el('p', 'eyebrow', tone === 'ok' ? 'No findings' : tone === 'warning' ? 'Needs a look' : 'Notes'), el('h2', null, headline(cluster)));
    head.append(left);
    box.append(head);
    const table = el('table', 'cl-table');
    const thead = el('thead'); const hr = el('tr');
    ['Access point', 'Address', 'Role', 'Status', 'Model / firmware', 'Read'].forEach((h) => hr.append(el('th', null, h)));
    thead.append(hr); table.append(thead);
    const body = el('tbody');
    cluster.members.forEach((m) => {
      const row = el('tr');
      const name = el('td'); const strong = el('strong', null, m.name || m.address); name.append(strong);
      row.append(name, el('td', null, m.address), el('td', null, ROLE[m.role] || m.role));
      const st = el('td'); st.append(statusBadge(m.status)); row.append(st);
      row.append(el('td', null, `${m.model || '—'} / ${m.firmware_version || '—'}`), el('td', null, `${relativeTime(m.observed_at)}${m.stale ? ' (old)' : ''}`));
      body.append(row);
    });
    table.append(body);
    box.append(table);
    if (cluster.findings.length) {
      const list = el('ul', 'cl-findings');
      cluster.findings.forEach((f) => list.append(el('li', `cl-f-${f.severity}`, f.text)));
      box.append(list);
    }
    const target = cluster.members.find((m) => m.role === 'conductor') || cluster.members[0];
    const actions = el('div', 'cl-actions');
    const open = el('button', 'secondary', `Edit settings (${target.name || target.address})`);
    open.type = 'button';
    open.addEventListener('click', () => { nc.apId = target.ap_id; nc.loadedFor = null; nc.renderedKey = ''; loadPage('netsvc'); });
    actions.append(open, el('span', 'muted', 'In an Instant cluster the configuration is shared, so settings changed on the conductor apply to the cluster.'));
    box.append(actions);
    return box;
  }

  function draw(data) {
    const body = $('#cl-body');
    body.replaceChildren();
    $('#cl-notice').textContent = data.notice;
    if (!data.clusters.length && !data.unobserved.length) { body.append(el('p', 'muted nc-empty', 'No access points yet. Add one on the Access Points page.')); return; }
    data.clusters.forEach((c) => body.append(card(c)));
    if (!data.clusters.length) body.append(el('p', 'muted nc-empty', 'No access point has been read yet. Use "Read all access points" to take a `show summary` reading from each.'));
    if (data.unobserved.length) {
      const box = el('section', 'panel');
      const head = el('div', 'panel-heading'); const left = el('div');
      left.append(el('p', 'eyebrow', 'Not read yet'), el('h2', null, `${data.unobserved.length} access point${data.unobserved.length === 1 ? '' : 's'} without a reading`));
      head.append(left); box.append(head);
      const list = el('ul', 'cl-findings');
      data.unobserved.forEach((u) => list.append(el('li', 'cl-f-info', `${u.name || u.address} (${u.address}), status ${u.status}`)));
      box.append(list);
      body.append(box);
    }
  }

  async function load() {
    if (!canWrite()) { $('#cl-body').replaceChildren(el('p', 'muted nc-empty', 'Cluster details come from the access points themselves, so this page is limited to administrators.')); return; }
    draw(await api('/api/v1/clusters'));
  }

  /* Queue a live reading on every AP that has a trusted identity, wait for them, redraw. */
  async function readAll(button) {
    button.disabled = true;
    try {
      const targets = state.aps.filter((ap) => (ap.tls_trusted_at || ap.ssh_trusted_at) && ap.status !== 'awaiting_trust');
      if (!targets.length) throw new Error('No access point has a trusted identity yet.');
      const jobs = await Promise.allSettled(targets.map((ap) => api(`/api/v1/aps/${ap.id}/observe`, { method: 'POST' })));
      const queued = jobs.filter((j) => j.status === 'fulfilled').map((j) => j.value);
      showToast(`Reading ${queued.length} access point(s)...`);
      await Promise.allSettled(queued.map((j) => waitForJob(j.id, { timeoutMs: 150000 })));
      await load();
      showToast('Readings updated.');
    } catch (error) {
      showToast(error.message, true);
    } finally {
      button.disabled = false;
    }
  }

  function wire() {
    $('#cl-read-all').addEventListener('click', (event) => readAll(event.currentTarget));
    $('#cl-refresh').addEventListener('click', () => loadPage('clusters'));
  }

  return { headline, worst, load, wire };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = Clusters;
