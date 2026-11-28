/* Firmware page: the image library, what each access point is running, and upgrades.
 *
 * Images are uploaded as the raw request body with XMLHttpRequest (fetch cannot report upload progress), and are never read into the page: the browser
 * streams the File. Everything the server decides (class and version checks, the one-time download token, the AP session) happens on the server; this file
 * draws the library and the per-AP checks, asks for the confirmation the server requires, and follows the job. The first half is pure (tested under node).
 * Built with DOM nodes and textContent only. Uses app.js helpers ($, api, state, showToast, canWrite, statusBadge, relativeTime, formatDate) when called.
 */
const Firmware = (() => {
  'use strict';

  const NAME = /^(?:Aruba|HPE)?[_-]?(?:Instant|AOS10|AOS-10)?_?([A-Za-z][A-Za-z0-9]{2,24})_(\d+(?:\.\d+){2,3})_(\d{3,7})(?:\.[A-Za-z0-9]{1,6})?$/;

  /* The same reading of a file name as the server's (the server decides; this only pre-fills the form). */
  function guessFromName(filename) {
    const m = NAME.exec(String(filename || ''));
    return m ? { apClass: m[1], version: m[2], build: m[3] } : { apClass: '', version: '', build: '' };
  }

  function formatSize(bytes) {
    const n = Number(bytes);
    if (!Number.isFinite(n) || n < 0) return '—';
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MiB`;
    return `${(n / 1024 ** 3).toFixed(2)} GiB`;
  }

  const shortHash = (sha) => (sha ? `${sha.slice(0, 12)}…${sha.slice(-6)}` : '—');

  /* Whether a file is acceptable to even try: refuse an empty file or one over the server's limit before sending a byte. */
  function uploadProblem(file, limits) {
    if (!file) return 'Choose an image file first.';
    if (!file.size) return 'That file is empty.';
    if (limits && file.size > limits.max_image_bytes) return `That file is ${formatSize(file.size)}; the limit for one image is ${formatSize(limits.max_image_bytes)}.`;
    if (limits && limits.library_bytes + file.size > limits.max_library_bytes) return `The library would pass its ${formatSize(limits.max_library_bytes)} limit: delete an image you no longer need.`;
    return null;
  }

  /* What an AP is running, as its own reading said it ("not read yet" rather than a guess). */
  function runningText(ap) {
    const img = ap.image;
    if (!img || !img.primary) return 'not read yet';
    const backup = img.backup && img.backup.version ? `; other partition ${img.backup.version}` : '';
    return `${img.primary.version || img.primary.raw}${backup}`;
  }

  const TONE = { block: 'bad', warn: 'warn', ok: 'ok' };
  function checkTone(check) { return TONE[check.severity] || 'muted'; }

  const STATUS = {
    upgraded: { text: 'Upgraded and verified', tone: 'ok' },
    blocked: { text: 'Not started: a check failed', tone: 'bad' },
    failed: { text: 'Failed', tone: 'bad' },
    timeout: { text: 'Did not report the new version in time', tone: 'bad' },
    skipped: { text: 'Not attempted', tone: 'muted' },
  };
  const statusInfo = (s) => STATUS[s] || { text: String(s), tone: 'muted' };

  function describeTarget(t) {
    const info = statusInfo(t.status);
    const lines = [];
    const before = t.before && t.before.primary ? t.before.primary.version : null;
    const after = t.after && t.after.primary ? t.after.primary.version : null;
    if (before) lines.push(`Before: ${before}`);
    if (after) lines.push(`Now: ${after}`);
    if (t.progress && t.progress.size) lines.push(`The AP fetched ${formatSize(t.progress.served_bytes)} of ${formatSize(t.progress.size)}`);
    if (t.polls) lines.push(`${t.polls} reading(s) of the AP while waiting`);
    (t.checks || []).filter((c) => c.severity !== 'ok' && c.code !== 'unvalidated').forEach((c) => lines.push(`${c.severity === 'block' ? 'Check failed' : 'Note'}: ${c.text}`));
    if (t.message) lines.push(t.message);
    return { name: t.ap_name || t.address || t.ap_id, address: t.address || '', canary: !!t.canary, text: info.text, tone: info.tone, lines };
  }

  function overall(job) {
    const targets = (job.result && job.result.targets) || [];
    if (job.status === 'queued') return 'Waiting for the worker...';
    if (job.status === 'running') {
      const cur = job.result && job.result.current;
      return cur && cur.progress ? `Working... the AP has fetched ${formatSize(cur.progress.served_bytes)} of ${formatSize(cur.progress.size)}.` : `Working... ${targets.length} access point(s) finished so far.`;
    }
    if (job.status === 'succeeded') return 'Done: every access point reports the new version.';
    return `Stopped: ${job.error_message || 'an access point did not end on the new version'}`;
  }

  /* ---------------------------------------------------------------------------------------------- DOM */
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const fw = { data: null, selected: new Set(), imageId: null, previewed: false, busy: false, lastJob: null };

  async function load() {
    if (!canWrite()) { $('#fw-body').replaceChildren(el('p', 'muted nc-empty', 'Firmware management is limited to administrators.')); $('#fw-upload-panel').classList.add('hidden'); return; }
    $('#fw-upload-panel').classList.remove('hidden');
    fw.data = await api('/api/v1/firmware');
    draw();
  }

  function table(headers, rows, cls) {
    const t = el('table', cls);
    const head = el('thead'); const hr = el('tr');
    headers.forEach((h) => hr.append(el('th', null, h)));
    head.append(hr); t.append(head);
    const body = el('tbody');
    rows.forEach((cells) => { const tr = el('tr'); cells.forEach((c) => { const td = el('td'); if (c instanceof Node) td.append(c); else td.textContent = c == null ? '' : String(c); tr.append(td); }); body.append(tr); });
    t.append(body);
    return t;
  }

  function button(text, cls, onClick) { const b = el('button', cls, text); b.type = 'button'; b.addEventListener('click', onClick); return b; }

  function draw() {
    const d = fw.data;
    const body = $('#fw-body');
    body.replaceChildren();
    const status = $('#fw-server');
    status.textContent = d.server.ready
      ? `Access points download an image from http://${d.server.host}:${d.server.port}/ during an upgrade, using a one-time address that expires.`
      : `Upgrades are unavailable: ${d.server.reason}`;
    status.className = d.server.ready ? 'muted' : 'form-error';
    $('#fw-limits').textContent = `Library: ${formatSize(d.limits.library_bytes)} of ${formatSize(d.limits.max_library_bytes)}; one image at most ${formatSize(d.limits.max_image_bytes)}.`;

    const lib = el('section', 'panel');
    const lh = el('div', 'panel-heading'); const ll = el('div'); ll.append(el('p', 'eyebrow', 'Library'), el('h2', null, `${d.images.length} image${d.images.length === 1 ? '' : 's'}`)); lh.append(ll); lib.append(lh);
    if (!d.images.length) lib.append(el('p', 'muted nc-empty', 'No images yet. Upload one above: you choose which image an access point gets, so keep as many as you need.'));
    else {
      lib.append(table(['File', 'Class', 'Version', 'Size', 'SHA-256', 'Notes', 'Added', ''], d.images.map((i) => {
        const actions = el('div', 'row-actions');
        actions.append(button('Notes…', 'secondary', () => editNotes(i)), button('Delete', 'danger-button', () => remove(i)));
        const sha = el('code', null, shortHash(i.sha256)); sha.title = i.sha256;
        return [i.filename, i.ap_class, i.version, formatSize(i.size_bytes), sha, i.notes || '', formatDate(i.created_at), actions];
      })));
    }
    body.append(lib);

    const aps = el('section', 'panel');
    const ah = el('div', 'panel-heading'); const al = el('div'); al.append(el('p', 'eyebrow', 'Access points'), el('h2', null, 'What each one is running')); ah.append(al);
    ah.append(el('p', 'muted', 'Read from the AP with Refresh. Choose the access points to upgrade, then press Upgrade.')); aps.append(ah);
    aps.append(table(['', 'Access point', 'Model', 'Running (its own reading)', 'Class', 'Read', 'Can be written'], d.access_points.map((ap) => {
      const box = el('input'); box.type = 'checkbox'; box.checked = fw.selected.has(ap.ap_id); box.disabled = !ap.eligibility.writable; box.setAttribute('aria-label', `Select ${ap.name || ap.address}`);
      box.addEventListener('change', () => { if (box.checked) fw.selected.add(ap.ap_id); else fw.selected.delete(ap.ap_id); updateUpgradeButton(); });
      const writable = el('span', ap.eligibility.writable ? 'ok-text' : 'muted', ap.eligibility.writable ? 'yes' : ap.eligibility.reason); writable.title = ap.eligibility.reason || '';
      return [box, `${ap.name || ap.address} (${ap.address})`, ap.model || '—', runningText(ap), ap.image ? (ap.image.classes || []).join(', ') || '—' : '—', ap.image ? relativeTime(ap.image.read_at) : '—', writable];
    })));
    body.append(aps);
    updateUpgradeButton();
  }

  function updateUpgradeButton() {
    const b = $('#fw-upgrade-button');
    const can = fw.data && fw.data.images.length > 0 && fw.selected.size > 0;
    b.disabled = !can;
    b.textContent = fw.selected.size ? `Upgrade ${fw.selected.size} selected…` : 'Upgrade selected…';
  }

  async function editNotes(image) {
    const text = window.prompt(`Notes for ${image.filename}`, image.notes || '');
    if (text === null) return;
    try { await api(`/api/v1/firmware/images/${image.id}`, { method: 'PATCH', body: JSON.stringify({ notes: text }) }); await load(); } catch (e) { showToast(e.message, true); }
  }

  async function remove(image) {
    if (!window.confirm(`Delete ${image.filename} (${image.version}) from the library? An AP that already runs it is not affected.`)) return;
    try { await api(`/api/v1/firmware/images/${image.id}`, { method: 'DELETE' }); showToast('Image deleted.'); await load(); } catch (e) { showToast(e.message, true); }
  }

  /* ---- upload */
  function prefill() {
    const file = $('#fw-file').files[0];
    const g = guessFromName(file ? file.name : '');
    $('#fw-class').value = g.apClass; $('#fw-version').value = g.version;
    $('#fw-upload-error').textContent = '';
    $('#fw-upload-hint').textContent = file ? (g.version ? `Read from the file name: class ${g.apClass}, version ${g.version}. Change them if that is wrong.` : 'The file name does not say its class or version: type them in.') : '';
  }

  function upload() {
    const file = $('#fw-file').files[0];
    const problem = uploadProblem(file, fw.data && fw.data.limits);
    if (problem) { $('#fw-upload-error').textContent = problem; return; }
    const params = new URLSearchParams({ filename: file.name });
    ['class:ap_class', 'version:version', 'notes:notes'].forEach((pair) => { const [id, key] = pair.split(':'); const v = $(`#fw-${id}`).value.trim(); if (v) params.set(key, v); });
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', `/api/v1/firmware/images?${params}`);
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('X-CSRF-Token', state.csrf);
    const bar = $('#fw-progress');
    bar.classList.remove('hidden'); bar.value = 0;
    $('#fw-upload-button').disabled = true;
    xhr.upload.addEventListener('progress', (e) => { if (e.lengthComputable) bar.value = Math.round((e.loaded / e.total) * 100); });
    xhr.addEventListener('loadend', async () => {
      $('#fw-upload-button').disabled = false; bar.classList.add('hidden');
      let detail = `Upload failed (${xhr.status || 'no answer'}).`;
      try { const body = JSON.parse(xhr.responseText); detail = typeof body.detail === 'string' ? body.detail : (body.detail && body.detail.message) || detail; } catch (_) { /* keep the generic text */ }
      if (xhr.status === 201) { showToast('Image uploaded.'); $('#fw-file').value = ''; prefill(); await load(); } else $('#fw-upload-error').textContent = detail;
    });
    xhr.send(file);
  }

  /* ---- upgrade dialog */
  function drawImageChoices() {
    const select = $('#fw-image');
    select.replaceChildren(...fw.data.images.map((i) => new Option(`${i.version} · ${i.ap_class} · ${i.filename}`, i.id)));
    if (fw.imageId) select.value = fw.imageId;
    fw.imageId = select.value;
  }

  function openDialog() {
    drawImageChoices();
    const names = fw.data.access_points.filter((a) => fw.selected.has(a.ap_id)).map((a) => a.name || a.address);
    $('#fw-dialog-aps').textContent = `${names.length} access point${names.length === 1 ? '' : 's'}, in this order (the first is the canary): ${names.join(', ')}`;
    resetPreview();
    $('#fw-undo-note').textContent = '';
    $('#fw-dialog').showModal();
  }

  function resetPreview() {
    fw.previewed = false;
    $('#fw-start').disabled = true;
    $('#fw-preview').replaceChildren();
    $('#fw-dialog-error').textContent = '';
  }

  const ordered = () => fw.data.access_points.filter((a) => fw.selected.has(a.ap_id)).map((a) => a.ap_id);

  async function preview() {
    $('#fw-dialog-error').textContent = '';
    try {
      const out = await api('/api/v1/firmware/upgrade/preview', { method: 'POST', body: JSON.stringify({ image_id: fw.imageId, ap_ids: ordered(), acknowledge: false }) });
      const host = $('#fw-preview');
      host.replaceChildren(el('h3', null, `${out.image.filename} (${out.image.version}, ${formatSize(out.image.size_bytes)})`));
      out.targets.forEach((row) => {
        const card = el('div', `se-target tone-${row.blocked ? 'bad' : 'ok'}`);
        card.append(el('strong', null, `${row.ap_name || row.address} (${row.address})`), el('span', `badge ${row.blocked ? 'bad' : 'ok'}`, row.blocked ? 'blocked' : 'can start'));
        card.append(el('p', 'muted', row.running ? `Running ${row.running.version}` : 'Running version not read yet'));
        const list = el('ul', 'cl-findings');
        row.checks.forEach((c) => list.append(el('li', `cl-f-${c.severity === 'block' ? 'warning' : 'info'}`, c.text)));
        card.append(list); host.append(card);
      });
      const anyBlocked = out.targets.some((r) => r.blocked);
      if (!anyBlocked) {
        const label = el('label', 'check'); const box = el('input'); box.type = 'checkbox'; box.id = 'fw-ack';
        box.addEventListener('change', () => { $('#fw-start').disabled = !box.checked; });
        label.append(box, el('span', null, 'I understand: each access point will download the image, install it and reboot, this has not yet been run on a real AP by this application, and nothing is rolled back automatically.'));
        host.append(label);
      }
      fw.previewed = true;
    } catch (error) { $('#fw-dialog-error').textContent = error.message; }
  }

  function showJob(job) {
    const host = $('#fw-preview');
    host.replaceChildren(el('h3', null, overall(job)));
    ((job.result && job.result.targets) || []).forEach((t) => {
      const d = describeTarget(t);
      const card = el('div', `se-target tone-${d.tone}`);
      card.append(el('strong', null, `${d.name}${d.address ? ` (${d.address})` : ''}${d.canary ? ' - canary' : ''}`), el('span', `badge ${d.tone}`, d.text));
      if (d.lines.length) card.append(el('pre', 'se-commands', d.lines.join('\n')));
      host.append(card);
    });
  }

  async function start() {
    $('#fw-dialog-error').textContent = '';
    const ack = $('#fw-ack');
    try {
      const job = await api('/api/v1/firmware/upgrade', { method: 'POST', body: JSON.stringify({ image_id: fw.imageId, ap_ids: ordered(), acknowledge: !!(ack && ack.checked) }) });
      showJob(job);
      fw.busy = true; $('#fw-start').disabled = true; $('#fw-preview-button').disabled = true;
      const deadline = Date.now() + 90 * 60 * 1000;
      let current = job;
      for (;;) {
        current = await api(`/api/v1/jobs/${job.id}`);
        if ($('#fw-dialog').open) showJob(current);
        if (current.status === 'succeeded' || current.status === 'failed') break;
        if (Date.now() > deadline) throw new Error('The upgrade is still running; follow it on the Jobs page.');
        await new Promise((resolve) => window.setTimeout(resolve, 3000));
      }
      showToast(current.status === 'succeeded' ? 'Firmware upgraded and verified.' : 'The upgrade did not complete; see the result.', current.status !== 'succeeded');
      $('#fw-undo-note').textContent = 'The AP keeps its previous image in its other partition. This page does not switch back automatically: if something is wrong, decide with the AP in front of you.';
      await load();
    } catch (error) { $('#fw-dialog-error').textContent = error.message; } finally { fw.busy = false; $('#fw-preview-button').disabled = false; }
  }

  /* Queue a live reading (summary, clients, image) on every AP with a trusted identity and redraw. */
  async function refreshAll(btn) {
    btn.disabled = true;
    try {
      const targets = fw.data.access_points.filter((a) => a.status !== 'awaiting_trust');
      const jobs = await Promise.allSettled(targets.map((a) => api(`/api/v1/aps/${a.ap_id}/observe`, { method: 'POST' })));
      const queued = jobs.filter((j) => j.status === 'fulfilled').map((j) => j.value);
      showToast(`Reading ${queued.length} access point(s)...`);
      await Promise.allSettled(queued.map((j) => waitForJob(j.id, { timeoutMs: 150000 })));
      await load();
    } catch (error) { showToast(error.message, true); } finally { btn.disabled = false; }
  }

  function wire() {
    $('#fw-file').addEventListener('change', prefill);
    $('#fw-upload-button').addEventListener('click', upload);
    $('#fw-upgrade-button').addEventListener('click', openDialog);
    $('#fw-refresh').addEventListener('click', (e) => refreshAll(e.currentTarget));
    $('#fw-image').addEventListener('change', (e) => { fw.imageId = e.target.value; resetPreview(); });
    $('#fw-preview-button').addEventListener('click', preview);
    $('#fw-start').addEventListener('click', start);
  }

  return { guessFromName, formatSize, shortHash, uploadProblem, runningText, checkTone, statusInfo, describeTarget, overall, load, wire };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = Firmware;
