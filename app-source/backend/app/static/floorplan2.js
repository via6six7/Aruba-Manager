/* Sites & Maps, heat map v2: channels, measurements and calibration, the weakest places, copy/paste, snapping, and the picture / report downloads.
 *
 * Loaded after floorplan.js and uses its globals (fp, fpPush, fpTouch, fpRender, fpHeatInputs, ...) only when called. The maths is in rfmodel.js and the report text in
 * heatreport.js (both pure and tested under node); this file is the wiring: it builds DOM nodes with textContent only, and never sends anything to the server except
 * through the editor's own Save (channels, heights and measurements are part of the layout).
 */

const FP2_LAYERS = { signal: 'Signal strength', coverage: 'Meets target (pass / fail)', overlap: 'APs in range (overlap)', snr: 'Signal-to-noise (SNR)', sinr: 'Interference (co-channel SINR)' };
const FP2_BANDS = { 24: '2.4 GHz', 5: '5 GHz', 6: '6 GHz' };
const fp2 = { suggestion: null, calibration: null, weakest: [], pendingMeasure: null, clip: null, pasteCount: 0 };
const fp2El = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

/* ---------------------------------------------------------------------------------------------- called from floorplan.js */

function fpV2Open() {
  fp.work.measurements = fp.work.measurements || [];
  fp2.suggestion = fp2.calibration = null;
  fp2.weakest = [];
  fpV2Refresh();
}

function fpV2Refresh() {
  if (!fp.work || !$('#fp-channels')) return;
  fpRenderChannels();
  fpRenderMeasurements();
  fpDrawLegend();
  fp2.weakest = $('#fp-weak-on').checked && fp.heat ? RFModel.weakestSpots(fp.heat, fp.work.zones, $('#fp-band').value, 5, 6) : [];
}

/* Overlays drawn on top of the plan: measurement points (with their error once calibrated) and the weakest places. */
function fpDrawOverlays(ctx, px) {
  const rows = fp2.calibration ? fp2.calibration.rows : [];
  (fp.work.measurements || []).forEach((m) => {
    const row = rows.find((r) => r.id === m.id);
    ctx.save();
    ctx.translate(m.x, m.y);
    ctx.rotate(Math.PI / 4);
    ctx.fillStyle = '#f0c45f';
    ctx.strokeStyle = '#13202f';
    ctx.lineWidth = 1.5 * px;
    ctx.fillRect(-5 * px, -5 * px, 10 * px, 10 * px);
    ctx.strokeRect(-5 * px, -5 * px, 10 * px, 10 * px);
    ctx.restore();
    ctx.fillStyle = '#ffe9a8';
    ctx.font = `${11 * px}px sans-serif`;
    const err = row && row.error != null ? ` (${row.error >= 0 ? '+' : ''}${row.error.toFixed(0)})` : '';
    ctx.fillText(`${Math.round(m.dbm)}${err}`, m.x + 9 * px, m.y + 4 * px);
  });
  fp2.weakest.forEach((w, i) => {
    ctx.beginPath();
    ctx.arc(w.x, w.y, 11 * px, 0, Math.PI * 2);
    ctx.lineWidth = 2.5 * px;
    ctx.strokeStyle = '#ff6b78';
    ctx.stroke();
    ctx.fillStyle = '#ff6b78';
    ctx.font = `bold ${12 * px}px sans-serif`;
    ctx.fillText(`${i + 1}`, w.x - 3.5 * px, w.y + 4.5 * px);
  });
}

/* ---------------------------------------------------------------------------------------------- snapping and copy / paste */

function fpGridSnap(p) {
  const pxPerM = fp.floor && fp.floor.scale_px_per_m;
  if (!$('#fp-snap') || !$('#fp-snap').checked || !pxPerM) return p;
  const step = Number($('#fp-grid').value) * pxPerM;
  return { x: Math.round(p.x / step) * step, y: Math.round(p.y / step) * step };
}

function fpCopy() {
  const item = fpFindSel();
  if (!item || !fp.sel) { showToast('Select an access point, wall or zone first.', true); return; }
  fp2.clip = { type: fp.sel.type, item: JSON.parse(JSON.stringify(item)) };
  fp2.pasteCount = 0;
  showToast('Copied. Paste puts a copy next to it.');
}

function fpPaste() {
  if (!fp2.clip || !fpEditable()) return;
  fp2.pasteCount += 1;
  const shift = 24 * fp2.pasteCount;
  const copy = JSON.parse(JSON.stringify(fp2.clip.item));
  const plan = fp.floor;
  const clampX = (v) => Math.min(plan.plan_width, Math.max(0, v + shift));
  const clampY = (v) => Math.min(plan.plan_height, Math.max(0, v + shift));
  fpPush();
  if (fp2.clip.type === 'ap') {
    Object.assign(copy, { id: fpId('a'), x: clampX(copy.x), y: clampY(copy.y), access_point_id: null, label: `${copy.label} copy`.slice(0, 64) });
    fp.work.aps.push(copy);
  } else if (fp2.clip.type === 'wall') {
    Object.assign(copy, { id: fpId('w'), x1: clampX(copy.x1), y1: clampY(copy.y1), x2: clampX(copy.x2), y2: clampY(copy.y2) });
    fp.work.walls.push(copy);
  } else {
    copy.id = fpId('z');
    copy.points = copy.points.map(([x, y]) => [clampX(x), clampY(y)]);
    copy.name = `${copy.name} copy`.slice(0, 64);
    fp.work.zones.push(copy);
  }
  fp.sel = { type: fp2.clip.type, id: copy.id };
  fpTouch();
}

/* ---------------------------------------------------------------------------------------------- channels */

function fpChannelBand() { return $('#fp-ch-band').value; }

function fpRenderChannels() {
  const box = $('#fp-channels');
  box.replaceChildren();
  const band = fpChannelBand();
  const aps = fp.work.aps.filter((a) => a[`on_${band}`]);
  if (!aps.length) { box.append(fp2El('p', 'muted', `No access point has ${FP2_BANDS[band]} turned on.`)); $('#fp-ch-suggest').disabled = true; return; }
  $('#fp-ch-suggest').disabled = !fpEditable() || aps.length < 2;
  const choices = [['', 'not planned'], ...fp.model.channels[band].map((c) => [String(c), `channel ${c}`])];
  aps.forEach((ap) => {
    const row = fp2El('label', 'fp-ch-row');
    row.append(fp2El('span', null, ap.label));
    const select = fpSelect(choices, ap[`channel_${band}`] == null ? '' : String(ap[`channel_${band}`]), (v) => { fpPush(); ap[`channel_${band}`] = v === '' ? null : Number(v); fp2.suggestion = null; fpTouch(); });
    select.disabled = !fpEditable();
    row.append(select);
    box.append(row);
  });
  const missing = aps.filter((a) => !a[`channel_${band}`]).length;
  $('#fp-ch-note').textContent = fp2.suggestion && fp2.suggestion.band === band
    ? fp2.suggestion.text
    : (missing ? `${missing} of ${aps.length} access points have no ${FP2_BANDS[band]} channel yet, so the interference layer cannot be drawn for this band.` : 'Every access point on this band has a channel: choose "Interference (co-channel SINR)" under Show.');
  $('#fp-ch-apply').classList.toggle('hidden', !(fp2.suggestion && fp2.suggestion.band === band && fp2.suggestion.changes.length));
}

function fpSuggestChannels() {
  const band = fpChannelBand();
  const input = { ...fpHeatInputs(), band, channels: fp.model.channels[band] };
  const plan = RFModel.suggestChannels(input);
  let text;
  if (plan.considered < 2) text = 'Needs at least two access points on this band.';
  else if (!plan.changes.length) text = 'The channels already in place are as good as this planner can make them.';
  else if (plan.before === 0 && plan.after === 0) text = `No access point hears another strongly enough for channels to matter here. ${plan.changes.length} change(s) would only tidy the plan.`;
  else {
    const gain = plan.improvementDb === Infinity ? 'removes all of the modelled co-channel interference' : `lowers the modelled co-channel interference by ${plan.improvementDb.toFixed(1)} dB`;
    text = `Suggested: ${plan.changes.length} change(s); this ${gain}. Press Apply to put them in the plan (Undo takes them back).`;
  }
  fp2.suggestion = { band, plan, changes: plan.changes, text };
  fpRenderChannels();
}

function fpApplyChannels() {
  const s = fp2.suggestion;
  if (!s || !s.changes.length || !fpEditable()) return;
  fpPush();
  fp.work.aps.forEach((ap) => { if (s.plan.assignment[ap.id] != null) ap[`channel_${s.band}`] = s.plan.assignment[ap.id]; });
  fp2.suggestion = null;
  fpTouch();
  showToast('Channels applied to the plan. Save the layout to keep them.');
}

/* ---------------------------------------------------------------------------------------------- measurements and calibration */

function fpMeasureAt(p) {
  fp2.pendingMeasure = p;
  $('#meas-error').textContent = '';
  $('#meas-dbm').value = '';
  $('#meas-note').value = '';
  const preferred = $('#fp-band').value;
  $('#meas-band').value = preferred === 'any' ? '5' : preferred;
  $('#meas-dialog').showModal();
  $('#meas-dbm').focus();
}

function fpSubmitMeasurement(event) {
  event.preventDefault();
  const dbm = Number($('#meas-dbm').value);
  if (!Number.isFinite(dbm) || dbm > -10 || dbm < -100) { $('#meas-error').textContent = 'A received signal is a negative number of dBm, between -100 and -10 (for example -62).'; return; }
  if (fp.work.measurements.length >= fp.model.limits.measurements) { $('#meas-error').textContent = `At most ${fp.model.limits.measurements} measurements per floor.`; return; }
  const p = fp2.pendingMeasure;
  fpPush();
  fp.work.measurements.push({ id: fpId('m'), x: p.x, y: p.y, band: $('#meas-band').value, dbm, note: $('#meas-note').value.trim().slice(0, 80) || null });
  fp2.calibration = null;
  $('#meas-dialog').close();
  fpTouch({ heat: false });
}

function fpRenderMeasurements() {
  const box = $('#fp-meas');
  box.replaceChildren();
  const list = fp.work.measurements || [];
  if (!list.length) { box.append(fp2El('p', 'muted', 'None yet. Choose the Measure tool, click where you took a reading, and type what your phone or laptop showed.')); }
  const rows = fp2.calibration ? fp2.calibration.rows : [];
  list.forEach((m) => {
    const row = fp2El('div', 'fp-meas-row');
    const r = rows.find((x) => x.id === m.id);
    const detail = r ? (r.predicted == null ? 'no AP on this band' : `model ${Math.round(r.predicted)}, error ${r.error >= 0 ? '+' : ''}${r.error.toFixed(1)} dB`) : '';
    row.append(fp2El('span', null, `${FP2_BANDS[m.band]} ${Math.round(m.dbm)} dBm${m.note ? ` · ${m.note}` : ''}${detail ? ` · ${detail}` : ''}`));
    if (fpEditable()) {
      const del = fp2El('button', 'secondary small', 'Remove');
      del.type = 'button';
      del.addEventListener('click', () => { fpPush(); fp.work.measurements = fp.work.measurements.filter((x) => x.id !== m.id); fp2.calibration = null; fpTouch({ heat: false }); });
      row.append(del);
    }
    box.append(row);
  });
  $('#fp-calibrate').disabled = list.length < 3;
}

/* The inputs for calibration: the model as drawn, with every band that has a measurement allowed to use all APs on it. */
function fpCalibrate() {
  const input = fpHeatInputs();
  const result = RFModel.calibrate(input, fp.work.measurements, { withOffset: $('#fp-cal-offset').checked });
  fp2.calibration = result;
  const note = $('#fp-cal-note');
  if (!result.fit.ok) { note.textContent = result.fit.reason; $('#fp-cal-apply').classList.add('hidden'); }
  else {
    const f = result.fit;
    note.textContent = `${f.count} measurements: the model is off by ${result.rmseBefore.toFixed(1)} dB (RMS) at exponent ${input.exponent}. A path-loss exponent of ${f.exponent.toFixed(2)}${f.withOffset ? ` with an offset of ${f.offset.toFixed(1)} dB` : ''} brings it to ${f.rmseAfter.toFixed(1)} dB.${f.clamped ? ' (Held within 1.5 to 6.)' : ''} This is a fit to your readings, not a survey.`;
    $('#fp-cal-apply').classList.toggle('hidden', !fpEditable());
  }
  fpRenderMeasurements();
  fpRender();
}

function fpApplyCalibration() {
  const fit = fp2.calibration && fp2.calibration.fit;
  if (!fit || !fit.ok || !fpEditable()) return;
  fpPush();
  fp.work.params.exponent = Math.round(fit.exponent * 100) / 100;
  $('#fp-exponent').value = fp.work.params.exponent;
  fp2.calibration = null;
  $('#fp-cal-apply').classList.add('hidden');
  $('#fp-cal-note').textContent = `The path-loss exponent is now ${fp.work.params.exponent}. The heat map was recalculated; Save the layout to keep it.`;
  fpTouch();
}

/* ---------------------------------------------------------------------------------------------- downloads */

function fpDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function fpSlug(text) { return String(text || 'floor').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'floor'; }

/* The whole floor, as it is drawn now, at up to 2400 px wide (a picture for a document, not the zoomed view of the screen). */
function fpExportCanvas(maxWidth) {
  const f = fp.floor;
  const scale = Math.min(1, maxWidth / f.plan_width);
  const canvas = document.createElement('canvas');
  canvas.width = Math.max(1, Math.round(f.plan_width * scale));
  canvas.height = Math.max(1, Math.round(f.plan_height * scale));
  fpRender(canvas);
  const ctx = canvas.getContext('2d');
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.fillStyle = 'rgba(6,17,30,.85)';
  ctx.fillRect(8, canvas.height - 34, 270, 26);
  ctx.fillStyle = '#e8f2fc';
  ctx.font = '12px sans-serif';
  ctx.fillText(`${FP2_LAYERS[$('#fp-layer').value]} · ${$('#fp-band').value === 'any' ? 'best of all bands' : FP2_BANDS[$('#fp-band').value]} · planning estimate`, 14, canvas.height - 16);
  return canvas;
}

function fpExportPng() {
  if (!fp.floor || !fp.floor.has_plan || !fp.img) { showToast('Open a floor with a plan first.', true); return; }
  fpExportCanvas(2400).toBlob((blob) => { if (blob) fpDownload(blob, `${fpSlug(fp.floor.name)}-${$('#fp-layer').value}.png`); else showToast('The picture could not be created.', true); }, 'image/png');
}

function fpReportData() {
  const f = fp.floor;
  const input = fpHeatInputs();
  const band = $('#fp-band').value;
  const target = Number($('#fp-target').value) || fp.model.defaults.target_dbm;
  const cal = RFModel.calibrate(input, fp.work.measurements || [], { withOffset: false });
  const weakest = fp.heat ? RFModel.weakestSpots(fp.heat, fp.work.zones, band, 5, 6).map((w) => ({ xm: w.x / f.scale_px_per_m, ym: w.y / f.scale_px_per_m, dbm: w.dbm })) : [];
  const canvas = fpExportCanvas(1600);
  return {
    title: `${f.name} - Wi-Fi coverage plan`, where: `${f.site_name} / ${f.building_name} / ${f.name}`, generated: new Date().toLocaleString(), notice: fp.model.notice,
    layerLabel: FP2_LAYERS[$('#fp-layer').value], band, target, pxPerM: f.scale_px_per_m, exponent: fp.work.params.exponent, noise: fp.model.noise_dbm, clientHeightM: fp.model.client_height_m,
    overall: fp.stats ? fp.stats.overall : null, overallLabel: fp.work.zones.some((z) => z.kind === 'coverage') ? 'Inside coverage zones' : 'Whole plan',
    zones: fp.stats ? fp.stats.zones : [], weakest, imageDataUrl: canvas.toDataURL('image/png'),
    aps: fp.work.aps.map((a) => ({ ...a, linked: Boolean(a.access_point_id), model: fpApModel(a) || (state.aps.find((x) => x.id === a.access_point_id) || {}).model || null })),
    materials: fp.model.materials.map((m) => ({ label: m.label, loss: { 24: m.loss_db['24'], 5: m.loss_db['5'], 6: m.loss_db['6'] } })),
    measurements: cal.rows.map((r) => ({ note: (fp.work.measurements.find((m) => m.id === r.id) || {}).note, band: r.band, dbm: r.dbm, predicted: r.predicted, error: r.error })),
    calibration: cal.fit && cal.fit.ok ? { applied: false, rmseBefore: cal.rmseBefore, fit: cal.fit } : null,
  };
}

function fpExportReport() {
  if (!fp.floor || !fp.floor.has_plan || !fp.img) { showToast('Open a floor with a plan first.', true); return; }
  if (!fp.floor.scale_px_per_m) { showToast('Set the scale first: the report states distances.', true); return; }
  const html = HeatReport.build(fpReportData());
  fpDownload(new Blob([html], { type: 'text/html;charset=utf-8' }), `${fpSlug(fp.floor.name)}-coverage-report.html`);
  showToast('Report downloaded. Open it in a browser; Print gives a PDF.');
}

/* ---------------------------------------------------------------------------------------------- inspector extras for an access point */

/* The model of an AP: the picture on the plan and the bands it has. A band the model does not have is switched off; nothing is switched on. */
function fpApplyModel(ap, entry) {
  ap.model = entry ? entry.model : null;
  if (entry) fp.model.bands.forEach((b) => { if (!entry.bands.includes(b.key)) ap[`on_${b.key}`] = false; });
}

function fpInspectorModel(box, ap, edit) {
  const choices = [['', 'Model not stated (generic icon)']];
  ApIcons.FAMILIES.filter((f) => f.key !== 'generic').forEach((family) => {
    fp.model.ap_models.filter((m) => m.icon === family.key).forEach((m) => choices.push([m.model, `${m.model} - ${family.label}`]));
  });
  const shown = fpApModel(ap) || '';
  const row = fp2El('div', 'fp-ap-model-row');
  row.append(ApIcons.swatch(fpApFamily(ap), 34, { on: ap.on_24 || ap.on_5 || ap.on_6, linked: Boolean(ap.access_point_id) }));
  const select = fpSelect(choices, ap.model ? shown : '', (v) => edit(() => { fpApplyModel(ap, fpModelEntry(v)); }, { heat: false }));
  select.disabled = !fpEditable();
  row.append(select);
  box.append(fpField('Model', row));
  const entry = fpModelEntry(shown);
  const note = fp2El('p', 'muted', entry
    ? `${entry.model}: ${entry.wifi_generation}, ${entry.bands.map((b) => FP2_BANDS[b]).join(' / ')}. The picture shows the kind of unit (${ApIcons.familyLabel(entry.icon).toLowerCase()}); it is not a photograph of this model.${!ap.model && ap.access_point_id ? ' Taken from the linked inventory AP.' : ''}`
    : 'Choose the model to give the AP its picture and bands. An AP linked to an inventory AP of a cataloged model takes that model.');
  box.append(note);
}

function fpInspectorExtras(box, ap, edit) {
  box.append(fpField('Mounting height (m)', fpInput('number', ap.height_m == null ? '' : ap.height_m, (i) => edit(() => { ap.height_m = i.value === '' ? null : Math.min(30, Math.max(0.5, Number(i.value) || 3)); }), { min: 0.5, max: 30, step: 0.1, placeholder: 'not stated' })));
  fp.model.bands.forEach((b) => {
    if (!ap[`on_${b.key}`]) return;
    const choices = [['', 'not planned'], ...fp.model.channels[b.key].map((c) => [String(c), `channel ${c}`])];
    box.append(fpField(`${b.label} channel`, fpSelect(choices, ap[`channel_${b.key}`] == null ? '' : String(ap[`channel_${b.key}`]), (v) => edit(() => { ap[`channel_${b.key}`] = v === '' ? null : Number(v); }))));
  });
  const note = fp2El('p', 'muted', 'A mounting height adds the vertical part of the distance (the client is assumed 1 m up). Channels feed the interference layer.');
  box.append(note);
}

function wireFloorplan2() {
  $('#fp-ch-band').addEventListener('change', () => { fp2.suggestion = null; fpRenderChannels(); });
  $('#fp-ch-suggest').addEventListener('click', fpSuggestChannels);
  $('#fp-ch-apply').addEventListener('click', fpApplyChannels);
  $('#fp-calibrate').addEventListener('click', fpCalibrate);
  $('#fp-cal-apply').addEventListener('click', fpApplyCalibration);
  $('#fp-weak-on').addEventListener('change', () => { fpV2Refresh(); fpRender(); });
  $('#fp-export-png').addEventListener('click', fpExportPng);
  $('#fp-export-report').addEventListener('click', fpExportReport);
  $('#fp-copy').addEventListener('click', fpCopy);
  $('#fp-paste').addEventListener('click', fpPaste);
  $('#meas-form').addEventListener('submit', fpSubmitMeasurement);
  $('#fp-layer').addEventListener('change', () => { fpDrawLegend(); });
  ['#fp-band'].forEach((s) => $(s).addEventListener('change', fpV2Refresh));
  window.addEventListener('keydown', (event) => {
    if ($('#page-sites').classList.contains('active') === false || $('dialog[open]')) return;
    const tag = (document.activeElement && document.activeElement.tagName) || '';
    if (['INPUT', 'SELECT', 'TEXTAREA'].includes(tag)) return;
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'c') { fpCopy(); event.preventDefault(); }
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'v') { fpPaste(); event.preventDefault(); }
  });
}
