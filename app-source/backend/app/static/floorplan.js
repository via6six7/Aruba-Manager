/* Sites & Maps: the site tree and the floor-plan / heat-map editor.
 *
 * Loaded before app.js and uses its helpers ($, api, state, showToast, canWrite, ...) only when called.
 * The editor draws everything on ONE canvas (plan image, heat map, walls, zones, APs) so it needs no inline
 * styles or blob URLs, which the page's Content-Security-Policy does not allow. The heat map is a planning
 * estimate computed here, in the browser, by rfmodel.js; the server stores only the drawing.
 */
const fp = {
  model: null, tree: [], floor: null, work: null, base: '', tool: 'select', sel: null,
  view: { zoom: 1, x: 0, y: 0 }, img: null, undo: [], drawing: null, cursor: null, drag: null,
  heat: null, heatSig: '', heatTimer: null, heatInfo: '', stats: null, nameMode: null, pendingScale: null, space: false,
  heatCanvas: null,
};

const FP_MATERIAL_STYLE = { drywall: ['#9fb4c8', 2], glass: ['#6fd0ff', 2], wood: ['#c8975a', 3], brick: ['#d9704f', 4], concrete: ['#c3c8cf', 5], metal: ['#f2f2f2', 5] };
const FP_HINTS = {
  select: 'Click an item to select it. Drag an access point, a wall end or a zone corner to move it. Delete removes the selection. Drag empty space (or hold Space) to pan; the wheel zooms.',
  scale: 'Click two points a known distance apart (for example both ends of a corridor), then enter the real distance.',
  wall: 'Click to start a wall, click again to continue, double-click or press Enter to finish, Esc to stop. Hold Shift for straight lines. Ends snap to nearby wall ends.',
  zone: 'Click the corners of an RF zone; double-click, press Enter or click the first corner to close it. Zones set the signal you expect in an area.',
  ap: 'Click the plan to place an access point. Link it to an inventory AP in the panel on the right, or leave it as a planned AP.',
  measure: 'Click where you measured a signal (with a phone or laptop), then type what it showed. Three or more readings at different distances let you calibrate the model.',
};

function fpId(prefix) { return prefix + Math.random().toString(36).slice(2, 10); }
function fpEditable() { return canWrite(); }
function fpDirty() { return Boolean(fp.work) && JSON.stringify(fp.work) !== fp.base; }
function fpMaterialLoss(material, band) {
  const m = fp.model.materials.find((item) => item.key === material);
  return m ? m.loss_db[band] : 0;
}
function fpFreq() { return Object.fromEntries(fp.model.bands.map((b) => [b.key, b.freq_mhz])); }

/* ------------------------------------------------------------------ site tree */

async function loadSites() {
  const [tree, model, aps] = await Promise.all([
    api('/api/v1/sites'),
    fp.model ? Promise.resolve(fp.model) : api('/api/v1/rf/model'),
    state.aps.length ? Promise.resolve(state.aps) : api('/api/v1/aps'),
  ]);
  fp.tree = tree;
  fp.model = model;
  state.aps = aps;
  renderSiteTree();
  $('#fp-notice').textContent = model.notice;
  const select = $('#fp-material');
  if (!select.options.length) {
    model.materials.forEach((m) => select.append(new Option(`${m.label} (${m.loss_db['5']} dB at 5 GHz)`, m.key)));
    select.value = 'drywall';
  }
  fpFillApModels();
  $('#add-site-button').disabled = !canWrite();
}

function treeButton(label, action, id, extra = {}) {
  const button = actionButton(label, action, id);
  Object.assign(button.dataset, extra);
  return button;
}

function renderSiteTree() {
  const root = $('#site-tree');
  root.replaceChildren();
  const admin = canWrite();
  if (!fp.tree.length) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = admin ? 'No sites yet. Add your first office or campus.' : 'No sites have been set up yet.';
    root.append(p);
    return;
  }
  fp.tree.forEach((site) => {
    const box = document.createElement('div');
    box.className = 'tree-site';
    const row = document.createElement('div');
    row.className = 'tree-row site';
    const name = document.createElement('span');
    name.textContent = site.name;
    if (site.address) { const s = document.createElement('small'); s.textContent = site.address; name.append(s); }
    row.append(name);
    if (admin) {
      const actions = document.createElement('div');
      actions.className = 'tree-actions';
      actions.append(treeButton('+ Building', 'site-add-building', site.id), treeButton('Edit', 'site-edit', site.id), treeButton('Delete', 'site-delete', site.id));
      row.append(actions);
    }
    box.append(row);
    site.buildings.forEach((building) => {
      const brow = document.createElement('div');
      brow.className = 'tree-row building';
      const bname = document.createElement('span');
      bname.textContent = building.name;
      brow.append(bname);
      if (admin) {
        const actions = document.createElement('div');
        actions.className = 'tree-actions';
        actions.append(treeButton('+ Floor', 'building-add-floor', building.id), treeButton('Edit', 'building-edit', building.id), treeButton('Delete', 'building-delete', building.id));
        brow.append(actions);
      }
      box.append(brow);
      building.floors.forEach((floor) => {
        const frow = document.createElement('div');
        frow.className = `tree-row floor${fp.floor && fp.floor.id === floor.id ? ' active' : ''}`;
        const open = document.createElement('button');
        open.type = 'button';
        open.className = 'tree-name';
        open.dataset.action = 'floor-open';
        open.dataset.id = floor.id;
        open.textContent = floor.name;
        const info = document.createElement('small');
        info.textContent = !floor.has_plan ? 'no plan yet' : `${floor.scale_set ? 'scaled' : 'scale not set'} · ${floor.aps} AP · ${floor.walls} walls · ${floor.zones} zones`;
        open.append(info);
        frow.append(open);
        if (admin) {
          const actions = document.createElement('div');
          actions.className = 'tree-actions';
          actions.append(treeButton('Edit', 'floor-edit', floor.id), treeButton('Delete', 'floor-delete', floor.id));
          frow.append(actions);
        }
        box.append(frow);
      });
    });
    root.append(box);
  });
}

function findInTree(kind, id) {
  for (const site of fp.tree) {
    if (kind === 'site' && site.id === id) return { site };
    for (const building of site.buildings) {
      if (kind === 'building' && building.id === id) return { site, building };
      for (const floor of building.floors) if (kind === 'floor' && floor.id === id) return { site, building, floor };
    }
  }
  return null;
}

function openNameDialog(mode, id) {
  fp.nameMode = { mode, id };
  const [kind, verb] = mode.split('-');
  const found = verb === 'edit' ? findInTree(kind, id) : null;
  const current = found ? found[kind] : {};
  $('#name-eyebrow').textContent = { site: 'Site', building: 'Building', floor: 'Floor' }[kind];
  $('#name-title').textContent = `${verb === 'edit' ? 'Edit' : 'Add'} ${kind}`;
  $('#name-input').value = current.name || '';
  $('#name-extra').value = current.address || '';
  $('#name-notes').value = current.notes || '';
  $('#name-level').value = current.level ?? 0;
  $('#name-extra-row').classList.toggle('hidden', kind !== 'site');
  $('#name-level-row').classList.toggle('hidden', kind !== 'floor');
  $('#name-error').textContent = '';
  $('#name-dialog').showModal();
  $('#name-input').focus();
}

async function submitNameDialog(event) {
  event.preventDefault();
  const { mode, id } = fp.nameMode;
  const [kind, verb] = mode.split('-');
  const body = { name: $('#name-input').value.trim(), notes: $('#name-notes').value.trim() || null };
  if (kind === 'site') body.address = $('#name-extra').value.trim() || null;
  if (kind === 'floor') body.level = Number($('#name-level').value || 0);
  try {
    if (kind === 'site') await api(verb === 'edit' ? `/api/v1/sites/${id}` : '/api/v1/sites', { method: verb === 'edit' ? 'PATCH' : 'POST', body: JSON.stringify(body) });
    if (kind === 'building') await api(verb === 'edit' ? `/api/v1/buildings/${id}` : `/api/v1/sites/${id}/buildings`, { method: verb === 'edit' ? 'PATCH' : 'POST', body: JSON.stringify(body) });
    if (kind === 'floor') {
      const floor = await api(verb === 'edit' ? `/api/v1/floors/${id}` : `/api/v1/buildings/${id}/floors`, { method: verb === 'edit' ? 'PATCH' : 'POST', body: JSON.stringify(body) });
      if (verb === 'add') fp.pendingOpen = floor.id;
    }
    $('#name-dialog').close();
    await loadSites();
    if (fp.pendingOpen) { const open = fp.pendingOpen; fp.pendingOpen = null; await openFloor(open); }
    else if (fp.floor && kind === 'floor' && id === fp.floor.id) await openFloor(fp.floor.id, true);
  } catch (error) {
    $('#name-error').textContent = error.message;
  }
}

async function handleSiteAction(event) {
  const button = event.target.closest('button[data-action]');
  if (!button) return;
  const { action, id } = button.dataset;
  try {
    if (action === 'floor-open') await openFloor(id);
    if (action === 'site-add-building') openNameDialog('building-add', id);
    if (action === 'building-add-floor') openNameDialog('floor-add', id);
    if (action === 'site-edit') openNameDialog('site-edit', id);
    if (action === 'building-edit') openNameDialog('building-edit', id);
    if (action === 'floor-edit') openNameDialog('floor-edit', id);
    if (['site-delete', 'building-delete', 'floor-delete'].includes(action)) {
      const kind = action.split('-')[0];
      const what = { site: 'this site and every building, floor, plan and layout in it', building: 'this building and every floor, plan and layout in it', floor: 'this floor with its plan and layout' }[kind];
      if (!window.confirm(`Delete ${what}? This cannot be undone.`)) return;
      await api(`/api/v1/${kind}s/${id}`, { method: 'DELETE' });
      await loadSites();
      if (fp.floor && !findInTree('floor', fp.floor.id)) closeFloor();
      showToast(`${kind[0].toUpperCase()}${kind.slice(1)} deleted.`);
    }
  } catch (error) {
    showToast(error.message, true);
  }
}

/* ------------------------------------------------------------------ opening a floor */

function fpConfirmLeave() {
  return !fpDirty() || window.confirm('You have unsaved changes on this floor. Discard them?');
}

function closeFloor() {
  fp.floor = fp.work = fp.img = fp.heat = fp.stats = null;
  fp.base = '';
  fp.undo = [];
  $('#floor-editor').classList.add('hidden');
  $('#floor-empty').classList.remove('hidden');
}

/* The access point models (from the platform catalog) the server sent, and what an AP on the plan stands for. A model decides the icon and the bands a new AP starts with. */
function fpModelEntry(name) {
  if (!name || !fp.model || !fp.model.ap_models) return null;
  if (!fp.modelIndex || fp.modelIndexSource !== fp.model.ap_models) {
    fp.modelIndex = new Map(fp.model.ap_models.map((m) => [m.model.toUpperCase(), m]));
    fp.modelIndexSource = fp.model.ap_models;
  }
  return fp.modelIndex.get(String(name).trim().toUpperCase()) || null;
}

/* The model an AP is drawn as: the one chosen on the plan, else the model of the inventory AP it is linked to (when the catalog knows it), else none. */
function fpApModel(ap) {
  if (fpModelEntry(ap.model)) return fpModelEntry(ap.model).model;
  const linked = ap.access_point_id ? state.aps.find((a) => a.id === ap.access_point_id) : null;
  const entry = linked ? fpModelEntry(linked.model) : null;
  return entry ? entry.model : null;
}

function fpApFamily(ap) {
  const entry = fpModelEntry(fpApModel(ap));
  return entry ? entry.icon : 'generic';
}

/* The toolbar's model list (grouped by kind of unit, in the legend's order) and the legend of the pictures. */
function fpFillApModels() {
  const select = $('#fp-ap-model');
  if (select.options.length || !fp.model.ap_models) return;
  select.append(new Option('Model not stated (generic icon)', ''));
  ApIcons.FAMILIES.filter((f) => f.key !== 'generic').forEach((family) => {
    const models = fp.model.ap_models.filter((m) => m.icon === family.key);
    if (!models.length) return;
    const group = document.createElement('optgroup');
    group.label = family.label;
    models.forEach((m) => group.append(new Option(`${m.model} (${m.wifi_generation})`, m.model)));
    select.append(group);
  });
  const legend = $('#fp-ap-legend');
  legend.replaceChildren();
  ApIcons.FAMILIES.forEach((family) => {
    const item = document.createElement('div');
    item.className = 'fp-ap-legend-item';
    const text = document.createElement('span');
    text.textContent = family.label;
    item.append(ApIcons.swatch(family.key, 30, { on: true }), text);
    legend.append(item);
  });
}

async function openFloor(id, keepEdits = false) {
  if (!keepEdits && !fpConfirmLeave()) return;
  const floor = await api(`/api/v1/floors/${id}`);
  const same = fp.floor && fp.floor.id === id;
  fp.floor = floor;
  fp.work = JSON.parse(JSON.stringify(floor.layout));
  fp.work.params = fp.work.params || { exponent: 3 };
  // Defaults that older saved layouts lack are filled in BEFORE the baseline is taken, or merely opening a floor would count as an unsaved change.
  fp.work.measurements = fp.work.measurements || [];
  fp.base = JSON.stringify(fp.work);
  fp.undo = [];
  fp.sel = null;
  fp.drawing = null;
  fp.heat = fp.stats = null;
  fp.heatSig = '';
  fp.img = null;
  $('#floor-empty').classList.add('hidden');
  $('#floor-editor').classList.remove('hidden');
  $('#fp-crumb').textContent = `${floor.site_name} · ${floor.building_name}`;
  $('#fp-title').textContent = `${floor.name} (level ${floor.level})`;
  $('#fp-exponent').value = fp.work.params.exponent;
  fpSetTool('select');
  fpUpdateChrome();
  fpV2Open();
  if (floor.has_plan) {
    const img = new Image();
    img.onload = () => { fp.img = img; if (!same) fpFit(); fpScheduleHeat(); fpRender(); };
    img.src = `/api/v1/floors/${floor.id}/plan?v=${floor.plan_sha256 || ''}`;
  } else {
    fpFit();
  }
  renderSiteTree();
  fpRender();
}

function fpUpdateChrome() {
  const editable = fpEditable();
  const hasPlan = Boolean(fp.floor && fp.floor.has_plan);
  const dirty = fpDirty();
  const stateChip = $('#fp-state');
  stateChip.textContent = dirty ? 'unsaved changes' : 'saved';
  stateChip.className = `status ${dirty ? 'partial' : 'ok'}`;
  $('#fp-upload').classList.toggle('hidden', !editable);
  $('#fp-upload').textContent = hasPlan ? 'Replace plan…' : 'Upload plan…';
  $('#fp-remove-plan').classList.toggle('hidden', !editable || !hasPlan);
  $('#fp-toolbar').classList.toggle('hidden', !hasPlan);
  $('#fp-noplan').classList.toggle('hidden', hasPlan || !editable || !fp.floor);
  $('#fp-save').disabled = !editable || !dirty;
  $('#fp-revert').disabled = !dirty;
  $('#fp-undo').disabled = !fp.undo.length;
  $$('#fp-toolbar .tool').forEach((button) => { button.disabled = !editable && button.dataset.tool !== 'select'; });
  $('#fp-material').disabled = !editable;
  $('#fp-ap-model').disabled = !editable;
  const scale = fp.floor && fp.floor.scale_px_per_m;
  const lines = [];
  if (!hasPlan) lines.push(editable ? 'Upload a PNG or JPEG of the floor plan to begin (convert PDF or SVG plans first).' : 'This floor has no plan yet.');
  else {
    lines.push(FP_HINTS[fp.tool]);
    lines.push(scale ? `Scale: ${scale.toFixed(2)} px per metre.` : 'The scale is not set: use "Set scale" before drawing or the heat map cannot be calculated.');
  }
  $('#fp-hint').textContent = lines.join(' ');
}

function fpSetTool(tool) {
  fp.tool = tool;
  fp.drawing = null;
  $$('#fp-toolbar .tool').forEach((button) => button.classList.toggle('active', button.dataset.tool === tool));
  fpUpdateChrome();
  fpRender();
}

/* ------------------------------------------------------------------ view transform */

function fpCanvas() { return $('#fp-canvas'); }
function fpFit() {
  const canvas = fpCanvas();
  const w = fp.floor && fp.floor.plan_width ? fp.floor.plan_width : canvas.width;
  const h = fp.floor && fp.floor.plan_height ? fp.floor.plan_height : canvas.height;
  const zoom = Math.min(canvas.width / w, canvas.height / h) * 0.96;
  fp.view = { zoom, x: (canvas.width - w * zoom) / 2, y: (canvas.height - h * zoom) / 2 };
}
function fpZoomAt(factor, sx, sy) {
  const canvas = fpCanvas();
  const cx = sx ?? canvas.width / 2, cy = sy ?? canvas.height / 2;
  const next = Math.min(Math.max(fp.view.zoom * factor, 0.02), 40);
  const k = next / fp.view.zoom;
  fp.view = { zoom: next, x: cx - (cx - fp.view.x) * k, y: cy - (cy - fp.view.y) * k };
  fpRender();
}
function fpToPlan(sx, sy) { return { x: (sx - fp.view.x) / fp.view.zoom, y: (sy - fp.view.y) / fp.view.zoom }; }
function fpEventPoint(event) {
  const canvas = fpCanvas();
  const rect = canvas.getBoundingClientRect();
  return { sx: ((event.clientX - rect.left) * canvas.width) / rect.width, sy: ((event.clientY - rect.top) * canvas.height) / rect.height };
}
function fpClampPlan(p) {
  return { x: Math.min(Math.max(p.x, 0), fp.floor.plan_width), y: Math.min(Math.max(p.y, 0), fp.floor.plan_height) };
}

/* ------------------------------------------------------------------ heat map */

function fpHeatInputs() {
  const f = fp.floor;
  return {
    width: f.plan_width, height: f.plan_height, pxPerM: f.scale_px_per_m, walls: fp.work.walls,
    aps: fp.work.aps, exponent: fp.work.params.exponent, freqMHz: fpFreq(), materialLoss: fpMaterialLoss,
    overlapDbm: Number($('#fp-overlap').value) || fp.model.defaults.overlap_dbm,
    noise: fp.model.noise_dbm, clientHeightM: fp.model.client_height_m,
  };
}

function fpScheduleHeat() {
  window.clearTimeout(fp.heatTimer);
  fp.heatTimer = window.setTimeout(fpComputeHeat, 220);
}

function fpComputeHeat() {
  const f = fp.floor;
  if (!f || !f.has_plan || !fp.work) return;
  if (!$('#fp-heat-on').checked || !f.scale_px_per_m) {
    fp.heat = fp.stats = null;
    fp.heatInfo = f.scale_px_per_m ? 'Heat map is off.' : 'Set the scale to calculate the heat map.';
    fpRenderReport();
    fpRender();
    return;
  }
  const input = fpHeatInputs();
  if (!input.aps.some((a) => a.on_24 || a.on_5 || a.on_6)) {
    fp.heat = fp.stats = null;
    fp.heatInfo = 'Place an access point (with at least one band on) to see a heat map.';
    fpRenderReport();
    fpRender();
    return;
  }
  const signature = JSON.stringify([input.width, input.height, input.pxPerM, input.walls, input.aps, input.exponent, input.overlapDbm, input.noise, input.clientHeightM]);
  if (signature !== fp.heatSig) {
    const started = performance.now();
    fp.heat = RFModel.computeHeat(input);
    fp.heatSig = signature;
    const cellM = fp.heat.cellPx / input.pxPerM;
    const took = Math.round(performance.now() - started);
    fp.heatInfo = `${fp.heat.cols} x ${fp.heat.rows} cells of ${cellM.toFixed(1)} m, calculated in ${took} ms.${cellM > 3 ? ' The grid is coarse because the floor, walls and APs are numerous: remove walls you do not need, or split the floor.' : ''}`;
    fp.heatCanvas = null;
  }
  fpRenderStatsAndHeat();
}

function fpRenderStatsAndHeat() {
  const target = Number($('#fp-target').value) || fp.model.defaults.target_dbm;
  const band = $('#fp-band').value;
  if (fp.heat) fp.stats = RFModel.zoneStats(fp.heat, fp.work.zones, target, band);
  fpRenderReport();
  fpV2Refresh();
  fpRender();
}

function fpHeatImage() {
  if (!fp.heat) return null;
  const layerMode = $('#fp-layer').value, band = $('#fp-band').value;
  const target = Number($('#fp-target').value) || fp.model.defaults.target_dbm;
  const key = `${layerMode}|${band}|${target}`;
  if (!fp.heatCanvas || fp.heatCanvas.key !== key) {
    const canvas = document.createElement('canvas');
    canvas.width = fp.heat.cols;
    canvas.height = fp.heat.rows;
    const pixels = RFModel.toPixels(fp.heat, layerMode, band, target);
    canvas.getContext('2d').putImageData(new ImageData(pixels, fp.heat.cols, fp.heat.rows), 0, 0);
    canvas.key = key;
    fp.heatCanvas = canvas;
  }
  return fp.heatCanvas;
}

function fpRenderReport() {
  const box = $('#fp-report');
  box.replaceChildren();
  $('#fp-heat-status').textContent = fp.heatInfo || '';
  if (!fp.stats) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = 'The report appears once the scale is set and an access point is placed.';
    box.append(p);
    return;
  }
  const rows = [{ label: fp.work.zones.some((z) => z.kind === 'coverage') ? 'Inside coverage zones' : 'Whole plan', stat: fp.stats.overall, target: fp.stats.overall.target, band: fp.stats.overall.band }];
  fp.stats.zones.forEach((z) => rows.push({ label: z.name, stat: z, target: z.target, band: z.band }));
  rows.forEach(({ label, stat, target, band }) => {
    const row = document.createElement('div');
    row.className = 'report-row';
    const top = document.createElement('div');
    const strong = document.createElement('strong');
    strong.textContent = `${stat.passPct.toFixed(0)}% `;
    top.append(strong, document.createTextNode(`${label}`));
    const bar = document.createElement('progress');
    bar.max = 100;
    bar.value = Math.max(0, Math.min(100, Math.round(stat.passPct)));
    bar.className = stat.passPct < 70 ? 'low' : stat.passPct < 95 ? 'mid' : 'good';
    const small = document.createElement('small');
    small.className = 'muted';
    const bandName = { any: 'any band', 24: '2.4 GHz', 5: '5 GHz', 6: '6 GHz' }[band];
    small.textContent = `at or above ${target} dBm on ${bandName}; weakest spot ${stat.worst == null ? 'n/a' : `${Math.round(stat.worst)} dBm`}`;
    row.append(top, bar, small);
    box.append(row);
  });
}

function fpDrawLegend() {
  const canvas = $('#fp-legend');
  const ctx = canvas.getContext('2d');
  const ratio = ['snr', 'sinr'].includes($('#fp-layer').value);
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#06111e';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  for (let x = 0; x < canvas.width; x += 1) {
    const [r, g, b] = ratio ? RFModel.snrRGBA((40 * x) / canvas.width) : RFModel.rampRGBA(-95 + (50 * x) / canvas.width);
    ctx.fillStyle = `rgb(${r},${g},${b})`;
    ctx.fillRect(x, 0, 1, 18);
  }
  ctx.fillStyle = '#b3c2d1';
  ctx.font = '10px sans-serif';
  (ratio ? [0, 10, 20, 30, 40] : [-90, -80, -70, -60, -50]).forEach((v) => {
    const x = ratio ? (v / 40) * canvas.width : ((v + 95) / 50) * canvas.width;
    ctx.fillRect(x, 18, 1, 4);
    ctx.fillText(ratio ? `${v} dB` : String(v), x - 8, 32);
  });
}

/* ------------------------------------------------------------------ drawing */

function fpRender(target) {
  const canvas = target || fpCanvas();
  if (!canvas || !fp.floor) return;
  const ctx = canvas.getContext('2d');
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.fillStyle = '#06111e';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  // For a picture of the whole floor (target given) the view is the plan at the target's size and nothing is shown as selected.
  const { zoom, x, y } = target ? { zoom: canvas.width / fp.floor.plan_width, x: 0, y: 0 } : fp.view;
  ctx.setTransform(zoom, 0, 0, zoom, x, y);
  const f = fp.floor;
  if (fp.img) {
    ctx.drawImage(fp.img, 0, 0, f.plan_width, f.plan_height);
  } else if (f.has_plan) {
    ctx.fillStyle = '#0c1b2d';
    ctx.fillRect(0, 0, f.plan_width, f.plan_height);
  } else {
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.fillStyle = '#8ea5bd';
    ctx.font = '16px sans-serif';
    ctx.fillText('No plan image yet', 28, 44);
    return;
  }
  const heat = $('#fp-heat-on').checked ? fpHeatImage() : null;
  if (heat) {
    ctx.save();
    ctx.globalAlpha = Number($('#fp-opacity').value) / 100;
    ctx.imageSmoothingEnabled = true;
    ctx.drawImage(heat, 0, 0, fp.heat.cols * fp.heat.cellPx, fp.heat.rows * fp.heat.cellPx);
    ctx.restore();
  }
  const px = 1 / zoom;                       // one screen pixel in plan units
  const selected = (type, id) => !target && fp.sel && fp.sel.type === type && fp.sel.id === id;
  fp.work.zones.forEach((z) => {
    ctx.beginPath();
    z.points.forEach(([a, b], i) => (i ? ctx.lineTo(a, b) : ctx.moveTo(a, b)));
    ctx.closePath();
    ctx.fillStyle = z.kind === 'exclude' ? 'rgba(160,160,170,.22)' : 'rgba(71,181,255,.10)';
    ctx.fill();
    ctx.setLineDash(z.kind === 'exclude' ? [6 * px, 4 * px] : []);
    ctx.lineWidth = (selected('zone', z.id) ? 3 : 1.5) * px;
    ctx.strokeStyle = z.kind === 'exclude' ? '#b8bcc6' : '#47b5ff';
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = '#e8f2fc';
    ctx.font = `${12 * px}px sans-serif`;
    ctx.fillText(`${z.name}${z.kind === 'coverage' ? ` · ${z.min_rssi} dBm` : ' · excluded'}`, z.points[0][0] + 4 * px, z.points[0][1] - 5 * px);
    if (selected('zone', z.id)) z.points.forEach(([a, b]) => fpHandle(ctx, a, b, px));
  });
  fp.work.walls.forEach((w) => {
    const [colour, width] = FP_MATERIAL_STYLE[w.material] || ['#fff', 2];
    ctx.beginPath();
    ctx.moveTo(w.x1, w.y1);
    ctx.lineTo(w.x2, w.y2);
    ctx.lineCap = 'round';
    ctx.lineWidth = (selected('wall', w.id) ? width + 3 : width) * px * 1.4;
    ctx.strokeStyle = colour;
    ctx.stroke();
    if (selected('wall', w.id)) { fpHandle(ctx, w.x1, w.y1, px); fpHandle(ctx, w.x2, w.y2, px); }
  });
  fp.work.aps.forEach((a) => {
    const on = a.on_24 || a.on_5 || a.on_6;
    ApIcons.draw(ctx, fpApFamily(a), a.x, a.y, 15 * px, { on, linked: Boolean(a.access_point_id), selected: selected('ap', a.id) });
    ctx.fillStyle = '#ffffff';
    ctx.font = `bold ${12 * px}px sans-serif`;
    ctx.fillText(a.label, a.x + 20 * px, a.y + 1 * px);
    const model = fpApModel(a);
    if (model) {
      ctx.fillStyle = '#b3c2d1';
      ctx.font = `${10 * px}px sans-serif`;
      ctx.fillText(model, a.x + 20 * px, a.y + 14 * px);
    }
  });
  fpDrawOverlays(ctx, px);
  const d = target ? null : fp.drawing;
  if (d && fp.cursor) {
    ctx.lineWidth = 2 * px;
    ctx.strokeStyle = '#f0c45f';
    ctx.setLineDash([6 * px, 4 * px]);
    ctx.beginPath();
    if (d.kind === 'wall') { ctx.moveTo(d.last.x, d.last.y); ctx.lineTo(fp.cursor.x, fp.cursor.y); }
    if (d.kind === 'zone' || d.kind === 'scale') { d.pts.forEach((p, i) => (i ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y))); ctx.lineTo(fp.cursor.x, fp.cursor.y); }
    ctx.stroke();
    ctx.setLineDash([]);
    (d.pts || []).forEach((p) => fpHandle(ctx, p.x, p.y, px));
  }
}

function fpHandle(ctx, x, y, px) {
  ctx.beginPath();
  ctx.rect(x - 4 * px, y - 4 * px, 8 * px, 8 * px);
  ctx.fillStyle = '#ffffff';
  ctx.fill();
  ctx.lineWidth = px;
  ctx.strokeStyle = '#0b1a2b';
  ctx.stroke();
}

/* ------------------------------------------------------------------ editing */

function fpPush() {
  fp.undo.push(JSON.stringify(fp.work));
  if (fp.undo.length > 40) fp.undo.shift();
}

function fpTouch({ heat = true } = {}) {
  fpUpdateChrome();
  if (heat) fpScheduleHeat(); else fpRenderStatsAndHeat();
  fpRenderInspector();
  fpV2Refresh();
  fpRender();
}

function fpUndo() {
  if (!fp.undo.length) return;
  fp.work = JSON.parse(fp.undo.pop());
  if (fp.sel && !fpFindSel()) fp.sel = null;
  $('#fp-exponent').value = fp.work.params.exponent;
  fpTouch();
}

function fpFindSel() {
  if (!fp.sel) return null;
  const list = { wall: fp.work.walls, ap: fp.work.aps, zone: fp.work.zones }[fp.sel.type];
  return list.find((item) => item.id === fp.sel.id) || null;
}

function fpDeleteSelected() {
  if (!fp.sel || !fpEditable()) return;
  fpPush();
  const key = { wall: 'walls', ap: 'aps', zone: 'zones' }[fp.sel.type];
  fp.work[key] = fp.work[key].filter((item) => item.id !== fp.sel.id);
  fp.sel = null;
  fpTouch();
}

function segDist(px, py, ax, ay, bx, by) {
  const dx = bx - ax, dy = by - ay;
  const len2 = dx * dx + dy * dy;
  const t = len2 ? Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / len2)) : 0;
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

function fpSnap(p, shift, anchor) {
  let out = { ...fpGridSnap(p) };
  const reach = 9 / fp.view.zoom;
  let best = null;
  fp.work.walls.forEach((w) => [[w.x1, w.y1], [w.x2, w.y2]].forEach(([x, y]) => {
    const d = Math.hypot(x - p.x, y - p.y);
    if (d <= reach && (!best || d < best.d)) best = { d, x, y };
  }));
  if (best) return { x: best.x, y: best.y };
  if (shift && anchor) {
    const dx = p.x - anchor.x, dy = p.y - anchor.y;
    const angle = Math.round(Math.atan2(dy, dx) / (Math.PI / 4)) * (Math.PI / 4);
    const len = Math.hypot(dx, dy);
    out = { x: anchor.x + Math.cos(angle) * len, y: anchor.y + Math.sin(angle) * len };
  }
  return fpClampPlan(out);
}

function fpHit(p) {
  const reach = 9 / fp.view.zoom;
  const apReach = 17 / fp.view.zoom;                                        // the AP icon is 15 px in radius
  const ap = [...fp.work.aps].reverse().find((a) => Math.hypot(a.x - p.x, a.y - p.y) <= apReach);
  if (ap) return { type: 'ap', id: ap.id };
  const wall = [...fp.work.walls].reverse().find((w) => segDist(p.x, p.y, w.x1, w.y1, w.x2, w.y2) <= reach * 0.8);
  if (wall) return { type: 'wall', id: wall.id };
  const zone = [...fp.work.zones].reverse().find((z) => RFModel.pointInPolygon(p.x, p.y, z.points));
  if (zone) return { type: 'zone', id: zone.id };
  return null;
}

function fpHandleAt(p) {
  const reach = 9 / fp.view.zoom;
  const item = fpFindSel();
  if (!item) return null;
  if (fp.sel.type === 'wall') {
    if (Math.hypot(item.x1 - p.x, item.y1 - p.y) <= reach) return { kind: 'wall-end', end: 1 };
    if (Math.hypot(item.x2 - p.x, item.y2 - p.y) <= reach) return { kind: 'wall-end', end: 2 };
  }
  if (fp.sel.type === 'zone') {
    const i = item.points.findIndex(([x, y]) => Math.hypot(x - p.x, y - p.y) <= reach);
    if (i >= 0) return { kind: 'zone-vertex', index: i };
  }
  return null;
}

function fpPointerDown(event) {
  if (!fp.floor || !fp.floor.has_plan) return;
  const canvas = fpCanvas();
  canvas.focus();
  const { sx, sy } = fpEventPoint(event);
  const raw = fpToPlan(sx, sy);
  const editable = fpEditable();
  try { canvas.setPointerCapture(event.pointerId); } catch (_) { /* not supported: drags still work inside the canvas */ }
  if (event.button === 1 || event.button === 2 || fp.space) {
    fp.drag = { kind: 'pan', sx, sy, vx: fp.view.x, vy: fp.view.y };
    canvas.classList.add('pan');
    event.preventDefault();
    return;
  }
  if (event.button !== 0) return;
  const p = fpClampPlan(raw);
  if (fp.tool === 'select') {
    const handle = editable ? fpHandleAt(raw) : null;
    if (handle) { fpPush(); fp.drag = { ...handle }; return; }
    const hit = fpHit(raw);
    fp.sel = hit;
    if (hit && hit.type === 'ap' && editable) { fpPush(); fp.drag = { kind: 'ap', id: hit.id }; }
    else if (!hit) { fp.drag = { kind: 'pan', sx, sy, vx: fp.view.x, vy: fp.view.y }; canvas.classList.add('pan'); }
    fpRenderInspector();
    fpRender();
    return;
  }
  if (!editable) return;
  if (fp.tool === 'measure') { fpMeasureAt(p); return; }
  if (fp.tool === 'wall') {
    const point = fpSnap(p, event.shiftKey, fp.drawing && fp.drawing.last);
    if (!fp.drawing) { fp.drawing = { kind: 'wall', last: point, count: 0 }; fpRender(); return; }
    if (Math.hypot(point.x - fp.drawing.last.x, point.y - fp.drawing.last.y) >= 3 / fp.view.zoom) {
      fpPush();
      const wall = { id: fpId('w'), x1: fp.drawing.last.x, y1: fp.drawing.last.y, x2: point.x, y2: point.y, material: $('#fp-material').value };
      fp.work.walls.push(wall);
      fp.drawing.last = point;
      fp.drawing.count += 1;
      fp.sel = { type: 'wall', id: wall.id };
      fpTouch();
    }
    return;
  }
  if (fp.tool === 'zone') {
    const d = fp.drawing || (fp.drawing = { kind: 'zone', pts: [] });
    const first = d.pts[0];
    const zp = fpGridSnap(p);
    if (first && d.pts.length >= 3 && Math.hypot(first.x - p.x, first.y - p.y) <= 12 / fp.view.zoom) { fpFinishZone(); return; }
    d.pts.push(zp);
    fpRender();
    return;
  }
  if (fp.tool === 'scale') {
    const d = fp.drawing || (fp.drawing = { kind: 'scale', pts: [] });
    d.pts.push(p);
    if (d.pts.length === 2) {
      fp.pendingScale = d.pts.slice();
      fp.drawing = null;
      $('#scale-error').textContent = '';
      $('#scale-meters').value = '';
      $('#scale-dialog').showModal();
      $('#scale-meters').focus();
    }
    fpRender();
    return;
  }
  if (fp.tool === 'ap') {
    fpPush();
    const q = fpGridSnap(p);
    const n = fp.work.aps.length + 1;
    const eirp = Object.fromEntries(fp.model.bands.map((b) => [`eirp_${b.key}`, b.default_eirp_dbm]));
    const entry = fpModelEntry($('#fp-ap-model').value);
    const has = (band) => !entry || entry.bands.includes(band);              // a model with no 2.4 GHz radio starts with it off
    const ap = { id: fpId('a'), label: `AP ${n}`, x: q.x, y: q.y, access_point_id: null, model: entry ? entry.model : null, ...eirp, on_24: has('24'), on_5: has('5'), on_6: false, channel_24: null, channel_5: null, channel_6: null, height_m: null };
    fp.work.aps.push(ap);
    fp.sel = { type: 'ap', id: ap.id };
    fpTouch();
  }
}

function fpPointerMove(event) {
  if (!fp.floor || !fp.floor.has_plan) return;
  const { sx, sy } = fpEventPoint(event);
  const raw = fpToPlan(sx, sy);
  fp.cursor = fpClampPlan(raw);
  if (fp.tool === 'wall' && fp.drawing) fp.cursor = fpSnap(fp.cursor, event.shiftKey, fp.drawing.last);
  const d = fp.drag;
  if (d) {
    if (d.kind === 'pan') fp.view = { ...fp.view, x: d.vx + (sx - d.sx), y: d.vy + (sy - d.sy) };
    else {
      const p = fpClampPlan(raw);
      if (d.kind === 'ap') { const a = fp.work.aps.find((i) => i.id === d.id); if (a) { a.x = p.x; a.y = p.y; } }
      if (d.kind === 'wall-end') { const w = fpFindSel(); if (w) { const q = fpSnap(p, event.shiftKey, null); w[`x${d.end}`] = q.x; w[`y${d.end}`] = q.y; } }
      if (d.kind === 'zone-vertex') { const z = fpFindSel(); if (z) z.points[d.index] = [p.x, p.y]; }
      d.moved = true;
      fpUpdateChrome();
    }
  }
  fpRender();
}

function fpPointerUp() {
  const d = fp.drag;
  fp.drag = null;
  fpCanvas().classList.remove('pan');
  if (d && d.kind !== 'pan') {
    if (!d.moved) fp.undo.pop();   // a click without movement is not an edit
    fpTouch();
  }
}

function fpDoubleClick() {
  if (fp.drawing && fp.drawing.kind === 'wall') { fp.drawing = null; fpRender(); }
  else if (fp.drawing && fp.drawing.kind === 'zone') fpFinishZone();
}

function fpFinishZone() {
  const d = fp.drawing;
  fp.drawing = null;
  if (!d || d.pts.length < 3) { fpRender(); return; }
  fpPush();
  const n = fp.work.zones.length + 1;
  const zone = {
    id: fpId('z'), name: `Zone ${n}`, kind: 'coverage', min_rssi: Number($('#fp-target').value) || fp.model.defaults.target_dbm,
    band: 'any', points: d.pts.map((p) => [p.x, p.y]),
  };
  fp.work.zones.push(zone);
  fp.sel = { type: 'zone', id: zone.id };
  fpSetTool('select');
  fpTouch();
}

function fpKeyDown(event) {
  if ($('#page-sites').classList.contains('active') === false || $('dialog[open]')) return;
  const tag = (document.activeElement && document.activeElement.tagName) || '';
  if (['INPUT', 'SELECT', 'TEXTAREA'].includes(tag)) return;
  if (event.key === ' ') { fp.space = true; if (document.activeElement === fpCanvas()) event.preventDefault(); }
  if (event.key === 'Delete' || event.key === 'Backspace') { fpDeleteSelected(); event.preventDefault(); }
  if (event.key === 'Escape') { fp.drawing = null; fpRender(); }
  if (event.key === 'Enter') fpDoubleClick();
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'z') { fpUndo(); event.preventDefault(); }
}

/* ------------------------------------------------------------------ inspector */

function fpField(label, control) {
  const wrap = document.createElement('label');
  wrap.textContent = label;
  wrap.append(control);
  return wrap;
}
function fpInput(type, value, onChange, attrs = {}) {
  const input = document.createElement('input');
  input.type = type;
  input.value = value;
  Object.entries(attrs).forEach(([k, v]) => input.setAttribute(k, v));
  input.disabled = !fpEditable();
  input.addEventListener('change', () => onChange(input));
  return input;
}
function fpSelect(options, value, onChange) {
  const select = document.createElement('select');
  options.forEach(([v, label]) => select.append(new Option(label, v)));
  select.value = value;
  select.disabled = !fpEditable();
  select.addEventListener('change', () => onChange(select.value));
  return select;
}

function fpRenderInspector() {
  const box = $('#fp-inspector');
  box.replaceChildren();
  const item = fpFindSel();
  if (!item) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = 'Nothing selected. Use the Select tool and click a wall, zone or access point.';
    box.append(p);
    return;
  }
  const edit = (mutate, { heat = true } = {}) => { fpPush(); mutate(); fpTouch({ heat }); };
  const pxPerM = fp.floor.scale_px_per_m;
  if (fp.sel.type === 'wall') {
    const length = Math.hypot(item.x2 - item.x1, item.y2 - item.y1);
    box.append(fpField('Material', fpSelect(fp.model.materials.map((m) => [m.key, m.label]), item.material, (v) => edit(() => { item.material = v; }))));
    const info = document.createElement('p');
    info.className = 'muted';
    const loss = fp.model.materials.find((m) => m.key === item.material).loss_db;
    info.textContent = `${pxPerM ? `${(length / pxPerM).toFixed(1)} m long. ` : ''}Assumed loss ${loss['24']} / ${loss['5']} / ${loss['6']} dB at 2.4 / 5 / 6 GHz.`;
    box.append(info);
  }
  if (fp.sel.type === 'zone') {
    box.append(fpField('Name', fpInput('text', item.name, (i) => { if (i.value.trim()) edit(() => { item.name = i.value.trim().slice(0, 64); }, { heat: false }); }, { maxlength: 64 })));
    box.append(fpField('Type', fpSelect([['coverage', 'Coverage: needs this signal'], ['exclude', 'Excluded: ignore (e.g. outdoors)']], item.kind, (v) => edit(() => { item.kind = v; }, { heat: false }))));
    if (item.kind === 'coverage') {
      box.append(fpField('Target signal (dBm)', fpInput('number', item.min_rssi, (i) => edit(() => { item.min_rssi = Math.min(-30, Math.max(-100, Number(i.value) || -67)); }, { heat: false }), { min: -100, max: -30, step: 1 })));
      box.append(fpField('Band', fpSelect([['any', 'Best of all bands'], ['24', '2.4 GHz'], ['5', '5 GHz'], ['6', '6 GHz']], item.band, (v) => edit(() => { item.band = v; }, { heat: false }))));
    }
    if (pxPerM) {
      const area = Math.abs(item.points.reduce((s, [x, y], i, a) => s + (x * a[(i + 1) % a.length][1] - a[(i + 1) % a.length][0] * y), 0)) / 2 / (pxPerM * pxPerM);
      const info = document.createElement('p');
      info.className = 'muted';
      info.textContent = `${item.points.length} corners, about ${Math.round(area)} m².`;
      box.append(info);
    }
  }
  if (fp.sel.type === 'ap') {
    const inventory = [['', 'Planned AP (not in inventory)'], ...state.aps.map((a) => [a.id, `${a.name || a.address} (${a.model || 'unknown model'})`])];
    box.append(fpField('Label', fpInput('text', item.label, (i) => { if (i.value.trim()) edit(() => { item.label = i.value.trim().slice(0, 64); }, { heat: false }); }, { maxlength: 64 })));
    fpInspectorModel(box, item, edit);
    box.append(fpField('Inventory AP', fpSelect(inventory, item.access_point_id || '', (v) => edit(() => {
      item.access_point_id = v || null;
      const linked = state.aps.find((a) => a.id === v);
      if (linked && /^AP \d+$/.test(item.label)) item.label = (linked.name || linked.address).slice(0, 64);
      const entry = linked ? fpModelEntry(linked.model) : null;
      if (entry && !item.model) fpApplyModel(item, entry);                    // the model of the real AP, when the catalog knows it and none was chosen
    }, { heat: false }))));
    fp.model.bands.forEach((b) => {
      const row = document.createElement('div');
      row.className = 'check-row';
      const check = fpInput('checkbox', '', () => {}, {});
      check.checked = Boolean(item[`on_${b.key}`]);
      check.addEventListener('change', () => edit(() => { item[`on_${b.key}`] = check.checked; }));
      const span = document.createElement('span');
      span.textContent = `${b.label} on`;
      row.append(check, span);
      box.append(row);
      box.append(fpField(`${b.label} EIRP (dBm)`, fpInput('number', item[`eirp_${b.key}`], (i) => edit(() => { item[`eirp_${b.key}`] = Math.min(40, Math.max(-10, Number(i.value) || b.default_eirp_dbm)); }), { min: -10, max: 40, step: 1 })));
    });
    const note = document.createElement('p');
    note.className = 'muted';
    note.textContent = 'EIRP is transmit power plus antenna gain as you assume it; it is not read from the AP.';
    box.append(note);
    fpInspectorExtras(box, item, edit);
  }
  if (fpEditable()) {
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'danger-button';
    del.textContent = 'Delete';
    del.addEventListener('click', fpDeleteSelected);
    box.append(del);
  }
}

/* ------------------------------------------------------------------ saving, plan upload, scale */

async function fpSave() {
  if (!fpDirty()) return;
  try {
    const floor = await api(`/api/v1/floors/${fp.floor.id}/layout`, { method: 'PUT', body: JSON.stringify({ revision: fp.floor.revision, ...fp.work }) });
    fp.floor = floor;
    fp.work = JSON.parse(JSON.stringify(floor.layout));
    fp.base = JSON.stringify(fp.work);
    fp.undo = [];
    showToast('Layout saved.');
    if (fp.sel && !fpFindSel()) fp.sel = null;
    fpTouch();                      // refresh the inspector, report and heat map from what the server stored
    await loadSites();
  } catch (error) {
    showToast(error.message, true);
    if (/changed by someone else/.test(error.message) && window.confirm('Reload this floor now? Your unsaved edits will be lost.')) await openFloor(fp.floor.id, true);
  }
}

function fpRevert() {
  if (!fpDirty() || !window.confirm('Discard your unsaved changes?')) return;
  fp.work = JSON.parse(fp.base);
  fp.undo = [];
  fp.sel = null;
  $('#fp-exponent').value = fp.work.params.exponent;
  fpTouch();
}

async function fpUploadPlan(file, confirmReset = false) {
  const response = await fetch(`/api/v1/floors/${fp.floor.id}/plan${confirmReset ? '?confirm_reset=true' : ''}`, {
    method: 'PUT', body: file, credentials: 'same-origin', headers: { 'Content-Type': file.type, 'X-CSRF-Token': state.csrf },
  });
  if (response.ok) {
    const floor = await response.json();
    const reset = confirmReset;
    if (reset || !fpDirty()) { await openFloor(floor.id, true); } else { fp.floor = floor; fpFit(); }
    showToast('Plan uploaded.');
    await loadSites();
    return;
  }
  let detail = `Upload failed (${response.status})`;
  try { detail = formatApiDetail((await response.json()).detail || detail); } catch (_) { /* keep generic message */ }
  if (response.status === 409 && /confirm_reset/.test(detail) && window.confirm(`${detail}\n\nDiscard them and use the new image?`)) { await fpUploadPlan(file, true); return; }
  throw new Error(detail);
}

const FP_PLAN_TYPES = ['image/png', 'image/jpeg'];
const FP_PLAN_MAX = 10 * 1024 * 1024;

/* The reason a file cannot be a plan, or null. Shared by the editor, the drop zone and the Add site wizard. */
function fpPlanProblem(file) {
  if (!file) return 'No file was chosen.';
  if (!FP_PLAN_TYPES.includes(file.type)) return 'Plans must be PNG or JPEG. Convert PDF or SVG plans to an image first.';
  if (file.size > FP_PLAN_MAX) return 'That image is larger than 10 MiB. Export it at a lower resolution.';
  return null;
}

async function fpAcceptFile(file) {
  const problem = fpPlanProblem(file);
  if (problem) { showToast(problem, true); return; }
  try { await fpUploadPlan(file); } catch (error) { showToast(error.message, true); }
}

async function fpHandleFile(event) {
  const file = event.target.files[0];
  event.target.value = '';
  if (file) await fpAcceptFile(file);
}

/* ------------------------------------------------------------------ Add site wizard: site + building + floor + plan in one step */

function openSiteWizard() {
  fp.wizardFile = null;
  ['#sw-site', '#sw-address'].forEach((s) => { $(s).value = ''; });
  $('#sw-building').value = 'Main building';
  $('#sw-floor').value = 'Floor 1';
  $('#sw-level').value = '0';
  $('#sw-file').value = '';
  $('#sw-thumb').classList.add('hidden');
  $('#sw-drop-text').textContent = 'Drop a PNG or JPEG here, or click to choose one (up to 10 MiB). You can also add it later.';
  $('#sw-drop').classList.remove('has-file');
  $('#sw-error').textContent = '';
  $('#sw-submit').disabled = false;
  $('#site-wizard-dialog').showModal();
  $('#sw-site').focus();
}

async function swSetFile(file) {
  const problem = fpPlanProblem(file);
  $('#sw-error').textContent = problem || '';
  if (problem) return;
  fp.wizardFile = file;
  $('#sw-drop').classList.add('has-file');
  $('#sw-drop-text').textContent = `${file.name} · ${(file.size / 1024).toFixed(0)} KiB. Click to choose a different image.`;
  try {
    const bitmap = await createImageBitmap(file);          // no blob: URL needed, so the strict image policy stays as it is
    const canvas = $('#sw-thumb');
    const ctx = canvas.getContext('2d');
    const scale = Math.min(canvas.width / bitmap.width, canvas.height / bitmap.height);
    ctx.fillStyle = '#06111e';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(bitmap, (canvas.width - bitmap.width * scale) / 2, (canvas.height - bitmap.height * scale) / 2, bitmap.width * scale, bitmap.height * scale);
    canvas.classList.remove('hidden');
    $('#sw-drop-text').textContent += ` ${bitmap.width} × ${bitmap.height} px.`;
    if (bitmap.close) bitmap.close();
  } catch (_) {
    $('#sw-thumb').classList.add('hidden');                // a preview that cannot be drawn does not stop the upload: the server checks the image
  }
}

async function submitSiteWizard(event) {
  event.preventDefault();
  const errorBox = $('#sw-error');
  errorBox.textContent = '';
  $('#sw-submit').disabled = true;
  let stage = 'the site';
  let floor = null;
  try {
    const site = await api('/api/v1/sites', { method: 'POST', body: JSON.stringify({ name: $('#sw-site').value.trim(), address: $('#sw-address').value.trim() || null, notes: null }) });
    stage = 'the building';
    const withBuilding = await api(`/api/v1/sites/${site.id}/buildings`, { method: 'POST', body: JSON.stringify({ name: $('#sw-building').value.trim(), notes: null }) });
    const building = (withBuilding.buildings || []).find((b) => b.name === $('#sw-building').value.trim()) || (withBuilding.buildings || [])[0];
    if (!building) throw new Error('the building was not returned');
    stage = 'the floor';
    floor = await api(`/api/v1/buildings/${building.id}/floors`, { method: 'POST', body: JSON.stringify({ name: $('#sw-floor').value.trim(), level: Number($('#sw-level').value || 0), notes: null }) });
    if (fp.wizardFile) {
      stage = 'the floor plan';
      const response = await fetch(`/api/v1/floors/${floor.id}/plan`, { method: 'PUT', body: fp.wizardFile, credentials: 'same-origin', headers: { 'Content-Type': fp.wizardFile.type, 'X-CSRF-Token': state.csrf } });
      if (!response.ok) {
        let detail = `HTTP ${response.status}`;
        try { detail = formatApiDetail((await response.json()).detail || detail); } catch (_) { /* keep the status */ }
        throw new Error(detail);
      }
    }
    $('#site-wizard-dialog').close();
    await loadSites();
    await openFloor(floor.id, true);
    if (fp.wizardFile) {
      fpSetTool('scale');
      showToast('Site created. Now set the scale: click two points on the plan a known distance apart.');
    } else {
      showToast('Site created. Upload the floor plan to continue.');
    }
  } catch (error) {
    errorBox.textContent = stage === 'the site'
      ? error.message
      : `The site was created, but ${stage} failed: ${error.message}. Close this window and continue from the Sites list.`;
    $('#sw-submit').disabled = stage === 'the site' ? false : true;
    if (stage !== 'the site') { try { await loadSites(); } catch (_) { /* the list refreshes on the next visit */ } }
  }
}

async function fpRemovePlan() {
  if (!window.confirm('Remove the plan image? The scale, walls, access points and zones drawn on it are removed too.')) return;
  try {
    await api(`/api/v1/floors/${fp.floor.id}/plan`, { method: 'DELETE' });
    await openFloor(fp.floor.id, true);
    await loadSites();
    showToast('Plan removed.');
  } catch (error) { showToast(error.message, true); }
}

async function fpSubmitScale(event) {
  event.preventDefault();
  const [a, b] = fp.pendingScale || [];
  if (!a || !b) return;
  try {
    const floor = await api(`/api/v1/floors/${fp.floor.id}/scale`, {
      method: 'PUT', body: JSON.stringify({ x1: a.x, y1: a.y, x2: b.x, y2: b.y, meters: Number($('#scale-meters').value) }),
    });
    fp.floor.scale_px_per_m = floor.scale_px_per_m;   // keep unsaved drawing edits; take only the new scale and revision
    fp.floor.revision = floor.revision;
    fp.pendingScale = null;
    $('#scale-dialog').close();
    fpSetTool('select');
    fpScheduleHeat();
    await loadSites();
  } catch (error) {
    $('#scale-error').textContent = error.message;
  }
}

/* ------------------------------------------------------------------ wiring (called from app.js wireEvents) */

function wireSites() {
  $('#add-site-button').addEventListener('click', openSiteWizard);
  $('#site-wizard-form').addEventListener('submit', submitSiteWizard);
  $('#sw-drop').addEventListener('click', () => $('#sw-file').click());
  $('#sw-drop').addEventListener('keydown', (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); $('#sw-file').click(); } });
  $('#sw-file').addEventListener('change', (event) => { const f = event.target.files[0]; if (f) swSetFile(f); });
  ['dragenter', 'dragover'].forEach((type) => $('#sw-drop').addEventListener(type, (event) => { event.preventDefault(); $('#sw-drop').classList.add('dragging'); }));
  ['dragleave', 'drop'].forEach((type) => $('#sw-drop').addEventListener(type, (event) => { event.preventDefault(); $('#sw-drop').classList.remove('dragging'); }));
  $('#sw-drop').addEventListener('drop', (event) => { const f = event.dataTransfer && event.dataTransfer.files[0]; if (f) swSetFile(f); });
  $('#fp-noplan-upload').addEventListener('click', () => $('#fp-file').click());
  const dropTarget = $('#fp-canvas-wrap');
  dropTarget.addEventListener('dragover', (event) => { if (fpEditable() && fp.floor) event.preventDefault(); });
  dropTarget.addEventListener('drop', (event) => { if (!fpEditable() || !fp.floor) return; event.preventDefault(); const f = event.dataTransfer && event.dataTransfer.files[0]; if (f) fpAcceptFile(f); });
  $('#site-tree').addEventListener('click', handleSiteAction);
  $('#name-form').addEventListener('submit', submitNameDialog);
  $('#scale-form').addEventListener('submit', fpSubmitScale);
  $('#scale-dialog').addEventListener('close', () => { fp.pendingScale = null; });
  $$('#fp-toolbar .tool').forEach((button) => button.addEventListener('click', () => fpSetTool(button.dataset.tool)));
  $('#fp-zoom-in').addEventListener('click', () => fpZoomAt(1.25));
  $('#fp-zoom-out').addEventListener('click', () => fpZoomAt(0.8));
  $('#fp-zoom-fit').addEventListener('click', () => { fpFit(); fpRender(); });
  $('#fp-save').addEventListener('click', fpSave);
  $('#fp-undo').addEventListener('click', fpUndo);
  $('#fp-revert').addEventListener('click', fpRevert);
  $('#fp-upload').addEventListener('click', () => $('#fp-file').click());
  $('#fp-file').addEventListener('change', fpHandleFile);
  $('#fp-remove-plan').addEventListener('click', fpRemovePlan);
  const canvas = fpCanvas();
  canvas.addEventListener('pointerdown', fpPointerDown);
  canvas.addEventListener('pointermove', fpPointerMove);
  window.addEventListener('pointerup', fpPointerUp);
  canvas.addEventListener('dblclick', fpDoubleClick);
  canvas.addEventListener('contextmenu', (event) => event.preventDefault());
  canvas.addEventListener('wheel', (event) => {
    event.preventDefault();
    const { sx, sy } = fpEventPoint(event);
    fpZoomAt(event.deltaY < 0 ? 1.15 : 1 / 1.15, sx, sy);
  }, { passive: false });
  window.addEventListener('keydown', fpKeyDown);
  window.addEventListener('keyup', (event) => { if (event.key === ' ') fp.space = false; });
  window.addEventListener('beforeunload', (event) => { if (fpDirty()) { event.preventDefault(); event.returnValue = ''; } });
  ['#fp-heat-on', '#fp-opacity'].forEach((s) => $(s).addEventListener('input', () => { if (s === '#fp-heat-on') fpScheduleHeat(); else fpRender(); }));
  ['#fp-layer', '#fp-band', '#fp-target'].forEach((s) => $(s).addEventListener('change', () => { fp.heatCanvas = null; fpRenderStatsAndHeat(); }));
  $('#fp-overlap').addEventListener('change', fpScheduleHeat);
  $('#fp-exponent').addEventListener('change', (event) => {
    if (!fp.work) return;
    const value = Math.min(6, Math.max(1.5, Number(event.target.value) || 3));
    event.target.value = value;
    if (!fpEditable()) { event.target.value = fp.work.params.exponent; return; }
    fpPush();
    fp.work.params.exponent = value;
    fpTouch();
  });
  fpDrawLegend();
  wireFloorplan2();
}
