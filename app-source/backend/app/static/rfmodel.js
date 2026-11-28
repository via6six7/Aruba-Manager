/* RF planning model for the floor-plan heat map. Pure functions: no DOM, no network.
 *
 * Planning estimate only: free-space loss at 1 m, a log-distance falloff, and a loss per wall crossed; an optional mounting height adds the vertical
 * part of the distance. SNR assumes a fixed noise floor and co-channel interference counts only the access points that were given a channel.
 * It ignores furniture, people, ceilings/floors between storeys and antenna patterns. The numbers come from the server (GET /api/v1/rf/model) so there
 * is one source of truth; this file only does maths.
 */
const RFModel = (() => {
  'use strict';
  const FLOOR_DBM = -120;           // "no signal" marker
  const MAX_CELLS_PER_SIDE = 240;
  const WORK_BUDGET = 3e8;          // cells x APs x walls the browser is asked to chew through

  function fspl1m(freqMHz) { return 20 * Math.log10(freqMHz) - 27.55; }

  /* Does the segment from (px,py) to (qx,qy) cross the wall (ax,ay)-(bx,by)? Half-open on the wall's far
   * end, so a ray through the shared corner of two connected walls is counted once, and a wall that merely
   * starts at the AP's own position is ignored. Parallel/collinear walls never count. */
  function crosses(px, py, qx, qy, ax, ay, bx, by) {
    const rx = qx - px, ry = qy - py, sx = bx - ax, sy = by - ay;
    const denom = rx * sy - ry * sx;
    if (denom === 0) return false;
    const t = ((ax - px) * sy - (ay - py) * sx) / denom;   // along the ray
    const u = ((ax - px) * ry - (ay - py) * rx) / denom;   // along the wall
    return t > 0 && t <= 1 && u >= 0 && u < 1;
  }

  function wallLoss(px, py, qx, qy, walls, lossFor) {
    let total = 0;
    for (let i = 0; i < walls.length; i += 1) {
      const w = walls[i];
      if (crosses(px, py, qx, qy, w.x1, w.y1, w.x2, w.y2)) total += lossFor(w.material);
    }
    return total;
  }

  const CLIENT_HEIGHT_M = 1.0;

  /* Distance in metres the signal travels: the horizontal distance, plus the vertical part when the AP has a mounting height (ap.height_m).
   * Without a height it is the horizontal distance alone, exactly as before heights existed. Never below 1 m (the reference distance). */
  function pathMetres(ap, x, y, ctx) {
    const horizontal = Math.hypot(x - ap.x, y - ap.y) / ctx.pxPerM;
    const dz = ap.height_m > 0 ? Math.max(ap.height_m - (ctx.clientHeightM == null ? CLIENT_HEIGHT_M : ctx.clientHeightM), 0) : 0;
    return Math.max(Math.hypot(horizontal, dz), 1);
  }

  /* RSSI (dBm) a 0 dBi client would see at (x, y) from one AP on one band. */
  function rssiAt(ap, band, x, y, ctx) {
    const eirp = ap['eirp_' + band];
    const dm = pathMetres(ap, x, y, ctx);
    const loss = wallLoss(ap.x, ap.y, x, y, ctx.walls, (m) => ctx.materialLoss(m, band));
    return eirp - fspl1m(ctx.freqMHz[band]) - 10 * ctx.exponent * Math.log10(dm) - loss;
  }

  /* ---- channels, noise and interference -------------------------------------------------------------------------------------------- */
  const NOISE_DBM = { 24: -95, 5: -95, 6: -95 };    // planning assumption for a 20 MHz channel in an office; the server may serve its own
  const CHANNELS = { 24: [1, 6, 11], 5: [36, 40, 44, 48, 149, 153, 157, 161, 165], 6: [1, 5, 9, 13, 17, 21, 25, 29, 33, 37, 41, 45, 49, 53, 57, 61] };
  const mw = (dbm) => Math.pow(10, dbm / 10);
  const dbmOf = (milliwatts) => 10 * Math.log10(milliwatts);

  /* How much two channels on one band interfere, 0 to 1. 5 and 6 GHz use 20 MHz channels that only collide when equal; on 2.4 GHz channels less than
   * five apart overlap partly. A missing channel (null) is treated as the worst case: it could be anything. */
  function overlapFactor(band, a, b) {
    if (!a || !b) return 1;
    if (a === b) return 1;
    if (String(band) === '24') { const d = Math.abs(a - b); return d < 5 ? ((5 - d) / 5) * 0.8 : 0; }
    return 0;
  }

  /* Pick a grid no finer than ~0.5 m, no bigger than 240 per side, and coarse enough for the work budget. */
  function planGrid(widthPx, heightPx, pxPerM, apBandCount, wallCount) {
    let cellPx = Math.max(0.5 * pxPerM, Math.max(widthPx, heightPx) / MAX_CELLS_PER_SIDE);
    for (;;) {
      const cols = Math.max(1, Math.ceil(widthPx / cellPx)), rows = Math.max(1, Math.ceil(heightPx / cellPx));
      if (cols * rows * Math.max(apBandCount, 1) * Math.max(wallCount, 1) <= WORK_BUDGET) return { cellPx, cols, rows };
      cellPx *= 1.25;
    }
  }

  /* Heat for every cell: bands[b] = best RSSI per band (null if no AP uses it), any = best over bands, counts = number of APs reaching overlapDbm
   * on their best band, and sinr[b] = best RSSI over (noise + the other APs on the same or an overlapping channel) when EVERY AP on that band has a
   * channel (null otherwise: nobody can say what interferes with what). Float32/Uint8 arrays, row-major. */
  function computeHeat(input) {
    const { width, height, pxPerM, walls, aps, exponent, freqMHz, materialLoss, overlapDbm } = input;
    const noise = { ...NOISE_DBM, ...(input.noise || {}) };
    const active = aps.filter((a) => a.on_24 || a.on_5 || a.on_6);
    const bandUsed = { 24: false, 5: false, 6: false };
    active.forEach((a) => ['24', '5', '6'].forEach((b) => { if (a['on_' + b]) bandUsed[b] = true; }));
    const usedCount = active.reduce((n, a) => n + ['24', '5', '6'].filter((b) => a['on_' + b]).length, 0);
    const grid = input.cellPx ? { cellPx: input.cellPx, cols: Math.ceil(width / input.cellPx), rows: Math.ceil(height / input.cellPx) } : planGrid(width, height, pxPerM, usedCount, walls.length);
    const { cellPx, cols, rows } = grid;
    const size = cols * rows;
    const bands = { 24: bandUsed[24] ? new Float32Array(size).fill(FLOOR_DBM) : null, 5: bandUsed[5] ? new Float32Array(size).fill(FLOOR_DBM) : null, 6: bandUsed[6] ? new Float32Array(size).fill(FLOOR_DBM) : null };
    const channelsKnown = {};
    ['24', '5', '6'].forEach((b) => { channelsKnown[b] = bandUsed[b] && active.filter((a) => a['on_' + b]).every((a) => a['channel_' + b]); });
    const sinr = { 24: channelsKnown[24] ? new Float32Array(size).fill(FLOOR_DBM) : null, 5: channelsKnown[5] ? new Float32Array(size).fill(FLOOR_DBM) : null, 6: channelsKnown[6] ? new Float32Array(size).fill(FLOOR_DBM) : null };
    const any = new Float32Array(size).fill(FLOOR_DBM);
    const counts = new Uint8Array(size);
    const ctx = { pxPerM, walls, exponent, freqMHz, materialLoss, clientHeightM: input.clientHeightM };
    const apBest = new Float32Array(active.length);
    const here = new Float32Array(active.length);
    for (let row = 0; row < rows; row += 1) {
      const y = (row + 0.5) * cellPx;
      for (let col = 0; col < cols; col += 1) {
        const x = (col + 0.5) * cellPx, cell = row * cols + col;
        apBest.fill(FLOOR_DBM);
        for (const b of ['24', '5', '6']) {
          if (!bandUsed[b]) continue;
          let best = FLOOR_DBM, bestIndex = -1;
          for (let i = 0; i < active.length; i += 1) {
            const ap = active[i];
            if (!ap['on_' + b]) { here[i] = FLOOR_DBM; continue; }
            const v = Math.max(rssiAt(ap, b, x, y, ctx), FLOOR_DBM);
            here[i] = v;
            if (v > best) { best = v; bestIndex = i; }
            if (v > apBest[i]) apBest[i] = v;
          }
          bands[b][cell] = best;
          if (channelsKnown[b] && bestIndex >= 0) {
            const bestChannel = active[bestIndex]['channel_' + b];
            let interference = 0;
            for (let i = 0; i < active.length; i += 1) {
              if (i === bestIndex || !active[i]['on_' + b] || here[i] <= FLOOR_DBM) continue;
              const f = overlapFactor(b, bestChannel, active[i]['channel_' + b]);
              if (f > 0) interference += f * mw(here[i]);
            }
            sinr[b][cell] = Math.max(best - dbmOf(interference + mw(noise[b])), FLOOR_DBM);
          }
        }
        let reach = 0, top = FLOOR_DBM;
        for (let i = 0; i < active.length; i += 1) {
          if (apBest[i] > top) top = apBest[i];
          if (apBest[i] >= overlapDbm) reach += 1;
        }
        any[cell] = top;
        counts[cell] = Math.min(reach, 255);
      }
    }
    return { cols, rows, cellPx, bands, any, counts, sinr, noise, channelsKnown };
  }

  function pointInPolygon(x, y, pts) {
    let inside = false;
    for (let i = 0, j = pts.length - 1; i < pts.length; j = i, i += 1) {
      const xi = pts[i][0], yi = pts[i][1], xj = pts[j][0], yj = pts[j][1];
      if ((yi > y) !== (yj > y) && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) inside = !inside;
    }
    return inside;
  }

  function layer(result, band) {
    if (band === 'any') return result.any;
    return result.bands[band] || null;   // null: nobody transmits on this band
  }

  /* The cells that count for a report: outside exclusion zones, and inside the coverage zones when there are any (else the whole plan). */
  function countedCells(result, zones) {
    const { cols, rows, cellPx } = result;
    const list = zones || [];
    const coverage = list.filter((z) => z.kind === 'coverage');
    const out = [];
    for (let row = 0; row < rows; row += 1) {
      const y = (row + 0.5) * cellPx;
      for (let col = 0; col < cols; col += 1) {
        const x = (col + 0.5) * cellPx;
        const inZone = list.map((z) => pointInPolygon(x, y, z.points));
        if (list.some((z, i) => z.kind === 'exclude' && inZone[i])) continue;
        if (coverage.length && !list.some((z, i) => z.kind === 'coverage' && inZone[i])) continue;
        out.push(row * cols + col);
      }
    }
    return out;
  }

  /* The weakest places: the lowest cells among the counted ones, at least `minSepCells` apart so one hole is reported once. Returns plan pixels and dBm. */
  function weakestSpots(result, zones, band, count, minSepCells) {
    const data = layer(result, band);
    if (!data) return [];
    const sep = Math.max(1, minSepCells || 6);
    const cells = countedCells(result, zones).map((cell) => ({ cell, v: data[cell] })).sort((a, b) => a.v - b.v || a.cell - b.cell);
    const picked = [];
    for (const c of cells) {
      if (picked.length >= count) break;
      const col = c.cell % result.cols, row = Math.floor(c.cell / result.cols);
      if (picked.some((p) => Math.max(Math.abs(p.col - col), Math.abs(p.row - row)) < sep)) continue;
      picked.push({ col, row, x: (col + 0.5) * result.cellPx, y: (row + 0.5) * result.cellPx, dbm: c.v });
    }
    return picked.map(({ x, y, dbm }) => ({ x, y, dbm }));
  }

  /* ---- channel plan ----------------------------------------------------------------------------------------------------------------- */

  /* Total interference cost of a channel assignment on one band: the sum over AP pairs of their mutual power (mW) times how much their channels overlap.
   * `weights[i][j]` is the pair's power; `assign[i]` the channel of AP i (null = unknown, the worst case). */
  function planCost(weights, assign, band) {
    let total = 0;
    for (let i = 0; i < assign.length; i += 1) for (let j = i + 1; j < assign.length; j += 1) total += weights[i][j] * overlapFactor(band, assign[i], assign[j]);
    return total;
  }

  /* Suggest channels for the APs on one band so that the APs which hear each other most strongly are on channels that do not collide.
   * Greedy (strongest-coupled first) then repeated single-AP improvement; deterministic. `input` is the computeHeat input plus `band` and `channels`. */
  function suggestChannels(input) {
    const band = String(input.band);
    const channels = input.channels && input.channels.length ? input.channels : CHANNELS[band];
    const list = input.aps.filter((a) => a['on_' + band]).slice().sort((a, b) => String(a.id).localeCompare(String(b.id)));
    const n = list.length;
    const ctx = { pxPerM: input.pxPerM, walls: input.walls, exponent: input.exponent, freqMHz: input.freqMHz, materialLoss: input.materialLoss, clientHeightM: input.clientHeightM };
    const floorDbm = input.hearDbm == null ? -90 : input.hearDbm;
    const weights = Array.from({ length: n }, () => new Array(n).fill(0));
    for (let i = 0; i < n; i += 1) for (let j = i + 1; j < n; j += 1) {
      const heard = Math.max(rssiAt(list[i], band, list[j].x, list[j].y, ctx), rssiAt(list[j], band, list[i].x, list[i].y, ctx));
      weights[i][j] = weights[j][i] = heard > floorDbm ? mw(heard) : 0;
    }
    const before = planCost(weights, list.map((a) => a['channel_' + band] || null), band);
    const assign = new Array(n).fill(null);
    const order = list.map((_, i) => i).sort((a, b) => weights[b].reduce((s, v) => s + v, 0) - weights[a].reduce((s, v) => s + v, 0) || a - b);
    const costOf = (i, ch) => { let t = 0; for (let j = 0; j < n; j += 1) if (j !== i && assign[j] != null) t += weights[i][j] * overlapFactor(band, ch, assign[j]); return t; };
    order.forEach((i) => {
      let best = channels[0], bestCost = Infinity;
      channels.forEach((ch) => { const c = costOf(i, ch); if (c < bestCost - 1e-18) { bestCost = c; best = ch; } });
      assign[i] = best;
    });
    for (let pass = 0; pass < 25; pass += 1) {
      let changed = false;
      order.forEach((i) => {
        const keep = costOf(i, assign[i]);
        let best = assign[i], bestCost = keep;
        channels.forEach((ch) => { const c = costOf(i, ch); if (c < bestCost - 1e-18) { bestCost = c; best = ch; } });
        if (best !== assign[i]) { assign[i] = best; changed = true; }
      });
      if (!changed) break;
    }
    const after = planCost(weights, assign, band);
    const assignment = {};
    list.forEach((a, i) => { assignment[a.id] = assign[i]; });
    return { band, assignment, before, after, changes: list.filter((a, i) => (a['channel_' + band] || null) !== assign[i]).map((a) => a.id), considered: n,
      improvementDb: before > 0 && after > 0 ? 10 * Math.log10(before / after) : (before > 0 ? Infinity : 0) };
  }

  /* ---- measured points and calibration ------------------------------------------------------------------------------------------------ */

  /* What the model predicts at a point on one band: the strongest AP there, plus the two numbers calibration needs (the constant part A of the
   * prediction, which does not depend on the exponent, and L = log10 of the distance). */
  function predictAt(input, band, x, y) {
    const ctx = { pxPerM: input.pxPerM, walls: input.walls, exponent: input.exponent, freqMHz: input.freqMHz, materialLoss: input.materialLoss, clientHeightM: input.clientHeightM };
    let best = null;
    input.aps.filter((a) => a['on_' + band]).forEach((ap) => {
      const v = rssiAt(ap, band, x, y, ctx);
      if (!best || v > best.dbm) {
        const dm = pathMetres(ap, x, y, ctx);
        const loss = wallLoss(ap.x, ap.y, x, y, ctx.walls, (m) => ctx.materialLoss(m, band));
        best = { dbm: v, apId: ap.id, A: ap['eirp_' + band] - fspl1m(freqMHz(input, band)) - loss, L: Math.log10(dm) };
      }
    });
    return best;
  }
  function freqMHz(input, band) { return input.freqMHz[band]; }

  const rmse = (values) => (values.length ? Math.sqrt(values.reduce((s, v) => s + v * v, 0) / values.length) : 0);

  /* Fit the path-loss exponent (and optionally a constant offset) to measured points: measured = A - 10 n L + c, linear in n and c. Returns null with a
   * reason when the points cannot support it (fewer than 3, or all at about the same distance). The exponent is kept within [1.5, 6]. */
  function fitModel(points, options) {
    const withOffset = Boolean(options && options.withOffset);
    const clean = (points || []).filter((p) => Number.isFinite(p.measured) && Number.isFinite(p.A) && Number.isFinite(p.L));
    if (clean.length < 3) return { ok: false, reason: 'Add at least 3 measurements, spread over different distances from the access points.', count: clean.length };
    const meanL = clean.reduce((s, p) => s + p.L, 0) / clean.length;
    const varL = clean.reduce((s, p) => s + (p.L - meanL) ** 2, 0) / clean.length;
    if (varL < 0.0025) return { ok: false, reason: 'The measurements are all at about the same distance from an access point, so the exponent cannot be told apart from an offset. Add some nearer and some farther.', count: clean.length };
    const y = clean.map((p) => p.measured - p.A);        // = -10 n L (+ c)
    let n, c = 0;
    if (withOffset) {
      const meanY = y.reduce((s, v) => s + v, 0) / y.length;
      const sxy = clean.reduce((s, p, i) => s + (p.L - meanL) * (y[i] - meanY), 0), sxx = clean.reduce((s, p) => s + (p.L - meanL) ** 2, 0);
      const slope = sxy / sxx;
      n = -slope / 10; c = meanY - slope * meanL;
    } else {
      const sLy = clean.reduce((s, p, i) => s + p.L * y[i], 0), sLL = clean.reduce((s, p) => s + p.L * p.L, 0);
      n = -sLy / (10 * sLL);
    }
    let clamped = false;
    if (n < 1.5 || n > 6) { n = Math.min(6, Math.max(1.5, n)); clamped = true; if (withOffset) c = y.reduce((s, v, i) => s + (v + 10 * n * clean[i].L), 0) / y.length; }
    const errBefore = clean.map((p) => p.measured - p.A);   // placeholder, replaced below by the caller's own exponent
    return { ok: true, exponent: n, offset: c, clamped, count: clean.length, withOffset,
      rmseAfter: rmse(clean.map((p, i) => y[i] + 10 * n * p.L - c)), points: clean, errBefore };
  }

  /* Calibrate from measurements: for each measurement predict at its position, then fit. `measurements` = [{x, y, band, dbm}]. */
  function calibrate(input, measurements, options) {
    const rows = [], points = [];
    (measurements || []).forEach((m) => {
      const p = predictAt(input, String(m.band), m.x, m.y);
      if (!p) { rows.push({ ...m, predicted: null, error: null }); return; }
      rows.push({ ...m, predicted: p.dbm, error: m.dbm - p.dbm, apId: p.apId });
      points.push({ measured: m.dbm, A: p.A, L: p.L });
    });
    const fit = fitModel(points, options);
    const errors = rows.filter((r) => r.error != null).map((r) => r.error);
    return { rows, fit, rmseBefore: rmse(errors), meanError: errors.length ? errors.reduce((s, v) => s + v, 0) / errors.length : 0 };
  }

  /* Coverage report. Each coverage zone: share of its cells at or above its own target on its own band.
   * "overall" covers the plan outside exclusion zones: inside the coverage zones when there are any,
   * otherwise the whole plan, against `defaultTarget` on the chosen band. */
  function zoneStats(result, zones, defaultTarget, band) {
    const { cols, rows, cellPx } = result;
    const stats = (zones || []).map((z) => ({ id: z.id, name: z.name, kind: z.kind, band: z.band, target: z.min_rssi, cells: 0, pass: 0, worst: Infinity, passPct: 0 }));
    const overall = { cells: 0, pass: 0, worst: Infinity, passPct: 0, target: defaultTarget, band };
    const coverage = (zones || []).filter((z) => z.kind === 'coverage');
    for (let row = 0; row < rows; row += 1) {
      const y = (row + 0.5) * cellPx;
      for (let col = 0; col < cols; col += 1) {
        const x = (col + 0.5) * cellPx, cell = row * cols + col;
        const inZone = (zones || []).map((z) => pointInPolygon(x, y, z.points));
        stats.forEach((s, i) => {
          if (!inZone[i] || s.kind !== 'coverage') return;
          const data = layer(result, s.band);
          const v = data ? data[cell] : FLOOR_DBM;
          s.cells += 1;
          if (v >= s.target) s.pass += 1;
          if (v < s.worst) s.worst = v;
        });
        const excluded = (zones || []).some((z, i) => z.kind === 'exclude' && inZone[i]);
        const counted = !excluded && (coverage.length === 0 || (zones || []).some((z, i) => z.kind === 'coverage' && inZone[i]));
        if (counted) {
          const data = layer(result, band);
          const v = data ? data[cell] : FLOOR_DBM;
          overall.cells += 1;
          if (v >= defaultTarget) overall.pass += 1;
          if (v < overall.worst) overall.worst = v;
        }
      }
    }
    [...stats, overall].forEach((s) => {
      s.passPct = s.cells ? (100 * s.pass) / s.cells : 0;
      if (!Number.isFinite(s.worst)) s.worst = null;
    });
    return { zones: stats.filter((s) => s.kind === 'coverage'), overall };
  }

  /* Signal colour ramp: strong = green through yellow/orange to red, transparent below -90. */
  const STOPS = [[-45, [30, 180, 90, 190]], [-55, [90, 200, 70, 190]], [-65, [200, 210, 60, 190]], [-72, [245, 190, 60, 190]], [-80, [240, 120, 60, 185]], [-88, [220, 60, 70, 170]], [-95, [120, 40, 90, 90]]];
  function rampRGBA(dbm) {
    if (!Number.isFinite(dbm) || dbm <= -100) return [0, 0, 0, 0];
    if (dbm >= STOPS[0][0]) return STOPS[0][1].slice();
    for (let i = 1; i < STOPS.length; i += 1) {
      if (dbm >= STOPS[i][0]) {
        const [d0, c0] = STOPS[i - 1], [d1, c1] = STOPS[i], f = (dbm - d1) / (d0 - d1);
        return c1.map((v, k) => Math.round(v + (c0[k] - v) * f));
      }
    }
    return [0, 0, 0, Math.max(0, Math.round(90 * (dbm + 100) / 5))];
  }

  /* Colours for a signal-to-noise (or signal-to-interference-plus-noise) ratio in dB: 30+ green, 20 yellow, 10 orange, below 5 red. */
  const SNR_STOPS = [[35, [30, 180, 90, 190]], [25, [110, 205, 70, 190]], [20, [210, 215, 60, 190]], [15, [245, 190, 60, 190]], [10, [240, 120, 60, 185]], [5, [220, 60, 70, 170]]];
  function snrRGBA(db) {
    if (!Number.isFinite(db) || db <= 0) return [0, 0, 0, 0];
    if (db >= SNR_STOPS[0][0]) return SNR_STOPS[0][1].slice();
    for (let i = 1; i < SNR_STOPS.length; i += 1) {
      if (db >= SNR_STOPS[i][0]) {
        const [d0, c0] = SNR_STOPS[i - 1], [d1, c1] = SNR_STOPS[i], f = (db - d1) / (d0 - d1);
        return c1.map((v, k) => Math.round(v + (c0[k] - v) * f));
      }
    }
    return [220, 60, 70, Math.max(40, Math.round(170 * (db / 5)))];
  }

  /* RGBA pixels (cols x rows) for a display mode: 'signal', 'coverage' (pass/fail vs target), 'overlap', 'snr' (signal minus the noise floor of the band) or
   * 'sinr' (needs a channel on every AP of the band; all transparent otherwise). */
  function toPixels(result, mode, band, target) {
    const out = new Uint8ClampedArray(result.cols * result.rows * 4);
    const data = mode === 'sinr' ? (band === 'any' ? null : result.sinr && result.sinr[band]) : layer(result, band);
    const noise = band === 'any' ? Math.max(...Object.values(result.noise || NOISE_DBM)) : ((result.noise || NOISE_DBM)[band]);
    for (let cell = 0; cell < result.cols * result.rows; cell += 1) {
      let c;
      const v = data ? data[cell] : FLOOR_DBM;
      if (mode === 'snr') c = v <= FLOOR_DBM ? [0, 0, 0, 0] : snrRGBA(v - noise);
      else if (mode === 'sinr') c = v <= FLOOR_DBM ? [0, 0, 0, 0] : snrRGBA(v);
      else if (mode === 'coverage') c = v >= target ? [60, 190, 110, 150] : [225, 70, 80, 150];
      else if (mode === 'overlap') { const n = result.counts[cell]; c = n === 0 ? [225, 70, 80, 150] : n === 1 ? [240, 190, 70, 150] : n === 2 ? [90, 200, 110, 150] : [40, 150, 220, 160]; }
      else c = rampRGBA(v);
      out.set(c, cell * 4);
    }
    return out;
  }

  return { FLOOR_DBM, NOISE_DBM, CHANNELS, CLIENT_HEIGHT_M, fspl1m, crosses, wallLoss, pathMetres, rssiAt, overlapFactor, planGrid, computeHeat, pointInPolygon, countedCells, weakestSpots, zoneStats, planCost, suggestChannels, predictAt, fitModel, calibrate, rampRGBA, snrRGBA, toPixels };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = RFModel;
