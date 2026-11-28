/* RF planning model for the floor-plan heat map. Pure functions: no DOM, no network.
 *
 * Planning estimate only: free-space loss at 1 m, a log-distance falloff, and a loss per wall crossed.
 * It ignores furniture, people, ceilings/floors, interference/noise and antenna patterns. The numbers
 * come from the server (GET /api/v1/rf/model) so there is one source of truth; this file only does maths.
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

  /* RSSI (dBm) a 0 dBi client would see at (x, y) from one AP on one band. */
  function rssiAt(ap, band, x, y, ctx) {
    const eirp = ap['eirp_' + band];
    const dm = Math.max(Math.hypot(x - ap.x, y - ap.y) / ctx.pxPerM, 1);
    const loss = wallLoss(ap.x, ap.y, x, y, ctx.walls, (m) => ctx.materialLoss(m, band));
    return eirp - fspl1m(ctx.freqMHz[band]) - 10 * ctx.exponent * Math.log10(dm) - loss;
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

  /* Heat for every cell: bands[b] = best RSSI per band (null if no AP uses it), any = best over bands, and
   * counts = number of APs reaching overlapDbm on their best band. Float32/Uint8 arrays, row-major. */
  function computeHeat(input) {
    const { width, height, pxPerM, walls, aps, exponent, freqMHz, materialLoss, overlapDbm } = input;
    const active = aps.filter((a) => a.on_24 || a.on_5 || a.on_6);
    const bandUsed = { 24: false, 5: false, 6: false };
    active.forEach((a) => ['24', '5', '6'].forEach((b) => { if (a['on_' + b]) bandUsed[b] = true; }));
    const usedCount = active.reduce((n, a) => n + ['24', '5', '6'].filter((b) => a['on_' + b]).length, 0);
    const grid = input.cellPx ? { cellPx: input.cellPx, cols: Math.ceil(width / input.cellPx), rows: Math.ceil(height / input.cellPx) } : planGrid(width, height, pxPerM, usedCount, walls.length);
    const { cellPx, cols, rows } = grid;
    const size = cols * rows;
    const bands = { 24: bandUsed[24] ? new Float32Array(size).fill(FLOOR_DBM) : null, 5: bandUsed[5] ? new Float32Array(size).fill(FLOOR_DBM) : null, 6: bandUsed[6] ? new Float32Array(size).fill(FLOOR_DBM) : null };
    const any = new Float32Array(size).fill(FLOOR_DBM);
    const counts = new Uint8Array(size);
    const ctx = { pxPerM, walls, exponent, freqMHz, materialLoss };
    for (let row = 0; row < rows; row += 1) {
      const y = (row + 0.5) * cellPx;
      for (let col = 0; col < cols; col += 1) {
        const x = (col + 0.5) * cellPx, cell = row * cols + col;
        let reach = 0;
        for (let i = 0; i < active.length; i += 1) {
          const ap = active[i];
          let apBest = FLOOR_DBM;
          for (const b of ['24', '5', '6']) {
            if (!ap['on_' + b]) continue;
            const v = Math.max(rssiAt(ap, b, x, y, ctx), FLOOR_DBM);
            if (v > bands[b][cell]) bands[b][cell] = v;
            if (v > apBest) apBest = v;
          }
          if (apBest > any[cell]) any[cell] = apBest;
          if (apBest >= overlapDbm) reach += 1;
        }
        counts[cell] = Math.min(reach, 255);
      }
    }
    return { cols, rows, cellPx, bands, any, counts };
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

  /* RGBA pixels (cols x rows) for a display mode: 'signal', 'coverage' (pass/fail vs target) or 'overlap'. */
  function toPixels(result, mode, band, target) {
    const out = new Uint8ClampedArray(result.cols * result.rows * 4);
    const data = layer(result, band);
    for (let cell = 0; cell < result.cols * result.rows; cell += 1) {
      let c;
      const v = data ? data[cell] : FLOOR_DBM;
      if (mode === 'coverage') c = v >= target ? [60, 190, 110, 150] : [225, 70, 80, 150];
      else if (mode === 'overlap') { const n = result.counts[cell]; c = n === 0 ? [225, 70, 80, 150] : n === 1 ? [240, 190, 70, 150] : n === 2 ? [90, 200, 110, 150] : [40, 150, 220, 160]; }
      else c = rampRGBA(v);
      out.set(c, cell * 4);
    }
    return out;
  }

  return { FLOOR_DBM, fspl1m, crosses, wallLoss, rssiAt, planGrid, computeHeat, pointInPolygon, zoneStats, rampRGBA, toPixels };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = RFModel;
