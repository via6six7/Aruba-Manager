/* The heat-map report: one self-contained HTML document (no script, inline styles, the heat-map picture as a data URL) that opens in any browser and prints
 * to PDF from there. Pure: it takes plain data and returns a string. EVERY value is HTML-escaped, and the picture is accepted only if it is a PNG data URL.
 * What the report claims is limited to what the page knows: a prediction, the assumptions behind it, and measurements if somebody typed some in.
 */
const HeatReport = (() => {
  'use strict';

  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ESC[c]);
  const PNG_URL = /^data:image\/png;base64,[A-Za-z0-9+/=]+$/;
  const BAND = { 24: '2.4 GHz', 5: '5 GHz', 6: '6 GHz', any: 'any band' };
  const num = (v, d = 1) => (Number.isFinite(Number(v)) ? Number(v).toFixed(d) : '—');

  /* Bill of materials: the access points on the plan grouped by model. A planned AP whose model is not chosen yet is counted as such, never guessed. */
  function billOfMaterials(aps) {
    const counts = new Map();
    (aps || []).forEach((ap) => {
      const key = ap.model ? String(ap.model) : 'Planned (model not chosen)';
      counts.set(key, (counts.get(key) || 0) + 1);
    });
    return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([model, count]) => ({ model, count }));
  }

  function table(headers, rows) {
    const head = `<tr>${headers.map((h) => `<th>${esc(h)}</th>`).join('')}</tr>`;
    const body = rows.map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('');
    return `<table>${head}${body}</table>`;
  }

  function radios(ap) {
    return ['24', '5', '6'].filter((b) => ap['on_' + b]).map((b) => `${BAND[b]}${ap['channel_' + b] ? ` ch ${ap['channel_' + b]}` : ''} @ ${num(ap['eirp_' + b], 0)} dBm`).join('; ') || 'no radio on';
  }

  const CSS = 'body{font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;color:#13202f;max-width:960px;margin:2rem auto;padding:0 1rem}h1{font-size:1.5rem;margin:0 0 .2rem}h2{font-size:1.1rem;margin:1.6rem 0 .4rem;border-bottom:1px solid #c9d4df;padding-bottom:.2rem}'
    + 'table{border-collapse:collapse;width:100%;margin:.4rem 0}th,td{border:1px solid #c9d4df;padding:.3rem .5rem;text-align:left;vertical-align:top}th{background:#eef3f8}.muted{color:#5b6b7b}.note{background:#fff7e0;border:1px solid #ecd48a;padding:.6rem .8rem;border-radius:6px}img{max-width:100%;border:1px solid #c9d4df}@media print{body{margin:0}}';

  function build(d) {
    const parts = [];
    parts.push(`<h1>${esc(d.title || 'Wi-Fi coverage plan')}</h1>`);
    parts.push(`<p class="muted">${esc(d.where || '')}${d.where ? ' · ' : ''}Generated ${esc(d.generated || '')}</p>`);
    parts.push(`<p class="note"><strong>A planning estimate, not a survey.</strong> ${esc(d.notice || '')}</p>`);

    parts.push(`<h2>${esc(d.layerLabel || 'Heat map')}</h2>`);
    if (d.imageDataUrl && PNG_URL.test(d.imageDataUrl)) parts.push(`<img alt="Heat map: ${esc(d.layerLabel || '')}" src="${d.imageDataUrl}">`);
    else parts.push('<p class="muted">No picture was attached.</p>');
    parts.push(`<p class="muted">Layer: ${esc(d.layerLabel || '')} on ${esc(BAND[d.band] || d.band || '')}; target ${esc(num(d.target, 0))} dBm; scale ${esc(num(d.pxPerM, 2))} px per metre.</p>`);

    const rows = [];
    if (d.overall) rows.push([d.overallLabel || 'Whole plan', `${num(d.overall.passPct, 0)}%`, `${num(d.overall.target, 0)} dBm`, BAND[d.overall.band] || '—', d.overall.worst == null ? '—' : `${num(d.overall.worst, 0)} dBm`]);
    (d.zones || []).forEach((z) => rows.push([z.name, `${num(z.passPct, 0)}%`, `${num(z.target, 0)} dBm`, BAND[z.band] || '—', z.worst == null ? '—' : `${num(z.worst, 0)} dBm`]));
    parts.push('<h2>Coverage against the targets</h2>');
    parts.push(rows.length ? table(['Area', 'Meets target', 'Target', 'Band', 'Weakest spot'], rows) : '<p class="muted">No coverage figures yet.</p>');

    if ((d.weakest || []).length) {
      parts.push('<h2>Weakest places</h2>');
      parts.push(table(['#', 'Position (m from the top-left corner)', 'Predicted'], d.weakest.map((w, i) => [i + 1, `${num(w.xm, 1)}, ${num(w.ym, 1)}`, `${num(w.dbm, 0)} dBm`])));
    }

    parts.push('<h2>Access points</h2>');
    const aps = d.aps || [];
    parts.push(aps.length ? table(['Label', 'Linked to inventory', 'Model', 'Mounting height', 'Radios (channel, power)'], aps.map((a) => [a.label, a.linked ? 'yes' : 'planned only', a.model || '—', a.height_m ? `${num(a.height_m, 1)} m` : 'not stated', radios(a)])) : '<p class="muted">None placed.</p>');
    parts.push('<h2>Bill of materials</h2>');
    parts.push(table(['Model', 'Quantity'], billOfMaterials(aps).map((b) => [b.model, b.count])));

    parts.push('<h2>Assumptions</h2>');
    parts.push(table(['Setting', 'Value'], [
      ['Path-loss exponent', num(d.exponent, 2) + (d.calibration && d.calibration.applied ? ' (calibrated from measurements)' : '')],
      ['Noise floor', Object.entries(d.noise || {}).map(([b, v]) => `${BAND[b]} ${num(v, 0)} dBm`).join(', ') || '—'],
      ['Client height', `${num(d.clientHeightM, 1)} m`],
      ...(d.materials || []).map((m) => [`Wall: ${m.label}`, `${num(m.loss[24], 0)} / ${num(m.loss[5], 0)} / ${num(m.loss[6], 0)} dB (2.4 / 5 / 6 GHz)`]),
    ]));

    if ((d.measurements || []).length) {
      parts.push('<h2>Measurements and the model</h2>');
      parts.push(table(['Note', 'Band', 'Measured', 'Predicted', 'Error'], d.measurements.map((m) => [m.note || '', BAND[m.band] || m.band, `${num(m.dbm, 0)} dBm`, m.predicted == null ? 'no AP on this band' : `${num(m.predicted, 0)} dBm`, m.error == null ? '—' : `${m.error >= 0 ? '+' : ''}${num(m.error, 1)} dB`])));
      if (d.calibration && d.calibration.fit && d.calibration.fit.ok) {
        const f = d.calibration.fit;
        parts.push(`<p>A fit to ${esc(f.count)} measurements gives a path-loss exponent of <strong>${esc(num(f.exponent, 2))}</strong>${f.withOffset ? ` and an offset of ${esc(num(f.offset, 1))} dB` : ''}; the root-mean-square error goes from ${esc(num(d.calibration.rmseBefore, 1))} dB to ${esc(num(f.rmseAfter, 1))} dB.</p>`);
      }
    }
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(d.title || 'Wi-Fi coverage plan')}</title><style>${CSS}</style></head><body>${parts.join('\n')}</body></html>`;
  }

  return { esc, billOfMaterials, build };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = HeatReport;
