/* Access point icons for the floor plan: one vector picture per kind of access point, chosen from the platform catalog's own form factor of the model.
 *
 * Nothing here is a vendor image: every icon is drawn with canvas paths in a 24-unit square (a disc of radius 12 with a white glyph in it), so it stays sharp at any
 * zoom, in the exported PNG and in the report. The mapping from the catalog's `form_factor` to a picture is data the server also sends (`icon` on every entry of
 * `ap_models`); a test checks that the two agree for every model. Pure functions plus drawing on a context passed in; no DOM access.
 */
const ApIcons = (() => {
  'use strict';

  /* The families, in the order the legend shows them. `formFactors` are the catalog values that use the picture. */
  const FAMILIES = [
    { key: 'ceiling', label: 'Ceiling or wall-mount unit', formFactors: ['indoor'] },
    { key: 'wallplate', label: 'Wall plate (hospitality)', formFactors: ['hospitality'] },
    { key: 'remote', label: 'Remote / desktop unit', formFactors: ['remote'] },
    { key: 'outdoor', label: 'Outdoor unit', formFactors: ['outdoor'] },
    { key: 'rugged', label: 'Hardened (rugged) unit', formFactors: ['hardened', 'hardened-indoor', 'hardened-outdoor'] },
    { key: 'hazardous', label: 'Hazardous-location unit', formFactors: ['hazardous-location'] },
    { key: 'bridge', label: 'Outdoor bridge', formFactors: ['outdoor-bridge'] },
    { key: 'generic', label: 'Model not stated', formFactors: [] },
  ];
  const KEYS = FAMILIES.map((f) => f.key);

  function familyOf(formFactor) {
    const wanted = String(formFactor == null ? '' : formFactor).trim().toLowerCase();
    const hit = FAMILIES.find((f) => f.formFactors.includes(wanted));
    return hit ? hit.key : 'generic';
  }

  const familyLabel = (key) => (FAMILIES.find((f) => f.key === key) || FAMILIES[FAMILIES.length - 1]).label;

  /* The colours: a disc that is blue when a radio is on and grey when none is; a green ring for an AP linked to the inventory, white for a planned one. */
  const COLOURS = { on: '#2f8fe0', off: '#6c7a8a', linked: '#50d49c', planned: '#ffffff', glyph: '#ffffff', selected: '#f0c45f' };

  /* Glyphs are drawn around (0, 0) inside a circle of radius 8, with the current stroke and fill styles already set (white, round caps). */
  const GLYPHS = {
    ceiling(c) { // a puck seen from the side with two signal arcs over it
      c.beginPath(); c.ellipse(0, 4.4, 7, 2.6, 0, 0, Math.PI * 2); c.fill();
      c.beginPath(); c.arc(0, 1.2, 3.4, Math.PI * 1.15, Math.PI * 1.85); c.stroke();
      c.beginPath(); c.arc(0, 1.2, 6.4, Math.PI * 1.2, Math.PI * 1.8); c.stroke();
    },
    wallplate(c) { // a wall plate with its LED and two sockets
      c.beginPath(); roundRect(c, -7, -5, 14, 10, 2); c.stroke();
      c.beginPath(); c.arc(4, -2, 0.9, 0, Math.PI * 2); c.fill();
      c.fillRect(-4.6, 0.8, 3, 2.4); c.fillRect(1.6, 0.8, 3, 2.4);
    },
    remote(c) { // a small desktop box with one antenna
      c.beginPath(); roundRect(c, -6.5, -1, 13, 7, 1.6); c.stroke();
      c.beginPath(); c.moveTo(3.5, -1); c.lineTo(3.5, -7); c.stroke();
      c.beginPath(); c.arc(-3.2, 2.5, 0.9, 0, Math.PI * 2); c.fill();
    },
    outdoor(c) { // a weatherproof box with two antennas and a bracket
      c.beginPath(); roundRect(c, -6, -2, 12, 8, 1.4); c.stroke();
      c.beginPath(); c.moveTo(-3, -2); c.lineTo(-3, -8); c.moveTo(3, -2); c.lineTo(3, -8); c.stroke();
      c.beginPath(); c.arc(0, 2, 1, 0, Math.PI * 2); c.fill();
    },
    rugged(c) { // a hardened enclosure with its four bolts
      c.beginPath(); roundRect(c, -6.5, -6.5, 13, 13, 2.2); c.stroke();
      [[-4.2, -4.2], [4.2, -4.2], [-4.2, 4.2], [4.2, 4.2]].forEach(([x, y]) => { c.beginPath(); c.arc(x, y, 0.9, 0, Math.PI * 2); c.fill(); });
      c.beginPath(); c.arc(0, 0, 1.6, 0, Math.PI * 2); c.fill();
    },
    hazardous(c) { // a warning triangle with an exclamation mark
      c.beginPath(); c.moveTo(0, -7); c.lineTo(7.2, 5.6); c.lineTo(-7.2, 5.6); c.closePath(); c.stroke();
      c.beginPath(); c.moveTo(0, -2.2); c.lineTo(0, 1.8); c.stroke();
      c.beginPath(); c.arc(0, 3.9, 0.85, 0, Math.PI * 2); c.fill();
    },
    bridge(c) { // a dish with its feed and a mast
      c.beginPath(); c.arc(1.5, 0, 6, Math.PI / 2, Math.PI * 1.5); c.stroke();
      c.beginPath(); c.moveTo(1.5, 0); c.lineTo(7.2, 0); c.stroke();
      c.beginPath(); c.moveTo(-1, 6); c.lineTo(-1, 8); c.moveTo(-3.6, 8); c.lineTo(1.6, 8); c.stroke();
    },
    generic(c) { // the plain Wi-Fi fan
      c.beginPath(); c.arc(0, 4.6, 1.3, 0, Math.PI * 2); c.fill();
      c.beginPath(); c.arc(0, 4.6, 4.4, Math.PI * 1.22, Math.PI * 1.78); c.stroke();
      c.beginPath(); c.arc(0, 4.6, 8, Math.PI * 1.25, Math.PI * 1.75); c.stroke();
    },
  };

  function roundRect(c, x, y, w, h, r) {
    c.moveTo(x + r, y);
    c.lineTo(x + w - r, y); c.arcTo(x + w, y, x + w, y + r, r);
    c.lineTo(x + w, y + h - r); c.arcTo(x + w, y + h, x + w - r, y + h, r);
    c.lineTo(x + r, y + h); c.arcTo(x, y + h, x, y + h - r, r);
    c.lineTo(x, y + r); c.arcTo(x, y, x + r, y, r);
    c.closePath();
  }

  /* Draw one icon centred on (x, y) with the disc radius `radius` (in the context's own units). opts: on (a radio is on), linked (in the inventory), selected. */
  function draw(ctx, family, x, y, radius, opts) {
    const o = opts || {};
    const glyph = GLYPHS[KEYS.includes(family) ? family : 'generic'];
    const k = radius / 12;
    ctx.save();
    ctx.translate(x, y);
    ctx.scale(k, k);
    if (o.selected) { // a halo, so the selected AP stands out on any plan
      ctx.beginPath(); ctx.arc(0, 0, 15.5, 0, Math.PI * 2);
      ctx.lineWidth = 2.4; ctx.strokeStyle = COLOURS.selected; ctx.stroke();
    }
    ctx.beginPath(); ctx.arc(0, 0, 12, 0, Math.PI * 2);
    ctx.fillStyle = o.on === false ? COLOURS.off : COLOURS.on; ctx.fill();
    ctx.lineWidth = 2; ctx.strokeStyle = o.linked ? COLOURS.linked : COLOURS.planned; ctx.stroke();
    ctx.strokeStyle = COLOURS.glyph; ctx.fillStyle = COLOURS.glyph; ctx.lineWidth = 1.5; ctx.lineCap = 'round'; ctx.lineJoin = 'round';
    glyph(ctx);
    ctx.restore();
  }

  /* A small canvas element showing one icon (for the legend and the inspector). `document` is only touched here. */
  function swatch(family, size, opts) {
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = size;
    canvas.className = 'fp-ap-swatch';
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', familyLabel(family));
    draw(canvas.getContext('2d'), family, size / 2, size / 2, size / 2 - 3, opts);
    return canvas;
  }

  return { FAMILIES, KEYS, COLOURS, familyOf, familyLabel, draw, swatch };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = ApIcons;
