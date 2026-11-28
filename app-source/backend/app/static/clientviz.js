/* Visual overview of the clients an AP reported (Guests & Clients page). Loaded before netservices.js, which owns the page.
 * The first half is pure (counting and bucketing, tested under node); the second half builds DOM nodes with textContent only.
 *
 * What is NOT guessed: the Signal and Speed columns of `show clients` are shown as the AP printed them, because their units have not been
 * confirmed. A signal bucket is only drawn from words the AP printed ("47(good)") or from a negative number (dBm convention); anything else
 * is counted as "not rated" instead of being coloured as if it were known.
 */
const ClientViz = (() => {
  'use strict';
  const TOP = 6;
  const QUALITY = [
    { key: 'strong', label: 'Strong', cls: 'q-strong' },
    { key: 'good', label: 'Good', cls: 'q-good' },
    { key: 'fair', label: 'Fair', cls: 'q-fair' },
    { key: 'weak', label: 'Weak', cls: 'q-weak' },
    { key: 'unrated', label: 'Not rated', cls: 'q-unrated' },
  ];

  function osFamily(text) {
    const t = String(text == null ? '' : text).toLowerCase();
    if (!t.trim()) return 'Unknown';
    if (/iphone|ipad|ipod|\bios\b|ipados/.test(t)) return 'iOS';
    if (/mac\s?os|macbook|\bosx\b|\bmac\b|darwin|apple/.test(t)) return 'macOS';
    if (/android/.test(t)) return 'Android';
    if (/chrome\s?os|chromebook/.test(t)) return 'ChromeOS';
    if (/windows|\bwin\d|microsoft/.test(t)) return 'Windows';
    if (/linux|ubuntu|debian|fedora|centos|unix|\bbsd\b/.test(t)) return 'Linux';
    return 'Other';
  }

  /* "excellent|good|fair|poor|weak" from the AP's own word, else dBm buckets for a negative number, else unrated. */
  function signalBucket(row) {
    const raw = String(row.signal == null ? '' : row.signal).toLowerCase();
    if (/excellent|strong/.test(raw)) return 'strong';
    if (/good/.test(raw)) return 'good';
    if (/fair|medium|average/.test(raw)) return 'fair';
    if (/poor|weak|bad/.test(raw)) return 'weak';
    const n = typeof row.signal_number === 'number' ? row.signal_number : parseFloat(raw);
    if (Number.isFinite(n) && n < 0 && n > -120 && /dbm|^-/.test(raw.trim() || String(n))) {
      if (n >= -60) return 'strong';
      if (n >= -70) return 'good';
      if (n >= -80) return 'fair';
      return 'weak';
    }
    return 'unrated';
  }

  function tally(rows, pick, empty) {
    const counts = new Map();
    rows.forEach((r) => {
      const v = String(pick(r) == null ? '' : pick(r)).trim() || empty;
      counts.set(v, (counts.get(v) || 0) + 1);
    });
    return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }

  /* Top N, with the rest folded into "N others" so a long tail never makes a chart unreadable. */
  function topWithOthers(entries, limit = TOP) {
    if (entries.length <= limit) return entries;
    const head = entries.slice(0, limit - 1);
    const rest = entries.slice(limit - 1);
    return [...head, [`${rest.length} others`, rest.reduce((n, e) => n + e[1], 0)]];
  }

  function summarize(rows) {
    const list = Array.isArray(rows) ? rows : [];
    const quality = new Map(QUALITY.map((q) => [q.key, 0]));
    list.forEach((r) => quality.set(signalBucket(r), quality.get(signalBucket(r)) + 1));
    return {
      total: list.length,
      ssids: topWithOthers(tally(list, (r) => r.essid, '(no SSID)')),
      aps: topWithOthers(tally(list, (r) => r.ap, '(unknown AP)')),
      systems: topWithOthers(tally(list, (r) => osFamily(r.os), 'Unknown')),
      channels: topWithOthers(tally(list, (r) => r.channel, '(not stated)'), 8),
      quality: QUALITY.map((q) => ({ ...q, count: quality.get(q.key) })),
    };
  }

  function search(rows, needle) {
    const n = String(needle || '').trim().toLowerCase();
    return n ? rows.filter((r) => Object.values(r).some((v) => String(v).toLowerCase().includes(n))) : rows;
  }

  /* ---------------------------------------------------------------------------------------------- DOM */
  const SVG = 'http://www.w3.org/2000/svg';
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

  function card(title, hint) {
    const c = el('section', 'cv-card');
    c.append(el('h3', null, title));
    if (hint) c.append(el('p', 'cv-hint', hint));
    return c;
  }

  function donut(entries, total) {
    const wrap = el('div', 'cv-donut-wrap');
    const svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('viewBox', '0 0 120 120');
    svg.setAttribute('class', 'cv-donut');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', entries.map(([n, c]) => `${n}: ${c}`).join(', ') || 'no data');
    const R = 46, C = 2 * Math.PI * R;
    const track = document.createElementNS(SVG, 'circle');
    ['cx', 'cy'].forEach((a) => track.setAttribute(a, '60'));
    track.setAttribute('r', String(R)); track.setAttribute('class', 'cv-donut-track'); track.setAttribute('fill', 'none');
    svg.append(track);
    let offset = 0;
    entries.forEach(([, count], i) => {
      const seg = document.createElementNS(SVG, 'circle');
      ['cx', 'cy'].forEach((a) => seg.setAttribute(a, '60'));
      const len = total ? (count / total) * C : 0;
      seg.setAttribute('r', String(R)); seg.setAttribute('fill', 'none');
      seg.setAttribute('class', `cv-donut-seg cv-c${i % 8}`);
      seg.setAttribute('stroke-dasharray', `${len} ${C - len}`);
      seg.setAttribute('stroke-dashoffset', String(-offset));
      seg.setAttribute('transform', 'rotate(-90 60 60)');
      svg.append(seg);
      offset += len;
    });
    const mid = document.createElementNS(SVG, 'text');
    mid.setAttribute('x', '60'); mid.setAttribute('y', '66'); mid.setAttribute('text-anchor', 'middle'); mid.setAttribute('class', 'cv-donut-total');
    mid.textContent = String(total);
    svg.append(mid);
    const legend = el('ul', 'cv-legend');
    entries.forEach(([name, count], i) => {
      const li = el('li');
      li.append(el('span', `cv-dot cv-c${i % 8}`), el('span', 'cv-legend-name', name), el('strong', null, String(count)));
      legend.append(li);
    });
    wrap.append(svg, legend);
    return wrap;
  }

  function bars(entries, total, classFor) {
    const list = el('ul', 'cv-bars');
    const max = Math.max(1, ...entries.map((e) => e[1]));
    entries.forEach(([name, count], i) => {
      const li = el('li');
      const label = el('span', 'cv-bar-name', name);
      label.title = name;
      const track = el('span', 'cv-bar-track');
      const fill = el('span', `cv-bar-fill ${classFor ? classFor(name, i) : `cv-c${i % 8}`}`);
      fill.style.width = `${Math.max(3, Math.round((count / max) * 100))}%`;
      track.append(fill);
      li.append(label, track, el('strong', null, total ? `${count} · ${Math.round((count / total) * 100)}%` : String(count)));
      list.append(li);
    });
    return list;
  }

  function signalBars(bucket) {
    const n = { strong: 4, good: 3, fair: 2, weak: 1, unrated: 0 }[bucket];
    const box = el('span', `cv-signal q-${bucket}`);
    box.setAttribute('role', 'img');
    box.setAttribute('aria-label', `Signal: ${bucket === 'unrated' ? 'not rated' : bucket}`);
    for (let i = 1; i <= 4; i += 1) box.append(el('i', i <= n ? 'on' : ''));
    return box;
  }

  function clientCard(r) {
    const family = osFamily(r.os);
    const c = el('article', 'cv-client');
    const head = el('div', 'cv-client-head');
    head.append(el('span', `cv-os cv-os-${family.toLowerCase()}`, family === 'Unknown' ? '?' : family.slice(0, 2)), el('strong', null, r.name || r.mac || 'Unnamed client'));
    c.append(head);
    const rows = [['MAC', r.mac], ['IP', r.ip], ['SSID', r.essid], ['AP', r.ap], ['Channel', r.channel], ['Role', r.role]].filter(([, v]) => v);
    const dl = el('dl');
    rows.forEach(([k, v]) => { dl.append(el('dt', null, k), el('dd', null, String(v))); });
    c.append(dl);
    const foot = el('div', 'cv-client-foot');
    foot.append(signalBars(signalBucket(r)), el('span', 'cv-raw', `Signal ${r.signal || '—'}`), el('span', 'cv-raw', `Speed ${r.speed || '—'}`));
    c.append(foot);
    return c;
  }

  /* panel: the element to append into; rows: parsed client rows; opts.filter/opts.onFilter keep the search box in step with the list view. */
  function render(panel, rows, opts = {}) {
    const s = summarize(rows);
    const grid = el('div', 'cv-grid');
    const a = card('Clients by SSID', 'Which wireless networks people are using.');
    a.append(donut(s.ssids, s.total));
    const b = card('Clients per access point', 'Where the load is.');
    b.append(bars(s.aps, s.total));
    const c = card('Devices', 'The operating system the AP reported, grouped.');
    c.append(bars(s.systems, s.total));
    const d = card('Signal', 'Shown only where the AP gave a rating word or a dBm value; the rest is counted as not rated.');
    d.append(bars(s.quality.filter((q) => q.count > 0).map((q) => [q.label, q.count]), s.total, (name) => (QUALITY.find((q) => q.label === name) || {}).cls));
    const e = card('Channels', 'The channel each client is on, as the AP printed it.');
    e.append(bars(s.channels, s.total));
    grid.append(a, b, c, d, e);
    panel.append(grid);

    const bar = el('div', 'nc-clientbar');
    const input = el('input');
    input.type = 'search';
    input.placeholder = 'Find a client: name, MAC, IP, OS, SSID...';
    input.value = opts.filter || '';
    input.setAttribute('aria-label', 'Find a client');
    const shown = el('span', 'muted');
    bar.append(input, shown);
    panel.append(bar);
    const cards = el('div', 'cv-clients');
    panel.append(cards);
    function paint() {
      const list = search(rows, input.value);
      cards.replaceChildren();
      list.slice(0, 120).forEach((r) => cards.append(clientCard(r)));
      shown.textContent = list.length > 120 ? `120 of ${list.length} shown (narrow the search)` : `${list.length} of ${rows.length} shown`;
      if (!list.length) cards.append(el('p', 'muted nc-empty', 'No client matches.'));
    }
    input.addEventListener('input', () => { if (opts.onFilter) opts.onFilter(input.value); paint(); });
    paint();
  }

  return { osFamily, signalBucket, summarize, search, render, topWithOthers };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = ClientViz;
