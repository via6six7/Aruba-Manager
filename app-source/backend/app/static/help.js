/* Help & CLI guide page. Loaded before app.js; uses its helpers ($, $$, api, state, showToast, loadPage) at call time.
 * Search itself is in helpsearch.js (pure). Everything is built with DOM APIs and textContent; matches are marked with
 * <mark> nodes, never by assigning HTML. Any page can link here: openHelp('<entry id>') or a button with data-help="<id>".
 */
const help = { data: null, index: null, query: '', kinds: new Set(), levels: new Set(), selected: null, results: [], showAll: false };
const HELP_RESULT_LIMIT = 80;

async function loadHelp() {
  if (help.data) return;                       // static content: the page poller must not re-render it
  help.data = await api('/api/v1/help');
  help.index = HelpSearch.buildIndex(help.data.entries);
  helpRender();
}

async function openHelp(id) {
  await loadPage('help');
  if (!help.data) return;
  if (id && help.data.entries.some((e) => e.id === id)) {
    help.query = '';
    help.kinds.clear();
    help.levels.clear();
    $('#help-query').value = '';
    help.selected = id;
    helpRender({ scrollToSelected: true });
  }
}

function helpMark(el, text, words) {
  HelpSearch.highlight(text, words).forEach((seg) => {
    if (seg.hit) { const m = document.createElement('mark'); m.textContent = seg.text; el.append(m); } else el.append(document.createTextNode(seg.text));
  });
  return el;
}

function helpLevel(key) { return help.data.levels.find((l) => l.key === key); }

function helpBadge(kind, key, label, tooltip) {
  const span = document.createElement('span');
  span.className = `status ${kind === 'level' ? `lv-${key}` : 'kind'}`;
  span.textContent = label;
  if (tooltip) span.title = tooltip;
  return span;
}

function helpEntryBadges(entry) {
  const box = document.createElement('div');
  box.className = 'help-badges';
  const kind = help.data.kinds.find((k) => k.key === entry.kind);
  const level = helpLevel(entry.verification);
  box.append(helpBadge('kind', entry.kind, kind ? kind.label.replace(/s$/, '') : entry.kind), helpBadge('level', entry.verification, level.label, level.meaning));
  return box;
}

function helpFilters() { return { kinds: help.kinds, levels: help.levels }; }

function helpRenderChips(container, items, selected, countsByKey, total, onToggle, onAll) {
  container.replaceChildren();
  const all = document.createElement('button');
  all.type = 'button';
  all.className = `chip${selected.size ? '' : ' active'}`;
  all.textContent = 'All';
  all.addEventListener('click', onAll);
  container.append(all);
  items.forEach((item) => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = `chip${selected.has(item.key) ? ' active' : ''}`;
    b.textContent = item.label;
    if (item.meaning) b.title = item.meaning;
    const n = document.createElement('small');
    n.textContent = String(countsByKey[item.key] || 0);
    b.append(n);
    b.addEventListener('click', () => onToggle(item.key));
    container.append(b);
  });
}

function helpToggle(set, key) {
  if (set.has(key)) set.delete(key); else set.add(key);
  help.showAll = false;
  helpRender();
}

function helpRender({ scrollToSelected = false } = {}) {
  if (!help.data) return;
  const query = help.query;
  const outcome = HelpSearch.search(help.index, query, helpFilters());
  help.results = outcome.results;
  const words = outcome.words;
  // Chip counts reflect the query but not the other group's filter, so a chip never shows a misleading zero.
  const kindCounts = HelpSearch.counts(help.index, query, 'kind');
  const levelCounts = HelpSearch.counts(help.index, query, 'verification');
  helpRenderChips($('#help-kinds'), help.data.kinds, help.kinds, kindCounts, 0, (k) => helpToggle(help.kinds, k), () => { help.kinds.clear(); helpRender(); });
  helpRenderChips($('#help-levels'), help.data.levels, help.levels, levelCounts, 0, (k) => helpToggle(help.levels, k), () => { help.levels.clear(); helpRender(); });

  const total = help.data.entries.length;
  $('#help-count').textContent = words.length || help.kinds.size || help.levels.size
    ? `${help.results.length} of ${total} entries match.`
    : `${total} entries. Type to search, or pick a filter.`;
  const suggest = $('#help-suggest');
  suggest.replaceChildren();
  if (outcome.suggestion) {
    suggest.append(document.createTextNode('No match. Did you mean '));
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'help-link';
    b.textContent = outcome.suggestion;
    b.addEventListener('click', () => { help.query = outcome.suggestion; $('#help-query').value = outcome.suggestion; helpRender(); });
    suggest.append(b, document.createTextNode('?'));
  }

  const list = $('#help-results');
  list.replaceChildren();
  if (!help.results.length) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = 'Nothing matches. Try fewer or shorter words, or clear the filters.';
    list.append(p);
  }
  // A selected entry must be visible in the list: expand it if the selection is beyond the cap.
  const selectedAt = help.results.findIndex((r) => r.entry.id === help.selected);
  if (selectedAt >= HELP_RESULT_LIMIT) help.showAll = true;
  const shown = help.showAll ? help.results : help.results.slice(0, HELP_RESULT_LIMIT);
  shown.forEach(({ entry }) => {
    const item = document.createElement('button');
    item.type = 'button';
    item.className = `help-result${help.selected === entry.id ? ' selected' : ''}`;
    item.dataset.id = entry.id;
    item.setAttribute('role', 'option');
    item.setAttribute('aria-selected', help.selected === entry.id ? 'true' : 'false');
    const row = document.createElement('div');
    row.className = 'row';
    const title = document.createElement('strong');
    helpMark(title, entry.title, words);
    row.append(title, helpEntryBadges(entry));
    item.append(row);
    if (entry.command && entry.command.toLowerCase() !== entry.title.toLowerCase()) {
      const cmd = document.createElement('div');
      cmd.className = 'cmd';
      helpMark(cmd, entry.command, words);
      item.append(cmd);
    }
    const p = document.createElement('p');
    helpMark(p, HelpSearch.snippet(entry, words), words);
    item.append(p);
    item.addEventListener('click', () => helpSelect(entry.id, { scroll: true }));
    list.append(item);
  });
  if (help.results.length > shown.length) {
    const more = document.createElement('button');
    more.type = 'button';
    more.className = 'secondary';
    more.textContent = `Show all ${help.results.length} results`;
    more.addEventListener('click', () => { help.showAll = true; helpRender(); });
    list.append(more);
  }
  helpRenderDetail(words);
  if (scrollToSelected) {
    const el = list.querySelector('.help-result.selected');
    if (el) el.scrollIntoView({ block: 'nearest' });
  }
}

function helpSelect(id, { scroll = false } = {}) {
  help.selected = id;
  helpRender();
  if (scroll && window.matchMedia && window.matchMedia('(max-width: 1180px)').matches) $('#help-detail').scrollIntoView({ block: 'start' });
}

function helpPara(text, className) {
  const p = document.createElement('p');
  if (className) p.className = className;
  p.textContent = text;
  return p;
}

function helpRenderDetail(words) {
  const box = $('#help-detail');
  box.replaceChildren();
  const entry = help.data.entries.find((e) => e.id === help.selected);
  if (!entry) { helpRenderLegend(box); return; }
  const title = document.createElement('h2');
  helpMark(title, entry.title, words);
  box.append(title, helpEntryBadges(entry), helpPara(entry.summary, 'lead'));
  if (entry.warning) {
    const warn = document.createElement('div');
    warn.className = 'callout';
    const strong = document.createElement('strong');
    strong.textContent = 'Careful';
    const span = document.createElement('span');
    span.textContent = entry.warning;
    warn.append(strong, span);
    box.append(warn);
  }
  if (entry.command) {
    const row = document.createElement('div');
    row.className = 'help-code';
    const code = document.createElement('code');
    code.textContent = entry.command;
    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'secondary';
    copy.textContent = 'Copy command';
    copy.addEventListener('click', () => helpCopy(entry.command, code));
    row.append(code, copy);
    box.append(row);
  }
  entry.body.forEach((text) => { const p = document.createElement('p'); helpMark(p, text, words); box.append(p); });
  if (entry.example) {
    box.append(helpPara('Sample output, captured from a real access point with identifying values and secrets replaced:', 'muted'));
    const pre = document.createElement('pre');
    pre.textContent = entry.example;
    box.append(pre);
  }
  const level = helpLevel(entry.verification);
  const evidence = document.createElement('div');
  evidence.className = 'help-evidence';
  const label = document.createElement('strong');
  label.textContent = `${level.label}. `;
  evidence.append(label, document.createTextNode(`${level.meaning}${entry.evidence ? ` Evidence: ${entry.evidence}` : ''}`));
  if (entry.platforms.length) evidence.append(document.createTextNode(` Seen on: ${entry.platforms.join('; ')}.`));
  box.append(evidence);
  if (entry.app_link || entry.related.length) {
    const rel = document.createElement('div');
    rel.className = 'help-related';
    if (entry.app_link) {
      const go = document.createElement('button');
      go.type = 'button';
      go.className = 'primary';
      go.textContent = entry.app_link.label;
      go.addEventListener('click', () => loadPage(entry.app_link.page));
      rel.append(go);
    }
    if (entry.related.length) {
      const lead = document.createElement('span');
      lead.className = 'muted';
      lead.textContent = 'Related:';
      rel.append(lead);
      entry.related.forEach((id) => {
        const target = help.data.entries.find((e) => e.id === id);
        if (!target) return;
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'secondary';
        b.textContent = target.title;
        b.addEventListener('click', () => helpSelect(id, { scroll: true }));
        rel.append(b);
      });
    }
    box.append(rel);
  }
}

function helpRenderLegend(box) {
  const h = document.createElement('h2');
  h.textContent = 'How to read this help';
  box.append(h, helpPara('Pick an entry on the left. Every entry says how well it is verified, because a CLI guide that mixes "seen on your AP" with "should work" is worse than none:', 'lead'));
  const legend = document.createElement('div');
  legend.className = 'help-legend';
  help.data.levels.forEach((level) => {
    const row = document.createElement('div');
    row.append(helpBadge('level', level.key, level.label), document.createTextNode(level.meaning));
    legend.append(row);
  });
  box.append(legend, helpPara('The command index lists every top-level show command your AP-325 (AOS 10.4.1.9) printed, exactly as it printed them. Samples come from real captures with identifying values and secrets replaced. Nothing here is copied from Aruba or HPE documentation.', 'muted'));
}

async function helpCopy(text, codeEl) {
  try {
    await navigator.clipboard.writeText(text);
    showToast('Command copied.');
  } catch (_) {
    const range = document.createRange();
    range.selectNodeContents(codeEl);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    showToast('Selected: press Ctrl+C to copy.');
  }
}

function helpMoveSelection(step) {
  if (!help.results.length) return;
  const i = help.results.findIndex((r) => r.entry.id === help.selected);
  const next = Math.min(Math.max((i < 0 ? (step > 0 ? 0 : help.results.length - 1) : i + step), 0), help.results.length - 1);
  helpSelect(help.results[next].entry.id);
  const el = $('#help-results .help-result.selected');
  if (el) el.scrollIntoView({ block: 'nearest' });
}

function wireHelp() {
  const input = $('#help-query');
  let timer = null;
  input.addEventListener('input', () => {
    help.query = input.value;
    help.showAll = false;
    window.clearTimeout(timer);
    timer = window.setTimeout(() => helpRender(), 90);
  });
  input.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowDown') { event.preventDefault(); helpMoveSelection(1); }
    else if (event.key === 'ArrowUp') { event.preventDefault(); helpMoveSelection(-1); }
    else if (event.key === 'Enter') { event.preventDefault(); window.clearTimeout(timer); helpRender(); if (help.results.length && !help.results.some((r) => r.entry.id === help.selected)) helpSelect(help.results[0].entry.id); }
    else if (event.key === 'Escape') { input.value = ''; help.query = ''; helpRender(); }
  });
  window.addEventListener('keydown', (event) => {
    if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) return;
    if (!$('#page-help').classList.contains('active') || $('dialog[open]')) return;
    const tag = (document.activeElement && document.activeElement.tagName) || '';
    if (['INPUT', 'TEXTAREA', 'SELECT'].includes(tag)) return;
    event.preventDefault();
    input.focus();
    input.select();
  });
  // Any page can link here with <button data-help="entry-id">.
  document.addEventListener('click', (event) => {
    const link = event.target.closest('[data-help]');
    if (link) { event.preventDefault(); openHelp(link.dataset.help); }
  });
}
