/* Search over the in-app help. Pure functions: no DOM, no network, and no regular expression is ever built from
 * what the user types. The corpus is a few hundred entries, so it is indexed and searched in the browser.
 *
 * Matching: every query word must match somewhere (AND). A word can match a whole word, the start of a word, or
 * (for 3+ characters) any part of a command or title. Hyphenated and adjacent words are also indexed joined, so
 * "tech support", "tech-support" and "techsupport" all find the same entry. Fields are weighted so a command or
 * title hit outranks a hit deep in the body. With no results it can suggest a corrected spelling.
 */
const HelpSearch = (() => {
  'use strict';
  const WEIGHTS = { command: 14, title: 12, tags: 7, summary: 4, category: 2, body: 1, evidence: 0.5 };
  const KIND_RANK = { command: 0, recipe: 1, guide: 2, troubleshooting: 3, concept: 4 };   // tie-break in a search: a command hit first
  const BROWSE_RANK = { guide: 0, recipe: 1, troubleshooting: 2, concept: 3, command: 4 };  // with no query: guides first, the 200-command index last
  const LEVEL_RANK = { observed: 0, manager: 1, listed: 2, expected: 3 };
  const MAX_QUERY = 200;
  const MAX_WORDS = 12;

  function fold(text) {
    return String(text == null ? '' : text).normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
  }

  /* Words of a text, plus the joined form of each adjacent pair ("heat map" -> "heatmap") and of each
   * hyphenated/underscored compound ("tech-support" -> "techsupport"). */
  function words(text, { joined = true } = {}) {
    const folded = fold(text);
    const parts = folded.split(/[^a-z0-9]+/).filter(Boolean);
    const out = new Set(parts);
    if (joined) {
      for (let i = 0; i + 1 < parts.length; i += 1) out.add(parts[i] + parts[i + 1]);
      for (const compound of folded.split(/[^a-z0-9_-]+/)) {
        if (/[-_]/.test(compound)) { const j = compound.split(/[-_]+/).filter(Boolean).join(''); if (j) out.add(j); }
      }
    }
    return out;
  }

  function fieldText(entry, field) {
    const v = entry[field];
    return Array.isArray(v) ? v.join(' \n ') : String(v == null ? '' : v);
  }

  function buildIndex(entries) {
    const vocabulary = new Set();
    const docs = entries.map((entry) => {
      const sets = {}, texts = {};
      Object.keys(WEIGHTS).forEach((field) => {
        const text = fieldText(entry, field);
        texts[field] = fold(text);
        sets[field] = words(text, { joined: field !== 'body' && field !== 'evidence' });
        if (field !== 'body') sets[field].forEach((w) => vocabulary.add(w));
      });
      return { entry, sets, texts };
    });
    return { docs, vocabulary: [...vocabulary] };
  }

  function queryWords(query) {
    const folded = fold(String(query || '').slice(0, MAX_QUERY));
    return [...new Set(folded.split(/[^a-z0-9]+/).filter(Boolean))].slice(0, MAX_WORDS);
  }

  function wordScore(doc, word) {
    let best = 0;
    for (const field of Object.keys(WEIGHTS)) {
      const weight = WEIGHTS[field];
      if (doc.sets[field].has(word)) { if (weight > best) best = weight; continue; }
      if (word.length >= 2) {
        for (const w of doc.sets[field]) { if (w.length > word.length && w.startsWith(word)) { if (weight * 0.6 > best) best = weight * 0.6; break; } }
      }
      if (word.length >= 3 && (field === 'command' || field === 'title') && doc.texts[field].includes(word)) { if (weight * 0.35 > best) best = weight * 0.35; }
    }
    return best;
  }

  function compare(a, b) {
    return (b.score - a.score)
      || (LEVEL_RANK[a.entry.verification] - LEVEL_RANK[b.entry.verification])
      || (KIND_RANK[a.entry.kind] - KIND_RANK[b.entry.kind])
      || a.entry.title.localeCompare(b.entry.title);
  }

  /* Search. `filters` = { kinds: Set|null, levels: Set|null }. Returns { results, words, suggestion }. */
  function search(index, query, filters = {}) {
    const qw = queryWords(query);
    const wantKind = filters.kinds && filters.kinds.size ? filters.kinds : null;
    const wantLevel = filters.levels && filters.levels.size ? filters.levels : null;
    const pool = index.docs.filter((d) => (!wantKind || wantKind.has(d.entry.kind)) && (!wantLevel || wantLevel.has(d.entry.verification)));
    if (!qw.length) {
      const results = pool.map((d) => ({ entry: d.entry, score: 0, words: [] })).sort((a, b) => (BROWSE_RANK[a.entry.kind] - BROWSE_RANK[b.entry.kind]) || (LEVEL_RANK[a.entry.verification] - LEVEL_RANK[b.entry.verification]) || a.entry.title.localeCompare(b.entry.title));
      return { results, words: [], suggestion: null };
    }
    const phrase = fold(String(query || '').slice(0, MAX_QUERY)).replace(/\s+/g, ' ').trim();
    const results = [];
    for (const doc of pool) {
      let total = 0, ok = true;
      for (const w of qw) {
        const s = wordScore(doc, w);
        if (s === 0) { ok = false; break; }
        total += s;
      }
      if (!ok) continue;
      const cmd = doc.texts.command.trim();
      if (cmd && (cmd === phrase || cmd === `show ${phrase}`)) total += 60;   // 'clients' is an exact hit for 'show clients'
      else if (cmd && phrase.length >= 3 && cmd.includes(phrase)) total += 20;
      if (phrase.length >= 3 && doc.texts.title.includes(phrase)) total += 15;
      results.push({ entry: doc.entry, score: total, words: qw });
    }
    results.sort(compare);
    return { results, words: qw, suggestion: results.length ? null : suggest(index, qw) };
  }

  function distance(a, b, limit) {
    if (Math.abs(a.length - b.length) > limit) return limit + 1;
    let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
    for (let i = 1; i <= a.length; i += 1) {
      const row = [i];
      for (let j = 1; j <= b.length; j += 1) {
        row[j] = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) row[j] = Math.min(row[j], (prev.prev ? prev.prev[j - 2] : Infinity) + 1);
      }
      row.prev = prev;
      prev = row;
    }
    return prev[b.length];
  }

  /* A corrected query when some word is not in the vocabulary but is one or two edits from a word that is. */
  function suggest(index, qw) {
    const known = new Set(index.vocabulary);
    let changed = false;
    const fixed = qw.map((w) => {
      if (known.has(w) || index.vocabulary.some((v) => v.startsWith(w))) return w;
      if (w.length < 4) return w;
      const limit = w.length >= 7 ? 2 : 1;
      let best = null, bestD = limit + 1;
      for (const v of index.vocabulary) {
        const d = distance(w, v, limit);
        // closest word wins; on a tie prefer the one nearer in length, then the alphabetically first (deterministic)
        if (d < bestD || (d === bestD && best !== null && (Math.abs(v.length - w.length) < Math.abs(best.length - w.length) || (Math.abs(v.length - w.length) === Math.abs(best.length - w.length) && v < best)))) { best = v; bestD = d; }
      }
      if (best && bestD <= limit) { changed = true; return best; }
      return w;
    });
    return changed ? fixed.join(' ') : null;
  }

  /* Split text into [{ text, hit }] so the page can mark matches with DOM nodes (never by building HTML strings). */
  function highlight(text, qw) {
    const source = String(text == null ? '' : text);
    const lower = source.toLowerCase();
    if (lower.length !== source.length || !qw.length) return [{ text: source, hit: false }];
    const marks = [];
    for (const w of qw) {
      if (w.length < 2) continue;
      let from = 0;
      for (;;) { const at = lower.indexOf(w, from); if (at < 0) break; marks.push([at, at + w.length]); from = at + w.length; }
    }
    if (!marks.length) return [{ text: source, hit: false }];
    marks.sort((a, b) => a[0] - b[0]);
    const merged = [marks[0].slice()];
    for (const m of marks.slice(1)) { const last = merged[merged.length - 1]; if (m[0] <= last[1]) last[1] = Math.max(last[1], m[1]); else merged.push(m.slice()); }
    const out = [];
    let pos = 0;
    for (const [a, b] of merged) { if (a > pos) out.push({ text: source.slice(pos, a), hit: false }); out.push({ text: source.slice(a, b), hit: true }); pos = b; }
    if (pos < source.length) out.push({ text: source.slice(pos), hit: false });
    return out;
  }

  /* The most relevant short passage of an entry for a query: a body line containing a word, else the summary. */
  function snippet(entry, qw) {
    for (const line of entry.body || []) {
      const lower = line.toLowerCase();
      if (qw.some((w) => w.length >= 2 && lower.includes(w))) return line.length > 220 ? `${line.slice(0, 217)}...` : line;
    }
    return entry.summary;
  }

  function counts(index, query, key) {
    const out = {};
    search(index, query, {}).results.forEach((r) => { out[r.entry[key]] = (out[r.entry[key]] || 0) + 1; });
    return out;
  }

  return { buildIndex, search, highlight, snippet, counts, queryWords, words, fold, distance };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = HelpSearch;
