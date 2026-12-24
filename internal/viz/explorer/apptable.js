// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The table of the Reports and Assets pages: sorted by any column, searched,
// read a part at a time and downloaded as CSV. Rows alike can be folded into
// one that opens to them. Beside it, the choice of what
// a page is about.
(function () {
  'use strict';

  const { h, get, base, num, plural, dashboard, save, graphLink, named, title, about } = window.AmassApp;

  const order = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
  const SEVERITY = ['critical', 'high', 'medium', 'low', 'info', 'none'];
  const day = (v) => (/^\d{4}-\d\d-\d\d/.test(v) ? new Date(v.length === 10 ? v + 'T12:00:00' : v).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' }) : v);

  // said is a value as text, for reading, searching and the CSV file
  function said(kind, v) {
    if (v === null || v === undefined) return '';
    if (Array.isArray(v)) return v.map((x) => said(kind, x)).join(', ');
    if (v === true) return 'Yes';
    switch (kind) {
      case 'type': return title(named(v, 2));
      case 'purpose': return about(v);
      case 'severity': return title(v);
      case 'percent': return Math.round(v * 100) + '%';
      case 'size': return v < 1024 ? num(v) + ' bytes' : v < 1048576 ? num(Math.round(v / 1024)) + ' KB' : (v / 1048576).toFixed(1) + ' MB';
      case 'amount': return (v.currency ? v.currency + ' ' : '') + num(v.amount);
      case 'date': return day(v);
      default: return typeof v === 'number' ? num(v) : String(v);
    }
  }
  window.AmassApp.said = said;
  // raw is a value as the CSV file holds it: a day and a number stay ones
  // another program reads
  const raw = (kind, v) => (typeof v === 'number' ? String(v) : kind === 'date' && typeof v === 'string' ? v : kind === 'amount' && v ? v.currency + ' ' + v.amount : said(kind, v));

  function compare(kind, a, b) {
    const none = (v) => v === null || v === undefined || (Array.isArray(v) && !v.length);
    if (none(a) || none(b)) return none(a) - none(b) || 0;
    if (kind === 'severity') return SEVERITY.indexOf(b) - SEVERITY.indexOf(a);
    if (kind === 'amount') return a.amount - b.amount;
    if (typeof a === 'number' && typeof b === 'number') return a - b;
    return order.compare(said(kind === 'date' ? '' : kind, a), said(kind === 'date' ? '' : kind, b));
  }

  // look opens the graph at the asset with a name. The name is looked up when
  // it is clicked, and one that is not stored stays on the page as text.
  function look(text) {
    const a = h('a', { href: base + '#name=' + encodeURIComponent(text), title: 'Show it in the graph', onclick: async (ev) => {
      // a new tab opens the graph, which looks the name up itself
      if (ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.button) return;
      ev.preventDefault();
      const hit = await get('named', { name: text }).catch(() => null);
      if (hit) location.href = base + '#focus=' + encodeURIComponent(hit.id);
      else a.replaceWith(h('span', { title: 'Nothing stored has this name' }, text));
    } }, text);
    return a;
  }

  const FEW = 3;
  function cell(c, v, id) {
    if (v === null || v === undefined) return '';
    if (c.kind === 'severity') return h('span', { class: 'sev ' + v }, said(c.kind, v));
    const one = (x) => (c.find && typeof x === 'string' ? look(x) : said(c.kind, x));
    if (Array.isArray(v)) {
      const list = (n) => v.slice(0, n).map((x) => h('div', {}, one(x)));
      const box = h('div', {}, list(FEW));
      if (v.length > FEW) box.append(h('button', { class: 'link', onclick: () => box.replaceChildren(...list(v.length)) }, num(v.length - FEW) + ' more'));
      return box;
    }
    return id ? graphLink(id, { title: 'Show it in the graph' }, said(c.kind, v)) : one(v);
  }

  function download(name, columns, rows) {
    const quote = (s) => {
      // a value is text to a spreadsheet, never a formula
      const t = /^[=+\-@\t\r]/.test(s) && !/^-?[\d.]+$/.test(s) ? "'" + s : s;
      return /[",\n\r]/.test(t) ? '"' + t.replace(/"/g, '""') + '"' : t;
    };
    const text = [columns.map((c) => c.title), ...rows.map((r) => columns.map((c, i) => raw(c.kind, r.cells[i])))].map((line) => line.map(quote).join(',')).join('\r\n') + '\r\n';
    save(name.toLowerCase() + '.csv', 'text/csv', text);
  }

  // folded puts the rows alike in the columns fold.by in one, with their
  // values of fold.places as a list and how many they are; each has the rows
  // it was made of. The columns of fold.same stay when all of them agree.
  window.AmassApp.folded = (t, graphOf) => {
    const at = (path) => t.columns.findIndex((c) => c.path === path);
    const by = t.fold.by.map(at).filter((i) => i >= 0);
    const same = (t.fold.same || []).map(at).filter((i) => i >= 0);
    const places = at(t.fold.places);
    const groups = new Map();
    t.rows.forEach((r) => {
      const key = JSON.stringify(by.map((i) => r.cells[i]));
      groups.set(key, [...(groups.get(key) || []), r]);
    });
    // in the order of the table's own columns
    const kept = t.columns.map((_, i) => i).filter((i) => by.includes(i) || same.includes(i) || i === places);
    const columns = kept.flatMap((i) => (i === places ? [t.columns[i], { path: 'places', title: 'Places' }] : [t.columns[i]]));
    const rows = [...groups.values()].map((list) => {
      const where = [...new Set(list.map((r) => r.cells[places]).filter((v) => v !== null))];
      const cells = kept.flatMap((i) => {
        if (i === places) return [where.length > 1 ? where : where[0] || null, where.length || null];
        return [list.every((r) => JSON.stringify(r.cells[i]) === JSON.stringify(list[0].cells[i])) ? list[0].cells[i] : null];
      });
      const id = (list[0].ids || {})[places];
      return { cells, graph: graphOf ? graphOf(list) : null, ids: where.length === 1 && id ? { [columns.findIndex((c) => c.path === t.fold.places)]: id } : {}, of: list };
    });
    return { columns, rows };
  };

  // inside is what a folded row opens to: its rows, in the columns that say
  // more than the row itself
  function inside(name, columns, fold, rows) {
    const show = columns.map((_, i) => i).filter((i) => !fold.by.includes(columns[i].path) && rows.some((r) => r.cells[i] !== null));
    const x = window.AmassApp.table(name, show.map((i) => columns[i]), rows.map((r) => ({ cells: show.map((i) => r.cells[i]), graph: r.graph,
      ids: Object.fromEntries(show.map((i, j) => [j, (r.ids || {})[i]]).filter(([, id]) => id)) })));
    return x.box;
  }

  // table draws columns and rows: { cells, ids }. name is what a download
  // is called. all is the table that folded rows come from: a row opens to
  // its own, a search looks in them, and a download holds them. A row with a
  // graph, an address, leads to its evidence there.
  const STEP = 100;
  window.AmassApp.table = (name, columns, rows, total, all) => {
    let by = -1;
    let down = false;
    let shown = STEP;
    const body = h('tbody', {});
    const count = h('span', { class: 'm', role: 'status' });
    const more = h('button', { class: 'more', onclick: () => { shown += 5 * STEP; draw(); } });
    const find = h('input', { type: 'search', placeholder: 'Find in this table', 'aria-label': 'Find in ' + name, oninput: () => { shown = STEP; draw(); } });
    const leads = Boolean(all) || rows.some((r) => r.graph || r.leads);
    const words = (cols, r) => cols.map((c, i) => said(c.kind, r.cells[i])).join('\n').toLowerCase();
    const text = rows.map((r) => (all ? r.of.map((x) => words(all.columns, x)).join('\n') : words(columns, r)));
    let now = rows;
    let only = null;
    const heads = columns.map((c, i) => h('th', { scope: 'col' }, h('button', { onclick: () => {
      // numbers and severities are first read from the top
      if (by === i) down = !down;
      else {
        by = i;
        down = c.kind === 'severity' || rows.some((r) => typeof r.cells[i] === 'number');
      }
      heads.forEach((x, j) => (j === by ? x.setAttribute('aria-sort', down ? 'descending' : 'ascending') : x.removeAttribute('aria-sort')));
      draw();
    } }, c.title)));
    const figures = columns.map((c, i) => rows.every((r) => r.cells[i] === null || typeof r.cells[i] === 'number'));
    // opener is the button that opens a folded row, under it
    function opener(tr, r) {
      let under = null;
      const b = h('button', { class: 'link', 'aria-expanded': 'false', onclick: () => {
        if (under) {
          under.remove();
          under = null;
        } else {
          under = h('tr', { class: 'under' }, h('td', { colspan: columns.length + 1 }, inside(name, all.columns, all.fold, r.of)));
          tr.after(under);
        }
        b.textContent = under ? 'Close' : 'Open';
        b.setAttribute('aria-expanded', String(Boolean(under)));
      } }, 'Open');
      return b;
    }

    function draw() {
      const q = find.value.trim().toLowerCase();
      now = rows.filter((r, i) => (!q || text[i].includes(q)) && (!only || only(r)));
      // a row without a value stays last, whichever way
      if (by >= 0) {
        now = [...now].sort((a, b) => {
          const [x, y] = [a.cells[by], b.cells[by]];
          const c = compare(columns[by].kind, x, y);
          return down && x !== null && y !== null ? -c : c;
        });
      }
      body.replaceChildren(...now.slice(0, shown).map((r) => {
        const tr = h('tr', {}, r.cells.map((v, i) => h('td', { class: figures[i] ? 'fig' : all && columns[i].path === all.fold.places ? 'places' : null }, cell(columns[i], v, (r.ids || {})[i]))));
        if (leads) tr.append(h('td', { class: 'leads' }, all ? opener(tr, r) : null, r.graph ? h('a', { href: r.graph, title: 'Show in the graph what this rests on' }, 'Graph') : null, r.leads ? h('a', { href: r.leads.href }, r.leads.text) : null));
        return tr;
      }));
      count.textContent = q || only ? num(now.length) + ' of ' + num(rows.length) : total ? 'The first ' + num(all ? all.rows.length : rows.length) + ' of ' + num(total) : num(rows.length);
      more.hidden = now.length <= shown;
      more.textContent = 'Show more (' + num(now.length - shown) + ' left)';
    }
    draw();
    // to shows only the rows that pass a test, as a chart above asks, until
    // it is taken back
    const chip = h('button', { class: 'chip', hidden: true, title: 'Show all again', onclick: () => x.to('', null) });
    const x = { count, rows, chip, onClear: null, to: (label, test) => {
      only = test;
      shown = STEP;
      chip.hidden = !test;
      chip.textContent = test ? 'Only ' + label + ' ×' : '';
      if (x.onClear) x.onClear();
      draw();
    }, tools: [rows.length > 8 ? find : null, h('button', { class: 'csv', onclick: () => (all ? download(name, all.columns, now.flatMap((r) => r.of)) : download(name, columns, now)) }, 'Download CSV')],
      box: h('div', {}, h('div', { class: 'scroll' }, h('table', { class: 'rows' }, h('thead', {}, h('tr', {}, heads, leads ? h('th', {}) : null)), body)), more) };
    return x;
  };

  // ---- what a page is about ----

  // the last subject is kept while the page stays open
  let last = '';
  window.AmassApp.subjectBar = async (value, go) => {
    const targets = (await dashboard()).targets.map((t) => t.target);
    const subject = value || last || targets[0] || '';
    last = subject;
    const input = h('input', { type: 'text', id: 'subject', list: 'subjects', value: subject, placeholder: 'A domain or an organization', 'aria-label': 'Domain or organization', autocomplete: 'off', spellcheck: 'false' });
    const bar = h('form', { class: 'subject', onsubmit: (ev) => {
      ev.preventDefault();
      const s = input.value.trim();
      if (!s) return;
      last = s;
      go(s);
    } }, input, h('datalist', { id: 'subjects' }, targets.map((t) => h('option', { value: t }))), h('button', { type: 'submit' }, 'Show'));
    return { bar, input, subject };
  };

  // choices asks which asset the subject is, when several match
  window.AmassApp.choices = (list, go) => h('div', { id: 'choices' }, h('p', {}, plural(list.length, 'asset') + ' match that. Which one do you mean?'),
    h('ul', {}, list.map((x) => h('li', {}, h('button', { class: 'link', onclick: () => go(x.id) }, x.label), h('span', { class: 'm' }, ' ' + named(x.type, 1))))));
})();
