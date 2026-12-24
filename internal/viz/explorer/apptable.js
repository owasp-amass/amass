// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The table of the Reports and Assets pages: sorted by any column, searched,
// read a part at a time and downloaded as CSV. Beside it, the choice of what
// a page is about.
(function () {
  'use strict';

  const { h, get, base, num, plural, home, graphLink, named, title, about } = window.AmassApp;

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

  // look opens the graph at the asset a name is of, once it is found
  function look(text) {
    const a = h('a', { href: '#', title: 'Show it in the graph', onclick: async (ev) => {
      ev.preventDefault();
      const name = text.replace(/^AS(?=\d+$)/, '');
      const hits = await get('search', { q: name }).catch(() => []) || [];
      const host = name.replace(/:\d+(\/\w+)?$/, '');
      const hit = hits.find((x) => x.label.toLowerCase() === name.toLowerCase()) || (host !== name && (await get('search', { q: host }).catch(() => []) || [])[0]) || hits[0];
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
    const a = h('a', { download: name.toLowerCase().replace(/[^a-z0-9.]+/g, '-').replace(/^-|-$/g, '') + '.csv', href: URL.createObjectURL(new Blob([text], { type: 'text/csv' })) });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  // table draws columns and rows: { cells, ids }. name is what a download
  // is called.
  const STEP = 100;
  window.AmassApp.table = (name, columns, rows, total) => {
    let by = -1;
    let down = false;
    let shown = STEP;
    const body = h('tbody', {});
    const count = h('span', { class: 'm', role: 'status' });
    const more = h('button', { class: 'more', onclick: () => { shown += 5 * STEP; draw(); } });
    const find = h('input', { type: 'search', placeholder: 'Find in this table', 'aria-label': 'Find in ' + name, oninput: () => { shown = STEP; draw(); } });
    const text = rows.map((r) => columns.map((c, i) => said(c.kind, r.cells[i])).join('\n').toLowerCase());
    let now = rows;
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
    function draw() {
      const q = find.value.trim().toLowerCase();
      now = q ? rows.filter((_, i) => text[i].includes(q)) : rows;
      // a row without a value stays last, whichever way
      if (by >= 0) {
        now = [...now].sort((a, b) => {
          const [x, y] = [a.cells[by], b.cells[by]];
          const c = compare(columns[by].kind, x, y);
          return down && x !== null && y !== null ? -c : c;
        });
      }
      body.replaceChildren(...now.slice(0, shown).map((r) => h('tr', {}, r.cells.map((v, i) => h('td', { class: figures[i] ? 'fig' : null }, cell(columns[i], v, (r.ids || {})[i]))))));
      count.textContent = q ? num(now.length) + ' of ' + num(rows.length) : total ? 'The first ' + num(rows.length) + ' of ' + num(total) : num(rows.length);
      more.hidden = now.length <= shown;
      more.textContent = 'Show more (' + num(now.length - shown) + ' left)';
    }
    draw();
    return { count, tools: [rows.length > 8 ? find : null, h('button', { class: 'csv', onclick: () => download(name, columns, now) }, 'Download CSV')],
      box: h('div', {}, h('div', { class: 'scroll' }, h('table', { class: 'rows' }, h('thead', {}, h('tr', {}, heads)), body)), more) };
  };

  // ---- what a page is about ----

  // the last subject is kept while the page stays open
  let last = '';
  window.AmassApp.subjectBar = async (value, go) => {
    const targets = (await home()).targets.map((t) => t.target);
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
