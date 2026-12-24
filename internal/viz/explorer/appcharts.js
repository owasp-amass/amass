// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The charts above a report's tables, drawn from the rows the tables have:
// bars, a ring of shares, dates on a line, sums by year, how much of each is
// covered, and columns side by side. Every mark is a button that narrows a
// table to the rows it stands for, or a link to where they are.
(function () {
  'use strict';

  const { h, num, said } = window.AmassApp;

  // MOST bounds the bars of a chart, LANES the lines of dates and DOTS the
  // dates drawn; SOON is how many days before a date it is marked
  const MOST = 8;
  const LANES = 6;
  const DOTS = 400;
  const SOON = 30;
  const DAY = 86400000;
  const NONE = 'None';

  const list = (v) => (v === null || v === undefined ? [] : [v].flat());

  // reader gives a row's labels in a chart, what it counts for, and how
  // severe it is
  function reader(c, columns) {
    const at = (path) => columns.findIndex((x) => x.path === path);
    const [value, color] = [at(c.value), at(c.color)];
    const label = c.label.map(at).filter((i) => i >= 0);
    const words = (i, v) => said(columns[i].kind, v);
    return {
      column: columns[value],
      labels: (r) => {
        if (label.length > 1) return [label.map((i) => words(i, r.cells[i])).filter(Boolean).join(' ')];
        const all = label.length ? list(r.cells[label[0]]).map((v) => words(label[0], v)) : [];
        return all.length ? [...new Set(all)] : [NONE];
      },
      value: (r) => {
        const v = value < 0 ? null : r.cells[value];
        if (!c.value) return 1;
        if (Array.isArray(v)) return v.length;
        return v && typeof v === 'object' ? v.amount || 0 : Number(v) || (typeof v === 'string' ? 1 : 0);
      },
      date: (r) => (value < 0 || !r.cells[value] ? NaN : Date.parse(r.cells[value])),
      severity: (r) => (color < 0 ? '' : r.cells[color] || ''),
      currency: (r) => ((value < 0 ? null : r.cells[value]) || {}).currency || '',
    };
  }

  // sums adds the rows up by label, each with the worst severity among them
  function sums(rows, labels, value, severity) {
    const by = new Map();
    rows.forEach((r) => labels(r).forEach((label) => {
      const s = by.get(label) || { label, n: 0, severity: severity(r) };
      s.n += value(r);
      by.set(label, s);
    }));
    return [...by.values()].filter((s) => s.n > 0);
  }

  function bars(items, write, pick, listed) {
    const top = Math.max(...items.map((s) => s.n));
    const shown = items.slice(0, MOST);
    return [h('div', { class: 'cbars' }, shown.map((s) => pick(s.label, { class: 'cbar' }, h('span', { class: 'cl', title: s.label }, s.label),
      h('span', { class: 'ct' }, h('i', { class: s.severity ? 'is-' + s.severity : null, style: 'width:' + Math.max(1, 100 * s.n / top) + '%' })), h('span', { class: 'cn' }, write(s.n))))),
    items.length > shown.length ? h('p', { class: 'm' }, 'And ' + num(items.length - shown.length) + ' more' + (listed ? ', in the table.' : '.')) : null];
  }

  const SVG = 'http://www.w3.org/2000/svg';
  function svg(tag, attrs, ...children) {
    const e = document.createElementNS(SVG, tag);
    Object.entries(attrs).forEach(([k, v]) => e.setAttribute(k, v));
    e.append(...children);
    return e;
  }

  function share(items, write, pick) {
    const all = items.reduce((n, s) => n + s.n, 0);
    const kind = (s, i) => (s.severity ? 'is-' + s.severity : 'no-' + Math.min(i, 5));
    let from = 25; // the ring starts at the top
    const ring = svg('svg', { viewBox: '0 0 42 42', class: 'cring', 'aria-hidden': 'true' }, ...items.map((s, i) => {
      const part = 100 * s.n / all;
      const arc = svg('circle', { cx: 21, cy: 21, r: 15.9155, class: kind(s, i), 'stroke-dasharray': part + ' ' + (100 - part), 'stroke-dashoffset': from });
      from -= part;
      return arc;
    }));
    const mid = svg('text', { x: 21, y: 21 });
    mid.textContent = num(all);
    ring.append(mid);
    return [h('div', { class: 'cshare' }, ring, h('div', { class: 'ckeys' }, items.map((s, i) => pick(s.label, { class: 'ckey' }, h('i', { class: kind(s, i) }), h('span', { class: 'cl' }, s.label), h('span', { class: 'cn' }, write(s.n))))))];
  }

  // ticks are a few dates to read a line by: months, or years for a long one
  function ticks(from, to) {
    const out = [];
    const months = (to - from) / DAY / 30.4;
    const step = [1, 2, 3, 6, 12, 24, 60, 120].find((n) => months / n <= 7) || 240;
    const d = new Date(from);
    d.setDate(1);
    d.setHours(0, 0, 0, 0);
    if (step >= 12) d.setMonth(0);
    for (; d.getTime() <= to; d.setMonth(d.getMonth() + step)) {
      if (d.getTime() >= from) out.push([d.getTime(), d.toLocaleDateString([], step >= 12 ? { year: 'numeric' } : { month: 'short', year: d.getMonth() < step ? 'numeric' : undefined })]);
    }
    return out;
  }

  function dates(rows, read, pickRow) {
    const now = Date.now();
    // those nearest to today, when there are too many to draw
    const dated = rows.map((r) => ({ r, at: read.date(r), lane: read.labels(r)[0] })).filter((d) => !Number.isNaN(d.at))
      .sort((a, b) => Math.abs(a.at - now) - Math.abs(b.at - now)).slice(0, DOTS);
    if (dated.length < 2) return null;
    const sizes = new Map();
    dated.forEach((d) => sizes.set(d.lane, (sizes.get(d.lane) || 0) + 1));
    const lanes = [...sizes].sort((a, b) => b[1] - a[1]).map(([l]) => l);
    const kept = lanes.length > LANES ? [...lanes.slice(0, LANES - 1), 'Others'] : lanes;
    const from = Math.min(now, ...dated.map((d) => d.at));
    const to = Math.max(now, ...dated.map((d) => d.at));
    const place = (t) => 'left:' + (1 + 98 * (t - from) / Math.max(DAY, to - from)).toFixed(2) + '%';
    const track = (...inside) => h('span', { class: 'ctrack' }, h('i', { class: 'cnow', style: place(now), title: 'Today' }), ...inside);
    return [h('div', { class: 'cdates' }, kept.flatMap((lane) => [h('span', { class: 'cl', title: lane }, lane),
      track(dated.filter((d) => (kept.includes(d.lane) ? d.lane : 'Others') === lane).map((d) => pickRow(d.r, { class: 'cdot ' + (d.at < now ? 'is-high' : d.at - now < SOON * DAY ? 'is-medium' : 'is-later'), style: place(d.at) })))]),
    h('span', {}), h('span', { class: 'caxis' }, ticks(from, to).map(([t, text]) => h('span', { style: place(t) }, text)))),
    h('p', { class: 'm ckeyline' }, h('i', { class: 'is-high' }), 'passed ', h('i', { class: 'is-medium' }), 'within ' + SOON + ' days ', h('i', { class: 'is-later' }), 'later; the line is today')];
  }

  // cover draws how much of each row is not missing, the widest gap first
  function cover(c, columns, rows, pickRow) {
    const at = (path) => columns.findIndex((x) => x.path === path);
    const [label, value, of] = [at(c.label[0]), at(c.value), at(c.of)];
    const share = (r) => (r.cells[value] || 0) / r.cells[of];
    const shown = rows.filter((r) => r.cells[of] > 0).sort((a, b) => share(b) - share(a));
    if (!shown.length) return null;
    return [h('div', { class: 'cbars' }, shown.map((r) => pickRow(r, { class: 'cbar' }, h('span', { class: 'cl', title: r.cells[label] }, r.cells[label]),
      h('span', { class: 'ct' }, h('i', { style: 'width:' + 100 * (1 - share(r)) + '%' }), share(r) ? h('span', { class: 'cgap' }) : null),
      h('span', { class: 'cn' }, num(r.cells[of] - (r.cells[value] || 0)) + ' of ' + num(r.cells[of]))))),
    shown.some(share) ? h('p', { class: 'm ckeyline' }, h('i', { class: 'cgap' }), 'what is missing') : null];
  }

  // side draws the rows as columns side by side, in their order
  function side(rows, read, pickRow) {
    const top = Math.max(1, ...rows.map(read.value));
    return h('div', { class: 'ccols' }, rows.map((r) => pickRow(r, { class: 'ccol' }, h('span', { class: 'ct' },
      h('span', { class: 'cn' }, num(read.value(r))), h('i', { style: 'height:calc((100% - 1.4rem) * ' + (read.value(r) / top).toFixed(3) + ')' })), h('span', { class: 'm' }, read.labels(r)[0]))));
  }

  // chart draws a chart of a table's rows, or nothing when it would say
  // nothing. pick(label, test) narrows a table to the rows that pass, and
  // says whether it did; can(test) is whether any would. With href(label,
  // row) in its place, a mark is a link there.
  window.AmassApp.chart = (c, columns, rows, narrows) => {
    const read = reader(c, columns);
    const marks = [];
    // mark is a button that narrows the table, or a plain part when no row
    // of it would be left
    function mark(label, name, test, attrs, inside, row) {
      if (narrows.href) return h('a', { ...attrs, title: name, 'aria-label': name, href: narrows.href(label, row) }, inside);
      if (!narrows.can(test)) return h('span', { ...attrs, title: name }, inside);
      const b = h('button', { ...attrs, 'data-mark': label, title: name, 'aria-label': name, 'aria-pressed': 'false', onclick: () => {
        const on = b.getAttribute('aria-pressed') !== 'true';
        narrows.to(on ? label : '', on ? test : null);
        if (on) b.setAttribute('aria-pressed', 'true');
      } }, inside);
      marks.push(b);
      return b;
    }
    const pick = (label, attrs, ...inside) => mark(label, label + (narrows.href ? '' : ': show only these'), narrows.by ? narrows.by(label) : (r) => read.labels(r).includes(label), attrs, inside);
    const pickRow = (r, attrs, ...inside) => {
      const name = said(columns[0].kind, r.cells[0]);
      const count = inside.map((x) => x.querySelector('.cn') || (x.matches('.cn') ? x : null)).find(Boolean);
      const says = count ? count.textContent : said('date', r.cells[columns.indexOf(read.column)]);
      return mark(name, name + ', ' + says, (x) => x === r, attrs, inside, r);
    };

    let drawn = null;
    if (c.kind === 'dates') drawn = dates(rows, read, pickRow);
    else if (c.kind === 'cover') drawn = cover(c, columns, rows, pickRow);
    else if (c.kind === 'side') drawn = side(rows, read, pickRow);
    else {
      const years = c.kind === 'years';
      const labels = years ? (r) => [String(list(r.cells[columns.findIndex((x) => x.path === c.label[0])])[0] || '').slice(0, 4) || NONE] : read.labels;
      const items = sums(rows, labels, read.value, read.severity);
      if (items.length > 1) {
        const currency = years ? [...new Set(rows.map(read.currency).filter(Boolean))] : [];
        if (currency.length > 1) return null; // sums of two currencies say nothing
        const write = (n) => (read.column && read.column.kind === 'percent' ? said('percent', n) : (currency.length ? currency[0] + ' ' : '') + num(Math.round(n)));
        if (years) {
          // the latest years, in their order
          const latest = items.sort((a, b) => b.label.localeCompare(a.label)).slice(0, MOST).reverse();
          drawn = bars(latest, write, (label, attrs, ...inside) => mark(label, label + ': show only these', (r) => labels(r).includes(label), attrs, inside), true);
        } else if (c.kind === 'share') {
          if (!c.color) items.sort((a, b) => b.n - a.n);
          drawn = share(items, write, pick);
        } else drawn = bars(items.sort((a, b) => b.n - a.n), write, pick, !narrows.href);
      }
    }
    if (!drawn) return null;
    return { box: h('figure', { class: 'cchart c-' + c.kind }, h('figcaption', {}, c.title), drawn, c.note ? h('p', { class: 'm' }, c.note) : null),
      // press presses the mark of a label, as a link to this report asks
      press: (label) => marks.filter((b) => b.dataset.mark === label).slice(0, 1).map((b) => b.click()).length > 0,
      clear: () => marks.forEach((b) => b.setAttribute('aria-pressed', 'false')) };
  };
})();
