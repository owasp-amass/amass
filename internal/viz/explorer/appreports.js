// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The web interface's Reports and Assets pages: what the lenses find out
// about a domain or an organization, and all that is stored for it. Both
// only read.
(function () {
  'use strict';

  const { h, get, base, num, plural, ago, table, folded, said, chart, subjectBar, choices, pages, title } = window.AmassApp;

  const path = (...parts) => '#/' + parts.filter(Boolean).map(encodeURIComponent).join('/');

  // an answer is kept while the page stays open, since a large target takes
  // a while to read
  const kept = new Map();
  async function read(request, params, again, of) {
    const key = JSON.stringify(of ? [request, params, of] : [request, params]);
    if (again || !kept.has(key)) kept.set(key, { at: Date.now(), answer: await get(request, params) });
    // what the Dashboard read after a run is what the report shows next
    if (of) kept.set(JSON.stringify([request, params]), kept.get(key));
    return kept.get(key);
  }

  // reportOf is a report of a target as it is after its last run
  window.AmassApp.reportOf = async (name, target, run) => (await read('report', { name, subject: target }, false, run)).answer;

  // load shows that an answer is read, then the answer, or why not
  function load(view, box, request, params, draw) {
    const run = async (again) => {
      const started = Date.now();
      const wait = h('p', { class: 'm', role: 'status' }, 'Reading what is stored…');
      box.replaceChildren(wait);
      const slow = setInterval(() => { wait.textContent = 'Reading what is stored… ' + Math.round((Date.now() - started) / 1000) + ' s. A large target takes a minute or two.'; }, 1000);
      try {
        const { at, answer } = await read(request, params, again);
        if (view.live()) box.replaceChildren(...draw(answer, h('p', { class: 'm read' }, 'Read ' + (Date.now() - at < 60000 ? 'just now' : ago(at)) + ' from what is stored. ', h('button', { class: 'link', onclick: () => run(true) }, 'Read again'))).flat(3).filter(Boolean));
      } catch (err) {
        if (view.live()) box.replaceChildren(h('p', { class: 'error', role: 'alert' }, err.message));
      } finally {
        clearInterval(slow);
      }
    };
    return run(false);
  }

  // ---- reports ----

  let menu = null;
  pages.reports = async (view, wanted, subject, other, only) => {
    menu = menu || await get('reports');
    const rep = menu.find((r) => r.name === wanted) || menu[0];
    const s = await subjectBar(subject, (x) => { location.hash = path('reports', rep.name, x, rep.needs_other ? second.value.trim() : ''); });
    const second = h('input', { type: 'text', id: 'other', list: 'subjects', value: other || '', placeholder: 'Compare with…', 'aria-label': 'Compare with' });
    if (rep.needs_other) s.input.after(second);

    const parts = new Map();
    menu.forEach((r) => parts.set(r.part, [...(parts.get(r.part) || []), r]));
    const nav = h('nav', { class: 'cfgnav', 'aria-label': 'Reports' }, [...parts].flatMap(([part, list]) => [h('div', { class: 'part' }, part),
      ...list.map((r) => h('a', { href: path('reports', r.name, s.subject), 'data-report': r.name, 'aria-current': r === rep ? 'true' : null }, r.title))]));
    const box = h('div', { id: 'report' });
    view.show(h('div', { class: 'top' }, h('h1', {}, 'Reports'), s.bar), h('div', { class: 'reports' }, nav, h('div', {}, h('h2', {}, rep.title), h('p', { class: 'm about' }, rep.about), box)));
    if (!s.subject) {
      box.replaceChildren(h('p', {}, 'Name a domain or an organization that was enumerated.'));
      return;
    }
    if (rep.needs_other && !other) {
      box.replaceChildren(h('p', {}, 'Name what to compare ' + s.subject + ' with.'));
      return;
    }
    await load(view, box, 'report', { name: rep.name, subject: s.subject, other: other || undefined }, (r, foot) => {
      if (r.candidates) return [choices(r.candidates, (id) => { location.hash = path('reports', rep.name, id, other); })];
      return [h('p', { class: 'lead' }, 'About ', h('b', {}, r.subject), r.owners.length ? ' and all that belongs to ' + r.owners.join(', ') : '', '.'),
        r.partial ? h('p', { class: 'note warn' }, 'This is not all: ' + r.partial) : null,
        r.numbers.length ? h('dl', { class: 'figures' }, r.numbers.map((n) => h('div', {}, h('dt', {}, n.title), h('dd', {}, figure(n))))) : null,
        ...sections(r, only), foot];
    });
  };
  const figure = (n) => (n.kind === 'date' ? new Date(n.value).toLocaleDateString([], { day: 'numeric', month: 'long', year: 'numeric' }) :
    n.kind === 'amount' ? (n.value.currency || '') + ' ' + num(n.value.amount) : num(n.value));

  // evidence is the address of the graph at the stored assets rows rest on,
  // or nothing for rows that name none
  const PATHS = 60;
  function evidence(r, name, rows) {
    const paths = [...new Set(rows.flatMap((row) => (row.evidence || []).map((p) => p.join('~'))))].slice(0, PATHS);
    return paths.length ? base + '#' + new URLSearchParams({ focus: r.id, evidence: paths.join(','), finding: name, of: r.subject }) : null;
  }

  // enumerate leads from a report's row of domains nobody enumerated to a new
  // enumeration that names them
  const AT_ONCE = 20;
  function enumerate(t, row) {
    if (row.key !== 'domains_not_enumerated') return null;
    const names = row.cells[t.columns.findIndex((c) => c.path === 'examples')] || [];
    return names.length ? { href: path('new', names.slice(0, AT_ONCE).join(' ')), text: names.length > AT_ONCE ? 'Enumerate the first ' + AT_ONCE : 'Enumerate them' } : null;
  }

  // sections are a report's tables, under the charts drawn from them. only is
  // the label of a chart's mark that is pressed as they open.
  function sections(r, only) {
    if (!r.tables.length) return [h('p', { id: 'nothing' }, 'Nothing stored has anything to say here.')];
    const made = new Map(r.tables.map((t) => {
      const at = Math.max(0, t.columns.findIndex((c) => c.path === 'title'));
      const graphOf = (rows) => evidence(r, said('', rows[0].cells[at]), rows);
      t.rows.forEach((row) => {
        row.graph = graphOf([row]);
        row.leads = enumerate(t, row);
      });
      const f = t.fold ? folded(t, graphOf) : t;
      return [t.path, { ...f, title: t.title, view: table(r.subject + ' ' + t.title, f.columns, f.rows, t.total, t.fold ? t : null) }];
    }));
    const drawn = [];
    // one mark at a time is on, over all the charts
    const clear = () => drawn.forEach((c) => c.clear());
    (r.charts || []).forEach((c) => {
      const from = made.get(c.table);
      const target = c.filters ? made.get(c.filters.table) : from;
      const at = c.filters && target ? target.columns.findIndex((x) => x.path === c.filters.column) : -1;
      const narrows = target ? { can: (test) => target.rows.some(test),
        by: at < 0 ? null : (label) => (row) => [row.cells[at]].flat().some((v) => said(target.columns[at].kind, v) === label),
        to: (label, test) => {
          made.forEach((x) => x.view.to('', null));
          target.view.to(label, test);
          if (test) target.section.scrollIntoView({ block: 'nearest' });
        } } : { can: () => false, to: () => {} };
      const x = chart(c, from.columns, from.rows, narrows);
      if (x) drawn.push(x);
    });
    made.forEach((x) => {
      x.view.onClear = clear;
      x.section = h('section', { class: 'rtable' }, h('div', { class: 'sec' }, h('h3', {}, x.title, ' ', x.view.count), x.view.chip, h('span', { class: 'gap' }), x.view.tools), x.view.box);
    });
    if (only) setTimeout(() => drawn.some((c) => c.press(only)), 0);
    return [drawn.length ? h('div', { class: 'rcharts' }, drawn.map((c) => c.box)) : null, ...[...made.values()].map((x) => x.section)];
  }

  // ---- assets ----

  const KINDS = { name: ['Host name', 'Host names'], domain: ['Registered domain', 'Registered domains'], address: ['IP address', 'IP addresses'], network: ['Network', 'Networks'],
    asn: ['Autonomous system', 'Autonomous systems'], service: ['Service', 'Services'], certificate: ['Certificate', 'Certificates'], url: ['Web address', 'Web addresses'], software: ['Software', 'Software'],
    app: ['Mobile app', 'Mobile apps'], bucket: ['Storage bucket', 'Storage buckets'], account: ['Account', 'Accounts'], organization: ['Organization', 'Organizations'] };
  const kindName = (k, n) => (KINDS[k] ? KINDS[k][n === 1 ? 0 : 1] : title(k));
  const DAYS = [['', 'Any time'], ['1', 'In the last day'], ['7', 'In the last 7 days'], ['30', 'In the last 30 days'], ['90', 'In the last 90 days']];
  const which = { kind: '', stored: '', quiet: '' };

  pages.assets = async (view, subject, kind) => {
    const s = await subjectBar(subject, (x) => { location.hash = path('assets', x, which.kind); });
    if (kind !== undefined) which.kind = kind;
    const box = h('div', { id: 'assets' });
    view.show(h('div', { class: 'top' }, h('h1', {}, 'Assets'), s.bar), box);
    if (!s.subject) {
      box.replaceChildren(h('p', {}, 'Name a domain or an organization that was enumerated.'));
      return;
    }
    await load(view, box, 'assets', { subject: s.subject }, (r, foot) => {
      if (r.candidates) return [choices(r.candidates, (id) => { location.hash = path('assets', id); })];
      const nav = h('nav', { class: 'cfgnav', 'aria-label': 'Kinds of asset' });
      const main = h('div', {});
      const pick = (key, label, options) => {
        const e = h('select', { id: key, onchange: () => { which[key] = e.value; draw(); } }, options.map(([v, text]) => h('option', { value: v }, text)));
        e.value = which[key];
        return h('label', {}, label + ' ', e);
      };
      const filters = h('div', { class: 'filters' }, pick('stored', 'First stored', DAYS), pick('quiet', 'Last seen', [['', 'Any time'], ...DAYS.slice(1).map(([v]) => [v, 'Not in the last ' + (v === '1' ? 'day' : v + ' days')])]));
      const since = (days) => Date.now() - Number(days) * 86400000;
      const fits = (a) => (!which.stored || (a.first_stored && new Date(a.first_stored) >= since(which.stored))) &&
        (!which.quiet || (a.last_seen && new Date(a.last_seen) < since(which.quiet)));

      function draw() {
        const fit = r.assets.filter(fits);
        const counts = {};
        fit.forEach((a) => { counts[a.kind] = (counts[a.kind] || 0) + 1; });
        const kinds = [...new Set([...Object.keys(KINDS), ...Object.keys(r.kinds)])].filter((k) => r.kinds[k]);
        if (!kinds.includes(which.kind)) which.kind = '';
        nav.replaceChildren(...[['', 'Everything', fit.length], ...kinds.map((k) => [k, kindName(k), counts[k] || 0])].map(([k, name, n]) => h('a', { href: path('assets', s.subject, k), 'data-kind': k,
          'aria-current': k === which.kind ? 'true' : null, onclick: (ev) => {
            ev.preventDefault();
            which.kind = k;
            history.replaceState(null, '', path('assets', s.subject, k));
            draw();
          } }, name, h('span', { class: 'n' }, num(n)))));
        const list = which.kind ? fit.filter((a) => a.kind === which.kind) : fit;
        const all = [{ title: 'Asset', of: (a) => a.asset, id: true }, which.kind ? null : { title: 'Kind', of: (a) => kindName(a.kind, 1) }, { title: 'Points to', of: (a) => a.addresses, find: true },
          { title: 'Version', of: (a) => a.version }, { title: 'Expires', kind: 'date', of: (a) => a.expires }, { title: 'First stored', kind: 'date', of: (a) => a.first_stored }, { title: 'Last seen', kind: 'date', of: (a) => a.last_seen }]
          .filter((c) => c && list.some((a) => c.of(a)));
        if (!list.length) {
          main.replaceChildren(filters, h('p', { id: 'nothing' }, r.assets.length ? 'Nothing fits what you chose.' : 'Nothing is stored for ' + r.subject + '.'));
          return;
        }
        const heading = which.kind ? kindName(which.kind) : 'Everything';
        const x = table(r.subject + ' ' + heading, all, list.map((a) => ({ cells: all.map((c) => c.of(a) || null), ids: a.id ? { 0: a.id } : {} })));
        main.replaceChildren(h('div', { class: 'sec' }, h('h2', {}, heading, ' ', x.count), h('span', { class: 'gap' }), x.tools), filters, x.box);
      }
      draw();
      return [h('p', { class: 'lead' }, plural(r.total || r.assets.length, 'asset') + ' of ', h('b', {}, r.subject), r.owner && r.owner !== r.subject ? ', which belongs to ' + r.owner : '', '.'),
        r.partial ? h('p', { class: 'note warn' }, 'This is not all: ' + r.partial) : null,
        r.total ? h('p', { class: 'note' }, 'The first ' + num(r.assets.length) + ' are listed. An export gives them all.') : null,
        h('div', { class: 'reports' }, nav, main), foot];
    });
  };
})();
