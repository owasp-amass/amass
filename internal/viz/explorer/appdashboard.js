// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The web interface's Dashboard: what runs, a target at a glance as charts,
// the targets, what stands out, and what waits for the user.
(function () {
  'use strict';

  const { h, get, num, plural, ago, when, dashboard, graphLink, base, bar, STATES, early, cards, reportOf, folded, table, chart, pages } = window.AmassApp;

  function runCard(r, targets) {
    const found = targets.filter((t) => t.last.run_id === r.run_id && t.names).reduce((n, t) => n + t.names.new, 0);
    return h('div', { class: 'run' }, h('div', {}, h('div', { class: 't' }, r.target, h('span', { class: 'm' }, r.mode + (r.expand ? ', expanding its scope' : '') + ', started ' + ago(r.started_at))),
      bar(r), h('div', { class: 'm' }, num(r.work_items_completed) + ' of ' + num(r.work_items_total) + ' items done.' + (found ? ' Found so far: ' + plural(found, 'new host name') + '.' : ''))),
    h('a', { href: '#/runs/' + r.run_id }, 'Watch it'));
  }

  // each type counted in the database: its name when there are many of it,
  // and the page that lists those of a target
  const TYPES = { FQDN: ['Host names', 'assets', 'name'], IPAddress: ['IP addresses', 'assets', 'address'], TLSCertificate: ['Certificates', 'assets', 'certificate'],
    Netblock: ['Networks', 'assets', 'network'], AutonomousSystem: ['Autonomous systems', 'assets', 'asn'], Organization: ['Organizations', 'assets', 'organization'],
    Service: ['Services', 'assets', 'service'], URL: ['URLs', 'assets', 'url'], Product: ['Products', 'assets', 'software'],
    Person: ['People', 'reports', 'contacts'], File: ['Files', 'reports', 'documents'], Account: ['Accounts', 'reports', 'accounts'] };

  const report = (name, target, only) => '#/reports/' + [name, target].map(encodeURIComponent).join('/') + (only ? '//' + encodeURIComponent(only) : '');

  function database(sum, target) {
    const shown = sum.assets.filter((a) => TYPES[a.type]).sort((a, b) => b.count - a.count).slice(0, 8);
    const most = shown.length ? shown[0].count : 1;
    if (!sum.assets.length) return h('p', { class: 'm' }, 'Nothing is stored yet.');
    return h('div', { class: 'types' }, shown.map((a) => {
      const [name, page, kind] = TYPES[a.type];
      const row = [h('span', {}, name), h('span', { class: 'b', style: 'background:' + ((sum.colors || {})[a.type] || 'var(--accent)') + ';width:' + (100 * a.count / most) + '%' }), h('span', { class: 'c' }, num(a.count))];
      if (!target) return h('span', {}, row);
      return h('a', { title: name + ' of ' + target, href: page === 'assets' ? '#/assets/' + encodeURIComponent(target) + '/' + kind : report(kind, target) }, row);
    }));
  }

  // ---- one target at a glance ----

  const day = (t) => {
    const d = new Date(t);
    return d.toDateString() === new Date().toDateString() ? 'Today' : d.toLocaleDateString([], { day: 'numeric', month: 'short' });
  };

  const waiting = (title) => h('figure', { class: 'cchart waits' }, h('figcaption', {}, title), h('p', { class: 'm', role: 'status' }, 'Reading what is stored…'));
  const failed = (title, err) => h('figure', { class: 'cchart' }, h('figcaption', {}, title), h('p', { class: 'error' }, err.message));

  // slot is a place that says what is read for it, then holds what was drawn
  function slot(title, read, before) {
    const box = h('div', { class: 'slot' }, waiting(title));
    box.done = (async () => {
      await before;
      try {
        box.replaceChildren(...[await read(title)].flat().filter(Boolean));
      } catch (err) {
        box.replaceChildren(failed(title, err));
      }
    })();
    return box;
  }

  // names draws how many host names each enumeration found new. The first
  // found nothing but new ones, so it is told beside them.
  async function names(t, title) {
    const { first, runs } = await get('names_by_run', { target: t.target });
    if (!runs.length) return null;
    const dates = [...runs].map((r) => day(r.started_at));
    const rows = runs.map((r, i) => ({ cells: [dates.indexOf(dates[i]) === dates.lastIndexOf(dates[i]) ? dates[i] : new Date(r.started_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), r.new], run: r.run_id }));
    const c = chart({ kind: 'side', title, label: ['day'], value: 'new', note: first ? 'The first, on ' + when(first.started_at).replace(/,[^,]*$/, '') + ', stored ' + num(first.new) + '.' : '' },
      [{ path: 'day' }, { path: 'new' }], rows, { href: (_, r) => '#/runs/' + r.run });
    return c && c.box;
  }

  // drawn is a report's chart of one kind, its marks links
  function drawn(r, kind, title, href, more) {
    const c = (r.charts || []).find((x) => x.kind === kind);
    const from = c && r.tables.find((x) => x.path === c.table);
    if (!from) return null;
    const { columns, rows } = from.fold ? folded(from) : from;
    const x = chart({ ...c, title }, columns, [...rows, ...(more ? more(columns) : [])], { href });
    return x && x.box;
  }

  // sources is a row of the coverage chart for the data sources that need a
  // key, beside what the report counts
  const KEYED = 'Data sources with a key';
  async function sources() {
    const all = await get('sources').then((x) => x.sources, () => []);
    const cells = { covers: KEYED, missing: all.filter((s) => !s.from.length).length, of: all.length };
    return (columns) => (all.length ? [{ cells: columns.map((c) => cells[c.path] ?? null) }] : []);
  }

  // standing lists what is most worth a look
  const SHOWN = 5;
  const STANDS = ['severity', 'title', 'asset'];
  function standing(t, found) {
    if (!found) return h('p', { class: 'm' }, 'Nothing.');
    const { columns, rows } = folded(found);
    const at = STANDS.map((path) => columns.findIndex((c) => c.path === path)).filter((k) => k >= 0);
    return table(t.target + ' findings', at.map((k) => columns[k]), rows.slice(0, SHOWN).map((r) => ({ cells: at.map((k) => r.cells[k]),
      ids: Object.fromEntries(at.map((k, n) => [n, r.ids[k]]).filter(([, id]) => id)) }))).box;
  }

  // what was drawn of a target after a run stays while the page is open. The
  // reports take a while to work out, so they come one after another, the
  // page does not wait for them, and none is asked for while an enumeration
  // runs.
  const made = new Map();
  const keep = (key, make) => {
    if (!made.has(key)) made.set(key, make());
    return made.get(key);
  };
  function read(t) {
    return keep(t.target + ' reports ' + t.last.run_id, () => {
      const of = (name) => reportOf(name, t.target, t.last.run_id);
      const coverage = slot('What Amass has covered', async (title) => drawn(await of('coverage'), 'cover', title,
        (label) => (label === KEYED ? '#/sources' : report('coverage', t.target, label)), await sources()));
      const hosting = slot('Where its names are hosted', async (title) => drawn(await of('network'), 'bars', title,
        (label) => report('network', t.target, label)), coverage.done);
      const sites = slot('Largest websites, by pages found', async (title) => drawn(await of('web'), 'bars', title,
        (label) => report('web', t.target, label)), hosting.done);
      const expiry = slot('When certificates run out', async (title) => drawn(await of('certificates'), 'dates', title,
        (_, r) => (r.ids && r.ids[0] ? base + '#focus=' + encodeURIComponent(r.ids[0]) : report('certificates', t.target))), sites.done);
      // the findings read what most reports do, so they come last
      const found = expiry.done.then(() => of('findings'));
      const problems = slot('Problems, by severity', async (title) => drawn(await found, 'share', title, (label) => report('findings', t.target, label)));
      const stands = h('div', {}, h('p', { class: 'm' }, 'Reading what is stored…'));
      found.then((r) => stands.replaceChildren(standing(t, r.tables[0])), (err) => stands.replaceChildren(h('p', { class: 'error' }, err.message)));
      return { problems, expiry, coverage, hosting, sites, stands };
    });
  }

  function glance(t, running) {
    const known = running.length && !made.has(t.target + ' reports ' + t.last.run_id) ? null : read(t);
    // what a running enumeration finds is counted anew each minute
    const live = t.last.state === 'running' ? Math.floor(Date.now() / 60000) : '';
    const news = keep(t.target + ' names ' + t.last.run_id + live, () => slot('New host names, by enumeration', (title) => names(t, title)));
    return { stands: known && known.stands, box: h('section', { id: 'glance' }, h('div', { class: 'sec' }, h('h2', {}, t.target + ' at a glance')),
      known ? h('div', { class: 'rcharts' }, known.coverage, known.hosting, known.sites) : null,
      h('div', { class: 'rcharts' }, known && known.problems, news, known && known.expiry),
      known ? null : h('p', { class: 'm' }, 'The rest is read when no enumeration runs.')) };
  }

  function targetRow(t, chosen, choose) {
    const r = t.last;
    const state = r.state === 'running' ? h('span', { class: 'warn' }, 'running now') : h('span', {}, when(r.ended_at || r.started_at),
      early(r) ? h('span', { class: 'bad' }, ' ' + STATES[r.state]) : null);
    return h('tr', {}, h('td', {}, t.id ? h('button', { class: 'link', 'aria-pressed': String(t === chosen), title: 'Show its charts', onclick: () => choose(t.target) }, t.target) : h('b', {}, t.target),
      t.organization ? h('div', { class: 'm' }, t.organization) : null),
    h('td', {}, h('a', { href: '#/runs/' + r.run_id }, state), t.every_hours ? h('span', { class: 'm' }, ' every ' + t.every_hours + ' h') : null),
    h('td', { class: 'n' }, t.names ? num(t.names.total) : ''),
    h('td', { class: 'n' + (t.names && t.names.new ? ' good' : '') }, t.names ? (t.names.new ? '+' : '') + num(t.names.new) : ''),
    h('td', { class: 'n' }, num(t.pending)), h('td', { class: 'n' }, t.id ? graphLink(t.id, { 'aria-label': 'Graph of ' + t.target }, 'Graph') : null));
  }

  // the target whose charts are shown, when the user chose one
  let picked = '';

  pages.dashboard = async (view) => {
    let sum = null;
    const draw = async () => {
      const [now, proposals] = await Promise.all([dashboard(), get('proposals').catch(() => ({ proposals: [] })),
        get('summary').then((s) => { sum = s; }, () => {})]);
      const op = now.access.operator;
      const again = () => draw().catch(view.fail);
      const first = cards(proposals, op, again).filter((c) => !c.p.at_run_end).slice(0, 3);
      const stored = op ? now.targets.filter((t) => t.id) : [];
      const t = stored.find((x) => x.target === picked) || stored.find((x) => x.last.state !== 'running') || stored[0];
      const look = t && glance(t, now.running);
      const choose = (target) => {
        picked = target;
        again();
      };
      view.show(
        h('div', { class: 'top' }, h('h1', {}, 'Dashboard'), h('span', { class: 'gap' }), h('a', { href: '#/graph' }, 'Open the graph'),
          op ? h('button', { class: 'primary', onclick: () => { location.hash = '#/new'; } }, 'New enumeration') : null),
        op ? null : h('p', { class: 'note' }, now.access.reason),
        now.running.map((r) => runCard(r, now.targets)),
        look && look.box,
        h('div', { class: 'beside' }, h('div', {},
          op ? h('div', { class: 'sec' }, h('h2', {}, 'Targets')) : null,
          op && !now.targets.length ? h('p', { class: 'm' }, 'Nothing has been enumerated yet. Start with New enumeration.') : null,
          now.targets.length ? h('table', { id: 'targets' }, h('thead', {}, h('tr', {}, h('th', {}, 'Target'), h('th', {}, 'Last enumerated'), h('th', { class: 'n' }, 'Host names'),
            h('th', { class: 'n', title: 'First stored since the last enumeration began' }, 'New in it'), h('th', { class: 'n' }, 'To review'), h('th', {}))),
          h('tbody', {}, now.targets.map((x) => targetRow(x, t, choose)))) : null,
          look && look.stands ? h('div', { id: 'standing' }, h('div', { class: 'sec' }, h('h2', {}, 'What stands out at ' + t.target), h('a', { href: report('findings', t.target) }, 'All findings')), look.stands) : null,
          now.newest.length ? h('div', { class: 'sec' }, h('h2', {}, 'Newest host names'), h('a', { href: report('changes', now.newest[0].target) }, 'All changes')) : null,
          now.newest.length ? h('table', { id: 'newest' }, h('tbody', {}, now.newest.map((n) => h('tr', {}, h('td', {}, graphLink(n.id, {}, n.name)),
            h('td', { class: 'n m' }, ago(n.stored_at)))))) : null),
        h('div', {}, h('div', { class: 'sec' }, h('h2', {}, 'Waiting for you'), now.pending ? h('a', { href: '#/review' }, 'All ' + num(now.pending)) : null),
          first.length ? first.map((c) => c.card()) : h('p', { class: 'm' }, 'Nothing waits for a decision.'),
          h('div', { class: 'sec' }, h('h2', {}, 'In the database'), h('a', { href: '#/assets' }, 'Browse')), sum ? database(sum, t && t.target) : h('p', { class: 'm' }, 'The database could not be counted.'))));
    };
    await draw();
    view.refresh(15000, draw);
  };
})();
