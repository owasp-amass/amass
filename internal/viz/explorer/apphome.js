// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The web interface's Home and Review pages.
(function () {
  'use strict';

  const { h, get, post, reviewer, num, plural, ago, when, ask, home, graphLink, base, pages } = window.AmassApp;

  // progress is how much of a run's known work is done, in percent; the work
  // grows while a run finds more, so it is never shown as finished early
  const progress = (r) => (r.work_items_total ? Math.min(99, Math.floor(100 * r.work_items_completed / r.work_items_total)) : 0);
  const bar = (r) => h('div', { class: 'bar', role: 'progressbar', 'aria-label': 'Work done', 'aria-valuenow': progress(r), 'aria-valuemin': 0, 'aria-valuemax': 100 },
    h('i', { style: 'width:' + progress(r) + '%' }));

  // how is a run's mode and state in words
  const STATES = { running: 'running', finished: 'finished', stopped: 'stopped by a person', timed_out: 'timed out', failed: 'failed', lost: 'lost' };
  const early = (r) => ['timed_out', 'failed', 'lost'].includes(r.state);

  function runCard(r, targets) {
    const found = targets.filter((t) => t.last.run_id === r.run_id && t.names).reduce((n, t) => n + t.names.new, 0);
    return h('div', { class: 'run' }, h('div', {}, h('div', { class: 't' }, r.target, h('span', { class: 'm' }, r.mode + (r.expand ? ', expanding its scope' : '') + ', started ' + ago(r.started_at))),
      bar(r), h('div', { class: 'm' }, num(r.work_items_completed) + ' of ' + num(r.work_items_total) + ' items done.' + (found ? ' Found so far: ' + plural(found, 'new host name') + '.' : ''))),
    h('a', { href: '#/runs/' + r.run_id }, 'Watch it'));
  }

  // decide asks a decision's question and carries it out when confirmed; it
  // gives whether it was decided.
  async function decide(id, decision, extra) {
    const d = { id, decision, ...extra };
    const question = () => get('confirm', { ...d, only: d.only ? 'true' : '' }).then((q) => q.message);
    const person = decision === 'approve' && d.as === 'person';
    let says;
    try {
      says = await question();
    } catch (err) {
      // one word cannot be recorded as a person's name: the user can say how
      // the whole of it is written
      if (!person) throw err;
      says = err.message;
    }
    const said = h('pre', { class: 'said' }, says);
    const written = h('input', { type: 'text', id: 'writtenAs', maxlength: 200, autocomplete: 'off', placeholder: 'Given name and family name' });
    const you = h('input', { type: 'text', id: 'reviewer', maxlength: 60, autocomplete: 'name', value: reviewer(), placeholder: 'Optional' });
    const body = h('div', {}, said,
      person ? h('div', { class: 'field' }, h('label', { for: 'writtenAs' }, 'Their full name'), written,
        h('div', { class: 'm' }, 'Only if the name above is not the whole of it. It must have the same letters.')) : null,
      h('div', { class: 'field' }, h('label', { for: 'reviewer' }, 'Your name'), you, h('div', { class: 'm' }, 'Recorded with this decision, and kept in this browser for the next one.')));
    const title = { approve: 'Approve this?', reject: 'Reject this?', retract: 'Take this back?' }[decision];
    return ask(title, body, 'Confirm', async () => {
      d.name = person && written.value.trim() ? written.value.trim() : undefined;
      if (person) said.textContent = await question();
      const out = await post('decide', { decisions: [d], reviewer: reviewer(you.value) || undefined });
      const bad = out.results.find((r) => !r.ok);
      if (bad) throw new Error(bad.error);
    });
  }

  // proposal is one proposal to decide; done runs once it is
  function proposal(p, operator, done) {
    const fail = h('p', { class: 'error', role: 'alert', hidden: true });
    const act = (decision, extra) => async () => {
      fail.hidden = true;
      try {
        if (await decide(p.id, decision, extra)) done();
      } catch (err) {
        fail.textContent = err.message;
        fail.hidden = false;
      }
    };
    const why = h('pre', { class: 'said m', hidden: true });
    const more = h('button', { 'aria-expanded': 'false', onclick: async () => {
      why.hidden = !why.hidden;
      more.setAttribute('aria-expanded', String(!why.hidden));
      if (!why.hidden && !why.textContent) {
        why.textContent = 'Reading…';
        why.textContent = await get('proposal', { id: p.id }).then((d) => d.text, (err) => err.message);
      }
    } }, 'Why?');
    const kinds = p.kind === 'name_kind';
    return h('div', { class: 'ask', 'data-id': p.id }, h('div', { class: 'q' }, p.question || p.heading),
      p.why && p.why.length ? h('div', { class: 'm' }, p.why.join('; ')) : null,
      p.at_run_end ? h('div', { class: 'm' }, 'Applied when the enumeration ends, unless you decide first') : null,
      h('div', { class: 'acts' },
        operator && !kinds ? h('button', { class: 'primary', onclick: act('approve') }, 'Approve…') : null,
        operator && kinds ? h('button', { onclick: act('approve', { as: 'person' }) }, 'A person…') : null,
        operator && kinds ? h('button', { onclick: act('approve', { as: 'organization' }) }, 'An organization…') : null,
        operator ? h('button', { onclick: act('reject') }, 'Reject…') : null, more,
        p.about ? h('a', { href: base + '#focus=' + encodeURIComponent(p.about) + '&proposal=' + encodeURIComponent(p.id), title: 'Show in the graph what this asks about' }, 'Graph') : null), why, fail);
  }

  // what each asset type is called when there are many of it
  const TYPES = { FQDN: 'Host names', IPAddress: 'IP addresses', TLSCertificate: 'Certificates', Netblock: 'Networks', AutonomousSystem: 'Autonomous systems',
    Organization: 'Organizations', Service: 'Services', URL: 'URLs', Person: 'People', Product: 'Products', File: 'Files', Account: 'Accounts' };

  function database(sum) {
    const shown = sum.assets.filter((a) => TYPES[a.type]).sort((a, b) => b.count - a.count).slice(0, 8);
    const most = shown.length ? shown[0].count : 1;
    if (!sum.assets.length) return h('p', { class: 'm' }, 'Nothing is stored yet.');
    return h('div', { class: 'types' }, shown.flatMap((a) => [h('span', {}, TYPES[a.type]),
      h('span', { class: 'b', style: 'background:' + ((sum.colors || {})[a.type] || 'var(--accent)') + ';width:' + (100 * a.count / most) + '%' }), h('span', { class: 'c' }, num(a.count))]));
  }

  function targetRow(t) {
    const r = t.last;
    const state = r.state === 'running' ? h('span', { class: 'warn' }, 'running now') : h('span', {}, when(r.ended_at || r.started_at),
      early(r) ? h('span', { class: 'bad' }, ' ' + STATES[r.state]) : null);
    return h('tr', {}, h('td', {}, h('b', {}, t.target), t.organization ? h('div', { class: 'm' }, t.organization) : null),
      h('td', {}, h('a', { href: '#/runs/' + r.run_id }, state), t.every_hours ? h('span', { class: 'm' }, ' every ' + t.every_hours + ' h') : null),
      h('td', { class: 'n' }, t.names ? num(t.names.total) : ''),
      h('td', { class: 'n' + (t.names && t.names.new ? ' good' : '') }, t.names ? (t.names.new ? '+' : '') + num(t.names.new) : ''),
      h('td', { class: 'n' }, num(t.pending)), h('td', { class: 'n' }, t.id ? graphLink(t.id, { 'aria-label': 'Graph of ' + t.target }, 'Graph') : null));
  }

  // standing lists what is most worth a look at the target enumerated last.
  // It takes a while to work out, so the page does not wait for it, and it
  // is not asked for while an enumeration runs.
  const SHOWN = 5;
  function standing(now, redraw) {
    const t = now.targets.find((x) => x.last.state === 'finished' && x.id);
    if (!t || now.running.length) return null;
    const link = { href: '#/reports/findings/' + encodeURIComponent(t.target) };
    const box = h('div', { id: 'standing' }, h('div', { class: 'sec' }, h('h2', {}, 'What stands out at ' + t.target), h('a', link, 'All findings')));
    const known = outs.get(t.last.run_id);
    if (!known) {
      outs.set(t.last.run_id, { wait: true });
      window.AmassApp.standsOut(t.target, t.last.run_id).then((r) => ({ found: r.tables[0] }), (err) => ({ error: err.message })).then((x) => {
        outs.set(t.last.run_id, x);
        redraw();
      });
    }
    const { wait, error, found } = outs.get(t.last.run_id);
    if (wait) box.append(h('p', { class: 'm' }, 'Reading what is stored…'));
    else if (error) box.append(h('p', { class: 'error' }, error));
    else if (!found) box.append(h('p', { class: 'm' }, 'Nothing.'));
    else box.append(window.AmassApp.table(t.target + ' findings', found.columns.filter((c) => STANDS.includes(c.path)), found.rows.slice(0, SHOWN).map((r) => {
      const at = found.columns.map((c, i) => [c.path, i]).filter(([p]) => STANDS.includes(p)).map(([, i]) => i);
      return { cells: at.map((i) => r.cells[i]), ids: Object.fromEntries(at.map((i, j) => [j, (r.ids || {})[i]]).filter(([, id]) => id)) };
    })).box);
    return box;
  }
  const STANDS = ['severity', 'title', 'asset'];
  const outs = new Map();

  pages.home = async (view) => {
    let sum = null;
    const draw = async () => {
      const [now, waiting] = await Promise.all([home(), get('proposals').catch(() => ({ proposals: [] })),
        get('summary').then((s) => { sum = s; }, () => {})]);
      const op = now.access.operator;
      const first = waiting.proposals.filter((p) => !p.at_run_end).slice(0, 3);
      const again = () => draw().catch(view.fail);
      view.show(
        h('div', { class: 'top' }, h('h1', {}, 'Home'), h('span', { class: 'gap' }), h('a', { href: window.AmassApp.base }, 'Open the graph'),
          op ? h('button', { class: 'primary', onclick: () => { location.hash = '#/new'; } }, 'New enumeration') : null),
        op ? null : h('p', { class: 'note' }, now.access.reason),
        now.running.map((r) => runCard(r, now.targets)),
        h('div', { class: 'home' }, h('div', {},
          op ? h('div', { class: 'sec' }, h('h2', {}, 'Targets')) : null,
          op && !now.targets.length ? h('p', { class: 'm' }, 'Nothing has been enumerated from here yet. Start with New enumeration.') : null,
          now.targets.length ? h('table', { id: 'targets' }, h('thead', {}, h('tr', {}, h('th', {}, 'Target'), h('th', {}, 'Last enumerated'), h('th', { class: 'n' }, 'Host names'),
            h('th', { class: 'n', title: 'First stored since the last enumeration began' }, 'New in it'), h('th', { class: 'n' }, 'To review'), h('th', {}))),
          h('tbody', {}, now.targets.map(targetRow))) : null,
          op ? standing(now, () => view.live() && draw().catch(view.fail)) : null,
          now.newest.length ? h('div', { class: 'sec' }, h('h2', {}, 'Newest host names'), h('a', { href: '#/reports/changes/' + encodeURIComponent(now.newest[0].target) }, 'All changes')) : null,
          now.newest.length ? h('table', { id: 'newest' }, h('tbody', {}, now.newest.map((n) => h('tr', {}, h('td', {}, graphLink(n.id, {}, n.name)),
            h('td', { class: 'n m' }, ago(n.stored_at)))))) : null),
        h('div', {}, h('div', { class: 'sec' }, h('h2', {}, 'Waiting for you'), now.pending ? h('a', { href: '#/review' }, 'All ' + num(now.pending)) : null),
          first.length ? first.map((p) => proposal(p, op, again)) : h('p', { class: 'm' }, 'Nothing waits for a decision.'),
          h('div', { class: 'sec' }, h('h2', {}, 'In the database'), h('a', { href: '#/assets' }, 'Browse')), sum ? database(sum) : h('p', { class: 'm' }, 'The database could not be counted.'))));
    };
    await draw();
    view.refresh(15000, draw);
  };

  pages.review = async (view) => {
    const draw = async () => {
      const [now, all] = await Promise.all([home(), get('proposals')]);
      const again = () => draw().catch(view.fail);
      const kinds = new Map();
      all.proposals.forEach((p) => kinds.set(p.heading, [...(kinds.get(p.heading) || []), p]));
      view.show(h('div', { class: 'top' }, h('h1', {}, 'Review'), h('span', { class: 'm' }, plural(all.total, 'proposal waits', 'proposals wait') + ' for a decision')),
        now.access.operator ? null : h('p', { class: 'note' }, now.access.reason),
        all.truncated ? h('p', { class: 'm' }, 'The most pressing ' + num(all.proposals.length) + ' are listed.') : null,
        [...kinds].map(([heading, list]) => h('section', {}, h('div', { class: 'sec' }, h('h2', {}, heading), h('span', { class: 'm' }, num(list.length))),
          list.map((p) => proposal(p, now.access.operator, again)))),
        all.total ? null : h('p', { class: 'm' }, 'Nothing waits for a decision.'));
    };
    await draw();
  };

  Object.assign(window.AmassApp, { bar, progress, STATES, early, decide });
})();
