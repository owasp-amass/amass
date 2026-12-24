// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The web interface's Home and Review pages.
(function () {
  'use strict';

  const { h, get, post, reviewer, num, plural, ago, when, ask, why, asks, record, effect, home, graphLink, base, pages } = window.AmassApp;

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
  // gives whether it was decided. What it does is said in plain words, with
  // the full record under them; taking a decision back has only the record.
  // id is a proposal's, or a list of those decided together.
  async function decide(id, decision, extra, asked) {
    const ids = [id].flat();
    const each = ids.map((one) => ({ id: one, decision, ...extra }));
    const question = () => Promise.all(each.map((d) => get('confirm', { ...d, only: d.only ? 'true' : '' }))).then((all) => all.map((q) => q.message).join('\n\n'));
    const person = decision === 'approve' && each[0].as === 'person';
    const does = decision === 'retract' ? '' : await explained(ids).then((d) => effect(d, decision), () => '');
    let failed = false;
    let says;
    try {
      says = await question();
    } catch (err) {
      // one word cannot be recorded as a person's name: the user can say how
      // the whole of it is written
      if (!person) throw err;
      failed = true;
      says = err.message;
    }
    const full = does && !failed ? record(says) : null;
    const said = full ? full.querySelector('pre') : h('pre', { class: 'said' }, says);
    const written = h('input', { type: 'text', id: 'writtenAs', maxlength: 200, autocomplete: 'off', placeholder: 'Given name and family name' });
    const you = h('input', { type: 'text', id: 'reviewer', maxlength: 60, autocomplete: 'name', value: reviewer(), placeholder: 'Optional' });
    const body = h('div', {}, asked ? h('p', { class: 'asked' }, asked) : null, does ? h('p', {}, does) : null,
      full ? null : said,
      person ? h('div', { class: 'field' }, h('label', { for: 'writtenAs' }, 'Their full name'), written,
        h('div', { class: 'm' }, 'Only if the name above is not the whole of it. It must have the same letters.')) : null,
      h('div', { class: 'field' }, h('label', { for: 'reviewer' }, 'Your name'), you, h('div', { class: 'm' }, 'Recorded with this decision, and kept in this browser for the next one.')), full);
    const title = { approve: 'Approve', reject: 'Reject', retract: 'Take back' }[decision] + (ids.length > 1 ? ' all ' + num(ids.length) + '?' : ' this?');
    // of several, those that fail are the ones Confirm tries again; what was
    // decided stays so when the rest is left
    let left = each;
    const all = await ask(title, body, 'Confirm', async () => {
      each[0].name = person && written.value.trim() ? written.value.trim() : undefined;
      if (person) said.textContent = await question();
      const out = await post('decide', { decisions: left, reviewer: reviewer(you.value) || undefined });
      const bad = out.results.filter((r) => !r.ok);
      left = left.filter((d) => bad.some((r) => r.id === d.id));
      if (bad.length) throw new Error((ids.length > 1 ? num(bad.length) + ' of ' + num(ids.length) + ' could not be decided: ' : '') + bad[0].error);
    });
    return all || left.length < each.length;
  }

  // explained reads why a proposal was made, or those decided together
  const explained = (ids) => (ids.length > 1 ? get('proposals_alike', { ids: ids.join(',') }) : get('proposal', { id: ids[0] }));

  // reasons is the Why? button of a card, with what it opens
  function reasons(ids) {
    const answer = h('div', { hidden: true });
    const more = h('button', { class: 'whys', 'aria-expanded': 'false', onclick: async () => {
      answer.hidden = !answer.hidden;
      more.setAttribute('aria-expanded', String(!answer.hidden));
      if (!answer.hidden && !answer.firstChild) {
        answer.replaceChildren(h('p', { class: 'm' }, 'Reading…'));
        answer.replaceChildren(await explained(ids).then(why, (err) => h('p', { class: 'error' }, err.message)));
      }
    } }, 'Why?');
    return [more, answer];
  }

  // acting carries out a card's decision and shows under it what went wrong
  function acting(id, asked, done) {
    const fail = h('p', { class: 'error', role: 'alert', hidden: true });
    const act = (decision, extra) => async () => {
      fail.hidden = true;
      try {
        if (await decide(id, decision, extra, asked)) done();
      } catch (err) {
        fail.textContent = err.message;
        fail.hidden = false;
      }
    };
    return [act, fail];
  }

  // proposal is one proposal to decide; done runs once it is
  function proposal(p, operator, done) {
    const [act, fail] = acting(p.id, p.question, done);
    const [more, answer] = reasons([p.id]);
    const kinds = p.kind === 'name_kind';
    return h('div', { class: 'ask', 'data-id': p.id }, h('div', { class: 'q' }, p.question || p.heading),
      p.reason ? h('div', { class: 'm' }, p.reason) : null,
      h('div', { class: 'acts' },
        operator && !kinds ? h('button', { class: 'primary', onclick: act('approve') }, 'Approve…') : null,
        operator && kinds ? h('button', { onclick: act('approve', { as: 'person' }) }, 'A person…') : null,
        operator && kinds ? h('button', { onclick: act('approve', { as: 'organization' }) }, 'An organization…') : null,
        operator ? h('button', { onclick: act('reject') }, 'Reject…') : null, more,
        p.about ? h('a', { href: base + '#focus=' + encodeURIComponent(p.about) + '&proposal=' + encodeURIComponent(p.id), title: 'Show in the graph what this asks about' }, 'Graph') : null), answer, fail);
  }

  // together is one card for proposals that ask the same on the same
  // evidence: decided all at once, or one by one
  function together(g, list, operator, done) {
    const [act, fail] = acting(g.ids, g.question, done);
    const [more, answer] = reasons(g.ids);
    const each = h('div', { class: 'each', hidden: true }, list.map((p) => proposal(p, operator, done)));
    const open = h('button', { class: 'opens', 'aria-expanded': 'false', onclick: () => {
      each.hidden = !each.hidden;
      open.setAttribute('aria-expanded', String(!each.hidden));
    } }, 'One by one');
    const names = list.map((p) => ((p.assets || []).find((a) => a.id === p.about) || { label: p.question }).label);
    return h('div', { class: 'ask group' }, h('div', { class: 'q' }, g.question), g.reason ? h('div', { class: 'm' }, 'For each: ' + g.reason[0].toLowerCase() + g.reason.slice(1)) : null,
      h('div', { class: 'names' }, names.join(', ')),
      h('div', { class: 'acts' }, operator ? h('button', { class: 'primary', onclick: act('approve') }, 'Approve all…') : null,
        operator ? h('button', { onclick: act('reject') }, 'Reject all…') : null, more, open), answer, fail, each);
  }

  // cards are the proposals to decide, each with its kind, with those asked
  // together in one card where the first of them stands
  function cards(all, operator, done) {
    const byID = new Map(all.proposals.map((p) => [p.id, p]));
    const groupOf = new Map((all.together || []).flatMap((g) => g.ids.map((id) => [id, g])));
    const shown = new Set();
    return all.proposals.flatMap((p) => {
      const g = groupOf.get(p.id);
      if (!g) return [{ p, card: () => proposal(p, operator, done) }];
      if (shown.has(g)) return [];
      shown.add(g);
      return [{ p, card: () => together(g, g.ids.map((id) => byID.get(id)), operator, done) }];
    });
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
    else {
      const { columns, rows } = window.AmassApp.folded(found);
      const at = STANDS.map((path) => columns.findIndex((c) => c.path === path)).filter((k) => k >= 0);
      box.append(window.AmassApp.table(t.target + ' findings', at.map((k) => columns[k]), rows.slice(0, SHOWN).map((r) => ({ cells: at.map((k) => r.cells[k]),
        ids: Object.fromEntries(at.map((k, n) => [n, r.ids[k]]).filter(([, id]) => id)) }))).box);
    }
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
      const again = () => draw().catch(view.fail);
      const first = cards(waiting, op, again).filter((c) => !c.p.at_run_end).slice(0, 3);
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
          first.length ? first.map((c) => c.card()) : h('p', { class: 'm' }, 'Nothing waits for a decision.'),
          h('div', { class: 'sec' }, h('h2', {}, 'In the database'), h('a', { href: '#/assets' }, 'Browse')), sum ? database(sum) : h('p', { class: 'm' }, 'The database could not be counted.'))));
    };
    await draw();
    view.refresh(15000, draw);
  };

  // showAsked brings the proposal another page links to into view, marked and
  // with its reasons open, and says so when it waits no more
  function showAsked(box, id) {
    const card = [...box.querySelectorAll('.ask')].find((a) => a.dataset.id === id);
    if (!card) {
      box.querySelector('.top').after(h('p', { class: 'note', id: 'notWaiting' }, 'That proposal is not waiting any more: it has been decided. What still waits is below.'));
      return;
    }
    const group = card.closest('.group');
    if (group) group.querySelector('.opens').click();
    card.classList.add('asked');
    card.querySelector('.whys').click();
    card.scrollIntoView({ block: 'start' });
  }

  // review lists what waits for a decision; asked is the ID of the one a
  // link leads to
  pages.review = async (view, asked) => {
    const draw = async () => {
      const [now, all] = await Promise.all([home(), get('proposals')]);
      const again = () => draw().catch(view.fail);
      const kinds = new Map();
      cards(all, now.access.operator, again).forEach((c) => kinds.set(c.p.kind, [...(kinds.get(c.p.kind) || []), c]));
      view.show(h('div', { class: 'top' }, h('h1', {}, 'Review'), h('span', { class: 'm' }, plural(all.total, 'proposal waits', 'proposals wait') + ' for a decision')),
        now.access.operator ? null : h('p', { class: 'note' }, now.access.reason),
        all.truncated ? h('p', { class: 'm' }, 'The most pressing ' + num(all.proposals.length) + ' are listed.') : null,
        [...kinds].map(([kind, list]) => h('section', {}, h('div', { class: 'sec' }, h('h2', {}, asks(kind)), h('span', { class: 'm' }, num(all.kinds[kind]))),
          list.map((c) => c.card()))),
        all.total ? null : h('p', { class: 'm' }, 'Nothing waits for a decision.'));
    };
    await draw();
    if (asked && view.live()) showAsked(view.box, asked);
  };

  Object.assign(window.AmassApp, { bar, progress, STATES, early, decide });
})();
