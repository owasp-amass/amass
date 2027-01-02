// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The web interface's Review page, and the cards of proposals to decide that
// the Dashboard shows too.
(function () {
  'use strict';

  const { h, get, post, reviewer, num, plural, ask, why, asks, record, effect, dashboard, base, pages, fit } = window.AmassApp;

  // decide asks a decision's question and carries it out when confirmed; it
  // gives whether it was decided. What it does is said in plain words, with
  // the full record under them; taking a decision back has only the record.
  // id is a proposal's, or a list of those decided together.
  async function decide(id, decision, extra, asked) {
    const ids = [id].flat();
    const each = ids.map((one) => ({ id: one, decision, ...fit.posted(extra || {}) }));
    const question = () => Promise.all(each.map((d) => get('confirm', { ...d, only: d.only ? 'true' : '' }))).then((all) => all.map((q) => q.message).join('\n\n'));
    const person = decision === 'approve' && each[0].as === 'person';
    const about = decision === 'retract' ? null : await explained(ids).catch(() => null);
    const does = (extra && extra.does) || effect(about, decision, each[0].as);
    // which organization a unit is a part of, or several relate to
    const place = fit.placing(about, each[0]) ? fit.parents(about, organizations, (p) => placed(p)) : null;
    const under = (p) => each.forEach((d) => { d.under = p ? p.under : undefined; });
    if (place) under(place.chosen());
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
    const effects = h('p', { hidden: !does }, does);
    async function placed(p) {
      effects.textContent = fit.parentEffect(about, p, place.best, ids.length > 1);
      under(p);
      if (p && full) said.textContent = await question().catch((err) => err.message);
    }
    const body = h('div', {}, asked ? h('p', { class: 'asked' }, asked) : null, place ? place.node : null, effects,
      full ? null : said,
      person ? h('div', { class: 'field' }, h('label', { for: 'writtenAs' }, 'Their full name'), written,
        h('div', { class: 'm' }, 'Only if the name above is not the whole of it. It must have the same letters.')) : null,
      h('div', { class: 'field' }, h('label', { for: 'reviewer' }, 'Your name'), you, h('div', { class: 'm' }, 'Recorded with this decision, and kept in this browser for the next one.')), full);
    if (place && extra && extra.another) place.another();
    const title = extra && extra.fit ? 'Record this answer?' : { approve: 'Approve', reject: 'Reject', retract: 'Take back' }[decision] + (ids.length > 1 ? ' all ' + num(ids.length) + '?' : ' this?');
    // of several, those that fail are the ones Confirm tries again; what was
    // decided stays so when the rest is left
    let left = each;
    const all = await ask(title, body, 'Confirm', async () => {
      if (place && !place.chosen()) throw new Error('Choose the organization first.');
      each[0].name = person && written.value.trim() ? written.value.trim() : undefined;
      if (person) said.textContent = await question();
      const out = await post('decide', { decisions: left, reviewer: reviewer(you.value) || undefined });
      const bad = out.results.filter((r) => !r.ok);
      left = left.filter((d) => bad.some((r) => r.id === d.id));
      if (bad.length) throw new Error((ids.length > 1 ? num(bad.length) + ' of ' + num(ids.length) + ' could not be decided: ' : '') + bad[0].error);
    });
    return all || left.length < each.length;
  }

  // organizations finds the stored organizations with a text in their names
  const organizations = (q) => get('search', { q, types: 'Organization' });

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

  // relating is the choice of how two organizations relate, read when it is
  // first shown
  function relating(p, act, open) {
    const box = h('div', { hidden: true });
    const more = h('button', { class: 'answers primary', onclick: async () => {
      more.hidden = true;
      box.hidden = false;
      box.replaceChildren(h('p', { class: 'm' }, 'Reading…'));
      try {
        const d = await get('proposal', { id: p.id });
        const next = h('button', { class: 'primary', onclick: () => {
          const a = form.chosen();
          const { decision, ...answer } = fit.decisionOf(undefined, a);
          act(decision, { ...answer, id: p.id, fit: true })();
        } }, 'Continue…');
        const form = fit.answers(d, (a) => { next.disabled = !a; }, { find: organizations, read: (id) => get('proposal', { id }) });
        box.replaceChildren(form.node, next);
      } catch (err) {
        box.replaceChildren(h('p', { class: 'error' }, err.message));
      }
    } }, 'Answer…');
    if (open) more.click();
    return [more, box];
  }

  // proposal is one proposal to decide; done runs once it is. open shows at
  // once the answers a question about two organizations takes.
  function proposal(p, operator, done, open) {
    const [act, fail] = acting(p.id, p.question, done);
    const [more, answer] = reasons([p.id]);
    const kinds = p.kind === 'name_kind';
    const pair = p.kind === 'org_fit';
    const [choose, choices] = pair && operator ? relating(p, act, open) : [];
    return h('div', { class: 'ask', 'data-id': p.id }, h('div', { class: 'q' }, p.question || p.heading),
      p.reason ? h('div', { class: 'm' }, p.reason) : null, choices,
      h('div', { class: 'acts' }, choose,
        operator && !kinds && !pair ? h('button', { class: 'primary', onclick: act('approve') }, 'Approve…') : null,
        operator && p.unit ? h('button', { onclick: act('approve', { another: true }) }, 'Another organization…') : null,
        operator && kinds ? h('button', { onclick: act('approve', { as: 'person' }) }, 'A person…') : null,
        operator && kinds ? h('button', { onclick: act('approve', { as: 'organization' }) }, 'An organization…') : null,
        operator && !pair ? h('button', { onclick: act('reject') }, 'Reject…') : null, more,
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
    const pair = list[0].kind === 'org_fit';
    const names = list.map((p) => p.new_unit || ((p.assets || []).find((a) => a.id === p.about) || { label: p.question }).label);
    return h('div', { class: 'ask group' }, h('div', { class: 'q' }, g.question), g.reason ? h('div', { class: 'm' }, 'For each: ' + g.reason[0].toLowerCase() + g.reason.slice(1)) : null,
      h('div', { class: 'names' }, names.join(', ')),
      h('div', { class: 'acts' }, operator ? h('button', { class: 'primary', onclick: act('approve') }, pair ? 'Yes, all of them…' : 'Approve all…') : null,
        operator && (pair || list[0].unit) ? h('button', { onclick: act('approve', { another: true }) }, 'Another organization…') : null,
        operator ? h('button', { onclick: act('reject') }, pair ? 'No, none are related…' : 'Reject all…') : null, more, open), answer, fail, each);
  }

  // cards are the proposals to decide, each with its kind, with those asked
  // together in one card where the first of them stands
  function cards(all, operator, done) {
    const byID = new Map(all.proposals.map((p) => [p.id, p]));
    const groupOf = new Map((all.together || []).flatMap((g) => g.ids.map((id) => [id, g])));
    const shown = new Set();
    return all.proposals.flatMap((p) => {
      const g = groupOf.get(p.id);
      if (!g) return [{ p, card: (open) => proposal(p, operator, done, open) }];
      if (shown.has(g)) return [];
      shown.add(g);
      return [{ p, card: () => together(g, g.ids.map((id) => byID.get(id)), operator, done) }];
    });
  }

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
    const choose = card.querySelector('.answers');
    if (choose && !choose.hidden) choose.click();
    card.querySelector('.whys').click();
    card.scrollIntoView({ block: 'start' });
  }

  // review lists what waits for a decision; asked is the ID of the one a
  // link leads to
  pages.review = async (view, asked) => {
    const draw = async () => {
      const [now, all] = await Promise.all([dashboard(), get('proposals')]);
      const again = () => draw().catch(view.fail);
      const kinds = new Map();
      cards(all, now.access.operator, again).forEach((c) => kinds.set(c.p.kind, [...(kinds.get(c.p.kind) || []), c]));
      view.show(h('div', { class: 'top' }, h('h1', {}, 'Review'), h('span', { class: 'm' }, plural(all.total, 'proposal waits', 'proposals wait') + ' for a decision')),
        now.access.operator ? null : h('p', { class: 'note' }, now.access.reason),
        all.truncated ? h('p', { class: 'm' }, 'The most pressing ' + num(all.proposals.length) + ' are listed.') : null,
        [...kinds].map(([kind, list]) => h('section', {}, h('div', { class: 'sec' }, h('h2', {}, asks(kind)), h('span', { class: 'm' }, num(all.kinds[kind]))),
          list.map((c, i) => c.card(i === 0)))),
        all.total ? null : h('p', { class: 'm' }, 'Nothing waits for a decision.'));
    };
    await draw();
    if (asked && view.live()) showAsked(view.box, asked);
  };

  Object.assign(window.AmassApp, { cards, decide });
})();
