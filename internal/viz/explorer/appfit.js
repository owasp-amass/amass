// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// How two organizations relate: the answers a person chooses from, which the
// Review page and the graph both offer, and an organization's other names
// and related organizations, which its details in the graph show.
(function () {
  'use strict';

  const { h, num } = window.AmassApp;

  let forms = 0;

  // answers is the choice of how two organizations relate, from what the
  // server says each answer means. The one that fits best is chosen, and
  // those with the two the other way around are a click away. changed runs
  // with the answer at every choice; chosen gives it, or null.
  function answers(d, changed) {
    const all = d.plain.answers || [];
    const notes = d.plain.notes || [];
    const name = 'fit' + (++forms);
    const partner = (a) => all.find((b) => b.turned !== a.turned && (b.as === 'has_' + a.as || a.as === 'has_' + b.as));
    let chosen = all.find((a) => a.best) || null;
    let turned = !!(chosen && chosen.turned);
    const box = h('div', { class: 'fits', role: 'radiogroup', 'aria-label': 'How they relate' });
    const choose = (a) => {
      chosen = a;
      box.querySelectorAll('.fit').forEach((l) => l.classList.toggle('on', l.querySelector('input').checked));
      noted.hidden = !(a && a.as === 'same' && notes.length);
      if (changed) changed(a);
    };
    const noted = h('div', { class: 'm', hidden: true }, notes.map((n) => h('div', {}, n)));
    const draw = () => {
      box.replaceChildren(...all.filter((a) => !partner(a) || !!a.turned === turned).map((a) => {
        const input = h('input', { type: 'radio', name, value: a.as || 'unrelated', checked: a === chosen, onchange: () => choose(a) });
        return h('label', { class: 'fit' + (a === chosen ? ' on' : '') }, input, h('span', {}, h('b', {}, a.says),
          a.best ? h('span', { class: 'fitsbest' }, 'fits best') : null, h('span', { class: 'm' }, a.hint)));
      }));
      choose(chosen);
    };
    const other = h('button', { class: 'link turn', type: 'button', onclick: () => {
      turned = !turned;
      const now = chosen && partner(chosen);
      if (now) chosen = now;
      draw();
    } }, '⇄ The other way around');
    draw();
    return { node: h('div', {}, box, all.some(partner) ? other : null, noted), chosen: () => chosen };
  }

  // decisionOf is the decision that gives an answer to a question
  const decisionOf = (id, a) => (a.as ? { id, decision: 'approve', as: a.as } : { id, decision: 'reject' });

  const GROUPS = { part: 'Part of', subsidiary: 'Subsidiary of', has_part: 'Its parts', has_subsidiary: 'Its subsidiaries', affiliate: 'Affiliated with' };
  const SHOWN = 6;

  // few shows the first of a list and a button for the rest
  function few(list, item) {
    const box = h('div', {}, list.slice(0, SHOWN).map(item));
    if (list.length > SHOWN) {
      const more = h('button', { class: 'link', type: 'button', onclick: () => more.replaceWith(...list.slice(SHOWN).map(item)) }, num(list.length - SHOWN) + ' more');
      box.append(more);
    }
    return box;
  }

  // related is an organization's other names and related organizations. on
  // does what the graph can do with them: open shows one, bring draws them
  // all, asked shows a question that waits, and relate starts one, where the
  // link may.
  function related(d, on) {
    const o = d.organizations;
    if (!o) return null;
    const line = (org, go) => h('div', {}, h('button', { class: 'link', type: 'button', onclick: go }, org.label));
    const rows = (o.groups || []).map((g) => [GROUPS[g.fit] || g.fit, few(g.organizations, (org) => line(org, () => on.open(org.id)))]);
    if ((d.asked || []).length) rows.push(['To decide', few(d.asked, (org) => line(org, () => on.asked(org.proposal)))]);
    const ids = [...new Set((o.groups || []).flatMap((g) => g.organizations.map((org) => org.id)))];
    const names = o.names || [];
    return h('div', { class: 'related' },
      names.length ? h('h3', {}, 'Also known as') : null, names.length ? few(names, (n) => h('div', {}, n)) : null,
      rows.length || on.relate ? h('h3', {}, 'Related organizations') : null,
      rows.length ? h('dl', {}, rows.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])) : on.relate ? h('div', { class: 'muted' }, 'None recorded.') : null,
      h('div', { class: 'actions' }, ids.length ? h('button', { type: 'button', onclick: () => on.bring(ids) }, 'Show them in the graph') : null,
        on.relate ? h('button', { type: 'button', onclick: on.relate }, 'Relate to another organization…') : null));
  }

  // pick finds the organization to relate another to: find searches, and
  // picked runs with the one chosen
  function pick(label, find, picked) {
    const list = h('ul', { class: 'orgpick' });
    const input = h('input', { type: 'text', id: 'otherOrg', autocomplete: 'off', spellcheck: 'false', placeholder: 'Its name' });
    let asked = 0;
    let typing = 0;
    input.addEventListener('input', () => {
      clearTimeout(typing);
      const text = input.value.trim();
      const mine = ++asked;
      if (text.length < 2) {
        list.replaceChildren();
        return;
      }
      typing = setTimeout(async () => {
        let found;
        try {
          found = await find(text);
        } catch (err) {
          if (mine === asked) list.replaceChildren(h('li', { class: 'error' }, err.message));
          return;
        }
        if (mine !== asked) return;
        list.replaceChildren(...(found.length ? found.map((o) => h('li', {}, h('button', { class: 'link', type: 'button', onclick: () => picked(o) }, o.label))) :
          [h('li', { class: 'muted' }, 'No stored organization has that in its name.')]));
      }, 250);
    });
    return h('div', { class: 'field' }, h('label', { for: 'otherOrg' }, label), input, list);
  }

  window.AmassApp.fit = { answers, decisionOf, related, pick };
})();
