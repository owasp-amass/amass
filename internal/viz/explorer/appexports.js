// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The web interface's Exports and Data sources pages: files for other
// tools, what is sent to the ones that are set up, and which data sources
// have the credentials they need.
(function () {
  'use strict';

  const { h, get, post, tool, num, ask, dashboard, when, subjectBar, choices, pages, save } = window.AmassApp;

  const path = (...parts) => '#/' + parts.filter(Boolean).map(encodeURIComponent).join('/');

  // busy shows on a button that its work goes on, for how long
  async function busy(button, text, work) {
    const was = button.textContent;
    const started = Date.now();
    button.disabled = true;
    button.textContent = text + '…';
    const tick = setInterval(() => { button.textContent = text + '… ' + Math.round((Date.now() - started) / 1000) + ' s'; }, 1000);
    try {
      return await work();
    } finally {
      clearInterval(tick);
      button.disabled = false;
      button.textContent = was;
    }
  }

  // ---- exports ----

  pages.exports = async (view, wanted) => {
    const go = (x) => { location.hash = path('exports', x); };
    const [now, menu, s] = await Promise.all([dashboard(), get('exports'), subjectBar(wanted, go)]);
    const subject = () => s.input.value.trim();
    s.bar.querySelector('button').hidden = true; // each file is made for what is typed

    // file is one file: what it is, what can be chosen of it, and its
    // download with what the command says of it
    function file(f) {
      const chosen = (f.options || []).map((o) => {
        const e = h('select', { 'aria-label': f.title + ': ' + o.title }, o.choices.map(([v, text]) => h('option', { value: v }, text)));
        return { name: o.name, e, box: h('label', {}, o.title + ' ', e) };
      });
      const said = h('div', { class: 'said', role: 'status' });
      const button = h('button', { onclick: async () => {
        said.replaceChildren();
        if (!subject()) {
          s.input.focus();
          return;
        }
        try {
          const made = await busy(button, 'Making it', () => get('export_file', { name: f.name, subject: subject(), ...Object.fromEntries(chosen.map((c) => [c.name, c.e.value])) }));
          if (made.candidates) {
            said.replaceChildren(choices(made.candidates, go));
            return;
          }
          save(made.subject + '-' + made.file, made.type, made.content);
          said.replaceChildren(h('p', { class: 'good' }, 'Saved as ' + made.subject + '-' + made.file + '.'), ...made.notes.map((n) => h('p', { class: 'm' }, n)));
        } catch (err) {
          said.replaceChildren(h('p', { class: 'error', role: 'alert' }, err.message));
        }
      } }, 'Download');
      return h('div', { class: 'xfile', 'data-file': f.name }, h('div', {}, h('b', {}, f.title), h('div', { class: 'm' }, f.about), chosen.length ? h('div', { class: 'filters' }, chosen.map((c) => c.box)) : null, said), button);
    }

    const parts = new Map();
    menu.files.forEach((f) => parts.set(f.part, [...(parts.get(f.part) || []), f]));
    const files = [...parts].map(([part, list], i) => h('section', {}, h('h2', {}, part),
      i === parts.size - 1 ? h('p', { class: 'm' }, menu.scope ? 'These hold only what the engagement’s scope allows: ' + menu.scope + '.' :
        ['No engagement scope is set, so these hold everything the target uses, a provider’s addresses among it. ', h('a', { href: '#/settings/exports' }, 'Set one')]) : null, list.map(file)));

    view.show(h('div', { class: 'top' }, h('h1', {}, 'Exports'), s.bar), h('div', { class: 'beside' }, h('div', { id: 'files' }, files),
      h('div', { id: 'send' }, now.access.operator ? [deliveries(), systems()] : [h('h2', {}, 'Send to your tools'), h('p', { class: 'note' }, now.access.reason)])));

    function deliveries() {
      const log = h('div', { role: 'status' });
      const send = h('button', { id: 'deliver', class: 'primary', disabled: !menu.deliveries.length, onclick: async () => {
        log.replaceChildren();
        try {
          const q = await busy(send, 'Preparing', () => post('deliver', { subject: subject() }));
          if (q.candidates) {
            log.replaceChildren(choices(q.candidates, go));
            return;
          }
          let done = null;
          await ask(q.question, h('div', {}, q.failed ? h('p', { class: 'note warn' }, 'Some of it cannot be sent as it is. The preview says why.') : null, h('pre', { class: 'said' }, q.log)), 'Send', async () => {
            done = await post('deliver', { subject: q.subject, confirm: q.confirm });
            if (!done.done) throw new Error('The deliveries changed while you read this. Try again.');
          });
          if (done) log.replaceChildren(h('p', { class: done.failed ? 'error' : 'good' }, done.failed ? 'Some of it was not sent:' : 'Sent.'), h('pre', { class: 'said' }, done.log));
        } catch (err) {
          log.replaceChildren(h('p', { class: 'error', role: 'alert' }, err.message));
        }
      } }, 'Preview and send…');
      return h('section', {}, h('h2', {}, 'Send to your tools'), menu.delivery_error ? h('p', { class: 'error' }, menu.delivery_error) : null,
        menu.deliveries.length ? [h('p', { class: 'm' }, 'Your configuration names these. You see what each would send before anything is sent.'), h('ul', { class: 'deliveries' }, menu.deliveries.map((d) => h('li', {}, d)))] :
          h('p', { class: 'm' }, 'Your configuration names nothing to send. Say what goes where in ', h('a', { href: '#/settings/exports' }, 'Settings'), '.'), menu.deliveries.length ? send : null, log);
    }

    const STATES = { ok: ['good', 'Works'], ready: ['good', 'Set up'], unreachable: ['bad', 'Does not answer'], problem: ['bad', 'Not right yet'], 'not set up': ['m', 'Not set up'] };
    function systems() {
      const out = h('div', { id: 'systems', role: 'status' });
      const check = h('button', { id: 'check', onclick: async () => {
        try {
          const r = (await busy(check, 'Checking', () => tool('export_check'))).result;
          out.replaceChildren(h('p', { class: 'm' }, r.systems.length ? '' : 'None is set up.'), h('ul', {}, r.systems.map((x) => {
            const [c, text] = STATES[x.state] || ['m', x.state];
            return h('li', {}, h('b', {}, x.name), ' ', h('span', { class: c }, text), h('div', { class: 'm' }, x.use + (x.detail ? '. ' + x.detail : '')));
          })), r.others_not_set_up.length ? h('p', { class: 'm' }, 'Not set up: ' + r.others_not_set_up.join(', ') + '.') : '');
        } catch (err) {
          out.replaceChildren(h('p', { class: 'error', role: 'alert' }, err.message));
        }
      } }, 'Check them');
      return h('section', {}, h('h2', {}, 'Are they set up?'), h('p', { class: 'm' }, 'Asks each system that is set up whether it answers and takes its credentials. Nothing is sent or changed.'), check, out);
    }
  };

  // ---- data sources ----

  pages.sources = async (view) => {
    const now = await dashboard();
    if (!now.access.operator) {
      view.show(h('h1', {}, 'Data sources'), h('p', { class: 'note' }, now.access.reason));
      return;
    }
    const table = h('tbody', {});
    const lead = h('p', { class: 'lead' });
    const why = h('p', { class: 'note', hidden: true });
    let list = { sources: [] };

    async function read() {
      list = await get('sources');
      const has = list.sources.filter((s) => s.from.length);
      lead.textContent = num(has.length) + ' of the ' + num(list.sources.length) + ' data sources that need credentials have them. A source without them is skipped, and all the others need none.';
      why.hidden = list.can_add;
      why.textContent = list.reason || '';
      table.replaceChildren(...[...has, ...list.sources.filter((s) => !s.from.length)].map(row));
    }

    function row(s) {
      const act = h('td', { class: 'n' });
      const add = h('button', { disabled: !list.can_add, onclick: async () => {
        const set = h('input', { type: 'text', id: 'keySet', list: 'keySets', placeholder: 'shared', autocomplete: 'off', spellcheck: 'false' });
        const sets = [...new Set(['shared', ...list.sources.flatMap((x) => x.from.filter((f) => f !== 'environment'))])];
        let page = null;
        const done = await ask('Credentials for ' + s.name, h('div', {}, h('p', {}, 'You enter them on a separate page, which stores them encrypted. It asks for: ' + s.needs.join(', ') + '.'),
          h('div', { class: 'field' }, h('label', { for: 'keySet' }, 'Credential set'), set, h('datalist', { id: 'keySets' }, sets.map((x) => h('option', { value: x }))),
            h('div', { class: 'm' }, 'Leave it empty unless you keep a set for each client.'))), 'Get the page', async () => { page = (await tool('add_data_source_key', { source: s.name, set: set.value.trim() })).result; });
        if (done) act.replaceChildren(h('a', { href: page.url, target: '_blank', rel: 'noopener', class: 'keypage' }, 'Enter the credentials'), h('div', { class: 'm' }, 'Works once, until ' + when(page.expires).replace(/^today, /, '')));
      } }, s.from.length ? 'Add more…' : 'Add…');
      act.append(add);
      return h('tr', { 'data-source': s.name }, h('td', {}, h('b', {}, s.name), s.free ? h('span', { class: 'm' }, ' free') : null), h('td', {}, s.finds), h('td', {}, s.needs.join(', ')),
        h('td', {}, s.from.length ? s.from.map((f) => h('div', {}, f === 'environment' ? 'the environment' : ['set ' + f + ' ', h('button', { class: 'link', 'aria-label': 'Remove the ' + s.name + ' credentials from the set ' + f, onclick: () => remove(s, f) }, 'Remove…')])) : h('span', { class: 'm' }, 'none')), act);
    }

    async function remove(s, set) {
      const q = await post('key_remove', { source: s.name, set });
      if (await ask(q.question, 'Enumerations that use the set skip ' + s.name + ' from then on. They cannot be brought back, only entered again.', 'Remove', () => post('key_remove', { source: s.name, set, confirm: q.confirm }))) await read();
    }

    await read();
    view.show(h('h1', {}, 'Data sources'), lead, why, h('table', { id: 'sources' }, h('thead', {}, h('tr', {}, ['Source', 'What it finds', 'It needs', 'Credentials from', ''].map((t) => h('th', {}, t)))), table),
      h('p', { class: 'm' }, 'A run takes a source’s credentials from the sets its configuration names, then the environment, then the shared set. ', h('a', { href: '#/settings/secrets' }, 'Choose the sets')));
    // the credentials are entered in another window; coming back shows them
    const again = () => { if (view.live() && !document.hidden) read().catch(() => { /* the page says it when it is used */ }); };
    window.addEventListener('focus', again);
    window.addEventListener('hashchange', () => window.removeEventListener('focus', again), { once: true });
  };
})();
