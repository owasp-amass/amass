// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The web interface's Settings page: a configuration file as groups of
// settings, with the file itself beside them. The draft is the page's until
// it is saved: the server writes each change into its text, where the
// comments stay, and says whether Amass accepts it.
(function () {
  'use strict';

  const { h, get, post, num, plural, ask, dashboard, control, pages, save: saveFile } = window.AmassApp;

  // the draft, kept while the user looks at other pages: opened is what was
  // opened, now what it has become, and name the file it is for
  let S = null;
  let form = null;
  let files = null;
  let group = 'start';

  const at = (values, path) => path.reduce((v, k) => (v && typeof v === 'object' ? v[k] : undefined), values);
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const pathOf = (f) => f.path.split('.');
  const fields = () => form.groups.flatMap((g) => g.fields.map((f) => ({ ...f, group: g })));
  const isSet = (f) => at(S.now.values, pathOf(f)) !== undefined && at(S.now.values, pathOf(f)) !== null;
  const isChanged = (f) => !same(at(S.now.values, pathOf(f)), at(S.opened.values, pathOf(f)));
  const changed = () => fields().filter(isChanged);
  const dirty = () => !!S && (S.fresh || S.now.content !== S.opened.content);

  window.addEventListener('beforeunload', (ev) => { if (dirty()) ev.preventDefault(); });

  async function open(name) {
    const d = await get('config', { name });
    S = { name: d.name, from: d.name, version: d.version, opened: d, now: d, fresh: false };
  }

  // the changes go one after another, each into the text the last one left
  let last = Promise.resolve();
  function change(edits, after) {
    last = last.then(async () => {
      S.now = await post('config_edit', { name: S.name, content: S.now.content, edits });
      after();
    }).catch((err) => after(err));
    return last;
  }

  pages.settings = async (view, wanted) => {
    const [now, f, list] = await Promise.all([dashboard(), form || get('config_form'), get('config_files')]);
    form = f;
    files = list;
    if (!S) {
      if (files.files.length) await open('');
      else S = { name: '', from: '', version: '', fresh: true, opened: { content: '', values: {}, lines: [] }, now: { content: '', values: {}, lines: [] } };
    }
    if (form.groups.some((g) => g.id === wanted)) group = wanted;

    const status = h('div', { class: 'cfgstatus', role: 'status' });
    const nav = h('div', { class: 'cfgnav' });
    const middle = h('div', { class: 'cfgset' });
    const file = h('div', { class: 'cfgfile', tabindex: 0, 'aria-label': 'The file' });
    const find = h('input', { type: 'search', id: 'cfgFind', placeholder: 'Find a setting', 'aria-label': 'Find a setting', oninput: () => drawMiddle() });
    let focus = '';
    let asText = false;

    // ---- the parts of the page ----

    function drawStatus(err) {
      const n = changed().length;
      const bad = err ? err.message : S.now.error;
      const unsaved = dirty();
      status.replaceChildren(...[bad ? h('span', { class: 'bad' }, '✗ Amass would not accept this file: ' + bad) :
        !Object.keys(S.now.values).length ? h('span', { class: 'm' }, 'This file sets nothing yet, so every setting has its usual value.') : h('span', { class: 'good' }, '✓ Amass accepts this file.'),
      unsaved ? h('span', { class: 'm' }, S.fresh ? 'Not saved yet.' : n ? plural(n, 'setting') + ' changed and not saved.' : 'Its text changed and is not saved.') : null,
      unsaved && n ? h('button', { class: 'link', id: 'showChanges', onclick: showChanges }, 'Show them') : null,
      unsaved && !S.fresh ? h('button', { class: 'link', id: 'undoAll', onclick: () => { S.now = S.opened; drawAll(); } }, 'Undo all') : null,
      ...(S.now.warnings || []).map((w) => h('span', { class: 'm' }, w[0].toUpperCase() + w.slice(1).replace(/\.?$/, '.')))].filter(Boolean));
      save.disabled = !!S.now.error || !unsaved || !files.can_save;
      download.disabled = !S.now.content;
    }

    function drawNav() {
      const parts = new Map();
      form.groups.forEach((g) => parts.set(g.part, [...(parts.get(g.part) || []), g]));
      nav.replaceChildren(...[...parts].flatMap(([part, groups]) => [h('div', { class: 'part' }, part), ...groups.map((g) => {
        const n = g.fields.filter(isSet).length;
        return h('a', { href: '#/settings/' + g.id, 'data-group': g.id, 'aria-current': !find.value && g.id === group ? 'true' : null, onclick: (ev) => {
          ev.preventDefault();
          show(g.id);
        } }, g.title, n ? h('span', { class: 'n', title: plural(n, 'setting') + ' set' }, num(n)) : null);
      })]));
    }

    // show turns to a group, and to one of its settings when path names it
    function show(id, path) {
      group = id;
      find.value = '';
      history.replaceState(null, '', '#/settings/' + id);
      drawNav();
      drawMiddle();
      if (path) {
        const row = middle.querySelector('[data-path="' + CSS.escape(path) + '"]');
        if (row) {
          row.scrollIntoView({ block: 'center' });
          if (row.tagName === 'DETAILS') row.open = true;
          const first = row.querySelector('input, select, button.switch');
          if (first) first.focus({ preventScroll: true });
        }
        lookAt(path);
      } else {
        // back to the group's top, when the page is scrolled past it
        const e = middle.parentElement;
        if (e.getBoundingClientRect().top < e.closest('.page').getBoundingClientRect().top) e.scrollIntoView();
        else if (middle.getBoundingClientRect().top > innerHeight * 0.6) middle.scrollIntoView();
      }
    }

    function drawMiddle() {
      const text = find.value.trim().toLowerCase();
      const g = form.groups.find((x) => x.id === group);
      if (!text) {
        middle.replaceChildren(h('h2', {}, g.title), h('p', { class: 'm' }, g.about), ...g.fields.map(row));
        return;
      }
      drawNav();
      const hits = fields().filter((x) => [x.title, x.about, x.path, x.more, ...(x.parts || []).map((p) => p[1])].join(' ').toLowerCase().includes(text));
      const score = (x) => (x.title.toLowerCase().includes(text) ? 0 : x.path.includes(text) ? 1 : 2);
      hits.sort((a, b) => score(a) - score(b));
      middle.replaceChildren(h('h2', {}, plural(hits.length, 'setting') + ' about “' + find.value.trim() + '”'),
        ...hits.slice(0, 30).map((x) => h('div', {}, h('button', { class: 'link m', onclick: () => show(x.group.id, x.path) }, x.group.title), row(x))));
    }

    // row is one setting: its title and words, its control, its name in the
    // file, and the way back to what is usual
    function row(f) {
      const path = pathOf(f);
      const problem = h('p', { class: 'error', role: 'alert', hidden: true });
      const set = (value, ...under) => change([{ path: [...path, ...under], value }], (err) => {
        problem.hidden = !err;
        problem.textContent = err ? err.message : '';
        marks();
        drawStatus();
        drawNav();
        drawFile();
      });
      const c = control(f, at(S.now.values, path), set, form);
      const usual = (f.default || '').replace(/^(true|false)\b/, (v) => (v === 'true' ? 'on' : 'off')).replace(/^disabled$/, 'off')
        .replace(/^(\d+)([smh])$/, (_, n, u) => plural(Number(n), { s: 'second', m: 'minute', h: 'hour' }[u]));
      const more = h('div', { class: 'moretext', hidden: true }, h('p', {}, f.more), f.example ? h('p', { class: 'm' }, 'For example: ', h('code', {}, f.example)) : null);
      const tail = h('div', { class: 'k' }, h('code', {}, f.path), usual && !['choice', 'rules'].includes(f.control) ? h('span', {}, 'Usually ' + usual + (f.unit && /^\d+$/.test(usual) ? ' ' + f.unit : '') + '.') : null,
        h('button', { class: 'link reset', hidden: true, onclick: () => {
          set(undefined).then(() => { const fresh = row(f); e.replaceWith(fresh); lookAt(f.path); });
        } }, ['parts', 'list', 'rules'].includes(f.control) || !usual ? 'Clear it' : 'Use that'),
        f.more ? h('button', { class: 'link', 'aria-expanded': 'false', onclick: (ev) => { more.hidden = !more.hidden; ev.target.setAttribute('aria-expanded', String(!more.hidden)); } }, 'More') : null);
      const words = h('div', { class: 'q' }, f.title, h('span', { class: 'mark' }));
      const e = c.fold ? h('details', { class: 'set fold', 'data-path': f.path }, h('summary', {}, words, h('span', { class: 'm' }, c.state)), c.fold, tail, more, problem) :
        h('div', { class: 'set', 'data-path': f.path }, h('div', { class: 'side' }, c.side || null), words, f.about ? h('div', { class: 'd' }, f.about) : null, c.below ? h('div', { class: 'below' }, c.below) : null, tail, more, problem);
      e.addEventListener('focusin', () => lookAt(f.path));
      e.markIt = () => {
        e.classList.toggle('changed', isChanged(f));
        tail.querySelector('.reset').hidden = !isSet(f);
      };
      e.markIt();
      return e;
    }
    const marks = () => middle.querySelectorAll('.set').forEach((e) => e.markIt && e.markIt());

    // ---- the file ----

    const linesOf = (path) => {
      const l = S.now.lines.find((x) => x.path.join('.') === path);
      return l ? [l.from, l.to] : null;
    };
    function drawFile() {
      if (asText) return;
      const ours = new Set();
      changed().forEach((f) => {
        // of a group, only the parts that changed are marked
        const l = S.now.lines.filter((x) => (x.path.join('.') + '.').startsWith(f.path + '.') && !same(at(S.now.values, x.path), at(S.opened.values, x.path)));
        const inner = l.filter((x) => at(S.opened.values, x.path) === undefined || !l.some((y) => y !== x && y.path.length > x.path.length && y.from >= x.from && y.to <= x.to));
        inner.forEach((x) => { for (let i = x.from; i <= x.to; i++) ours.add(i); });
      });
      const seen = linesOf(focus);
      const lines = S.now.content.replace(/\n$/, '').split('\n');
      file.replaceChildren(...(S.now.content ? lines.map((text, i) => {
        const n = i + 1;
        const m = /^(\s*(?:- )?)([^\s#:][^:#]*)(:)(\s.*|)$/.exec(text);
        const comment = /^\s*#/.test(text);
        return h('div', { 'data-n': n, class: [ours.has(n) ? 'ours' : '', seen && n >= seen[0] && n <= seen[1] ? 'here' : ''].join(' ').trim() || null },
          comment ? h('span', { class: 'co' }, text) : m ? [m[1], h('span', { class: 'ke' }, m[2]), m[3], h('span', { class: 'va' }, m[4])] : h('span', { class: 'va' }, text || ' '));
      }) : [h('div', { class: 'co' }, '# An empty file')]));
    }
    // lookAt lights the lines of a setting
    function lookAt(path) {
      focus = path;
      middle.querySelectorAll('.set').forEach((e) => e.classList.toggle('at', e.dataset.path === path));
      drawFile();
      const l = linesOf(path);
      const e = l && file.querySelector('[data-n="' + l[0] + '"]');
      if (e) file.scrollTop = Math.max(0, e.offsetTop - file.clientHeight / 3);
    }
    file.addEventListener('click', (ev) => {
      const e = ev.target.closest('[data-n]');
      if (!e || String(getSelection())) return;
      const n = Number(e.dataset.n);
      const holds = S.now.lines.filter((l) => l.from <= n && n <= l.to).sort((a, b) => b.path.length - a.path.length);
      for (const l of holds) {
        const path = l.path.join('.');
        const f = fields().find((x) => path === x.path || path.startsWith(x.path + '.'));
        if (f) {
          show(f.group.id, f.path);
          return;
        }
      }
    });

    const area = h('textarea', { id: 'cfgText', spellcheck: 'false', 'aria-label': 'The file as text', hidden: true });
    const editText = h('button', { class: 'link', id: 'editText', onclick: () => {
      if (!asText) {
        area.value = S.now.content;
        asText = true;
      } else if (area.value !== S.now.content) {
        S.now = { ...S.now, content: area.value };
        change([], (err) => { asText = false; if (err) S.now.error = err.message; drawAll(); });
        return;
      } else {
        asText = false;
      }
      drawAll();
    } }, 'Edit as text');

    // ---- the file as a whole ----

    const pick = h('select', { id: 'cfgPick', 'aria-label': 'Configuration file', onchange: async () => {
      const name = pick.value;
      pick.value = S.name;
      if (name === S.name || !(await leave())) return;
      open(name).then(drawAll, (err) => drawStatus(err));
    } });
    // leave asks before a draft that was not saved is given up
    async function leave() {
      if (!dirty()) return true;
      return ask('Give up what you changed?', (S.name || 'The new file') + ' has changes that are not saved.', 'Give them up', async () => {});
    }

    const create = h('button', { id: 'cfgNew', onclick: async () => {
      if (!(await leave())) return;
      const name = h('input', { type: 'text', id: 'cfgName', placeholder: 'client-a.yaml', autocomplete: 'off', spellcheck: 'false' });
      const start = h('select', { id: 'cfgFrom' }, h('option', { value: '' }, 'An empty file'), files.files.map((x) => h('option', { value: 'file:' + x.name }, 'A copy of ' + x.name)),
        form.examples.map((x) => h('option', { value: 'example:' + x.name }, x.title)));
      const about = h('p', { class: 'm' });
      const tell = () => {
        const x = form.examples.find((y) => 'example:' + y.name === start.value);
        about.textContent = x ? x.about : start.value ? 'With all its settings. Its hidden passwords go with it.' : 'Every setting has its usual value until you change it.';
      };
      start.addEventListener('change', tell);
      tell();
      const done = await ask('New configuration file', h('div', {}, h('div', { class: 'field' }, h('label', { for: 'cfgName' }, 'Its name'), name), h('div', { class: 'field' }, h('label', { for: 'cfgFrom' }, 'Start from'), start, about)), 'Create', async () => {
        const named = /\.ya?ml$/.test(name.value.trim()) ? name.value.trim() : name.value.trim() + '.yaml';
        if (!/^[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml$/.test(named)) throw new Error('Give it a name of letters, digits, dots, dashes and underscores.');
        if (files.files.some((x) => x.name === named)) throw new Error('There is a file ' + named + ' already.');
        const [kind, from] = start.value ? [start.value.slice(0, start.value.indexOf(':')), start.value.slice(start.value.indexOf(':') + 1)] : ['', ''];
        const d = kind ? await get('config', kind === 'file' ? { name: from } : { example: from }) : { content: '', values: {}, lines: [] };
        S = { name: named, from: kind === 'file' ? from : '', version: '', fresh: true, opened: d, now: d };
      });
      if (done) drawAll();
    } }, 'New file…');

    const download = h('button', { id: 'cfgDownload', onclick: () => saveFile(S.name || 'config.yaml', 'application/yaml', S.now.content), title: 'Hidden passwords stay hidden in a downloaded file' }, 'Download');

    // a line that begins with ! says a change the lines above cannot show,
    // a password that changes: it is drawn so that it is not read past
    const diff = (text) => h('pre', { class: 'diff' }, text.split('\n').map((l) => h('div', { class: l.startsWith('+ ') ? 'add' : l.startsWith('- ') ? 'del' : l.startsWith('! ') ? 'note' : 'm' }, l || ' ')));
    const save = h('button', { id: 'cfgSave', class: 'primary', title: files.can_save ? null : files.reason, onclick: async () => {
      await last;
      const draft = { name: S.name, from: S.from, content: S.now.content, version: S.version };
      let q;
      try {
        q = await post('config_save', draft);
      } catch (err) {
        drawStatus(err);
        return;
      }
      const done = await ask(q.question, q.changes ? h('div', {}, diff(q.changes), h('p', { class: 'm' }, 'What the file holds now is kept beside it as ' + S.name + '.previous.')) : h('p', { class: 'm' }, 'It is saved beside config.yaml. Choose it in New enumeration to use it.'), 'Save', async () => {
        const out = await post('config_save', { ...draft, confirm: q.confirm });
        if (!out.saved) throw new Error('The file changed while you read this. Try again.');
        S = { name: out.saved.name, from: out.saved.name, version: out.saved.version, opened: out.saved, now: out.saved, fresh: false };
        files = await get('config_files');
      });
      if (done) drawAll();
    } }, 'Save…');

    function showChanges() {
      const said = (v) => (v === undefined || v === null ? 'not set' : typeof v === 'string' ? v : JSON.stringify(v));
      ask('What you changed', h('table', { id: 'changesTable' }, h('thead', {}, h('tr', {}, h('th', {}, 'Setting'), h('th', {}, 'Was'), h('th', {}, 'Is now'))),
        h('tbody', {}, changed().map((f) => h('tr', {}, h('td', {}, h('b', {}, f.title), h('br'), h('span', { class: 'm' }, f.group.title)), h('td', {}, said(at(S.opened.values, pathOf(f)))), h('td', {}, said(at(S.now.values, pathOf(f)))))))), 'Close', async () => {});
    }

    function drawAll() {
      pick.replaceChildren(...files.files.map((x) => h('option', { value: x.name }, x.name + (x.in_use ? ' (in use)' : ''))), ...(S.fresh ? [h('option', { value: S.name }, (S.name || 'config.yaml') + ' (new)')] : []));
      pick.value = S.name;
      area.hidden = !asText;
      file.hidden = asText;
      editText.textContent = asText ? 'Use this text' : 'Edit as text';
      drawStatus();
      drawNav();
      drawMiddle();
      drawFile();
    }

    view.show(h('div', { class: 'top' }, h('h1', {}, 'Settings'), pick, create, h('span', { class: 'gap' }), download, save),
      files.can_save ? null : h('p', { class: 'note' }, files.reason), status,
      h('div', { class: 'cfg' }, h('div', {}, find, nav), middle, h('div', { class: 'cfgright' }, h('div', { class: 'sec' }, h('h2', {}, 'The file'), editText), file, area,
        h('p', { class: 'm' }, 'Click a line to go to its setting. Comments stay where they are.', now.access.operator ? ' A saved file is used by the next enumeration.' : ''))));
    drawAll();
  };
})();
