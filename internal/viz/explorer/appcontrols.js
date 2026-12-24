// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The controls of the Settings page. Each is made with the setting's field,
// its value (undefined when the file does not set it), what it usually is,
// and set(value, under), which writes the setting: undefined takes it out
// of the file, and under names a part of it.
(function () {
  'use strict';

  const { h } = window.AmassApp;

  // usual reads a default as the catalog writes it
  const usualSwitch = (field) => /^true\b/.test(field.default || '');

  function toggle(on, label, change, id) {
    const b = h('button', { class: 'switch', role: 'switch', id, 'aria-checked': String(on), 'aria-label': label, onclick: () => {
      const now = b.getAttribute('aria-checked') !== 'true';
      b.setAttribute('aria-checked', String(now));
      change(now);
    } });
    return b;
  }

  function text(value, label, change, attrs) {
    const i = h('input', { type: 'text', 'aria-label': label, value: value === undefined || value === null ? '' : String(value), autocomplete: 'off', spellcheck: 'false', ...attrs,
      onchange: () => change(i.value.trim() || undefined) });
    return i;
  }

  function number(field, value, change, step) {
    const i = h('input', { type: 'number', 'aria-label': field.title, value: value === undefined ? '' : value, min: field.min, max: field.max, step: step || 1,
      placeholder: /^\d+(\.\d+)?/.test(field.default || '') ? /^\d+(\.\d+)?/.exec(field.default)[0] : '', onchange: () => change(i.value === '' ? undefined : Number(i.value)) });
    return h('span', { class: 'unit' }, i, field.unit ? ' ' + field.unit : null);
  }

  // a duration of one unit is a number and its unit; any other is written as
  // Go writes it
  const UNITS = { s: 'seconds', m: 'minutes', h: 'hours' };
  function duration(label, value, usual, change) {
    const one = /^(\d+)([smh])$/.exec(value === undefined ? '' : String(value));
    if (value !== undefined && !one) return text(value, label, change, { class: 'short' });
    const u = /^(\d+)([smh])$/.exec(usual || '');
    const n = h('input', { type: 'number', min: 0, 'aria-label': label, value: one ? one[1] : '', placeholder: u ? u[1] : '' });
    const unit = h('select', { 'aria-label': label + ': unit' }, Object.entries(UNITS).map(([k, name]) => h('option', { value: k }, name)));
    unit.value = one ? one[2] : u ? u[2] : 'm';
    const both = () => change(n.value === '' ? undefined : n.value + unit.value);
    n.addEventListener('change', both);
    unit.addEventListener('change', () => { if (n.value !== '') both(); });
    return h('span', { class: 'unit' }, n, ' ', unit);
  }

  function choice(field, value, change) {
    const usual = Object.keys(field.choices).find((k) => (field.default || '').startsWith(k));
    const s = h('select', { 'aria-label': field.title, onchange: () => change(s.value || undefined) },
      h('option', { value: '' }, usual ? field.choices[usual] + ' (usual)' : 'Not set'), Object.entries(field.choices).map(([k, name]) => h('option', { value: k }, name)));
    if (value !== undefined && !(String(value) in field.choices)) s.append(h('option', { value: String(value) }, String(value)));
    s.value = value === undefined ? '' : String(value);
    return s;
  }

  // items is a list, one after another, with a place to add more; several
  // are added at once when they are pasted
  function items(field, value, change, placeholder) {
    let now = Array.isArray(value) ? [...value] : value === undefined || value === null ? [] : [value];
    const read = (s) => (/^\d+$/.test(s) ? Number(s) : s);
    const list = h('ul', { class: 'items' });
    const add = h('input', { type: 'text', 'aria-label': 'Add to ' + field.title, placeholder: placeholder || 'Add…', autocomplete: 'off', spellcheck: 'false' });
    const say = () => change(now.length ? now : undefined);
    const draw = () => list.replaceChildren(...now.map((x, i) => h('li', {}, String(x), h('button', { class: 'x', title: 'Take ' + x + ' out', 'aria-label': 'Take ' + x + ' out', onclick: () => {
      now = now.filter((_, j) => j !== i);
      draw();
      say();
    } }, '×'))));
    const more = () => {
      const typed = add.value.split(field.lines ? /\n/ : /[\s,]+/).map((s) => s.trim()).filter(Boolean).map((s) => (field.control === 'numbers' || field.path === 'scope.ports' ? read(s.replace(/^AS/i, '')) : s));
      const fresh = typed.filter((x, i) => !now.includes(x) && typed.indexOf(x) === i);
      add.value = '';
      if (!fresh.length) return;
      now = [...now, ...fresh];
      draw();
      say();
    };
    add.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); more(); } });
    add.addEventListener('change', more);
    add.addEventListener('paste', (ev) => {
      const pasted = ev.clipboardData.getData('text');
      if (!pasted.includes('\n')) return;
      ev.preventDefault();
      pasted.split(/\r?\n/).forEach((line) => { add.value = line; more(); });
    });
    draw();
    return h('div', { class: 'list' }, list, add);
  }

  // words is a switch with the word lists it reads
  function words(field, value, set) {
    const v = value || {};
    return { side: toggle(!!v.enabled, field.title, (on) => set(on, 'enabled')),
      below: items({ ...field, title: 'the word lists', lines: true }, v.wordlists, (list) => set(list, 'wordlists'), 'Add a word list file…') };
  }

  // parts is a group's own settings, each with a small control
  function parts(field, value, set) {
    const v = value || {};
    const one = ([name, title, control]) => {
      const change = (x) => set(x, name);
      const label = field.title + ': ' + title;
      if (control === 'switch') return toggle(v[name] === undefined ? name === 'enabled' : !!v[name], label, change);
      if (control === 'duration') return duration(label, v[name], '', change);
      if (control === 'number') return number({ title: label, min: 0 }, v[name], change);
      return text(v[name], label, change);
    };
    const grid = h('div', { class: 'parts' }, field.parts.flatMap((p) => [h('span', {}, p[1]), h('div', {}, one(p))]));
    if (!field.fold) return { below: grid };
    return { fold: grid, state: Object.keys(v).length ? 'set' : '' };
  }

  // pairs is a map of names to values
  function pairs(field, value, change) {
    let now = Object.entries(value || {}).map(([k, v]) => [k, Array.isArray(v) ? v.join(', ') : String(v)]);
    const box = h('div', { class: 'pairs' });
    const say = () => {
      const out = {};
      now.filter(([k, v]) => k && v !== '').forEach(([k, v]) => {
        out[k] = field.value === 'number' ? Number(v) : field.value === 'list' ? v.split(/[\s,]+/).filter(Boolean) : v;
      });
      change(Object.keys(out).length ? out : undefined);
    };
    const draw = () => box.replaceChildren(...now.map((pair, i) => h('div', {}, text(pair[0], 'Name', (x) => { pair[0] = x || ''; say(); }), text(pair[1], 'Value of ' + pair[0], (x) => { pair[1] = x || ''; say(); }),
      h('button', { class: 'x', 'aria-label': 'Take ' + pair[0] + ' out', onclick: () => { now = now.filter((_, j) => j !== i); draw(); say(); } }, '×'))),
    h('button', { onclick: () => { now.push(['', '']); draw(); box.querySelectorAll('div:last-of-type input')[0].focus(); } }, 'Add one'));
    draw();
    return box;
  }

  // rules are the transformations, a card each; the first holds the values a
  // rule takes that sets none of its own
  const REACH = { scope: 'Only what is in scope', footprint: 'What proves to be theirs', connected: 'What is connected to that', any: 'Anything it leads to' };
  function rules(field, value, set, form) {
    // what a rule takes that no file sets, as the catalog says it
    const usual = (name) => (new RegExp(name + ' (\\w+)').exec(field.default || '') || [])[1];
    const box = h('div', { class: 'rules' });
    const draw = (now) => {
      const names = Object.keys(now).filter((k) => k !== 'default').sort();
      const card = (key) => {
        const v = now[key] || {};
        const put = (name) => (x) => { v[name] = x; now[key] = v; set(x, key, name); };
        const [from, to] = key.split('->');
        const usually = (name) => (key === 'default' ? usual(name) : (now.default || {})[name] === undefined ? usual(name) : String(now.default[name]));
        const row = (title, control, hint) => h('label', { class: 'rr' }, h('span', { title: hint }, title), control);
        const body = [row('Collected again after', number({ title: 'Minutes', min: 0, unit: 'minutes', default: usually('ttl') }, v.ttl, put('ttl')), 'How long a result is used before it is asked for again'),
          row('Believed from', number({ title: 'Confidence', min: 0, max: 100, unit: 'of 100', default: usually('confidence') }, v.confidence, put('confidence')), 'How sure the evidence must be'),
          row('Turn', number({ title: 'Priority', default: usually('priority') }, v.priority, put('priority')), 'Lower numbers run first'),
          row('Goes as far as', choice({ title: 'Reach', choices: REACH, default: usually('reach') }, v.reach, put('reach'))),
          v.reach === 'connected' ? row('Steps away', number({ title: 'Hops', min: 1, max: 5 }, v.hops, put('hops'))) : null];
        if (key === 'default') return h('section', { class: 'rule' }, h('h3', {}, 'Unless a rule says otherwise'), body);
        const turned = h('div', { class: 'rr' }, h('span', {}, 'In use'), toggle(v.active !== false, key + ' in use', (on) => put('active')(on ? undefined : false)));
        return h('section', { class: 'rule' }, h('h3', {}, from, h('span', { class: 'm' }, ' to '), to === 'ALL' ? 'everything' : to === 'NONE' ? 'nothing' : to,
          h('button', { class: 'x', 'aria-label': 'Take the rule ' + key + ' out', onclick: () => { delete now[key]; set(undefined, key); draw(now); } }, '×')),
        ...(to === 'NONE' ? [h('p', { class: 'm' }, 'Nothing is collected from it.')] : [...body, turned,
          h('div', { class: 'rr' }, h('span', {}, 'Without these sources'), items({ title: 'the sources left out', path: '' }, v.exclude, put('exclude'), 'Add a data source…'))]));
      };
      const from = h('select', { 'aria-label': 'From' }, form.asset_types.map((t) => h('option', { value: t }, t)));
      const to = h('input', { type: 'text', list: 'ruleTo', 'aria-label': 'To', placeholder: 'To a type, ALL or NONE' });
      const add = h('button', { onclick: () => {
        const key = from.value + '->' + to.value.trim();
        if (!to.value.trim() || now[key]) return;
        now[key] = to.value.trim() === 'NONE' ? {} : { confidence: 50 };
        set(now[key], key);
        draw(now);
      } }, 'Add a rule');
      box.replaceChildren(card('default'), ...names.map(card), h('div', { class: 'addrule' }, from, ' to ', to, h('datalist', { id: 'ruleTo' }, ['ALL', 'NONE', ...form.asset_types].map((t) => h('option', { value: t }))), add));
    };
    draw(structuredClone(value || {}));
    return box;
  }

  // control gives a setting's control: side beside its title, below under
  // it, or fold behind its title
  window.AmassApp.control = (field, value, set, form) => {
    switch (field.control) {
      case 'switch': return { side: toggle(value === undefined ? usualSwitch(field) : !!value, field.title, set) };
      case 'number': return { side: number(field, value, set) };
      case 'decimal': return { side: number(field, value, set, 'any') };
      case 'duration': return { side: duration(field.title, value, field.default, set) };
      case 'choice': return { side: choice(field, value, set) };
      case 'list': case 'numbers': return { below: items(field, value, set) };
      case 'words': return words(field, value, set);
      case 'parts': return parts(field, value, set);
      case 'pairs': return { below: pairs(field, value, set) };
      case 'rules': return { below: rules(field, value, set, form) };
      default: return { below: text(value, field.title, set, { class: field.wide ? 'wide' : '' }) };
    }
  };
})();
