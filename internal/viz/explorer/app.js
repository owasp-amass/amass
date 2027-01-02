// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The web interface: what its pages share (requests, dialogs, times, the
// menu, the search) and the router. Each page is a function of its own file
// (appdashboard.js, appruns.js and the like), registered in AmassApp.pages by its address:
// #/runs/<id> calls pages.runs(view, id). The Graph page is the explorer, in
// a frame that stays (appgraph.js); it loads this file too, for what is shared.
(function () {
  'use strict';

  const base = document.body.dataset.base;
  const $ = (id) => document.getElementById(id);

  // h makes an element: h('a', { href: '#/runs', class: 'x' }, 'text', child).
  // What is null or false is left out; onX adds a listener; text is never
  // read as markup.
  function h(tag, attrs, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
      else if (k === 'class') e.className = v;
      else if (k === 'value') e.value = v;
      else e.setAttribute(k, v === true ? '' : String(v));
    }
    if (tag === 'button' && !e.hasAttribute('type')) e.type = 'button';
    e.append(...children.flat().filter((c) => c !== undefined && c !== null && c !== false));
    return e;
  }

  // ---- requests ----

  async function answered(resp) {
    const body = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(body.error || (resp.status === 404 ? 'This link has expired. Run amass viz for a new one.' : resp.statusText));
    return body;
  }

  async function get(request, params) {
    const q = new URLSearchParams(Object.entries(params || {}).filter(([, v]) => v !== undefined && v !== null && v !== ''));
    return answered(await fetch(base + '/api/' + request + (q.size ? '?' + q : ''), { credentials: 'same-origin' }));
  }

  async function post(request, body) {
    return answered(await fetch(base + '/api/' + request, { method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }));
  }

  // tool calls one of the server's tools. An action that needs approval is
  // answered with its question and what confirms it.
  const tool = (name, args, confirm) => post('tool', { tool: name, args: args || {}, confirm: confirm || '', reviewer: reviewer() });

  // reviewer is the name the user gave themselves, kept in this browser and
  // recorded with what they decide.
  const REVIEWER = 'amass-reviewer';
  function reviewer(name) {
    try {
      if (name !== undefined) localStorage.setItem(REVIEWER, name.trim());
      return localStorage.getItem(REVIEWER) || '';
    } catch {
      return name || '';
    }
  }

  // ---- words ----

  const num = (n) => Number(n || 0).toLocaleString();
  const plural = (n, one, many) => num(n) + ' ' + (n === 1 ? one : many || one + 's');

  function span(ms) {
    const min = Math.floor(ms / 60000);
    if (min < 1) return Math.max(0, Math.floor(ms / 1000)) + ' s';
    if (min < 60) return min + ' min';
    const hours = Math.floor(min / 60);
    if (hours < 48) return hours + ' h' + (min % 60 && hours < 10 ? ' ' + (min % 60) + ' min' : '');
    return Math.floor(hours / 24) + ' days';
  }
  const ago = (t) => span(Date.now() - new Date(t)) + ' ago';

  // when is a day and time as a person says it: today, 21:40
  function when(t) {
    const d = new Date(t);
    const day = new Date(d.getFullYear(), d.getMonth(), d.getDate());
    const now = new Date();
    const days = Math.round((new Date(now.getFullYear(), now.getMonth(), now.getDate()) - day) / 86400000);
    const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    if (days === 0) return 'today, ' + time;
    if (days === 1) return 'yesterday, ' + time;
    if (days === -1) return 'tomorrow, ' + time;
    return d.toLocaleDateString([], { day: 'numeric', month: 'long', year: d.getFullYear() === now.getFullYear() ? undefined : 'numeric' }) + ', ' + time;
  }

  // save gives the user a file made here
  function save(name, type, content) {
    const a = h('a', { download: name.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[-.]+/, ''), href: URL.createObjectURL(new Blob([content], { type })) });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  // ---- the one dialog ----

  // ask shows a question and carries the action out when it is confirmed; a
  // failed one keeps the dialog open and says why. It gives whether it was
  // done.
  function ask(title, body, yes, act) {
    const d = $('ask');
    $('askTitle').textContent = title;
    $('askBody').replaceChildren(typeof body === 'string' ? h('pre', { class: 'said' }, body) : body);
    $('askError').hidden = true;
    const go = $('askYes');
    go.textContent = yes;
    go.disabled = false;
    return new Promise((resolve) => {
      let done = false;
      go.onclick = async () => {
        go.disabled = true;
        $('askError').hidden = true;
        try {
          await act();
          done = true;
          d.close();
        } catch (err) {
          $('askError').textContent = err.message;
          $('askError').hidden = false;
          go.disabled = false;
        }
      };
      $('askNo').onclick = () => d.close();
      d.onclose = () => resolve(done);
      d.showModal();
    });
  }

  // ---- the menu ----

  const ICONS = {
    dashboard: 'M4 4h7v9H4zM13 4h7v5h-7zM13 11h7v9h-7zM4 15h7v5H4z',
    graph: 'M7.3 14.7l3.4-6.4M13.6 8l3.9 5M8.6 16.7l7.8-1.3M6 14.4a2.6 2.6 0 100 5.2 2.6 2.6 0 000-5.2M12 3.4a2.6 2.6 0 100 5.2 2.6 2.6 0 000-5.2M19 12.4a2.6 2.6 0 100 5.2 2.6 2.6 0 000-5.2',
    runs: 'M7 4l12 8-12 8z',
    watches: 'M12 3a9 9 0 100 18 9 9 0 000-18M12 7v5l3.5 2',
    review: 'M4 12l5 5L20 6',
    reports: 'M6 3.5h8.5L19 8v12.5H6zM14 3.5V8.5h5M9 12.5h7M9 16.5h7',
    assets: 'M4 5.5h16v4H4zM4 14.5h16v4H4zM7 7.5h1M7 16.5h1',
    exports: 'M12 15V4M8 7.5L12 3.5l4 4M5 12.5v8h14v-8',
    sources: 'M12 4c4.4 0 7 1.2 7 2.8S16.4 9.5 12 9.5 5 8.4 5 6.8 7.6 4 12 4M5 6.8v10.4c0 1.6 2.6 2.8 7 2.8s7-1.2 7-2.8V6.8M5 12c0 1.6 2.6 2.8 7 2.8s7-1.2 7-2.8',
    settings: 'M4 7h9.5M18.5 7H20M4 17h1.5M10.5 17H20M16 4.8a2.2 2.2 0 100 4.4 2.2 2.2 0 000-4.4M8 14.8a2.2 2.2 0 100 4.4 2.2 2.2 0 000-4.4',
  };
  const MENU = [['dashboard', 'Dashboard'], ['graph', 'Graph'], ['runs', 'Enumerations'], ['watches', 'Watches'], ['review', 'Review'], ['reports', 'Reports'], ['assets', 'Assets'], ['exports', 'Exports'], ['sources', 'Data sources'], ['settings', 'Settings']];

  function icon(name) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    p.setAttribute('d', ICONS[name]);
    svg.append(p);
    return svg;
  }

  function drawMenu(current) {
    const rail = document.querySelector('nav.rail');
    // on the Graph page the drawing has the room, and the menu is icons
    rail.classList.toggle('slim', current === 'graph');
    rail.replaceChildren(...MENU.map(([key, name]) => h('a', { class: ['reports', 'sources'].includes(key) ? 'part' : null, href: '#/' + key,
      title: rail.classList.contains('slim') ? name : null, 'data-page': key, 'aria-current': key === current ? 'page' : null },
    icon(key), h('span', { class: 't' }, name), h('span', { class: 'n', hidden: true }))));
  }

  // counts writes beside the menu's pages how much runs and how much waits
  function counts(now) {
    const set = (key, n, waits, what) => {
      const e = document.querySelector('nav.rail a[data-page="' + key + '"] .n');
      if (!e) return;
      e.hidden = !n;
      e.textContent = num(n);
      e.title = plural(n, what[0], what[1]);
      e.classList.toggle('waits', waits);
    };
    set('runs', now.running.length, false, ['enumeration running', 'enumerations running']);
    set('watches', now.watches, false, ['watch', 'watches']);
    set('review', now.pending, true, ['proposal waits for you', 'proposals wait for you']);
  }

  // dashboard is the last answer of that request, which every page needs
  // for the menu's counts and for what the link may do.
  let last = null;
  async function dashboard() {
    last = await get('dashboard');
    counts(last);
    const box = $('access');
    if (box) {
      const left = span(Math.max(0, new Date(last.access.expires) - Date.now()));
      box.replaceChildren(last.access.operator ? h('span', {}, h('b', {}, 'Operator'), ' link') : 'Read-only link', ', ' + left + ' left');
      box.title = last.access.reason || 'This link can start, stop and change things until then.';
    }
    return last;
  }

  window.AmassApp = { base, h, get, post, tool, reviewer, num, plural, span, ago, when, save, ask, dashboard, pages: {},
    // graphLink opens the Graph page at an asset
    graphLink: (id, attrs, ...text) => h('a', { ...attrs, href: base + '#focus=' + encodeURIComponent(id) }, ...text) };

  // the explorer has pages of its own
  if (!document.body.classList.contains('webapp')) return;

  // the colour scheme is chosen in the Graph page, and every page follows
  const dark = window.matchMedia('(prefers-color-scheme: dark)');
  function paint() {
    let theme = '';
    try {
      theme = localStorage.getItem('amass-explorer-theme') || '';
    } catch { /* the browser keeps nothing here */ }
    document.documentElement.dataset.theme = ['dark', 'graphite', 'light'].includes(theme) ? theme : dark.matches ? 'dark' : 'light';
  }
  paint();
  dark.addEventListener('change', paint);
  window.addEventListener('storage', paint);

  // ---- the router ----

  // SIDE is a page's list of what it can show: its reports, its enumerations
  const SIDE = '.reports > nav, .runs > nav';

  // settle puts what was drawn where the user was looking: the list beside it
  // as far down as the one it replaces (was), and the page where it was (top).
  // Something else chosen from the list (chosen) is shown from its start, with
  // the list still in its place, and the choice within the list's view. The
  // entry that had the keyboard's focus keeps it.
  function settle(box, was, top, chosen) {
    const side = box.querySelector(SIDE);
    if (side && was) side.scrollTop = was.at;
    const current = side && chosen && side.querySelector('[aria-current]');
    if (current) {
      const [a, b] = [current.getBoundingClientRect(), side.getBoundingClientRect()];
      if (a.top < b.top || a.bottom > b.bottom) side.scrollTop += a.top - b.top - (b.height - a.height) / 2;
    }
    if (side && was) {
      const held = was.focused && [...side.querySelectorAll('a')].find((a) => a.getAttribute('href') === was.focused);
      if (held) held.focus({ preventScroll: true });
      const beside = side.parentElement;
      beside.style.minHeight = was.room;
      if (chosen && top && getComputedStyle(side).position === 'sticky') {
        // room to stay there while the page is short, as it is read
        beside.style.minHeight = box.clientHeight + 'px';
        const start = beside.getBoundingClientRect().top - box.getBoundingClientRect().top + box.scrollTop;
        top = Math.min(top, start - parseFloat(getComputedStyle(box).paddingTop));
      }
    }
    box.scrollTop = top;
  }

  // Each visit to a page is a view: refresh(ms, fn) runs fn again and again
  // while the page is the one shown, the window is looked at and no question
  // is open; live() says whether it still is.
  let visit = 0;
  let shown = '';
  function route() {
    const mine = ++visit;
    // the Graph page's address is #/graph, or the explorer's own (#focus=…)
    const graph = location.hash === '#/graph' || /^#[^/]/.test(location.hash);
    document.body.classList.toggle('graphing', graph);
    window.AmassApp.graph(graph ? location.hash : '');
    if (graph) {
      shown = '';
      drawMenu('graph');
      if (last) counts(last);
      dashboard().catch(() => { /* the explorer says itself when the link has expired */ });
      return;
    }
    const [name, ...rest] = location.hash.replace(/^#\/?/, '').split('/').map(decodeURIComponent);
    const page = window.AmassApp.pages[name] ? name : 'dashboard';
    const box = $('page');
    const timers = [];
    const live = () => mine === visit;
    // something else of the same page, chosen from the list beside it: the
    // page stays until that is drawn
    const list = page === shown ? box.querySelector(SIDE) : null;
    let first = true;
    shown = page;
    const view = {
      box, live,
      show(...children) {
        if (!live()) return;
        const kept = document.activeElement && box.contains(document.activeElement) ? document.activeElement.id : '';
        const top = box.scrollTop;
        const side = box.querySelector(SIDE);
        const was = side && { at: side.scrollTop, focused: side.contains(document.activeElement) && document.activeElement.getAttribute('href'), room: side.parentElement.style.minHeight };
        // what is drawn again unchanged stays in place: a button that was
        // taken out and put back while it is pressed would lose the click
        const next = children.flat().filter(Boolean);
        let same = 0;
        while (same < next.length && box.childNodes[same] === next[same]) same++;
        while (box.childNodes.length > same) box.lastChild.remove();
        box.append(...next.slice(same));
        settle(box, was, top, first);
        first = false;
        if (kept && $(kept)) $(kept).focus();
      },
      fail(err) { view.show(h('p', { class: 'error', role: 'alert' }, err.message)); },
      refresh(ms, fn) {
        const again = async () => {
          if (!live()) return;
          if (!document.hidden && !$('ask').open) await fn().catch(() => { /* the next one may do */ });
          if (live()) timers.push(setTimeout(again, ms));
        };
        timers.push(setTimeout(again, ms));
      },
    };
    window.addEventListener('hashchange', () => timers.forEach(clearTimeout), { once: true });
    drawMenu(page === 'new' ? 'runs' : page);
    if (last) counts(last);
    if (list) {
      list.querySelectorAll('a').forEach((a) => (a.getAttribute('href') === location.hash ? a.setAttribute('aria-current', 'true') : a.removeAttribute('aria-current')));
    } else {
      box.replaceChildren(h('p', { class: 'm' }, 'Reading…'));
      box.scrollTop = 0;
    }
    Promise.resolve(window.AmassApp.pages[page](view, ...rest)).catch((err) => { if (live()) view.fail(err); });
  }
  window.addEventListener('hashchange', route);
  // the pages' own files load after this one
  window.addEventListener('DOMContentLoaded', () => { route(); if (location.hash.startsWith('#/') && !location.hash.startsWith('#/dashboard')) dashboard().catch(() => {}); });

  // ---- the search ----

  const search = $('search');
  const results = $('results');
  let hits = [];
  let at = -1;
  let asked = 0;
  function closeResults() {
    results.hidden = true;
    search.setAttribute('aria-expanded', 'false');
    at = -1;
  }
  function open(hit) {
    closeResults();
    location.href = base + '#focus=' + encodeURIComponent(hit.id);
  }
  let typing = 0;
  search.addEventListener('input', () => {
    clearTimeout(typing);
    const text = search.value.trim();
    if (text.length < 2) {
      closeResults();
      return;
    }
    typing = setTimeout(async () => {
      const mine = ++asked;
      let found;
      try {
        found = await get('search', { q: text });
      } catch (err) {
        found = null;
        results.replaceChildren(h('li', { class: 'error' }, err.message));
      }
      if (mine !== asked) return;
      at = -1;
      hits = found || [];
      if (found) {
        results.replaceChildren(...hits.map((hit) => h('li', { role: 'option', onclick: () => open(hit) }, hit.label + ' ', h('span', { class: 'type' }, hit.type))));
        if (!hits.length) results.replaceChildren(h('li', { class: 'muted' }, 'Nothing stored holds “' + text + '”.'));
      }
      results.hidden = false;
      search.setAttribute('aria-expanded', 'true');
    }, 200);
  });
  search.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') closeResults();
    if (ev.key === 'Enter' && hits.length && !results.hidden) open(hits[Math.max(at, 0)]);
    if ((ev.key === 'ArrowDown' || ev.key === 'ArrowUp') && hits.length) {
      ev.preventDefault();
      at = (at + (ev.key === 'ArrowDown' ? 1 : -1) + hits.length) % hits.length;
      [...results.children].forEach((li, i) => { li.classList.toggle('active', i === at); li.setAttribute('aria-selected', String(i === at)); });
    }
  });
  document.addEventListener('click', (ev) => { if (!ev.target.closest('.search')) closeResults(); });
})();
