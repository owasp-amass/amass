// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// What the explorer's browser tests (browser_*_test.go) run in the page: one
// object of functions, which the tests call by name with JSON arguments.
// Locators give their steps; find turns them into the elements they find,
// as Playwright's locators do: by CSS, by role and accessible name, by the
// text an element holds, and one of several.
({
  // ROLES are the elements each role is, besides an element with the role
  // written on it.
  ROLES: {
    button: 'button,input[type=button],input[type=submit],input[type=reset]',
    checkbox: 'input[type=checkbox]', link: 'a[href]', listitem: 'li', list: 'ul,ol',
    textbox: 'input:not([type]),input[type=text],input[type=search],textarea', combobox: 'select',
    heading: 'h1,h2,h3,h4,h5,h6', dialog: 'dialog', radio: 'input[type=radio]',
  },

  norm(s) { return (s || '').replace(/\s+/g, ' ').trim(); },

  hidden(e) {
    for (let x = e; x && x.nodeType === 1; x = x.parentElement) {
      if (x.hidden || x.getAttribute('aria-hidden') === 'true') return true;
    }
    const s = getComputedStyle(e);
    return s.display === 'none' || s.visibility === 'hidden' || e.getClientRects().length === 0;
  },

  roleOf(e) {
    const r = e.getAttribute('role');
    if (r) return r.split(/\s+/)[0];
    for (const [role, sel] of Object.entries(this.ROLES)) if (e.matches(sel)) return role;
    return '';
  },

  nameOf(e) {
    const label = e.getAttribute('aria-label');
    if (label) return this.norm(label);
    const by = e.getAttribute('aria-labelledby');
    if (by) {
      return this.norm(by.split(/\s+/).map((id) => (document.getElementById(id) || {}).textContent).join(' '));
    }
    if (e.labels && e.labels.length) return this.norm([...e.labels].map((l) => l.textContent).join(' '));
    if (e.matches('input[type=button],input[type=submit],input[type=reset]')) return this.norm(e.value);
    return this.norm(e.textContent) || this.norm(e.getAttribute('title'));
  },

  named(e, s) {
    if (!s.name && !s.re) return true;
    const n = this.nameOf(e);
    if (s.re) return new RegExp(s.re).test(n);
    return s.exact ? n === this.norm(s.name) : n.toLowerCase().includes(this.norm(s.name).toLowerCase());
  },

  holds(e, text) {
    return this.norm(e.textContent).toLowerCase().includes(this.norm(text).toLowerCase());
  },

  find(steps) {
    const uniq = (a) => [...new Set(a)];
    const all = (els) => uniq(els.flatMap((e) => [...e.querySelectorAll('*')]));
    let els = [document];
    for (const s of steps) {
      if (s.k === 'css') {
        els = uniq(els.flatMap((e) => [...e.querySelectorAll(s.v)]));
      } else if (s.k === 'role') {
        els = all(els).filter((e) => this.roleOf(e) === s.v && !this.hidden(e) && this.named(e, s));
      } else if (s.k === 'has') {
        els = els.filter((e) => [...e.querySelectorAll(s.v)].some((c) => this.holds(c, s.name)));
      } else if (s.k === 'text') {
        els = els.filter((e) => this.holds(e, s.v));
      } else if (s.k === 'gettext') {
        const hits = all(els).filter((e) => !this.hidden(e) && this.holds(e, s.v));
        els = hits.filter((e) => ![...e.children].some((c) => hits.includes(c)));
      } else if (s.k === 'nth') {
        els = s.n < 0 ? els.slice(s.n) : els.slice(s.n, s.n + 1);
      }
    }
    return els.filter((e) => e !== document);
  },

  count(steps) { return this.find(steps).length; },

  text(steps) {
    const e = this.find(steps)[0];
    return e ? this.norm(e.textContent) : '';
  },

  texts(steps) { return this.find(steps).map((e) => this.norm(e.textContent)); },

  textMatches(steps, re) {
    const e = this.find(steps)[0];
    return !!e && new RegExp(re).test(e.textContent);
  },

  visible(steps) {
    const e = this.find(steps)[0];
    if (!e) return false;
    const r = e.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden' && e.checkVisibility();
  },

  attr(steps, name) {
    const e = this.find(steps)[0];
    return e ? e.getAttribute(name) : null;
  },

  prop(steps, name) {
    const e = this.find(steps)[0];
    return e ? e[name] : null;
  },

  enabled(steps) {
    const e = this.find(steps)[0];
    return !!e && !e.disabled && !e.closest('[disabled]');
  },

  focused(steps) {
    const e = this.find(steps)[0];
    return !!e && document.activeElement === e;
  },

  hasClass(steps, name) {
    const e = this.find(steps)[0];
    return !!e && e.classList.contains(name);
  },

  inViewport(steps) {
    const e = this.find(steps)[0];
    if (!e) return false;
    const r = e.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth;
  },

  box(steps) {
    const e = this.find(steps)[0];
    if (!e) return null;
    const r = e.getBoundingClientRect();
    return { X: r.x, Y: r.y, Width: r.width, Height: r.height };
  },

  // point is where the first element can be clicked: the middle of it, once
  // it is scrolled into view, visible, enabled, not covered by another
  // element and no longer moving; Why says what stops it. An element that
  // moves within 50ms, as when replies arriving above it push it
  // down, is not clicked, or the click would land on whatever took its place.
  async point(steps) {
    const e = this.find(steps)[0];
    if (!e) return { Why: 'no element' };
    e.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
    const a = e.getBoundingClientRect();
    await new Promise((done) => setTimeout(done, 50));
    const b = e.getBoundingClientRect();
    if (a.x !== b.x || a.y !== b.y || a.width !== b.width || a.height !== b.height) {
      return { Why: 'still moving' };
    }
    if (!(b.width > 0 && b.height > 0) || !e.checkVisibility()) return { Why: 'not visible' };
    if (e.disabled) return { Why: 'disabled' };
    const x = b.x + b.width / 2;
    const y = b.y + b.height / 2;
    const at = document.elementFromPoint(x, y);
    if (at && at !== e && !e.contains(at) && at.control !== e) {
      return { Why: (at.id ? '#' + at.id : at.tagName.toLowerCase() + ' ' + at.className) + ' covers it' };
    }
    return { X: x, Y: y };
  },

  // fill puts text in a field as typing it would: its input event is raised
  fill(steps, text) {
    const e = this.find(steps)[0];
    e.focus();
    e.value = text;
    e.dispatchEvent(new Event('input', { bubbles: true }));
    e.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  },

  // choose picks an option of a select by its value or its label
  choose(steps, want) {
    const s = this.find(steps)[0];
    const options = [...s.options];
    const o = options.find((x) => x.value === want) || options.find((x) => x.label.trim() === want);
    if (!o) return false;
    s.value = o.value;
    s.dispatchEvent(new Event('input', { bubbles: true }));
    s.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  },

  hash() { return location.hash; },

  storage(key) { return localStorage.getItem(key); },

  cursor(id) { return getComputedStyle(document.getElementById(id)).cursor; },

  setWidth(id, width) {
    document.getElementById(id).style.width = width;
    return true;
  },

  pwned() { return window.pwned === undefined ? null : window.pwned; },

  // ---- the drawing ----

  cy() { return document.getElementById('graph')._cyreg.cy; },

  // drawnName is how a drawn asset's name is drawn: how solid it is, and the
  // smallest size on the screen it shows at
  drawnName(id) {
    const n = this.cy().getElementById(id);
    return { Opacity: Number(n.style('text-opacity')), Smallest: parseFloat(n.style('min-zoomed-font-size')) };
  },

  // pointAt moves the pointer onto a drawn asset, or off it
  pointAt(id, on) {
    this.cy().getElementById(id).emit({ type: on ? 'mouseover' : 'mouseout', renderedPosition: { x: 5, y: 5 } });
    return true;
  },

  // lineLength is how long a drawn line is, in the drawing's own units
  lineLength(from, to) {
    const [a, b] = [from, to].map((id) => this.cy().getElementById(id).position());
    return Math.hypot(a.x - b.x, a.y - b.y);
  },

  // edgeData is a drawn relation's label and sources, or null
  edgeData(id) {
    const e = this.cy().getElementById(id);
    return e.nonempty() ? { label: e.data('label'), sources: e.data('sources') } : null;
  },

  // nodeClasses is a drawn asset's classes, or null
  nodeClasses(id) {
    const n = this.cy().getElementById(id);
    return n.nonempty() ? n.classes() : null;
  },

  // edgeClasses is a drawn line's classes, or null
  edgeClasses(id) {
    const e = this.cy().getElementById(id);
    return e.nonempty() ? e.classes() : null;
  },

  // tapEdge taps a drawn line, as a click on it does
  tapEdge(id) {
    const e = this.cy().getElementById(id);
    if (e.empty()) return false;
    e.emit('tap');
    return true;
  },

  // watchPans counts the pans the drawing is asked to make
  watchPans() {
    const cy = this.cy();
    const animate = cy.animate.bind(cy);
    window.panned = 0;
    cy.animate = (o, ...rest) => {
      if (o && o.panBy) window.panned++;
      return animate(o, ...rest);
    };
    return true;
  },

  panned() { return window.panned || 0; },

  // catchDownloads keeps what the page offers as a download by name, in
  // place of downloading it
  catchDownloads() {
    window.offered = [];
    const click = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function () {
      if (this.download) {
        window.offered.push(this.download);
        return undefined;
      }
      return click.call(this);
    };
    return true;
  },

  downloads() { return window.offered || []; },

  // ---- the chart ----

  chart() { return window.echarts.getInstanceByDom(document.getElementById('chartBox')); },

  chartReady() { return !!this.chart(); },

  chartTitle() {
    const c = this.chart();
    const o = c && c.getOption();
    return o && o.title && o.title[0] ? o.title[0].text : '';
  },

  // chartClick raises a click on a mark of the chart, as ECharts does
  chartClick(event) {
    this.chart().trigger('click', event);
    return true;
  },

  // chartPoint is where a point of series 0 is drawn
  chartPoint(point) { return this.chart().convertToPixel({ seriesIndex: 0 }, point); },

  // rowLabel is where a row's label is, left of the chart's grid
  rowLabel(label) {
    const c = this.chart();
    const y = c.convertToPixel({ yAxisIndex: 0 }, label);
    const rect = c.getModel().getComponent('grid', 0).coordinateSystem.getRect();
    return [rect.x - 14, y];
  },

  // itemAt is the middle of the laid-out mark of series 0 named name (a
  // node of the flow, a tile of the treemap, on its name), or null
  itemAt(name) {
    const c = this.chart();
    const opt = c.getOption().series[0];
    const data = c.getModel().getSeriesByIndex(0).getData();
    for (let i = 0; i < data.count(); i++) {
      if (data.getName(i) !== name) continue;
      const l = data.getItemLayout(i);
      if (l && l.width !== undefined) return [opt.left + l.x + l.width / 2, opt.top + l.y + 11];
      if (l && l.dx !== undefined) return [opt.left + l.x + l.dx / 2, opt.top + l.y + l.dy / 2];
    }
    return null;
  },

  // ownerOf is the name of the owners chart's mark that stands for one asset
  ownerOf(id) {
    const g = this.chart().getOption().series[0].data.find((d) => d.ids && d.ids.length === 1 && d.ids[0] === id);
    return g ? g.name : '';
  },
})
