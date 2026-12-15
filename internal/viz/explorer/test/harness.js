// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

// The harness serves the explorer's own files to the browser, under the
// Content-Security-Policy the server sends, and answers the page's API
// requests from a small made-up graph (World) in place of the server. A
// test changes the answers it cares about and reads the requests the page
// made.

const fs = require('fs');
const path = require('path');

const DIR = path.join(__dirname, '..');
const ORIGIN = 'http://explorer.test';
const BASE = '/viz/t';

const TYPES = { '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

// policy reads the page's Content-Security-Policy from the Go source, so
// the tests run under the policy the server sends.
function policy() {
  const src = fs.readFileSync(path.join(DIR, '..', 'explorer.go'), 'utf8');
  const at = src.indexOf('func ExplorerPolicy()');
  if (at < 0) throw new Error('ExplorerPolicy was not found in explorer.go');
  const body = src.slice(at, src.indexOf('\n}', at));
  const parts = [...body.matchAll(/"([^"]*)"/g)].map((m) => m[1]);
  if (!parts.length) throw new Error('ExplorerPolicy has no text');
  return parts.join('');
}

// World is the graph the canned answers are read from.
class World {
  constructor() {
    this.nodes = new Map();
    this.edges = [];
    this.owners = new Map();
    this.hosting = new Map();
    // registrant groups of organizations that operate networks, by ID
    this.groups = new Map();
    this.review = { can_decide: true, can_look_up: true };
    this.proposals = [];
    // answers a test sets for one request, by name: a value, or a function
    // of the request
    this.answers = {};
    this.calls = [];
    [
      ['d1', 'FQDN', 'acme.example'],
      ['d2', 'FQDN', 'www.acme.example'],
      ['ip1', 'IPAddress', '198.51.100.7'],
      ['nb1', 'Netblock', '198.51.100.0/24'],
      ['org1', 'Organization', 'Acme Example'],
      ['org2', 'Organization', 'Example Vendor'],
    ].forEach(([id, type, label]) => this.nodes.set(id, { id, type, label }));
    this.edge('e1', 'd1', 'node', 'd2');
    this.edge('e2', 'd2', 'dns_record', 'ip1');
    this.edge('e3', 'nb1', 'contains', 'ip1');
    this.start = 'd1';
    this.own('d1', 'org1');
    this.own('d2', 'org1');
    this.hosting.set('nb1', { missing: 'The registration of 198.51.100.0/24 has not been looked up yet.',
      lookup: { kind: 'netblock', value: '198.51.100.0/24', asset_id: 'nb1' } });
    this.hosting.set('ip1', { missing: 'The registration of 198.51.100.0/24 has not been looked up yet.',
      lookup: { kind: 'netblock', value: '198.51.100.0/24', asset_id: 'nb1' } });
  }

  edge(id, from, label, to) {
    this.edges.push({ id, from, to, label });
  }

  org(id) {
    const n = this.nodes.get(id);
    return { id, type: 'Organization', key: n.label, content: { name: n.label } };
  }

  own(id, orgID) {
    const n = this.nodes.get(id);
    this.owners.set(id, { owners: [{ org: this.org(orgID),
      path: [{ from: n.label, label: 'registration', to: 'a registration record' }] }] });
    this.hosting.delete(id);
  }

  ownership(id) {
    if ((this.nodes.get(id) || {}).type === 'Organization') return { self: true };
    return this.owners.get(id) || { owners: [] };
  }

  detail(id) {
    const n = this.nodes.get(id);
    if (!n) return null;
    const counts = new Map();
    this.edges.forEach((e) => {
      if (e.from === id) counts.set('out:' + e.label, (counts.get('out:' + e.label) || 0) + 1);
      if (e.to === id) counts.set('in:' + e.label, (counts.get('in:' + e.label) || 0) + 1);
    });
    return { asset: n, properties: n.properties || null, evidence: [], sources: ['DNS'],
      relations: [...counts].map(([k, count]) => ({ direction: k.split(':')[0], label: k.split(':')[1], count })),
      ownership: this.ownership(id), hosting: this.hosting.get(id) || {},
      registrant_group: this.groups.get(id) };
  }

  neighbors(q) {
    const id = q.get('id');
    const types = (q.get('types') || '').split(',').filter(Boolean);
    const labels = (q.get('labels') || '').split(',').filter(Boolean);
    const near = this.edges.filter((e) => e.from === id || e.to === id)
      .filter((e) => !labels.length || labels.includes(e.label));
    const byType = {};
    const byLabel = {};
    const nodes = [];
    const edges = [];
    near.forEach((e) => {
      const other = this.nodes.get(e.from === id ? e.to : e.from);
      byType[other.type] = (byType[other.type] || 0) + 1;
      const key = (e.from === id ? 'out:' : 'in:') + e.label;
      byLabel[key] = (byLabel[key] || 0) + 1;
      if (types.length && !types.includes(other.type)) return;
      nodes.push(other);
      edges.push(e);
    });
    const limit = parseInt(q.get('limit') || '0', 10) || nodes.length;
    return { focus: this.nodes.get(id), nodes: nodes.slice(0, limit), edges: edges.slice(0, limit),
      total: nodes.length, by_type: byType, by_label: byLabel };
  }

  summary() {
    const types = {};
    this.nodes.forEach((n) => { types[n.type] = (types[n.type] || 0) + 1; });
    const labels = {};
    this.edges.forEach((e) => { labels[e.label] = (labels[e.label] || 0) + 1; });
    return { assets: Object.entries(types).map(([type, count]) => ({ type, count })),
      relations: Object.entries(labels).map(([label, count]) => ({ label, count })),
      total_assets: this.nodes.size, total_relations: this.edges.length, exact: true, colors: {} };
  }

  // answer is the status and JSON of one API request.
  answer(call) {
    const q = call.query;
    const set = this.answers[call.request];
    if (set !== undefined) {
      const v = typeof set === 'function' ? set(call, this) : set;
      // an answer may come later (a promise), as a slow server's does
      const wrap = (x) => (x && x.status ? x : { status: 200, json: x });
      return v && typeof v.then === 'function' ? v.then(wrap) : wrap(v);
    }
    switch (call.request) {
      case 'summary': return { status: 200, json: this.summary() };
      case 'start': return { status: 200, json: this.nodes.get(this.start) };
      case 'review': return { status: 200, json: this.review };
      case 'neighbors': return { status: 200, json: this.neighbors(q) };
      case 'asset': {
        const d = this.detail(q.get('id'));
        return d ? { status: 200, json: d } : { status: 404, json: { error: 'no such asset' } };
      }
      case 'owners': {
        const out = {};
        (q.get('ids') || '').split(',').filter(Boolean).forEach((id) => { out[id] = this.ownership(id); });
        return { status: 200, json: out };
      }
      case 'search': {
        const text = (q.get('q') || '').toLowerCase();
        return { status: 200, json: [...this.nodes.values()].filter((n) => n.label.toLowerCase().includes(text))
          .map((n) => ({ id: n.id, type: n.type, label: n.label, field: 'name' })) };
      }
      case 'proposals': {
        const kinds = {};
        this.proposals.forEach((p) => { kinds[p.kind] = (kinds[p.kind] || 0) + 1; });
        return { status: 200, json: { proposals: this.proposals, kinds, total: this.proposals.length } };
      }
      case 'proposal': {
        const p = this.proposals.find((x) => x.id === q.get('id'));
        return p ? { status: 200, json: { id: p.id, status: 'proposed', text: p.heading + '\n\nEvidence: made up.',
          approve: 'The database is changed as the proposal says.', decline: 'Nothing changes.' } } :
          { status: 404, json: { error: 'no such proposal' } };
      }
      case 'relation': {
        const e = this.edges.find((x) => x.id === q.get('id'));
        return e ? { status: 200, json: { relation: { id: e.id, label: e.label, type: 'SimpleRelation' },
          from: this.nodes.get(e.from), to: this.nodes.get(e.to), properties: null, evidence: [],
          sources: ['DNS'] } } :
          { status: 404, json: { error: 'no such relation' } };
      }
      default:
        return { status: 404, json: { error: 'the test harness has no answer for ' + call.request } };
    }
  }

  called(request) {
    return this.calls.filter((c) => c.request === request);
  }
}

// open serves the explorer from the world and loads it. It returns the
// problems the page reported (console errors, uncaught errors, requests
// the policy refused), which a test expects to stay empty.
async function open(page, world, hash) {
  const problems = [];
  page.on('console', (m) => { if (m.type() === 'error') problems.push('console: ' + m.text()); });
  page.on('pageerror', (e) => problems.push('error: ' + e.message));
  const csp = policy();

  await page.route(ORIGIN + '/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    if (url.pathname === BASE || url.pathname === BASE + '/') {
      const html = fs.readFileSync(path.join(DIR, 'explorer.html'), 'utf8').replaceAll('{{.Base}}', BASE);
      return route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: html,
        headers: { 'Content-Security-Policy': csp } });
    }
    if (url.pathname.startsWith(BASE + '/static/')) {
      const name = url.pathname.slice((BASE + '/static/').length);
      const type = TYPES[path.extname(name)];
      if (!type || name.includes('/')) return route.fulfill({ status: 404, body: 'not found' });
      return route.fulfill({ status: 200, contentType: type, body: fs.readFileSync(path.join(DIR, name)) });
    }
    if (url.pathname.startsWith(BASE + '/api/')) {
      const call = { request: url.pathname.slice((BASE + '/api/').length), method: req.method(),
        query: url.searchParams, contentType: req.headers()['content-type'] || '', body: null };
      if (req.method() === 'POST') {
        try { call.body = JSON.parse(req.postData() || 'null'); } catch (err) { call.body = req.postData(); }
      }
      world.calls.push(call);
      const a = await world.answer(call);
      return route.fulfill({ status: a.status, contentType: 'application/json', body: JSON.stringify(a.json) });
    }
    return route.fulfill({ status: 404, body: 'not found' });
  });

  await page.goto(ORIGIN + BASE + '/' + (hash ? '#' + hash : ''));
  // the page is ready when the focus's details are written
  await page.locator('#details h2').first().waitFor();
  // the first visit's help covers the drawing
  const got = page.getByRole('button', { name: 'Got it' });
  if (await got.isVisible()) await got.click();
  return problems;
}

// openSection opens a section of the panel by its heading, whether it
// starts open or closed.
async function openSection(page, name) {
  const sect = page.locator('#panel details.sect').filter({ has: page.locator('summary', { hasText: name }) });
  if (!(await sect.first().evaluate((d) => d.open))) await sect.first().locator('summary').click();
}

// menu opens a menu of the menu bar by its name (File, View, Chart, Go,
// Window, Help), unless it is open already.
async function menu(page, name) {
  const top = page.locator('#menubar .mtop', { hasText: name });
  if ((await top.getAttribute('aria-expanded')) !== 'true') await top.click();
}

// chartFromMenu draws a chart by its name from the Chart menu.
async function chartFromMenu(page, name) {
  await menu(page, 'Chart');
  await page.locator('#chartItems').getByRole('menuitem', { name, exact: true }).click();
}

module.exports = { World, open, openSection, menu, chartFromMenu, ORIGIN, BASE };
