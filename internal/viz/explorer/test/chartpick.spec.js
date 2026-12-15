// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, openSection } = require('./harness');

const details = (page) => page.locator('#details');
const subject = { id: 'd1', type: 'FQDN', label: 'acme.example' };

// services adds two services to the world, not drawn at first
function services(w) {
  w.nodes.set('svc1', { id: 'svc1', type: 'Service', label: '198.51.100.7:443' });
  w.nodes.set('svc2', { id: 'svc2', type: 'Service', label: '198.51.100.7:22' });
  w.edge('e9', 'ip1', 'port', 'svc1');
  w.edge('e10', 'ip1', 'port', 'svc2');
}

// ports is a chart of the lenses whose bars name the assets they count
const ports = { kind: 'ports', subject, title: 'Services by port — acme.example', unit: 'services',
  labels: ['443', '22', '80'], series: [{ values: [2, 1, 1], members: [['svc1', 'd2'], ['svc2'], []] }] };

async function draw(page, name) {
  await openSection(page, 'Charts');
  await page.locator('#chartKind').selectOption({ label: name });
  await page.locator('#chartDraw').click();
  await expect(page.locator('#chartBox canvas').first()).toBeVisible();
  // the chart has settled once ECharts knows its marks
  await expect.poll(() => page.evaluate(() => !!window.echarts.getInstanceByDom(document.getElementById('chartBox'))))
    .toBe(true);
  await page.waitForTimeout(700);
}

// clickAt clicks the chart where a point of a series is drawn
async function clickAt(page, point, finder) {
  const xy = await page.evaluate(([p, f]) => {
    const c = window.echarts.getInstanceByDom(document.getElementById('chartBox'));
    return c.convertToPixel(f || { seriesIndex: 0 }, p);
  }, [point, finder]);
  const box = await page.locator('#chartBox').boundingBox();
  await page.mouse.click(box.x + xy[0], box.y + xy[1]);
}

// clickRowLabel clicks a row's label, left of the chart's grid
async function clickRowLabel(page, label) {
  const xy = await page.evaluate((l) => {
    const c = window.echarts.getInstanceByDom(document.getElementById('chartBox'));
    const y = c.convertToPixel({ yAxisIndex: 0 }, l);
    const rect = c.getModel().getComponent('grid', 0).coordinateSystem.getRect();
    return [rect.x - 14, y];
  }, label);
  const box = await page.locator('#chartBox').boundingBox();
  await page.mouse.click(box.x + xy[0], box.y + xy[1]);
}

// clickItem clicks the middle of the laid-out mark of series 0 whose name
// is name (a node of the flow, a tile of the treemap)
async function clickItem(page, name) {
  const xy = await page.evaluate((n) => {
    const c = window.echarts.getInstanceByDom(document.getElementById('chartBox'));
    // a layout is placed within the series' box; a tile of the treemap is
    // clicked on its name, in its upper band
    const opt = c.getOption().series[0];
    const data = c.getModel().getSeriesByIndex(0).getData();
    for (let i = 0; i < data.count(); i++) {
      if (data.getName(i) !== n) continue;
      const l = data.getItemLayout(i);
      if (l && l.width !== undefined) return [opt.left + l.x + l.width / 2, opt.top + l.y + 11];
      if (l && l.dx !== undefined) return [opt.left + l.x + l.dx / 2, opt.top + l.y + l.dy / 2];
    }
    return null;
  }, name);
  expect(xy).not.toBeNull();
  const box = await page.locator('#chartBox').boundingBox();
  await page.mouse.click(box.x + xy[0], box.y + xy[1]);
}

const lit = (page) => page.locator('#chartBox').getAttribute('data-lit');

test('a bar standing for several assets lights them, lists them and brings in those not drawn', async ({ page }) => {
  const w = new World();
  services(w);
  w.answers.chart = ports;
  const problems = await open(page, w, 'focus=d1');
  await draw(page, 'Services by port');

  await clickAt(page, [1, '443']);
  await expect(details(page).locator('h2')).toHaveText('443');
  await expect(details(page)).toContainText('2 assets');
  await expect(details(page).locator('li')).toHaveCount(2);
  await expect(details(page).locator('li').first()).toContainText('198.51.100.7:443');
  // the service not drawn was read and drawn; the name was drawn already
  expect(w.called('asset').map((c) => c.query.get('id'))).toContain('svc1');
  expect(w.called('asset').map((c) => c.query.get('id'))).not.toContain('d2');
  await expect(page.locator('#spotBar')).toBeVisible();
  await expect(page.locator('#spotLabel')).toHaveText('443');
  await expect.poll(() => lit(page)).toBe('1');

  // an asset of the list opens its details, and the chart lights its bar
  await details(page).locator('li button').nth(1).click();
  await expect(details(page).locator('h2')).toHaveText('www.acme.example');
  await expect.poll(() => lit(page)).toBe('1');
  expect(problems).toEqual([]);
});

test('a bar standing for one asset selects it and shows its details', async ({ page }) => {
  const w = new World();
  services(w);
  w.answers.chart = ports;
  const problems = await open(page, w, 'focus=d1');
  await draw(page, 'Services by port');

  await clickAt(page, [0.5, '22']);
  await expect(details(page).locator('h2')).toHaveText('198.51.100.7:22');
  await expect(page.locator('#spotBar')).toBeHidden();

  // a row's label picks what the row stands for
  await clickRowLabel(page, '443');
  await expect(details(page).locator('h2')).toHaveText('443');

  // a bar that stands for nothing stored says so
  await clickAt(page, [0.5, '80']);
  await expect(page.locator('#chartNote')).toHaveText('nothing stored stands behind 80');
  expect(problems).toEqual([]);
});

test('selecting in the drawing lights the marks that hold the asset', async ({ page }) => {
  const w = new World();
  services(w);
  w.answers.chart = ports;
  const problems = await open(page, w, 'focus=d1');
  await draw(page, 'Services by port');
  await expect.poll(() => lit(page)).toBe('0');

  // a name the chart counts, found by search
  await page.locator('#search').fill('www.acme');
  await page.locator('#results li').first().click();
  await expect(details(page).locator('h2')).toHaveText('www.acme.example');
  await expect.poll(() => lit(page)).toBe('1');

  // one it does not count lights nothing
  await page.locator('#search').fill('Example Vendor');
  await page.locator('#results li').first().click();
  await expect(details(page).locator('h2')).toHaveText('Example Vendor');
  await expect.poll(() => lit(page)).toBe('0');
  expect(problems).toEqual([]);
});

test('a cell and a row of the hosts grid, and a certificate date, pick what they stand for', async ({ page }) => {
  const w = new World();
  services(w);
  w.nodes.set('c1', { id: 'c1', type: 'TLSCertificate', label: 'old.acme.example' });
  w.answers.chart = (call) => (call.query.get('kind') === 'hosts' ? {
    kind: 'hosts', subject, title: 'Ports by host — acme.example', unit: 'ports', labels: [], series: [],
    matrix: { rows: ['198.51.100.7'], columns: ['22', '443'], cells: [[0, 0, 1], [1, 0, 1]],
      legend: { 1: 'a port the service is expected on' }, cell_members: [['svc2'], ['svc1']],
      row_members: [['svc1', 'svc2']] } } : {
    kind: 'expiry', subject, title: 'When its certificates expire — acme.example', unit: 'certificates',
    labels: [], series: [], warn_days: 30, dates: [{ label: 'old.acme.example', group: 'Example CA',
      date: '2020-01-01', id: 'c1' }] });
  const problems = await open(page, w, 'focus=d1');

  await draw(page, 'Ports by host');
  await clickAt(page, ['443', '198.51.100.7']);
  await expect(details(page).locator('h2')).toHaveText('198.51.100.7:443');
  await clickRowLabel(page, '198.51.100.7');
  await expect(details(page).locator('h2')).toHaveText('198.51.100.7');
  await expect(details(page).locator('li')).toHaveCount(2);

  await draw(page, 'When its certificates expire');
  await clickAt(page, ['2020-01-01', 'Example CA']);
  await expect(details(page).locator('h2')).toHaveText('old.acme.example');
  expect(w.called('asset').map((c) => c.query.get('id'))).toContain('c1');
  expect(problems).toEqual([]);
});

test('one click brings in at most fifty assets and says how many it left out', async ({ page }) => {
  const w = new World();
  const many = [];
  for (let i = 0; i < 60; i++) {
    w.nodes.set('h' + i, { id: 'h' + i, type: 'FQDN', label: 'h' + i + '.acme.example' });
    many.push('h' + i);
  }
  w.answers.chart = { kind: 'types', subject, title: 'What it controls — acme.example', unit: 'assets',
    labels: ['FQDN'], series: [{ values: [60], members: [many] }] };
  const problems = await open(page, w, 'focus=d1');
  await draw(page, 'What it controls, by type');

  await clickAt(page, [30, 'FQDN']);
  await expect(details(page).locator('h2')).toHaveText('FQDN');
  await expect(details(page)).toContainText('60 assets, 10 of them not drawn: one click brings in at most 50');
  expect(w.called('asset').filter((c) => /^h\d+$/.test(c.query.get('id'))).length).toBe(50);
  expect(problems).toEqual([]);
});

test('the charts drawn from the drawing pick what their marks hold', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w, 'focus=d1');

  // the owners treemap: an owner opens the owner
  await draw(page, 'Who owns what is drawn');
  const owner = await page.evaluate(() => {
    const c = window.echarts.getInstanceByDom(document.getElementById('chartBox'));
    const data = c.getOption().series[0].data;
    const g = data.find((d) => d.ids && d.ids.length === 1 && d.ids[0] === 'org1');
    return g ? g.name : '';
  });
  expect(owner).toBe('Acme Example');
  await clickItem(page, 'Acme Example');
  await expect(details(page).locator('h2')).toHaveText('Acme Example');

  // the review backlog: a kind stands for the assets its proposals are about
  w.answers.proposals = { proposals: [{ id: 'own-1', kind: 'ownership', heading: 'x',
    assets: [w.nodes.get('org1'), w.nodes.get('nb1')] }], kinds: { ownership: 1 }, total: 1 };
  await draw(page, 'Proposals awaiting review');
  await clickAt(page, [0.5, 'ownership']);
  await expect(details(page).locator('h2')).toHaveText('ownership');
  await expect(details(page).locator('li')).toHaveCount(2);
  expect(problems).toEqual([]);
});

test('a node of the hosting flow picks the assets it stands for', async ({ page }) => {
  const w = new World();
  w.nodes.set('as1', { id: 'as1', type: 'AutonomousSystem', label: 'AS64500' });
  w.answers.infrastructure = {
    root: subject,
    nodes: [
      { id: 'ip1', type: 'IPAddress', label: '198.51.100.7', layer: 'address', stored: true },
      { id: 'nb1', type: 'Netblock', label: '198.51.100.0/24', layer: 'network', stored: true },
      { id: 'as1', type: 'AutonomousSystem', label: 'AS64500', layer: 'autonomous_system', stored: true },
      { id: 'org2', type: 'Organization', label: 'Example Vendor', layer: 'provider', stored: true },
    ],
    edges: [{ from: 'nb1', to: 'ip1', label: 'contains' }, { from: 'as1', to: 'nb1', label: 'announces' },
      { from: 'as1', to: 'org2', label: 'provider' }],
    layers: ['domain', 'name', 'address', 'network', 'autonomous_system', 'provider'], parties: {},
  };
  const problems = await open(page, w, 'focus=d1');
  await draw(page, 'Where its names are hosted');
  await clickItem(page, 'AS64500');
  await expect(details(page).locator('h2')).toHaveText('AS64500');
  expect(w.called('asset').map((c) => c.query.get('id'))).toContain('as1');
  expect(problems).toEqual([]);
});

test('a month of the timeline picks the drawn assets first stored then', async ({ page }) => {
  const w = new World();
  w.nodes.get('d1').created_at = '2026-11-02T00:00:00Z';
  w.nodes.get('d2').created_at = '2026-11-20T00:00:00Z';
  const problems = await open(page, w, 'focus=d1');
  await draw(page, 'When the drawn assets were first stored');

  await clickAt(page, ['2026-11', 1]);
  await expect(details(page).locator('h2')).toHaveText('FQDN · 2026-11');
  await expect(details(page).locator('li')).toHaveCount(2);
  expect(problems).toEqual([]);
});

// shown is how many assets and relations are drawn
async function shown(page) {
  const m = /Showing ([\d,]+) assets, ([\d,]+) relations/.exec(await page.locator('#shown').textContent());
  return [Number(m[1].replace(/,/g, '')), Number(m[2].replace(/,/g, ''))];
}

test('a service a chart brings in comes with the host it runs on, linked to what is drawn', async ({ page }) => {
  const w = new World();
  services(w);
  w.answers.chart = ports;
  const problems = await open(page, w, 'focus=d1');
  await draw(page, 'Services by port');
  const [assets, relations] = await shown(page);

  // neither the service nor its address is drawn
  await clickAt(page, [0.5, '22']);
  await expect(details(page).locator('h2')).toHaveText('198.51.100.7:22');
  const asked = w.called('neighbors').map((c) => c.query.get('id'));
  expect(asked).toContain('svc2');
  expect(asked).toContain('ip1');
  // the service, its address, the service's port and the address's name
  await expect.poll(() => shown(page)).toEqual([assets + 2, relations + 2]);

  // a service whose address is drawn now brings nothing more with it
  await clickAt(page, [1, '443']);
  await expect(details(page).locator('h2')).toHaveText('443');
  await expect.poll(() => shown(page)).toEqual([assets + 3, relations + 3]);
  expect(problems).toEqual([]);
});
