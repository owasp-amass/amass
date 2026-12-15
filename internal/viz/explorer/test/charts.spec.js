// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, menu, chartFromMenu } = require('./harness');

const pane = (page) => page.locator('#chartPane');

// ports is the chart the server gives for the lenses' numbers
const ports = { kind: 'ports', subject: { id: 'd1', type: 'FQDN', label: 'acme.example' },
  title: 'Services by port — acme.example', unit: 'services', labels: ['443', '80', '22'],
  series: [{ values: [12, 7, 2] }] };

// hosting is where the names are hosted, as the infrastructure view gives it
const hosting = {
  root: { id: 'd1', type: 'FQDN', label: 'acme.example' },
  nodes: [
    { id: 'ip1', type: 'IPAddress', label: '198.51.100.7', layer: 'address', stored: true },
    { id: 'ip2', type: 'IPAddress', label: '198.51.100.8', layer: 'address', stored: true },
    { id: 'nb1', type: 'Netblock', label: '198.51.100.0/24', layer: 'network', stored: true },
    { id: 'as1', type: 'AutonomousSystem', label: 'AS64500', layer: 'autonomous_system', stored: true },
    { id: 'org2', type: 'Organization', label: 'Example Vendor', layer: 'provider', stored: true },
  ],
  edges: [{ from: 'nb1', to: 'ip1', label: 'contains' }, { from: 'nb1', to: 'ip2', label: 'contains' },
    { from: 'as1', to: 'nb1', label: 'announces' }, { from: 'as1', to: 'org2', label: 'provider' }],
  layers: ['domain', 'name', 'address', 'network', 'autonomous_system', 'provider'], parties: {},
};

async function draw(page, name) {
  await chartFromMenu(page, name);
  await expect(pane(page)).toBeVisible();
  await expect(page.locator('#chartBox canvas').first()).toBeVisible();
}

test('a chart of the lenses is asked of the focus, drawn under the drawing and kept in the address',
  async ({ page }) => {
    const w = new World();
    w.answers.chart = ports;
    const problems = await open(page, w, 'focus=d1');

    await draw(page, 'Services by port');
    await expect(page.locator('#chartNote')).toHaveText('of acme.example');
    const asked = w.called('chart');
    expect(asked).toHaveLength(1);
    expect(asked[0].query.get('id')).toBe('d1');
    expect(asked[0].query.get('kind')).toBe('ports');
    await expect.poll(() => page.evaluate(() => location.hash)).toContain('chart=ports');

    // another colour scheme draws it again, without asking again
    await menu(page, 'View');
    await page.locator('#theme').selectOption({ label: 'Studio light' });
    await expect(page.locator('#chartBox canvas').first()).toBeVisible();
    expect(w.called('chart')).toHaveLength(1);

    // Esc closes the menu first, then the chart
    await page.keyboard.press('Escape');
    await expect(page.locator('#menubar .mdrop:not([hidden])')).toHaveCount(0);
    await expect(pane(page)).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(pane(page)).toBeHidden();
    await expect.poll(() => page.evaluate(() => location.hash)).not.toContain('chart=');
    expect(problems).toEqual([]);
  });

test('the hosting flow is drawn from the infrastructure view, and the timeline from the drawing', async ({ page }) => {
  const w = new World();
  w.answers.infrastructure = hosting;
  const problems = await open(page, w, 'focus=d1');

  await draw(page, 'Where its names are hosted');
  expect(w.called('infrastructure')).toHaveLength(1);

  await page.locator('#chartKind').selectOption({ label: 'When the drawn assets were first stored' });
  await expect(page.locator('#chartNote')).toHaveText('of what is drawn');
  expect(w.called('chart')).toHaveLength(0);
  await page.locator('#chartClose').click();
  await expect(pane(page)).toBeHidden();
  expect(problems).toEqual([]);
});

test('a chart that cannot be drawn says why', async ({ page }) => {
  const w = new World();
  w.answers.chart = { status: 400, json: { error: 'ports has nothing to chart for acme.example' } };
  await open(page, w, 'focus=d1');
  await chartFromMenu(page, 'Services by port');
  await expect(page.locator('#chartNote')).toHaveText('ports has nothing to chart for acme.example');
});

test('who owns what is drawn is drawn from the drawing, and the review backlog from the proposals',
  async ({ page }) => {
    const w = new World();
    w.answers.proposals = { proposals: [], kinds: { ownership: 3, merge: 1 }, total: 4 };
    const problems = await open(page, w, 'focus=d1');

    await draw(page, 'Who owns what is drawn');
    await expect(page.locator('#chartNote')).toHaveText('of what is drawn');
    await page.locator('#chartKind').selectOption({ label: 'Proposals awaiting review' });
    await expect(page.locator('#chartNote')).toHaveText('of the whole database');
    expect(w.called('proposals').length).toBeGreaterThan(0);
    expect(problems).toEqual([]);
  });

test('the fixes that break the most attack paths come from the attack plan', async ({ page }) => {
  const w = new World();
  w.answers.attack_paths = { subject: { id: 'd1', type: 'FQDN', label: 'acme.example' }, paths: [], steps: [],
    findings: [], lenses: [], states: {}, fixes: [
      { step: 1, rule: 'r1', title: 'Remove the dangling alias', fix: 'Delete the CNAME', paths: 4, likelihood: 'high' },
      { step: 2, rule: 'r2', title: 'Turn on DMARC enforcement', fix: 'p=reject', paths: 2, likelihood: 'medium' }] };
  const problems = await open(page, w, 'focus=d1');
  await draw(page, 'Fixes that break the most attack paths');
  await expect(page.locator('#chartNote')).toHaveText('of acme.example');
  const asked = w.called('attack_paths');
  expect(asked).toHaveLength(1);
  expect(asked[0].query.get('id')).toBe('d1');
  expect(problems).toEqual([]);
});

test('the ports by host grid and the certificate expiry dates are drawn from the chart request', async ({ page }) => {
  const w = new World();
  const subject = { id: 'd1', type: 'FQDN', label: 'acme.example' };
  w.answers.chart = (call) => (call.query.get('kind') === 'hosts' ? {
    kind: 'hosts', subject, title: 'Ports by host — acme.example', unit: 'ports', labels: [], series: [],
    matrix: { rows: ['www.acme.example', 'api.acme.example'], columns: ['22', '443', '8443'],
      cells: [[1, 0, 1], [2, 0, 2], [1, 1, 1], [0, 1, 1]],
      legend: { 1: 'a port the service is expected on', 2: 'a port unusual for the service' } } } : {
    kind: 'expiry', subject, title: 'When its certificates expire — acme.example', unit: 'certificates',
    labels: [], series: [], warn_days: 30, dates: [
      { label: 'old.acme.example', group: 'Example CA', date: '2020-01-01', id: 'c1' },
      { label: '<b>www.acme.example</b>', group: 'Example CA', date: '2099-01-01', id: 'c2' }] });
  const problems = await open(page, w, 'focus=d1');

  await draw(page, 'Ports by host');
  // with the pane open, choosing another chart draws it
  await page.locator('#chartKind').selectOption({ label: 'When its certificates expire' });
  await expect.poll(() => w.called('chart').map((c) => c.query.get('kind'))).toEqual(['hosts', 'expiry']);
  await expect(page.locator('#chartBox canvas').first()).toBeVisible();
  expect(problems).toEqual([]);
});

// chartTitle is the title of the chart drawn, or '' when none is
function chartTitle(page) {
  return page.evaluate(() => {
    const c = window.echarts.getInstanceByDom(document.getElementById('chartBox'));
    const o = c && c.getOption();
    return o && o.title && o.title[0] ? o.title[0].text : '';
  });
}

test('a chart that cannot be drawn never leaves the one before it shown, and offers the focus',
  async ({ page }) => {
    const w = new World();
    w.answers.chart = (call) => (call.query.get('id') === 'ip1' ?
      { status: 400, json: { error: 'a chart is of an organization or a domain' } } :
      { kind: call.query.get('kind'), subject: { id: 'd1', type: 'FQDN', label: 'acme.example' },
        title: 'Chart ' + call.query.get('kind'), unit: 'things', labels: ['a'], series: [{ values: [1] }] });
    const problems = await open(page, w, 'focus=d1');
    await draw(page, 'Services by port');
    await expect.poll(() => chartTitle(page)).toBe('Chart ports');

    // an address is selected: a chart of it cannot be drawn
    // (picked from the chart, which brings it in and selects it)
    await page.evaluate(() => window.echarts.getInstanceByDom(document.getElementById('chartBox'))
      .trigger('click', { componentType: 'series', data: { ids: ['ip1'] }, name: '198.51.100.7' }));
    await expect(page.locator('#details h2')).toHaveText('198.51.100.7');
    await chartFromMenu(page, 'Software its services run');
    await expect(page.locator('#chartMsg')).toBeVisible();
    await expect(page.locator('#chartMsg')).toContainText('cannot be drawn of 198.51.100.7');
    await expect(page.locator('#chartMsg')).toContainText('a chart is of an organization or a domain');
    expect(await chartTitle(page)).toBe('');
    // the details stay as they were
    await expect(page.locator('#details h2')).toHaveText('198.51.100.7');

    await page.locator('#chartMsg').getByRole('button', { name: 'Draw it of acme.example, the focus' }).click();
    await expect.poll(() => chartTitle(page)).toBe('Chart products');
    await expect(page.locator('#chartMsg')).toBeHidden();
    await expect(page.locator('#chartNote')).toHaveText('of acme.example');
    expect(w.called('chart').map((c) => c.query.get('id'))).toEqual(['d1', 'ip1', 'd1']);
    // the one refused request is the only complaint
    expect(problems.filter((p) => !p.includes('400'))).toEqual([]);
  });

test('a slow chart shows that it is being drawn, not the chart before it', async ({ page }) => {
  const w = new World();
  let release;
  const slow = new Promise((r) => { release = r; });
  w.answers.chart = async (call) => {
    if (call.query.get('kind') === 'products') await slow;
    return { kind: call.query.get('kind'), subject: { id: 'd1', type: 'FQDN', label: 'acme.example' },
      title: 'Chart ' + call.query.get('kind'), unit: 'things', labels: ['a'], series: [{ values: [1] }] };
  };
  const problems = await open(page, w, 'focus=d1');
  await draw(page, 'Services by port');
  await expect.poll(() => chartTitle(page)).toBe('Chart ports');
  await chartFromMenu(page, 'Software its services run');
  await expect(page.locator('#chartMsg')).toContainText('Drawing software its services run, of acme.example');
  expect(await chartTitle(page)).toBe('');
  release();
  await expect.poll(() => chartTitle(page)).toBe('Chart products');
  await expect(page.locator('#chartMsg')).toBeHidden();
  expect(problems).toEqual([]);
});
