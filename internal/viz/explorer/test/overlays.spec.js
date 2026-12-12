// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, openSection } = require('./harness');

const details = (page) => page.locator('#details');
const hash = (page) => new URLSearchParams(new URL(page.url()).hash.slice(1));

// attackPlan is a plan of two paths as the server writes it: one that
// reaches an outcome through vulnerable software, one that goes no further
// than a sign-in page.
function attackPlan(w) {
  return {
    subject: w.nodes.get('d1'),
    lenses: [{ lens: 'exposure', findings: 2 }, { lens: 'vulnerable', error: 'no vulnerability data' },
      { lens: 'email', truncated: true }],
    findings: [{ lens: 'exposure', kind: 'admin_panel' }, { lens: 'exposure', kind: 'remote_access' }],
    states: { foothold: 'has a foothold', credentials: 'holds credentials' },
    outcomes: { data: { title: 'reads the data' } },
    steps: [
      { rule: 'exposed-admin-panel', title: 'Reach the admin panel', group: 'way_in', likelihood: 'high',
        techniques: [{ id: 'T1190', name: 'Exploit Public-Facing Application' }],
        targets: [{ id: 'd2', name: 'www.acme.example', type: 'FQDN' }] },
      { rule: 'vulnerable-software', title: 'Exploit the service', group: 'moving_on', likelihood: 'medium',
        techniques: [{ id: 'T1210', name: 'Exploitation of Remote Services' }],
        targets: [{ name: 'Example Server 1.0', type: 'Product',
          via: [{ id: 'ip1', name: '198.51.100.7', type: 'IPAddress' }, { name: '443/tcp', type: 'Service' }] }] },
      { rule: 'phishing-the-people', title: 'Phish the people', group: 'way_in', likelihood: 'low', count: 3,
        techniques: [{ id: 'T1566', name: 'Phishing' }], targets: [] },
    ],
    paths: [
      { id: 'p1', likelihood: 'high', summary: 'Admin panel, then the vulnerable server', complete: true,
        outcome: 'data', steps: [0, 1] },
      { id: 'p2', likelihood: 'low', summary: 'Phishing for credentials', complete: false, ends: 'credentials',
        steps: [2] },
    ],
    fixes: [{ title: 'Close the admin panel', paths: 1, fix: 'put it behind the VPN', step: 0 }],
  };
}

test('attack paths are listed with what could not be read, and a path is drawn without errors', async ({ page }) => {
  const w = new World();
  w.answers.attack_paths = (call, world) => attackPlan(world);
  const problems = await open(page, w);

  await openSection(page, 'Attack paths');
  await page.locator('#ovAttack').check();
  await expect(page.locator('#attackNote')).toHaveText(
    '2 paths of acme.example, from 2 findings · could not read: vulnerable · stopped early: email');
  const paths = page.locator('#attackPaths li');
  await expect(paths).toHaveCount(2);
  await expect(paths.first()).toContainText('High Admin panel, then the vulnerable server');
  await expect(paths.first()).toHaveClass(/on/);
  await expect(page.locator('#attackFixes')).toContainText(
    'Close the admin panel breaks 1 path: put it behind the VPN');
  expect(w.called('attack_paths')[0].query.get('id')).toBe('d1');

  // the second path counts people and never names them
  await paths.nth(1).getByRole('button').click();
  await expect(paths.nth(1)).toHaveClass(/on/);
  await expect.poll(() => hash(page).get('ap')).toBe('1');
  await expect.poll(() => hash(page).get('ov')).toBe('attack');
  expect(problems).toEqual([]);
});

test('attack paths that cannot be planned say why', async ({ page }) => {
  const w = new World();
  w.answers.attack_paths = { status: 400, json: { error: 'attack paths are planned for an organization or a domain' } };
  await open(page, w);

  await openSection(page, 'Attack paths');
  await page.locator('#ovAttack').check();
  await expect(page.locator('#attackNote')).toHaveText('attack paths are planned for an organization or a domain');
});

test('no paths is said plainly', async ({ page }) => {
  const w = new World();
  w.answers.attack_paths = (call, world) => Object.assign(attackPlan(world), { paths: [], fixes: [], findings: [],
    lenses: [] });
  const problems = await open(page, w);

  await openSection(page, 'Attack paths');
  await page.locator('#ovAttack').check();
  await expect(page.locator('#attackNote')).toHaveText('No attack paths: the lenses found nothing the rules chain.');
  await expect(page.locator('#attackPaths li')).toHaveCount(0);
  expect(problems).toEqual([]);
});

test('the time view counts what is new and what was not seen lately', async ({ page }) => {
  const w = new World();
  const day = 24 * 3600 * 1000;
  const iso = (ago) => new Date(Date.now() - ago * day).toISOString();
  Object.assign(w.nodes.get('d1'), { created_at: iso(400), last_seen: iso(1) });
  Object.assign(w.nodes.get('d2'), { created_at: iso(2), last_seen: iso(1) });
  const problems = await open(page, w);

  await openSection(page, 'Time');
  await page.locator('#newSince').selectOption('7');
  await expect(page.locator('#timeNote')).toHaveText('1 new');
  await expect.poll(() => hash(page).get('new')).toBe('7');
  await page.locator('#newSince').selectOption('');
  await page.locator('#staleSince').selectOption('7');
  await expect(page.locator('#timeNote')).toHaveText('0 not seen since');
  expect(problems).toEqual([]);
});

test('hiding an asset type is kept in the address and narrows the search', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w);

  const row = page.locator('#types li', { hasText: 'FQDN' });
  await expect(row).toContainText('2 / 2');
  await row.getByRole('checkbox').uncheck();
  await expect.poll(() => hash(page).get('hide')).toBe('FQDN');
  await page.locator('#search').fill('acme');
  await expect.poll(() => w.called('search').length).toBeGreaterThan(0);
  const types = w.called('search').at(-1).query.get('types').split(',');
  expect(types).not.toContain('FQDN');
  expect(types).toContain('Organization');
  expect(problems).toEqual([]);
});

test('Export posts what is drawn, with each asset\'s owner', async ({ page }) => {
  const w = new World();
  w.answers.export = { status: 200, json: { ok: true } };
  const problems = await open(page, w);
  await expect.poll(() => w.called('owners').length).toBeGreaterThan(0);

  await openSection(page, 'Export');
  await page.locator('#exportFormat').selectOption('gexf');
  const download = page.waitForEvent('download');
  await page.locator('#export').click();
  expect((await download).suggestedFilename()).toBe('amass-explorer.gexf');

  const post = w.called('export')[0];
  expect(post.method).toBe('POST');
  expect(post.body.format).toBe('gexf');
  expect(post.body.nodes.map((n) => n.id).sort()).toEqual(['d1', 'd2']);
  expect(post.body.nodes.find((n) => n.id === 'd2').owner).toBe('Acme Example');
  expect(post.body.edges).toEqual([{ from: 'd1', to: 'd2', label: 'node', kind: '' }]);
  expect(problems).toEqual([]);
});

test('the 3D switch is kept in the address and comes back to 2D', async ({ page }) => {
  const w = new World();
  await open(page, w);

  await page.locator('#dims3').click();
  await expect(page.locator('#dims3')).toHaveAttribute('aria-pressed', 'true');
  await expect.poll(() => hash(page).get('dims')).toBe('3');
  await page.locator('#dims2').click();
  await expect(page.locator('#dims2')).toHaveAttribute('aria-pressed', 'true');
  await expect.poll(() => hash(page).get('dims')).toBeNull();
  await expect(details(page).locator('h2')).toHaveText('acme.example');
});

test('a pinned asset is listed, and unpinned from its details', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w);

  await details(page).getByRole('button', { name: 'Pin', exact: true }).click();
  await expect(details(page).getByRole('button', { name: 'Unpin' })).toBeVisible();
  await openSection(page, 'Trail and pins');
  await expect(page.locator('#pins')).toContainText('acme.example');
  await details(page).getByRole('button', { name: 'Unpin' }).click();
  await expect(page.locator('#pins')).not.toContainText('acme.example');
  expect(problems).toEqual([]);
});
