// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, menu } = require('./harness');

const details = (page) => page.locator('#details');

function hostingView(w) {
  return { root: w.nodes.get('d1'),
    nodes: [Object.assign({ layer: 'name', party: 'Example Vendor', stored: true }, w.nodes.get('d2')),
      Object.assign({ layer: 'address', party: 'Example Vendor', stored: true }, w.nodes.get('ip1'))],
    edges: [{ from: 'd1', to: 'd2', label: 'node' }, { from: 'd2', to: 'ip1', label: 'dns_record' }],
    layers: ['domain', 'name', 'address'], parties: { 'Example Vendor': 2 } };
}

test('the whole views are in an asset\'s details and the Go menu, not the panel', async ({ page }) => {
  const w = new World();
  await open(page, w);

  const names = ['What it controls', 'Where its names are hosted'];
  for (const name of names) {
    await expect(details(page).getByRole('button', { name })).toHaveCount(1);
    await expect(page.locator('#panel').getByRole('button', { name })).toHaveCount(0);
  }
  await expect(page.locator('#footprint, #infrastructure')).toHaveCount(0);
  await expect(page.locator('#viewKey')).toBeHidden();
  await menu(page, 'Go');
  await expect(page.locator('#goTarget')).toHaveText('acme.example');
  await expect(page.locator('#goFootprint')).toBeEnabled();
  await expect(page.locator('#goHosting')).toBeEnabled();
});

test('Where its names are hosted draws the view and shows its key over the drawing', async ({ page }) => {
  const w = new World();
  w.answers.infrastructure = (call, world) => hostingView(world);
  const problems = await open(page, w);

  await details(page).getByRole('button', { name: 'Where its names are hosted' }).click();
  await expect(page.locator('#fillNote')).toHaveText('Where acme.example\'s names are hosted: 2 assets');
  await expect(page.locator('#viewKey')).toBeVisible();
  await expect(page.locator('#partyBox')).toBeVisible();
  await expect(page.locator('#parties')).toContainText('Example Vendor');
  await expect(page.locator('#fillNote')).toBeInViewport();
  expect(w.called('infrastructure')[0].query.get('id')).toBe('d1');
  await expect.poll(() => new URLSearchParams(new URL(page.url()).hash.slice(1)).get('fill')).toBe('infrastructure');
  expect(problems).toEqual([]);
});

test('the view is of the asset whose details are open, not of the focus', async ({ page }) => {
  const w = new World();
  w.answers.infrastructure = (call, world) => Object.assign(hostingView(world), { root: world.nodes.get('d2'),
    nodes: [Object.assign({ layer: 'address', party: 'own', stored: true }, world.nodes.get('ip1'))],
    edges: [{ from: 'd2', to: 'ip1', label: 'dns_record' }], parties: { own: 1 } });
  await open(page, w);

  await details(page).locator('.drawnrels').getByRole('button', { name: 'www.acme.example' }).click();
  await details(page).locator('table').first().getByRole('button', { name: 'www.acme.example' }).click();
  await expect(details(page).locator('h2')).toHaveText('www.acme.example');
  await details(page).getByRole('button', { name: 'Where its names are hosted' }).click();
  await expect(page.locator('#fillNote')).toContainText('Where www.acme.example\'s names are hosted');
  expect(w.called('infrastructure')[0].query.get('id')).toBe('d2');
});

test('What it controls draws the footprint and hides the hosting key', async ({ page }) => {
  const w = new World();
  w.answers.footprint = (call, world) => ({ root: world.nodes.get('d1'),
    nodes: [world.nodes.get('d2'), world.nodes.get('ip1')], edges: world.edges.slice(0, 2), total: 2 });
  const problems = await open(page, w);

  await details(page).getByRole('button', { name: 'What it controls' }).click();
  await expect(page.locator('#fillNote')).toHaveText('What acme.example controls: 2 of 2 assets shown');
  await expect(page.locator('#viewKey')).toBeVisible();
  await expect(page.locator('#partyBox')).toBeHidden();

  // Make focus leaves the view, and its key goes with it
  await page.locator('#menubar .mtop', { hasText: 'Go' }).click();
  await page.locator('#trail').getByRole('button', { name: 'acme.example' }).click();
  await expect(page.locator('#viewKey')).toBeHidden();
  expect(problems).toEqual([]);
});

test('a view that cannot be read is reported and leaves no stale note', async ({ page }) => {
  const w = new World();
  w.answers.infrastructure = { status: 500, json: { error: 'the lens did not finish' } };
  await open(page, w);

  await details(page).getByRole('button', { name: 'Where its names are hosted' }).click();
  await expect(details(page).locator('.error')).toHaveText('the lens did not finish');
  await expect(page.locator('#fillNote')).toHaveText('');
});
