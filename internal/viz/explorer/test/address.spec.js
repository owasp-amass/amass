// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, menu } = require('./harness');

const details = (page) => page.locator('#details');

// addressWorld starts at a made-up street address with its position and an
// organization listed at it.
function addressWorld() {
  const w = new World();
  [
    ['addr1', 'StreetAddress', '100 MAIN ST, ANYTOWN, NY 13500, US'],
    ['geo1', 'GeoLocation', '43.10000,-75.20000'],
    ['url1', 'URL', 'https://www.acme.example/'],
  ].forEach(([id, type, label]) => w.nodes.set(id, { id, type, label }));
  w.edge('e9', 'addr1', 'geolocation', 'geo1');
  w.start = 'addr1';
  return w;
}

function addressView(world, shared) {
  const org = { id: 'org1', name: 'Acme Example', via: 'contact_record', domains: [],
    sources: ['IRS-EO-BMF', 'Overture-Places'], identifiers: [{ type: 'EIN', id: '99-0000001' }],
    websites: [{ id: 'url1', url: 'https://www.acme.example/', host: 'www.acme.example',
      page: 'website listed for the place in Overture Maps' }] };
  return { root: world.nodes.get('addr1'), nodes: [world.nodes.get('geo1'), world.nodes.get('org1'),
    world.nodes.get('url1')],
  edges: [{ id: 'e9', from: 'addr1', to: 'geo1', label: 'geolocation' },
    { id: 'e10', from: 'org1', to: 'url1', label: 'website' }],
  listed: [{ org: 'org1', via: 'contact_record', sources: org.sources }],
  view: { address: '100 MAIN ST, ANYTOWN, NY 13500, US', shared: !!shared, shared_limit: 10,
    total: shared ? 11 : 1, organizations: [org],
    position: { id: 'geo1', latitude: 43.1, longitude: -75.2, sources: ['Census-Geocoder'] } } };
}

test('a street address offers what is at it, in its details and the Go menu', async ({ page }) => {
  const w = addressWorld();
  const problems = await open(page, w);

  await expect(details(page).getByRole('button', { name: 'What is at this address' })).toHaveCount(1);
  await menu(page, 'Go');
  await expect(page.locator('#goAddress')).toBeEnabled();
  expect(problems).toEqual([]);
});

test('an asset that is not a street address does not offer it', async ({ page }) => {
  const w = new World();
  await open(page, w);

  await expect(details(page).getByRole('button', { name: 'What is at this address' })).toHaveCount(0);
  await menu(page, 'Go');
  await expect(page.locator('#goAddress')).toBeDisabled();
});

test('What is at this address draws the organizations listed at it, who listed them and their websites',
  async ({ page }) => {
    const w = addressWorld();
    w.answers.address = (call, world) => addressView(world, false);
    const problems = await open(page, w);

    await details(page).getByRole('button', { name: 'What is at this address' }).click();
    await expect(page.locator('#fillNote')).toHaveText('At 100 MAIN ST, ANYTOWN, NY 13500, US: 1 organization. ' +
      'On the map at 43.10000, -75.20000 (Census-Geocoder)');
    await expect(page.locator('#viewKey')).toBeVisible();
    await expect(page.locator('#partyBox')).toBeHidden();
    const list = page.locator('#addressList');
    await expect(list).toContainText('Acme Example');
    await expect(list).toContainText('listed by IRS-EO-BMF, Overture-Places');
    await expect(list).toContainText('EIN 99-0000001');
    await expect(list).toContainText('www.acme.example (listed; a candidate only)');
    expect(w.called('address')[0].query.get('id')).toBe('addr1');
    await expect.poll(() => new URLSearchParams(new URL(page.url()).hash.slice(1)).get('fill')).toBe('address');

    await list.getByText('Acme Example').click();
    await expect(details(page).locator('h2')).toHaveText('Acme Example');
    expect(problems).toEqual([]);
  });

test('a shared address says so, and its key goes when the focus moves', async ({ page }) => {
  const w = addressWorld();
  w.answers.address = (call, world) => addressView(world, true);
  await open(page, w);

  await details(page).getByRole('button', { name: 'What is at this address' }).click();
  await expect(page.locator('#fillNote')).toContainText('A shared address: more than 10 organizations are tied to ' +
    'it, so none is taken for its own and their domains are not weighed');
  await expect(page.locator('#addressBox')).toBeVisible();

  await page.locator('#menubar .mtop', { hasText: 'Go' }).click();
  await page.locator('#trail').getByRole('button', { name: '100 MAIN ST, ANYTOWN, NY 13500, US' }).click();
  await expect(page.locator('#viewKey')).toBeHidden();
  await expect(page.locator('#addressBox')).toBeHidden();
});

test('the view opens again from the link', async ({ page }) => {
  const w = addressWorld();
  w.answers.address = (call, world) => addressView(world, false);
  const problems = await open(page, w, 'fill=address');

  await expect(page.locator('#fillNote')).toContainText('At 100 MAIN ST, ANYTOWN, NY 13500, US: 1 organization');
  expect(problems).toEqual([]);
});
