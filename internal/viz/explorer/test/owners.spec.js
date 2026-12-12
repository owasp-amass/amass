// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open } = require('./harness');

const details = (page) => page.locator('#details');

// lookedUp answers an owner lookup as the server does once the registry
// named the block's owner.
function lookedUp(call, w) {
  w.own('nb1', 'org2');
  w.own('ip1', 'org2');
  return { lookup: { kind: 'netblock', value: '198.51.100.0/24', finished: true }, asset: w.detail(call.body.id),
    text: 'The registration of 198.51.100.0/24 was looked up: owned by Example Vendor.' };
}

test('an asset with no owner says what is missing', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w, 'focus=nb1');

  const owner = details(page).locator('.owner');
  await expect(owner).toContainText('No owner is recorded.');
  await expect(owner).toContainText('The registration of 198.51.100.0/24 has not been looked up yet.');
  await expect(owner).toContainText('Reading the registration of the address block 198.51.100.0/24 would name it.');
  await expect(page.locator('#owners')).toContainText('No owner known');
  expect(problems).toEqual([]);
});

test('Look up the owner posts the asset, shows the owner and redraws what had none', async ({ page }) => {
  const w = new World();
  w.answers.lookup = lookedUp;
  const problems = await open(page, w, 'focus=nb1');

  await details(page).getByRole('button', { name: 'Look up the owner' }).click();
  await expect(details(page).locator('.lookedup')).toHaveText(
    'The registration of 198.51.100.0/24 was looked up: owned by Example Vendor.');
  await expect(details(page).locator('.owner')).toContainText('Owned by Example Vendor');
  await expect(details(page).getByRole('button', { name: 'Look up the owner' })).toHaveCount(0);

  const posts = w.called('lookup');
  expect(posts).toHaveLength(1);
  expect(posts[0].method).toBe('POST');
  expect(posts[0].contentType).toContain('application/json');
  expect(posts[0].body).toEqual({ id: 'nb1' });
  // the address in the block had no owner either: it was asked about again
  await expect(page.locator('#owners')).toContainText('Example Vendor');
  await expect(page.locator('#owners')).not.toContainText('No owner known');
  expect(problems).toEqual([]);
});

test('a lookup that fails says so and can be tried again', async ({ page }) => {
  const w = new World();
  w.answers.lookup = { status: 502, json: { error: 'the engine did not start the lookup' } };
  await open(page, w, 'focus=nb1');

  const button = details(page).getByRole('button', { name: 'Look up the owner' });
  await button.click();
  await expect(details(page).locator('.lookup')).toContainText(
    'The lookup failed: the engine did not start the lookup');
  await expect(button).toBeEnabled();

  w.answers.lookup = lookedUp;
  await button.click();
  await expect(details(page).locator('.owner')).toContainText('Owned by Example Vendor');
});

test('a read-only link offers no lookup, and says why', async ({ page }) => {
  const w = new World();
  w.review = { can_decide: false, reason: 'read-only', can_look_up: false,
    look_up_reason: 'This explorer was opened through a read-only connection.' };
  const problems = await open(page, w, 'focus=nb1');

  await expect(details(page).locator('.lookup')).toContainText('would name it.');
  await expect(details(page).getByRole('button', { name: 'Look up the owner' })).toHaveCount(0);
  await expect(details(page).locator('.lookup')).toHaveAttribute('title',
    'This explorer was opened through a read-only connection.');
  expect(w.called('lookup')).toEqual([]);
  expect(problems).toEqual([]);
});

test('a provider\'s range and a wider block\'s registration are told apart from ownership', async ({ page }) => {
  const w = new World();
  w.owners.set('nb1', { owners: [{ org: w.org('org2'), basis: 'provider_range', path: [] }] });
  w.owners.set('ip1', { owners: [{ org: w.org('org2'), basis: 'covering_block',
    path: [{ from: '198.51.100.7', label: 'inside', to: '198.51.0.0/16' }] }] });
  w.hosting.set('d2', { hosts: [{ org: w.org('org2'), role: 'cloud provider', via: '198.51.100.7' }] });
  await open(page, w, 'focus=nb1');
  await expect(details(page).locator('.owner')).toContainText(
    'Address space held by Example Vendor (in its published IP ranges)');

  await page.goto('about:blank');
  await open(page, w, 'focus=ip1');
  await expect(details(page).locator('.owner')).toContainText(
    'Owned by Example Vendor (registered for 198.51.0.0/16, which holds it)');

  await page.goto('about:blank');
  await open(page, w, 'focus=d2');
  const owner = details(page).locator('.owner');
  await expect(owner).toContainText('Owned by Acme Example');
  await expect(owner.locator('.hosts')).toContainText('Hosted or run by');
  await expect(owner.locator('.hosts')).toContainText('Cloud provider Example Vendor · 198.51.100.7');
});
