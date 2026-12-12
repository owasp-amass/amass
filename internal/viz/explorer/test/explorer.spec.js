// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open } = require('./harness');

const details = (page) => page.locator('#details');

// toAsset goes from the focus's details to an asset one relation away:
// the drawn relation's details, then the asset at its other end.
async function toAsset(page, label) {
  await details(page).locator('.drawnrels').getByRole('button', { name: label }).click();
  await expect(details(page)).toContainText('Relation · SimpleRelation');
  await details(page).locator('table').first().getByRole('button', { name: label }).click();
}

test('the page opens on its subject, under the server\'s policy, with no errors', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w);

  await expect(details(page).locator('h2')).toHaveText('acme.example');
  await expect(details(page)).toContainText('FQDN · d1');
  await expect(details(page)).toContainText('Owned by Acme Example');
  await expect(page.locator('#assetTotal')).toHaveText('6');
  await expect(page.locator('#relationTotal')).toHaveText('3');
  // the focus's neighbours were brought in, and their owners asked for
  expect(w.called('neighbors').some((c) => c.query.get('id') === 'd1')).toBe(true);
  await expect.poll(() => w.called('owners').length).toBeGreaterThan(0);
  // every request but a decision, an export and a lookup is a GET
  expect(w.calls.filter((c) => c.method !== 'GET')).toEqual([]);
  expect(problems).toEqual([]);
});

test('a drawn relation shows its details, and leads to the asset at its other end', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w);

  await details(page).locator('.drawnrels').getByRole('button', { name: 'www.acme.example' }).click();
  await expect(details(page).locator('h2')).toHaveText('node');
  await expect(details(page)).toContainText('Relation · SimpleRelation');
  expect(w.called('relation')[0].query.get('id')).toBe('e1');
  await details(page).locator('table').first().getByRole('button', { name: 'www.acme.example' }).click();
  await expect(details(page).locator('h2')).toHaveText('www.acme.example');
  await details(page).getByRole('button', { name: 'Make focus' }).click();
  await expect(page.locator('#focus')).toContainText('www.acme.example');
  await expect.poll(() => new URLSearchParams(new URL(page.url()).hash.slice(1)).get('focus')).toBe('d2');
  expect(problems).toEqual([]);
});

test('search lists what matches and makes the chosen asset the focus', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w);

  await page.locator('#search').fill('198.51');
  const hits = page.locator('#results li');
  await expect(hits).toHaveCount(2);
  await expect(hits.first()).toContainText('198.51.100.7');
  await hits.filter({ hasText: '198.51.100.0/24' }).click();
  await expect(details(page).locator('h2')).toHaveText('198.51.100.0/24');
  expect(w.called('search')[0].query.get('q')).toBe('198.51');

  await page.locator('#search').fill('nothing-like-this');
  await expect(page.locator('#results')).toContainText('Nothing matches.');
  expect(problems).toEqual([]);
});

test('the address keeps the focus across a reload', async ({ page }) => {
  const w = new World();
  await open(page, w, 'focus=nb1');
  await expect(details(page).locator('h2')).toHaveText('198.51.100.0/24');
  // the address's asset was asked for, not the link's subject
  expect(w.called('start')).toEqual([]);
});

test('a label is written as text, never as markup', async ({ page }) => {
  const w = new World();
  w.nodes.get('d2').label = '<img src=x onerror="window.pwned=1">www.acme.example';
  const problems = await open(page, w);

  await toAsset(page, /www\.acme\.example/);
  await expect(details(page).locator('h2')).toContainText('<img src=x');
  expect(await page.locator('#details img, #panel img').count()).toBe(0);
  expect(await page.evaluate(() => window.pwned)).toBeUndefined();
  expect(problems).toEqual([]);
});

test('a request the server refuses is shown, not swallowed', async ({ page }) => {
  const w = new World();
  await open(page, w);
  w.answers.relation = { status: 500, json: { error: 'the database did not answer' } };
  await details(page).locator('.drawnrels').getByRole('button', { name: 'www.acme.example' }).click();
  await expect(details(page).locator('.error')).toHaveText('the database did not answer');
});
