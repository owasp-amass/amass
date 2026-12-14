// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, openSection } = require('./harness');

const details = (page) => page.locator('#details');

// shown is how many assets the drawing shows
async function shown(page) {
  const text = await page.locator('#shown').textContent();
  return Number((/Showing ([\d,]+) assets/.exec(text) || [])[1].replace(/,/g, ''));
}

function finding(f) {
  return Object.assign({ decision: 'review', score: 40, nodes: [], edges: [], notes: [],
    signals: [{ id: 'reverse-dns', title: 'Reverse DNS names its domain', strength: 'supporting' }] }, f);
}

test('an overlay that names a drawn asset by its name draws it once', async ({ page }) => {
  const w = new World();
  // the same block twice: once as the stored asset, once by its name only
  w.answers.signals = (call, world) => ({ org: world.nodes.get('org1'), decisions: { expand: 1, review: 1 },
    findings: [finding({ id: 'nb1', name: '198.51.100.0/24', type: 'Netblock', decision: 'expand' }),
      finding({ name: '198.51.100.0/24', type: 'Netblock' })] });
  const problems = await open(page, w, 'focus=d1');
  await expect.poll(() => shown(page)).toBe(2);

  await openSection(page, 'Signals');
  await page.locator('#sigNetworks').check();
  await expect(page.locator('#rings li.head')).toContainText('Related networks');
  // the organization and the block are added, and the block once
  await expect.poll(() => shown(page)).toBe(4);
  expect(problems).toEqual([]);
});

test('an asset drawn after its stand-in takes the stand-in\'s place', async ({ page }) => {
  const w = new World();
  w.answers.signals = (call, world) => ({ org: world.nodes.get('org1'), decisions: { review: 1 },
    findings: [finding({ name: '203.0.113.0/24', type: 'Netblock' })] });
  const problems = await open(page, w, 'focus=d1');
  await openSection(page, 'Signals');
  await page.locator('#sigNetworks').check();
  await expect.poll(() => shown(page)).toBe(4);

  // the stored block becomes the focus, found by search
  w.nodes.set('nb2', { id: 'nb2', type: 'Netblock', label: '203.0.113.0/24' });
  await page.locator('#search').fill('203.0.113');
  await page.locator('#results li').first().click();
  await expect(page.locator('#details h2')).toHaveText('203.0.113.0/24');
  await page.waitForTimeout(500);
  // the block took the stand-in's place: no more assets than before
  expect(await shown(page)).toBe(4);
  expect(problems).toEqual([]);
});
