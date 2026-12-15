// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, menu } = require('./harness');

const details = (page) => page.locator('#details');

// at is where an asset is on the screen: its name's anchor, which the label
// renderer puts on the asset
async function at(page, id) {
  const box = await page.locator(`.label3d[data-id="${id}"]`).boundingBox();
  return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
}

async function open3D(page, w) {
  const problems = await open(page, w, 'focus=d1');
  await menu(page, 'View');
  await page.locator('#dims3').click();
  // the 3D library loads only now, and a runner drawing WebGL in software
  // with other tests beside it can take several seconds to start it
  await expect(page.locator('#graph3d canvas').first()).toBeVisible({ timeout: 20000 });
  // the focus is named over its shape
  await expect(page.locator('.label3d[data-id="d1"]')).toHaveText('acme.example');
  return problems;
}

test('3D draws the window in the colour scheme chosen, with the focus named', async ({ page }) => {
  const w = new World();
  const problems = await open3D(page, w);
  await expect(page.locator('#graph3d')).toHaveAttribute('data-look', /^(dark|light)$/);

  // the colour scheme chooses the look: control room, graphite or studio
  // light, kept in the address
  for (const [label, look] of [['Studio light', 'light'], ['Graphite', 'graphite'], ['Control room', 'dark']]) {
    await menu(page, 'View');
    await page.locator('#theme').selectOption({ label });
    await expect(page.locator('#graph3d')).toHaveAttribute('data-look', look);
    await expect(page.locator('html')).toHaveAttribute('data-theme', look);
  }
  await menu(page, 'View');
  await page.locator('#theme').selectOption({ label: 'Graphite' });
  await expect.poll(() => page.evaluate(() => location.hash)).toContain('theme=graphite');
  expect(problems).toEqual([]);
});

test('a click on a relation in 3D, or a little off it, opens the relation', async ({ page }) => {
  const w = new World();
  const problems = await open3D(page, w);
  // selecting the focus names what it joins: www.acme.example
  await page.locator('.label3d[data-id="d1"] span').click({ force: true }).catch(() => {});
  await details(page).getByRole('button', { name: 'Bring in neighbours' }).waitFor();
  await page.evaluate(() => new Promise((r) => setTimeout(r, 2500)));
  await expect(page.locator('.label3d[data-id="d2"]')).toHaveCount(1);
  const a = await at(page, 'd1');
  const b = await at(page, 'd2');
  // a point beside the middle of the line, off it by 12 pixels
  const len = Math.hypot(b.x - a.x, b.y - a.y);
  const off = { x: -(b.y - a.y) / len * 12, y: (b.x - a.x) / len * 12 };
  const mid = { x: (a.x + b.x) / 2 + off.x, y: (a.y + b.y) / 2 + off.y };
  await page.mouse.move(mid.x, mid.y);
  await expect(page.locator('#graph3d')).toHaveCSS('cursor', 'pointer');
  await page.mouse.click(mid.x, mid.y);
  await expect(details(page)).toContainText('node');
  await expect(details(page)).toContainText('www.acme.example');
  expect(problems).toEqual([]);
});

test('the slow turn is a 3D control kept in the address', async ({ page }) => {
  const w = new World();
  await open3D(page, w);
  const turn = page.locator('#turn');
  await expect(turn).toBeVisible();
  await turn.click();
  await expect(turn).toHaveAttribute('aria-pressed', 'true');
  await expect.poll(() => page.evaluate(() => location.hash)).toContain('turn=on');
  await page.keyboard.press('t');
  await expect(turn).toHaveAttribute('aria-pressed', 'false');
  await menu(page, 'View');
  await page.locator('#dims2').click();
  await expect(turn).toBeHidden();
});
