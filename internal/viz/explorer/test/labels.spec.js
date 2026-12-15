// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, menu } = require('./harness');

// litStyle is the drawing's style for what is lit around the selection
function litStyle(page) {
  return page.evaluate(() => {
    const cy = document.getElementById('graph')._cyreg.cy;
    const rule = cy.style().json().find((r) => r.selector === 'node.lit');
    return rule ? rule.style : null;
  });
}

test('naming what is around the selection can be turned off, and the choice is kept', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w, 'focus=d1');
  await menu(page, 'View');
  const box = page.locator('#popLabels');
  await expect(box).toBeChecked();
  expect((await litStyle(page))['min-zoomed-font-size']).toBe('0px');

  await box.uncheck();
  await expect.poll(async () => (await litStyle(page))['min-zoomed-font-size']).toBeUndefined();
  expect(await page.evaluate(() => localStorage.getItem('amass-explorer-labels'))).toBe('off');

  // another colour scheme keeps it off, and so does the next visit
  await menu(page, 'View');
  await page.locator('#theme').selectOption({ label: 'Studio light' });
  expect((await litStyle(page))['min-zoomed-font-size']).toBeUndefined();
  await page.reload();
  await menu(page, 'View');
  await expect(page.locator('#popLabels')).not.toBeChecked();
  expect((await litStyle(page))['min-zoomed-font-size']).toBeUndefined();

  await page.locator('#popLabels').check();
  await expect.poll(async () => (await litStyle(page))['min-zoomed-font-size']).toBe('0px');
  expect(problems).toEqual([]);
});
