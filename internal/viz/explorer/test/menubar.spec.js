// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, menu } = require('./harness');

const details = (page) => page.locator('#details');
const drop = (page, name) => page.locator('#menubar .menu').filter({ has: page.locator('.mtop', { hasText: name }) })
  .locator('.mdrop');

function withProposals(w) {
  w.proposals = [
    { id: 'dup-1', kind: 'merge', heading: 'Acme Example and Example Vendor are one organization',
      reason: 'score 0.60', assets: [w.nodes.get('org1'), w.nodes.get('org2')] },
    { id: 'own-2', kind: 'ownership', heading: 'Acme Example owns 198.51.100.0/24', reason: 'score 0.90',
      assets: [w.nodes.get('org1'), w.nodes.get('nb1')] },
  ];
  w.answers.confirm = (call) => ({ writes: true, message: (call.query.get('decision') === 'approve' ? 'Approve' :
    'Reject') + ' proposal ' + call.query.get('id') + '?' });
}

test('the left pane keeps the filters, and the rest is in the menus', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w);
  const heads = await page.locator('#panel details.sect summary').allTextContents();
  expect(heads.map((h) => h.replace(/\s+\S*\d.*$/, '').trim())).toEqual(['Asset types', 'Relations', 'Owners',
    'Signals', 'Attack paths', 'Time']);
  for (const id of ['exportFormat', 'chartDraw', 'fillSect', 'chartSect']) {
    await expect(page.locator('#' + id)).toHaveCount(0);
  }
  await expect(page.locator('#menubar .mtop')).toHaveText(['File', 'View', 'Chart', 'Go', 'Window', 'Help']);
  // the controls are in their menus
  await expect(drop(page, 'View').locator('#dims3')).toHaveCount(1);
  await expect(drop(page, 'View').locator('#theme')).toHaveCount(1);
  await expect(drop(page, 'View').locator('#layout')).toHaveCount(1);
  await expect(drop(page, 'Go').locator('#trail')).toHaveCount(1);
  await expect(drop(page, 'File').locator('[data-export]')).toHaveCount(5);
  expect(problems).toEqual([]);
});

test('a menu opens and closes by click, by pointing at the next, and outside it', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w);
  await page.locator('#menubar .mtop', { hasText: 'File' }).click();
  await expect(drop(page, 'File')).toBeVisible();
  // pointing at another menu while one is open opens that one
  await page.locator('#menubar .mtop', { hasText: 'Chart' }).hover();
  await expect(drop(page, 'Chart')).toBeVisible();
  await expect(drop(page, 'File')).toBeHidden();
  await expect(drop(page, 'Chart').getByRole('menuitem')).toHaveCount(15);
  await expect(page.locator('#chartCloseItem')).toBeDisabled();
  // pointing at another and clicking it, as a hand does, leaves it open
  await page.locator('#menubar .mtop', { hasText: 'View' }).click();
  await expect(drop(page, 'View')).toBeVisible();
  await page.locator('#menubar .mtop', { hasText: 'Chart' }).click();
  await expect(drop(page, 'Chart')).toBeVisible();
  await page.locator('#graph').click({ position: { x: 560, y: 460 } });
  await expect(drop(page, 'Chart')).toBeHidden();
  await page.locator('#menubar .mtop', { hasText: 'Go' }).click();
  await page.locator('#menubar .mtop', { hasText: 'Go' }).click();
  await expect(drop(page, 'Go')).toBeHidden();
  expect(problems).toEqual([]);
});

test('the menus are reached and moved through by keyboard', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w);
  await page.keyboard.press('Alt+KeyW');
  await expect(drop(page, 'Window')).toBeVisible();
  await expect(page.locator('#winReview')).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(page.locator('#winPanel')).toBeFocused();
  await page.keyboard.press('ArrowUp');
  await page.keyboard.press('ArrowUp');
  await expect(page.locator('#winDetails')).toBeFocused();
  // the arrows do not move the drawing while a menu is open
  await page.evaluate(() => {
    const cy = document.getElementById('graph')._cyreg.cy;
    const animate = cy.animate.bind(cy);
    window.panned = 0;
    cy.animate = (o, ...rest) => {
      if (o && o.panBy) window.panned++;
      return animate(o, ...rest);
    };
  });
  await page.keyboard.press('ArrowRight');
  await expect(drop(page, 'Help')).toBeVisible();
  await expect(page.locator('#helpItem')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#help')).toBeVisible();
  await expect(drop(page, 'Help')).toBeHidden();
  expect(await page.evaluate(() => window.panned)).toBe(0);
  await expect(page.locator('#help dl.keys')).toContainText('The review window');
  await page.keyboard.press('Alt+KeyV');
  await expect(drop(page, 'View')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(drop(page, 'View')).toBeHidden();
  expect(problems).toEqual([]);
});

test('single keys switch 2D and 3D, the labels, and the panes', async ({ page }) => {
  const w = new World();
  const problems = await open(page, w);
  await page.keyboard.press('l');
  await expect(page.locator('#popLabels')).not.toBeChecked();
  await page.keyboard.press('l');
  await expect(page.locator('#popLabels')).toBeChecked();
  await page.keyboard.press('[');
  await expect(page.locator('#panel')).toBeHidden();
  await menu(page, 'Window');
  await expect(page.locator('#winPanel')).toHaveAttribute('aria-checked', 'false');
  await page.locator('#winPanel').click();
  await expect(page.locator('#panel')).toBeVisible();
  await page.keyboard.press(']');
  await expect(page.locator('#details')).toBeHidden();
  await page.keyboard.press(']');
  await page.keyboard.press('d');
  await expect(page.locator('#dims3')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('#graph3d canvas')).toBeVisible({ timeout: 20000 });
  await page.keyboard.press('d');
  await expect(page.locator('#dims2')).toHaveAttribute('aria-pressed', 'true');
  // keys typed into the search are the search's
  await page.locator('#search').fill('d');
  await expect(page.locator('#dims2')).toHaveAttribute('aria-pressed', 'true');
  expect(problems).toEqual([]);
});

test('the Go menu goes back, and draws a whole view of what is selected', async ({ page }) => {
  const w = new World();
  w.answers.footprint = (call, world) => ({ root: world.nodes.get('d2'), nodes: [world.nodes.get('ip1')],
    edges: [], total: 1 });
  const problems = await open(page, w);
  await details(page).locator('.drawnrels').getByRole('button', { name: 'www.acme.example' }).click();
  await details(page).locator('table').first().getByRole('button', { name: 'www.acme.example' }).click();
  await details(page).getByRole('button', { name: 'Make focus' }).click();
  await expect(page.locator('#focus')).toContainText('www.acme.example');

  await page.keyboard.press('b');
  await expect(page.locator('#focus')).not.toContainText('www.');
  await expect(page.locator('#focus')).toContainText('acme.example');
  await expect(details(page).locator('h2')).toHaveText('acme.example');
  await menu(page, 'Go');
  await expect(page.locator('#goBack')).toBeDisabled();

  await page.keyboard.press('Escape');
  await details(page).locator('.drawnrels').getByRole('button', { name: 'www.acme.example' }).click();
  await details(page).locator('table').first().getByRole('button', { name: 'www.acme.example' }).click();
  await menu(page, 'Go');
  await expect(page.locator('#goTarget')).toHaveText('www.acme.example');
  await page.locator('#goFootprint').click();
  await expect(page.locator('#viewKey')).toBeVisible();
  await expect(page.locator('#fillNote')).toContainText('What www.acme.example controls');
  expect(w.called('footprint')[0].query.get('id')).toBe('d2');
  await page.locator('#viewKeyClose').click();
  await expect(page.locator('#viewKey')).toBeHidden();
  expect(problems).toEqual([]);
});

test('the review window draws the proposals, moves through them by key and asks before deciding',
  async ({ page }) => {
    const w = new World();
    withProposals(w);
    const problems = await open(page, w);
    await page.keyboard.press('r');
    await expect(page.locator('#reviewWin')).toBeVisible();
    await expect(page.locator('#ovProposals')).toBeChecked();
    await expect(page.locator('#proposalList li')).toHaveCount(2);

    await page.keyboard.press('j');
    await expect(page.locator('#proposalList li.current')).toHaveAttribute('data-proposal', 'dup-1');
    await page.keyboard.press('s');
    await expect(page.locator('#proposalList li.current')).toHaveAttribute('data-proposal', 'own-2');
    await expect(details(page).locator('.decide')).toHaveAttribute('data-proposal', 'own-2');
    await page.keyboard.press('k');
    await expect(page.locator('#proposalList li.current')).toHaveAttribute('data-proposal', 'dup-1');

    await page.keyboard.press('x');
    await expect(details(page).locator('h2')).toHaveText('Confirm the decision');
    await expect(details(page)).toContainText('Reject proposal dup-1?');
    await details(page).getByRole('button', { name: 'Cancel' }).click();
    expect(w.called('decide')).toEqual([]);

    // the window is dragged by its bar, and stays where it was dropped
    const bar = page.locator('#reviewWin .winbar strong');
    const at = await bar.boundingBox();
    await page.mouse.move(at.x + 5, at.y + 5);
    await page.mouse.down();
    await page.mouse.move(at.x + 125, at.y + 85, { steps: 5 });
    await page.mouse.up();
    const moved = await page.locator('#reviewWin').boundingBox();
    expect(Math.round(moved.x - at.x)).toBeGreaterThan(100);
    await expect.poll(() => page.evaluate(() => localStorage.getItem('amass-explorer-window-reviewWin')))
      .not.toBeNull();

    await page.locator('#reviewClose').click();
    await expect(page.locator('#reviewWin')).toBeHidden();
    // the keys of the review act only while it is open
    await page.keyboard.press('a');
    await page.waitForTimeout(300);
    await expect(details(page)).toContainText('Nothing was decided.');
    expect(problems).toEqual([]);
  });

test('the File menu exports what is shown', async ({ page }) => {
  const w = new World();
  w.answers.export = { status: 200, json: { ok: true } };
  const problems = await open(page, w);
  await menu(page, 'File');
  const download = page.waitForEvent('download');
  await page.locator('[data-export="dot"]').click();
  expect((await download).suggestedFilename()).toBe('amass-explorer.dot');
  await expect(drop(page, 'File')).toBeHidden();
  expect(w.called('export')[0].body.format).toBe('dot');
  expect(problems).toEqual([]);
});

test('the review window is resized by its corner, keeps its size, and a double click restores it', async ({ page }) => {
  const w = new World();
  withProposals(w);
  const problems = await open(page, w);
  await page.keyboard.press('r');
  const win = page.locator('#reviewWin');
  await expect(win).toBeVisible();
  const before = await win.boundingBox();

  // the grip in the lower right corner resizes it, in every browser; hover
  // fails, naming it, if anything covers the grip
  const grip = page.locator('#reviewWin .wingrip');
  await grip.hover();
  const g = await grip.boundingBox();
  await page.mouse.down();
  await page.mouse.move(g.x + g.width / 2 + 160, g.y + g.height / 2 + 100, { steps: 6 });
  await page.mouse.up();
  const after = await win.boundingBox();
  expect(after.width).toBeGreaterThan(before.width + 100);
  expect(after.height).toBeGreaterThan(before.height + 50);
  // the list grows with it
  const body = await page.locator('#reviewWin .winbody').boundingBox();
  expect(body.height).toBeGreaterThan(after.height - 60);

  await expect.poll(() => page.evaluate(() =>
    JSON.parse(localStorage.getItem('amass-explorer-window-reviewWin') || '{}').width)).toBeGreaterThan(before.width + 100);

  // it opens again at that size, on the next visit too (the proposals are
  // still drawn, so it is open)
  await page.reload();
  await expect(win).toBeVisible();
  const again = await win.boundingBox();
  expect(Math.abs(again.width - after.width)).toBeLessThan(3);
  expect(Math.abs(again.height - after.height)).toBeLessThan(3);

  // never smaller than it can be used at
  await page.evaluate(() => { document.getElementById('reviewWin').style.width = '50px'; });
  expect((await win.boundingBox()).width).toBeGreaterThanOrEqual(279);

  await page.locator('#reviewWin .winbar strong').dblclick();
  await expect.poll(async () => Math.round((await win.boundingBox()).width)).toBe(Math.round(before.width));
  expect(await page.evaluate(() =>
    JSON.parse(localStorage.getItem('amass-explorer-window-reviewWin') || '{}').width)).toBeUndefined();
  expect(problems).toEqual([]);
});
