// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

const { test, expect } = require('@playwright/test');
const { World, open, menu } = require('./harness');

const details = (page) => page.locator('#details');

// withProposals gives the world two pending proposals, and answers the
// questions and the decisions as the server does.
function withProposals(w) {
  w.proposals = [
    { id: 'dup-1', kind: 'merge', heading: 'Acme Example and Example Vendor are one organization',
      reason: 'settles which organization is which, so the proposals about either are decided once; score 0.60',
      assets: [w.nodes.get('org1'), w.nodes.get('org2')] },
    { id: 'own-2', kind: 'ownership', heading: 'Acme Example owns 198.51.100.0/24', reason: 'score 0.90',
      assets: [w.nodes.get('org1'), w.nodes.get('nb1')] },
  ];
  w.answers.confirm = (call) => ({ writes: true, message: (call.query.get('decision') === 'approve' ? 'Approve' :
    'Reject') + ' proposal ' + call.query.get('id') + '? This changes the Asset Database.' });
  w.answers.decide = (call, world) => {
    const ids = call.body.decisions.map((d) => d.id);
    world.proposals = world.proposals.filter((p) => !ids.includes(p.id));
    return { results: call.body.decisions.map((d) => ({ id: d.id, decision: d.decision, ok: true, text: 'done' })),
      decided: ids, changed: [], gone: [] };
  };
}

async function showProposals(page) {
  await menu(page, 'Window');
  await page.locator('#winReview').click();
  await page.locator('#ovProposals').check();
  await expect(page.locator('#proposalList li')).toHaveCount(2);
}

test('the pending proposals are counted by kind, and one kind can be listed alone', async ({ page }) => {
  const w = new World();
  withProposals(w);
  const problems = await open(page, w);
  await showProposals(page);

  await expect(page.locator('#proposalNote')).toContainText('2 awaiting a decision');
  await expect(page.locator('#proposalList')).toContainText('Acme Example owns 198.51.100.0/24');
  await page.locator('#proposalKind').selectOption('merge');
  await expect(page.locator('#proposalList li')).toHaveCount(1);
  expect(problems).toEqual([]);
});

test('the proposals keep the server\'s order, numbered, each with why it is placed there', async ({ page }) => {
  const w = new World();
  withProposals(w);
  const problems = await open(page, w);
  await showProposals(page);

  const items = page.locator('#proposalList li');
  await expect(items.nth(0).locator('.rank')).toHaveText('1.');
  await expect(items.nth(0)).toContainText('one organization');
  await expect(items.nth(0).locator('.why')).toContainText('settles which organization is which');
  await expect(items.nth(1).locator('.rank')).toHaveText('2.');
  await expect(items.nth(1).locator('.why')).toHaveText('score 0.90');

  // a kind shown alone keeps each proposal's place among them all
  await page.locator('#proposalKind').selectOption('ownership');
  await expect(items).toHaveCount(1);
  await expect(items.first().locator('.rank')).toHaveText('2.');
  expect(problems).toEqual([]);
});

test('nothing is decided before Confirm, and Confirm posts exactly what was ticked', async ({ page }) => {
  const w = new World();
  withProposals(w);
  const problems = await open(page, w);
  await showProposals(page);

  await expect(page.locator('#batchApprove')).toBeDisabled();
  await page.locator('#proposalList li', { hasText: 'owns 198.51.100.0/24' }).getByRole('checkbox').check();
  await expect(page.locator('#batchApprove')).toHaveText('Approve 1 ticked…');
  await page.locator('#batchApprove').click();

  await expect(details(page).locator('h2')).toHaveText('Confirm the decision');
  await expect(details(page)).toContainText('Nothing is decided until you press Confirm.');
  await expect(details(page).locator('.confirm')).toContainText(
    'Approve proposal own-2? This changes the Asset Database.');
  expect(w.called('decide')).toEqual([]);

  await details(page).getByRole('button', { name: 'Confirm', exact: true }).click();
  await expect(details(page).locator('h2')).toHaveText('Decided');
  await expect(details(page)).toContainText('Approved own-2');
  const posts = w.called('decide');
  expect(posts).toHaveLength(1);
  expect(posts[0].method).toBe('POST');
  expect(posts[0].contentType).toContain('application/json');
  expect(posts[0].body).toEqual({ decisions: [{ id: 'own-2', decision: 'approve' }] });
  await expect(page.locator('#proposalList li')).toHaveCount(1);
  expect(problems).toEqual([]);
});

test('Cancel decides nothing', async ({ page }) => {
  const w = new World();
  withProposals(w);
  await open(page, w);
  await showProposals(page);

  await page.locator('#tickAll').click();
  await expect(page.locator('#batchReject')).toHaveText('Reject 2 ticked…');
  await page.locator('#batchReject').click();
  await expect(details(page).locator('h2')).toHaveText('Confirm 2 decisions');
  await details(page).getByRole('button', { name: 'Cancel' }).click();
  await expect(details(page)).toContainText('Nothing was decided.');
  expect(w.called('decide')).toEqual([]);
});

test('a question the server refuses is left out of what Confirm decides', async ({ page }) => {
  const w = new World();
  withProposals(w);
  w.answers.confirm = (call) => (call.query.get('id') === 'dup-1' ?
    { status: 400, json: { error: 'this merge was superseded' } } :
    { writes: true, message: 'Reject proposal own-2?' });
  await open(page, w);
  await showProposals(page);

  await page.locator('#tickAll').click();
  await page.locator('#batchReject').click();
  await expect(details(page)).toContainText('this merge was superseded This one will not be decided.');
  await details(page).getByRole('button', { name: /^Confirm/ }).click();
  await expect.poll(() => w.called('decide').length).toBe(1);
  expect(w.called('decide')[0].body).toEqual({ decisions: [{ id: 'own-2', decision: 'reject' }] });
});

test('a read-only link lists proposals and offers no way to decide', async ({ page }) => {
  const w = new World();
  withProposals(w);
  w.review = { can_decide: false, reason: 'This explorer was opened through a read-only connection.' };
  const problems = await open(page, w);
  await showProposals(page);

  await expect(page.locator('#proposalList').getByRole('checkbox')).toHaveCount(0);
  await expect(page.locator('#reviewActions')).toBeHidden();
  await expect(page.locator('#reviewReason')).toHaveText('This explorer was opened through a read-only connection.');
  await page.locator('#proposalList').getByRole('button').first().click();
  await expect(details(page)).toContainText('Evidence: made up.');
  await expect(details(page)).toContainText('Decide through your assistant');
  await expect(details(page).getByRole('button', { name: 'Approve…' })).toHaveCount(0);
  expect(w.called('decide')).toEqual([]);
  expect(problems).toEqual([]);
});

test('one proposal read in full is approved from its own details', async ({ page }) => {
  const w = new World();
  withProposals(w);
  const problems = await open(page, w);
  await showProposals(page);

  await page.locator('#proposalList').getByRole('button', { name: /owns 198\.51\.100\.0\/24/ }).click();
  await expect(details(page).locator('h2')).toHaveText('Acme Example owns 198.51.100.0/24');
  await expect(details(page)).toContainText('The database is changed as the proposal says.');
  await details(page).getByRole('button', { name: 'Approve…' }).click();
  await expect(details(page).locator('.confirm')).toContainText('Approve proposal own-2?');
  await details(page).getByRole('button', { name: 'Confirm', exact: true }).click();
  await expect(details(page)).toContainText('Approved own-2');
  expect(w.called('decide')[0].body).toEqual({ decisions: [{ id: 'own-2', decision: 'approve' }] });
  expect(problems).toEqual([]);
});
