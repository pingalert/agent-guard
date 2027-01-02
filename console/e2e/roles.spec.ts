import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, field, openAs, railChildren } from './browser';
import { APPROVED_GROUP, COPY, GOVERN_RAIL, REJECTED_GROUP, SETUP_RAIL } from './journey';

// Role changes after setup is finished: proposed by one person, decided by another.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const current = (page: Page) => region(page, 'Current mapping');
// The seeded stack holds other pending change requests, so the row is the one that links to this journey's request.
const createdRow = (page: Page, href: string) => page.getByRole('table', { name: 'Change requests' }).getByRole('row').filter({ has: page.locator(`a[href="${href}"]`) });

/** Adds one row to the mapping, proposes it and returns the path of the change request. */
async function propose(page: Page, row: { group: string; role: string }): Promise<string> {
  const editor = region(page, COPY.editor.text);
  await button(editor, COPY.addGroup.text).click();
  await editor.getByLabel(/^Group \d+$/).last().fill(row.group);
  await editor.getByLabel(/^Role for group \d+$/).last().selectOption(row.role);
  await button(editor, COPY.proposeChange.text).click();
  await button(dialog(page, COPY.proposeTitle.text), COPY.proposeChange.text).click();
  await expect(page.getByRole('status').filter({ hasText: COPY.proposedText.text })).toBeVisible();
  const href = (await page.getByRole('link', { name: COPY.viewChange.text }).getAttribute('href')) ?? '';
  expect(href).toMatch(/^\/govern\/change-requests\/[0-9a-f-]{36}$/);
  return href;
}

test('a mapping change needs a second person', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/setup/roles');
  const { page, refused } = A;
  await expect(current(page)).toContainText(`Revision 2: ${COPY.setupSource.text}`);
  const href1 = await propose(page, REJECTED_GROUP);
  await capture(page, 'roles-proposed', { refused });

  await page.goto(href1);
  await expect(field(page, COPY.changeHeading.text, 'State')).toHaveText('Waiting');
  await expect(field(page, COPY.changeHeading.text, 'Requested by')).toHaveText('You');
  await expect(page.getByText(COPY.ownRequest.text)).toBeVisible();
  await expect(button(page, 'Approve')).toHaveCount(0);
  await expect(button(page, 'Reject')).toHaveCount(0);
  await capture(page, 'change-request-maker', { refused });

  const M = await openAs(browser, 'Morgan Ellis', '/govern/change-requests');
  await expect(M.page.getByRole('heading', { level: 1, name: COPY.changesHeading.text })).toBeVisible();
  const pendingRow = createdRow(M.page, href1).filter({ hasText: 'Waiting' });
  await expect(pendingRow).toBeVisible();
  await capture(M.page, 'change-requests-list', { refused: M.refused });
  await M.page.goto('/govern/change-requests?state=pending');
  await expect(pendingRow).toBeVisible();
  await capture(M.page, 'change-requests-filtered', { refused: M.refused });
  await M.page.goto('/govern/change-requests?state=bogus');
  await expect(M.page.getByText(COPY.badAddress.text)).toBeVisible();
  await expect(M.page.getByRole('link', { name: 'Show the first page' })).toBeVisible();
  await capture(M.page, 'change-requests-bad-address', { refused: M.refused });

  await M.page.goto(href1);
  await expect(button(M.page, 'Approve')).toBeVisible();
  await button(M.page, 'Reject').click();
  const reject = dialog(M.page, COPY.rejectTitle.text);
  await expect(reject).toBeVisible();
  await capture(M.page, 'change-request-reject-dialog', { refused: M.refused });
  await button(reject, 'Reject').click();
  await expect(field(M.page, COPY.changeHeading.text, 'State')).toHaveText('Rejected');

  await page.goto('/setup/roles');
  await expect(current(page)).toContainText(`Revision 2: ${COPY.setupSource.text}`);
  await expect(page.getByText(COPY.noPending.text)).toBeVisible();
  const href2 = await propose(page, APPROVED_GROUP);
  await page.reload();
  const waiting = region(page, 'Pending changes').getByRole('listitem');
  await expect(waiting).toContainText('by you');
  await expect(waiting).toContainText('1 added, 0 removed, 0 changed, based on revision 2');
  await capture(page, 'roles-pending', { refused });

  await M.page.goto(href2);
  await button(M.page, 'Approve').click();
  const approve = dialog(M.page, COPY.approveTitle.text);
  await expect(approve).toBeVisible();
  await capture(M.page, 'change-request-approve-dialog', { refused: M.refused });
  await button(approve, 'Approve').click();
  await expect(field(M.page, COPY.changeHeading.text, 'State')).toHaveText('Approved');
  await capture(M.page, 'change-request-approved', { refused: M.refused });

  // The approved mapping may take a moment to apply.
  await expect(async () => {
    await page.goto('/setup/roles');
    await expect(current(page)).toContainText(`Revision 3: ${COPY.approvedSource.text}`, { timeout: 2_000 });
  }).toPass({ timeout: 30_000 });
  await expect(current(page).getByRole('link', { name: 'change request', exact: true })).toHaveAttribute('href', href2);
  const history = page.getByRole('table', { name: COPY.historyCaption.text });
  for (const [revision, source] of [['3', COPY.approvedSource.text], ['2', COPY.setupSource.text], ['1', COPY.seededSource.text]]) {
    await expect(history.getByRole('row').filter({ has: page.locator('td:first-child', { hasText: new RegExp(`^${revision}$`) }) }))
      .toContainText(source);
  }
  await capture(page, 'roles-history', { refused });

  await M.context.close();
  await A.context.close();
});

test('an auditor sees People, Agent-owner bindings and Event subscriptions under Set up', async ({ browser }) => {
  test.setTimeout(300_000);
  const J = await openAs(browser, 'Jordan Vale', '/');
  await expect(J.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(J.page, COPY.setUp.text)).toEqual([...SETUP_RAIL['Jordan Vale']]);
  await capture(J.page, 'rail-auditor', { refused: J.refused });
  await J.context.close();
});

test('a change approver gets no Set up area', async ({ browser }) => {
  test.setTimeout(300_000);
  const M = await openAs(browser, 'Morgan Ellis', '/');
  await expect(M.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  const rail = M.page.getByRole('navigation', { name: 'Main' });
  await expect(rail.getByRole('link', { name: COPY.changeRequestsNav.text, exact: true })).toBeVisible();
  await expect(rail.getByRole('link', { name: COPY.setUp.text, exact: true })).toHaveCount(0);
  await capture(M.page, 'rail-change-approver', { refused: M.refused });
  await M.context.close();
});

test('an auditor sees Policies and Change requests under Govern', async ({ browser }) => {
  test.setTimeout(300_000);
  const J = await openAs(browser, 'Jordan Vale', '/');
  await expect(J.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(J.page, COPY.governNav.text)).toEqual([...GOVERN_RAIL['Jordan Vale']]);
  await capture(J.page, 'rail-govern-auditor', { refused: J.refused });
  await J.context.close();
});

test('a change approver sees Policies without the advisor under Govern', async ({ browser }) => {
  test.setTimeout(300_000);
  const M = await openAs(browser, 'Morgan Ellis', '/');
  await expect(M.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(M.page, COPY.governNav.text)).toEqual([...GOVERN_RAIL['Morgan Ellis']]);
  await capture(M.page, 'rail-govern-change-approver', { refused: M.refused });
  await M.page.goto('/govern/policies');
  await expect(M.page.getByRole('heading', { level: 1, name: COPY.policiesHeading.text })).toBeVisible();
  await expect(M.page.getByRole('link', { name: COPY.advisorTab.text, exact: true })).toHaveCount(0);
  await capture(M.page, 'policies-change-approver', { refused: M.refused });
  await M.context.close();
});

test('a security lead sees only Change requests under Govern', async ({ browser }) => {
  test.setTimeout(300_000);
  const S = await openAs(browser, 'Sam Okafor', '/');
  await expect(S.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(S.page, COPY.governNav.text)).toEqual([...GOVERN_RAIL['Sam Okafor']]);
  await capture(S.page, 'rail-govern-security-lead', { refused: S.refused });
  await S.page.goto('/govern/policies');
  await expect(S.page.getByText(COPY.denied.text)).toBeVisible();
  await expect(S.page.locator('code').getByText('agent.manage', { exact: true })).toBeVisible();
  await S.context.close();
});

test('an agent owner sees all seven pages under Govern', async ({ browser }) => {
  test.setTimeout(300_000);
  const T = await openAs(browser, 'Taylor Reed', '/');
  await expect(T.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(T.page, COPY.governNav.text)).toEqual([...GOVERN_RAIL['Taylor Reed']]);
  await capture(T.page, 'rail-govern-agent-owner', { refused: T.refused });
  await T.context.close();
});
