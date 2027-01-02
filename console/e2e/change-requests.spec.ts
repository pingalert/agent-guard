import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, field, openAs, watchRefused } from './browser';
import {
  COPILOT_NAME, COPY, CR_CHECKER, GLASS_LASTS, KILL_EXPIRY_LABEL, LEAD, POLICY_MAKER, POLL_WAIT_MS, RECOVERY_KILL_REASON,
  RECOVERY_MAKER, RECOVERY_PURPOSE, RECOVERY_WAIT_MS, countIn, homeCardText, killPanel, runRecords,
} from './journey';

// Change requests decided by two people: an operator proposes re-enabling her own kill and a change approver, whose
// Home is opened first and never reloaded, approves it; a break-glass grant shows who may approve it.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const pathOf = (page: Page) => new URL(page.url()).pathname;
const homeCard = (page: Page, title: string) => page.locator('section.ag-home-card')
  .filter({ has: page.getByRole('heading', { level: 2, name: title, exact: true }) });

/** The change requests card's count: zero when it says nothing is waiting, else the number its link shows. */
async function cardCount(page: Page): Promise<number> {
  const card = homeCard(page, COPY.changeRequestsCard.text);
  await expect(card).toBeVisible();
  if (await card.getByText(COPY.nothingWaiting.text, { exact: true }).count() > 0) return 0;
  const shown = countIn((await card.getByRole('link', { name: /^View all/ }).textContent()) ?? '');
  expect(shown, 'the change requests card shows a count').not.toBeNull();
  return shown ?? 0;
}

test('a kill is re-enabled by two people', async ({ browser }) => {
  test.setTimeout(300_000);
  const M = await openAs(browser, CR_CHECKER, '/');
  await expect(M.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  const m0 = await cardCount(M.page);
  // The seeded billing recovery is already waiting.
  expect(m0).toBeGreaterThanOrEqual(1);

  const O = await openAs(browser, RECOVERY_MAKER, `/operate/kills/new?scope=purpose&scope_id=${RECOVERY_PURPOSE}`);
  const { page, refused } = O;
  const engage = region(page, COPY.engageHeading.text);
  await expect(field(page, COPY.engageHeading.text, 'Scope')).toHaveText(COPY.purposeScope.text);
  await expect(field(page, COPY.engageHeading.text, 'Target')).toHaveText(RECOVERY_PURPOSE);
  await engage.getByRole('combobox', { name: 'Expires', exact: true }).selectOption({ label: KILL_EXPIRY_LABEL });
  await button(engage, COPY.engageKill.text).click();
  const engaging = dialog(page, COPY.engageTitle.text);
  await engaging.getByRole('textbox', { name: 'Reason', exact: true }).fill(RECOVERY_KILL_REASON);
  await button(engaging, COPY.engageKill.text).click();
  await expect.poll(() => pathOf(page)).toMatch(/^\/operate\/kills\/[0-9a-f-]{36}$/);

  const panel = killPanel(COPY.purposeScope.text);
  await button(page, COPY.acknowledge.text).click();
  await button(dialog(page, COPY.ackTitle.text), COPY.acknowledge.text).click();
  await expect(field(page, panel, 'Status')).toHaveText(COPY.acknowledged.text);
  await expect(button(page, COPY.proposeRecovery.text)).toBeVisible();
  await capture(page, 'kill-propose-recovery', { refused });
  await button(page, COPY.proposeRecovery.text).click();
  const proposing = dialog(page, COPY.proposeRecoveryTitle.text);
  await expect(proposing).toBeVisible();
  await capture(page, 'kill-propose-dialog', { refused });
  await button(proposing, COPY.propose.text).click();
  await expect(page.getByRole('status').filter({ hasText: COPY.recoveryProposed.text })).toBeVisible();
  const viewChange = page.getByRole('link', { name: COPY.viewChange.text, exact: true });
  await expect(viewChange).toBeVisible();
  const crPath = (await viewChange.getAttribute('href')) ?? '';
  expect(crPath).toMatch(/^\/govern\/change-requests\/[0-9a-f-]{36}$/);
  await capture(page, 'kill-recovery-proposed', { refused });

  // Another tab on the same kill reads the waiting proposal: it links to the request and does not offer a second one.
  const again = await O.context.newPage();
  const againRefused = watchRefused(again);
  await again.goto(pathOf(page));
  await expect(again.getByText(COPY.recoveryWaiting.text)).toBeVisible();
  await expect(again.getByRole('link', { name: COPY.viewChange.text, exact: true })).toHaveAttribute('href', crPath);
  await expect(button(again, COPY.proposeRecovery.text)).toHaveCount(0);
  await capture(again, 'kill-recovery-waiting', { refused: againRefused });
  await again.close();

  // The first tab is never reloaded, so its own notice stays.
  const own = await O.context.newPage();
  const ownRefused = watchRefused(own);
  await own.goto(crPath);
  await expect(region(own, COPY.killRecoveryKind.text)).toBeVisible();
  await expect(field(own, COPY.killRecoveryKind.text, 'Requested by')).toHaveText(COPY.you.text);
  await expect(field(own, COPY.killRecoveryKind.text, 'State')).toHaveText(COPY.waitingState.text);
  await expect(own.getByText(COPY.ownRequest.text)).toBeVisible();
  await expect(button(own, COPY.approve.text)).toHaveCount(0);
  await expect(field(own, COPY.whatChanges.text, 'Target')).toContainText(RECOVERY_PURPOSE);
  await capture(own, 'change-request-own-recovery', { refused: ownRefused });

  // The second person's page is not reloaded: the change arrives with its next poll.
  await expect(homeCard(M.page, COPY.changeRequestsCard.text)).toContainText(homeCardText(m0 + 1), { timeout: POLL_WAIT_MS });
  await capture(M.page, 'home-change-requests', { refused: M.refused });

  await M.page.goto(crPath);
  await expect(field(M.page, COPY.killRecoveryKind.text, 'Approvals')).toHaveText(/^0 of \d+ approvals?$/);
  await button(M.page, COPY.approve.text).click();
  await button(dialog(M.page, COPY.approveTitle.text), COPY.approve.text).click();
  await expect(M.page.getByText(COPY.crApproved.text)).toBeVisible();
  await expect(field(M.page, COPY.killRecoveryKind.text, 'State')).toHaveText(COPY.approvedState.text);
  await capture(M.page, 'change-request-recovery-approved', { refused: M.refused });

  // Still never reloaded: the kill page polls while the kill is acknowledged.
  await expect(field(page, panel, 'Status')).toHaveText(COPY.reenabledBadge.text, { timeout: RECOVERY_WAIT_MS });
  await capture(page, 'kill-recovered', { refused });

  await M.context.close();
  await O.context.close();
});

test('a break-glass grant needs a change approver', async ({ browser }) => {
  test.setTimeout(300_000);
  const { glassReason } = runRecords(Date.now());
  const O = await openAs(browser, RECOVERY_MAKER, '/govern/delegations');
  const { page, refused } = O;
  await page.getByRole('link', { name: COPY.breakGlassTab.text, exact: true }).click();
  await page.getByRole('link', { name: COPY.requestGlass.text, exact: true }).click();
  await expect.poll(() => pathOf(page)).toBe('/govern/delegations/break-glass/new');
  await expect(page.getByRole('heading', { level: 1, name: COPY.requestGlassHeading.text })).toBeVisible();
  const form = region(page, COPY.requestGlassHeading.text);
  await form.getByRole('combobox', { name: 'Grant for', exact: true }).selectOption({ label: 'Agent' });
  await form.getByRole('combobox', { name: 'Agent', exact: true }).selectOption({ label: COPILOT_NAME });
  await form.getByRole('textbox', { name: 'Reason', exact: true }).fill(glassReason);
  await form.getByRole('combobox', { name: 'Lasts', exact: true }).selectOption({ label: GLASS_LASTS });
  await capture(page, 'break-glass-request', { refused });
  await button(form, COPY.request.text).click();
  const requesting = dialog(page, COPY.requestGlassTitle.text);
  await expect(requesting).toBeVisible();
  await capture(page, 'break-glass-request-dialog', { refused });
  await button(requesting, COPY.request.text).click();
  await expect.poll(() => pathOf(page)).toMatch(/^\/govern\/change-requests\/[0-9a-f-]{36}$/);
  const glassPath = pathOf(page);
  await expect(field(page, COPY.breakGlassKind.text, 'State')).toHaveText(COPY.waitingState.text);
  await expect(page.getByText(COPY.ownRequest.text)).toBeVisible();

  const S = await openAs(browser, LEAD, glassPath);
  await expect(button(S.page, COPY.approve.text)).toBeVisible();
  await expect(S.page.getByText(COPY.leadNote.text)).toBeVisible();
  await capture(S.page, 'change-request-lead', { refused: S.refused });
  await S.page.goto('/govern/change-requests?state=pending');
  // The seeded billing recovery: a kill recovery still waiting. A security lead cannot approve it.
  const recovery = S.page.getByRole('table', { name: COPY.changesHeading.text, exact: true }).getByRole('row')
    .filter({ has: S.page.getByRole('link', { name: COPY.killRecoveryKind.text, exact: true }) })
    .filter({ has: S.page.getByRole('cell', { name: COPY.waitingState.text, exact: true }) });
  await recovery.getByRole('link', { name: COPY.killRecoveryKind.text, exact: true }).first().click();
  await expect(region(S.page, COPY.killRecoveryKind.text)).toBeVisible();
  await expect(button(S.page, COPY.approve.text)).toHaveCount(0);

  const A = await openAs(browser, POLICY_MAKER, glassPath);
  await expect(region(A.page, COPY.breakGlassKind.text)).toBeVisible();
  await expect(button(A.page, COPY.approve.text)).toHaveCount(0);
  await expect(A.page.getByText(COPY.leadNote.text)).toHaveCount(0);
  await capture(A.page, 'change-request-admin', { refused: A.refused });

  const M = await openAs(browser, CR_CHECKER, glassPath);
  await button(M.page, COPY.approve.text).click();
  await button(dialog(M.page, COPY.approveTitle.text), COPY.approve.text).click();
  await expect(M.page.getByText(COPY.crApproved.text)).toBeVisible();
  await expect(field(M.page, COPY.breakGlassKind.text, 'Grant ends')).toBeVisible();
  await capture(M.page, 'change-request-glass-approved', { refused: M.refused });

  await page.goto('/govern/delegations');
  await page.getByRole('link', { name: COPY.breakGlassTab.text, exact: true }).click();
  const active = page.getByRole('table', { name: COPY.activeGrants.text, exact: true }).getByRole('row').filter({ hasText: glassReason });
  await expect(async () => {
    await page.reload();
    await expect(active).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: RECOVERY_WAIT_MS });
  await capture(page, 'break-glass-active', { refused });

  await M.context.close();
  await A.context.close();
  await S.context.close();
  await O.context.close();
});
