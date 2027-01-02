import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, field, openAs, skipUsedUp } from './browser';
import {
  APPROVER, COPY, CO_APPROVER, DENIER, DENY_REASON, HELD, HELD_REQUESTER, POLL_WAIT_MS, REVIEW_BOT,
} from './journey';

// Held calls of the seeded story: the requester sees their own requests, one call is denied, and a high-consequence
// call is co-approved by one person before another approves it.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const heldRow = (page: Page, capability: string) => page.getByRole('table', { name: COPY.heldCaption.text, exact: true })
  .getByRole('row').filter({ has: page.getByRole('link', { name: capability, exact: true }) });

/** The path of the held call the row links to. */
async function hrefOf(page: Page, capability: string): Promise<string> {
  const href = (await heldRow(page, capability).getByRole('link', { name: capability, exact: true }).getAttribute('href')) ?? '';
  expect(href, capability).toMatch(/^\/operate\/approvals\/[0-9a-f-]{36}$/);
  return href;
}

test('held calls are denied, co-approved and approved by different people', async ({ browser }) => {
  test.setTimeout(300_000);
  const T = await openAs(browser, HELD_REQUESTER, '/operate/approvals');
  await expect(T.page.getByRole('heading', { level: 1, name: COPY.approvalsHeading.text })).toBeVisible();
  for (const capability of [HELD.refund, HELD.comment]) skipUsedUp('held', await heldRow(T.page, capability).count() === 0);
  for (const capability of [HELD.refund, HELD.wire, HELD.comment]) {
    await expect(heldRow(T.page, capability)).toContainText(COPY.yourRequest.text);
    await expect(heldRow(T.page, capability)).toContainText(COPY.waiting.text);
  }
  await capture(T.page, 'approvals-requester', { refused: T.refused });
  const refundHref = await hrefOf(T.page, HELD.refund);
  const wireHref = await hrefOf(T.page, HELD.wire);
  const commentHref = await hrefOf(T.page, HELD.comment);

  await T.page.goto(commentHref);
  await expect(field(T.page, HELD.comment, 'Requester')).toHaveText(COPY.you.text);
  await expect(T.page.getByText(COPY.ownHeld.text)).toBeVisible();
  for (const name of [COPY.approve.text, COPY.coApprove.text, COPY.deny.text]) await expect(button(T.page, name)).toHaveCount(0);
  await expect(field(T.page, COPY.decisionPanel.text, 'High consequence')).toHaveText('Yes');
  await capture(T.page, 'approval-own-request', { refused: T.refused });

  const O = await openAs(browser, DENIER, refundHref);
  await button(O.page, COPY.deny.text).click();
  const denying = dialog(O.page, COPY.denyTitle.text);
  await expect(denying).toContainText(`${HELD.refund} by ${REVIEW_BOT.name}`);
  await denying.getByRole('textbox', { name: COPY.reasonOptional.text, exact: true }).fill(DENY_REASON);
  await capture(O.page, 'approval-deny-dialog', { refused: O.refused });
  await button(denying, COPY.deny.text).click();
  await expect(O.page.getByRole('status').filter({ hasText: COPY.deniedToast.text })).toBeVisible();
  await expect(field(O.page, COPY.decisionPanel.text, 'Decided by')).toHaveText(COPY.you.text);
  await expect(field(O.page, COPY.decisionPanel.text, 'Run state')).toHaveText(COPY.willNotRun.text);
  await expect(field(O.page, HELD.refund, 'State')).toHaveText(COPY.deniedBadge.text);
  await capture(O.page, 'approval-denied', { refused: O.refused });

  const A = await openAs(browser, APPROVER, commentHref);
  await expect(field(A.page, COPY.decisionPanel.text, 'High consequence')).toHaveText('Yes');
  await expect(field(A.page, COPY.decisionPanel.text, 'Co-approvals still needed')).toHaveText('1');
  await expect(button(A.page, COPY.coApprove.text)).toBeVisible();
  await expect(button(A.page, COPY.approve.text)).toHaveCount(0);
  await expect(A.page.getByText(COPY.needsCoApproval.text)).toBeVisible();
  await capture(A.page, 'approval-needs-co-approval', { refused: A.refused });

  // The co-approver is the person who denied the refund: another approver than the one who approves below.
  expect(CO_APPROVER).toBe(DENIER);
  await O.page.goto(commentHref);
  await button(O.page, COPY.coApprove.text).click();
  const coApproving = dialog(O.page, COPY.coApproveTitle.text);
  await expect(coApproving.getByRole('textbox')).toHaveCount(0);
  await button(coApproving, COPY.coApprove.text).click();
  await expect(O.page.getByRole('status').filter({ hasText: COPY.coApprovedToast.text })).toBeVisible();
  await expect(O.page.getByText(COPY.coApprovedNote.text)).toBeVisible();
  await expect(button(O.page, COPY.approve.text)).toHaveCount(0);
  await expect(field(O.page, COPY.decisionPanel.text, 'Co-approvers')).toContainText(COPY.you.text);
  await capture(O.page, 'approval-co-approved', { refused: O.refused });

  // The second person's page is not reloaded: the change arrives with its next poll.
  await expect(field(A.page, COPY.decisionPanel.text, 'Co-approvals still needed')).toHaveText('0', { timeout: POLL_WAIT_MS });
  await expect(button(A.page, COPY.approve.text)).toBeVisible({ timeout: POLL_WAIT_MS });

  await button(A.page, COPY.approve.text).click();
  const approving = dialog(A.page, COPY.approveHeldTitle.text);
  await expect(approving).toBeVisible();
  await capture(A.page, 'approval-approve-dialog', { refused: A.refused });
  await button(approving, COPY.approve.text).click();
  await expect(A.page.getByRole('status').filter({ hasText: COPY.approvedToast.text })).toBeVisible();
  await expect(field(A.page, HELD.comment, 'State')).toHaveText(COPY.approvedBadge.text);
  await expect(field(A.page, COPY.decisionPanel.text, 'Decided by')).toHaveText(COPY.you.text);

  // The detail keeps polling while the approved call waits to run, so its run state moves without a reload.
  await expect(field(A.page, COPY.decisionPanel.text, 'Run state')).not.toHaveText(COPY.waiting.text, { timeout: 90_000 });
  await A.page.reload();
  await expect(A.page.getByRole('region', { name: COPY.resultPanel.text, exact: true })).toBeVisible();
  await capture(A.page, 'approval-result', { refused: A.refused });

  await T.page.goto('/operate/approvals');
  await expect(heldRow(T.page, HELD.wire)).toBeVisible();
  await expect(T.page.locator(`a[href="${wireHref}"]`)).toHaveCount(1);
  await expect(heldRow(T.page, HELD.refund)).toHaveCount(0);
  await expect(heldRow(T.page, HELD.comment)).toHaveCount(0);

  await A.context.close();
  await O.context.close();
  await T.context.close();
});
