import { type Locator, type Page, expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { capture, field, openAs, railChildren } from './browser';
import {
  AUDITOR, AUDIT_RAIL, COPILOT_NAME, COPY, DECISION_STAGE, DENIED_CAPABILITY, RECOVERY_MAKER, SPONSOR, TOOL_ACTION, TRAIL_DENIED,
  denialCount, tamperedReport,
} from './journey';

// Audit: an auditor searches the trail, explains, verifies and replays the denied decision, and checks an exported
// compliance report, then one changed after export; an operator sees part of Audit, a change approver none; a sponsor's
// Home counts the denial on their agent.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const link = (scope: Page | Locator, name: string) => scope.getByRole('link', { name, exact: true });
const table = (page: Page, caption: string) => page.getByRole('table', { name: caption, exact: true });
const heading = (page: Page, name: string) => page.getByRole('heading', { level: 1, name, exact: true });
const homeCard = (page: Page, title: string) => page.locator('section.ag-home-card')
  .filter({ has: page.getByRole('heading', { level: 2, name: title, exact: true }) });

/** The texts of one column of a table's body, found by its header. */
async function column(scope: Locator, header: string): Promise<string[]> {
  const headers = (await scope.locator('thead th').allTextContents()).map(text => text.trim());
  const index = headers.indexOf(header);
  expect(index, header).toBeGreaterThanOrEqual(0);
  return (await scope.locator(`tbody tr > td:nth-child(${index + 1})`).allTextContents()).map(text => text.trim());
}

async function expectDenied(page: Page, capability: string) {
  await expect(page.getByText(COPY.denied.text)).toBeVisible();
  await expect(page.locator('code').getByText(capability, { exact: true })).toBeVisible();
}

test('an auditor searches the trail by action outcome and person', async ({ browser }) => {
  test.setTimeout(300_000);
  const J = await openAs(browser, AUDITOR, '/');
  const { page, refused } = J;
  await expect(page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(page, COPY.auditNav.text)).toEqual([...AUDIT_RAIL['Jordan Vale']]);

  await page.goto('/audit/trail');
  await expect(heading(page, COPY.trailHeading.text)).toBeVisible();
  const filters = page.getByRole('form', { name: COPY.filters.text });
  await link(filters, COPY.lastHour.text).click();
  await filters.getByRole('textbox', { name: 'Action', exact: true }).fill(TOOL_ACTION);
  await filters.getByRole('textbox', { name: 'Outcome', exact: true }).fill(TRAIL_DENIED);
  await button(filters, COPY.apply.text).click();
  const events = table(page, COPY.eventsCaption.text);
  await expect(events.locator('tbody tr').first()).toBeVisible();
  const actions = await column(events, 'Action');
  expect(actions.length).toBeGreaterThanOrEqual(1);
  for (const action of actions) expect(action).toBe(TOOL_ACTION);
  for (const outcome of await column(events, 'Outcome')) expect(outcome).toBe(TRAIL_DENIED);
  await capture(page, 'trail-filtered', { refused });

  await page.goto('/audit/trail');
  await filters.getByRole('combobox', { name: 'Person', exact: true }).selectOption({ label: RECOVERY_MAKER });
  await button(filters, COPY.apply.text).click();
  await expect.poll(() => new URL(page.url()).searchParams.get('actor_principal_id')).toBeTruthy();
  await link(filters, COPY.last24.text).click();
  await expect.poll(() => new URL(page.url()).searchParams.get('actor_principal_id')).toBeTruthy();
  await expect(events.locator('tbody tr').first()).toBeVisible();
  const actors = await column(events, 'Actor');
  expect(actors.length).toBeGreaterThanOrEqual(1);
  for (const actor of actors) expect(actor.startsWith('Person'), actor).toBe(true);
  await capture(page, 'trail-person', { refused });
  await J.context.close();
});

test('an auditor explains verifies and replays the denied decision', async ({ browser }) => {
  test.setTimeout(300_000);
  const J = await openAs(browser, AUDITOR, '/audit/decisions');
  const { page, refused } = J;
  await expect(heading(page, COPY.decisionsHeading.text)).toBeVisible();
  const filters = page.getByRole('form', { name: COPY.filters.text });
  await filters.getByRole('combobox', { name: 'Outcome', exact: true }).selectOption({ label: COPY.auditDenied.text });
  await filters.getByRole('textbox', { name: 'Capability', exact: true }).fill(DENIED_CAPABILITY);
  await button(filters, COPY.apply.text).click();
  const rows = table(page, COPY.decisionsHeading.text).locator('tbody tr');
  await expect(rows.first()).toBeVisible();
  for (const row of await rows.all()) await expect(row).toContainText(COPY.auditDenied.text);
  await expect(region(page, COPY.summaryPanel.text)).toBeVisible();

  await rows.first().getByRole('link').first().click();
  await expect(heading(page, COPY.decisionHeading.text)).toBeVisible();
  await expect(field(page, COPY.decisionRegion.text, 'Outcome')).toHaveText(COPY.auditDenied.text);
  await expect(field(page, COPY.decisionRegion.text, 'Stage')).toHaveText(DECISION_STAGE);
  await expect(field(page, COPY.decisionRegion.text, 'Capability')).toHaveText(DENIED_CAPABILITY);
  await expect(field(page, COPY.decisionRegion.text, 'Reason')).not.toBeEmpty();
  await capture(page, 'decision-detail', { refused });

  await button(page, COPY.verifySignature.text).click();
  await expect(field(page, COPY.signaturePanel.text, 'Result')).toHaveText(COPY.verified.text);
  await capture(page, 'decision-verified', { refused });

  await button(region(page, COPY.replay.text), COPY.replay.text).click();
  await expect(field(page, COPY.replayResult.text, 'Result')).toHaveText(COPY.same.text);
  await capture(page, 'decision-replayed', { refused });

  await link(page, COPY.agentTrailLink.text).click();
  await expect.poll(() => new URL(page.url()).pathname).toBe('/audit/trail');
  expect(new URL(page.url()).searchParams.get('view')).toBe('agent');
  await expect(field(page, COPY.agentTrailPanel.text, 'Events')).toHaveText(/^[1-9]\d*$/);
  const events = table(page, COPY.agentEventsCaption.text);
  await expect(events.locator('tbody tr').first()).toBeVisible();
  for (const check of await column(events, 'Hash check')) expect(check).toBe(COPY.verified.text);
  await capture(page, 'trail-agent', { refused });
  await J.context.close();
});

test('an auditor exports and verifies the compliance report', async ({ browser }) => {
  test.setTimeout(300_000);
  const J = await openAs(browser, AUDITOR, '/audit/compliance');
  const { page, refused } = J;
  await expect(heading(page, COPY.complianceHeading.text)).toBeVisible();
  await link(page, COPY.last30.text).click();
  await expect(field(page, COPY.reportPanel.text, 'Signature')).toHaveText(COPY.signed.text);
  await expect(region(page, COPY.auditChain.text)).toContainText(COPY.chainIntact.text);
  await capture(page, 'compliance-report', { refused });

  const [download] = await Promise.all([page.waitForEvent('download'), link(page, COPY.downloadJson.text).click()]);
  const text = await readFile(await download.path(), 'utf8');

  const verifying = region(page, COPY.verifyPanel.text);
  const file = verifying.getByLabel(COPY.reportFile.text, { exact: true });
  await file.setInputFiles({ name: 'report.json', mimeType: 'application/json', buffer: Buffer.from(text) });
  await button(verifying, COPY.verify.text).click();
  const result = verifying.getByRole('status');
  await expect(result).toContainText(COPY.verified.text);
  await expect(result).toContainText(COPY.reportVerified.text);
  await capture(page, 'compliance-verified', { refused });

  await file.setInputFiles({ name: 'report.json', mimeType: 'application/json', buffer: Buffer.from(tamperedReport(text)) });
  await button(verifying, COPY.verify.text).click();
  await expect(result).toContainText(COPY.notVerified.text);
  await expect(result).toContainText(COPY.reportMismatch.text);
  await capture(page, 'compliance-mismatch', { refused });
  await J.context.close();
});

test('an operator sees part of Audit and a change approver none', async ({ browser }) => {
  test.setTimeout(300_000);
  const O = await openAs(browser, 'Olivia Park', '/');
  await expect(O.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(O.page, COPY.auditNav.text)).toEqual([...AUDIT_RAIL['Olivia Park']]);
  await capture(O.page, 'rail-audit-operator', { refused: O.refused });
  await O.page.goto('/audit/trail');
  await expectDenied(O.page, 'audit.read');
  await capture(O.page, 'trail-operator-denied', { refused: O.refused });
  await O.page.goto('/audit/compliance');
  await expectDenied(O.page, 'audit.read');

  const M = await openAs(browser, 'Morgan Ellis', '/');
  await expect(M.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(AUDIT_RAIL['Morgan Ellis']).toHaveLength(0);
  await expect(link(M.page.getByRole('navigation', { name: 'Main' }), COPY.auditNav.text)).toHaveCount(0);
  await capture(M.page, 'rail-audit-change-approver', { refused: M.refused });

  await M.context.close();
  await O.context.close();
});

test('a sponsor Home counts the denial and lands on the filtered list', async ({ browser }) => {
  test.setTimeout(300_000);
  const T = await openAs(browser, SPONSOR, '/');
  const { page, refused } = T;
  const card = homeCard(page, COPY.denialsCard.text);
  const agent = link(card, COPILOT_NAME);
  await expect(agent).toBeVisible();
  // A filter's locator is matched inside each item, so it is built from the page, not from the card.
  const item = card.locator('li').filter({ has: page.getByRole('link', { name: COPILOT_NAME, exact: true }) });
  await expect(item).toContainText(/\d+ denials?/);
  const n = denialCount(/\d+ denials?/.exec((await item.textContent()) ?? '')?.[0] ?? '') ?? 0;
  expect(n).toBeGreaterThanOrEqual(1);
  await capture(page, 'home-denials', { refused });

  await agent.click();
  await expect.poll(() => new URL(page.url()).pathname).toBe('/audit/decisions');
  const params = new URL(page.url()).searchParams;
  expect(params.get('outcome')).toBe('denied');
  expect(params.get('agent_id')).toBeTruthy();
  await expect(field(page, COPY.summaryPanel.text, 'Total')).toHaveText(String(n));
  for (const row of await table(page, COPY.decisionsHeading.text).locator('tbody tr').all()) {
    await expect(row).toContainText(COPY.auditDenied.text);
  }
  await capture(page, 'decisions-agent-denied', { refused });
  await T.context.close();
});
