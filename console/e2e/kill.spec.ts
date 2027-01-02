import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, field, openAs } from './browser';
import {
  APPROVER, COPILOT_NAME, COPY, DISCOVERED_AGENT, KILLER, KILL_EXPIRY_LABEL, KILL_REASON, POLL_WAIT_MS, REENABLE_NOTE,
  REVIEW_BOT, countIn, homeCardText, homeKill, killPanel,
} from './journey';

// The kill switch: an operator stops one agent, acknowledges the kill and re-enables it, while an admin's Home,
// opened first and never reloaded, follows the count.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const pathOf = (page: Page) => new URL(page.url()).pathname;
const killCard = (page: Page) => page.locator('section.ag-home-card')
  .filter({ has: page.getByRole('heading', { level: 2, name: COPY.activeKills.text, exact: true }) });

/** The Active kills card's count: zero when it says nothing is waiting, else the number its link shows. */
async function cardCount(page: Page): Promise<number> {
  const card = killCard(page);
  await expect(card).toBeVisible();
  if (await card.getByText(COPY.nothingWaiting.text, { exact: true }).count() > 0) return 0;
  const shown = countIn((await card.getByRole('link', { name: /^View all/ }).textContent()) ?? '');
  expect(shown, 'the Active kills card shows a count').not.toBeNull();
  return shown ?? 0;
}

test('an operator engages, acknowledges and re-enables an agent kill', async ({ browser }) => {
  test.setTimeout(300_000);
  const B = await openAs(browser, APPROVER, '/');
  await expect(B.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  const k0 = await cardCount(B.page);

  const O = await openAs(browser, KILLER, '/operate/kills');
  const { page, refused } = O;
  await expect(page.getByRole('heading', { level: 1, name: COPY.killsHeading.text })).toBeVisible();
  await expect(page.getByText(COPY.killIntro.text)).toBeVisible();
  await page.getByRole('link', { name: COPY.engageLink.text, exact: true }).click();
  await expect(page).toHaveURL('/operate/kills/new');
  await expect(page.getByRole('heading', { level: 1, name: COPY.engageHeading.text })).toBeVisible();

  const scopeForm = page.getByRole('form', { name: COPY.scopeStep.text });
  await scopeForm.getByRole('combobox', { name: 'Scope', exact: true }).selectOption({ label: COPY.agentScope.text });
  await button(scopeForm, COPY.continueStep.text).click();
  const agentForm = page.getByRole('form', { name: COPY.agentStep.text });
  await expect(agentForm).toBeVisible();
  const agentBox = agentForm.getByRole('combobox', { name: 'Agent', exact: true });
  const agents = await agentBox.locator('option').allTextContents();
  expect(agents).toContain(REVIEW_BOT.name);
  expect(agents).toContain(COPILOT_NAME);
  expect(agents).not.toContain(DISCOVERED_AGENT);
  await agentBox.selectOption({ label: COPILOT_NAME });
  await button(agentForm, COPY.continueStep.text).click();
  await expect(page).toHaveURL(/[?&]scope_id=/);
  const copilotId = new URL(page.url()).searchParams.get('scope_id') ?? '';
  expect(copilotId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);

  const engage = region(page, COPY.engageHeading.text);
  await expect(field(page, COPY.engageHeading.text, 'Scope')).toHaveText(COPY.agentScope.text);
  await expect(field(page, COPY.engageHeading.text, 'Target')).toHaveText(COPILOT_NAME);
  await engage.getByRole('combobox', { name: 'Expires', exact: true }).selectOption({ label: KILL_EXPIRY_LABEL });
  await capture(page, 'kill-engage-form', { refused });

  await button(engage, COPY.engageKill.text).click();
  const engaging = dialog(page, COPY.engageTitle.text);
  await expect(engaging).toContainText(COPILOT_NAME);
  await engaging.getByRole('textbox', { name: 'Reason', exact: true }).fill(KILL_REASON);
  await capture(page, 'kill-engage-dialog', { refused });
  await button(engaging, COPY.engageKill.text).click();
  await expect.poll(() => pathOf(page)).toMatch(/^\/operate\/kills\/[0-9a-f-]{36}$/);
  const killPath = pathOf(page);

  const panel = killPanel(COPY.agentScope.text);
  await expect(field(page, panel, 'Status')).toHaveText(COPY.engaged.text);
  await expect(field(page, panel, 'Scope')).toHaveText(COPY.agentScope.text);
  await expect(field(page, panel, 'Target')).toHaveText(COPILOT_NAME);
  await expect(field(page, panel, 'Reason')).toHaveText(KILL_REASON);
  await expect(field(page, panel, 'Engaged by')).toHaveText(COPY.you.text);
  await expect(field(page, panel, 'Expires')).not.toHaveText(COPY.never.text);
  await expect(field(page, panel, 'Acknowledged')).toHaveText(COPY.notYet.text);
  await capture(page, 'kill-engaged', { refused });

  await page.goto('/');
  await expect(killCard(page)).toContainText(homeCardText(k0 + 1));
  await expect(killCard(page)).toContainText(homeKill(COPY.agentScope.text, COPILOT_NAME));
  await capture(page, 'kill-home-active', { refused });

  // The second person's page is not reloaded: the change arrives with its next poll.
  await expect(killCard(B.page)).toContainText(homeCardText(k0 + 1), { timeout: POLL_WAIT_MS });

  const J = await openAs(browser, 'Jordan Vale', killPath);
  await expect(J.page.getByText(COPY.denied.text)).toBeVisible();
  await expect(J.page.locator('code').getByText('kill.manage', { exact: true })).toBeVisible();
  await capture(J.page, 'kill-auditor-denied', { refused: J.refused });

  await page.goto(killPath);
  await button(page, COPY.acknowledge.text).click();
  await button(dialog(page, COPY.ackTitle.text), COPY.acknowledge.text).click();
  await expect(page.getByRole('status').filter({ hasText: COPY.killAcknowledged.text })).toBeVisible();
  await expect(field(page, panel, 'Status')).toHaveText(COPY.acknowledged.text);
  await expect(field(page, panel, 'Acknowledged by')).toHaveText(COPY.you.text);
  await expect(field(page, panel, 'Time to acknowledge')).not.toHaveText('Not acknowledged');

  await button(page, COPY.reenable.text).click();
  const reenabling = dialog(page, COPY.reenableTitle.text);
  await reenabling.getByRole('textbox', { name: COPY.reasonOptional.text, exact: true }).fill(REENABLE_NOTE);
  await capture(page, 'kill-reenable-dialog', { refused });
  await button(reenabling, COPY.reenable.text).click();
  await expect(page.getByRole('status').filter({ hasText: COPY.killReenabled.text })).toBeVisible();
  await expect(field(page, panel, 'Status')).toHaveText(COPY.reenabledBadge.text);
  await expect(field(page, panel, 'Re-enabled by')).toHaveText(COPY.you.text);
  await capture(page, 'kill-reenabled', { refused });

  // Still never reloaded: the re-enable reaches the Home card with a later poll.
  await expect(killCard(B.page)).toContainText(homeCardText(k0), { timeout: POLL_WAIT_MS });

  await J.context.close();
  await O.context.close();
  await B.context.close();
});
