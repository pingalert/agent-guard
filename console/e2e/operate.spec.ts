import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, field, openAs, railChildren, skipUsedUp } from './browser';
import {
  COPILOT_NAME, COPY, DISCOVERED_AGENT, HELD, HELD_REQUESTER, JOURNEY_TRUST, OPERATE_RAIL, PEER_CALLS, PEER_REVOKER, PERSONAS, REVIEW_BOT,
} from './journey';

// Operate as each person sees it: the roles of the personas, an agent owner's and an auditor's part of Operate, an
// agent's detail, a seeded run, and the peer calls between the two agents.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const pathOf = (page: Page) => new URL(page.url()).pathname;
const table = (page: Page, caption: string) => page.getByRole('table', { name: caption, exact: true });
const cellRow = (page: Page, caption: string, cell: string) => table(page, caption).getByRole('row')
  .filter({ has: page.getByRole('cell', { name: cell, exact: true }) });
const PEER_PANEL = `${REVIEW_BOT.name} → ${COPILOT_NAME}`;

async function expectDenied(page: Page, capability: string) {
  await expect(page.getByText(COPY.denied.text)).toBeVisible();
  await expect(page.locator('code').getByText(capability, { exact: true })).toBeVisible();
}

test('every persona holds the role of its group', async ({ browser }) => {
  test.setTimeout(180_000);
  for (const person of Object.keys(PERSONAS) as (keyof typeof PERSONAS)[]) {
    const P = await openAs(browser, person, '/account');
    await expect(field(P.page, COPY.detailsPanel.text, 'Role'), person).toHaveText(PERSONAS[person].group);
    await P.context.close();
  }
});

test('an agent owner and an auditor see only their part of Operate', async ({ browser }) => {
  test.setTimeout(180_000);
  const T = await openAs(browser, 'Taylor Reed', '/');
  await expect(T.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(T.page, COPY.operateNav.text)).toEqual([...OPERATE_RAIL['Taylor Reed']]);
  await capture(T.page, 'rail-agent-owner', { refused: T.refused });
  await T.page.goto('/operate/kills');
  await expectDenied(T.page, 'kill.manage');
  await capture(T.page, 'kills-agent-owner-denied', { refused: T.refused });
  await T.page.goto('/operate/agents');
  const agentPath = (await table(T.page, COPY.registeredCaption.text).getByRole('link', { name: REVIEW_BOT.name, exact: true })
    .getAttribute('href')) ?? '';
  expect(agentPath).toMatch(/^\/operate\/agents\/[0-9a-f-]{36}$/);

  const J = await openAs(browser, 'Jordan Vale', '/');
  await expect(J.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  expect(await railChildren(J.page, COPY.operateNav.text)).toEqual([...OPERATE_RAIL['Jordan Vale']]);
  await capture(J.page, 'rail-operate-auditor', { refused: J.refused });
  await J.page.goto(agentPath);
  await expectDenied(J.page, 'agent.manage');
  await capture(J.page, 'agent-auditor-denied', { refused: J.refused });

  await J.context.close();
  await T.context.close();
});

test('Code Review Bot shows its versions, trust score and runs', async ({ browser }) => {
  test.setTimeout(180_000);
  const T = await openAs(browser, 'Taylor Reed', '/operate/agents');
  const { page, refused } = T;
  await expect(page.getByRole('heading', { level: 1, name: COPY.agentsHeading.text })).toBeVisible();
  const registered = table(page, COPY.registeredCaption.text);
  await expect(registered.getByRole('link', { name: REVIEW_BOT.name, exact: true })).toBeVisible();
  await expect(registered.getByRole('link', { name: COPILOT_NAME, exact: true })).toBeVisible();
  await page.getByRole('link', { name: COPY.discoveredTab.text, exact: true }).click();
  await expect(table(page, COPY.discoveredCaption.text).getByRole('link', { name: DISCOVERED_AGENT, exact: true })).toBeVisible();
  await expect(page.getByText(COPY.discoveredText.text)).toBeVisible();

  await page.goto('/operate/agents');
  await registered.getByRole('link', { name: REVIEW_BOT.name, exact: true }).click();
  await expect(field(page, REVIEW_BOT.name, 'Sponsor')).toHaveText(HELD_REQUESTER);
  await expect(table(page, COPY.versionsCaption.text).locator('tbody tr')).toHaveCount(REVIEW_BOT.versions);
  // The seed's score, or the one the trust journey leaves in force.
  await expect(field(page, COPY.trustPanel.text, 'Score')).toHaveText(new RegExp(`^(${REVIEW_BOT.trust}|${JOURNEY_TRUST}) / 100$`));
  // An empty run list shows its empty state in place of the table.
  await expect(page.getByText(COPY.noTainted.text, { exact: true })).toBeVisible();
  await expect(table(page, COPY.taintedCaption.text)).toHaveCount(0);
  const recent = table(page, COPY.recentCaption.text);
  await expect(recent).toBeVisible();
  expect(await recent.locator('tbody tr').count()).toBeGreaterThanOrEqual(REVIEW_BOT.runs);
  // Without kill.manage there is no kill link and no active kills section, not even its empty state.
  await expect(page.getByRole('link', { name: COPY.killAgent.text, exact: true })).toHaveCount(0);
  await expect(table(page, COPY.activeKillsCaption.text)).toHaveCount(0);
  await expect(page.getByText(COPY.noActiveKills.text, { exact: true })).toHaveCount(0);
  await capture(page, 'agent-detail-owner', { refused });
  await T.context.close();
});

test('a seeded run shows its timeline and tree', async ({ browser }) => {
  test.setTimeout(180_000);
  const T = await openAs(browser, 'Taylor Reed', '/operate/approvals');
  const { page, refused } = T;
  await table(page, COPY.heldCaption.text).getByRole('link', { name: HELD.wire, exact: true }).click();
  await expect.poll(() => pathOf(page)).toMatch(/^\/operate\/approvals\/[0-9a-f-]{36}$/);
  const wirePath = pathOf(page);
  await field(page, HELD.wire, 'Run').getByRole('link').click();
  await expect.poll(() => pathOf(page)).toMatch(/^\/operate\/runs\/[0-9a-f-]{36}$/);
  const runPath = pathOf(page);

  await expect(page.getByRole('heading', { level: 1, name: COPY.runHeading.text })).toBeVisible();
  await expect(field(page, REVIEW_BOT.name, 'State')).toHaveText(COPY.running.text);
  await expect(field(page, REVIEW_BOT.name, 'Attached')).toHaveText('Yes');
  await expect(field(page, REVIEW_BOT.name, 'Purpose')).toHaveText('pr.review');
  const approvals = field(page, COPY.totalsPanel.text, 'Approvals');
  await expect(approvals).toHaveText(/^\d+$/);
  expect(Number(await approvals.textContent())).toBeGreaterThanOrEqual(4);
  const timeline = table(page, COPY.timelineCaption.text);
  expect(await cellRow(page, COPY.timelineCaption.text, COPY.approvalRequested.text).count()).toBeGreaterThanOrEqual(4);
  await expect(timeline.getByRole('link', { name: COPY.approvalLink.text, exact: true }).and(page.locator(`a[href="${wirePath}"]`)))
    .not.toHaveCount(0);
  for (const end of ['succeeded', 'failed', 'cancelled']) await expect(button(page, `${COPY.endAs.text} ${end}`)).toBeVisible();
  const own = cellRow(page, COPY.treeCaption.text, `${REVIEW_BOT.name} ${COPY.thisRun.text}`);
  await expect(own.getByRole('cell').last()).toHaveText('None');
  await capture(page, 'run-detail-owner', { refused });

  await page.goto(`${runPath}?kind=approval`);
  await expect(timeline).toBeVisible();
  await expect(cellRow(page, COPY.timelineCaption.text, COPY.approvalRequested.text)).not.toHaveCount(0);
  await expect(timeline.getByRole('cell', { name: COPY.runStarted.text, exact: true })).toHaveCount(0);

  const J = await openAs(browser, 'Jordan Vale', runPath);
  await expect(table(J.page, COPY.timelineCaption.text)).toBeVisible();
  await expect(table(J.page, COPY.timelineCaption.text).getByRole('link', { name: COPY.approvalLink.text, exact: true })).toHaveCount(0);
  await expect(J.page.getByRole('button', { name: new RegExp(`^${COPY.endAs.text}`) })).toHaveCount(0);
  await capture(J.page, 'run-auditor', { refused: J.refused });

  await J.context.close();
  await T.context.close();
});

test('peer calls show coverage and a revoked call, and a live one is revoked', async ({ browser }) => {
  test.setTimeout(180_000);
  const T = await openAs(browser, 'Taylor Reed', '/operate/peer-calls');
  await expect(T.page.getByRole('heading', { level: 1, name: COPY.peerCallsHeading.text })).toBeVisible();
  await expect(field(T.page, COPY.coveragePanel.text, 'Live peer calls')).toHaveText(/^\d+$/);
  await expect(cellRow(T.page, COPY.peerCallsHeading.text, PEER_CALLS.revoked)).toContainText(COPY.revokedPeer.text);
  const live = cellRow(T.page, COPY.peerCallsHeading.text, PEER_CALLS.active)
    .filter({ has: T.page.getByRole('cell', { name: COPY.activePeer.text, exact: true }) });
  skipUsedUp('peerCall', await live.count() === 0);
  const callPath = (await live.first().getByRole('link').first().getAttribute('href')) ?? '';
  expect(callPath).toMatch(/^\/operate\/peer-calls\/[0-9a-f-]{36}$/);

  const A = await openAs(browser, PEER_REVOKER, callPath);
  const { page, refused } = A;
  await expect(region(page, PEER_PANEL)).toBeVisible();
  await button(page, COPY.revoke.text).click();
  const revoking = dialog(page, COPY.revokePeerTitle.text);
  await expect(revoking).toBeVisible();
  await capture(page, 'peer-call-revoke-dialog', { refused });
  await button(revoking, COPY.revoke.text).click();
  await expect(field(page, PEER_PANEL, 'State')).toHaveText(COPY.revokedPeer.text);
  await expect(button(page, COPY.revoke.text)).toHaveCount(0);
  // The Revoke control leaves with the refresh; its answer stays.
  await expect(page.getByRole('status').filter({ hasText: COPY.peerRevoked.text })).toBeVisible();
  await capture(page, 'peer-call-revoked', { refused });

  await T.page.reload();
  const revoked = table(T.page, COPY.peerCallsHeading.text).getByRole('row').filter({ has: T.page.locator(`a[href="${callPath}"]`) });
  await expect(revoked).toContainText(COPY.revokedPeer.text);

  await A.context.close();
  await T.context.close();
});
