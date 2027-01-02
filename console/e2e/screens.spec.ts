import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, expectSignIn, field, openAs } from './browser';
import {
  AUDITOR, COPILOT_NAME, COPY, DISCOVERED_AGENT, HELD, JOURNEY_GRANT, JOURNEY_TOKEN, PEER_CALLS, REVIEW_BOT, SCIM_GROUP, SCIM_PERSON,
  SEED_KILLS, SEED_RECOVERY, ENDED, endedCount, killPanel, runRecords, tokensToLimit, versionName,
} from './journey';

// The remaining screens of first-run administration, on a stack whose setup is finished, and the Operate, Govern and
// Audit screens of the seeded and journey records, read without changing them: every dialog opened here is cancelled.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const tokenRow = (page: Page, label: string) => page.getByRole('table', { name: 'SCIM tokens' }).getByRole('row')
  .filter({ has: page.getByRole('cell', { name: label, exact: true }) });
const tokenCode = (page: Page) => region(page, COPY.tokenPanel.text).locator('code.ag-code').first();
const table = (page: Page, caption: string) => page.getByRole('table', { name: caption, exact: true });
const rowWith = (page: Page, caption: string, text: string) => table(page, caption).getByRole('row').filter({ hasText: text });
const PEER_PANEL = `${REVIEW_BOT.name} → ${COPILOT_NAME}`;

/** The held call of the listed capability, opened from the inbox the page shows. */
async function openHeld(page: Page, capability: string) {
  await table(page, COPY.heldCaption.text).getByRole('link', { name: capability, exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: COPY.heldHeading.text })).toBeVisible();
}

async function askForToken(page: Page, label: string) {
  await page.getByRole('textbox', { name: 'Label', exact: true }).fill(label);
  await button(page, COPY.generateToken.text).click();
}

async function generate(page: Page, label: string) {
  await askForToken(page, label);
  await expect(page.getByRole('status').filter({ hasText: COPY.tokenShown.text })).toBeVisible();
  await expect(tokenCode(page)).toBeVisible();
}

async function saved(page: Page, label: string) {
  await button(page, COPY.tokenSaved.text).click();
  await expect(region(page, COPY.tokenPanel.text)).toHaveCount(0);
  await expect(tokenRow(page, label)).toContainText('Live');
}

/** Revokes the live tokens an earlier run left, so that this one has room to reach the limit again. */
async function revokeEarlier(page: Page) {
  const earlier = page.getByRole('table', { name: 'SCIM tokens' }).locator('tbody tr')
    .filter({ has: page.getByRole('cell', { name: JOURNEY_TOKEN }) }).filter({ has: button(page, 'Revoke') });
  for (let left = await earlier.count(); left > 0; left -= 1) {
    await button(earlier.first(), 'Revoke').click();
    await button(dialog(page, COPY.revokeTitle.text), COPY.revokeToken.text).click();
    await expect(earlier).toHaveCount(left - 1);
  }
}

test('identity provider and SCIM tokens', async ({ browser }) => {
  test.setTimeout(300_000);
  const O = await openAs(browser, 'Olivia Park', '/setup/identity');
  await expect(O.page.getByText(COPY.denied.text)).toBeVisible();
  await expect(O.page.locator('code').getByText('entitlement.manage', { exact: true })).toBeVisible();
  await capture(O.page, 'identity-operator', { refused: O.refused });

  const A = await openAs(browser, 'Avery Stone', '/setup/identity');
  const { page, refused } = A;
  const { tokens } = runRecords(Date.now());
  await expect(page.getByRole('heading', { level: 1, name: COPY.identityHeading.text })).toBeVisible();
  await revokeEarlier(page);
  await generate(page, tokens.rotate);
  const token = (await tokenCode(page).textContent()) ?? '';
  expect(token.length > 0, 'a token is shown').toBe(true);
  await capture(page, 'identity-new-token', { refused, mask: [tokenCode(page)] });
  // Leaving the page and coming back must not show the token again.
  await page.goto('/setup/people');
  await page.goBack();
  await expect(page.getByRole('heading', { level: 1, name: COPY.identityHeading.text })).toBeVisible();
  await expect(region(page, COPY.tokenPanel.text)).toHaveCount(0);
  // Compared as a boolean, so a failure never prints the token.
  expect((await page.content()).includes(token), 'the token is gone from the page').toBe(false);
  await page.reload();
  await expect(tokenRow(page, tokens.rotate)).toContainText('Live');

  await generate(page, tokens.revoke);
  await saved(page, tokens.revoke);
  await button(tokenRow(page, tokens.revoke), 'Revoke').click();
  await button(dialog(page, COPY.revokeTitle.text), COPY.revokeToken.text).click();
  await expect(tokenRow(page, tokens.revoke)).toContainText('Revoked');
  await capture(page, 'identity-tokens', { refused });

  await button(tokenRow(page, tokens.rotate), 'Rotate').click();
  const rotate = dialog(page, COPY.rotateTitle.text);
  await expect(rotate).toBeVisible();
  await capture(page, 'identity-rotate-dialog', { refused });
  await button(rotate, 'Cancel').click();

  const live = await page.getByRole('table', { name: 'SCIM tokens' }).locator('tbody .ag-badge-label')
    .getByText('Live', { exact: true }).count();
  const spare = tokensToLimit(live);
  for (let index = 1; index <= spare; index += 1) {
    const label = `${tokens.limit}-${String(index).padStart(2, '0')}`;
    await generate(page, label);
    await saved(page, label);
  }
  await askForToken(page, `${tokens.limit}-${String(spare + 1).padStart(2, '0')}`);
  await expect(page.getByRole('alert').filter({ hasText: COPY.tokenLimit.text })).toBeVisible();
  await capture(page, 'identity-token-limit', { refused });

  await O.context.close();
  await A.context.close();
});

test('people as an admin and as an auditor', async ({ browser }) => {
  test.setTimeout(300_000);
  const O = await openAs(browser, 'Olivia Park', '/');
  await expect(O.page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  const A = await openAs(browser, 'Avery Stone', '/setup/people');
  const { page, refused } = A;
  // A fresh stack lists the person first-run provisioned under its sign-in name; the seeded demo lists the persona
  // under its subject, which is its ID there.
  const personRow = page.getByRole('row').filter({ hasText: SCIM_PERSON.userName })
    .or(page.getByRole('row').filter({ hasText: SCIM_PERSON.subject }));
  const personLink = personRow.getByRole('link').first();
  await expect(personLink).toBeVisible();
  await capture(page, 'people-admin', { refused });
  await page.goto('/setup/people?kind=group');
  await expect(page.getByRole('table', { name: 'Groups' }).or(page.getByText(COPY.noGroups.text, { exact: true }))).toBeVisible();
  await capture(page, 'people-groups-admin', { refused });

  await page.goto('/setup/people');
  await personLink.click();
  await expect(page).toHaveURL(/\/setup\/people\/[0-9a-f-]{36}$/);
  const personUrl = page.url();
  const sessions = page.getByRole('table', { name: COPY.personSessions.text });
  await expect(sessions).toBeVisible();
  const n = await sessions.locator('tbody tr').count();
  expect(n).toBeGreaterThanOrEqual(1);
  await capture(page, 'person-admin', { refused });

  await button(page, COPY.endAll.text).click();
  const endAll = dialog(page, COPY.endAllTitle.text);
  await endAll.getByRole('textbox', { name: 'Reason', exact: true }).fill('Journey check');
  await button(endAll, COPY.endAll.text).click();
  // Sessions run out on their own, so the answer can name fewer than were listed a moment ago.
  const ended = page.getByRole('status').getByText(ENDED);
  await expect(ended).toBeVisible();
  expect(endedCount((await ended.textContent()) ?? '') ?? Infinity).toBeLessThanOrEqual(n);
  await expect(page.getByText(COPY.noSessions.text, { exact: true })).toBeVisible();
  // The page's refresh must not take the answer away.
  await expect(ended).toBeVisible();
  await capture(page, 'person-ended-sessions', { refused });
  await O.page.reload();
  await expectSignIn(O.page);

  const J = await openAs(browser, 'Jordan Vale', '/setup/people');
  const people = J.page.getByRole('table', { name: COPY.people.text });
  await expect(people).toBeVisible();
  await expect(people.locator('tbody tr')).not.toHaveCount(0);
  await expect(people.getByRole('link')).toHaveCount(0);
  await capture(J.page, 'people-auditor', { refused: J.refused });
  await J.page.goto('/setup/people?kind=group');
  const groups = J.page.getByRole('table', { name: 'Groups' });
  await expect(groups.or(J.page.getByText(COPY.noGroups.text, { exact: true }))).toBeVisible();
  // A stack whose identity provider has sent no group (the seeded demo) shows the empty state, with no row to check.
  if (await groups.count() > 0) await expect(groups.locator('tbody tr')).not.toHaveCount(0);
  await expect(groups.getByRole('link')).toHaveCount(0);
  await capture(J.page, 'people-groups-auditor', { refused: J.refused });
  await J.page.goto(personUrl);
  // An auditor sees who the person is, and neither their groups and role nor their sessions.
  const name = field(J.page, COPY.detailsRegion.text, 'Name');
  await expect(name).not.toBeEmpty();
  await expect(J.page.getByRole('heading', { level: 1, name: (await name.textContent()) ?? '', exact: true })).toBeVisible();
  await expect(J.page.getByText(COPY.partialNote.text)).toBeVisible();
  await expect(J.page.getByText(COPY.denied.text)).toHaveCount(0);
  await expect(region(J.page, COPY.groupsAndRole.text)).toHaveCount(0);
  await expect(button(J.page, COPY.endAll.text)).toHaveCount(0);
  await capture(J.page, 'person-auditor', { refused: J.refused });

  await J.context.close();
  await O.context.close();
  await A.context.close();
});

// Fresh install only: the seeded stack provisions no SCIM groups, so the controller leaves this test out there.
test('agent-owner bindings', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/setup/bindings');
  const { page, refused } = A;
  const form = page.getByRole('form', { name: 'Add a binding' });
  const subject = form.getByRole('combobox', { name: 'Person or group' });
  const person = subject.locator('option').filter({ hasText: /\(person\)$/ }).first();
  await subject.selectOption((await person.getAttribute('value')) ?? '');
  await form.getByRole('combobox', { name: 'Owner group' }).selectOption({ label: SCIM_GROUP });
  await button(form, COPY.addBinding.text).click();
  const row = page.getByRole('table', { name: COPY.bindingsHeading.text }).locator('tbody tr').filter({ hasText: SCIM_GROUP });
  await expect(row).toBeVisible();
  await capture(page, 'bindings-admin', { refused });
  await button(row, 'Revoke').click();
  const revoke = dialog(page, COPY.revokeBindingTitle.text);
  await expect(revoke).toBeVisible();
  await capture(page, 'bindings-revoke-dialog', { refused });
  await button(revoke, 'Cancel').click();

  const J = await openAs(browser, 'Jordan Vale', '/setup/bindings');
  await expect(J.page.getByRole('table', { name: COPY.bindingsHeading.text }).locator('tbody tr').filter({ hasText: SCIM_GROUP })).toBeVisible();
  await expect(J.page.getByRole('form', { name: 'Add a binding' })).toHaveCount(0);
  await expect(button(J.page, 'Revoke')).toHaveCount(0);
  await capture(J.page, 'bindings-auditor', { refused: J.refused });

  // The answer to the revoke stays when the refresh takes the row away.
  await button(row, 'Revoke').click();
  await button(revoke, COPY.revokeBinding.text).click();
  await expect(row).toHaveCount(0);
  await expect(page.getByRole('status').filter({ hasText: COPY.bindingRevoked.text })).toContainText(SCIM_GROUP);
  await capture(page, 'bindings-revoked', { refused });

  await J.context.close();
  await A.context.close();
});

test('edition and licence', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/setup/edition');
  const { page, refused } = A;
  await expect(page.getByRole('heading', { level: 1, name: COPY.editionHeading.text })).toBeVisible();
  await expect(field(page, 'Licence', 'Signed with')).toHaveText(COPY.developmentKey.text);
  await capture(page, 'edition-development', { refused });
  await A.context.close();
});

test('approvals screens', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/operate/approvals');
  const { page, refused } = A;
  const states = page.getByRole('navigation', { name: 'Approval states' });
  await expect(table(page, COPY.heldCaption.text)).toBeVisible();
  await expect(states.getByRole('link', { name: COPY.waiting.text, exact: true })).toHaveAttribute('aria-current', 'page');
  await capture(page, 'approvals-waiting', { refused });
  await page.goto('/operate/approvals?state=approved');
  await expect(states.getByRole('link', { name: COPY.approvedBadge.text, exact: true })).toHaveAttribute('aria-current', 'page');
  await capture(page, 'approvals-approved', { refused });
  await page.goto('/operate/approvals?state=denied');
  await expect(states.getByRole('link', { name: COPY.deniedBadge.text, exact: true })).toHaveAttribute('aria-current', 'page');
  await capture(page, 'approvals-denied', { refused });
  await page.goto('/operate/approvals?state=bogus');
  await expect(page.getByText(COPY.badAddress.text)).toBeVisible();
  await expect(page.getByRole('link', { name: COPY.showWaiting.text, exact: true })).toBeVisible();
  await capture(page, 'approvals-bad-address', { refused });

  await page.goto('/operate/approvals');
  await openHeld(page, HELD.wire);
  await expect(page.getByText(COPY.coApprovedNote.text)).toBeVisible();
  await expect(button(page, COPY.approve.text)).toHaveCount(0);
  await expect(button(page, COPY.coApprove.text)).toHaveCount(0);
  await expect(field(page, COPY.decisionPanel.text, 'Co-approvals still needed')).toHaveText('0');
  await expect(field(page, COPY.decisionPanel.text, 'Co-approvers')).toContainText(COPY.you.text);
  await capture(page, 'approval-co-approver', { refused });

  await page.goto('/operate/approvals?state=approved');
  await openHeld(page, HELD.refund);
  await expect(field(page, HELD.refund, 'State')).toHaveText(COPY.approvedBadge.text);
  await expect(field(page, COPY.decisionPanel.text, 'Decided by')).toHaveText(COPY.you.text);
  await expect(region(page, COPY.resultPanel.text)).toBeVisible();
  await capture(page, 'approval-decided', { refused });
  await A.context.close();
});

test('agents screens', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/operate/agents');
  const { page, refused } = A;
  await expect(table(page, COPY.registeredCaption.text)).toBeVisible();
  await capture(page, 'agents-registered', { refused });
  await page.goto('/operate/agents?view=discovered');
  await expect(table(page, COPY.discoveredCaption.text)).toBeVisible();
  await capture(page, 'agents-discovered', { refused });

  await page.goto('/operate/agents');
  await table(page, COPY.registeredCaption.text).getByRole('link', { name: REVIEW_BOT.name, exact: true }).click();
  await expect(page.getByRole('link', { name: COPY.killAgent.text, exact: true })).toBeVisible();
  // The active kills section: its table, or its empty state while no kill stops this agent.
  await expect(table(page, COPY.activeKillsCaption.text).or(page.getByText(COPY.noActiveKills.text, { exact: true }))).toBeVisible();
  await capture(page, 'agent-detail-admin', { refused });

  await page.goto('/operate/agents?view=discovered');
  await table(page, COPY.discoveredCaption.text).getByRole('link', { name: DISCOVERED_AGENT, exact: true }).click();
  await expect(page.getByText(COPY.discoveredText.text)).toBeVisible();
  await expect(page.getByRole('link', { name: COPY.killAgent.text, exact: true })).toHaveCount(0);
  await capture(page, 'agent-discovered', { refused });
  await A.context.close();
});

test('runs screens', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/operate/runs');
  const { page, refused } = A;
  await expect(page.getByRole('heading', { level: 1, name: COPY.runsHeading.text })).toBeVisible();
  const runs = table(page, COPY.runsHeading.text);
  await expect(runs).toBeVisible();
  await capture(page, 'runs-list', { refused });
  await page.goto('/operate/runs?state=running');
  await expect(runs.locator('tbody tr')).not.toHaveCount(0);
  for (const row of await runs.locator('tbody tr').all()) await expect(row).toContainText(COPY.running.text);
  await capture(page, 'runs-running', { refused });
  await page.goto('/operate/runs?state=bogus');
  await expect(page.getByText(COPY.badAddress.text)).toBeVisible();
  await capture(page, 'runs-bad-address', { refused });

  await page.goto('/operate/approvals');
  await openHeld(page, HELD.wire);
  await field(page, HELD.wire, 'Run').getByRole('link').click();
  await expect(page).toHaveURL(/\/operate\/runs\/[0-9a-f-]{36}$/);
  const runPath = new URL(page.url()).pathname;
  await button(page, `${COPY.endAs.text} succeeded`).click();
  const ending = page.getByRole('dialog');
  await expect(ending).toHaveCount(1);
  await expect(ending).toBeVisible();
  await capture(page, 'run-end-dialog', { refused });
  await button(ending, COPY.cancel.text).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(field(page, REVIEW_BOT.name, 'State')).toHaveText(COPY.running.text);

  await page.goto(`${runPath}?kind=approval`);
  const timeline = table(page, COPY.timelineCaption.text);
  await expect(timeline).toBeVisible();
  await expect(timeline.getByRole('cell', { name: COPY.runStarted.text, exact: true })).toHaveCount(0);
  await capture(page, 'run-timeline-approvals', { refused });
  await page.goto(`${runPath}?page=0`);
  await expect(page.getByText(COPY.badAddress.text)).toBeVisible();
  await capture(page, 'run-bad-page', { refused });
  await A.context.close();
});

test('kill switch screens', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/operate/kills');
  const { page, refused } = A;
  await expect(rowWith(page, COPY.killsCaption.text, SEED_KILLS.engaged)).toContainText(COPY.engaged.text);
  await expect(rowWith(page, COPY.killsCaption.text, SEED_KILLS.reenabled)).toContainText(COPY.reenabledBadge.text);
  await capture(page, 'kills-list', { refused });
  await page.goto('/operate/kills?status=bogus');
  await expect(page.getByText(COPY.badAddress.text)).toBeVisible();
  await capture(page, 'kills-bad-address', { refused });

  await page.goto('/operate/kills/new');
  await expect(page.getByRole('form', { name: COPY.scopeStep.text })).toBeVisible();
  await capture(page, 'kill-scope-step', { refused });
  await page.goto('/operate/kills/new?scope=agent');
  const agents = await page.getByRole('form', { name: COPY.agentStep.text }).getByRole('combobox', { name: 'Agent', exact: true })
    .locator('option').allTextContents();
  expect(agents).toContain(REVIEW_BOT.name);
  expect(agents).toContain(COPILOT_NAME);
  await capture(page, 'kill-agent-step', { refused });

  // The organisation name is never typed, so the whole-organisation kill cannot be confirmed here.
  await page.goto('/operate/kills/new?scope=tenant');
  await expect(page.getByText(COPY.tenantWarning.text)).toBeVisible();
  await button(page, COPY.engageKill.text).click();
  await expect(page.getByText(COPY.confirmProblem.text)).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await capture(page, 'kill-tenant-unconfirmed', { refused });

  const panel = killPanel(COPY.purposeScope.text);
  await page.goto('/operate/kills');
  await rowWith(page, COPY.killsCaption.text, SEED_KILLS.engaged).getByRole('link').first().click();
  await expect(field(page, panel, 'Status')).toHaveText(COPY.engaged.text);
  await expect(button(page, COPY.acknowledge.text)).toBeVisible();
  await capture(page, 'kill-detail-engaged', { refused });
  await button(page, COPY.acknowledge.text).click();
  const acknowledging = dialog(page, COPY.ackTitle.text);
  await expect(acknowledging).toBeVisible();
  await capture(page, 'kill-ack-dialog', { refused });
  await button(acknowledging, COPY.cancel.text).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(field(page, panel, 'Status')).toHaveText(COPY.engaged.text);

  await page.goto('/operate/kills');
  await rowWith(page, COPY.killsCaption.text, SEED_KILLS.reenabled).getByRole('link').first().click();
  await expect(field(page, panel, 'Status')).toHaveText(COPY.reenabledBadge.text);
  await expect(button(page, COPY.acknowledge.text)).toHaveCount(0);
  await expect(button(page, COPY.reenable.text)).toHaveCount(0);
  await capture(page, 'kill-detail-reenabled', { refused });
  await A.context.close();
});

test('peer call screens', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/operate/peer-calls');
  const { page, refused } = A;
  await expect(region(page, COPY.coveragePanel.text)).toBeVisible();
  await expect(table(page, COPY.peerCallsHeading.text)).toBeVisible();
  await capture(page, 'peer-calls', { refused });
  await page.goto('/operate/peer-calls?state=revoked');
  const rows = table(page, COPY.peerCallsHeading.text).locator('tbody tr');
  await expect(rows).not.toHaveCount(0);
  for (const row of await rows.all()) await expect(row).toContainText(COPY.revokedPeer.text);
  const revoked = table(page, COPY.peerCallsHeading.text).getByRole('row')
    .filter({ has: page.getByRole('cell', { name: PEER_CALLS.revoked, exact: true }) });
  await expect(revoked).toHaveCount(1);
  await capture(page, 'peer-calls-revoked', { refused });
  await revoked.getByRole('link').click();
  await expect(field(page, PEER_PANEL, 'State')).toHaveText(COPY.revokedPeer.text);
  await expect(button(page, COPY.revoke.text)).toHaveCount(0);
  await capture(page, 'peer-call-detail-revoked', { refused });
  await A.context.close();
});

test('change request screens', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/govern/change-requests');
  const { page, refused } = A;
  const changes = table(page, COPY.changesHeading.text);
  await expect(changes).toBeVisible();
  await capture(page, 'change-requests-govern', { refused });

  await page.goto('/govern/change-requests?state=pending');
  const recovery = changes.getByRole('row').filter({ has: page.getByRole('link', { name: COPY.killRecoveryKind.text, exact: true }) })
    .filter({ has: page.getByRole('cell', { name: COPY.waitingState.text, exact: true }) });
  await recovery.getByRole('link', { name: COPY.killRecoveryKind.text, exact: true }).first().click();
  await expect(region(page, COPY.killRecoveryKind.text)).toBeVisible();
  await expect(field(page, COPY.whatChanges.text, 'Target')).toContainText(SEED_RECOVERY.target);
  await expect(button(page, COPY.approve.text)).toHaveCount(0);
  await capture(page, 'change-request-kill-recovery', { refused });

  await page.goto('/govern/change-requests');
  await changes.locator('tbody tr').filter({ hasText: COPY.approvedState.text }).first().getByRole('link').first().click();
  await expect(page.locator('.ag-detail-field > dt:text-is("Decided by")').first()).toBeVisible();
  await capture(page, 'change-request-decided', { refused });
  await A.context.close();
});

test('policy and risk screens', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/govern/policies');
  const { page, refused } = A;
  await expect(table(page, COPY.draftsTab.text).or(page.getByText('No drafts', { exact: true }))).toBeVisible();
  await capture(page, 'policies-drafts', { refused });
  await page.getByRole('link', { name: COPY.versionsTab.text, exact: true }).click();
  const published = table(page, COPY.publishedCaption.text);
  await expect(published).toBeVisible();
  await capture(page, 'policies-versions', { refused });
  await published.getByRole('link', { name: versionName(1), exact: true }).click();
  await expect(field(page, COPY.publishedPanel.text, 'Signature')).toHaveText(COPY.signatureVerified.text);
  await capture(page, 'policy-version-seed', { refused });

  await page.goto('/govern/policies');
  await page.getByRole('link', { name: COPY.advisorTab.text, exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: COPY.advisorHeading.text })).toBeVisible();
  await capture(page, 'advisor-list', { refused });

  await page.goto('/govern/risk-proposals');
  await expect(table(page, COPY.riskHeading.text)).toBeVisible();
  await capture(page, 'risk-proposals-list', { refused });
  await page.getByRole('link', { name: COPY.proposeChangeLink.text, exact: true }).click();
  await expect(page.getByRole('form', { name: COPY.chooseChange.text })).toBeVisible();
  await capture(page, 'risk-propose-choose', { refused });
  await A.context.close();
});

test('delegation context marketplace and sponsor screens', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/govern/delegations');
  const { page, refused } = A;
  const delegations = table(page, COPY.delegationsHeading.text);
  await expect(delegations).toBeVisible();
  await capture(page, 'delegations-list', { refused });
  await delegations.locator('tbody tr').filter({ hasText: JOURNEY_GRANT.tools })
    .filter({ has: page.getByRole('link', { name: REVIEW_BOT.name, exact: true }) }).first()
    .getByRole('link', { name: REVIEW_BOT.name, exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: COPY.delegationHeading.text })).toBeVisible();
  await capture(page, 'delegation-detail-admin', { refused });

  await page.goto('/govern/delegations');
  await page.getByRole('link', { name: COPY.breakGlassTab.text, exact: true }).click();
  await expect(table(page, COPY.activeGrants.text)).toBeVisible();
  await capture(page, 'break-glass-grants', { refused });
  // Only operators may request break-glass access, so an operator opens the empty form.
  const O = await openAs(browser, 'Olivia Park', '/govern/delegations?view=break-glass');
  await O.page.getByRole('link', { name: COPY.requestGlass.text, exact: true }).click();
  const request = region(O.page, COPY.requestGlassHeading.text);
  await button(request, COPY.request.text).click();
  await expect(request.locator('.ag-field-error').first()).toBeVisible();
  await expect(O.page.getByRole('dialog')).toHaveCount(0);
  await capture(O.page, 'break-glass-request-form', { refused: O.refused });
  await O.context.close();

  await page.goto('/govern/context');
  const sources = table(page, COPY.aclCaption.text);
  await expect(sources).toBeVisible();
  await capture(page, 'context-sources', { refused });
  await sources.locator('tbody tr').first().getByRole('link').first().click();
  await expect(page.getByRole('heading', { level: 1, name: COPY.sourceHeading.text })).toBeVisible();
  await capture(page, 'context-source-detail', { refused });
  await page.goto('/govern/context');
  await page.getByRole('link', { name: COPY.destinationsTab.text, exact: true }).click();
  await expect(table(page, COPY.destinationsTab.text)).toBeVisible();
  await capture(page, 'context-destinations', { refused });

  await page.goto('/govern/marketplace');
  await page.getByRole('link', { name: COPY.waitingTab.text, exact: true }).click();
  await expect(table(page, COPY.waitingCaption.text).or(page.locator('.ag-empty')).first()).toBeVisible();
  await capture(page, 'marketplace-waiting', { refused });
  await page.getByRole('link', { name: COPY.catalogue.text, exact: true }).click();
  await table(page, COPY.catalogue.text).getByRole('link', { name: REVIEW_BOT.name, exact: true }).first().click();
  await expect(page.getByRole('heading', { level: 1, name: COPY.listingHeading.text })).toBeVisible();
  await capture(page, 'listing-detail', { refused });

  await page.goto('/govern/sponsor-policy');
  await expect(region(page, COPY.gracePanel.text)).toBeVisible();
  await capture(page, 'sponsor-policy', { refused });
  await A.context.close();
});

test('audit screens', async ({ browser }) => {
  test.setTimeout(300_000);
  const J = await openAs(browser, AUDITOR, '/audit/trail');
  const { page, refused } = J;
  await expect(table(page, COPY.eventsCaption.text)).toBeVisible();
  await capture(page, 'trail-all', { refused });
  await page.goto('/audit/trail?view=agent');
  await expect(page.getByRole('textbox', { name: 'Agent ID', exact: true })).toBeVisible();
  await capture(page, 'trail-agent-choose', { refused });
  await page.goto('/audit/decisions');
  await expect(region(page, COPY.summaryPanel.text)).toBeVisible();
  await expect(table(page, COPY.topReasons.text)).toBeVisible();
  await capture(page, 'decisions-list', { refused });
  await page.goto('/audit/compliance');
  await expect(page.getByRole('link', { name: COPY.last30.text, exact: true })).toBeVisible();
  await expect(region(page, COPY.reportPanel.text)).toHaveCount(0);
  await capture(page, 'compliance-form', { refused });
  await page.goto('/audit/keys');
  await expect(page.getByRole('heading', { level: 1, name: COPY.keysHeading.text })).toBeVisible();
  await expect(region(page, COPY.currentKey.text)).toBeVisible();
  await expect(table(page, COPY.keyring.text)).toBeVisible();
  await capture(page, 'keys', { refused });
  await J.context.close();
});
