import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, field, fillAll, openAs, refreshHere } from './browser';
import {
  CONTEXT_ADMIN, COPILOT_NAME, COPY, GRANTOR, JOURNEY_DESTINATION, JOURNEY_GRACE_HOURS, JOURNEY_GRACE_TEXT, JOURNEY_GRANT,
  JOURNEY_PEER, JOURNEY_PURPOSE, REVIEW_BOT, RISK_CHECKER, RISK_MAKER, grantExpiry, nextTrust, runRecords,
} from './journey';

// The other Govern writes: a trust score changed by two people, a delegation and a peer call made from it, a context
// access list and a destination, a marketplace listing cloned and the sponsor grace period changed.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const link = (scope: Page | Locator, name: string) => scope.getByRole('link', { name, exact: true });
const table = (page: Page, caption: string) => page.getByRole('table', { name: caption, exact: true });
const heading = (page: Page, name: string) => page.getByRole('heading', { level: 1, name, exact: true });
const pathOf = (page: Page) => new URL(page.url()).pathname;
const notice = (page: Page, text: string) => page.getByRole('status').filter({ hasText: text });

/** The ID at the end of an agent's link in the registered agents table. */
async function agentId(page: Page, name: string): Promise<string> {
  const href = (await link(table(page, COPY.registeredCaption.text), name).getAttribute('href')) ?? '';
  expect(href, name).toMatch(/^\/operate\/agents\/[0-9a-f-]{36}$/);
  return href.split('/').pop() ?? '';
}

test('a trust score change needs a second person', async ({ browser }) => {
  test.setTimeout(300_000);
  const T = await openAs(browser, RISK_MAKER, '/operate/agents');
  const { page, refused } = T;
  const reviewId = await agentId(page, REVIEW_BOT.name);

  await page.goto('/govern/risk-proposals');
  await expect(heading(page, COPY.riskHeading.text)).toBeVisible();
  await link(page, COPY.proposeChangeLink.text).click();
  const choose = page.getByRole('form', { name: COPY.chooseChange.text });
  await choose.getByRole('combobox', { name: 'Change', exact: true }).selectOption({ label: 'Trust score' });
  await choose.getByRole('textbox', { name: 'Agent ID or tool name', exact: true }).fill(reviewId);
  await button(choose, COPY.continueStep.text).click();
  await expect(heading(page, COPY.proposeRiskHeading.text)).toBeVisible();
  const current = field(page, COPY.trustPanel.text, 'Current value');
  await expect(current).toHaveText(/^\d+$/);
  const trust = nextTrust(Number(await current.textContent()));

  const form = region(page, 'Propose a value');
  await form.getByRole('textbox', { name: 'Proposed trust score', exact: true }).fill(String(trust));
  await capture(page, 'risk-propose-form', { refused });
  await button(form, COPY.propose.text).click();
  const proposing = dialog(page, `Propose ${trust} as the trust score?`);
  await expect(proposing).toBeVisible();
  await capture(page, 'risk-propose-dialog', { refused });
  await button(proposing, COPY.propose.text).click();
  await expect(notice(page, COPY.riskProposed.text)).toBeVisible();
  await capture(page, 'risk-proposed', { refused });

  const O = await openAs(browser, RISK_CHECKER, '/govern/risk-proposals');
  const row = table(O.page, COPY.riskHeading.text).locator('tbody tr').filter({ hasText: 'Trust score' })
    .filter({ hasText: String(trust) }).filter({ has: button(O.page, COPY.approve.text) });
  await button(row, COPY.approve.text).click();
  const approving = dialog(O.page, COPY.approveProposalTitle.text);
  await expect(approving).toBeVisible();
  await capture(O.page, 'risk-approve-dialog', { refused: O.refused });
  await button(approving, COPY.approve.text).click();
  await expect(notice(O.page, COPY.riskApproved.text)).toBeVisible();
  await capture(O.page, 'risk-approved', { refused: O.refused });

  await page.goto(`/operate/agents/${reviewId}`);
  await expect(field(page, COPY.trustPanel.text, 'Score')).toHaveText(`${trust} / 100`);

  await O.context.close();
  await T.context.close();
});

test('a delegation is granted and a peer call made from it', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, GRANTOR, '/govern/delegations');
  const { page, refused } = A;
  await expect(heading(page, COPY.delegationsHeading.text)).toBeVisible();
  await link(page, COPY.newDelegation.text).click();
  const form = region(page, COPY.newDelegation.text);
  await form.getByRole('combobox', { name: 'Agent', exact: true }).selectOption({ label: REVIEW_BOT.name });
  await form.getByRole('textbox', { name: 'Tools', exact: true }).fill(JOURNEY_GRANT.tools);
  await form.getByRole('group', { name: 'Environments' }).getByRole('checkbox', { name: JOURNEY_GRANT.environment, exact: true }).check();
  await form.getByLabel('Expires (UTC)', { exact: true }).fill(grantExpiry(Date.now(), JOURNEY_GRANT.days));
  await capture(page, 'delegation-new', { refused });

  await button(form, COPY.grant.text).click();
  const granting = dialog(page, COPY.grantTitle.text);
  await expect(granting).toBeVisible();
  await capture(page, 'delegation-grant-dialog', { refused });
  await button(granting, COPY.grant.text).click();
  await expect.poll(() => pathOf(page)).toMatch(/^\/govern\/delegations\/[0-9a-f-]{36}$/);
  await expect(heading(page, COPY.delegationHeading.text)).toBeVisible();
  await expect(field(page, REVIEW_BOT.name, 'State')).toHaveText(COPY.activeState.text);
  await expect(field(page, REVIEW_BOT.name, 'Grantor')).toHaveText(new RegExp(`^${COPY.you.text}`));
  await capture(page, 'delegation-detail', { refused });

  const peer = region(page, COPY.peerCallSection.text);
  await peer.getByRole('combobox', { name: 'Agent to call', exact: true }).selectOption({ label: COPILOT_NAME });
  await peer.getByRole('combobox', { name: 'Tool', exact: true }).selectOption({ label: JOURNEY_GRANT.tools });
  await peer.getByRole('combobox', { name: 'Environment', exact: true }).selectOption({ label: JOURNEY_GRANT.environment });
  await peer.getByRole('combobox', { name: 'Trust tier', exact: true }).selectOption({ label: JOURNEY_PEER.tier });
  await peer.getByRole('combobox', { name: 'Expires after', exact: true }).selectOption({ label: JOURNEY_PEER.expiry });
  await button(peer, COPY.createPeerCall.text).click();
  const creating = dialog(page, COPY.peerCallTitle.text);
  await expect(creating).toBeVisible();
  await capture(page, 'peer-call-create-dialog', { refused });
  await button(creating, COPY.createPeerCall.text).click();
  await expect.poll(() => pathOf(page)).toMatch(/^\/operate\/peer-calls\/[0-9a-f-]{36}$/);
  await expect(field(page, `${REVIEW_BOT.name} → ${COPILOT_NAME}`, 'State')).toHaveText(COPY.activePeer.text);
  await capture(page, 'peer-call-created', { refused });
  await A.context.close();
});

test('a context access list is added, never replaced by adding, and edited with its input kept', async ({ browser }) => {
  test.setTimeout(300_000);
  const { source } = runRecords(Date.now());
  const O = await openAs(browser, CONTEXT_ADMIN, '/operate/agents');
  const { page, refused } = O;
  const copilotId = await agentId(page, COPILOT_NAME);

  await page.goto('/govern/context');
  await expect(heading(page, COPY.contextHeading.text)).toBeVisible();
  const acl = page.getByRole('form', { name: COPY.addAcl.text });
  const purposes = acl.getByRole('textbox', { name: 'Purposes allowed', exact: true });
  const entry = { 'Source ID': source, 'Principals allowed': copilotId, 'Purposes allowed': JOURNEY_PURPOSE };
  await fillAll(acl, entry);
  await capture(page, 'context-acl-form', { refused });
  await button(acl, COPY.saveAcl.text).click();
  const saving = dialog(page, COPY.saveAclTitle.text);
  await expect(saving).toBeVisible();
  await capture(page, 'context-acl-dialog', { refused });
  await button(saving, COPY.saveAcl.text).click();
  await expect(notice(page, COPY.aclSaved.text)).toBeVisible();
  await expect(link(table(page, COPY.aclCaption.text), source)).toBeVisible();
  // The notice stays above the emptied form, for the next source.
  await expect(notice(page, COPY.aclSaved.text)).toBeVisible();
  await expect(purposes).toHaveValue('');
  await capture(page, 'context-acl-saved', { refused });

  // Adding a list for the same source is refused and changes nothing; what was typed stays.
  await fillAll(acl, { ...entry, 'Purposes allowed': 'journey.other' });
  await button(acl, COPY.saveAcl.text).click();
  await button(saving, COPY.saveAcl.text).click();
  await expect(page.getByRole('alert').filter({ hasText: COPY.aclExists.text })).toBeVisible();
  await expect(purposes).toHaveValue('journey.other');
  await capture(page, 'context-acl-exists', { refused });
  await link(page, COPY.openAcl.text).click();
  await expect(heading(page, COPY.sourceHeading.text)).toBeVisible();
  expect(pathOf(page)).toBe(`/govern/context/sources/${source}`);

  // The stored list is the first one. A refresh keeps what is being typed over it.
  const edit = page.getByRole('form', { name: COPY.editAcl.text });
  const typed = edit.getByRole('textbox', { name: 'Purposes allowed', exact: true });
  await expect(typed).toHaveValue(JOURNEY_PURPOSE);
  const both = `journey.other\n${JOURNEY_PURPOSE}`;
  await typed.fill(both);
  await refreshHere(page);
  await expect(typed).toHaveValue(both);
  await capture(page, 'context-acl-kept', { refused });
  await button(edit, COPY.saveAcl.text).click();
  const replacing = dialog(page, COPY.replaceAclTitle.text);
  await expect(replacing).toContainText(source);
  await capture(page, 'context-acl-replace-dialog', { refused });
  await button(replacing, COPY.saveAcl.text).click();
  await expect(notice(page, COPY.aclSaved.text)).toBeVisible();
  await page.reload();
  await expect(typed).toHaveValue(both);
  await capture(page, 'context-acl-replaced', { refused });

  await page.goto('/govern/context');
  await link(page, COPY.destinationsTab.text).click();
  const destination = page.getByRole('form', { name: COPY.registerDestination.text });
  await destination.getByRole('combobox', { name: 'Kind', exact: true }).selectOption({ label: 'Model' });
  await destination.getByRole('textbox', { name: 'Model or tool ID', exact: true }).fill(JOURNEY_DESTINATION);
  await button(destination, COPY.saveDestination.text).click();
  await button(dialog(page, COPY.saveDestinationTitle.text), COPY.saveDestination.text).click();
  const destinationRow = table(page, COPY.destinationsTab.text).locator('tbody tr').filter({ hasText: JOURNEY_DESTINATION });
  await expect(notice(page, COPY.destinationSaved.text).or(destinationRow).first()).toBeVisible({ timeout: 10_000 });
  await expect(destinationRow).toBeVisible();
  await capture(page, 'context-destination-saved', { refused });
  await O.context.close();
});

test('a catalogue listing is cloned', async ({ browser }) => {
  test.setTimeout(300_000);
  const { clone } = runRecords(Date.now());
  const A = await openAs(browser, GRANTOR, '/govern/marketplace');
  const { page, refused } = A;
  await expect(heading(page, COPY.marketplaceHeading.text)).toBeVisible();
  const listing = link(table(page, COPY.catalogue.text), REVIEW_BOT.name).first();
  await expect(listing).toBeVisible();
  await capture(page, 'marketplace-catalogue', { refused });
  await listing.click();
  await expect(heading(page, COPY.listingHeading.text)).toBeVisible();
  await expect(region(page, COPY.signedStatement.text)).toBeVisible();

  const form = page.getByRole('form', { name: COPY.cloneForm.text });
  await form.getByRole('textbox', { name: 'New agent name', exact: true }).fill(clone);
  await button(form, COPY.cloneListing.text).click();
  const cloning = dialog(page, COPY.cloneTitle.text);
  await expect(cloning).toBeVisible();
  await capture(page, 'listing-clone-dialog', { refused });
  await button(cloning, COPY.cloneListing.text).click();
  await expect(notice(page, COPY.listingCloned.text)).toBeVisible();
  await capture(page, 'listing-cloned', { refused });
  await link(page, COPY.openNewAgent.text).click();
  await expect.poll(() => pathOf(page)).toMatch(/^\/operate\/agents\//);
  await expect(region(page, clone)).toBeVisible();
  await A.context.close();
});

test('the sponsor grace period is changed', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, GRANTOR, '/govern/sponsor-policy');
  const { page, refused } = A;
  await expect(heading(page, COPY.sponsorHeading.text)).toBeVisible();
  await expect(region(page, COPY.gracePanel.text)).toBeVisible();
  const form = page.getByRole('form', { name: COPY.changeGrace.text });
  await form.getByRole('textbox', { name: 'Grace period (hours)', exact: true }).fill(String(JOURNEY_GRACE_HOURS));
  await button(form, COPY.saveGrace.text).click();
  const saving = dialog(page, COPY.graceTitle.text);
  await expect(saving).toBeVisible();
  await capture(page, 'sponsor-grace-dialog', { refused });
  await button(saving, COPY.saveGrace.text).click();
  await expect(notice(page, COPY.graceSaved.text)).toBeVisible();
  await expect(field(page, COPY.gracePanel.text, 'Grace period')).toHaveText(JOURNEY_GRACE_TEXT);
  await capture(page, 'sponsor-grace-saved', { refused });
  await A.context.close();
});
