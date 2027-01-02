import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, field, openAs, skipUsedUp } from './browser';
import {
  COPY, CR_CHECKER, DRAFT_ONLY, POLICY_MAKER, RECOVERY_WAIT_MS, TEMPLATE_TITLE, journeyOverlay, versionName, versionNumber,
} from './journey';

// Policies: an advisor suggestion goes into a draft; a draft is tested, published and rolled back by two people, which
// puts the seed's settings back in force; an agent owner drafts and tests but cannot propose.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
const link = (scope: Page | Locator, name: string) => scope.getByRole('link', { name, exact: true });
const pathOf = (page: Page) => new URL(page.url()).pathname;
const notice = (page: Page, text: string) => page.getByRole('status').filter({ hasText: text });
const versions = (page: Page) => page.getByRole('table', { name: COPY.publishedCaption.text, exact: true });
const versionRow = (page: Page, n: number) => versions(page).locator('tbody tr').filter({ has: link(page, versionName(n)) });

/** On the new-draft page, starts from the template. */
async function chooseTemplate(page: Page) {
  await expect(page.getByRole('heading', { level: 1, name: COPY.newDraftHeading.text })).toBeVisible();
  const form = region(page, COPY.newDraftHeading.text);
  await form.getByRole('combobox', { name: 'Start from', exact: true }).selectOption({ label: COPY.startTemplate.text });
  await form.getByRole('combobox', { name: 'Template', exact: true }).selectOption({ label: TEMPLATE_TITLE });
}

/** Creates the draft, fills its settings and saves them; returns the editor. */
async function createAndSave(page: Page) {
  await button(region(page, COPY.newDraftHeading.text), COPY.createDraft.text).click();
  await expect.poll(() => pathOf(page)).toMatch(/^\/govern\/policies\/drafts\/[0-9a-f-]{36}$/);
  await expect(page.getByRole('heading', { level: 1, name: COPY.draftHeading.text })).toBeVisible();
  const editor = region(page, 'Edit the draft');
  await editor.getByRole('textbox', { name: 'Settings', exact: true }).fill(journeyOverlay());
  await button(editor, COPY.saveDraft.text).click();
  await expect(notice(page, COPY.draftSaved.text)).toBeVisible();
  return editor;
}

/** With reloads, the versions table shows this version in force. */
async function expectInForce(page: Page, n: number) {
  await expect(async () => {
    await page.reload();
    await expect(versionRow(page, n)).toContainText(COPY.inForce.text, { timeout: 2_000 });
  }).toPass({ timeout: RECOVERY_WAIT_MS });
}

test('an advisor suggestion becomes a policy draft', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, POLICY_MAKER, '/govern/policies');
  const { page, refused } = A;
  await link(page, COPY.advisorTab.text).click();
  await expect(page.getByRole('heading', { level: 1, name: COPY.advisorHeading.text })).toBeVisible();
  const open = page.getByRole('table', { name: COPY.suggestionsCaption.text, exact: true }).locator('tbody tr')
    .filter({ has: page.getByRole('cell', { name: COPY.openSuggestion.text, exact: true }) });
  const paths = await open.getByRole('link').evaluateAll(links => links.map(found => found.getAttribute('href') ?? ''));
  await capture(page, 'advisor-suggestion', { refused });
  // Any open suggestion will do, but not every one can go into a draft.
  let ready = false;
  for (const path of paths) {
    await page.goto(path);
    await expect(page.getByRole('heading', { level: 1, name: 'Suggestion', exact: true })).toBeVisible();
    ready = await button(page, COPY.addToDraft.text).count() > 0;
    if (ready) break;
  }
  skipUsedUp('suggestion', !ready);
  await button(page, COPY.addToDraft.text).click();
  const adding = dialog(page, COPY.addTitle.text);
  await expect(adding).toBeVisible();
  await capture(page, 'advisor-add-dialog', { refused });
  await button(adding, COPY.addConfirm.text).click();
  const converted = notice(page, COPY.advisorConverted.text);
  await expect(converted).toBeVisible();
  // The refresh adds the record's own link to the draft; the notice stays beside it with the same link.
  await expect(page.locator('.ag-detail-field > dt:text-is("Policy draft") + dd')).toHaveText(COPY.openDraft.text);
  await expect(converted).toBeVisible();
  await capture(page, 'advisor-converted', { refused });
  await link(converted, COPY.openDraft.text).click();
  await expect(page.getByRole('heading', { level: 1, name: COPY.draftHeading.text })).toBeVisible();
  await A.context.close();
});

test('a policy is drafted, tested, published and rolled back by two people', async ({ browser }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, POLICY_MAKER, '/govern/policies');
  const { page, refused } = A;
  await link(page, COPY.versionsTab.text).click();
  const current = versions(page).locator('tbody tr').filter({ hasText: COPY.inForce.text });
  const v0 = versionNumber((await current.getByRole('link').first().textContent()) ?? '');
  expect(v0, 'the version in force').not.toBeNull();
  const v = v0 ?? 0;

  await link(page, COPY.draftsTab.text).click();
  await link(page, COPY.newDraft.text).click();
  await chooseTemplate(page);
  await capture(page, 'policy-new-draft', { refused });
  const editor = await createAndSave(page);
  await capture(page, 'policy-draft-saved', { refused });
  await button(editor, COPY.testDraft.text).click();
  await expect(notice(page, COPY.testsPassed.text)).toBeVisible();
  await expect(field(page, TEMPLATE_TITLE, 'Tests')).toHaveText(COPY.passed.text);
  await capture(page, 'policy-draft-tested', { refused });

  await button(page, COPY.propose.text).click();
  const proposing = dialog(page, COPY.proposeDraftTitle.text);
  await expect(proposing).toBeVisible();
  await capture(page, 'policy-propose-dialog', { refused });
  await button(proposing, COPY.propose.text).click();
  const proposed = notice(page, COPY.policyProposed.text);
  await expect(proposed).toBeVisible();
  const publishPath = (await link(proposed, COPY.openChange.text).getAttribute('href')) ?? '';
  expect(publishPath).toMatch(/^\/govern\/change-requests\/[0-9a-f-]{36}$/);
  await capture(page, 'policy-proposed', { refused });

  const M = await openAs(browser, CR_CHECKER, publishPath);
  await expect(region(M.page, COPY.policyChangeKind.text)).toBeVisible();
  await expect(field(M.page, COPY.whatChanges.text, 'Action')).toHaveText('Publish');
  await capture(M.page, 'change-request-policy', { refused: M.refused });
  await button(M.page, COPY.approve.text).click();
  await button(dialog(M.page, COPY.approveTitle.text), COPY.approve.text).click();
  await expect(M.page.getByText(COPY.crApproved.text)).toBeVisible();

  await page.goto('/govern/policies');
  await link(page, COPY.versionsTab.text).click();
  await expectInForce(page, v + 1);
  await link(versionRow(page, v + 1), versionName(v + 1)).click();
  await expect(page.getByRole('heading', { level: 1, name: versionName(v + 1) })).toBeVisible();
  await expect(field(page, COPY.publishedPanel.text, 'Signature')).toHaveText(COPY.signatureVerified.text);
  await capture(page, 'policy-version-current', { refused });

  await page.goto('/govern/policies');
  await link(page, COPY.versionsTab.text).click();
  await link(versionRow(page, v), versionName(v)).click();
  await button(page, COPY.rollback.text).click();
  const rolling = dialog(page, `Roll back to ${versionName(v)}?`);
  await expect(rolling).toBeVisible();
  await capture(page, 'policy-rollback-dialog', { refused });
  await button(rolling, COPY.proposeRollback.text).click();
  const rolled = notice(page, COPY.rollbackProposed.text);
  await expect(rolled).toBeVisible();
  const rollbackPath = (await link(rolled, COPY.openChange.text).getAttribute('href')) ?? '';
  expect(rollbackPath).toMatch(/^\/govern\/change-requests\/[0-9a-f-]{36}$/);
  await capture(page, 'policy-rollback-proposed', { refused });

  await M.page.goto(rollbackPath);
  await expect(field(M.page, COPY.whatChanges.text, 'Action')).toHaveText('Roll back');
  await expect(field(M.page, COPY.whatChanges.text, 'Restores version')).toContainText(String(v));
  await capture(M.page, 'change-request-rollback', { refused: M.refused });
  await button(M.page, COPY.approve.text).click();
  await button(dialog(M.page, COPY.approveTitle.text), COPY.approve.text).click();
  await expect(M.page.getByText(COPY.crApproved.text)).toBeVisible();

  // The rollback publishes the seed's settings again as the next version.
  await page.goto('/govern/policies');
  await link(page, COPY.versionsTab.text).click();
  await expectInForce(page, v + 2);

  await M.context.close();
  await A.context.close();
});

test('an agent owner drafts and tests but cannot propose', async ({ browser }) => {
  test.setTimeout(300_000);
  const T = await openAs(browser, DRAFT_ONLY, '/govern/policies/new');
  const { page, refused } = T;
  await chooseTemplate(page);
  const editor = await createAndSave(page);
  await button(editor, COPY.testDraft.text).click();
  await expect(notice(page, COPY.testsPassed.text)).toBeVisible();
  await expect(button(page, COPY.propose.text)).toHaveCount(0);
  await capture(page, 'policy-draft-agent-owner', { refused });
  await T.context.close();
});
