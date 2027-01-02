import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, field, openAs } from './browser';
import {
  BOOTSTRAP_GROUP, COPY, OIDC_CLIENT_ID, OIDC_ISSUER, SCIM_GROUP, SCIM_PERSON, SCIM_URL, SETUP_GROUP, STALE_GROUP,
  missingStepsText, scimGroup, scimHeaders, scimUser,
} from './journey';

// A fresh local stack, from the first sign-in to finished setup. It finishes setup for good, so it runs first and a
// second run needs a new stack.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const region = (page: Page, name: string) => page.getByRole('region', { name, exact: true });
const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });
// The state badge in a step's header.
const stepState = (page: Page, step: string) => region(page, step).locator('.ag-detail-subtitle .ag-badge-label');

async function addRow(page: Page, row: { group: string; role: string }) {
  const editor = region(page, COPY.editor.text);
  await button(editor, COPY.addGroup.text).click();
  await editor.getByLabel(/^Group \d+$/).last().fill(row.group);
  await editor.getByLabel(/^Role for group \d+$/).last().selectOption(row.role);
}

async function arrived(page: Page, label: string): Promise<number> {
  const value = field(page, '2. Connect SCIM', label);
  await expect(value).toHaveText(/^\d+$/, { timeout: 15_000 });
  return Number(await value.textContent());
}

test('a bootstrap admin takes a fresh install to finished setup', async ({ browser, request }) => {
  test.setTimeout(300_000);
  const A = await openAs(browser, 'Avery Stone', '/');
  const { page, refused } = A;
  await expect(page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  await page.getByRole('link', { name: 'View checklist (4 pending)' }).click();
  await expect(page).toHaveURL('/setup/checklist');
  await expect(page.getByRole('heading', { level: 1, name: COPY.checklistHeading.text })).toBeVisible();
  await expect(page.getByText('Next: Confirm identity.')).toBeVisible();

  await expect(field(page, '1. Confirm identity', 'Groups')).toHaveText('admin');
  await expect(field(page, '1. Confirm identity', 'Name')).toHaveText('Avery Stone');
  await expect(stepState(page, '1. Confirm identity')).toHaveText('Pending');
  await expect(stepState(page, '4. Licence')).toHaveText('Done');
  await expect(button(region(page, '4. Licence'), 'Continue with the open-source edition')).toHaveCount(0);
  await capture(page, 'checklist-fresh', { refused });

  await button(region(page, 'Finish setup'), 'Finish setup').click();
  const finish = dialog(page, COPY.finishTitle.text);
  await expect(finish).toContainText('Organisation');
  await capture(page, 'checklist-finish-dialog', { refused });
  await button(finish, 'Finish setup').click();
  const missing = missingStepsText(['Confirm identity', 'Connect SCIM', 'Map groups to roles', 'Optional connections']);
  await expect(page.getByRole('alert').filter({ hasText: missing })).toBeVisible();
  await capture(page, 'checklist-missing-steps', { refused });

  const users = await arrived(page, COPY.usersArrived.text);
  const groups = await arrived(page, COPY.groupsArrived.text);
  await region(page, '2. Connect SCIM').getByRole('textbox', { name: 'Label', exact: true }).fill('journey-idp');
  await button(page, COPY.generateToken.text).click();
  await expect(page.getByRole('status').filter({ hasText: COPY.tokenShown.text })).toBeVisible();
  const code = region(page, COPY.tokenPanel.text).locator('code.ag-code').first();
  await expect(code).toBeVisible();
  const token = (await code.textContent()) ?? '';
  // Compared as booleans here and below, so a failure never prints the token.
  expect(token.length > 0, 'a token is shown').toBe(true);

  // Another step's write refreshes the page; the token must stay on screen.
  await button(region(page, '1. Confirm identity'), 'Mark done').click();
  await expect(stepState(page, '1. Confirm identity')).toHaveText('Done');
  expect((await code.textContent()) === token, 'the same token still shows').toBe(true);

  // A failed request's own message would hold the request headers, so it is replaced.
  const send = (resource: string, data: object) => request.post(`${SCIM_URL}/${resource}`, { headers: scimHeaders(token), data })
    .catch(() => { throw new Error(`the SCIM ${resource} request did not reach the control API`); });
  const user = await send('Users', scimUser(SCIM_PERSON));
  expect(user.status()).toBe(201);
  const { id: userId } = await user.json() as { id: string };
  const group = await send('Groups', scimGroup(SCIM_GROUP, userId));
  expect(group.status()).toBe(201);

  await expect.poll(async () => [
    await field(page, '2. Connect SCIM', COPY.usersArrived.text).textContent(),
    await field(page, '2. Connect SCIM', COPY.groupsArrived.text).textContent(),
  ], { timeout: 25_000 }).toEqual([String(users + 1), String(groups + 1)]);
  await capture(page, 'checklist-scim-token', { refused, mask: [code] });
  await button(page, COPY.tokenSaved.text).click();
  await expect(region(page, COPY.tokenPanel.text)).toHaveCount(0);
  await expect(page.getByRole('table', { name: 'SCIM tokens' }).getByRole('row').filter({ hasText: 'journey-idp' })).toContainText('Live');
  await button(region(page, '2. Connect SCIM'), 'Mark done').click();
  await expect(stepState(page, '2. Connect SCIM')).toHaveText('Done');

  // A second admin starts a draft on the first revision. The seeded mapping names no admin group, and a setup save
  // needs one, so the draft holds the setup row as well as its own.
  const P = await openAs(browser, 'Priya Nair', '/setup/roles');
  await expect(P.page.getByRole('heading', { level: 1, name: COPY.rolesHeading.text })).toBeVisible();
  await expect(region(P.page, 'Current mapping')).toContainText(`Revision 1: ${COPY.seededSource.text}`);
  await addRow(P.page, SETUP_GROUP);
  await addRow(P.page, STALE_GROUP);
  await capture(P.page, 'roles-setup-mode', { refused: P.refused });

  await addRow(page, SETUP_GROUP);
  await button(region(page, COPY.editor.text), COPY.saveMapping.text).click();
  const save = dialog(page, COPY.saveTitle.text);
  await expect(save).toContainText('1 added, 0 removed, 0 changed');
  await button(save, COPY.saveMapping.text).click();
  await expect(stepState(page, '3. Map groups to roles')).toHaveText('Done');

  const editor = region(P.page, COPY.editor.text);
  await button(editor, COPY.saveMapping.text).click();
  await button(dialog(P.page, COPY.saveTitle.text), COPY.saveMapping.text).click();
  await expect(P.page.getByRole('alert').filter({ hasText: COPY.staleText.text })).toBeVisible();
  await expect(button(editor, COPY.reloadMapping.text)).toBeVisible();
  await expect(editor.getByLabel(/^Group \d+$/).last()).toHaveValue(STALE_GROUP.group);
  await capture(P.page, 'roles-stale-save', { refused: P.refused });
  await button(editor, COPY.reloadMapping.text).click();
  await expect(region(P.page, 'Current mapping')).toContainText(`Revision 2: ${COPY.setupSource.text}`);
  // Against the new revision only the draft's own row is new: the setup row is already saved.
  await expect(editor.getByText('Changes: 1 added, 0 removed, 0 changed')).toBeVisible();
  await expect(editor.getByLabel(/^Group \d+$/).last()).toHaveValue(STALE_GROUP.group);

  const optional = region(page, '5. Optional connections');
  for (const [name, href] of [[COPY.connectorsNav.text, '/setup/connectors'], [COPY.eventsNav.text, '/setup/events']]) {
    await expect(optional.getByRole('link', { name, exact: true })).toHaveAttribute('href', href);
  }
  await capture(page, 'checklist-optional', { refused });
  await button(optional, 'Skip').click();
  await expect(stepState(page, '5. Optional connections')).toHaveText('Skipped');
  await expect(stepState(page, '4. Licence')).toHaveText('Done');
  await expect(page.getByText(COPY.readyText.text)).toBeVisible();
  await capture(page, 'checklist-ready', { refused });

  await button(region(page, 'Finish setup'), 'Finish setup').click();
  await button(dialog(page, COPY.finishTitle.text), 'Finish setup').click();
  await expect(page.getByRole('status').filter({ hasText: COPY.finishedToast.text })).toContainText('by you');
  await expect(button(page, 'Finish setup')).toHaveCount(0);
  await capture(page, 'checklist-finished', { refused });

  await P.page.goto('/setup/roles');
  await expect(button(P.page, COPY.proposeChange.text)).toBeVisible();
  await expect(button(P.page, COPY.saveMapping.text)).toHaveCount(0);
  await expect(P.page.getByText(COPY.setupModeNote.text)).toHaveCount(0);
  await capture(P.page, 'roles-after-finish', { refused: P.refused });

  await page.goto('/setup/identity');
  await expect(page.getByRole('heading', { level: 1, name: COPY.identityHeading.text })).toBeVisible();
  await expect(field(page, 'Sign-in', 'Issuer')).toHaveText(OIDC_ISSUER);
  await expect(field(page, 'Sign-in', 'Client ID')).toContainText(OIDC_CLIENT_ID);
  await expect(field(page, 'Sign-in', 'Bootstrap admin group')).toHaveText(BOOTSTRAP_GROUP);
  await expect(field(page, 'Sign-in', COPY.lastSignIn.text)).not.toHaveText(COPY.noneRecorded.text);
  await expect(field(page, 'Sign-in', COPY.lastScim.text)).not.toHaveText(COPY.noneRecorded.text);
  for (const check of ['Identity provider discovery', 'Groups claim', 'Bootstrap admin group', 'SCIM sync']) {
    await expect(field(page, 'Health checks', check)).toHaveText(COPY.passing.text);
  }

  await page.goto('/setup/people');
  await page.getByRole('row').filter({ hasText: SCIM_PERSON.userName }).getByRole('link').first().click();
  await expect(field(page, COPY.groupsAndRole.text, COPY.mappedRole.text)).toHaveText('operator');
  await expect(field(page, COPY.groupsAndRole.text, 'Basis')).toHaveText(COPY.mappingBasis.text);
  await expect(field(page, COPY.groupsAndRole.text, 'Groups').getByRole('listitem').filter({ hasText: /^operator$/ })).toBeVisible();

  await P.context.close();
  await A.context.close();
});
