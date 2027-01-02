import { type Locator, type Page, expect, test } from '@playwright/test';
import { capture, expectSignIn, field, openAs, passiveSession } from './browser';
import { COPY, firstOtherSession } from './journey';
import { signInAs } from './sign-in';

// My account: a person's own sessions, seen from two browsers.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

const button = (scope: Page | Locator, name: string) => scope.getByRole('button', { name, exact: true });
const dialog = (page: Page, name: string) => page.getByRole('dialog', { name, exact: true });

test('my account ends one session and signs out everywhere', async ({ browser }) => {
  test.setTimeout(180_000);
  const A = await openAs(browser, 'Avery Stone', '/account');
  const { page, refused } = A;
  await expect(page.getByRole('heading', { level: 1, name: COPY.accountHeading.text })).toBeVisible();
  const active = field(page, 'Sessions', COPY.activeSessions.text);
  await expect(active).toHaveText(/^\d+$/);
  const n0 = Number(await active.textContent());
  const B = await openAs(browser, 'Avery Stone', '/account');

  await page.reload();
  await expect(active).toHaveText(String(n0 + 1));
  const rows = page.getByRole('table', { name: 'Your sessions' }).locator('tbody tr');
  await expect(rows.filter({ hasText: COPY.thisSession.text })).toHaveCount(1);
  await capture(page, 'account-sessions', { refused });

  // The list is newest first, so the first session that is not this one is the second browser's.
  const current = (await rows.allTextContents()).map(text => text.includes(COPY.thisSession.text));
  const other = firstOtherSession(current);
  expect(other).toBeGreaterThanOrEqual(0);
  await button(rows.nth(other), 'End').click();
  const end = dialog(page, COPY.endTitle.text);
  await expect(end).toBeVisible();
  await capture(page, 'account-end-dialog', { refused });
  await button(end, COPY.endSession.text).click();
  await expect(active).toHaveText(String(n0));
  await B.page.reload();
  await expectSignIn(B.page);

  const revokeAll = '**/auth/sessions/revoke-all';
  await page.route(revokeAll, route => route.fulfill({ status: 503, contentType: 'application/json', body: '{}' }));
  await button(page, COPY.everywhere.text).click();
  const everywhere = dialog(page, COPY.everywhereTitle.text);
  await expect(everywhere).toBeVisible();
  await capture(page, 'account-everywhere-dialog', { refused });
  await button(everywhere, COPY.everywhere.text).click();
  await expect(page.getByRole('alert').filter({ hasText: COPY.everywhereFailed.text })).toBeVisible();
  await capture(page, 'account-everywhere-failed', { refused });
  await page.unroute(revokeAll);

  await button(page, COPY.everywhere.text).click();
  await button(everywhere, COPY.everywhere.text).click();
  await expectSignIn(page);
  expect((await passiveSession(page)).status).toBe(401);

  // Signing in again lands on the page asked for.
  await page.goto('/account');
  await signInAs(page, 'Avery Stone');
  await expect(page).toHaveURL('/account');

  await B.context.close();
  await A.context.close();
});
