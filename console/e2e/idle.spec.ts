import { type Page, expect, test } from '@playwright/test';
import { capture, expectSignIn, openAs, passiveSession } from './browser';
import { COPY, IDLE_WARNING_OFFSET_MS, PAST_EXPIRY_OFFSET_MS, forwardBy } from './journey';

// The idle warning, driven by moving the browser's clock while the server keeps its own.
test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

/** The server's idle expiry of the page's live session. */
async function idleExpiry(page: Page): Promise<string> {
  const session = await passiveSession(page);
  expect(session.status).toBe(200);
  return session.idleExpiresAt ?? '';
}

test('the idle warning keeps the page and only the server signs out', async ({ browser }) => {
  test.setTimeout(180_000);
  const A = await openAs(browser, 'Olivia Park', '/', async page => {
    await page.clock.install();
  });
  const { page, refused } = A;
  await expect(page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
  const s0 = await idleExpiry(page);

  await page.clock.fastForward(forwardBy(await page.evaluate(() => Date.now()), s0, IDLE_WARNING_OFFSET_MS));
  const warning = page.getByRole('status').filter({ hasText: COPY.idleText.text });
  await expect(warning).toBeVisible();
  const stay = warning.getByRole('button', { name: COPY.stay.text, exact: true });
  await expect(stay).toBeVisible();
  await capture(page, 'idle-warning', { refused });

  // Real time passes, so the server's sliding expiry can move on.
  await page.waitForTimeout(2_000);
  await stay.click();
  await expect.poll(async () => Date.parse(await idleExpiry(page))).toBeGreaterThan(Date.parse(s0));
  await expect(page).toHaveURL('/');

  // The browser clock runs ahead of the server: only the server's answer may sign the person out.
  const s1 = await idleExpiry(page);
  await page.clock.fastForward(forwardBy(await page.evaluate(() => Date.now()), s1, PAST_EXPIRY_OFFSET_MS));
  await page.waitForTimeout(5_000);
  await expect(page).toHaveURL('/');
  await expect(page.getByRole('heading', { name: COPY.loginHeading.text })).toHaveCount(0);
  expect((await passiveSession(page)).status).toBe(200);

  const B = await openAs(browser, 'Olivia Park', '/account');
  await B.page.getByRole('button', { name: COPY.everywhere.text, exact: true }).click();
  await B.page.getByRole('dialog', { name: COPY.everywhereTitle.text, exact: true })
    .getByRole('button', { name: COPY.everywhere.text, exact: true }).click();
  await expectSignIn(B.page);

  // The next poll hears the server say there is no session.
  await page.clock.fastForward('01:05');
  await expectSignIn(page);

  await B.context.close();
  await A.context.close();
});
