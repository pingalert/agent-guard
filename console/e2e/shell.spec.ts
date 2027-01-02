import { expect, test } from '@playwright/test';
import { COPY } from './journey';
import { signInAs } from './sign-in';

test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');

test('signed-out visit goes to sign-in and returns to the page', async ({ page }) => {
  await page.goto('/setup/people?kind=group');
  await signInAs(page, 'Avery Stone');
  await expect(page).toHaveURL('/setup/people?kind=group');
  await expect(page.getByRole('heading', { level: 1, name: COPY.people.text })).toBeVisible();
  await expect(page.getByRole('navigation', { name: 'Directory' }).getByRole('link', { name: 'Groups' }))
    .toHaveAttribute('aria-current', 'page');
});

test('a hostile return path lands on Home', async ({ page }) => {
  await page.goto('/auth/login?return=%2F%2Fevil.example');
  await signInAs(page, 'Avery Stone');
  await expect(page).toHaveURL('/');
  await expect(page.getByRole('heading', { name: COPY.homeHeading.text })).toBeVisible();
});
