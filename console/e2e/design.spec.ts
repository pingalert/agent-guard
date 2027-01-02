import { type Browser, type Page, expect, test } from '@playwright/test';
import path from 'node:path';

// Screenshots of the design review page for the visual approval, in light and dark at two widths. The server runs
// with CONSOLE_DESIGN_PAGE=enabled; CONSOLE_SCREENSHOT_DIR names where the files go.
const WIDTHS = [1440, 1024];
const THEMES = ['light', 'dark'] as const;

async function openDesign(browser: Browser, theme: (typeof THEMES)[number], width: number) {
  const context = await browser.newContext({ colorScheme: theme, viewport: { width, height: 900 } });
  const page = await context.newPage();
  const refused: string[] = [];
  page.on('console', message => {
    if (/Content Security Policy|Refused to/i.test(message.text())) refused.push(message.text());
  });
  // An uncaught error (a refused eval among them) stops the page from going live; none is allowed.
  page.on('pageerror', error => refused.push(`page error: ${error.message}`));
  const response = await page.goto('/design');
  expect(response?.status()).toBe(200);
  await expect(page.getByRole('heading', { level: 1, name: 'Design system' })).toBeVisible();
  return { context, page, refused };
}

/** Nothing spills sideways: the page fits the viewport, cards hold their content, wide tables scroll in place. */
async function expectNoOverflow(page: Page, width: number) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth), 'page width').toBeLessThanOrEqual(width);
  const spilled = await page.evaluate(() => [...document.querySelectorAll('.ag-state, .ag-detail, .ag-design-card, .ag-toast')]
    .filter(el => el.scrollWidth > el.clientWidth).map(el => `${el.className}: ${el.textContent?.slice(0, 40) ?? ''}`));
  expect(spilled, 'boxes wider than their frame').toEqual([]);
  const clipped = await page.evaluate(() => [...document.querySelectorAll('.ag-table-wrap')]
    .filter(el => el.scrollWidth > el.clientWidth && !['auto', 'scroll'].includes(getComputedStyle(el).overflowX))
    .map(el => el.querySelector('caption')?.textContent ?? ''));
  expect(clipped, 'tables cut off instead of scrolling').toEqual([]);
}

for (const width of WIDTHS) {
  for (const theme of THEMES) {
    test(`design page in ${theme} at ${width}`, async ({ browser }) => {
      const dir = process.env.CONSOLE_SCREENSHOT_DIR;
      expect(dir, 'CONSOLE_SCREENSHOT_DIR').toBeTruthy();
      const { context, page, refused } = await openDesign(browser, theme, width);
      expect(await page.evaluate(() => document.documentElement.getAttribute('data-theme'))).toBeNull();
      await page.screenshot({ path: path.join(dir ?? '', `design-${theme}-${width}.png`), fullPage: true });
      await expectNoOverflow(page, width);
      expect(refused).toEqual([]);
      await context.close();
    });
  }
}

test('a stored theme choice overrides the browser preference', async ({ browser }) => {
  const light = await openDesign(browser, 'light', 1440);
  const lightBackground = await light.page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  // The sample confirm dialog is open on the page: focus moves into it once the page is live.
  await expect.poll(() => light.page.evaluate(() => document.activeElement?.closest('.ag-dialog') !== null)).toBe(true);
  expect(light.refused).toEqual([]);
  await light.context.close();
  const dark = await openDesign(browser, 'dark', 1440);
  const darkBackground = await dark.page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  expect(darkBackground).not.toBe(lightBackground);
  await dark.page.evaluate(() => localStorage.setItem('ag-console-theme', 'light'));
  await dark.page.reload();
  expect(await dark.page.evaluate(() => document.documentElement.getAttribute('data-theme'))).toBe('light');
  expect(await dark.page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe(lightBackground);
  expect(dark.refused).toEqual([]);
  await dark.context.close();
});
