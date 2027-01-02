import { type Browser, type BrowserContext, type Locator, type Page, type Request, expect, test } from '@playwright/test';
import { appendFileSync } from 'node:fs';
import path from 'node:path';
import {
  COPY, GAP_SELECTOR, PHONE_WIDTH, RECOVERY_WAIT_MS, type ReadEvent, type ScreenName, THEMES, USED_UP, minGap, readsSettled, shotName, usedUp, widthsOf,
} from './journey';
import { type Persona, signInAs } from './sign-in';

// The browser helpers of the journeys on the local stack.

export type Opened = { context: BrowserContext; page: Page; refused: string[] };

/** What the page's content security policy refuses and its uncaught errors, from now on. Every page needs its own. */
export function watchRefused(page: Page): string[] {
  const refused: string[] = [];
  page.on('console', message => {
    if (/Content Security Policy|Refused to/i.test(message.text())) refused.push(message.text());
  });
  // An uncaught error (a refused eval among them) stops the page from going live; none is allowed.
  page.on('pageerror', error => refused.push(`page error: ${error.message}`));
  return refused;
}

/** Skips the rest of a journey whose story record an earlier run used up; on a fresh stack that is a failure. */
export function skipUsedUp(key: keyof typeof USED_UP, gone: boolean): void {
  test.skip(usedUp(key, gone), USED_UP[key]);
}

/** A new browser context signed in as the person, on the page asked for. */
export async function openAs(browser: Browser, person: Persona, path: string, before?: (page: Page) => Promise<void>): Promise<Opened> {
  const context = await browser.newContext({ colorScheme: 'light', viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();
  const refused = watchRefused(page);
  await before?.(page);
  await page.goto(path);
  await signInAs(page, person);
  await expect(page).toHaveURL(path);
  return { context, page, refused };
}

/** Nothing spills sideways: the page fits the viewport, cards hold their content, wide tables scroll in place. */
async function expectNoOverflow(page: Page, width: number, where: string) {
  expect.soft(await page.evaluate(() => document.documentElement.scrollWidth), `${where}: page width`).toBeLessThanOrEqual(width);
  const spilled = await page.evaluate(() => [...document.querySelectorAll('.ag-state, .ag-detail, .ag-design-card, .ag-toast')]
    .filter(el => el.scrollWidth > el.clientWidth).map(el => `${el.className}: ${el.textContent?.slice(0, 40) ?? ''}`));
  expect.soft(spilled, `${where}: boxes wider than their frame`).toEqual([]);
  const clipped = await page.evaluate(() => [...document.querySelectorAll('.ag-table-wrap')]
    .filter(el => el.scrollWidth > el.clientWidth && !['auto', 'scroll'].includes(getComputedStyle(el).overflowX))
    .map(el => el.querySelector('caption')?.textContent ?? ''));
  expect.soft(clipped, `${where}: tables cut off instead of scrolling`).toEqual([]);
}

/**
 * Screenshots of one screen at each of its widths in each theme, and its smallest gap between stacked blocks. The console
 * has no phone layout, so at a phone's width the width of the page is written down and not asserted.
 */
export async function capture(page: Page, name: ScreenName, opts: { mask?: Locator[]; refused?: string[] } = {}): Promise<void> {
  const dir = process.env.CONSOLE_SCREENSHOT_DIR;
  expect(dir, 'CONSOLE_SCREENSHOT_DIR').toBeTruthy();
  for (const width of widthsOf(name)) {
    for (const theme of THEMES) {
      await page.setViewportSize({ width, height: 900 });
      await page.emulateMedia({ colorScheme: theme });
      await page.screenshot({ path: path.join(dir ?? '', shotName(name, theme, width)), fullPage: true, animations: 'disabled', mask: opts.mask });
      if (width !== PHONE_WIDTH) await expectNoOverflow(page, width, `${name} ${theme} ${width}`);
      else if (theme === THEMES[0]) {
        const wide = await page.evaluate(() => document.documentElement.scrollWidth);
        appendFileSync(path.join(dir ?? '', 'phone-widths.txt'), `${name} ${wide}\n`);
      }
    }
  }
  const boxes: { y: number; height: number }[] = [];
  for (const block of await page.locator(GAP_SELECTOR).all()) {
    const box = await block.boundingBox();
    if (box) boxes.push(box);
  }
  appendFileSync(path.join(dir ?? '', 'panel-gaps.txt'), `${name} ${minGap(boxes) ?? 'none'}\n`);
  if (opts.refused) expect.soft(opts.refused, `${name}: refused by the content security policy, or a page error`).toEqual([]);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ colorScheme: 'light' });
}

/** The value of one labelled field of a detail panel. */
export function field(scope: Page | Locator, panel: string, label: string): Locator {
  return scope.getByRole('region', { name: panel, exact: true })
    .locator(`.ag-detail-field > dt:text-is(${JSON.stringify(label)}) + dd`);
}

/** A form's fields as an attentive person fills them: each text box by its label. */
export async function fillAll(form: Locator, values: Readonly<Record<string, string>>): Promise<void> {
  for (const [label, value] of Object.entries(values)) await form.getByRole('textbox', { name: label, exact: true }).fill(value);
}

/** Presses the page's own Refresh and waits until every read begun since then has ended, whether it ends as finished or as failed. */
export async function refreshHere(page: Page): Promise<void> {
  const events: ReadEvent[] = [];
  const note = (type: ReadEvent['type']) => (request: Request) => { events.push({ type, id: request, rsc: request.headers().rsc === '1' }); };
  const [begun, finished, failed] = [note('request'), note('requestfinished'), note('requestfailed')];
  page.on('request', begun);
  page.on('requestfinished', finished);
  page.on('requestfailed', failed);
  try {
    await page.getByRole('button', { name: COPY.refresh.text, exact: true }).click();
    await expect.poll(() => readsSettled(events), { message: 'after Refresh, the page reads again and every read has ended', timeout: 15_000 }).toBe(true);
  } finally {
    page.off('request', begun);
    page.off('requestfinished', finished);
    page.off('requestfailed', failed);
  }
  // The page draws what it read a moment after the answer has arrived.
  await page.waitForTimeout(500);
}

/** The notice of a write is still there after the page has read everything again. */
export async function expectStays(page: Page, shown: Locator): Promise<void> {
  await expect(shown).toBeVisible();
  await refreshHere(page);
  await expect(shown).toBeVisible();
}

/** The page the notice of a filed request links to. */
export async function requestPath(notice: Locator): Promise<string> {
  const path = (await notice.getByRole('link', { name: COPY.viewChange.text, exact: true }).getAttribute('href')) ?? '';
  expect(path).toMatch(/^\/govern\/change-requests\/[0-9a-f-]{36}$/);
  return path;
}

/**
 * On a change request's page: approves it, and waits until the change is applied, which a worker does a moment later. The
 * page is reloaded, so nothing typed may be on it. Every approved request has a Result, but it reads Applied only when the
 * approval is carried out: so for a tool class, tool attributes and a trusted issuer, the kinds approved here. A
 * break-glass grant reads Recorded and must not be approved through this.
 */
export async function approveHere(page: Page, kind: string): Promise<void> {
  await page.getByRole('button', { name: COPY.approve.text, exact: true }).click();
  await page.getByRole('dialog', { name: COPY.approveTitle.text, exact: true }).getByRole('button', { name: COPY.approve.text, exact: true }).click();
  await expect(page.getByRole('status').filter({ hasText: COPY.crApproved.text })).toBeVisible();
  await expect(field(page, kind, 'State')).toHaveText(COPY.approvedState.text);
  await expect(async () => {
    await page.reload();
    await expect(field(page, kind, 'Result')).toHaveText(COPY.applied.text, { timeout: 2_000 });
  }).toPass({ timeout: RECOVERY_WAIT_MS });
}

/** The session as the server holds it, read without extending it. */
export async function passiveSession(page: Page): Promise<{ status: number; idleExpiresAt: string | null }> {
  const response = await page.request.get('/auth/session', { headers: { 'X-AG-Passive': '1', Accept: 'application/json' } });
  const body = response.ok() ? await response.json() as { idle_expires_at?: unknown } : null;
  return { status: response.status(), idleExpiresAt: typeof body?.idle_expires_at === 'string' ? body.idle_expires_at : null };
}

export async function expectSignIn(page: Page): Promise<void> {
  await expect(page.getByRole('heading', { name: COPY.loginHeading.text })).toBeVisible({ timeout: 15_000 });
}

/** The link texts under one area of the rail. */
export async function railChildren(page: Page, area: string): Promise<string[]> {
  return page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: area, exact: true })
    .locator('xpath=following-sibling::ul/li/a').allTextContents();
}
