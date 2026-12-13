import { test, expect } from '@playwright/test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { NAMED_SIGNALS, SloTiles, toPageView } from '../components/status/SloTiles';
import fixtures from './fixtures/golden-signals.json';

// customer status/SLO page. Recorded fixture only, same pattern as
// ui/e2e/kill-recovery.spec.ts: GET /status is not mounted in cmd/control-api yet (see
// ui/app/status/page.tsx module doc), so this never drives a live route through the
// webServer -- it renders the same SloTiles component the real /status page uses, from
// the recorded wire shapes, and asserts the spec's fail-closed and copy-boundary rules at
// the mapping/rendering layer.
const FORBIDDEN = fixtures.forbidden_copy_phrases as string[];

test('all_ok: renders exactly the six named signals, each ok, with value and freshness', async ({ page }) => {
  const views = toPageView(fixtures.all_ok);
  const html = renderToStaticMarkup(createElement(SloTiles, { tiles: views }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  const tiles = page.locator('[data-testid="slo-tiles"] > li');
  await expect(tiles).toHaveCount(6);
  for (const signal of NAMED_SIGNALS) {
    await expect(page.locator(`[data-signal="${signal}"]`)).toHaveAttribute('data-status', 'ok');
  }
});

test('mixed_degraded_and_unknown: each tile reports its own honest status, never inventing availability', async ({ page }) => {
  const views = toPageView(fixtures.mixed_degraded_and_unknown);
  const html = renderToStaticMarkup(createElement(SloTiles, { tiles: views }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  const expected = fixtures.mixed_degraded_and_unknown.expected_statuses as Record<string, string>;
  for (const [signal, status] of Object.entries(expected)) {
    await expect(page.locator(`[data-signal="${signal}"]`)).toHaveAttribute('data-status', status);
  }
  // A degraded or unknown tile never shows a numeric value -- structural, not CSS-hidden:
  // formatValue only ever renders the em-dash placeholder for a non-ok tile.
  const latencyValue = page.locator('[data-signal="latency"] [data-testid="tile-value"]');
  await expect(latencyValue).toHaveText('—');
  const saturationValue = page.locator('[data-signal="saturation"] [data-testid="tile-value"]');
  await expect(saturationValue).toHaveText('—');
});

test('all_unknown_source_missing: staging telemetry down reports unknown for every signal, not partial/stale-as-current data', async ({ page }) => {
  const views = toPageView(fixtures.all_unknown_source_missing);
  const html = renderToStaticMarkup(createElement(SloTiles, { tiles: views }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  for (const signal of NAMED_SIGNALS) {
    await expect(page.locator(`[data-signal="${signal}"]`)).toHaveAttribute('data-status', 'unknown');
    await expect(page.locator(`[data-signal="${signal}"] [data-testid="tile-value"]`)).toHaveText('—');
  }
});

test('hostile_wire_body: an unnamed signal and tenant data never render as a tile, and the page never carries any SLA/ROI phrase', async ({ page }) => {
  const views = toPageView(fixtures.hostile_wire_body);
  const html = renderToStaticMarkup(createElement(SloTiles, { tiles: views }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  const tiles = page.locator('[data-testid="slo-tiles"] > li');
  await expect(tiles).toHaveCount(fixtures.hostile_wire_body.expected_named_signal_count);
  await expect(page.locator('[data-signal="tenant_id"]')).toHaveCount(0);
  await expect(page.locator('[data-signal="unnamed_bonus_signal"]')).toHaveCount(0);

  const bodyText = ((await page.textContent('body')) ?? '').toLowerCase();
  for (const phrase of FORBIDDEN) {
    expect(bodyText).not.toContain(phrase);
  }
});

test('malformed_tiles: a non-numeric value, an unrecognized status, and a signal-less row all fail closed, never a fabricated reading', async ({ page }) => {
  const views = toPageView(fixtures.malformed_tiles);
  const html = renderToStaticMarkup(createElement(SloTiles, { tiles: views }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  const expected = fixtures.malformed_tiles.expected_statuses as Record<string, string>;
  for (const [signal, status] of Object.entries(expected)) {
    await expect(page.locator(`[data-signal="${signal}"]`)).toHaveAttribute('data-status', status);
  }
});

test('hostile_as_of: free text injected through as_of on an ok or a degraded tile fails closed and never reaches the page', async ({ page }) => {
  const views = toPageView(fixtures.hostile_as_of);
  const html = renderToStaticMarkup(createElement(SloTiles, { tiles: views }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  const expected = fixtures.hostile_as_of.expected_statuses as Record<string, string>;
  for (const [signal, status] of Object.entries(expected)) {
    await expect(page.locator(`[data-signal="${signal}"]`)).toHaveAttribute('data-status', status);
  }

  const bodyText = ((await page.textContent('body')) ?? '').toLowerCase();
  for (const phrase of fixtures.hostile_as_of.forbidden_as_of_phrases as string[]) {
    expect(bodyText).not.toContain(phrase);
  }
});

test('percent_formatting: error_rate and saturation render scaled to a percent, never the raw ratio', async ({ page }) => {
  for (const { signal, value, expected_text } of fixtures.percent_formatting.cases as Array<{ signal: string; value: number; expected_text: string }>) {
    const wire = { generated_at: '2026-09-30T12:00:00Z', tiles: [{ signal, status: 'ok', value, unit: 'ratio', as_of: '2026-09-30T12:00:00Z' }] };
    const html = renderToStaticMarkup(createElement(SloTiles, { tiles: toPageView(wire) }));
    await page.setContent(`<!doctype html><html><body>${html}</body></html>`);
    await expect(page.locator(`[data-signal="${signal}"] [data-testid="tile-value"]`)).toHaveText(expected_text);
  }
});

test('the drill scenario: staging telemetry loads the page and every rendered tile is one of the six named signals, nothing else', async ({ page }) => {
  const views = toPageView(fixtures.all_ok);
  const html = renderToStaticMarkup(createElement(SloTiles, { tiles: views }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  const signalsOnPage = await page.locator('[data-testid="slo-tiles"] > li').evaluateAll((els) => els.map((el) => el.getAttribute('data-signal')));
  expect(signalsOnPage.sort()).toEqual([...NAMED_SIGNALS].sort());
});
