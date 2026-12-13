import { test, expect } from '@playwright/test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { CoverageBadge } from '../components/agents/CoverageBadge';
import fixtures from './fixtures/coverage-modes.json';

// Snapshot of the per-agent coverage badge for four registry modes of
// ui/lib/coverage/mapping.ts: hosted, attached,
// external, and discovered. Uses the recorded fixture only — the AGP agent
// registry HTTP API is not mounted in control-api yet, so
// this never hits a live registry endpoint.
const FORBIDDEN = ['hosted control', 'copilot control'];

for (const fixture of fixtures) {
  test(`${fixture.name}: coverage badge shows ${fixture.expected_percent}% and stays honest`, async ({ page }) => {
    const html = renderToStaticMarkup(
      createElement(CoverageBadge, {
        agent: {
          attachment_mode: fixture.attachment_mode,
          control_mode: fixture.control_mode,
          observation_traces: fixture.observation_traces,
        },
      }),
    );
    await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

    const bodyText = (await page.textContent('body')) ?? '';
    const lowerText = bodyText.toLowerCase();
    for (const phrase of FORBIDDEN) expect(lowerText).not.toContain(phrase);

    const badge = page.locator('.coverage-badge');
    await expect(badge).toHaveAttribute('data-status', fixture.expected_status);
    await expect(badge.locator('.coverage-badge__percent')).toHaveText(`${fixture.expected_percent}%`);
    await expect(badge.locator('[data-mode-label]')).toHaveAttribute('data-mode-label', fixture.expected_mode_label);

    if (fixture.attachment_mode === 'external') {
      await expect(badge).toContainText('Output-only observation');
    }
    if (fixture.attachment_mode === 'discovered') {
      await expect(badge).toContainText('Not covered');
    }
  });
}
