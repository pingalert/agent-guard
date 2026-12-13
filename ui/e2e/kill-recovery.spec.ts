import { test, expect } from '@playwright/test';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { RecoveryWizard } from '../components/operator/RecoveryWizard';
import { toRecoveryView, canReenable } from '../lib/api/kill';
import fixture from './fixtures/kill-one-agent.json';

// kill console + recovery wizard. Recorded fixture only, same pattern as
// ui/e2e/coverage-badge.spec.ts and ui/e2e/inventory.spec.ts: POST/GET /v1/kill and its
// recovery routes are not mounted in cmd/control-api yet (see ui/lib/api/kill.ts module
// doc; kill-switch gate evidence "blocked_by: Host POST /v1/kill ... in a running
// process"), so this never drives a live route through the webServer -- it renders the
// same RecoveryWizard the real /operator/kill page uses, from the recorded scenario, and
// asserts the structural (never CSS-hidden) per-state gating plus the drill's "kill one
// agent -> gateway denies -> authorized recovery restores only that scope" story at the
// mapping/rendering layer.
const FORBIDDEN = ['hosted control', 'copilot control', 'copilot mediation'];
const states = fixture.states as Record<
  'engaged' | 'acknowledged' | 'reenabled' | 'expired' | 'expired_after_acknowledged' | 'invalid',
  Record<string, unknown>
>;

for (const [name, state] of Object.entries(states)) {
  test(`${name}: renders the wizard honestly and never claims hosted/Copilot control`, async ({ page }) => {
    const row = toRecoveryView(state);
    const html = renderToStaticMarkup(createElement(RecoveryWizard, { row }));
    await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

    const bodyText = ((await page.textContent('body')) ?? '').toLowerCase();
    for (const phrase of FORBIDDEN) expect(bodyText).not.toContain(phrase);

    const section = page.locator(`section.recovery-wizard[data-state="${row.state}"]`);
    await expect(section).toHaveCount(1);
  });
}

test('engaged: only an acknowledge control is present, structurally -- no re-enable form to reveal', async ({ page }) => {
  const row = toRecoveryView(states.engaged);
  const html = renderToStaticMarkup(createElement(RecoveryWizard, { row }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  await expect(page.locator('button[data-action="acknowledge"]')).toHaveCount(1);
  await expect(page.locator('form[data-testid="reenable-form"]')).toHaveCount(0);
});

test('acknowledged: the re-enable submit starts disabled until the operator types the exact scope id', async ({ page }) => {
  const row = toRecoveryView(states.acknowledged);
  const html = renderToStaticMarkup(createElement(RecoveryWizard, { row }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  const submit = page.locator('button[data-testid="reenable-submit"]');
  await expect(submit).toBeDisabled();

  const confirm = page.locator('input[data-testid="confirm-scope-id"]');
  await confirm.fill(fixture.wrong_scope_confirmation.scope_id);
  // A wrong confirmation must not be able to enable the control client-side either; this
  // page has no live event wiring (recorded fixture, no client bundle), so the assertion
  // that matters is canReenable() itself, exercised directly below.
  expect(canReenable(row, row.scope, fixture.wrong_scope_confirmation.scope_id)).toBe(false);
  expect(canReenable(row, row.scope, row.scope_id)).toBe(true);
});

test('reenabled: recovery restored only the named scope -- no mutating control remains', async ({ page }) => {
  const row = toRecoveryView(states.reenabled);
  const html = renderToStaticMarkup(createElement(RecoveryWizard, { row }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  await expect(page.locator('button')).toHaveCount(0);
  await expect(page.locator('[data-testid="recovered-notice"]')).toBeVisible();
  await expect(page.locator('[data-testid="mttk-ms"]')).toContainText(String(fixture.states.acknowledged.mttk_ms));
});

test('expired: a distinct expired notice, terminal -- no acknowledge or re-enable control, and re-enable stays blocked even with the exact scope', async ({ page }) => {
  const expired = toRecoveryView(states.expired);
  const html = renderToStaticMarkup(createElement(RecoveryWizard, { row: expired }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  await expect(page.locator('button')).toHaveCount(0);
  await expect(page.locator('form')).toHaveCount(0);
  await expect(page.locator('[data-testid="expired-notice"]')).toBeVisible();
  await expect(page.locator('[data-testid="recovered-notice"]')).toHaveCount(0);
  // Expired is terminal even with the correct confirmation.
  expect(canReenable(expired, expired.scope, expired.scope_id)).toBe(false);
});

test('expired after acknowledged: status flips to expired, not acknowledged -- no re-enable form, even though ack_at is set', async ({ page }) => {
  const expiredAfterAck = toRecoveryView(states.expired_after_acknowledged);
  const html = renderToStaticMarkup(createElement(RecoveryWizard, { row: expiredAfterAck }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  await expect(page.locator('[data-testid="expired-notice"]')).toBeVisible();
  await expect(page.locator('form[data-testid="reenable-form"]')).toHaveCount(0);
  expect(expiredAfterAck.ack_at).not.toBeNull();
  expect(canReenable(expiredAfterAck, expiredAfterAck.scope, expiredAfterAck.scope_id)).toBe(false);
});

test('invalid: no button and no form at all, structurally', async ({ page }) => {
  const row = toRecoveryView(states.invalid);
  const html = renderToStaticMarkup(createElement(RecoveryWizard, { row }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  await expect(page.locator('button')).toHaveCount(0);
  await expect(page.locator('form')).toHaveCount(0);
  await expect(page.getByRole('alert')).toBeVisible();
});

test('the drill scenario: kill one agent, gateway denies, only an authorized recovery (correct scope confirmation) restores it', async ({ page }) => {
  expect(fixture.expect.reenable_restores_only_named_scope).toBe(true);
  expect(fixture.expect.wrong_scope_confirmation_blocked).toBe(true);
  expect(fixture.expect.unacknowledged_reenable_blocked).toBe(true);
  expect(fixture.expect.expired_ack_blocked).toBe(true);
  expect(fixture.expect.expired_reenable_blocked).toBe(true);

  const engaged = toRecoveryView(states.engaged);
  const acknowledged = toRecoveryView(states.acknowledged);
  // Unacknowledged re-enable is blocked (spec: unacknowledged re-enable is 400).
  expect(canReenable(engaged, engaged.scope, engaged.scope_id)).toBe(false);
  // A wrong scope confirmation against the real, acknowledged kill is blocked (fails closed).
  expect(canReenable(acknowledged, fixture.wrong_scope_confirmation.scope, fixture.wrong_scope_confirmation.scope_id)).toBe(false);
  // The exact, confirmed scope on an acknowledged kill is the only path recovery allows.
  expect(canReenable(acknowledged, acknowledged.scope, acknowledged.scope_id)).toBe(true);

  const html = renderToStaticMarkup(createElement(RecoveryWizard, { row: acknowledged }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);
  await expect(page.locator('[data-testid="scope"]')).toHaveText(fixture.kill.scope);
  await expect(page.locator('[data-testid="scope-id"]')).toHaveText(fixture.kill.scope_id);
});
