import { test, expect } from '@playwright/test';
import { dockerAvailable } from './support/docker';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { InboxList, listInbox, toInboxItems } from '../components/approvals/InboxList';
import { newDecisionKey, submitDecision, type ApprovalsTransport, type Decision } from '../lib/api/approvals';
import base_fixture from './fixtures/hitl-refund-approve.json';
import fixture from './fixtures/hitl-inbox-redact.json';

// integration requirement "Playwright" (: args binding + risk
// breakdown; related gold waits on the server-API task). The approval API is not
// mounted in cmd/control-api (see ui/lib/api/approvals.ts), so, like
// ui/e2e/approval-approve.spec.ts, this drives the real approval stack:
// internal/modules/governance/hitl's TestMain (HITL_PLAYWRIGHT_BACKEND=1) serves the real
// approval HTTP over real Postgres, Valkey, Temporal and the Tool Gateway, seeded from
// hitl-refund-approve.json. Caller identity comes from X-Test-* headers (harness only).
//
// The review row is the real InboxList/ArgsDisplay/RiskBreakdown markup rendered from the
// live GET /v1/approvals response after hitl-inbox-redact.json's injected argument,
// envelope and credential fields were added to every live item (a server that later adds
// such data). The spec asserts the bound call and risk breakdown match the live request,
// that no sentinel or argument value reaches the page or the browser console, that the
// rendered page makes no network request at all (no model call, no gold read or write),
// and that the rendered Deny control decides the request through the public client.

const repoRoot = path.resolve(__dirname, '..', '..');
const tenant = base_fixture.tenant_id;
let backend: ChildProcess | undefined;
let base = '';
let workDir = '';

function identity(principal: string, role: string, key?: string): Record<string, string> {
  const headers: Record<string, string> = { 'X-Test-Tenant': tenant, 'X-Test-Principal': principal, 'X-Test-Role': role };
  if (key) headers['Idempotency-Key'] = key;
  return headers;
}

async function harness(pathname: string, init?: RequestInit): Promise<{ status: number; body: any }> {
  const response = await fetch(base + pathname, init);
  return { status: response.status, body: await response.json() };
}

test.describe.configure({ mode: 'serial' });

test.beforeAll(async () => {
  test.skip(!dockerAvailable(), 'HITL e2e needs Docker for the Go integration backend (testcontainers); start Docker and run the suite again');
  test.setTimeout(420_000);
  workDir = mkdtempSync(path.join(tmpdir(), 'hitl-inbox-e2e-'));
  const urlFile = path.join(workDir, 'backend-url');
  backend = spawn('go', ['test', '-tags=integration', '-count=1', '-run', '^$', './internal/modules/governance/hitl'], {
    cwd: repoRoot, env: { ...process.env, HITL_PLAYWRIGHT_BACKEND: '1', HITL_PLAYWRIGHT_URL_FILE: urlFile }, stdio: ['ignore', 'inherit', 'inherit'],
  });
  let exited = false;
  backend.on('exit', () => { exited = true; });
  const deadline = Date.now() + 400_000;
  while (!existsSync(urlFile) || readFileSync(urlFile, 'utf8') === '') {
    if (exited) throw new Error('the HITL approval backend exited before it was ready');
    if (Date.now() > deadline) throw new Error('the HITL approval backend did not start');
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  base = readFileSync(urlFile, 'utf8').trim();
});

test.afterAll(async () => {
  test.setTimeout(120_000);
  if (base) await fetch(base + '/test/shutdown', { method: 'POST' }).catch(() => undefined);
  if (backend && backend.exitCode === null) {
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => { backend?.kill('SIGTERM'); resolve(); }, 90_000);
      backend?.on('exit', () => { clearTimeout(timer); resolve(); });
    });
  }
  if (workDir) rmSync(workDir, { recursive: true, force: true });
});

test('review view: the live request shows its bound call and risk breakdown, never argument or secret values', async ({ page }) => {
  test.setTimeout(180_000);
  const refused = await harness('/test/refused-call', { method: 'POST' });
  expect(refused.body.status).toBe(base_fixture.expect.refused_status);

  const created = await fetch(base + '/v1/approvals', {
    method: 'POST', body: JSON.stringify(base_fixture.create),
    headers: { 'Content-Type': 'application/json', ...identity(base_fixture.requester_principal_id, 'agent-owner', `e2e-inbox-${Date.now()}`) },
  });
  expect(created.status).toBe(201);
  const id = ((await created.json()) as { id: string }).id;

  // The live wire item has exactly the recorded key set, so the unit fixture is bound to the server.
  const alice: ApprovalsTransport = { base, headers: identity(base_fixture.approver_principal_id, 'admin') };
  const live = (await harness('/v1/approvals?state=pending', { headers: alice.headers })).body as { items: Record<string, unknown>[] };
  const item = live.items.find((candidate) => candidate.id === id)!;
  expect(item).toBeTruthy();
  expect(Object.keys(item).sort()).toEqual(Object.keys(fixture.recorded_item).sort());
  expect(item.args_ref).toBe(`tenants/${tenant}/hitl/approvals/${id}/invocation.json`);
  expect(item.risk_score).toBe(fixture.expect.risk_score);
  expect(item.risk_breakdown).toEqual(base_fixture.create.risk_breakdown);

  // The real public client maps the live list as served.
  const listed = await listInbox(alice);
  expect(listed.status).toBe('ok');

  // A server that later adds argument, envelope or credential data next to every item.
  const injected = { items: live.items.map((raw) => ({ ...raw, ...fixture.injected })) };
  const items = toInboxItems(injected);
  expect(items).not.toBeNull();
  const html = renderToStaticMarkup(createElement(InboxList, { items: items!, transport: alice }));

  const requests: string[] = [];
  const consoleText: string[] = [];
  page.on('request', (request) => requests.push(request.url()));
  page.on('console', (message) => consoleText.push(message.text()));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);

  const row = page.locator(`li.inbox-row[data-approval-id="${id}"]`);
  await expect(row).toHaveCount(1);
  const binding = row.locator('[data-testid="args-binding"]');
  await expect(binding.locator('[data-field="args-sha256"]')).toHaveText(item.args_sha256 as string);
  await expect(binding.locator('[data-field="args-ref"]')).toHaveText(item.args_ref as string);
  await expect(binding.locator('[data-field="capability"]')).toHaveText(base_fixture.create.invocation.envelope.capability);
  await expect(binding.locator('[data-field="tool-version"]')).toHaveText(String(base_fixture.create.invocation.tool_version));
  await expect(binding.locator('[data-field="resource-id"]')).toHaveText(base_fixture.create.invocation.envelope.resource.id);
  await expect(binding.locator('[data-field="environment"]')).toHaveText(base_fixture.create.invocation.envelope.environment);
  await expect(binding.locator('[data-testid="args-withheld"]')).toBeVisible();

  const risk = row.locator('[data-testid="risk-breakdown"]');
  await expect(risk.locator('[data-testid="risk-score"]')).toHaveText(String(fixture.expect.risk_score));
  const factors = await risk.locator('tr[data-factor]').evaluateAll((rows) => rows.map((r) => [r.getAttribute('data-factor'), Number(r.getAttribute('data-points'))]));
  expect(factors).toEqual(base_fixture.create.risk_breakdown.map(({ factor, points }) => [factor, points]));
  for (const label of Object.values(fixture.expect.factor_labels)) await expect(risk).toContainText(label);
  await expect(risk.locator('[data-testid="risk-mismatch"]')).toHaveCount(0);

  const content = await page.content();
  for (const value of [...fixture.sentinels, ...fixture.expect.argument_values]) expect(content).not.toContain(value);
  expect(requests.filter((url) => !url.startsWith('about:') && !url.startsWith('data:'))).toEqual([]);

  // The rendered Deny control decides through the real public client (no client bundle in a static render).
  await page.exposeFunction('hitlDecide', async (approvalId: string, decision: Decision) => {
    const result = await submitDecision(alice, approvalId, decision, newDecisionKey(decision, approvalId));
    return result.status === 'ok' ? `Decided: ${result.approval.state}` : result.status;
  });
  await page.evaluate(() => {
    for (const button of Array.from(document.querySelectorAll<HTMLButtonElement>('button[data-decision]'))) {
      button.addEventListener('click', async () => {
        const status = button.closest('.approve-deny')!.querySelector('[data-testid="decision-status"]')!;
        status.textContent = await (window as unknown as { hitlDecide: (id: string, d: string) => Promise<string> })
          .hitlDecide(button.dataset.approvalId!, button.dataset.decision!);
      });
    }
  });
  await row.locator('button[data-decision="deny"]').click();
  await expect(row.locator('[data-testid="decision-status"]')).toHaveText(`Decided: ${fixture.expect.denied_state}`);
  const after = (await harness(`/v1/approvals/${id}`, { headers: alice.headers })).body;
  expect(after.state).toBe(fixture.expect.denied_state);
  expect(after.token_state).toBe('none');

  for (const text of consoleText) for (const value of fixture.sentinels) expect(text).not.toContain(value);
  const finalContent = await page.content();
  for (const value of fixture.sentinels) expect(finalContent).not.toContain(value);
});

test('an allowlisted field carrying a secret-shaped value makes the live list unverifiable, never rendered', async () => {
  const live = (await harness('/v1/approvals', { headers: identity(base_fixture.approver_principal_id, 'admin') })).body as { items: Record<string, unknown>[] };
  expect(live.items.length).toBeGreaterThan(0);
  expect(toInboxItems(live)).not.toBeNull();
  for (const { field, value } of fixture.smuggled) {
    expect(toInboxItems({ items: live.items.map((raw) => ({ ...raw, [field]: value })) }), field).toBeNull();
  }
});

// pack-off: the approval API is not mounted in this control-api build (indistinguishable
// from agp.identity/exec.temporal off), so fetchInbox() resolves 'not_entitled' and
// /approvals/inbox calls notFound(). As ui/e2e/approval-approve.spec.ts documents, the
// loading.tsx Suspense boundary streams 200 before notFound() resolves; this asserts the
// browser resolves to the not-found UI and no inbox data or control leaks.
test('pack-off: /approvals/inbox shows no requests or controls and resolves to the not-found page', async ({ page, request }) => {
  const response = await request.get('/approvals/inbox');
  const rawBody = await response.text();
  for (const marker of ['inbox-row', 'args-binding', 'risk-breakdown', 'data-decision']) expect(rawBody).not.toContain(marker);
  await page.goto('/approvals/inbox');
  await expect(page.getByText(/This page could not be found/)).toBeVisible();
  await expect(page.locator('[data-testid="args-binding"], [data-testid="risk-breakdown"], button[data-decision]')).toHaveCount(0);
});
