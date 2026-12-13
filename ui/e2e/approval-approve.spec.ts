import { test, expect } from '@playwright/test';
import { dockerAvailable } from './support/docker';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ApprovalRows } from '../components/approvals/ApproveDeny';
import { listApprovals, newDecisionKey, submitDecision, toApprovalRequest, type ApprovalsTransport, type Decision } from '../lib/api/approvals';
import fixture from './fixtures/hitl-refund-approve.json';

// DoD "Playwright approve path". The approval API is not mounted in
// cmd/control-api by this change (see ui/lib/api/approvals.ts), so the approve path is
// driven against the real approval stack instead of a recorded response:
// internal/modules/governance/hitl's TestMain (HITL_PLAYWRIGHT_BACKEND=1) serves the real
// approval HTTP handler over real Postgres 18.6, Valkey 9.1.2, the pinned Temporal Server
// 1.32.0 (HITLApprovalWorkflow on a P1 Supervisor worker) and the real Tool Gateway with
// the HITL ApprovalGate, seeded from ./fixtures/hitl-refund-approve.json. The caller
// identity on that harness comes from X-Test-* headers (harness only).
//
// The inbox rows and the Approve/Deny controls are the real ApprovalRows/ApproveDeny markup
// rendered from the live GET /v1/approvals response. A static render has no React client
// bundle (same constraint as ui/e2e/kill-recovery.spec.ts), so the spec binds each rendered
// button to the real submitDecision from ui/lib/api/approvals.ts through
// page.exposeFunction: a real browser click on the rendered Approve button posts the public
// approve HTTP. The spec then asserts the run resumed at the Tool Gateway (one execution),
// the one-shot token was consumed (use_count 1, token_state consumed) and a replay of the
// consumed token is 403 and executes nothing.

const repoRoot = path.resolve(__dirname, '..', '..');
const tenant = fixture.tenant_id;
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
  workDir = mkdtempSync(path.join(tmpdir(), 'hitl-e2e-'));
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

test('approve path: the inbox Approve button resumes the refused refund once at the gateway and consumes its one-shot token', async ({ page }) => {
  test.setTimeout(180_000);
  // The refund call the agent made is refused in the risk approve band, with no side effect.
  const refused = await harness('/test/refused-call', { method: 'POST' });
  expect(refused.body.status).toBe(fixture.expect.refused_status);
  expect(refused.body.body).toContain(fixture.expect.refused_code);
  const before = (await harness('/test/state')).body.executions as number;

  // The agent files the ApprovalRequest for exactly that invocation (201 pending).
  const created = await fetch(base + '/v1/approvals', {
    method: 'POST', body: JSON.stringify(fixture.create),
    headers: { 'Content-Type': 'application/json', ...identity(fixture.requester_principal_id, 'agent-owner', `e2e-create-${Date.now()}`) },
  });
  expect(created.status).toBe(201);
  const approval = toApprovalRequest(await created.json());
  expect(approval?.state).toBe(fixture.expect.created_state);
  const id = approval!.id;

  // Alice's inbox, rendered from the live list with the real components.
  const alice: ApprovalsTransport = { base, headers: identity(fixture.approver_principal_id, 'admin') };
  const inbox = await listApprovals(alice);
  expect(inbox.status).toBe('ok');
  const items = inbox.status === 'ok' ? inbox.items : [];
  expect(items.some((item) => item.id === id)).toBe(true);
  const html = renderToStaticMarkup(createElement(ApprovalRows, { items, transport: alice }));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);
  const row = page.locator(`tr[data-approval-id="${id}"]`);
  await expect(row).toHaveCount(1);
  await expect(row.locator('.approval-capability')).toContainText('payments.refund.execute');
  const bodyText = (await page.textContent('body')) ?? '';
  expect(bodyText).not.toContain('rf_1001'); // no arguments
  expect(bodyText).not.toContain('reversibility'); // no risk breakdown

  // Bind the rendered buttons to the real public-HTTP client (no client bundle in a static render).
  await page.exposeFunction('hitlDecide', async (approvalId: string, decision: Decision) => {
    const result = await submitDecision(alice, approvalId, decision, newDecisionKey(decision, approvalId));
    return result.status === 'ok' ? `Decided: ${result.approval.state}/${result.approval.resume_state}` : result.status;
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
  await row.locator('button[data-decision="approve"]').click();
  // The handler returns before the resume: approved, still waiting.
  await expect(row.locator('[data-testid="decision-status"]')).toHaveText(
    `Decided: ${fixture.expect.approved_state}/${fixture.expect.approved_resume_state_in_response}`);

  // The workflow resumes the call at the Tool Gateway; the token ends consumed.
  let final: any;
  await expect.poll(async () => {
    final = (await harness(`/v1/approvals/${id}`, { headers: identity(fixture.approver_principal_id, 'admin') })).body;
    return final.resume_state;
  }, { timeout: 90_000 }).toBe(fixture.expect.final_resume_state);
  expect(final.token_state).toBe(fixture.expect.final_token_state);
  const state = (await harness(`/test/state?approval=${id}`)).body;
  expect(state.executions - before).toBe(fixture.expect.executions_after_approve);
  expect(state.use_count).toBe('1');

  // Replaying the consumed token: 403, nothing executes.
  const replay = (await harness('/test/replay-token', { method: 'POST' })).body;
  expect(replay.status).toBe(fixture.expect.reuse_status);
  expect(replay.body).toContain(fixture.expect.reuse_code);
  expect((await harness('/test/state')).body.executions - before).toBe(fixture.expect.executions_after_approve);

  // Decisions are terminal, and the requester never decides its own call.
  expect((await submitDecision(alice, id, 'deny', newDecisionKey('deny', id))).status).toBe('already_decided');
  const requester: ApprovalsTransport = { base, headers: identity(fixture.requester_principal_id, 'agent-owner') };
  expect((await submitDecision(requester, id, 'approve', newDecisionKey('approve', id))).status).toBe('forbidden');
});

// pack-off: the approval API is not mounted in this control-api build (indistinguishable
// from agp.identity/exec.temporal off), so fetchApprovals() resolves 'not_entitled' and
// /approvals calls notFound(). As documented in ui/e2e/inventory.spec.ts, the loading.tsx
// Suspense boundary streams status 200 before notFound() resolves; this asserts the
// achievable properties: the browser resolves to the not-found UI and no approval data or
// control leaks.
test('pack-off: /approvals shows no requests or controls and resolves to the not-found page', async ({ page, request }) => {
  const response = await request.get('/approvals');
  const rawBody = await response.text();
  expect(rawBody).not.toContain('approval-row');
  expect(rawBody).not.toContain('data-decision');
  await page.goto('/approvals');
  await expect(page.getByText(/This page could not be found/)).toBeVisible();
  await expect(page.locator('button[data-decision]')).toHaveCount(0);
});
