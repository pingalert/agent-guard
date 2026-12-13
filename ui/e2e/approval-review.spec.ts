import { test, expect } from '@playwright/test';
import { dockerAvailable } from './support/docker';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { InboxList, toInboxItems } from '../components/approvals/InboxList';
import { fetchApprovalArguments } from '../lib/api/approval-arguments';
import type { ApprovalsTransport } from '../lib/api/approvals';
import base_fixture from './fixtures/hitl-refund-approve.json';

// final UI PR: the approval inbox's argument values. The related-gold
// panel left with the data plane.
//
// ApprovalReviewArgumentsLive drives the real approval stack, like approval-inbox.spec.ts:
// internal/modules/governance/hitl's TestMain (HITL_PLAYWRIGHT_BACKEND=1) serves the real
// approval HTTP, now including GET /v1/approvals/{id}/arguments, over real Postgres, Valkey,
// Temporal and the Tool Gateway. An approval is filed whose arguments carry one sentinel per
// secret-scan.v1 rule and one under a credential-named key; the inbox row rendered from the
// live response shows the plain values and none of the sentinels.

const repoRoot = path.resolve(__dirname, '..', '..');
const tenant = base_fixture.tenant_id;
let backend: ChildProcess | undefined;
let base = '';
let workDir = '';

const SENTINELS: Record<string, string> = {
  private_key_block: '-----BEGIN RSA PRIVATE ' + 'KEY-----\nMIIEsentinelPRIVATEKEYbody\n-----END RSA PRIVATE KEY-----',
  aws_access_key_id: 'AK' + 'IASENTINEL00000001',
  aws_secret_access_key: 'aws_secret_' + 'access_key=SENTINELabcdefghijklmnopqrstuvwxyz0123456789',
  github_token: 'gh' + 'p_SENTINELabcdefghijklmnopqrstuv',
  github_pat: 'github_' + 'pat_SENTINEL_abcdefghijklmnopqrst',
  slack_token: 'xo' + 'xb-SENTINEL-1234567890',
  stripe_key: 'sk_' + 'live_SENTINELabcdefgh',
  provider_api_key: 'sk' + '-SENTINELabcdefghijklmnopq',
  google_api_key: 'AI' + 'zaSENTINEL0123456789abcdefghijklmnopq',
  jwt: 'ey' + 'JSENTINELhdr.eyJSENTINELpay.SENTINELsig',
  bearer_token: 'Bear' + 'er SENTINELabcdefghijklmnop',
  basic_auth_header: 'Bas' + 'ic SENTINELdXNlcjpwYXNz',
  url_credentials: 'https://svc:' + 'SENTINELpw@db.example.com/x',
  credential_assignment: 'refresh_' + 'token=SENTINELvalue99',
};

function identity(principal: string, role: string, key?: string): Record<string, string> {
  const headers: Record<string, string> = { 'X-Test-Tenant': tenant, 'X-Test-Principal': principal, 'X-Test-Role': role };
  if (key) headers['Idempotency-Key'] = key;
  return headers;
}

test.describe.configure({ mode: 'serial' });

test.beforeAll(async () => {
  test.skip(!dockerAvailable(), 'HITL e2e needs Docker for the Go integration backend (testcontainers); start Docker and run the suite again');
  test.setTimeout(420_000);
  workDir = mkdtempSync(path.join(tmpdir(), 'hitl-review-e2e-'));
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

test('ApprovalReviewArgumentsLive', async ({ page }) => {
  test.setTimeout(180_000);
  const args: Record<string, unknown> = { refund_id: 'rf_review_7001', amount_minor: 4200, client_secret: 'SENTINELcredkeyvalue' };
  Object.entries(SENTINELS).forEach(([, value], i) => { args[`f${String(i + 1).padStart(2, '0')}`] = `value ${value}`; });
  const create = structuredClone(base_fixture.create) as { invocation: { arguments: unknown; envelope: { idempotency_key: string } } };
  create.invocation.arguments = args;
  create.invocation.envelope.idempotency_key = `refund-review-${Date.now()}`;
  const created = await fetch(base + '/v1/approvals', {
    method: 'POST', body: JSON.stringify(create),
    headers: { 'Content-Type': 'application/json', ...identity(base_fixture.requester_principal_id, 'agent-owner', `e2e-review-${Date.now()}`) },
  });
  expect(created.status).toBe(201);
  const id = ((await created.json()) as { id: string }).id;

  const alice: ApprovalsTransport = { base, headers: identity(base_fixture.approver_principal_id, 'admin') };
  const raw = await (await fetch(`${base}/v1/approvals/${id}/arguments`, { headers: alice.headers })).text();
  for (const value of [...Object.values(SENTINELS), 'SENTINEL']) expect(raw).not.toContain(value);
  const args_result = await fetchApprovalArguments(id, alice);
  expect(args_result.status).toBe('ok');
  if (args_result.status !== 'ok') return;
  expect(args_result.view.state).toBe('redacted');
  expect(args_result.view.redactedCount).toBe(Object.keys(SENTINELS).length + 1);

  const live = (await (await fetch(`${base}/v1/approvals?state=pending`, { headers: alice.headers })).json()) as { items: { id: string }[] };
  const items = toInboxItems(live);
  expect(items).not.toBeNull();
  const item = items!.find((candidate) => candidate.approval.id === id)!;
  expect(args_result.view.argsSha256).toBe(item.binding.argsSha256);
  const html = renderToStaticMarkup(createElement(InboxList, { items: [{ ...item, args: args_result }], transport: alice }));

  const requests: string[] = [];
  const consoleText: string[] = [];
  page.on('request', (request) => requests.push(request.url()));
  page.on('console', (message) => consoleText.push(message.text()));
  await page.setContent(`<!doctype html><html><body>${html}</body></html>`);
  const row = page.locator(`li.inbox-row[data-approval-id="${id}"]`);
  await expect(row.locator('[data-testid="args-binding"]')).toHaveCount(1);
  const values = row.locator('[data-testid="args-values"]');
  await expect(values).toHaveAttribute('data-state', 'redacted');
  await expect(values).toContainText('rf_review_7001');
  await expect(values).toContainText('4200');
  await expect(values.locator('[data-testid="args-redaction"]')).toContainText(`${Object.keys(SENTINELS).length + 1} values`);
  const content = await page.content();
  expect(content).not.toContain('SENTINEL');
  for (const text of consoleText) expect(text).not.toContain('SENTINEL');
  expect(requests.filter((url) => !url.startsWith('about:') && !url.startsWith('data:'))).toEqual([]);
});
