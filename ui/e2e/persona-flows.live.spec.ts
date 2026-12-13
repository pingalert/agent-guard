import { test, expect, type Browser, type BrowserContext, type Locator, type Page } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import path from 'node:path';

// The persona demo flows (ui/demos/*.md), walked against the live local demo. Runs only with
// PLAYWRIGHT_LIVE=1 from playwright.live.config.ts against the stack started by
// deploy/local/demo/up.sh (http://localhost:3000, signed in through the OIDC mock's login page).
// One test per flow; each asserts what the flow's steps say you see and writes the screenshots the
// flow embeds to ui/demos/screenshots/<persona>-<n>.png. Every action here is repeatable: the
// demo agent's runs, approvals and kills are new ones each time, and the governance changes restate
// values already in force, so the seeded story stays usable for the next run.

test.describe.configure({ mode: 'serial' });

const LIVE = process.env.PLAYWRIGHT_LIVE === '1';
const BASE = process.env.PLAYWRIGHT_LIVE_URL ?? 'http://localhost:3000';
const SHOTS = path.resolve(__dirname, '../demos/screenshots');
// A page's main region once loaded (a loading boundary renders its own busy main first).
const MAIN = 'main:not([aria-busy="true"])';

type Person = 'Avery Stone' | 'Priya Nair' | 'Olivia Park' | 'Sam Okafor' | 'Jordan Vale' | 'Morgan Ellis' | 'Taylor Reed' | 'Noah Lindqvist';
type AgentAnswer = { status: string; scenario: string | null; run_id: string | null; approval_id: string | null; agent_id: string | null; error: string | null };

const contexts: BrowserContext[] = [];
const REFUSED_CHECKER = 'Approve refused (403): Your role is not allowed on this side of the maker-checker pair for this kind (conflicting_roles).';

test.afterEach(async () => {
  while (contexts.length) await contexts.pop()?.close();
});

/** A new browser context signed in as one seeded person through the OIDC mock's login page. */
async function signIn(browser: Browser, who: Person): Promise<Page> {
  const context = await browser.newContext({ baseURL: BASE, viewport: { width: 1440, height: 900 } });
  contexts.push(context);
  const page = await context.newPage();
  await page.goto('/login');
  await page.getByRole('link', { name: /Sign in/ }).click();
  await page.getByRole('button', { name: new RegExp(`^${who}`) }).first().click();
  await page.waitForURL((url) => url.origin === new URL(BASE).origin && url.pathname === '/');
  await expect(page.getByRole('heading', { name: /Build with clear boundaries/ })).toBeVisible();
  return page;
}

/** A viewport screenshot with target scrolled into view (the docs embed these). */
async function shot(page: Page, name: string, target?: Locator) {
  mkdirSync(SHOTS, { recursive: true });
  if (target) await target.scrollIntoViewIfNeeded();
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`) });
}

async function agentState(page: Page): Promise<AgentAnswer> {
  const response = await page.request.get('/demo/agent');
  return (await response.json()) as AgentAnswer;
}

/** Waits until the demo agent is free (an earlier run may still be finishing). */
async function waitAgentReady(page: Page) {
  await expect.poll(async () => (await agentState(page)).status, { timeout: 90_000, intervals: [2_000] }).toBe('ready');
}

/** Starts one scenario from the Run the demo agent panel and returns the run id it shows. */
async function startScenario(page: Page, label: string): Promise<string> {
  await page.goto('/agents/runs');
  const panel = page.getByTestId('demo-agent-panel');
  await expect(panel).toHaveAttribute('data-state', 'ready', { timeout: 20_000 });
  await panel.getByRole('button', { name: label, exact: true }).click();
  const started = page.getByTestId('demo-agent-started');
  await expect(started).toContainText(`Started: ${label}`);
  const href = await started.getByTestId('demo-agent-run-link').getAttribute('href');
  return decodeURIComponent((href ?? '').split('/').pop() ?? '');
}

/** The run's timeline page, reloaded until its state reads `state`. */
async function timelineUntil(page: Page, runId: string, state: string) {
  await expect.poll(async () => {
    await page.goto(`/agents/runs/${runId}`);
    await page.getByRole('heading', { name: 'Run timeline' }).waitFor();
    return page.locator(MAIN).first().innerText();
  }, { timeout: 90_000, intervals: [3_000] }).toMatch(new RegExp(`State\\s+${state}`));
}

async function agentId(page: Page, name: string): Promise<string> {
  const body = await (await page.request.get('/v1/agents')).json() as { items: { id: string; name?: string; display_name?: string }[] };
  const agent = body.items.find((a) => (a.name ?? a.display_name) === name);
  expect(agent, name).toBeTruthy();
  return agent!.id;
}

/** The home page's card for a workspace. */
function homeCard(page: Page, label: string): Locator {
  return page.locator(`${MAIN} a`).filter({ has: page.locator('strong', { hasText: new RegExp(`^${label}$`) }) });
}

async function proposeChange(page: Page, kind: string, fields: Record<string, string>): Promise<string> {
  await page.goto('/governance/change-requests');
  const form = page.getByTestId('change-request-form');
  await form.getByLabel('Kind').selectOption(kind);
  for (const [label, value] of Object.entries(fields)) {
    const field = form.getByLabel(label, { exact: true });
    if (await field.evaluate((el) => el.tagName === 'SELECT')) await field.selectOption(value);
    else await field.fill(value);
  }
  await form.getByRole('button', { name: 'Propose change' }).click();
  const outcome = form.getByTestId('action-outcome');
  await expect(outcome).toContainText('Proposed: change request');
  return (await outcome.locator('code').first().innerText()).trim();
}

async function openChange(page: Page, id: string) {
  // No #detail: a goto to the same URL with a hash would not reload the page.
  await page.goto(`/governance/change-requests?id=${id}`);
  await expect(page.getByTestId('change-request-detail')).toBeVisible();
}

test('platform admin: run the agent, approve a held call, two-person risk change', async ({ browser }) => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  test.setTimeout(240_000);
  const avery = await signIn(browser, 'Avery Stone');

  // 1. Home: every workspace, none marked no access.
  for (const label of ['Agent inventory', 'Agent runs', 'Approval inbox', 'Risk context', 'Audit trail', 'Kill switch']) {
    await expect(homeCard(avery, label)).toBeVisible();
    await expect(homeCard(avery, label)).not.toContainText(/no access/i);
  }
  await shot(avery, 'platform-admin-1');

  // 2. Agent inventory: three agents; the discovered one is observe only.
  await avery.goto('/agents/inventory');
  await expect(avery.getByText('Support Copilot', { exact: true })).toBeVisible();
  await expect(avery.getByText('Discovered, not registered. Observe only.')).toBeVisible();

  // 3. Agent runs: start "Held for approval".
  await waitAgentReady(avery);
  const runId = await startScenario(avery, 'Held for approval');
  await expect(avery.getByTestId('demo-agent-started')).toContainText('Approval inbox');
  await expect.poll(async () => (await agentState(avery)).status, { timeout: 30_000 }).toBe('waiting');
  const approvalId = (await agentState(avery)).approval_id!;
  expect(approvalId).toBeTruthy();

  // 4. Approval inbox: the held billing.lookup call with its risk; approve it.
  await avery.goto('/approvals/inbox');
  const card = avery.locator(`li[data-approval-id="${approvalId}"]`);
  await expect(card).toContainText('billing.lookup in local');
  await expect(card.getByTestId('risk-score')).toBeVisible();
  await card.getByRole('button', { name: 'Approve', exact: true }).click();
  await expect(card.getByTestId('decision-status').first()).toContainText(/Decided: approved/i);
  await shot(avery, 'platform-admin-2', card.getByTestId('risk-breakdown'));

  // 5. The run resumes and ends; its timeline shows the hold, the decision and the resumed call.
  await timelineUntil(avery, runId, 'Succeeded');
  const main = avery.locator(MAIN);
  for (const event of ['Approval requested', 'Approval decided', 'Resumed after approval', 'Run ended']) await expect(main).toContainText(event);
  await shot(avery, 'platform-admin-3', avery.getByText('Approval decided').first());

  // 6. Risk context: look up Code Review Bot's trust score and propose the same value.
  await avery.goto('/governance/risk-context');
  await avery.getByLabel('Agent', { exact: true }).first().selectOption({ label: 'Code Review Bot' });
  await avery.getByRole('form', { name: 'Look up a trust score' }).getByRole('button', { name: 'Look up' }).click();
  const current = avery.getByTestId('risk-trust_score');
  await expect(current).toBeVisible();
  const score = (await current.locator('dd').first().innerText()).trim();
  const proposeForm = avery.getByRole('form', { name: 'Propose a risk-context value' });
  await proposeForm.getByLabel('Agent', { exact: true }).selectOption({ label: 'Code Review Bot' });
  await proposeForm.getByLabel('Trust score').fill(score);
  await proposeForm.getByRole('button', { name: 'Propose' }).click();
  const proposed = proposeForm.getByTestId('action-outcome');
  await expect(proposed).toContainText('Proposed:');
  const proposalId = (await proposed.locator('code').innerText()).trim();

  // 7. Avery cannot approve her own proposal.
  await avery.reload();
  const ownRow = avery.locator(`[data-proposal-id="${proposalId}"]`);
  await expect(ownRow.getByRole('button', { name: 'Approve' })).toBeDisabled();
  await expect(ownRow.getByRole('button', { name: 'Approve' })).toHaveAttribute('title', 'You proposed this one. Another person approves it.');
  await shot(avery, 'platform-admin-4', ownRow);

  // 8. Priya, the second admin, approves it.
  const priya = await signIn(browser, 'Priya Nair');
  await priya.goto('/governance/risk-context');
  const row = priya.locator(`[data-proposal-id="${proposalId}"]`);
  await row.getByRole('button', { name: 'Approve' }).click();
  await expect(priya.getByTestId('action-outcome').last()).toContainText('is now approved');
  await priya.getByLabel('Agent', { exact: true }).first().selectOption({ label: 'Code Review Bot' });
  await priya.getByRole('form', { name: 'Look up a trust score' }).getByRole('button', { name: 'Look up' }).click();
  await expect(priya.getByTestId('risk-trust_score')).toContainText(`Trust score${score}`);
  await expect(priya.getByTestId('risk-trust_score')).toContainText('Proposed byAvery Stone');
  await expect(priya.getByTestId('risk-trust_score')).toContainText('Approved byPriya Nair');

  // Cannot: an admin is not a change-request checker; the server refuses the decision.
  await avery.goto('/governance/change-requests?state=pending&kind=policy_change');
  await avery.getByRole('link', { name: 'Open' }).first().click();
  await expect(avery.getByTestId('checker-hint')).toContainText('Your role (admin) is not a checker for this kind');
  await avery.getByTestId('change-request-decision').getByRole('button', { name: 'Approve' }).click();
  await expect(avery.getByTestId('change-request-decision').getByTestId('action-outcome')).toContainText(REFUSED_CHECKER);
});

test('agent owner: run the agent, see a denied call, deny a held call', async ({ browser }) => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  test.setTimeout(240_000);
  const taylor = await signIn(browser, 'Taylor Reed');
  await expect(homeCard(taylor, 'Kill switch')).toContainText(/no access/i);
  await expect(homeCard(taylor, 'Audit trail')).toContainText(/no access/i);
  await expect(homeCard(taylor, 'Hybrid runtimes')).toContainText(/no access/i);

  // 1. Denied call: crm.export is refused by policy; the run still succeeds.
  await waitAgentReady(taylor);
  const deniedRun = await startScenario(taylor, 'Denied call');
  await timelineUntil(taylor, deniedRun, 'Succeeded');
  const main = taylor.locator(MAIN);
  await expect(main).toContainText('crm.export');
  await expect(main).toContainText('Denied by policy: risk is high');
  await expect(main).toContainText('Allowed by policy');
  await expect(main).toContainText('risk 39');
  await shot(taylor, 'agent-owner-1', taylor.getByText('crm.export').first());

  // 2. Held for approval: the owner may deny it but not approve it.
  await waitAgentReady(taylor);
  const heldRun = await startScenario(taylor, 'Held for approval');
  await expect.poll(async () => (await agentState(taylor)).status, { timeout: 30_000 }).toBe('waiting');
  const approvalId = (await agentState(taylor)).approval_id!;
  await taylor.goto('/approvals/inbox');
  const card = taylor.locator(`li[data-approval-id="${approvalId}"]`);
  await expect(card).toContainText('billing.lookup in local');
  await expect(card.getByRole('button', { name: 'Approve', exact: true })).toBeDisabled();
  await expect(card).toContainText('Your role (agent-owner) cannot do this. It needs approval.decide.');
  await shot(taylor, 'agent-owner-2', card.getByRole('button', { name: 'Deny', exact: true }));
  await card.getByLabel('Reason (optional)').fill('Not needed for this ticket.');
  await card.getByRole('button', { name: 'Deny', exact: true }).click();
  await expect(card.getByTestId('decision-status').first()).toContainText(/Decided: denied/i);

  // 3. The agent stops: the run ends Cancelled with the denial on its timeline.
  await timelineUntil(taylor, heldRun, 'Cancelled');
  for (const event of ['Approval requested', 'Approval decided', 'Run ended']) await expect(main).toContainText(event);
  await expect(main).toContainText('denied');

  // Cannot: the kill console.
  await taylor.goto('/operator/kill');
  await expect(taylor.getByText('Your role (agent-owner) cannot do this. It needs kill.engage.').first()).toBeVisible();
  await shot(taylor, 'agent-owner-3');
});

test('operator: stop a runaway agent with a kill, then recover', async ({ browser }) => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  test.setTimeout(240_000);
  const olivia = await signIn(browser, 'Olivia Park');
  await expect(homeCard(olivia, 'Kill switch')).not.toContainText(/no access/i);
  await expect(homeCard(olivia, 'Hybrid runtimes')).toContainText(/no access/i);

  // 1. Start the killed loop; the panel shows the agent id to kill.
  await waitAgentReady(olivia);
  const runId = await startScenario(olivia, 'Killed loop');
  const hint = olivia.getByTestId('demo-agent-kill-hint');
  await expect(hint).toBeVisible();
  const id = (await agentState(olivia)).agent_id!;
  await expect(hint).toContainText(id);

  // 2. Kill switch: engage a kill for that agent.
  await olivia.goto('/operator/kill');
  const engage = olivia.getByTestId('engage-form');
  await engage.getByLabel('Scope', { exact: true }).selectOption('agent');
  await engage.getByLabel('Scope ID').fill(id);
  await engage.getByLabel('Reason').fill('Support Copilot is looping on kb.search; stop it while we look.');
  await engage.getByRole('button', { name: 'Engage kill' }).click();
  const wizard = olivia.locator('section.recovery-wizard[data-state="engaged"]').filter({ hasText: id });
  await expect(wizard).toBeVisible({ timeout: 15_000 });
  await expect(olivia.locator('section.recovery-wizard').first()).toContainText(id);
  await shot(olivia, 'operator-1', wizard);

  // 3. The run ends Cancelled at the first refused call.
  await timelineUntil(olivia, runId, 'Cancelled');
  await expect(olivia.locator(MAIN)).toContainText('Kill switch engaged');
  await expect(olivia.locator(MAIN)).toContainText('Stopped by the kill switch');
  await shot(olivia, 'operator-2', olivia.getByText('Run ended').first());

  // 4. Recover: acknowledge, type the scope id, re-enable.
  await olivia.goto('/operator/kill');
  const engaged = olivia.locator('section.recovery-wizard[data-state="engaged"]').filter({ hasText: id });
  await engaged.getByRole('button', { name: 'Acknowledge kill' }).click();
  const acked = olivia.locator('section.recovery-wizard').filter({ hasText: id }).filter({ has: olivia.getByTestId('reenable-form') });
  await expect(acked).toBeVisible();
  await acked.getByTestId('confirm-scope-id').fill(id);
  await acked.getByTestId('evidence').fill('Loop stopped; nothing else was affected.');
  await acked.getByRole('button', { name: 'Re-enable this scope' }).click();
  const recovered = olivia.locator('section.recovery-wizard').filter({ hasText: id }).filter({ has: olivia.getByTestId('recovered-notice') }).first();
  await expect(recovered).toBeVisible();
  await expect(recovered).toContainText('Recovered');
  await expect(recovered).toContainText('This scope has been safely re-enabled.');
  await shot(olivia, 'operator-3', recovered);

  // Cannot: the tenant audit log needs audit.read.
  await olivia.goto('/audit/trail');
  await expect(olivia.getByText('The tenant audit log is read by the auditor and admin roles (audit.read).')).toBeVisible();
  await expect(olivia.getByRole('navigation', { name: 'Product packs' }).getByRole('link', { name: /Audit trail/ })).toContainText(/no access/i);
  await shot(olivia, 'operator-4');
});

test('change approver: decide a two-person change', async ({ browser }) => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  test.setTimeout(180_000);
  // Setup as the maker: an operator proposes a change (the flag value already in force).
  const olivia = await signIn(browser, 'Olivia Park');
  const changeId = await proposeChange(olivia, 'policy_change', { 'Tool name': 'repo.post_review_comment', 'Tool version': '1', 'High consequence': 'true' });
  await expect(olivia.getByTestId('change-request-form')).toContainText('Makers: admin, operator · Checkers: change-approver. The checker is never the maker.');
  await expect(olivia.getByTestId('action-outcome')).toContainText('is pending');
  await expect(olivia.getByTestId('action-outcome')).toContainText('A checker decides it next.');

  const morgan = await signIn(browser, 'Morgan Ellis');
  await expect(homeCard(morgan, 'Change requests')).not.toContainText(/no access/i);
  await expect(homeCard(morgan, 'Approval inbox')).toContainText(/no access/i);

  // 1. The pending list shows the request with its maker.
  await morgan.goto('/governance/change-requests?state=pending');
  await expect(morgan.locator(MAIN)).toContainText('tool:repo.post_review_comment@1');
  await shot(morgan, 'change-approver-1', morgan.getByText('tool:repo.post_review_comment@1').first());

  // 2. Open it: Morgan is a valid checker. Approve: the change executes.
  await openChange(morgan, changeId);
  const decision = morgan.getByTestId('change-request-decision');
  await expect(decision.getByTestId('checker-hint')).toContainText('Your role (change-approver) is a valid checker for this kind.');
  await expect(morgan.getByTestId('change-request-detail')).toContainText('Olivia Park');
  await decision.getByRole('button', { name: 'Approve' }).click();
  // The worker executes the approved change within seconds; the detail then reads Executed.
  await expect.poll(async () => {
    await openChange(morgan, changeId);
    return morgan.getByTestId('change-request-detail').innerText();
  }, { timeout: 60_000, intervals: [2_000] }).toMatch(/State\s+Approved\s+execution\s+Executed/i);
  await shot(morgan, 'change-approver-2', morgan.getByTestId('change-request-detail'));

  // Cannot: a checker never makes a change.
  await morgan.goto('/governance/change-requests');
  const propose = morgan.getByTestId('change-request-form').getByRole('button', { name: 'Propose change' });
  await expect(propose).toBeDisabled();
  await expect(morgan.getByTestId('change-request-form')).toContainText('Your role (change-approver) checks change requests and never makes them.');
  await shot(morgan, 'change-approver-3', propose);
  await morgan.goto('/approvals/inbox');
  await expect(morgan.getByText('Your role (change-approver) cannot do this. Reading the approval inbox needs agent.manage.')).toBeVisible();
});

test('security lead: approve a break-glass grant past the renewal cap', async ({ browser }) => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  test.setTimeout(300_000);
  const sam = await signIn(browser, 'Sam Okafor');
  // 1. A narrow role: change requests, edition and status only.
  for (const label of ['Change requests', 'Edition', 'Status']) await expect(homeCard(sam, label)).not.toContainText(/no access/i);
  for (const label of ['Agent inventory', 'Approval inbox', 'Kill switch', 'Audit trail']) await expect(homeCard(sam, label)).toContainText(/no access/i);
  await shot(sam, 'security-lead-1', homeCard(sam, 'Change requests'));

  // Setup: an operator proposes break-glass grants for Code Review Bot and the change approver
  // approves them, until the approval is refused at the renewal cap.
  const olivia = await signIn(browser, 'Olivia Park');
  const morgan = await signIn(browser, 'Morgan Ellis');
  const target = await agentId(olivia, 'Code Review Bot');
  let capped: string | null = null;
  for (let i = 0; i < 5 && capped === null; i++) {
    const id = await proposeChange(olivia, 'break_glass', { 'Target type': 'agent', 'Target id': target, Reason: 'Emergency access to the review queue during the incident.' });
    await openChange(morgan, id);
    await expect(olivia.getByTestId('change-request-form')).toContainText('Makers: operator · Checkers: change-approver (beyond the renewal cap: security-lead).');
    const decision = morgan.getByTestId('change-request-decision');
    await expect(decision.getByTestId('checker-hint')).toContainText('Your role (change-approver) is a valid checker until the break-glass renewal cap is reached; past it only a security lead may approve (break_glass_renewal_cap).');
    await decision.getByRole('button', { name: 'Approve' }).click();
    // Approved: the page refreshes to the decided request. Refused: the reason stays under the buttons.
    let outcome = 'waiting';
    await expect.poll(async () => {
      const refusal = decision.getByTestId('action-outcome');
      outcome = (await refusal.count()) && (await refusal.innerText()).includes('Approve refused') ? 'refused'
        : /State\s*Approved/.test(await morgan.getByTestId('change-request-detail').innerText()) ? 'approved' : 'waiting';
      return outcome;
    }, { timeout: 15_000 }).not.toBe('waiting');
    if (outcome === 'refused') {
      await expect(decision.getByTestId('action-outcome')).toContainText('Approve refused (412): The break-glass renewal cap is reached');
      capped = id;
    }
  }
  expect(capped, 'the renewal cap was reached').not.toBeNull();
  await shot(morgan, 'security-lead-2', morgan.getByTestId('change-request-decision'));

  // 2. Sam opens the capped request: only a security lead may approve it now.
  await openChange(sam, capped!);
  const decision = sam.getByTestId('change-request-decision');
  await expect(decision.getByTestId('checker-hint')).toContainText('Your role (security-lead) checks this kind only beyond the break-glass renewal cap.');
  await decision.getByRole('button', { name: 'Approve' }).click();
  await expect(sam.getByTestId('change-request-detail')).toContainText(/State\s*Approved/);
  await expect(sam.getByTestId('change-request-detail')).toContainText('Sam Okafor as security-lead');
  await expect(sam.getByTestId('change-request-detail')).toContainText('Chain reset');
  await shot(sam, 'security-lead-3', sam.getByTestId('change-request-detail'));

  // Cannot: decide any other kind; the server refuses it.
  await sam.goto('/governance/change-requests?state=pending&kind=policy_change');
  await sam.getByRole('link', { name: 'Open' }).first().click();
  await expect(sam.getByTestId('checker-hint')).toContainText('Your role (security-lead) is not a checker for this kind');
  await sam.getByTestId('change-request-decision').getByRole('button', { name: 'Approve' }).click();
  await expect(sam.getByTestId('change-request-decision').getByTestId('action-outcome')).toContainText(REFUSED_CHECKER);
  await sam.goto('/governance/change-requests');
  await expect(sam.getByTestId('change-request-form').getByRole('button', { name: 'Propose change' })).toBeDisabled();
  await expect(sam.getByTestId('change-request-form')).toContainText('Your role (security-lead) checks change requests and never makes them.');
  await sam.goto('/approvals/inbox');
  await expect(sam.getByText('Your role (security-lead) cannot do this. Reading the approval inbox needs agent.manage.')).toBeVisible();
  await sam.goto('/operator/kill');
  await expect(sam.getByText('Your role (security-lead) cannot do this. It needs kill.engage.').first()).toBeVisible();
});

test('auditor: read runs, decisions and the audit log; export and verify a report', async ({ browser }) => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  test.setTimeout(180_000);
  const jordan = await signIn(browser, 'Jordan Vale');
  for (const label of ['Agent runs', 'Change requests', 'Policy', 'Policy decisions', 'Policy advisor', 'Audit trail', 'Edition', 'Status']) {
    await expect(homeCard(jordan, label)).not.toContainText(/no access/i);
  }
  for (const label of ['Agent inventory', 'Approval inbox', 'Kill switch']) await expect(homeCard(jordan, label)).toContainText(/no access/i);

  // 1. Agent runs: every run, read-only; the demo agent panel refuses the auditor.
  await jordan.goto('/agents/runs');
  await expect(jordan.getByTestId('demo-agent-refused')).toContainText('Your role (auditor) cannot do this.');
  await expect(jordan.getByRole('link', { name: 'View timeline' }).first()).toBeVisible();
  await shot(jordan, 'auditor-1');

  // 2. A run's timeline.
  await jordan.getByRole('link', { name: 'View timeline' }).first().click();
  await expect(jordan.getByRole('heading', { name: 'Run timeline' })).toBeVisible();
  await expect(jordan.locator(MAIN)).toContainText('Run started');

  // 3. Policy decisions: each gateway decision, grouped by capability and reason.
  await jordan.goto('/governance/policy/decisions');
  await expect(jordan.locator(MAIN)).toContainText('Patterns');
  await expect(jordan.locator(MAIN)).toContainText('crm.export');
  await shot(jordan, 'auditor-2', jordan.getByText('Patterns').first());

  // 4. Audit trail: the tenant audit log with its hash chain.
  await jordan.goto('/audit/trail');
  const recent = jordan.getByText('Recent audit events');
  await expect(recent).toBeVisible();
  await expect(jordan.locator(MAIN)).toContainText('audit.read');
  await expect(jordan.getByText('The tenant audit log is read by the auditor and admin roles (audit.read).')).toHaveCount(0);
  await expect(jordan.locator(`${MAIN} table`).last()).toBeVisible({ timeout: 15_000 });
  await shot(jordan, 'auditor-3', recent);

  // 5. Export a signed compliance report, then verify the file.
  const exporter = jordan.getByTestId('compliance-export');
  const [download] = await Promise.all([jordan.waitForEvent('download'), exporter.getByRole('button', { name: 'Export compliance report' }).click()]);
  await expect(exporter).toContainText('Exported compliance-report.json. The export is recorded in the audit log.');
  const report = test.info().outputPath(download.suggestedFilename());
  await download.saveAs(report);
  await jordan.locator('#verify-report-file').setInputFiles(report);
  const verdict = jordan.getByTestId('verify-report-result');
  await expect(verdict).toContainText('Valid');
  await expect(verdict).toContainText('Key id');
  await shot(jordan, 'auditor-4', verdict);

  // Cannot: the approval inbox.
  await jordan.goto('/approvals/inbox');
  await expect(jordan.getByText('Your role (auditor) cannot do this. Reading the approval inbox needs agent.manage.')).toBeVisible();
});

test('tenant isolation: a Northwind Labs operator sees none of Acme Research', async ({ browser }) => {
  test.skip(!LIVE, 'PLAYWRIGHT_LIVE=1 runs against the compose stack');
  test.setTimeout(120_000);
  // An Acme run link, as an Acme admin sees it.
  const avery = await signIn(browser, 'Avery Stone');
  await avery.goto('/agents/runs');
  const acmeRun = await avery.getByRole('link', { name: 'View timeline' }).first().getAttribute('href');
  expect(acmeRun).toMatch(/^\/agents\/runs\//);

  const noah = await signIn(browser, 'Noah Lindqvist');
  // 1. Inventory: Northwind has no agents.
  await noah.goto('/agents/inventory');
  await expect(noah.getByText('No agents yet')).toBeVisible();
  await shot(noah, 'tenant-isolation-1');

  // 2. Agent runs: none; the demo agent belongs to Acme.
  await noah.goto('/agents/runs');
  await expect(noah.getByText('No runs found')).toBeVisible();
  await expect(noah.getByTestId('demo-agent-refused')).toContainText('The demo agent acts in another tenant than the one you are signed in to.');
  await shot(noah, 'tenant-isolation-2');

  // 3. The approval inbox is empty, though Acme has calls waiting.
  await noah.goto('/approvals/inbox');
  await expect(noah.getByText('Nothing to review')).toBeVisible();

  // 4. An Acme run link opened as Noah: not found.
  await noah.goto(acmeRun!);
  // The API answers the same for Noah's session: Acme's run does not exist in Northwind, and he lists no agents.
  const runId = acmeRun!.split('/').pop()!;
  expect((await noah.request.get(`/v1/agent-runs/${runId}/timeline`)).status()).toBe(404);
  expect((await (await noah.request.get('/v1/agents')).json()).items).toEqual([]);
  expect((await avery.request.get(`/v1/agent-runs/${runId}/timeline`)).status()).toBe(200);
  await expect(noah.getByText('This page could not be found.')).toBeVisible();
  await shot(noah, 'tenant-isolation-3');
});
