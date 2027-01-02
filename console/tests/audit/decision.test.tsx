import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import DecisionPage from '../../app/(console)/audit/decisions/[id]/page';
import { verifyDecision } from '../../areas/audit/actions-decisions';
import {
  CHOOSE_VERSION_TEXT, REPLAY_GONE_TEXT, REPLAY_REFUSED_TEXT, STAGE_NOT_SIGNED_TEXT, explainOf, relatedLinks, replayBody, replayDecision, replaySummary,
} from '../../areas/audit/decision';
import { REPLAY_REASON_TEXT, VERDICT_VERIFY_TEXT } from '../../areas/audit/labels';
import { ReplayDecision, ReplayDecisionView, ReplayResultView } from '../../areas/audit/ReplayDecision';
import { VerifySignature, VerifySignatureView } from '../../areas/audit/VerifySignature';
import type { PolicyDecisionDetail, ReplayView, VerdictVerifyView } from '../../lib/api/calls';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
// With `slots` set, useState keeps its values here in call order, so a test can call a control as a function and drive
// its handlers; `index` restarts at every call (one call is one render).
const hooks = vi.hoisted(() => ({ slots: null as unknown[] | null, index: 0 }));
vi.mock('react', async importOriginal => {
  const actual = await importOriginal<typeof import('react')>();
  const useState = (initial: unknown) => {
    const { slots } = hooks;
    if (!slots) return actual.useState(initial);
    const slot = hooks.index++;
    if (!(slot in slots)) slots[slot] = initial;
    return [slots[slot], (next: unknown) => { slots[slot] = typeof next === 'function' ? next(slots[slot]) : next; }];
  };
  return { ...actual, useState };
});
// The replay controls load their targets through this server action; the tests answer it here and count the loads.
const targets = vi.hoisted(() => ({ calls: [] as string[], answer: null as unknown }));
vi.mock('../../areas/audit/actions-decisions', async importOriginal => ({
  ...await importOriginal<typeof import('../../areas/audit/actions-decisions')>(),
  replayTargets: async (kind: string) => {
    targets.calls.push(kind);
    return targets.answer ?? { kind: 'ok', options: kind === 'version'
      ? [{ value: '7', label: 'Version 7 (current)' }, { value: '6', label: 'Version 6' }]
      : [{ value: '0189abcd-0000-7000-8000-000000000009', label: 'payments, revision 2, based on version 7' }] };
  },
}));
afterEach(() => {
  hooks.slots = null; targets.calls = []; targets.answer = null;
  vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs();
});

const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const DECISION = uuid(1);
const AGENT = uuid(2);
const RUN = uuid(3);
const APPROVAL = uuid(4);
const KILL = uuid(5);
const EVENT = uuid(6);
const ME = uuid(7);
const TENANT = uuid(8);
const DRAFT = uuid(9);
const requestId = '01890000-0000-7000-8000-000000000001';
const at = '2026-12-30T10:00:00Z';
const ADMIN = ['audit.read', 'agent.manage', 'kill.manage', 'directory.read'];
const AUDITOR = ['audit.read', 'directory.read'];
const OPERATOR = ['agent.manage', 'approval.decide', 'kill.engage', 'kill.manage'];
const OWNER = ['agent.manage'];
const CHECKER = ['change_request.decide'];
const ALL = ['agp.core', 'agp.policy', 'audit-trail', 'agp.identity', 'exec.temporal'];
const without = (pack: string) => ALL.filter(entry => entry !== pack);
const SESSION_READS = ['/auth/session', '/api/v1/packs'];
const DETAIL_PATH = `/v1/policy-decisions/${DECISION}`;
const VERIFY_PATH = `/v1/governance/decisions/${DECISION}/verify`;
const REPLAY_PATH = `/v1/governance/decisions/${DECISION}/replay`;

function decision(overrides: Partial<PolicyDecisionDetail> = {}): PolicyDecisionDetail {
  return {
    id: DECISION, at, outcome: 'denied', stage: 'policy', reason: 'tool_not_allowed', reasons: ['tool_not_allowed', 'off_hours'],
    capability: 'crm.contacts.export', tool_version: 3, environment: 'prod', dry_run: false, principal_type: 'agent', agent_id: AGENT,
    agent_name: 'Support Copilot', agent_version_id: null, agent_run_id: RUN, action_id: null, risk_score: 42, risk_decision: 'approve',
    policy_bundle: 'policy-v7', delegation_id: null, approval_id: APPROVAL, kill_id: KILL, request_id: 'req-01', trace_id: null,
    audit_event_id: EVENT, alternative_tool: null, injection: null, history: [], chain_diagnostics: [], ...overrides,
  };
}
function verdict(overrides: Partial<VerdictVerifyView> = {}): VerdictVerifyView {
  return { decision_id: DECISION, valid: true, signed_at: at, key_id: 'verdict-2026', reason: 'verified', verdict_version: 2, stage_signed: true, ...overrides };
}
function replayed(overrides: Partial<ReplayView> = {}): ReplayView {
  return {
    decision_id: DECISION, recorded: 'deny', replayed: 'deny', same: true, reason: 'tool_not_allowed', policy: 'policy-v7',
    replayed_reasons: ['tool_not_allowed'], recorded_alternative: null, replayed_alternative: null, recorded_alternative_args: null,
    replayed_alternative_args: null, recorded_alternative_reason: null, replayed_alternative_reason: null, recorded_stage: 'policy',
    stage_replayed: 'policy', recorded_stage_signed: true, ...overrides,
  };
}
function session(capabilities: string[]) {
  return { principal_id: ME, tenant_id: TENANT, tenant_name: 'Acme Labs', display_name: 'Avery Stone', role: 'auditor', capabilities,
    bootstrap_admin: false, groups: [], idle_expires_at: '2030-01-01T00:00:00Z', absolute_expires_at: '2030-01-01T00:00:00Z' };
}

type Answer = { status?: number; body: unknown };

/** The control API as the page and the server actions read it: answers by path (with its query), and records each read. */
function api(overrides: Record<string, Answer> = {}, capabilities = AUDITOR, packs = ALL) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const answers: Record<string, Answer> = {
    '/auth/session': { body: session(capabilities) },
    '/api/v1/packs': { body: { packs: packs.map(pack_id => ({ pack_id, enabled: true })) } },
    [DETAIL_PATH]: { body: decision() },
    [VERIFY_PATH]: { body: verdict() },
    '/v1/policy/versions': { body: { items: [{ version: 7, published_at: at, current: true }, { version: 6, published_at: at, current: false }] } },
    '/v1/policy/drafts?state=draft': { body: { items: [
      { id: DRAFT, state: 'draft', template_id: 'payments', base_version: 7, revision: 2, updated_at: at },
      { id: uuid(10), state: 'proposed', template_id: 'payments', base_version: 7, revision: 3, updated_at: at },
    ] } },
    ...overrides,
  };
  const reads: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname, search } = new URL(url);
    reads.push(pathname + search);
    const answer = answers[pathname + search] ?? answers[pathname];
    if (!answer) return new Response(null, { status: 404 });
    return Response.json(answer.body, { status: answer.status ?? 200 });
  });
  return reads;
}
async function page(id = DECISION) {
  return render(await DecisionPage({ params: Promise.resolve({ id }) }));
}

const failure = (status: number, details: string[] = []) =>
  Response.json({ code: 'X', message: 'internal detail text', request_id: requestId, details }, { status });

type Sent = { method: string; path: string; key: string; csrf: string; body: unknown };

/** The browser for the client writes: relative fetches, the CSRF cookie and window.location. */
function browser(responses: (Response | Error)[]) {
  vi.stubGlobal('window', { location: { assign: vi.fn(), pathname: `/audit/decisions/${DECISION}`, search: '' } });
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const sent: Sent[] = [];
  const planned = [...responses];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    const headers = init.headers as Record<string, string>;
    sent.push({ method: init.method ?? 'GET', path: url, key: headers['Idempotency-Key'], csrf: headers['X-CSRF-Token'],
      body: init.body === undefined ? undefined : JSON.parse(String(init.body)) });
    const next = planned.shift();
    if (next === undefined) return new Promise<Response>(() => undefined);
    if (next instanceof Error) throw next;
    return next;
  }));
  return sent;
}

type ReplayProps = Parameters<typeof ReplayDecisionView>[0];
type VerifyProps = Parameters<typeof VerifySignatureView>[0];
function replay() {
  hooks.slots ??= [];
  hooks.index = 0;
  return ReplayDecision({ decisionId: DECISION }).props as ReplayProps;
}
function verify() {
  hooks.slots ??= [];
  hooks.index = 0;
  return VerifySignature({ decisionId: DECISION }).props as VerifyProps;
}
const verifyHtml = (view: VerdictVerifyView) =>
  render(<VerifySignatureView decisionId={DECISION} state={{ busy: false, result: { kind: 'result', view } }} onVerify={async () => undefined} />);
const resultHtml = (result: Parameters<typeof ReplayResultView>[0]['result']) =>
  render(<ReplayResultView decisionId={DECISION} result={result} onChoose={async () => undefined} />);

test('each verify reason renders its badge and copy and only verified and retired_key are allowed', () => {
  const expected: Record<string, [string, string]> = {
    verified: ['allowed', 'Verified'], retired_key: ['allowed', 'Verified with a retired key'], unsigned: ['pending', 'Not signed'],
    unknown_key: ['denied', 'Not verified'], key_expired: ['denied', 'Not verified'], invalid_signature: ['denied', 'Not verified'],
    verdict_key_unavailable: ['denied', 'Not verified'], verdict_v1_retired: ['denied', 'Not verified'], key_tenant_mismatch: ['denied', 'Not verified'],
  };
  expect(Object.keys(expected)).toEqual(Object.keys(VERDICT_VERIFY_TEXT));
  for (const [reason, [status, label]] of Object.entries(expected)) {
    const html = verifyHtml(verdict({ valid: status === 'allowed', reason: reason as VerdictVerifyView['reason'] }));
    expect(html, reason).toContain(`class="ag-badge ag-status-${status}"`);
    expect(html, reason).toContain(`>${label}</span>`);
    expect(html, reason).toContain(`<p>${VERDICT_VERIFY_TEXT[reason]}</p>`);
    if (status !== 'allowed') expect(html, reason).not.toContain('ag-status-allowed');
  }
  for (const reason of ['verified', 'retired_key'] as const) {
    expect(verifyHtml(verdict({ valid: false, reason })), reason).toContain('class="ag-badge ag-status-denied"');
  }
  const later = verifyHtml(verdict({ valid: false, reason: 'later_reason' as VerdictVerifyView['reason'] }));
  expect(later).toContain('class="ag-badge ag-status-denied"');
  expect(later).toContain('<p>The signature could not be checked.</p>');
  const shown = verifyHtml(verdict());
  expect(shown).toContain('<code class="ag-code">verdict-2026</code>');
  expect(shown).toContain('<dt>Signature version</dt><dd>Version 2</dd>');
  const unsigned = verifyHtml(verdict({ valid: false, reason: 'unsigned', key_id: null, signed_at: null, verdict_version: null }));
  for (const field of ['Key', 'Signed at', 'Signature version']) expect(unsigned).toContain(`<dt>${field}</dt><dd>None</dd>`);
});

test('stage_signed false shows the stage note', () => {
  expect(verifyHtml(verdict({ stage_signed: false, verdict_version: 1 }))).toContain(`<p>${STAGE_NOT_SIGNED_TEXT}</p>`);
  expect(verifyHtml(verdict({ reason: 'retired_key', stage_signed: false }))).toContain(STAGE_NOT_SIGNED_TEXT);
  expect(verifyHtml(verdict())).not.toContain(STAGE_NOT_SIGNED_TEXT);
  for (const reason of ['unsigned', 'invalid_signature'] as const) {
    expect(verifyHtml(verdict({ valid: false, reason, stage_signed: false })), reason).not.toContain(STAGE_NOT_SIGNED_TEXT);
  }
});

test('verify reads the verify route once on request and refuses a malformed id with no read', async () => {
  let reads = api();
  const html = await page();
  expect(reads, 'the page itself never verifies').toEqual([...SESSION_READS, DETAIL_PATH]);
  expect(html).toContain('<dt>Result</dt><dd>Not checked yet</dd>');
  expect(html).toContain('>Verify signature</button>');
  reads = api();
  await verify().onVerify();
  expect(reads).toEqual([VERIFY_PATH]);
  expect(verify().state).toEqual({ busy: false, result: { kind: 'result', view: verdict() } });
  reads = api();
  for (const id of ['not-a-uuid', `${DECISION}x`, DECISION.toUpperCase()]) {
    expect(await verifyDecision(id), id).toEqual({ kind: 'failed', outcome: { kind: 'not_found' } });
  }
  expect(reads).toEqual([]);
  api({ [VERIFY_PATH]: { status: 403, body: { details: ['capability:audit.read'] } } });
  expect(await verifyDecision(DECISION)).toEqual({ kind: 'failed', outcome: { kind: 'forbidden', capability: 'audit.read' } });
  api({ [VERIFY_PATH]: { body: { valid: 'yes' } } });
  expect(await verifyDecision(DECISION)).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
});

test('replay sends an empty body for the recorded policy and one target otherwise', async () => {
  expect(replayBody({ kind: 'recorded' })).toEqual({});
  expect(replayBody({ kind: 'version', version: '7' })).toEqual({ policy_version: '7' });
  expect(replayBody({ kind: 'draft', draftId: DRAFT })).toEqual({ draft_id: DRAFT });
  const sent = browser([Response.json(replayed()), Response.json(replayed()), Response.json(replayed())]);
  expect(await replayDecision(DECISION, { kind: 'recorded' }, 'k1')).toEqual({ kind: 'result', view: replayed() });
  await replayDecision(DECISION, { kind: 'version', version: '7' }, 'k2');
  await replayDecision(DECISION, { kind: 'draft', draftId: DRAFT }, 'k3');
  expect(sent).toEqual([
    { method: 'POST', path: REPLAY_PATH, key: 'k1', csrf: 'c1', body: {} },
    { method: 'POST', path: REPLAY_PATH, key: 'k2', csrf: 'c1', body: { policy_version: '7' } },
    { method: 'POST', path: REPLAY_PATH, key: 'k3', csrf: 'c1', body: { draft_id: DRAFT } },
  ]);
  expect(await replayDecision('not-a-uuid', { kind: 'recorded' }, 'k4')).toEqual({ kind: 'failed', outcome: { kind: 'not_found' } });
  expect(sent).toHaveLength(3);
});

test('a retried replay reuses its key and another target gets a new one', async () => {
  const sent = browser([new Error('offline'), new Error('offline'), new Error('offline'), new Error('offline'),
    Response.json(replayed()), Response.json(replayed())]);
  await replay().onReplay();
  expect(replay().state.result).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
  await replay().onReplay();
  expect(sent).toHaveLength(4);
  expect(new Set(sent.map(item => item.key)).size, 'one key across both attempts of both clicks').toBe(1);
  await replay().onChoose('version');
  expect(replay().state.picked.version).toBe('7');
  await replay().onReplay();
  expect(sent[4]!.body).toEqual({ policy_version: '7' });
  expect(sent[4]!.key, 'another target gets a new key').not.toBe(sent[0]!.key);
  expect(replay().state.result).toEqual({ kind: 'result', view: replayed() });
  await replay().onReplay();
  expect(sent[5]!.key, 'an answered replay starts the next with a fresh key').not.toBe(sent[4]!.key);
});

test('replay 412 recorded_policy_unavailable shows its copy and offers a version', async () => {
  browser([failure(412, ['recorded_policy_unavailable']), failure(412, ['input_invalid']), failure(409)]);
  const unavailable = await replayDecision(DECISION, { kind: 'recorded' }, 'k1');
  expect(unavailable).toEqual({ kind: 'unavailable', reason: 'recorded_policy_unavailable' });
  const html = resultHtml(unavailable);
  expect(html).toContain(REPLAY_REASON_TEXT.recorded_policy_unavailable);
  expect(html).toContain('>Choose a published version</button>');
  expect(html).not.toContain('internal detail text');
  const onChoose = vi.fn(async () => undefined);
  const toast = ReplayResultView({ decisionId: DECISION, result: unavailable, onChoose }) as { props: { children: { props: { onClick: () => void } } } };
  toast.props.children.props.onClick();
  expect(onChoose).toHaveBeenCalledWith('version');
  const other = await replayDecision(DECISION, { kind: 'version', version: '7' }, 'k2');
  expect(other).toEqual({ kind: 'unavailable', reason: 'input_invalid' });
  expect(resultHtml(other)).toContain(REPLAY_REFUSED_TEXT);
  expect(resultHtml(other)).not.toContain('Choose a published version');
  expect(await replayDecision(DECISION, { kind: 'recorded' }, 'k3')).toEqual({ kind: 'failed', outcome: { kind: 'conflict' } });
});

test('replay 503 policy_sandbox_unavailable says replay is not available', async () => {
  browser([failure(503, ['policy_sandbox_unavailable']), failure(503, ['policy_model_unavailable']), failure(503)]);
  const unavailable = await replayDecision(DECISION, { kind: 'recorded' }, 'k1');
  expect(unavailable).toEqual({ kind: 'unavailable', reason: 'policy_sandbox_unavailable' });
  expect(resultHtml(unavailable)).toContain('Replay is not available on this installation.');
  for (const key of ['k2', 'k3']) {
    const result = await replayDecision(DECISION, { kind: 'recorded' }, key);
    expect(result.kind, key).toBe('failed');
    expect(resultHtml(result), key).toContain('Something went wrong');
  }
});

test('a named version that no longer exists says so', async () => {
  browser([failure(404, ['policy_version_not_found']), failure(404, ['draft_not_found']), failure(404)]);
  const gone = await replayDecision(DECISION, { kind: 'version', version: '6' }, 'k1');
  expect(gone).toEqual({ kind: 'gone' });
  expect(resultHtml(gone)).toContain(REPLAY_GONE_TEXT);
  expect(await replayDecision(DECISION, { kind: 'draft', draftId: DRAFT }, 'k2')).toEqual({ kind: 'gone' });
  expect(await replayDecision(DECISION, { kind: 'recorded' }, 'k3')).toEqual({ kind: 'failed', outcome: { kind: 'not_found' } });
});

test('stage_not_replayed shows different with the stage note', () => {
  const view = replayed({ recorded: 'allow', replayed: 'allow', same: false, reason: 'stage_not_replayed', recorded_stage: 'risk' });
  expect(replaySummary(view)).toEqual({
    same: { status: 'denied', label: 'Different' }, recorded: 'Allow', replayed: 'Allow',
    stageNote: 'Recorded step: Risk score. Replayed step: Policy.', reasonText: REPLAY_REASON_TEXT.stage_not_replayed,
    alternative: { recorded: null, replayed: null, argsSame: true },
  });
  const html = resultHtml({ kind: 'result', view });
  expect(html).toContain('>Different</span>');
  expect(html).toContain('<p>Recorded step: Risk score. Replayed step: Policy.</p>');
  expect(html).toContain(REPLAY_REASON_TEXT.stage_not_replayed);
  const same = replaySummary(replayed({ replayed: 'require_approval', recorded: 'require_approval' }));
  expect([same.same, same.recorded, same.stageNote, same.reasonText]).toEqual([{ status: 'allowed', label: 'Same' }, 'Needs approval', null, null]);
  const unsigned = replaySummary(replayed({ recorded: null, replayed: null, same: false, reason: 'unsigned', policy: null, recorded_stage: null, stage_replayed: null }));
  expect([unsigned.same, unsigned.recorded, unsigned.replayed, unsigned.reasonText])
    .toEqual([{ status: 'pending', label: 'Not replayed' }, null, null, REPLAY_REASON_TEXT.unsigned]);
});

test('a steer shows the alternative tool and never the alternative arguments', async () => {
  const view = replayed({
    recorded: 'steer', replayed: 'steer', recorded_alternative: 'crm.contacts.export_masked', replayed_alternative: 'crm.contacts.export_masked',
    recorded_alternative_args: { fields: ['email'], marker: { note: 'ARGS-SECRET-1', level: 2 } },
    replayed_alternative_args: { marker: { level: 2, note: 'ARGS-SECRET-1' }, fields: ['email'] },
    recorded_alternative_reason: 'mask personal data', replayed_alternative_reason: 'mask personal data',
  });
  expect(replaySummary(view).alternative).toEqual({ recorded: 'crm.contacts.export_masked', replayed: 'crm.contacts.export_masked', argsSame: true });
  expect(Object.keys(replaySummary(view)).sort()).toEqual(['alternative', 'reasonText', 'recorded', 'replayed', 'same', 'stageNote']);
  const html = resultHtml({ kind: 'result', view });
  expect(html).toContain('<code class="ag-code">crm.contacts.export_masked</code>');
  expect(html).toContain('<dt>Alternative arguments</dt><dd>Same</dd>');
  for (const hidden of ['ARGS-SECRET-1', 'marker', 'email']) expect(html, hidden).not.toContain(hidden);
  const changed = { ...view, replayed_alternative_args: { fields: ['email', 'phone'], marker: { note: 'ARGS-SECRET-1', level: 2 } } };
  expect(resultHtml({ kind: 'result', view: changed })).toContain('<dt>Alternative arguments</dt><dd>Different</dd>');
  expect(resultHtml({ kind: 'result', view: replayed() })).not.toContain('Alternative arguments');
  api({ [DETAIL_PATH]: { body: decision({ outcome: 'steered', alternative_tool: 'crm.contacts.export_masked' }) } });
  const detail = await page();
  expect(detail).toContain('<dt>Steered to</dt><dd><code class="ag-code">crm.contacts.export_masked</code></dd>');
  expect(detail).toContain('>Steered</span>');
});

test('history tools signals and reasons render as text', async () => {
  const script = '<script>alert(1)</script>';
  api({ [DETAIL_PATH]: { body: decision({
    reason: script, reasons: [script, 'off_hours'],
    injection: { score: 82, origin: 'web', signal: script, method: 'heuristic+model' },
    history: [{ seq: 1, tool: script, outcome: 'allowed', taint_labels: ['<b>pii</b>'], at, run_id: RUN }],
  }) } });
  const html = await page();
  expect(html).not.toContain('<script');
  expect(html).not.toContain('<b>pii');
  expect(html).toContain('<code class="ag-code">&lt;script&gt;alert(1)&lt;/script&gt;</code>');
  expect(html).toContain('&lt;b&gt;pii&lt;/b&gt;</span>');
  for (const text of ['<dt>Score</dt><dd>82 out of 100</dd>', '<dt>Origin</dt><dd>Web content</dd>', '<dt>Method</dt><dd>Heuristic and model</dd>']) {
    expect(html).toContain(text);
  }
  expect(explainOf(decision({ injection: { score: 70, origin: 'file', signal: null, method: null } })).injection)
    .toEqual({ score: '70 out of 100', origin: 'File', signal: null, method: 'Not recorded' });
  api();
  const plain = await page();
  expect(plain).not.toContain('Injection evidence');
  expect(plain).toContain('The stored policy input holds no earlier calls of this run.');
});

test('chain diagnostics show fixed text per result and the differing field', async () => {
  const chain_diagnostics: PolicyDecisionDetail['chain_diagnostics'] = [
    { position: 0, kind: 'root', id: ME, result: 'ok' },
    { position: 1, kind: 'peer_call', id: uuid(10), result: 'mismatch', field: 'callee_agent_id' },
    { position: 2, kind: 'source', id: uuid(11), result: 'tier', have_tier: 'internal', need_tier: 'prod-write' },
    { position: 3, kind: 'agent', result: 'later_result' as 'ok' },
  ];
  expect(explainOf(decision({ stage: 'peer_call', chain_diagnostics })).chain).toEqual([
    { position: 0, kind: 'Root', id: ME, result: 'ok', text: 'Checked' },
    { position: 1, kind: 'Peer call', id: uuid(10), result: 'mismatch', text: 'Does not match the call', field: 'Called agent' },
    { position: 2, kind: 'Source', id: uuid(11), result: 'tier', text: 'Trust tier too low', have: 'Internal', need: 'Production write' },
    { position: 3, kind: 'Agent', id: null, result: 'later_result', text: 'Not recognised' },
  ]);
  api({ [DETAIL_PATH]: { body: decision({ stage: 'peer_call', chain_diagnostics }) } });
  const html = await page();
  expect(html).toContain('<h2>Chain checks</h2>');
  expect(html).toContain('<dt>Stage</dt><dd>Peer call chain</dd>');
  expect(html).toContain('Differs in: Called agent');
  expect(html).toContain('Trust tier Internal, needs Production write');
  expect(html).not.toContain('later_result');
  api();
  expect(await page()).not.toContain('Chain checks');
});

test('related links follow capabilities and packs and an auditor gets run evidence and audit-event links but no agent approval or kill link', async () => {
  const labels = (caps: string[], packs = ALL, d = decision()) => relatedLinks({ capabilities: caps }, packs, d).map(link => link.label);
  expect(relatedLinks({ capabilities: AUDITOR }, ALL, decision())).toEqual([
    { label: 'Agent evidence trail', href: `/audit/trail?view=agent&agent_id=${AGENT}` },
    { label: 'Run', href: `/operate/runs/${RUN}` },
    { label: 'Audit event', href: '/audit/trail?request_id=req-01&from=2026-12-30T09%3A00%3A00Z&to=2026-12-30T11%3A00%3A00Z' },
  ]);
  expect(labels(ADMIN)).toEqual(['Agent', 'Agent evidence trail', 'Run', 'Approval', 'Kill', 'Audit event']);
  expect(relatedLinks({ capabilities: ADMIN }, ALL, decision()).slice(3, 5).map(link => link.href)).toEqual([`/operate/approvals/${APPROVAL}`, `/operate/kills/${KILL}`]);
  expect(labels(OPERATOR)).toEqual(['Agent', 'Run', 'Approval', 'Kill']);
  expect(labels(OWNER, without('agp.identity'))).toEqual(['Agent', 'Run']);
  expect(labels(ADMIN, without('exec.temporal'))).toEqual(['Agent', 'Agent evidence trail', 'Run', 'Kill', 'Audit event']);
  expect(labels(AUDITOR, without('audit-trail'))).toEqual(['Run']);
  expect(labels(ADMIN, without('agp.core'))).toEqual(['Agent evidence trail', 'Approval', 'Kill', 'Audit event']);
  expect(labels(CHECKER)).toEqual([]);
  expect(labels(ADMIN, ALL, decision({ agent_id: null, agent_run_id: null, approval_id: null, kill_id: null }))).toEqual(['Audit event']);
  api();
  const html = await page();
  expect(html).toContain('<nav aria-label="Related"><ul class="ag-inline-list">');
  expect(html).toContain(`<a href="/audit/trail?view=agent&amp;agent_id=${AGENT}">Agent evidence trail</a>`);
  for (const link of ['>Agent</a>', '>Approval</a>', '>Kill</a>']) expect(html, link).not.toContain(link);
});

test('a non-UUID id renders not found with no read', async () => {
  for (const id of ['not-a-uuid', `${DECISION}x`, DECISION.toUpperCase()]) {
    const reads = api();
    expect(await page(id), id).toContain('Not found');
    expect(reads, id).toEqual(SESSION_READS);
  }
  let reads = api({}, CHECKER);
  let html = await page();
  expect(html).toContain('You do not have permission');
  expect(html).toContain('<code class="ag-code">audit.read</code>');
  expect(reads).toEqual(SESSION_READS);
  reads = api({}, OWNER, without('agp.policy'));
  expect(await page()).toContain('Not found');
  expect(reads).toEqual(SESSION_READS);
  api({}, OWNER);
  expect(await page()).toContain('<h1>Policy decision</h1>');
  api({ [DETAIL_PATH]: { status: 404, body: {} } });
  html = await page();
  expect(html).toContain('Not found');
  expect(html).not.toContain('Verify signature');
});

test('the decision page shows its facts and offers Refresh with no poll', async () => {
  const reads = api();
  const html = await page();
  expect(reads).toEqual([...SESSION_READS, DETAIL_PATH]);
  for (const text of ['<dt>Outcome</dt><dd><span class="ag-badge ag-status-denied"', '<dt>Stage</dt><dd>Policy</dd>', '<dt>Caller</dt><dd>Agent</dd>',
    '<dt>Risk decision</dt><dd>Needs approval</dd>', '<dt>Agent</dt><dd>Support Copilot</dd>', '<dt>Tool version</dt><dd>3</dd>',
    '<dt>Dry run</dt><dd>No</dd>', '<dt>Delegation</dt><dd>None</dd>', '<a href="/audit/decisions">All policy decisions</a>',
    `<a class="ag-button" href="/audit/decisions/${DECISION}">Refresh</a>`, '<code class="ag-code">off_hours</code>']) {
    expect(html).toContain(text);
  }
  const root = fileURLToPath(new URL('../../', import.meta.url));
  for (const file of ['app/(console)/audit/decisions/[id]/page.tsx', 'areas/audit/VerifySignature.tsx', 'areas/audit/ReplayDecision.tsx']) {
    const source = readFileSync(path.join(root, file), 'utf8');
    for (const live of ['RefreshOnFocus', 'usePoll', 'setInterval', 'addEventListener']) expect(source, `${file} ${live}`).not.toContain(live);
  }
});

test('replay targets load only when chosen and drafts are read in the draft state', async () => {
  replay();
  expect(targets.calls).toEqual([]);
  await replay().onChoose('recorded');
  await replay().onChoose('version');
  await replay().onChoose('version');
  await replay().onChoose('draft');
  expect(targets.calls).toEqual(['version', 'draft']);
  expect(replay().state.picked).toEqual({ version: '7', draft: DRAFT });
  const form = render(<ReplayDecisionView {...replay()} />);
  expect(form).toContain('<option value="0189abcd-0000-7000-8000-000000000009" selected="">payments, revision 2, based on version 7</option>');
  hooks.slots = [];
  targets.answer = { kind: 'ok', options: [] };
  const sent = browser([]);
  await replay().onChoose('version');
  await replay().onReplay();
  expect(replay().state.problem).toBe(CHOOSE_VERSION_TEXT);
  expect(sent).toEqual([]);
  const actual = await vi.importActual<typeof import('../../areas/audit/actions-decisions')>('../../areas/audit/actions-decisions');
  const reads = api();
  expect(await actual.replayTargets('version')).toEqual({ kind: 'ok', options: [{ value: '7', label: 'Version 7 (current)' }, { value: '6', label: 'Version 6' }] });
  expect(await actual.replayTargets('draft')).toEqual({ kind: 'ok', options: [{ value: DRAFT, label: 'payments, revision 2, based on version 7' }] });
  expect(reads).toEqual(['/v1/policy/versions', '/v1/policy/drafts?state=draft']);
});

test('the decision controls import nothing server only', () => {
  const root = fileURLToPath(new URL('../../', import.meta.url));
  const entries = ['areas/audit/VerifySignature.tsx', 'areas/audit/ReplayDecision.tsx'].map(file => path.join(root, file));
  for (const entry of entries) expect(readFileSync(entry, 'utf8').startsWith("'use client';\n"), entry).toBe(true);
  const actionSource = readFileSync(path.join(root, 'areas/audit/actions-decisions.ts'), 'utf8');
  expect(actionSource.startsWith("'use server';\n")).toBe(true);
  // A server action module may export only async functions (and types); Next refuses anything else at build.
  expect(actionSource).not.toMatch(/^export\s+(?!async\s+function\b|type\b)/m);
  const seen = new Set<string>();
  const bare = new Set<string>();
  const boundaries = new Set<string>();
  const queue = [...entries];
  const relative = (file: string) => path.relative(root, file).split(path.sep).join('/');
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    const source = readFileSync(file, 'utf8');
    if (!entries.includes(file) && /^\s*['"]use server['"]/.test(source)) { boundaries.add(relative(file)); continue; }
    seen.add(file);
    for (const specifier of valueImports(source)) {
      if (!specifier.startsWith('.')) { bare.add(specifier); continue; }
      const next = resolveImport(file, specifier);
      expect(next, `${relative(file)}: ${specifier}`).not.toBeNull();
      queue.push(next!);
    }
  }
  expect([...boundaries]).toEqual(['areas/audit/actions-decisions.ts']);
  const files = [...seen].map(relative);
  for (const reached of ['areas/audit/decision.ts', 'areas/audit/labels.ts', 'lib/api/mutate.ts']) expect(files).toContain(reached);
  for (const server of ['lib/api/request.ts', 'lib/session/session.ts', 'lib/shell/reads.ts', 'lib/nav.ts', 'areas/operate/agents.ts']) {
    expect(files, `the controls reach ${server}`).not.toContain(server);
  }
  for (const forbidden of ['next/headers', 'server-only']) expect([...bare]).not.toContain(forbidden);
});

// Every value import (static, side-effect, re-export and dynamic); a type-only import is erased and not followed.
function valueImports(source: string): string[] {
  return [/^(?:import|export)\s+(?!type\s)(?:[^'";]*?\s+from\s+)?['"]([^'"]+)['"]/gm, /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g]
    .flatMap(pattern => [...source.matchAll(pattern)].map(match => match[1]!));
}

function resolveImport(from: string, specifier: string): string | null {
  const base = path.resolve(path.dirname(from), specifier);
  for (const candidate of [base, `${base}.ts`, `${base}.tsx`, path.join(base, 'index.ts'), path.join(base, 'index.tsx')]) {
    try {
      if (/\.tsx?$/.test(candidate)) { readFileSync(candidate); return candidate; }
    } catch { /* try the next candidate */ }
  }
  return null;
}

test('the history heading is not repeated as the caption of its table', async () => {
  api({ [DETAIL_PATH]: { body: decision({ history: [{ seq: 1, tool: 'crm.read', outcome: 'allowed', taint_labels: [], at, run_id: RUN }] }) } });
  const html = await page();
  expect(html.split('History the policy saw')).toHaveLength(2);
  expect(html).toContain('>Earlier calls</caption>');
});
