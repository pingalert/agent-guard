import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { isValidElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ArgsDisplay, toCallBinding } from '../../components/approvals/ArgsDisplay';
import { RiskBreakdown } from '../../components/approvals/RiskBreakdown';
import { InboxList, listInbox, toInboxItems } from '../../components/approvals/InboxList';
import InboxPage from '../../app/approvals/inbox/page';
import fixture from '../../e2e/fixtures/hitl-inbox-redact.json';

// DoD "No secret values in args display (redact)". The public approval API
// never returns argument content (internal/modules/governance/hitl ApprovalRequest: args_ref
// names the stored invocation, args_sha256 is the digest the one-shot capability binds), so
// the args view shows exactly the bound call. A strict field allowlist means argument,
// envelope or credential data a server may add later never reaches props, the DOM or logs,
// and an allowlisted field carrying anything but its documented shape fails closed.

const SENTINELS = fixture.sentinels;
const SECRET_WORD = /token|secret|password|api_key/i;
const recorded = fixture.recorded_item;
const withInjected = { ...recorded, ...fixture.injected };
const body = (items: unknown[]) => ({ items });

function assertClean(text: string) {
  for (const s of SENTINELS) expect(text).not.toContain(s);
  for (const v of fixture.expect.argument_values) expect(text).not.toContain(v);
}

let consoleCalls: unknown[][] = [];
beforeEach(() => {
  consoleCalls = [];
  for (const method of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) {
    vi.spyOn(console, method).mockImplementation((...args: unknown[]) => { consoleCalls.push(args); });
  }
  vi.stubEnv('APP_MODE', 'local');
  vi.stubEnv('APP_MOCK_AUTH', 'enabled');
});
afterEach(() => {
  // Never log args: nothing in this suite may reach the console at all.
  expect(consoleCalls).toEqual([]);
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

/** Walks a React element tree, checking the props of every element and expanding our own components. */
function walkProps(node: ReactNode, visit: (props: unknown) => void, expand: Set<unknown>) {
  if (Array.isArray(node)) { for (const child of node) walkProps(child, visit, expand); return; }
  if (!isValidElement(node)) return;
  const { children, ...props } = node.props as Record<string, unknown> & { children?: ReactNode };
  visit(props);
  if (typeof node.type === 'function' && expand.has(node.type)) {
    walkProps((node.type as (p: unknown) => ReactNode)(node.props), visit, expand);
  }
  walkProps(children, visit, expand);
}

describe('toCallBinding (allowlist)', () => {
  it('maps exactly the bound call fields from the recorded wire item', () => {
    expect(toCallBinding(recorded)).toEqual({
      approvalId: recorded.id, tenantId: recorded.tenant_id, agentRunId: recorded.agent_run_id,
      capability: recorded.capability, toolVersion: 1, resourceType: 'refund', resourceId: recorded.resource.id,
      environment: 'staging', requesterPrincipalId: recorded.requester_principal_id,
      argsRef: recorded.args_ref, argsSha256: recorded.args_sha256,
    });
  });

  it('drops argument, envelope and credential data a server adds next to the allowlisted fields', () => {
    const binding = toCallBinding(withInjected);
    expect(binding).not.toBeNull();
    assertClean(JSON.stringify(binding));
    expect(JSON.stringify(binding)).not.toMatch(SECRET_WORD);
  });

  it('fails closed when an allowlisted field carries anything but its documented shape', () => {
    for (const { field, value } of fixture.smuggled) {
      const raw = { ...recorded, [field]: value };
      if (field !== 'risk_breakdown') expect(toCallBinding(raw), field).toBeNull();
      expect(toInboxItems(body([raw])), field).toBeNull();
    }
  });

  it('accepts args_ref only as the exact tenant key of this approval', () => {
    const other = '01999999-0000-7000-8000-000000000002';
    const variants = [
      `tenants/${other}/hitl/approvals/${recorded.id}/invocation.json`,
      `tenants/${recorded.tenant_id}/hitl/approvals/01999999-0000-7000-8000-00000000a002/invocation.json`,
      `tenants/${recorded.tenant_id}/hitl/approvals/${recorded.id}/../invocation.json`,
      `/tenants/${recorded.tenant_id}/hitl/approvals/${recorded.id}/invocation.json`,
      `${recorded.args_ref} `, '', null, undefined, 42,
    ];
    for (const args_ref of variants) expect(toCallBinding({ ...recorded, args_ref }), String(args_ref)).toBeNull();
    for (const args_sha256 of [recorded.args_sha256.toUpperCase(), recorded.args_sha256.slice(1), `${recorded.args_sha256}0`, null]) {
      expect(toCallBinding({ ...recorded, args_sha256 })).toBeNull();
    }
  });

  it('fails closed on kind, ids, tool version, environment and resource it cannot verify', () => {
    const bad: Record<string, unknown>[] = [
      { kind: 'change_request' }, { kind: undefined }, { tenant_id: 'not-a-uuid' }, { id: recorded.id.toUpperCase() },
      { agent_run_id: undefined }, { requester_principal_id: 7 }, { tool_version: 0 }, { tool_version: '1' },
      { environment: 'prod' }, { resource: null }, { resource: { type: 'refund' } }, { resource: { type: '', id: recorded.resource.id } },
      { resource: { type: 'refund', id: 'x' } }, { capability: 'Payments.Refund' },
    ];
    for (const patch of bad) expect(toCallBinding({ ...recorded, ...patch }), JSON.stringify(patch)).toBeNull();
    for (const raw of [undefined, null, 'x', [], [recorded]]) expect(toCallBinding(raw)).toBeNull();
  });
});

describe('ArgsDisplay', () => {
  it('shows the bound call and digest, never argument values', () => {
    const markup = renderToStaticMarkup(<ArgsDisplay binding={toCallBinding(withInjected)!} />);
    expect(markup).toContain(recorded.args_sha256);
    expect(markup).toContain(recorded.args_ref);
    expect(markup).toContain('payments.refund.execute');
    expect(markup).toContain(recorded.resource.id);
    expect(markup).toContain('data-testid="args-withheld"');
    assertClean(markup);
    expect(markup).not.toMatch(SECRET_WORD);
  });
});

describe('InboxList', () => {
  it('maps only allowlisted fields and renders args, risk and the decision control with no secret in DOM or props', () => {
    const items = toInboxItems(body([withInjected]));
    expect(items).toHaveLength(1);
    assertClean(JSON.stringify(items));

    const element = <InboxList items={items!} />;
    const visited: string[] = [];
    walkProps(element, (props) => visited.push(JSON.stringify(props)), new Set([InboxList, ArgsDisplay, RiskBreakdown]));
    expect(visited.length).toBeGreaterThan(5);
    for (const props of visited) assertClean(props);

    const markup = renderToStaticMarkup(element);
    assertClean(markup);
    expect(markup).toContain(`data-approval-id="${recorded.id}"`);
    expect(markup).toContain('data-testid="args-binding"');
    expect(markup).toContain('data-testid="risk-breakdown"');
    expect(markup).toContain('data-decision="approve"');
    expect(markup).toContain('data-decision="deny"');
  });

  it('makes the whole list unverifiable when one item is (fail closed, like the approvals client)', () => {
    expect(toInboxItems(body([recorded, { ...recorded, args_sha256: 'x' }]))).toBeNull();
    expect(toInboxItems(body([{ ...recorded, state: 'weird' }]))).toBeNull();
    for (const raw of [undefined, null, [], {}, { items: {} }]) expect(toInboxItems(raw)).toBeNull();
    expect(toInboxItems(body([]))).toEqual([]);
  });

  it('lists pending requests only and shows the empty state otherwise', () => {
    const decided = { ...recorded, state: 'denied', decider_principal_id: '01999999-0000-7000-8000-0000000000b0', decided_at: '2026-09-30T12:05:00Z' };
    const markup = renderToStaticMarkup(<InboxList items={toInboxItems(body([decided]))!} />);
    expect(markup).toContain('data-testid="inbox-empty"');
    expect(markup).not.toContain(recorded.args_sha256);
  });
});

describe('listInbox (public HTTP)', () => {
  it('maps statuses and never returns injected data', async () => {
    const cases: [Response, string][] = [
      [Response.json(body([withInjected])), 'ok'], [new Response('{}', { status: 401 }), 'unauthorized'],
      [new Response('{}', { status: 404 }), 'not_entitled'], [new Response('{}', { status: 500 }), 'unavailable'],
      [new Response('{}', { status: 503 }), 'unavailable'], [new Response('not json', { status: 200 }), 'unavailable'],
      [Response.json(body([{ ...recorded, args_ref: fixture.smuggled[0].value }])), 'unavailable'],
    ];
    for (const [response, status] of cases) {
      const fetchMock = vi.fn(async () => response);
      vi.stubGlobal('fetch', fetchMock);
      const result = await listInbox({ base: 'http://api.test', headers: { 'X-Test': '1' } });
      expect(result.status).toBe(status);
      assertClean(JSON.stringify(result));
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
      expect(url).toBe('http://api.test/v1/approvals?state=pending');
      expect(init.method ?? 'GET').toBe('GET');
    }
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('down'); }));
    expect((await listInbox({ base: 'http://api.test' })).status).toBe('unavailable');
  });
});

describe('/approvals/inbox page', () => {
  async function render(response: Response) {
    vi.stubGlobal('fetch', vi.fn(async () => response));
    return renderToStaticMarkup(await InboxPage());
  }

  it('renders the inbox from the live list without any secret value', async () => {
    const markup = await render(Response.json(body([withInjected])));
    assertClean(markup);
    expect(markup).toContain(recorded.args_sha256);
    expect(markup).toContain('data-testid="risk-breakdown"');
  });

  it('pack off (agp.identity, an indistinguishable 404) renders the Next.js not-found page', async () => {
    await expect(render(new Response('{}', { status: 404 }))).rejects.toMatchObject({ digest: expect.stringContaining('404') });
  });

  it('unauthenticated redirects to /login; outside the local preview no request is made', async () => {
    await expect(render(new Response('{}', { status: 401 }))).rejects.toMatchObject({ digest: expect.stringContaining('/login') });
    vi.stubEnv('APP_MODE', 'prod-saas');
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    await expect(InboxPage()).rejects.toMatchObject({ digest: expect.stringContaining('/login') });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('an unavailable service or an unverifiable list renders the alert, never partial data', async () => {
    for (const response of [new Response('{}', { status: 503 }), Response.json(body([recorded, { ...recorded, ...{ environment: fixture.smuggled[2].value } }]))]) {
      const markup = await render(response);
      expect(markup).toContain('role="alert"');
      expect(markup).not.toContain(recorded.args_sha256);
      assertClean(markup);
    }
  });
});
