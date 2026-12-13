import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';

// spec §3-§4: every UI call reaches the control API on its served path. Server
// fetchers use <origin>/v1/... (or the allowlisted /api/v1 routes) with the per-call role;
// browser calls are same-origin /v1/... through apiFetch.
// the audit trail page also reads the tenant's audit events, which control-api serves as
// GET /api/v1/audit-events (shared/audit.Register), and the agents that have runs (GET /v1/agent-runs).
const jar = vi.hoisted(() => ({ cookies: new Map<string, string>() }));
vi.mock('next/headers', () => ({
  cookies: async () => ({ get: (name: string) => (jar.cookies.has(name) ? { name, value: jar.cookies.get(name)! } : undefined) }),
}));
const spy = vi.hoisted(() => ({ apiFetch: [] as string[] }));
vi.mock('../../lib/api/transport', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api/transport')>();
  return { ...actual, apiFetch: (input: string, init?: RequestInit) => { spy.apiFetch.push(input); return actual.apiFetch(input, init); } };
});

import { fetchInventory } from '../../lib/api/agents';
import { fetchCapabilityGraph } from '../../lib/agents/capability-graph';
import { fetchA2ACoverage } from '../../lib/api/a2a';
import { fetchApprovals, submitDecision } from '../../lib/api/approvals';
import { fetchInbox } from '../../components/approvals/InboxList';
import { defaultTransport, fetchApprovalArguments } from '../../lib/api/approval-arguments';
import { engageKill, fetchKillRecovery, fetchKills } from '../../lib/api/kill';
import { getPacks } from '../../lib/packs';
import { DEFAULT_TRANSPORT } from '../../components/approvals/ApproveDeny';
import AuditTrail from '../../app/audit/trail/page';
import StatusPage from '../../app/status/page';

const TENANT = '01900000-0000-7000-8000-0000000000a1';
const PRINCIPAL = '01900000-0000-7000-8000-0000000000b1';
const ID = '01900000-0000-7000-8000-0000000000c1';
const ORIGIN = 'http://cp.test:18080';

type Call = { url: string; init?: RequestInit };
function stubFetch(): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => { calls.push({ url, init }); return new Response('{}', { status: 503 }); }));
  return calls;
}
const header = (call: Call, name: string) => new Headers(call.init?.headers).get(name);

beforeEach(() => {
  for (const key of ['APP_AUTH_MODE', 'APP_MODE', 'APP_MOCK_AUTH', 'CONTROL_API_ORIGIN', 'CONTROL_API_URL', 'APP_LOCAL_TENANT_ID', 'APP_LOCAL_PRINCIPAL_ID']) vi.stubEnv(key, undefined);
  jar.cookies.clear();
  spy.apiFetch.length = 0;
});
afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

describe('ServerCallsUseV1Paths', () => {
  beforeEach(() => {
    vi.stubEnv('APP_MODE', 'local');
    vi.stubEnv('APP_MOCK_AUTH', 'enabled');
    vi.stubEnv('CONTROL_API_ORIGIN', ORIGIN);
    vi.stubEnv('APP_LOCAL_TENANT_ID', TENANT);
    vi.stubEnv('APP_LOCAL_PRINCIPAL_ID', PRINCIPAL);
  });

  it('calls each served path with the per-call local role', async () => {
    const calls = stubFetch();
    await fetchInventory();
    await fetchCapabilityGraph();
    await fetchA2ACoverage();
    await fetchApprovals();
    await fetchInbox();
    await getPacks();
    await fetchApprovalArguments(ID);
    await fetchKillRecovery(ID);
    await fetchKills();
    await AuditTrail({ searchParams: Promise.resolve({ agent: ID, from: '2026-09-01T00:00:00Z', to: '2026-09-02T00:00:00Z' }) });
    await StatusPage();
    expect(calls.map((c) => [c.url, header(c, 'X-Ent-Local-Role')])).toEqual([
      [`${ORIGIN}/v1/agents`, 'auditor'],
      [`${ORIGIN}/v1/agents/capability-graph`, 'auditor'],
      [`${ORIGIN}/v1/a2a/coverage`, 'agent-owner'],
      [`${ORIGIN}/v1/approvals?state=pending`, 'admin'],
      [`${ORIGIN}/v1/approvals?state=pending`, 'admin'],
      [`${ORIGIN}/api/v1/packs`, 'admin'],
      [`${ORIGIN}/v1/approvals/${ID}/arguments`, 'admin'],
      [`${ORIGIN}/v1/kill/${ID}`, 'operator'],
      [`${ORIGIN}/v1/kill`, 'operator'],
      [`${ORIGIN}/api/v1/agents/${ID}/evidence-trail?from=2026-09-01T00%3A00%3A00Z&to=2026-09-02T00%3A00%3A00Z`, 'auditor'],
      [`${ORIGIN}/v1/agent-runs?limit=100`, 'admin'],
      [`${ORIGIN}/status`, null],
    ]);
    for (const call of calls.slice(0, -1)) {
      expect(header(call, 'X-Ent-Local-Tenant')).toBe(TENANT);
      expect(header(call, 'X-Ent-Local-Principal')).toBe(PRINCIPAL);
    }
    // The public status page never sends an identity.
    expect([...new Headers(calls.at(-1)!.init?.headers).keys()]).toEqual([]);
  });

  it('getPacks keeps the legacy CONTROL_API_URL target when only it is set', async () => {
    vi.stubEnv('CONTROL_API_ORIGIN', undefined);
    vi.stubEnv('CONTROL_API_URL', 'http://127.0.0.1:18080/api/v1/packs');
    const calls = stubFetch();
    await getPacks();
    expect(calls[0].url).toBe('http://127.0.0.1:18080/api/v1/packs');
  });

  it('session mode forwards only ag_session, and none mode sends nothing', async () => {
    vi.stubEnv('APP_AUTH_MODE', 'session');
    jar.cookies.set('ag_session', 'sess-1');
    const calls = stubFetch();
    await fetchInventory();
    await getPacks();
    expect(calls.map((c) => [c.url, header(c, 'Cookie'), header(c, 'X-Ent-Local-Tenant')])).toEqual([
      [`${ORIGIN}/v1/agents`, 'ag_session=sess-1', null],
      [`${ORIGIN}/api/v1/packs`, 'ag_session=sess-1', null],
    ]);
    vi.stubEnv('APP_AUTH_MODE', 'oidc');
    vi.stubEnv('APP_MODE', 'prod-saas');
    await fetchInventory();
    await fetchApprovals();
    await fetchApprovalArguments(ID);
    expect(await getPacks()).toEqual({ status: 'unauthorized' });
    expect(await defaultTransport()).toBeNull();
    expect(calls).toHaveLength(2);
  });

  it('an invalid origin is unavailable without a request', async () => {
    vi.stubEnv('CONTROL_API_ORIGIN', 'http://cp.test:18080/api');
    const calls = stubFetch();
    expect(await getPacks()).toEqual({ status: 'unavailable' });
    expect(await fetchInventory()).toEqual({ status: 'unavailable' });
    expect(await fetchApprovals()).toEqual({ status: 'unavailable' });
    expect(calls).toEqual([]);
  });
});

describe('BrowserTransportsSameOriginV1', () => {
  beforeEach(() => {
    vi.stubGlobal('window', {});
    vi.stubGlobal('document', { cookie: 'ag_csrf=csrf-1' });
  });

  it('the browser transports have an empty base', async () => {
    expect(DEFAULT_TRANSPORT).toEqual({ base: '' });
    expect(await defaultTransport()).toEqual({ base: '' });
  });

  it('browser calls are same-origin /v1 through apiFetch, with CSRF on unsafe methods', async () => {
    const calls = stubFetch();
    await fetchApprovalArguments(ID);
    await submitDecision(DEFAULT_TRANSPORT, ID, 'approve', 'ui-approve-key');
    await fetchKillRecovery(ID);
    await engageKill('agent', ID, 'reason');
    expect(calls.map((c) => [c.url, c.init?.method ?? 'GET', header(c, 'X-CSRF-Token')])).toEqual([
      [`/v1/approvals/${ID}/arguments`, 'GET', null],
      [`/v1/approvals/${ID}/approve`, 'POST', 'csrf-1'],
      [`/v1/kill/${ID}`, 'GET', null],
      ['/v1/kill', 'POST', 'csrf-1'],
    ]);
    expect(spy.apiFetch).toEqual([`/v1/approvals/${ID}/approve`, `/v1/kill/${ID}`, '/v1/kill']);
    expect(calls.every((c) => header(c, 'X-Ent-Local-Tenant') === null && header(c, 'Cookie') === null)).toBe(true);
  });
});

describe('NoApiV1PrefixOutsideAllowlist', () => {
  const root = path.resolve(__dirname, '../..');
  function files(dir: string): string[] {
    return readdirSync(dir).flatMap((name) => {
      const full = path.join(dir, name);
      return statSync(full).isDirectory() ? files(full) : /\.(ts|tsx)$/.test(name) ? [full] : [];
    });
  }
  const ALLOWED = [/^\/api\/v1\/packs(?![\w/-])/, /^\/api\/v1\/agents\/(\$\{[^}]*\}|\{id\})\/evidence-trail(?![\w/-])/,
    /^\/api\/v1\/audit-events(?![\w/-])/];

  it('only /api/v1/packs, the evidence trail and the audit events keep the /api/v1 prefix, and no base adds /api', () => {
    const offenders: string[] = [];
    const sources = ['app', 'lib', 'components'].flatMap((d) => files(path.join(root, d)));
    expect(sources.length).toBeGreaterThan(40);
    for (const file of sources) {
      const text = readFileSync(file, 'utf8');
      for (const match of text.matchAll(/\/api\/v1[^'"`\s]*/g)) {
        if (!ALLOWED.some((re) => re.test(match[0]))) offenders.push(`${path.relative(root, file)}: ${match[0]}`);
      }
      for (const match of text.matchAll(/['"`]\/api\/?['"`]/g)) offenders.push(`${path.relative(root, file)}: base ${match[0]}`);
    }
    expect(offenders).toEqual([]);
  });
});
