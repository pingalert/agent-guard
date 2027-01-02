import { readFileSync } from 'node:fs';
import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import type { AgentView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { getSession } from '../../lib/session/session';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined }) }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const ADMIN = ['agent.manage', 'directory.read', 'tool.register', 'mcp.register', 'policy.draft', 'a2a.grant',
  'marketplace.approve', 'tool.classify', 'delegation.grant', 'delegation.revoke', 'approval.decide', 'approval.deny',
  'riskcontext.approve', 'riskcontext.reject', 'policy.propose', 'kill.engage', 'kill.manage', 'agent.sponsor',
  'audit.read', 'entitlement.manage', 'session.manage'];
const OPERATOR = ADMIN.filter(c => !['agent.sponsor', 'audit.read', 'entitlement.manage', 'session.manage'].includes(c));
const OWNER = ['agent.manage', 'directory.read', 'a2a.grant'];
const AUDITOR = ['audit.read', 'directory.read'];
const ALL = ['agp.core', 'agp.identity', 'agp.a2a', 'exec.temporal'];
const uuid = (n: number) => `0189abcd-0000-7000-8000-${String(n).padStart(12, '0')}`;
const [AGENT, SPONSOR, VERSION, DEPARTED, NEW, TENANT, SHADOW, DRIFTED] = [1, 2, 3, 4, 5, 9, 10, 11].map(uuid);
const at = '2026-12-01T10:00:00Z';
const agent: AgentView = { id: AGENT, tenant_id: TENANT, name: 'hosted-agent', origin: 'hosted', attachment_mode: 'hosted',
  control_mode: 'enforce', observation_traces: 'optional', sponsor_principal_id: SPONSOR, qualify_eligible: false,
  state: 'active', version: 4, created_at: at, updated_at: at };
const suspendedAgent: AgentView = { ...agent, state: 'suspended_pending_sponsor', sponsor_grace_until: at };
const shadow: AgentView = { ...agent, id: SHADOW, name: '<b>shadow</b>', origin: 'discovered', attachment_mode: 'discovered',
  connector_kind: 'aws_agent_registry', region: 'eu-west-2', account: '123456789012' };
const drifted = { ...shadow, id: DRIFTED, name: 'drifted-agent', attachment_mode: 'external' };
const path = `/v1/agents/${AGENT}`;
const risk = `/v1/risk/context/agents/${AGENT}`;
const engaged = '/v1/kill?status=engaged&limit=200';
const acknowledged = '/v1/kill?status=acknowledged&limit=200';
const runs = `/v1/agent-runs?agent_id=${AGENT}&limit=20`;
const taint = `/v1/agent-runs?agent_id=${AGENT}&state=taint_lost&limit=20`;
const kills = [
  ['agent', AGENT, 'engaged'], ['agent_version', VERSION, 'acknowledged'], ['tenant', TENANT, 'engaged'],
  ['agent', SHADOW, 'engaged'], ['agent', AGENT, 'reenabled'], ['agent', AGENT, 'expired'],
  ['tenant', uuid(8), 'engaged'], ['tool', AGENT, 'engaged'], ['agent_version', uuid(7), 'engaged'],
].map(([scope, scope_id, status], i) => ({ id: uuid(20 + i), scope, scope_id, status }));
type Call = { method: string; path: string; headers: Headers; body: RequestInit['body'] };
function api({ capabilities = ADMIN, packs = ALL, bodies = {} }: {
  capabilities?: string[]; packs?: string[]; bodies?: Record<string, unknown>;
} = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const responses: Record<string, unknown> = {
    '/auth/session': { principal_id: SPONSOR, tenant_id: TENANT, role: capabilities === ADMIN ? 'admin' : 'operator',
      display_name: 'Priya Nair', capabilities, bootstrap_admin: capabilities === ADMIN, idle_expires_at: at, absolute_expires_at: at },
    '/api/v1/packs': { packs: packs.map(pack_id => ({ pack_id, enabled: true })) },
    '/v1/principals?limit=200': { items: [{ principal_id: SPONSOR, display_name: 'Priya Nair' }, { principal_id: NEW, display_name: 'Sam Okafor' }] },
    '/v1/principals?limit=200&kind=group': { items: [] },
    '/v1/agents': { items: [agent, shadow, drifted] }, [path]: agent, [`/v1/agents/${SHADOW}`]: shadow,
    [`${path}/versions`]: { items: [{ id: VERSION, agent_id: AGENT, ordinal: 2, created_at: at, artifact_digest: 'abc', config_digest: 'def' }] },
    [`/v1/agents/${SHADOW}/versions`]: { items: [] },
    [engaged]: { items: kills.filter(k => k.status === 'engaged') }, [acknowledged]: { items: [kills[1]] },
    [runs]: { items: [] }, [taint]: { items: [] }, ...bodies,
  };
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
    const { pathname, search } = new URL(url, 'http://console.local');
    const key = pathname + search;
    calls.push({ method: init.method ?? 'GET', path: key, headers: new Headers(init.headers), body: init.body });
    const body = responses[key] ?? 404;
    return typeof body === 'number' ? Response.json({}, { status: body }) : Response.json(body);
  });
  return calls;
}
const paths = (calls: Call[]) => calls.map(c => c.path);
async function list(params: Record<string, string> = {}) {
  const { default: Page } = await import('../../app/(console)/operate/agents/page');
  return render(await Page({ searchParams: Promise.resolve(params) }));
}
async function detail(id = AGENT) {
  const { default: Page } = await import('../../app/(console)/operate/agents/[id]/page');
  return render(await Page({ params: Promise.resolve({ id }) }));
}

test('the registered tab hides discovered agents and the discovered tab shows connector region and account', async () => {
  const { DISCOVERED_TEXT } = await import('../../areas/operate/agents');
  const first = api();
  const registered = await list();
  expect(registered).toContain(`href="/operate/agents/${AGENT}"`);
  expect(registered).toContain('>Refresh</button>');
  expect(registered).not.toContain('shadow');
  expect(registered).not.toContain('drifted-agent');
  const second = api();
  const discovered = await list({ view: 'discovered' });
  for (const text of ['&lt;b&gt;shadow&lt;/b&gt;', 'drifted-agent', 'AWS agent registry', 'eu-west-2', '123456789012', DISCOVERED_TEXT]) {
    expect(discovered).toContain(text);
  }
  expect(discovered).not.toContain(agent.name);
  expect(registered + discovered).not.toContain('style=');
  for (const calls of [first, second]) expect(paths(calls).filter(p => p.startsWith('/v1/agents'))).toEqual(['/v1/agents']);
});

test('a discovered agent the connector gave no connector region or account shows None in those cells', async () => {
  const bare = { ...shadow, id: uuid(12), name: 'bare-agent', connector_kind: undefined, region: '', account: undefined };
  api({ bodies: { '/v1/agents': { items: [bare] } } });
  const html = await list({ view: 'discovered' });
  expect(html).toContain('bare-agent');
  expect(html.match(/<td>None<\/td>/g) ?? []).toHaveLength(3);
  api();
  const full = await list({ view: 'discovered' });
  expect(full).toContain('<td>AWS agent registry</td>');
  expect(full).toContain('<td>eu-west-2</td>');
  expect(full).not.toContain('<td>None</td>');
});

test('a discovered agent gets no kill links and says why', async () => {
  const { DISCOVERED_TEXT, killHref } = await import('../../areas/operate/agents');
  api();
  const html = await detail(SHADOW);
  expect(html).toContain(DISCOVERED_TEXT);
  expect(html).not.toContain('/operate/kills/new');
  const active = await detail();
  expect(active).toContain(`/operate/kills/new?scope=agent&amp;scope_id=${AGENT}`);
  expect(active).toContain(`/operate/kills/new?scope=agent_version&amp;scope_id=${VERSION}`);
  expect(killHref('agent', AGENT)).toBe(`/operate/kills/new?scope=agent&scope_id=${AGENT}`);
});

test('agentKills keeps active agent version and tenant kills only', async () => {
  const { agentKills } = await import('../../areas/operate/agents');
  expect(agentKills(kills, AGENT, [VERSION], TENANT).map(k => k.id)).toEqual([uuid(20), uuid(21), uuid(22)]);
});

test('kills and kill links are hidden without kill.manage', async () => {
  const { MORE_KILLS_TEXT } = await import('../../areas/operate/agents');
  const owner = api({ capabilities: OWNER });
  const html = await detail();
  expect(paths(owner).some(p => p.startsWith('/v1/kill'))).toBe(false);
  expect(html).not.toContain('Active kills');
  expect(html).not.toContain('/operate/kills/');
  const admin = api({ bodies: { [engaged]: { items: [kills[0], kills[2], kills[3]], next_cursor: 'next' } } });
  const active = await detail();
  expect(paths(admin)).toEqual(expect.arrayContaining([engaged, acknowledged]));
  for (const k of kills.slice(0, 3)) expect(active).toContain(`/operate/kills/${k.id}`);
  expect(active).not.toContain(`/operate/kills/${kills[3].id}`);
  expect(active).toContain('>Engaged</span>');
  expect(active).toContain(MORE_KILLS_TEXT);
});

test('with agp.identity off trust is hidden and no risk read is made', async () => {
  const { loadTrust } = await import('../../areas/operate/agents');
  const packs = ['agp.core'];
  const calls = api({ packs });
  expect(await detail()).not.toContain('Trust score');
  expect(paths(calls).some(p => p.startsWith('/v1/risk/'))).toBe(false);
  const direct = api({ packs });
  expect(await loadTrust(AGENT, packs)).toEqual({ kind: 'off' });
  expect(direct).toEqual([]);
});

test('the trust score shows its revision and approver and a 404 says none is approved', async () => {
  const { loadTrust, NO_TRUST_TEXT } = await import('../../areas/operate/agents');
  const score = { agent_id: AGENT, trust_score: 72, revision: 3, approved_by: SPONSOR, proposed_by: NEW, updated_at: at };
  api({ bodies: { [risk]: score, [path]: { ...agent, sponsor_principal_id: NEW } } });
  const html = await detail();
  for (const text of ['72 / 100', '>3<', 'Priya Nair']) expect(html).toContain(text);
  api();
  expect(await detail()).toContain(NO_TRUST_TEXT);
  expect(await loadTrust(AGENT, ALL)).toEqual({ kind: 'none' });
  for (const body of [503, { ...score, trust_score: 101 }, { ...score, revision: 1.5 }, { ...score, approved_by: null }]) {
    api({ bodies: { [risk]: body } });
    expect(await loadTrust(AGENT, ALL)).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
    expect(await detail()).toContain(agent.name);
  }
});

test('taint lists taint-lost runs with the tainted badge', async () => {
  const run = { id: uuid(42), agent_id: AGENT, agent_version_ordinal: 2, purpose: 'Check', environment: 'ci', state: 'taint_lost', started_at: at };
  const calls = api({ bodies: { [taint]: { items: [run] } } });
  const html = await detail();
  expect(paths(calls)).toEqual(expect.arrayContaining([taint, runs]));
  for (const text of ['class="ag-badge ag-status-tainted"', '>Taint lost</span>', `/operate/runs/${run.id}`, `/operate/runs?agent_id=${AGENT}`]) expect(html).toContain(text);
});

test('re-sponsor sends If-Match with the agent version and keeps the other fields', async () => {
  const { responsor } = await import('../../areas/operate/Responsor');
  const calls = api();
  expect(await responsor(suspendedAgent, NEW, 'key-1')).toEqual({ kind: 'ok' });
  expect(calls).toHaveLength(1);
  expect(calls[0]).toMatchObject({ method: 'PATCH', path });
  expect(calls[0].headers.get('If-Match')).toBe('4');
  expect(calls[0].headers.get('Idempotency-Key')).toBe('key-1');
  expect(JSON.parse(String(calls[0].body))).toEqual({ name: agent.name, attachment_mode: 'hosted', control_mode: 'enforce',
    observation_traces: 'optional', sponsor_principal_id: NEW, qualify_eligible: false });
});

test('re-sponsor maps 409 and 412 to a conflict and keeps one key for one choice', async () => {
  const { responsor, responsorBody, responsorText, CONFLICT_TEXT } = await import('../../areas/operate/Responsor');
  const keep = keyKeeper();
  const key = keep(responsorBody(agent, NEW));
  expect(keep(responsorBody(agent, NEW))).toBe(key);
  expect(keep(responsorBody(agent, SPONSOR))).not.toBe(key);
  for (const status of [409, 412]) {
    api({ bodies: { [path]: status } });
    const result = await responsor(suspendedAgent, NEW, key);
    expect(result).toEqual({ kind: 'conflict' });
    expect(responsorText(result)).toBe(CONFLICT_TEXT);
  }
  api({ bodies: { [path]: 403 } });
  expect(await responsor(suspendedAgent, NEW, key)).toEqual({ kind: 'failed', outcome: { kind: 'forbidden' } });
});

test('re-sponsor shows only to agent.sponsor holders on a suspended agent', async () => {
  const { canResponsor, SUSPENDED_TEXT } = await import('../../areas/operate/agents');
  const bodies = { [path]: suspendedAgent };
  api({ bodies });
  const admin = (await getSession())!;
  expect(canResponsor(admin, suspendedAgent)).toBe(true);
  expect(canResponsor(admin, agent)).toBe(false);
  const html = await detail();
  for (const text of ['>Re-sponsor</button>', 'Needs a sponsor', 'Sponsor grace ends', SUSPENDED_TEXT, '>Sam Okafor</option>']) {
    expect(html.replaceAll('&#x27;', "'")).toContain(text);
  }
  expect(html).not.toContain('>Priya Nair</option>');
  api({ capabilities: OPERATOR, bodies });
  expect(canResponsor((await getSession())!, suspendedAgent)).toBe(false);
  expect(await detail()).not.toContain('Re-sponsor');
});

test('an unnamed sponsor shows as a copyable ID', async () => {
  api({ bodies: { [path]: { ...agent, sponsor_principal_id: DEPARTED } } });
  const html = await detail();
  expect(html).toContain(`<code class="ag-code">${DEPARTED}</code>`);
  expect(html).toContain('Copy principal ID');
  api();
  expect(await detail()).toContain('Priya Nair');
  const calls = api({ capabilities: ['agent.manage'] });
  expect(await detail()).toContain('Copy principal ID');
  expect(paths(calls).some(p => p.startsWith('/v1/principals'))).toBe(false);
});

test('an auditor deep link to an agent renders PermissionDenied naming agent.manage', async () => {
  for (const page of [list, detail]) {
    const calls = api({ capabilities: AUDITOR });
    const html = await page();
    expect(html).toContain('You do not have permission');
    expect(html).toContain('<code class="ag-code">agent.manage</code>');
    expect(paths(calls)).toEqual(['/auth/session', '/api/v1/packs']);
  }
});

test('agentPage gives 50 rows and the last id as the cursor', async () => {
  const { agentPage, agentListPage } = await import('../../areas/operate/agents');
  const items = Array.from({ length: 120 }, (_, i) => ({ id: uuid(i) }));
  const first = agentPage(items, agentListPage({}));
  expect(first).toEqual({ rows: items.slice(0, 50), nextCursor: items[49].id });
  const second = agentListPage({ cursor: items[49].id });
  expect(agentPage(items, second)).toEqual({ rows: items.slice(50, 100), nextCursor: items[99].id });
  expect(agentPage(items.slice(0, 100), second).nextCursor).toBeNull();
  expect(agentPage(items, agentListPage({ cursor: items[99].id }))).toEqual({ rows: items.slice(100), nextCursor: null });
  expect(agentPage(items, agentListPage({ cursor: uuid(555) }))).toEqual({ rows: [], nextCursor: null });
});

test('the agents list refuses a bad view or cursor', async () => {
  const { agentListPage } = await import('../../areas/operate/agents');
  const calls = api();
  expect(agentListPage({ view: 'registered' }).invalid).toBe(true);
  expect(agentListPage({ cursor: 'not-a-uuid' }).invalid).toBe(true);
  expect(agentListPage({ view: 'discovered', cursor: uuid(7) })).toEqual({ filters: { view: 'discovered' }, cursor: uuid(7), invalid: false });
  expect(await list({ view: 'registered' })).toContain('This list address is not valid');
  expect(await list({ cursor: 'not-a-uuid' })).toContain('This list address is not valid');
  expect(await detail('not-an-id')).toContain('Not found');
  expect(paths(calls).some(p => p.startsWith('/v1/agents'))).toBe(false);
});

test('with agp.core off the agent pages are not found and make no agent read', async () => {
  for (const page of [list, detail]) {
    const calls = api({ packs: ['agp.identity'] });
    expect(await page()).toContain('Not found');
    expect(paths(calls)).toEqual(['/auth/session', '/api/v1/packs']);
  }
});

test('the re-sponsor module imports nothing from the server', () => {
  const source = readFileSync(new URL('../../areas/operate/Responsor.tsx', import.meta.url), 'utf8');
  expect(source.split('\n')[0]).toBe("'use client';");
  expect(source.match(/^import .*$/gm)?.join('\n')).not.toMatch(/request|session\/session|next\/headers|'\.\/agents'/);
});
