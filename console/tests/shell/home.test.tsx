import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import { refreshHome } from '../../areas/home/actions';
import { loadAttention, SECTIONS, sectionsFor } from '../../areas/home/attention';
import { HOME_POLL_MS, HomeSections } from '../../areas/home/HomeLive';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const ALL = ['agp.core', 'agp.identity', 'agp.policy', 'agp.tools', 'agp.a2a', 'agp.marketplace', 'exec.temporal', 'audit-trail'];
const OWNER = ['agent.manage', 'directory.read', 'tool.register', 'mcp.register', 'policy.draft', 'a2a.grant', 'marketplace.approve'];
const shared = [...OWNER, 'tool.classify', 'delegation.grant', 'delegation.revoke', 'approval.decide', 'approval.deny',
  'riskcontext.approve', 'riskcontext.reject', 'policy.propose', 'kill.engage', 'kill.manage'];
const ADMIN = [...shared, 'agent.sponsor', 'audit.read', 'entitlement.manage', 'session.manage'];
const OPERATOR = [...shared, 'kill.recover.make'];
const AUDITOR = ['audit.read', 'directory.read'];
const CHECKER = ['change_request.decide'];
const at = '2026-12-01T10:00:00Z';
const requestId = '01890000-0000-7000-8000-000000000001';
const FUTURE = '2999-01-01T00:00:00Z';
const LEAD = ['break_glass.approve_beyond_cap'];
function changeView(id: string, overrides: Record<string, unknown> = {}) {
  return { id, tenant_id: 't', kind: 'role_mapping', subject: 'role_mapping', payload: {}, payload_digest: 'd', maker_principal_id: 'other',
    maker_role: 'admin', checker_principal_id: null, checker_role: null, state: 'pending', execution_state: 'waiting', chain_reset: false,
    evidence_ref: null, evidence_sha256: null, created_at: at, expires_at: FUTURE, decided_at: null, executed_at: null,
    approver_principal_ids: [], approvals_required: 1, ...overrides };
}
const CHANGES = [changeView('c1'), changeView('c2', { maker_principal_id: 'me' }),
  changeView('c3', { approver_principal_ids: ['me'], approvals_required: 2 }), changeView('c4', { kind: 'break_glass' }),
  changeView('c5', { expires_at: '2000-01-01T00:00:00Z' }), changeView('c6', { kind: 'break_glass', state: 'approved' })];
const NOW = new Date('2026-12-31T12:00:00.750Z');
const WINDOW = 'from=2026-12-30T12%3A00%3A00Z&to=2026-12-31T12%3A00%3A00Z';
function session(capabilities = ADMIN, bootstrapAdmin = true) {
  return { capabilities, bootstrapAdmin, groups: [], principalId: 'me', tenantId: 't', role: 'admin', displayName: 'Person',
    idleExpiresAt: at, absoluteExpiresAt: at };
}

function api(status: Record<string, number> = {}, open = true, engagedCursor: string | null = null, changes: unknown = { items: CHANGES }) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const bodies: Record<string, unknown> = {
    '/auth/session': { principal_id: 'me', tenant_id: 't', role: 'admin', display_name: 'Person', capabilities: ADMIN,
      bootstrap_admin: true, idle_expires_at: at, absolute_expires_at: at },
    '/api/v1/packs': { packs: ALL.map(pack_id => ({ pack_id, enabled: true })) },
    '/v1/approvals': { items: Array.from({ length: 7 }, (_, i) => ({ id: String(i), capability: '<b>x</b>',
      requester_principal_id: i ? 'other' : 'me', created_at: at })) },
    '/v1/change-requests': changes,
    '/v1/risk/context/proposals': { items: ['me', 'other'].map(proposed_by => ({ id: proposed_by, proposed_by, kind: 'trust', created_at: at })) },
    '/v1/agents': { items: ['me', 'other'].map(id => ({ id, sponsor_principal_id: id })) },
    '/v1/policy-decisions/summary': { from: at, to: at, group_by: ['agent_id'], total: 3, truncated: false,
      groups: ['me', 'other', null].map(agent_id => ({ keys: { agent_id }, count: 1, allowed: 0, denied: 1, first_at: at, last_at: at, agent_name: 'Alpha' })) },
    '/v1/setup': { open, steps: { identity: { status: 'done' }, scim: { status: 'pending' }, role_mapping: { status: 'pending' },
      licence: { status: 'done' }, optional: { status: 'skipped' } } },
  };
  const calls: { path: string; passive: string | null }[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search, searchParams } = new URL(url);
    calls.push({ path: pathname + search, passive: new Headers(init.headers).get('X-AG-Passive') });
    if (pathname === '/v1/kill' && !status[pathname]) {
      const filter = searchParams.get('status');
      const items = ['engaged', 'acknowledged', 'reenabled', 'expired'].filter(value => !filter || value === filter)
        .map(status => ({ status, id: status, scope: 'tool', scope_id: 'abc' }));
      return Response.json({ items, next_cursor: filter === 'engaged' ? engagedCursor : null });
    }
    return Response.json(status[pathname] ? { request_id: requestId } : bodies[pathname], { status: status[pathname] ?? 200 });
  });
  return calls;
}

test('Home shows only sections the session can act on', async () => {
  const ids = (caps: string[]) => sectionsFor(session(caps), ALL).map(section => section.id);
  expect(ids(AUDITOR)).toEqual([]);
  expect(ids(OWNER)).toEqual(['denials']);
  expect(ids(OPERATOR)).toEqual(['approvals', 'risk-proposals', 'kills', 'denials']);
  expect(ids(CHECKER)).toEqual(['change-requests']);
  expect(ids(ADMIN)).toEqual(['approvals', 'risk-proposals', 'kills', 'denials', 'setup']);
  const calls = api();
  expect(await loadAttention(session(AUDITOR), ALL)).toEqual([]);
  expect(calls).toEqual([]);
  expect(render(<HomeSections sections={[]} />)).toContain('Nothing needs your attention');
});

test('a Home section whose pack is off is hidden', () => {
  const packs = ALL.filter(pack => pack !== 'agp.identity');
  expect(sectionsFor(session(), packs).map(s => s.id)).toEqual(['kills', 'denials', 'setup']);
  expect(sectionsFor(session(CHECKER), packs)).toEqual([]);
  expect(sectionsFor(session(CHECKER), ['agp.identity'])).toEqual([]);
});

test('the setup checklist shows only to a bootstrap admin while setup is open', async () => {
  expect(sectionsFor(session(ADMIN, false), []).map(s => s.id)).toEqual(['kills']);
  api({}, false);
  expect((await loadAttention(session(), [])).map(s => s.id)).toEqual(['kills']);
  api();
  expect((await loadAttention(session(), []))[1]).toMatchObject({ id: 'setup', count: 2, items: [
    { title: 'Confirm identity', status: 'allowed' }, { title: 'Connect SCIM', status: 'pending' },
    { title: 'Map groups to roles', status: 'pending' }, { title: 'Licence', status: 'allowed' },
    { title: 'Optional connections', status: 'allowed' }] });
});

test('the Home setup link counts pending items', () => {
  const setup = { id: 'setup', state: 'ok', title: 'Setup checklist', href: '/setup/checklist' } as const;
  const html = render(<HomeSections sections={[
    { ...setup, count: 3, items: [] },
    { id: 'approvals', state: 'ok', title: 'Approvals', href: '/operate/approvals', count: 6, items: [] },
  ]} />);
  expect(html).toContain('View checklist (3 pending)');
  expect(html).toContain('View all (6)');
  expect(html).not.toContain('View all (3)');
  const empty = render(<HomeSections sections={[{ ...setup, count: 0, items: [] }]} />);
  expect(empty).toContain('View checklist (0 pending)');
  expect(empty).not.toContain('Nothing waiting');
});

test('Home reads each section from its endpoint', async () => {
  const calls = api();
  const results = await loadAttention(session([...ADMIN, ...CHECKER]), ALL, { now: NOW });
  expect(calls.map(c => c.path).sort()).toEqual(['/v1/approvals?state=pending', '/v1/change-requests?state=pending',
    '/v1/risk/context/proposals?state=pending', '/v1/kill?status=engaged&limit=200', '/v1/kill?status=acknowledged&limit=200',
    '/v1/agents', `/v1/policy-decisions/summary?group_by=agent_id&outcome=denied&${WINDOW}`, '/v1/setup'].sort());
  expect(results[1]).toMatchObject({ id: 'change-requests', count: 2, items: [] });
});

test('Home active kills reads both statuses and shows more than 200', async () => {
  const calls = api();
  const sections = await loadAttention(session(OPERATOR), []);
  expect(sections).toEqual([{ id: 'kills', title: 'Active kills', href: '/operate/kills', state: 'ok', count: 2, items: [
    { id: 'engaged', status: 'killed', label: 'Engaged', title: 'Tool: abc' },
    { id: 'acknowledged', status: 'killed', label: 'Acknowledged', title: 'Tool: abc' },
  ] }]);
  expect(calls.map(call => call.path).sort()).toEqual(['/v1/kill?status=acknowledged&limit=200', '/v1/kill?status=engaged&limit=200']);
  expect(render(<HomeSections sections={sections} />)).toContain('View all (2)');
  api({}, true, 'next');
  const more = await loadAttention(session(OPERATOR), []);
  expect(more).toMatchObject([{ more: true }]);
  const html = render(<HomeSections sections={more} />);
  expect(html).toContain('View all (200+)');
  expect(html).not.toContain('View all (2)');
});

test('Home names killed agents from the roster the denials card reads and badges kills as the kill switch does', async () => {
  const agent = '0189abcd-0000-7000-8000-000000000001';
  const stranger = '0189abcd-0000-7000-8000-000000000002';
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const calls: string[] = [];
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname, search, searchParams } = new URL(url);
    calls.push(pathname + search);
    if (pathname === '/v1/kill') return Response.json({ next_cursor: null, items: searchParams.get('status') === 'engaged'
      ? [{ id: 'k1', status: 'engaged', scope: 'agent', scope_id: agent }, { id: 'k2', status: 'engaged', scope: 'tenant', scope_id: 't' }]
      : [{ id: 'k3', status: 'acknowledged', scope: 'agent_version', scope_id: 'v1', agent_id: agent },
        { id: 'k4', status: 'acknowledged', scope: 'agent', scope_id: stranger }] });
    if (pathname === '/v1/agents') return Response.json({ items: [{ id: agent, name: 'Code Review Bot', sponsor_principal_id: 'me' }] });
    return Response.json({ items: [] });
  });
  const named = await loadAttention({ ...session(OPERATOR), tenantName: 'Acme Research' }, ['agp.core', 'agp.policy']);
  expect(named.map(section => section.id)).toEqual(['kills', 'denials']);
  expect(named[0]).toMatchObject({ items: [
    { id: 'k1', status: 'killed', label: 'Engaged', title: 'Agent: Code Review Bot' },
    { id: 'k2', status: 'killed', label: 'Engaged', title: 'Whole organisation: Acme Research' },
    { id: 'k3', status: 'killed', label: 'Acknowledged', title: 'Agent version: Code Review Bot' },
    { id: 'k4', status: 'killed', label: 'Acknowledged', title: `Agent: ${stranger}` },
  ] });
  expect(calls.filter(path => path === '/v1/agents'), 'one roster read serves both cards').toHaveLength(1);
  const html = render(<HomeSections sections={named} />);
  expect(html).toContain('<span class="ag-badge-label">Engaged</span>');
  expect(html).toContain('<span class="ag-badge-label">Acknowledged</span>');
  expect(html).not.toContain('<span class="ag-badge-label">Killed</span>');
  calls.length = 0;
  const alone = await loadAttention(session(OPERATOR), []);
  expect(calls, 'without the denials card the roster is never read').not.toContain('/v1/agents');
  expect(alone).toMatchObject([{ id: 'kills', items: [{ id: 'k1', title: `Agent: ${agent}` }, { id: 'k2', title: 'Whole organisation: t' }, {}, {}] }]);
});

test('Home active kills fail on one refused page', async () => {
  for (const [status, hidden] of [[503, false], [403, true]] as const) {
    vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
    vi.stubGlobal('fetch', async (url: string) => {
      const { searchParams } = new URL(url);
      if (searchParams.get('status') === 'acknowledged') return Response.json({ request_id: requestId }, { status });
      return Response.json({ items: [{ id: 'engaged', status: 'engaged', scope: 'tool', scope_id: 'abc' }], next_cursor: null });
    });
    const sections = await loadAttention(session(OPERATOR), []);
    if (hidden) expect(sections, 'a refused page hides the section').toEqual([]);
    else expect(sections, 'a failed page fails the section').toEqual([{ id: 'kills', title: 'Active kills', href: '/operate/kills', state: 'error', requestId }]);
  }
});

test('Home lists only what awaits the person', async () => {
  api();
  expect(await loadAttention(session(OPERATOR), ALL)).toMatchObject([
    { id: 'approvals', count: 6, items: ['1', '2', '3', '4', '5'].map(id => ({ id, status: 'held', at })) },
    { id: 'risk-proposals', count: 1, items: [{ id: 'other', title: 'Trust score change' }] },
    { id: 'kills', count: 2, items: [{ id: 'engaged', title: 'Tool: abc' }, { id: 'acknowledged' }] },
    { id: 'denials', count: 1, items: [{ id: 'me', title: 'Alpha', detail: '1 denial', at }] },
  ]);
});

test('a person who sponsors no agent sees no denials and the decisions list is never read', async () => {
  const calls = api();
  const sections = await loadAttention({ ...session(OWNER), principalId: 'third' }, ALL);
  expect(sections).toMatchObject([{ id: 'denials', state: 'ok', count: 0, items: [] }]);
  expect(calls.map(call => call.path)).toEqual(['/v1/agents']);
});

test('a failed Home section shows retry and a refused one is dropped', async () => {
  api({ '/v1/approvals': 403, '/v1/risk/context/proposals': 404, '/v1/kill': 503 });
  const sections = await loadAttention(session(OPERATOR), ALL);
  expect(sections).toMatchObject([{ id: 'kills', state: 'error', requestId }, { id: 'denials', state: 'ok' }]);
  expect(render(<HomeSections sections={sections} />)).toContain(requestId);
});

test('Home polls passively every 10 s', async () => {
  expect(HOME_POLL_MS).toBe(10_000);
  const calls = api();
  expect(await refreshHome()).toHaveLength(5);
  expect(calls).toHaveLength(9);
  expect(calls.every(call => call.passive === '1')).toBe(true);
  api({ '/auth/session': 401 });
  expect(await refreshHome()).toBeNull();
});

test('Home renders API text as text', async () => {
  api();
  const html = render(<HomeSections sections={await loadAttention(session(), ALL)} />);
  expect(html).toContain('&lt;b&gt;x&lt;/b&gt;');
  expect(html).not.toContain('<b>x</b>');
  expect(html).toContain('View all (6)');
});

test('Home counts only requests the person can decide', async () => {
  expect(SECTIONS.find(section => section.id === 'change-requests')?.capability).toEqual(['change_request.decide', 'break_glass.approve_beyond_cap']);
  expect(sectionsFor(session(LEAD), ALL).map(section => section.id)).toEqual(['change-requests']);
  expect(sectionsFor(session(ADMIN), ALL).map(section => section.id)).not.toContain('change-requests');
  api();
  expect(await loadAttention(session(CHECKER), ALL)).toEqual([
    { id: 'change-requests', title: 'Change requests awaiting you', href: '/govern/change-requests', state: 'ok', count: 2, items: [] }]);
  expect(await loadAttention(session(LEAD), ALL)).toMatchObject([{ id: 'change-requests', state: 'ok', count: 1 }]);
  expect(await loadAttention({ ...session(CHECKER), principalId: 'other' }, ALL)).toMatchObject([{ id: 'change-requests', count: 1 }]);
  api({}, true, null, { items: [changeView('c7', { approver_principal_ids: ['me'], approvals_required: 1 })] });
  expect(await loadAttention(session(CHECKER), ALL), 'one checker needed').toMatchObject([{ id: 'change-requests', count: 1 }]);
  for (const changes of [{ items: [...CHANGES, {}] }, { items: [changeView('c8', { approvals_required: 0 })] }, { items: [changeView('c9', { approver_principal_ids: 'me' })] }]) {
    api({}, true, null, changes);
    expect(await loadAttention(session(CHECKER), ALL)).toMatchObject([{ id: 'change-requests', state: 'error' }]);
  }
});

test('Home denials count from the summary across sponsored agents and show 200 plus when truncated', async () => {
  const mine = ['0189abcd-0000-7000-8000-000000000011', '0189abcd-0000-7000-8000-000000000012', '0189abcd-0000-7000-8000-000000000013'];
  const theirs = '0189abcd-0000-7000-8000-000000000014';
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  const calls: string[] = [];
  let truncated = false;
  const groups = [[theirs, 40, null], [mine[1], 12, 'Beta'], [mine[0], 1, 'Alpha'], [null, 9, null], [mine[2], 3, null]] as const;
  vi.stubGlobal('fetch', async (url: string) => {
    const { pathname, search } = new URL(url);
    calls.push(pathname + search);
    if (pathname === '/v1/agents') return Response.json({ items: [...mine, theirs].map((id, n) => ({ id, name: `Agent ${n}`, sponsor_principal_id: n < 3 ? 'me' : 'other' })) });
    return Response.json({ from: at, to: at, group_by: ['agent_id'], total: 65, truncated, groups: groups.map(([agent_id, count, agent_name]) =>
      ({ keys: { agent_id }, count, allowed: 0, denied: count, first_at: at, last_at: `2026-12-31T0${count % 10}:00:00Z`, agent_name })) });
  });
  const [denials] = await loadAttention(session(OWNER), ALL, { now: NOW });
  expect(calls).toEqual(['/v1/agents', `/v1/policy-decisions/summary?group_by=agent_id&outcome=denied&${WINDOW}`]);
  expect(denials).toMatchObject({ id: 'denials', state: 'ok', count: 16, items: [
    { id: mine[1], status: 'denied', title: 'Beta', detail: '12 denials', at: '2026-12-31T02:00:00Z' },
    { id: mine[0], status: 'denied', title: 'Alpha', detail: '1 denial', at: '2026-12-31T01:00:00Z' },
    { id: mine[2], status: 'denied', title: mine[2], detail: '3 denials', at: '2026-12-31T03:00:00Z' },
  ] });
  expect(denials).not.toHaveProperty('more');
  let html = render(<HomeSections sections={[denials]} />);
  expect(html).toContain('View all (16)');
  expect(html).toContain('12 denials');
  truncated = true;
  const [more] = await loadAttention(session(OWNER), ALL, { now: NOW });
  expect(more).toMatchObject({ count: 16, more: true });
  html = render(<HomeSections sections={[more]} />);
  expect(html).toContain('View all (200+)');
  expect(html).not.toContain('View all (16)');
});

test('Home denials link to the filtered decisions list', async () => {
  const agent = '0189abcd-0000-7000-8000-000000000011';
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('fetch', async (url: string) => new URL(url).pathname === '/v1/agents'
    ? Response.json({ items: [{ id: agent, name: '<b>Bot</b>', sponsor_principal_id: 'me' }] })
    : Response.json({ from: at, to: at, group_by: ['agent_id'], total: 2, truncated: false,
      groups: [{ keys: { agent_id: agent }, count: 2, allowed: 0, denied: 2, first_at: at, last_at: at, agent_name: '<b>Bot</b>' }] }));
  const [denials] = await loadAttention(session(OWNER), ALL, { now: NOW });
  const list = `/audit/decisions?outcome=denied&${WINDOW}`;
  expect(denials).toMatchObject({ id: 'denials', href: list, items: [{ id: agent, href: `${list}&agent_id=${agent}` }] });
  const html = render(<HomeSections sections={[denials]} />);
  expect(html).toContain(`<a href="${list.replaceAll('&', '&amp;')}&amp;agent_id=${agent}">&lt;b&gt;Bot&lt;/b&gt;</a>`);
  expect(html).toContain(`<a href="${list.replaceAll('&', '&amp;')}">View all (2)</a>`);
  expect(html).not.toContain('<b>Bot</b>');
  const plain = render(<HomeSections sections={[{ id: 'approvals', state: 'ok', title: 'Approvals', href: '/operate/approvals', count: 1,
    items: [{ id: 'a', status: 'held', title: 'tickets.read' }] }]} />);
  expect(plain).toContain('</span> tickets.read');
  expect(plain).not.toContain('<a href="/operate/approvals/');
});

test('Home denials fail on a refused summary', async () => {
  for (const [status, hidden] of [[503, false], [403, true], [404, true]] as const) {
    vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
    vi.stubGlobal('fetch', async (url: string) => new URL(url).pathname === '/v1/agents'
      ? Response.json({ items: [{ id: 'a1', name: 'Alpha', sponsor_principal_id: 'me' }] })
      : Response.json({ request_id: requestId }, { status }));
    const sections = await loadAttention(session(OWNER), ALL, { now: NOW });
    if (hidden) expect(sections, `a ${status} hides the card`).toEqual([]);
    else expect(sections, 'a failed summary fails the card').toEqual([{ id: 'denials', title: 'Recent denials on agents you sponsor', href: '/audit/decisions', state: 'error', requestId }]);
  }
  vi.stubGlobal('fetch', async (url: string) => new URL(url).pathname === '/v1/agents'
    ? Response.json({ items: [{ id: 'a1', name: 'Alpha', sponsor_principal_id: 'me' }] }) : Response.json({ items: [] }));
  expect(await loadAttention(session(OWNER), ALL, { now: NOW }), 'a summary without groups fails the card').toMatchObject([{ id: 'denials', state: 'error' }]);
});
