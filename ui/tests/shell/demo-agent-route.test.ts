import { afterEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { controlApiRewrite, proxy } from '../../proxy';
import { GET, POST } from '../../app/demo/agent/route';
import { demoAgentConfig, demoAgentStart, demoAgentStatus, DEMO_AGENT_ROLES } from '../../lib/demo-agent-server';
import { DEMO_AGENT_PATH, DEMO_SCENARIOS, readDemoAgent, startDemoScenario, toDemoAgentAnswer } from '../../lib/api/demo-agent';

// demo/agent forwards to the local demo agent's unauthenticated control endpoint, so the
// route is an authorisation boundary. These tests pin its refusals (feature off, no session, wrong
// role, another tenant, cross-site, unknown scenario) and, for each, which requests left the UI
// server: none to the agent, and none at all where the refusal needs no session read. They also
// pin what a permitted start sends (nothing of the caller's) and what comes back (a typed object).
const UI = 'http://localhost:3000';
const CONTROL_API = 'http://control-api:8080';
const AGENT = 'http://demo-agent:8445';
const TENANT = '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d';
const OTHER_TENANT = '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c99';
const PRINCIPAL = '018f6b2a-7c3e-7a11-9b4d-00000000d0a4';
const AGENT_ID = '018f6b2a-7c3e-7a11-8b4d-00000000a9e7';
const RUN = '01a12a54-fe4b-7dca-b245-ee58e52255fc';
const APPROVAL = '01a12a54-fe65-7f4b-900e-1cb73dbe3265';
const ON = { APP_AUTH_MODE: 'session', CONTROL_API_ORIGIN: CONTROL_API, DEMO_AGENT_ORIGIN: AGENT, DEMO_AGENT_TENANT_ID: TENANT } as unknown as NodeJS.ProcessEnv;
const env = (extra: Record<string, string | undefined>) => ({ ...ON, ...extra }) as unknown as NodeJS.ProcessEnv;

type Call = { url: string; method: string; headers: Record<string, string>; body: unknown; redirect: unknown; timed: boolean };
type Platform = {
  role?: string; tenant?: string; sessionStatus?: number; sessionBody?: unknown;
  health?: Record<string, unknown> | 'down'; start?: { status: number; body: unknown } | 'down';
};

/** A fetch that answers as control-api's /auth/session and as the agent, and records every request. */
function platform(options: Platform = {}) {
  const calls: Call[] = [];
  const impl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, method: init?.method ?? 'GET', headers: Object.fromEntries(new Headers(init?.headers).entries()), body: init?.body ?? null,
      redirect: init?.redirect, timed: init?.signal instanceof AbortSignal });
    if (url === `${CONTROL_API}/auth/session`) {
      const body = options.sessionBody ?? { tenant_id: options.tenant ?? TENANT, principal_id: PRINCIPAL, role: options.role ?? 'operator', display_name: 'Sam Okafor', capabilities: [] };
      return Response.json(body, { status: options.sessionStatus ?? 200 });
    }
    if (url === `${AGENT}/healthz`) {
      if (options.health === 'down') throw new TypeError('fetch failed');
      return Response.json({ status: 'ok', busy: false, waiting_run: null, active_run: null, active_scenario: null, waiting_approval: null,
        scenarios: [...DEMO_SCENARIOS], agent_id: AGENT_ID, tenant_id: TENANT, ...options.health });
    }
    if (url.startsWith(`${AGENT}/v1/scenarios/`)) {
      if (options.start === 'down') throw new DOMException('timed out', 'TimeoutError');
      const start = options.start ?? { status: 202, body: { run_id: RUN, scenario: url.split('/').pop(), status: 'running' } };
      return Response.json(start.body, { status: start.status });
    }
    throw new Error(`unexpected request to ${url}`);
  }) as typeof fetch;
  return { calls, fetch: impl, toAgent: () => calls.filter((c) => c.url.startsWith(AGENT)), urls: () => calls.map((c) => `${c.method} ${c.url}`) };
}

const BROWSER = { host: 'localhost:3000', origin: UI, 'sec-fetch-site': 'same-origin', 'content-type': 'application/json',
  cookie: 'ag_session=sess-1; ag_csrf=csrf-1', 'x-csrf-token': 'csrf-1' };

/** A start as this UI's own page sends it; `headers` replaces or (undefined) removes one of them. */
function start(body: unknown = { scenario: 'allowed' }, headers: Record<string, string | undefined> = {}) {
  const merged = Object.fromEntries(Object.entries({ ...BROWSER, ...headers }).filter((entry): entry is [string, string] => entry[1] !== undefined));
  return new NextRequest(new URL(DEMO_AGENT_PATH, UI), { method: 'POST', headers: merged, body: typeof body === 'string' ? body : JSON.stringify(body) });
}

function read(headers: Record<string, string | undefined> = {}) {
  const merged = Object.fromEntries(Object.entries({ host: 'localhost:3000', cookie: 'ag_session=sess-1; ag_csrf=csrf-1', ...headers })
    .filter((entry): entry is [string, string] => entry[1] !== undefined));
  return new NextRequest(new URL(DEMO_AGENT_PATH, UI), { headers: merged });
}

async function outcome(response: Response): Promise<Record<string, unknown> & { http: number }> {
  expect(response.headers.get('Cache-Control')).toBe('no-store');
  expect(response.headers.get('Content-Type')).toBe('application/json');
  expect(response.headers.get('Set-Cookie')).toBeNull();
  const body = (await response.json()) as Record<string, unknown>;
  expect(Object.keys(body).sort()).toEqual(['agent_id', 'approval_id', 'error', 'run_id', 'scenario', 'status']);
  expect(toDemoAgentAnswer(body)).toEqual(body);
  return { http: response.status, ...body };
}

afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

describe('DemoAgentRouteIsOffUnlessTheLocalDemoConfiguresIt', () => {
  it('the configuration is on only in session mode with a well-formed origin, the agent\'s tenant and no off reason', () => {
    expect(demoAgentConfig(ON)).toEqual({ state: 'on', origin: AGENT, tenantId: TENANT });
    expect(demoAgentConfig(env({ DEMO_AGENT_TENANT_ID: TENANT.toUpperCase() }))).toEqual({ state: 'on', origin: AGENT, tenantId: TENANT });
    for (const off of [{ DEMO_AGENT_ORIGIN: undefined }, { DEMO_AGENT_ORIGIN: '' }, { APP_AUTH_MODE: undefined }, { APP_AUTH_MODE: 'oidc' },
      // the agent's tenant is configured, so another tenant's caller is refused before the agent is asked.
      { DEMO_AGENT_TENANT_ID: undefined }, { DEMO_AGENT_TENANT_ID: '' }, { DEMO_AGENT_TENANT_ID: 'acme' }, { DEMO_AGENT_TENANT_ID: TENANT + ' ' },
      { APP_AUTH_MODE: undefined, APP_MODE: 'local', APP_MOCK_AUTH: 'enabled' }, { DEMO_AGENT_OFF: 'anything' },
      ...['http://demo-agent:8445/', 'http://demo-agent:8445/v1', 'demo-agent:8445', 'ftp://demo-agent:8445', 'http://u:p@demo-agent:8445',
        'http://demo-agent:8445?x=1', 'http://demo-agent:8445#x', 'not a url'].map((origin) => ({ DEMO_AGENT_ORIGIN: origin }))]) {
      expect(demoAgentConfig(env(off)), JSON.stringify(off)).toEqual({ state: 'off', reason: null });
    }
    // Behind a public hostname the compose wiring sets the reason and no origin; the reason wins even over an origin.
    expect(demoAgentConfig(env({ DEMO_AGENT_ORIGIN: '', DEMO_AGENT_OFF: 'public-hostname' }))).toEqual({ state: 'off', reason: 'public-hostname' });
    expect(demoAgentConfig(env({ DEMO_AGENT_OFF: 'public-hostname' }))).toEqual({ state: 'off', reason: 'public-hostname' });
  });

  it('off answers 404 to a read and to a start, and no request leaves the UI server', async () => {
    for (const off of [{ DEMO_AGENT_ORIGIN: undefined }, { DEMO_AGENT_ORIGIN: '' }, { DEMO_AGENT_OFF: 'public-hostname' }, { APP_AUTH_MODE: undefined },
      { DEMO_AGENT_ORIGIN: 'http://demo-agent:8445/v1' }, { DEMO_AGENT_TENANT_ID: undefined }]) {
      const p = platform({ role: 'admin' });
      expect(await outcome(await demoAgentStatus(read(), { env: env(off), fetch: p.fetch }))).toMatchObject({ http: 404, status: 'off', run_id: null });
      expect(await outcome(await demoAgentStart(start(), { env: env(off), fetch: p.fetch }))).toMatchObject({ http: 404, status: 'off', run_id: null });
      expect(p.calls, JSON.stringify(off)).toEqual([]);
    }
  });

  it('a request addressed to any Host but the loopback is off too', async () => {
    for (const host of ['demo.example.com', 'demo.example.com:3000', 'localhost.evil.example:3000', '127.0.0.1.evil.example', 'evil-localhost:3000', '[::1]:3000', '', undefined]) {
      const p = platform({ role: 'admin' });
      expect((await outcome(await demoAgentStatus(read({ host }), { env: ON, fetch: p.fetch }))).http, String(host)).toBe(404);
      expect((await outcome(await demoAgentStart(start(undefined, { host, origin: `http://${host}` }), { env: ON, fetch: p.fetch }))).http, String(host)).toBe(404);
      expect(p.calls).toEqual([]);
    }
    for (const host of ['localhost:3000', 'LOCALHOST:3000', '127.0.0.1:3000', 'localhost']) {
      const p = platform();
      expect((await outcome(await demoAgentStatus(read({ host }), { env: ON, fetch: p.fetch }))).http, host).toBe(200);
    }
  });

  it('the route handlers read the server environment (unset: 404, nothing sent)', async () => {
    for (const key of ['APP_AUTH_MODE', 'APP_MODE', 'APP_MOCK_AUTH', 'CONTROL_API_ORIGIN', 'DEMO_AGENT_ORIGIN', 'DEMO_AGENT_OFF', 'DEMO_AGENT_TENANT_ID']) vi.stubEnv(key, undefined);
    const sent = vi.fn(async () => { throw new Error('no request may be made'); });
    vi.stubGlobal('fetch', sent);
    expect((await GET(read())).status).toBe(404);
    expect((await POST(start())).status).toBe(404);
    vi.stubEnv('APP_AUTH_MODE', 'session');
    vi.stubEnv('CONTROL_API_ORIGIN', CONTROL_API);
    vi.stubEnv('DEMO_AGENT_OFF', 'public-hostname');
    expect((await GET(read())).status).toBe(404);
    expect((await POST(start())).status).toBe(404);
    expect(sent).not.toHaveBeenCalled();
    // Configured: the same handlers reach control-api for the session first (here it does not answer: 503).
    vi.stubEnv('DEMO_AGENT_OFF', undefined);
    vi.stubEnv('DEMO_AGENT_ORIGIN', AGENT);
    expect((await POST(start())).status).toBe(404);  // no agent tenant yet
    vi.stubEnv('DEMO_AGENT_TENANT_ID', TENANT);
    expect(await outcome(await POST(start()))).toMatchObject({ http: 503, status: 'unavailable' });
    expect(sent.mock.calls.map((call) => String((call as unknown[])[0]))).toEqual([`${CONTROL_API}/auth/session`]);
  });
});

describe('DemoAgentRouteAuthorisesTheCallerAtControlApi', () => {
  it('no session cookie, or a malformed one, is 401 without any request', async () => {
    for (const cookie of [undefined, '', 'ag_csrf=csrf-1', 'ag_session=; ag_csrf=csrf-1', 'ag_session=has space; ag_csrf=csrf-1', 'ag_session=a"b; ag_csrf=csrf-1',
      `ag_session=${'a'.repeat(257)}; ag_csrf=csrf-1`, 'other=ag_session=sess-1; ag_csrf=csrf-1']) {
      const p = platform({ role: 'admin' });
      expect(await outcome(await demoAgentStatus(read({ cookie }), { env: ON, fetch: p.fetch })), String(cookie)).toMatchObject({ http: 401, status: 'unauthorized' });
      // A start needs the CSRF cookie to get as far as the session check.
      if (cookie?.includes('ag_csrf=csrf-1')) {
        expect(await outcome(await demoAgentStart(start(undefined, { cookie }), { env: ON, fetch: p.fetch })), cookie).toMatchObject({ http: 401, status: 'unauthorized' });
      }
      expect(p.calls, String(cookie)).toEqual([]);
    }
  });

  it('a session control-api does not know is 401: one request, to control-api, none to the agent', async () => {
    for (const run of [(p: ReturnType<typeof platform>) => demoAgentStatus(read(), { env: ON, fetch: p.fetch }), (p: ReturnType<typeof platform>) => demoAgentStart(start(), { env: ON, fetch: p.fetch })]) {
      const p = platform({ sessionStatus: 401, sessionBody: { code: 'ERROR_CODE_V1_UNAUTHENTICATED', message: 'authentication required' } });
      expect(await outcome(await run(p))).toMatchObject({ http: 401, status: 'unauthorized', run_id: null });
      expect(p.urls()).toEqual([`GET ${CONTROL_API}/auth/session`]);
    }
  });

  it('the session read carries the ag_session cookie and nothing else of the caller', async () => {
    const p = platform();
    const hostile = { cookie: 'theme=dark; ag_session=sess-1; ag_csrf=csrf-1; other=1', authorization: 'Bearer abc.def.ghi', 'x-ent-local-role': 'admin',
      'x-ent-local-tenant': TENANT, 'x-forwarded-host': 'evil.example', 'x-role': 'admin' };
    expect((await demoAgentStart(start({ scenario: 'allowed', role: 'admin', tenant_id: OTHER_TENANT }, hostile), { env: ON, fetch: p.fetch })).status).toBe(202);
    const session = p.calls[0];
    expect([session.url, session.method, session.body, session.redirect, session.timed]).toEqual([`${CONTROL_API}/auth/session`, 'GET', null, 'error', true]);
    expect(session.headers).toEqual({ accept: 'application/json', cookie: 'ag_session=sess-1' });
  });

  it('only admin, operator and agent-owner pass; every other role is 403 with no request to the agent', async () => {
    expect(DEMO_AGENT_ROLES).toEqual(['admin', 'operator', 'agent-owner']);
    for (const role of ['reviewer', 'adjudicator', 'auditor', 'security-lead', 'viewer', '', 'Admin', 'admin ', 'agent_owner']) {
      const p = platform({ role });
      expect(await outcome(await demoAgentStatus(read(), { env: ON, fetch: p.fetch })), role).toMatchObject({ http: 403, status: 'forbidden', error: null });
      expect(await outcome(await demoAgentStart(start({ scenario: 'killed' }), { env: ON, fetch: p.fetch })), role).toMatchObject({ http: 403, status: 'forbidden', run_id: null });
      expect(p.urls(), role).toEqual([`GET ${CONTROL_API}/auth/session`, `GET ${CONTROL_API}/auth/session`]);
    }
    for (const role of ['admin', 'operator', 'agent-owner']) {
      const p = platform({ role });
      expect((await outcome(await demoAgentStatus(read(), { env: ON, fetch: p.fetch }))).http, role).toBe(200);
      expect((await outcome(await demoAgentStart(start(), { env: ON, fetch: p.fetch }))).http, role).toBe(202);
    }
  });

  it('a role the browser claims counts for nothing: the body, a header and a query are not read for it', async () => {
    const p = platform({ role: 'auditor' });
    const request = new NextRequest(new URL(`${DEMO_AGENT_PATH}?role=admin`, UI), { method: 'POST', headers: { ...BROWSER, 'x-ent-local-role': 'admin', 'x-role': 'admin' },
      body: JSON.stringify({ scenario: 'allowed', role: 'admin' }) });
    expect(await outcome(await demoAgentStart(request, { env: ON, fetch: p.fetch }))).toMatchObject({ http: 403, status: 'forbidden' });
    expect(p.toAgent()).toEqual([]);
  });

  it('a session that cannot be read is 503, and one without a tenant or of another tenant is 403', async () => {
    for (const broken of [{ sessionStatus: 500 }, { sessionStatus: 503 }, { sessionBody: 'not an object' }, { sessionBody: { role: 'admin' } }]) {
      const p = platform(broken);
      expect(await outcome(await demoAgentStart(start(), { env: ON, fetch: p.fetch })), JSON.stringify(broken)).toMatchObject({ http: 503, status: 'unavailable' });
      expect(p.toAgent()).toEqual([]);
    }
    const noTenant = platform({ sessionBody: { principal_id: PRINCIPAL, role: 'admin' } });
    expect(await outcome(await demoAgentStart(start(), { env: ON, fetch: noTenant.fetch }))).toMatchObject({ http: 403, status: 'forbidden' });
    expect(noTenant.toAgent()).toEqual([]);
    // an admin, operator or agent owner of another tenant is refused against the configured
    // tenant before the agent is asked anything: not even its state is read, nothing is told.
    for (const role of DEMO_AGENT_ROLES) {
      for (const state of [{}, { busy: true, waiting_run: RUN, active_run: RUN, active_scenario: 'approval', waiting_approval: APPROVAL }]) {
        const p = platform({ role, tenant: OTHER_TENANT, health: state });
        const refused = { http: 403, status: 'other_tenant', run_id: null, approval_id: null, agent_id: null, scenario: null };
        expect(await outcome(await demoAgentStatus(read(), { env: ON, fetch: p.fetch })), role).toMatchObject(refused);
        expect(await outcome(await demoAgentStart(start(), { env: ON, fetch: p.fetch })), role).toMatchObject(refused);
        expect(p.toAgent(), role).toEqual([]);
        expect(p.urls(), role).toEqual([`GET ${CONTROL_API}/auth/session`, `GET ${CONTROL_API}/auth/session`]);
      }
    }
    // The agent's own answer must name the configured tenant as well: one that does not say which
    // tenant it acts in, or names another, is nobody's (its state is read, nothing is started).
    for (const health of [{ tenant_id: undefined }, { tenant_id: OTHER_TENANT }]) {
      const p = platform({ health });
      expect((await outcome(await demoAgentStatus(read(), { env: ON, fetch: p.fetch }))).status).toBe('other_tenant');
      expect((await outcome(await demoAgentStart(start(), { env: ON, fetch: p.fetch }))).status).toBe('other_tenant');
      expect(p.toAgent().map((c) => `${c.method} ${c.url}`)).toEqual([`GET ${AGENT}/healthz`, `GET ${AGENT}/healthz`]);
    }
  });
});

describe('DemoAgentRouteRefusesACrossSiteStart', () => {
  it('a start that is not this page\'s own same-origin JSON write is refused before any request', async () => {
    const cases: Array<[Record<string, string | undefined>, number, string]> = [
      // Not a JSON write: what a plain HTML form can send.
      [{ 'content-type': undefined }, 415, 'invalid'], [{ 'content-type': 'text/plain' }, 415, 'invalid'],
      [{ 'content-type': 'application/x-www-form-urlencoded' }, 415, 'invalid'], [{ 'content-type': 'multipart/form-data; boundary=x' }, 415, 'invalid'],
      [{ 'content-type': 'application/jsonp' }, 415, 'invalid'],
      // Not same-origin: another site, another port of this machine, another scheme, an opaque origin, no Origin at all.
      [{ origin: undefined }, 403, 'refused'], [{ origin: 'null' }, 403, 'refused'], [{ origin: 'http://evil.example' }, 403, 'refused'],
      [{ origin: 'http://localhost:8000' }, 403, 'refused'], [{ origin: 'http://localhost' }, 403, 'refused'], [{ origin: 'https://localhost:3000' }, 403, 'refused'],
      [{ origin: 'http://127.0.0.1:3000' }, 403, 'refused'], [{ origin: 'http://localhost:3000.evil.example' }, 403, 'refused'],
      [{ 'sec-fetch-site': 'cross-site' }, 403, 'refused'], [{ 'sec-fetch-site': 'same-site' }, 403, 'refused'], [{ 'sec-fetch-site': 'none' }, 403, 'refused'],
      // Sec-Fetch-Site same-origin is required, not only checked when present.
      [{ 'sec-fetch-site': undefined }, 403, 'refused'], [{ 'sec-fetch-site': '' }, 403, 'refused'], [{ 'sec-fetch-site': 'Same-Origin' }, 403, 'refused'],
      // The CSRF double-submit: the header must equal the one ag_csrf cookie.
      [{ 'x-csrf-token': undefined }, 403, 'refused'], [{ 'x-csrf-token': '' }, 403, 'refused'], [{ 'x-csrf-token': 'csrf-2' }, 403, 'refused'],
      [{ 'x-csrf-token': 'csrf-1x' }, 403, 'refused'], [{ cookie: 'ag_session=sess-1' }, 403, 'refused'],
      [{ cookie: 'ag_session=sess-1; ag_csrf=' }, 403, 'refused'], [{ cookie: 'ag_session=sess-1; ag_csrf=csrf-2' }, 403, 'refused'],
      [{ cookie: 'ag_session=sess-1; ag_csrf=csrf-1; ag_csrf=csrf-2' }, 403, 'refused'], [{ cookie: 'ag_session=sess-1; ag_csrf=csrf-2; ag_csrf=csrf-1' }, 403, 'refused'],
      [{ cookie: 'ag_session=sess-1; ag_csrf=bad value', 'x-csrf-token': 'bad value' }, 403, 'refused'],
    ];
    for (const [headers, http, status] of cases) {
      const p = platform({ role: 'admin' });
      expect(await outcome(await demoAgentStart(start({ scenario: 'allowed' }, headers), { env: ON, fetch: p.fetch })), JSON.stringify(headers)).toMatchObject({ http, status, run_id: null });
      expect(p.calls, JSON.stringify(headers)).toEqual([]);
    }
    // The same request with every check passing starts the run.
    for (const headers of [{}, { 'content-type': 'application/json; charset=utf-8' }, { host: '127.0.0.1:3000', origin: 'http://127.0.0.1:3000' }]) {
      const p = platform({ role: 'admin' });
      expect((await demoAgentStart(start({ scenario: 'allowed' }, headers), { env: ON, fetch: p.fetch })).status, JSON.stringify(headers)).toBe(202);
    }
  });
});

describe('DemoAgentRouteSendsOnlyAFixedScenarioName', () => {
  it('anything but one of the four names is 400 before any request', async () => {
    const bodies: unknown[] = [{ scenario: 'unmatched' }, { scenario: 'killed-check' }, { scenario: 'ALLOWED' }, { scenario: ' allowed' }, { scenario: 'allowed/' },
      { scenario: '../healthz' }, { scenario: 'allowed/../../healthz' }, { scenario: 'allowed?wait=true' }, { scenario: 'allowed#x' }, { scenario: 'allowed%2f..' },
      { scenario: 'http://evil.example/' }, { scenario: '//evil.example' }, { scenario: ['allowed'] }, { scenario: { name: 'allowed' } }, { scenario: 1 }, { scenario: null },
      {}, { name: 'allowed' }, ['allowed'], 'allowed', null, '', 'not json', '{"scenario":"allowed"', `{"scenario":"allowed","pad":"${'x'.repeat(300)}"}`];
    for (const body of bodies) {
      const p = platform({ role: 'admin' });
      expect(await outcome(await demoAgentStart(start(body), { env: ON, fetch: p.fetch })), JSON.stringify(body)).toMatchObject({ http: 400, status: 'invalid', run_id: null });
      expect(p.calls, JSON.stringify(body)).toEqual([]);
    }
    expect(DEMO_SCENARIOS).toEqual(['allowed', 'denied', 'approval', 'killed']);
  });

  it('a start is three requests, and the two to the agent carry nothing of the caller', async () => {
    for (const scenario of DEMO_SCENARIOS) {
      const p = platform({ role: 'agent-owner' });
      const hostile = { authorization: 'Bearer abc.def.ghi', 'x-ent-local-role': 'admin', 'x-forwarded-host': 'evil.example', 'x-forwarded-for': '203.0.113.9',
        'idempotency-key': 'ui-demo-agent-1', 'x-other': 'kept-nowhere', cookie: 'ag_session=sess-1; ag_csrf=csrf-1; theme=dark' };
      const request = new NextRequest(new URL(`${DEMO_AGENT_PATH}?host=evil.example&path=/v1/runs&wait=true`, UI), { method: 'POST', headers: { ...BROWSER, ...hostile },
        body: JSON.stringify({ scenario, wait: true, host: 'evil.example', url: 'http://evil.example/', headers: { 'X-Evil': '1' } }) });
      expect(await outcome(await demoAgentStart(request, { env: ON, fetch: p.fetch }))).toEqual({ http: 202, status: 'started', scenario, run_id: RUN, approval_id: null, agent_id: AGENT_ID, error: null });
      expect(p.urls()).toEqual([`GET ${CONTROL_API}/auth/session`, `GET ${AGENT}/healthz`, `POST ${AGENT}/v1/scenarios/${scenario}`]);
      const [, health, started] = p.calls;
      expect([health.headers, health.body, health.redirect, health.timed]).toEqual([{ accept: 'application/json' }, null, 'error', true]);
      expect([started.headers, started.body, started.redirect, started.timed]).toEqual([{ accept: 'application/json', 'content-type': 'application/json' }, '{"wait":false}', 'error', true]);
      const sent = JSON.stringify(p.toAgent());
      for (const secret of ['sess-1', 'csrf-1', 'abc.def.ghi', 'evil.example', 'theme', '203.0.113.9', 'ui-demo-agent-1', 'kept-nowhere', PRINCIPAL]) expect(sent).not.toContain(secret);
    }
  });
});

describe('DemoAgentRoutePassesBackATypedAnswer', () => {
  it('what the agent says about a start becomes a status, ids and a sentence of the route', async () => {
    const leak = { error: '<script>alert(1)</script> Authorization: Bearer abc.def.ghi', transcript: { steps: [{ output: 'tool output' }] }, extra: 'agent-text' };
    const cases: Array<[Platform['start'], number, string]> = [
      [{ status: 409, body: { ...leak, error: `a run is in progress; this agent makes one run at a time (run ${RUN} waits for an approval)` } }, 409, 'busy'],
      [{ status: 503, body: leak }, 503, 'failed'], [{ status: 500, body: leak }, 502, 'failed'], [{ status: 501, body: leak }, 502, 'failed'],
      [{ status: 404, body: leak }, 502, 'failed'], [{ status: 421, body: leak }, 502, 'failed'], [{ status: 200, body: { run_id: RUN, ...leak } }, 502, 'failed'],
      [{ status: 202, body: { run_id: 'not-a-run-id', ...leak } }, 502, 'failed'], [{ status: 202, body: 'text' }, 502, 'failed'], ['down', 502, 'unreachable'],
    ];
    for (const [answer, http, status] of cases) {
      const p = platform({ start: answer });
      const response = await demoAgentStart(start({ scenario: 'denied' }), { env: ON, fetch: p.fetch });
      const text = await response.clone().text();
      const body = await outcome(response);
      expect(body, JSON.stringify(answer)).toMatchObject({ http, status, run_id: null, approval_id: null });
      expect(typeof body.error).toBe('string');
      for (const leaked of ['script', 'Bearer', 'tool output', 'agent-text', 'in progress', RUN]) expect(text).not.toContain(leaked);
    }
    const down = platform({ health: 'down' });
    expect(await outcome(await demoAgentStart(start(), { env: ON, fetch: down.fetch }))).toMatchObject({ http: 502, status: 'unreachable' });
    expect(down.urls()).toEqual([`GET ${CONTROL_API}/auth/session`, `GET ${AGENT}/healthz`]);  // an agent that is not there is not asked to start
  });

  it('a read reports ready, busy with its run, waiting with its approval, or unreachable', async () => {
    const none = { scenario: null, run_id: null, approval_id: null, error: null };
    const cases: Array<[Platform['health'], Record<string, unknown>]> = [
      [{}, { http: 200, status: 'ready', agent_id: AGENT_ID, ...none }],
      [{ busy: true }, { http: 200, status: 'busy', agent_id: AGENT_ID, ...none }],  // a run the driver waits for: the agent does not know its id yet
      [{ busy: true, active_run: RUN, active_scenario: 'killed' }, { http: 200, status: 'busy', agent_id: AGENT_ID, ...none, scenario: 'killed', run_id: RUN }],
      [{ busy: true, waiting_run: RUN, active_run: RUN, active_scenario: 'approval', waiting_approval: APPROVAL },
        { http: 200, status: 'waiting', agent_id: AGENT_ID, error: null, scenario: 'approval', run_id: RUN, approval_id: APPROVAL }],
      // Fields that are not what they should be are dropped, never passed on.
      [{ busy: true, active_run: '<b>run</b>', active_scenario: 'unmatched', waiting_approval: APPROVAL, agent_id: 'support_copilot', note: 'agent-text' },
        { http: 200, status: 'busy', agent_id: null, ...none }],
      [{ busy: false, active_run: RUN, active_scenario: 'killed' }, { http: 200, status: 'ready', agent_id: AGENT_ID, ...none }],
    ];
    for (const [state, expected] of cases) {
      const p = platform({ role: 'operator', health: state });
      const response = await demoAgentStatus(read(), { env: ON, fetch: p.fetch });
      expect(await response.clone().text()).not.toContain('agent-text');
      expect(await outcome(response), JSON.stringify(state)).toEqual(expected);
      expect(p.urls()).toEqual([`GET ${CONTROL_API}/auth/session`, `GET ${AGENT}/healthz`]);
    }
    for (const state of ['down', { status: 'starting' }] as Array<Platform['health']>) {
      const p = platform({ health: state });
      expect(await outcome(await demoAgentStatus(read(), { env: ON, fetch: p.fetch }))).toMatchObject({ http: 200, status: 'unreachable', run_id: null, agent_id: null });
    }
  });
});

describe('DemoAgentRouteAndTheProxy', () => {
  it('the proxy never forwards the route to control-api and still sets its page headers', () => {
    const request = () => new NextRequest(new URL(DEMO_AGENT_PATH, UI), { method: 'POST', headers: BROWSER, body: '{}' });
    expect(DEMO_AGENT_PATH).toBe('/demo/agent');
    for (const mode of [{ APP_AUTH_MODE: 'session', CONTROL_API_ORIGIN: CONTROL_API }, { APP_MODE: 'local', APP_MOCK_AUTH: 'enabled', CONTROL_API_ORIGIN: CONTROL_API }, {}]) {
      expect(controlApiRewrite(request(), mode as unknown as NodeJS.ProcessEnv)).toBeNull();
    }
    vi.stubEnv('APP_AUTH_MODE', 'session');
    vi.stubEnv('CONTROL_API_ORIGIN', CONTROL_API);
    const passed = proxy(request());
    expect(passed.headers.get('x-middleware-rewrite')).toBeNull();
    expect(passed.headers.get('x-middleware-next')).toBe('1');
    expect(passed.headers.get('Content-Security-Policy')).toMatch(/default-src 'self'/);
  });

  it('the route sets only its content type and no-store', async () => {
    const p = platform();
    const response = await demoAgentStart(start(), { env: ON, fetch: p.fetch });
    expect([...response.headers.keys()].sort()).toEqual(['cache-control', 'content-type']);
  });
});

describe('DemoAgentBrowserClient', () => {
  it('reads and starts through apiFetch: same origin, the CSRF header on the write, a JSON body with the scenario only', async () => {
    vi.stubGlobal('window', {});
    vi.stubGlobal('document', { cookie: 'ag_csrf=csrf-1' });
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      return Response.json({ status: init?.method === 'POST' ? 'started' : 'ready', scenario: null, run_id: init?.method === 'POST' ? RUN : null, approval_id: null, agent_id: AGENT_ID,
        error: null, extra: 'ignored' }, { status: init?.method === 'POST' ? 202 : 200 });
    }));
    expect(await readDemoAgent()).toEqual({ http: 200, answer: { status: 'ready', scenario: null, run_id: null, approval_id: null, agent_id: AGENT_ID, error: null } });
    expect((await startDemoScenario('killed')).answer?.run_id).toBe(RUN);
    const [get, post] = calls;
    expect([get.url, get.init?.method, new Headers(get.init?.headers).get('X-CSRF-Token'), get.init?.credentials]).toEqual(['/demo/agent', 'GET', null, 'same-origin']);
    const headers = new Headers(post.init?.headers);
    expect([post.url, post.init?.method, headers.get('X-CSRF-Token'), headers.get('Content-Type'), post.init?.body, post.init?.credentials])
      .toEqual(['/demo/agent', 'POST', 'csrf-1', 'application/json', '{"scenario":"killed"}', 'same-origin']);
    expect(headers.get('Idempotency-Key')).toMatch(/^ui-demo-agent-/);
  });

  it('an answer that is not the route\'s is no answer, and a failed request is http 0', async () => {
    expect(toDemoAgentAnswer({ status: 'started', run_id: 'x', approval_id: 7, agent_id: null, scenario: 'nope', error: '<b>no</b>' }))
      .toEqual({ status: 'started', scenario: null, run_id: null, approval_id: null, agent_id: null, error: null });
    for (const bad of [null, [], 'x', {}, { status: 'unknown' }, { status: 7 }]) expect(toDemoAgentAnswer(bad)).toBeNull();
    vi.stubGlobal('window', {});
    vi.stubGlobal('document', { cookie: '' });
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('fetch failed'); }));
    expect(await readDemoAgent()).toEqual({ http: 0, answer: null });
    expect(await startDemoScenario('allowed')).toEqual({ http: 0, answer: null });
    vi.stubGlobal('fetch', vi.fn(async () => new Response('<html>', { status: 502 })));
    expect(await startDemoScenario('allowed')).toEqual({ http: 502, answer: null });
  });
});
