// server only: the UI server's route /demo/agent (ui/app/demo/agent/route.ts). It lets a
// signed-in agent manager start one of the local demo agent's four scripted scenarios from the
// Agent runs page, by forwarding to the agent's control endpoint on the Compose network.
//
// That endpoint has no authentication of its own, so this route is the authorisation boundary:
//
//   Off unless configured.  DEMO_AGENT_ORIGIN is set only by scripts/local_compose.py, for the demo
//       profile without a public hostname, and DEMO_AGENT_TENANT_ID is the tenant the agent acts in
//       (the demo tenant, deploy/local/docker-compose.yml). Either unset or malformed, outside
//       session mode, with DEMO_AGENT_OFF set, or addressed by any Host but the loopback: 404, and
//       no request is made.
//   Who.  The caller's role and tenant come from control-api (GET /auth/session with the caller's
//       ag_session cookie, server to server), never from the browser. No session: 401. Only admin,
//       operator and agent-owner pass (403), and only in the tenant the agent acts in (403). The
//       tenant is compared with the configured one before the agent is asked anything, so a
//       caller of another tenant causes no request to the agent; the agent's own answer must name the
//       same tenant too.
//   Not cross-site.  A start must have a JSON content type, an Origin that is this UI's own origin,
//       Sec-Fetch-Site same-origin (required, every browser this demo supports sends it),
//       and the CSRF double-submit: the
//       X-CSRF-Token header equal to the ag_csrf cookie. control-api compares that header with the
//       token it stored for the session; this route cannot read the stored token (/auth/session does
//       not return it), so it compares the header with the cookie. A page of another site can
//       neither read nor set that cookie; a page on another port of this host could read or set one, which
//       is why the Origin check stands beside it and two cookies of that name are refused.
//   What is sent.  The scenario is checked against the fixed list of four before any request. The
//       two agent URLs are the configured origin plus a constant path, or plus the checked scenario
//       name: no host, path, query, header or body of the caller reaches the agent, and neither does
//       a cookie or anything else of the caller's session. Each request has a short timeout and
//       follows no redirect.
//   What comes back.  One small object (ui/lib/api/demo-agent.ts DemoAgentAnswer): a status, ids
//       that are UUIDs or null, and a sentence written here. The agent's own text is never passed on.
//
// ui/proxy.ts and this route do not interact: the proxy forwards only /v1 (and, in session mode,
// /auth/), so /demo/agent is never sent to control-api, and this route sets no header the proxy or
// next.config.ts sets (the proxy's Content-Security-Policy and the static security headers stay as
// they are on its answers). Nothing here logs a header, a cookie or a body.

import { authMode, controlApiOrigin, CSRF_COOKIE, SESSION_COOKIE } from './api/transport';
import { isDemoScenario, type DemoAgentAnswer, type DemoAgentStatus, type DemoScenario } from './api/demo-agent';
import { isObj, UUID, type Json } from './api/gov';
import { parseSession } from './session';

/** The roles that can manage agents (the user's decision for this control). */
export const DEMO_AGENT_ROLES: readonly string[] = ['admin', 'operator', 'agent-owner'];
/** The only value of DEMO_AGENT_OFF the page explains. */
export const OFF_PUBLIC_HOSTNAME = 'public-hostname';

const SESSION_TIMEOUT_MS = 3000;
const STATUS_TIMEOUT_MS = 3000;
// Starting a run is two or three control-api calls inside the agent before it answers.
const START_TIMEOUT_MS = 8000;
const MAX_REQUEST_BYTES = 256;
const MAX_ANSWER_CHARS = 16 << 10;
// control-api's session and CSRF token alphabet (the same pattern as ui/lib/api/transport.ts).
const TOKEN = /^[A-Za-z0-9_-]{1,256}$/;
const HOST = /^([a-z0-9.-]{1,253})(?::[0-9]{1,5})?$/;
const LOOPBACK: readonly string[] = ['localhost', '127.0.0.1'];
const JSON_TYPE = 'application/json';

export type DemoAgentConfig = { state: 'on'; origin: string; tenantId: string } | { state: 'off'; reason: typeof OFF_PUBLIC_HOSTNAME | null };
export type DemoAgentDeps = { env?: NodeJS.ProcessEnv; fetch?: typeof fetch };

/**
 * Whether the control exists in this deployment, from the UI server's environment alone. On only in
 * session mode with a well-formed origin (the rules of CONTROL_API_ORIGIN: scheme, host and port,
 * nothing else), the agent's tenant id (a UUID) and nothing in DEMO_AGENT_OFF. Off carries the
 * reason the page may show.
 */
export function demoAgentConfig(env: NodeJS.ProcessEnv = process.env): DemoAgentConfig {
  const off = env.DEMO_AGENT_OFF ?? '';
  const raw = env.DEMO_AGENT_ORIGIN ?? '';
  if (off !== '' || raw === '' || authMode(env) !== 'session') return { state: 'off', reason: off === OFF_PUBLIC_HOSTNAME ? OFF_PUBLIC_HOSTNAME : null };
  const origin = controlApiOrigin({ CONTROL_API_ORIGIN: raw } as unknown as NodeJS.ProcessEnv);
  const tenantId = (env.DEMO_AGENT_TENANT_ID ?? '').toLowerCase();
  return origin === null || !UUID.test(tenantId) ? { state: 'off', reason: null } : { state: 'on', origin, tenantId };
}

function answer(http: number, status: DemoAgentStatus, fields: Partial<Omit<DemoAgentAnswer, 'status'>> = {}): Response {
  const body: DemoAgentAnswer = { status, scenario: null, run_id: null, approval_id: null, agent_id: null, error: null, ...fields };
  return new Response(JSON.stringify(body), { status: http, headers: { 'Content-Type': JSON_TYPE, 'Cache-Control': 'no-store' } });
}

const OFF = () => answer(404, 'off', { error: 'This control is not available here.' });

/** The Host the request was sent to, when it is the loopback (any port); null for every other name. */
function loopbackHost(request: Request): string | null {
  const host = (request.headers.get('host') ?? '').toLowerCase();
  const match = HOST.exec(host);
  return match && LOOPBACK.includes(match[1]) ? host : null;
}

/** The values of one cookie in the request (a name may be sent more than once). */
function cookieValues(request: Request, name: string): string[] {
  const values: string[] = [];
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf('=');
    if (eq > 0 && trimmed.slice(0, eq) === name) values.push(trimmed.slice(eq + 1));
  }
  return values;
}

function sameToken(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i += 1) difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return difference === 0;
}

/**
 * Null when the request is a same-origin JSON write of this UI's own page; otherwise the refusal.
 * `host` is the loopback Host the request was sent to, so the only origin accepted is that host
 * over plain http, which is how the local demo is served.
 */
function crossSiteRefusal(request: Request, host: string): Response | null {
  if ((request.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase() !== JSON_TYPE) {
    return answer(415, 'invalid', { error: 'Send Content-Type: application/json.' });
  }
  const site = request.headers.get('sec-fetch-site');
  if (request.headers.get('origin') !== `http://${host}` || site !== 'same-origin') {
    return answer(403, 'refused', { error: 'This request did not come from this page.' });
  }
  const header = request.headers.get('x-csrf-token') ?? '';
  const cookies = cookieValues(request, CSRF_COOKIE);
  // Exactly one cookie: with two of that name there is no telling which one the page read.
  if (cookies.length !== 1 || !TOKEN.test(header) || !TOKEN.test(cookies[0]) || !sameToken(header, cookies[0])) {
    return answer(403, 'refused', { error: 'The CSRF check failed. Reload the page and try again.' });
  }
  return null;
}

/** The request body as text, read up to MAX_REQUEST_BYTES; null when it is longer or cannot be read. */
async function smallBody(request: Request): Promise<string | null> {
  const declared = request.headers.get('content-length');
  if (declared !== null && !(/^[0-9]{1,6}$/.test(declared) && Number(declared) <= MAX_REQUEST_BYTES)) return null;
  if (request.body === null) return '';
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_REQUEST_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** The scenario named by the request body `{"scenario": "<name>"}`, or null. Nothing else in the body is read. */
async function scenarioOf(request: Request): Promise<DemoScenario | null> {
  const text = await smallBody(request);
  if (text === null) return null;
  try {
    const body: unknown = JSON.parse(text);
    return isObj(body) && isDemoScenario(body.scenario) ? body.scenario : null;
  } catch {
    return null;
  }
}

type Caller = { ok: true; tenantId: string } | { ok: false; refusal: Response };

/**
 * Who is calling, as control-api says: GET /auth/session with the caller's ag_session cookie and
 * nothing else of the request. Without a well-formed cookie no request is made.
 */
async function caller(request: Request, env: NodeJS.ProcessEnv, fetchImpl: typeof fetch): Promise<Caller> {
  const unauthorized = () => ({ ok: false as const, refusal: answer(401, 'unauthorized', { error: 'Sign in to use this control.' }) });
  const unavailable = () => ({ ok: false as const, refusal: answer(503, 'unavailable', { error: 'The session could not be read. Try again.' }) });
  const session = cookieValues(request, SESSION_COOKIE)[0];
  if (session === undefined || !TOKEN.test(session)) return unauthorized();
  const base = controlApiOrigin(env);
  if (base === null) return unavailable();
  let identity: ReturnType<typeof parseSession>;
  try {
    const response = await fetchImpl(`${base}/auth/session`, {
      cache: 'no-store', redirect: 'error', headers: { Accept: JSON_TYPE, Cookie: `${SESSION_COOKIE}=${session}` }, signal: AbortSignal.timeout(SESSION_TIMEOUT_MS),
    });
    if (response.status === 401) return unauthorized();
    if (!response.ok) return unavailable();
    identity = parseSession(await response.json());
  } catch {
    return unavailable();
  }
  if (identity === null) return unavailable();
  if (!DEMO_AGENT_ROLES.includes(identity.role)) return { ok: false, refusal: answer(403, 'forbidden') };
  // A role without a tenant is nobody's agent manager.
  if (!identity.tenantId) return { ok: false, refusal: answer(403, 'forbidden') };
  return { ok: true, tenantId: identity.tenantId };
}

type AgentReply = { status: number; body: Json | null };

/** One request to the agent: the configured origin plus `path`, no redirect, a timeout. Null: no answer. */
async function askAgent(fetchImpl: typeof fetch, origin: string, path: string, init: { method: 'GET' | 'POST'; body?: string }, timeoutMs: number): Promise<AgentReply | null> {
  try {
    const headers: Record<string, string> = { Accept: JSON_TYPE };
    if (init.body !== undefined) headers['Content-Type'] = JSON_TYPE;
    const response = await fetchImpl(origin + path, { method: init.method, headers, body: init.body, cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
    const text = await response.text();
    if (text.length > MAX_ANSWER_CHARS) return { status: response.status, body: null };
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
    return { status: response.status, body: isObj(parsed) ? parsed : null };
  } catch {
    return null;
  }
}

const uuid = (value: unknown): string | null => (typeof value === 'string' && UUID.test(value) ? value : null);

const UNREACHABLE = 'The demo agent did not answer. It starts once the demo story is seeded.';

type Health = { ok: true; tenantId: string | null; fields: Pick<DemoAgentAnswer, 'scenario' | 'run_id' | 'approval_id' | 'agent_id'>; status: 'ready' | 'busy' | 'waiting' } | { ok: false };

/** The agent's GET /healthz as this route's fields; not ok when it did not answer as the agent does. */
async function health(fetchImpl: typeof fetch, origin: string): Promise<Health> {
  const reply = await askAgent(fetchImpl, origin, '/healthz', { method: 'GET' }, STATUS_TIMEOUT_MS);
  if (reply === null || reply.status !== 200 || reply.body === null || reply.body.status !== 'ok') return { ok: false };
  const body = reply.body;
  const waiting = uuid(body.waiting_run);
  const busy = body.busy === true || waiting !== null;
  return {
    ok: true, tenantId: uuid(body.tenant_id), status: waiting !== null ? 'waiting' : busy ? 'busy' : 'ready',
    fields: {
      scenario: busy && isDemoScenario(body.active_scenario) ? body.active_scenario : null,
      run_id: waiting ?? (busy ? uuid(body.active_run) : null),
      approval_id: waiting !== null ? uuid(body.waiting_approval) : null,
      agent_id: uuid(body.agent_id),
    },
  };
}

const OTHER_TENANT = () => answer(403, 'other_tenant', { error: 'The demo agent acts in another tenant than the one you are signed in to.' });

/** GET /demo/agent: the agent's state, for a signed-in agent manager of the agent's tenant. */
export async function demoAgentStatus(request: Request, deps: DemoAgentDeps = {}): Promise<Response> {
  const env = deps.env ?? process.env, fetchImpl = deps.fetch ?? fetch;
  const config = demoAgentConfig(env);
  if (config.state !== 'on' || loopbackHost(request) === null) return OFF();
  const who = await caller(request, env, fetchImpl);
  if (!who.ok) return who.refusal;
  if (who.tenantId !== config.tenantId) return OTHER_TENANT();
  const state = await health(fetchImpl, config.origin);
  if (!state.ok) return answer(200, 'unreachable', { error: UNREACHABLE });
  if (state.tenantId !== who.tenantId) return OTHER_TENANT();
  return answer(200, state.status, state.fields);
}

/** POST /demo/agent with `{"scenario": "<name>"}`: start that scenario; answers when the run exists. */
export async function demoAgentStart(request: Request, deps: DemoAgentDeps = {}): Promise<Response> {
  const env = deps.env ?? process.env, fetchImpl = deps.fetch ?? fetch;
  const config = demoAgentConfig(env);
  const host = loopbackHost(request);
  if (config.state !== 'on' || host === null) return OFF();
  const refusal = crossSiteRefusal(request, host);
  if (refusal !== null) return refusal;
  const scenario = await scenarioOf(request);
  if (scenario === null) return answer(400, 'invalid', { error: 'Name one scenario: allowed, denied, approval or killed.' });
  const who = await caller(request, env, fetchImpl);
  if (!who.ok) return who.refusal;
  if (who.tenantId !== config.tenantId) return OTHER_TENANT();
  const state = await health(fetchImpl, config.origin);
  if (!state.ok) return answer(502, 'unreachable', { error: UNREACHABLE });
  if (state.tenantId !== who.tenantId) return OTHER_TENANT();
  // The agent starts the run on control-api, answers 202 with its id, and plays the scenario in a thread.
  const reply = await askAgent(fetchImpl, config.origin, `/v1/scenarios/${scenario}`, { method: 'POST', body: '{"wait":false}' }, START_TIMEOUT_MS);
  const agentId = state.fields.agent_id;
  if (reply === null) return answer(502, 'unreachable', { scenario, agent_id: agentId, error: 'The demo agent did not answer the start in time. Check whether a run was started.' });
  if (reply.status === 202) {
    const runId = uuid(reply.body?.run_id);
    if (runId !== null) return answer(202, 'started', { scenario, run_id: runId, agent_id: agentId });
  }
  if (reply.status === 409) return answer(409, 'busy', { agent_id: agentId, error: 'The demo agent is busy with another run. It makes one run at a time.' });
  if (reply.status === 503) return answer(503, 'failed', { scenario, agent_id: agentId, error: 'The demo agent could not start a run: control-api refused the run start or did not answer.' });
  return answer(502, 'failed', { scenario, agent_id: agentId, error: 'The demo agent did not start the run. See the log of the demo-agent container.' });
}
