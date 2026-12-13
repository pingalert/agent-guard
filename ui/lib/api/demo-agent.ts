// the Agent runs page's control for the local demo's LangGraph agent. The browser talks to
// one same-origin route of the UI server, /demo/agent (ui/app/demo/agent/route.ts): GET reads
// the agent's state, POST starts one of the four scripted scenarios. The route answers with one
// small typed object whatever happened; nothing the agent says is passed on verbatim. The route's
// rules (who may call it, when it is off) are in ui/lib/demo-agent-server.ts.
//
// This module is shared by the route and the browser, so it imports nothing that only runs on the
// server. The write goes through apiFetch like every other write of the UI: same origin, the CSRF
// double-submit header, a fresh Idempotency-Key. The route does not need the key (the agent makes
// one run at a time, so a repeated start is a 409, never a second run).

import { apiFetch } from './transport';
import { isObj, newKey, UUID } from './gov';

/** The route: a UI path. It is not under /v1 or /auth, the two prefixes ui/proxy.ts forwards to control-api. */
export const DEMO_AGENT_PATH = '/demo/agent';

/** The four scenarios, in the order of the walkthrough. Nothing else is ever sent to the agent. */
export const DEMO_SCENARIOS = ['allowed', 'denied', 'approval', 'killed'] as const;
export type DemoScenario = (typeof DEMO_SCENARIOS)[number];

export function isDemoScenario(value: unknown): value is DemoScenario {
  return typeof value === 'string' && (DEMO_SCENARIOS as readonly string[]).includes(value);
}

/**
 * What the route says. From a read: `ready`, `busy` (a run is in progress), `waiting` (a run waits
 * for an approval) or `unreachable` (the agent did not answer). From a start: `started`, `busy`,
 * `unreachable`, or `failed` (the agent could not start a run). Refusals: `off` (404), `unauthorized`
 * (401), `forbidden` (403: the role), `other_tenant` (403), `refused` (403: not a same-origin request
 * of this UI), `invalid` (400 or 415) and `unavailable` (503: the session could not be read).
 */
export const DEMO_AGENT_STATUSES = ['ready', 'busy', 'waiting', 'started', 'unreachable', 'failed', 'off', 'unauthorized', 'forbidden',
  'other_tenant', 'refused', 'invalid', 'unavailable'] as const;
export type DemoAgentStatus = (typeof DEMO_AGENT_STATUSES)[number];

export interface DemoAgentAnswer {
  status: DemoAgentStatus;
  /** The scenario of the run named by run_id, when the agent knows it. */
  scenario: DemoScenario | null;
  /** The run that was started, is in progress or waits. */
  run_id: string | null;
  /** The approval a waiting run waits on. */
  approval_id: string | null;
  /** The agent the scenarios run as (the scope id of a kill for it). */
  agent_id: string | null;
  /** One sentence chosen by the route; never the agent's own text. */
  error: string | null;
}

const uuid = (value: unknown): string | null => (typeof value === 'string' && UUID.test(value) ? value : null);
const SENTENCE = /^[A-Za-z0-9 _.,:;'()/-]{1,240}$/;

/** A route answer, read tolerantly: an unknown status is no answer, a malformed field is null. */
export function toDemoAgentAnswer(raw: unknown): DemoAgentAnswer | null {
  if (!isObj(raw)) return null;
  const status = DEMO_AGENT_STATUSES.find((s) => s === raw.status);
  if (!status) return null;
  return {
    status, scenario: isDemoScenario(raw.scenario) ? raw.scenario : null, run_id: uuid(raw.run_id), approval_id: uuid(raw.approval_id),
    agent_id: uuid(raw.agent_id), error: typeof raw.error === 'string' && SENTENCE.test(raw.error) ? raw.error : null,
  };
}

/** `http` is the route's HTTP status (0: no answer at all); `answer` is null when the body was not the route's. */
export type DemoAgentResult = { http: number; answer: DemoAgentAnswer | null };

async function result(response: Response): Promise<DemoAgentResult> {
  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  return { http: response.status, answer: toDemoAgentAnswer(body) };
}

/** Browser: the agent's state (GET /demo/agent). */
export async function readDemoAgent(): Promise<DemoAgentResult> {
  try {
    return await result(await apiFetch(DEMO_AGENT_PATH, { method: 'GET', headers: { Accept: 'application/json' } }));
  } catch {
    return { http: 0, answer: null };
  }
}

/** Browser: start one scenario (POST /demo/agent). Answers when the run exists, not when it ends. */
export async function startDemoScenario(scenario: DemoScenario): Promise<DemoAgentResult> {
  try {
    return await result(await apiFetch(DEMO_AGENT_PATH, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'Idempotency-Key': newKey('demo-agent') },
      body: JSON.stringify({ scenario }),
    }));
  } catch {
    return { http: 0, answer: null };
  }
}
