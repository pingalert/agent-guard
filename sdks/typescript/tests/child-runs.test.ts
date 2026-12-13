// the SDK opens a child run through control-api as the agent itself: the right route, body and
// headers, arguments checked in the server's formats before anything is sent, and an answer kept only when it is
// the run asked for. No network: a recording transport. Imported by recorded-server.test.ts so the CI command
// that names that file runs these.

import { describe, it, expect } from "vitest";
import {
  AgentGuardClient, BAD_RUN_ANSWER, ChildRun, ErrorV1, PermissionDenied, RUN_ENVIRONMENTS, RateLimited, RunsClient,
  Unauthenticated, Unavailable, type AgentGuardClientOptions, type Transport,
} from "../src/client";
import * as sdk from "../src/index";
import { type AttachContext } from "../src/envelope";

const TOOL = "http://tool.invalid", MODEL = "http://model.invalid", CONTROL = "http://control.invalid";
const TOOL_TOKEN = "tool-gw-bearer-value", CONTROL_TOKEN = "control-api-bearer-value";
const AGENT = "01999999-0000-7000-8000-0000000000b1";
const VERSION = "01999999-0000-7000-8000-0000000000b2";
const PARENT = "01999999-0000-7000-8000-0000000000c1";
const PEER = "01999999-0000-7000-8000-0000000000c2";
const CHILD = "01999999-0000-7000-8000-0000000000c3";
const ROOT = "01999999-0000-7000-8000-0000000000c4";
const OTHER = "01999999-0000-7000-8000-0000000000c5";
const DECISION = "01999999-0000-7000-8000-0000000000f1";
const REQUEST_ID = "01999999-0000-7000-8000-0000000000e1";
const KEY = "child-run.test-1";
const LEAK = "LEAK-the-server-said-this";
const CODES: Record<number, string> = {
  400: "ERROR_CODE_V1_INVALID_ARGUMENT", 401: "ERROR_CODE_V1_UNAUTHENTICATED", 403: "ERROR_CODE_V1_PERMISSION_DENIED",
  404: "ERROR_CODE_V1_NOT_FOUND", 409: "ERROR_CODE_V1_ALREADY_EXISTS", 412: "ERROR_CODE_V1_FAILED_PRECONDITION",
  429: "ERROR_CODE_V1_RESOURCE_EXHAUSTED", 500: "ERROR_CODE_V1_INTERNAL", 503: "ERROR_CODE_V1_UNAVAILABLE",
};

const CTX: AttachContext = {
  tenantId: "01999999-0000-7000-8000-000000000001",
  principal: { id: AGENT, type: "PRINCIPAL_TYPE_V1_AGENT" },
  agentId: AGENT,
  agentVersionId: VERSION,
  agentRunId: "01999999-0000-7000-8000-0000000000b3",
  packId: "agp-tools", purpose: "support.triage", environment: "local",
  policy: { bundleId: "platform-authz", version: "platform-authz-v1", digest: "sha256:" + "0".repeat(64) },
  classification: [], labels: {},
};

// The platform's 201 body for a child of PARENT, with `over` changed and `drop` removed.
function answer(over: Record<string, unknown> = {}, drop: string[] = []): Record<string, unknown> {
  const doc: Record<string, unknown> = {
    id: CHILD, tenant_id: CTX.tenantId, agent_version_id: VERSION, purpose: "support.triage", environment: "local",
    state: "running", started_at: "2026-11-29T00:00:03Z", ended_at: null, attached: true, parent_run_id: PARENT, root_run_id: ROOT,
    ...over,
  };
  for (const key of drop) delete doc[key];
  return doc;
}

type Call = { method: string; url: string; headers: Record<string, string>; body: any };

function reply(status: number, body: unknown) {
  const calls: Call[] = [];
  const raw = body instanceof Uint8Array ? body : new TextEncoder().encode(JSON.stringify(body));
  const transport: Transport = async (method, url, headers, sent) => {
    calls.push({ method, url, headers, body: sent.length ? JSON.parse(new TextDecoder().decode(sent)) : undefined });
    return { status, headers: {}, body: raw };
  };
  return { transport, calls };
}

const refusal = (status: number, fields: Record<string, unknown> = {}) =>
  reply(status, { code: CODES[status], message: LEAK, request_id: REQUEST_ID, details: [LEAK], ...fields });

function attach(rec: { transport: Transport }, opts: Partial<AgentGuardClientOptions> = {}): AgentGuardClient {
  return new AgentGuardClient({
    toolBaseUrl: TOOL, modelBaseUrl: MODEL, ctx: CTX, transport: rec.transport, token: TOOL_TOKEN,
    controlBaseUrl: CONTROL, controlToken: CONTROL_TOKEN, ...opts,
  });
}

async function thrown(promise: Promise<unknown>): Promise<any> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error("did not throw");
}

describe("child runs", () => {
  it("it posts the child run to the agent's runs route", async () => {
    const rec = reply(201, answer());
    const run = await attach(rec).runs.startChild(PARENT, { idempotencyKey: KEY });
    expect(rec.calls).toHaveLength(1);
    const call = rec.calls[0];
    expect([call.method, call.url]).toEqual(["POST", `${CONTROL}/v1/agents/${AGENT}/runs`]);
    expect(call.headers["Authorization"]).toBe(`Bearer ${CONTROL_TOKEN}`); // control-api's token, never the tool gateway's
    expect(call.headers["Idempotency-Key"]).toBe(KEY);
    expect(call.headers["Cookie"]).toBeUndefined();
    expect(call.body).toEqual({ agent_version_id: VERSION, purpose: "support.triage", environment: "local", attached: true, parent_run_id: PARENT });
    expect(run).toEqual(new ChildRun(CHILD, PARENT, ROOT, undefined, VERSION, "support.triage", "local"));
    const child = run.context(CTX);
    expect([child.agentRunId, child.agentVersionId, child.agentId, child.tenantId, child.purpose]).toEqual([CHILD, VERSION, AGENT, CTX.tenantId, "support.triage"]);
    expect(CTX.agentRunId).toBe("01999999-0000-7000-8000-0000000000b3"); // the parent's context is not changed
  });

  it("a child of another agent's run carries the peer call", async () => {
    const rec = reply(201, answer({ peer_call_id: PEER, agent_version_id: OTHER, purpose: "evaluate", environment: "ci" }));
    const run = await attach(rec).runs.startChild(PARENT, { peerCallId: PEER, agentVersionId: OTHER, purpose: "evaluate", environment: "ci", idempotencyKey: KEY });
    expect(rec.calls[0].body).toEqual({ agent_version_id: OTHER, purpose: "evaluate", environment: "ci", attached: true, parent_run_id: PARENT, peer_call_id: PEER });
    expect([run.peerCallId, run.agentVersionId, run.purpose, run.environment]).toEqual([PEER, OTHER, "evaluate", "ci"]);
    expect(run.context(CTX).agentVersionId).toBe(OTHER);
  });

  it("defaults come from the context and a key is made", async () => {
    const rec = reply(201, answer());
    const runs = attach(rec).runs;
    await runs.startChild(PARENT);
    await runs.startChild(PARENT);
    const keys = rec.calls.map((c) => c.headers["Idempotency-Key"]);
    expect(keys[0]).not.toBe(keys[1]);
    for (const key of keys) expect(key).toMatch(/^child-run\.[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    const sent = rec.calls[0].body;
    expect([sent.agent_version_id, sent.purpose, sent.environment]).toEqual([VERSION, "support.triage", "local"]);
  });

  it("bad input is refused before anything is sent", async () => {
    const rec = reply(201, answer());
    const runs = attach(rec).runs;
    const refused: (() => Promise<unknown>)[] = [
      () => runs.startChild("not-a-uuid"),
      () => runs.startChild(PARENT.toUpperCase()),
      () => runs.startChild("01999999-0000-4000-8000-0000000000c1"),
      () => runs.startChild(""),
      () => runs.startChild(PARENT, { peerCallId: "nope" }),
      () => runs.startChild(PARENT, { peerCallId: PEER.toUpperCase() }),
      () => runs.startChild(PARENT, { agentVersionId: "nope" }),
      () => runs.startChild(PARENT, { purpose: "Not A Purpose" }),
      () => runs.startChild(PARENT, { purpose: "" }),
      () => runs.startChild(PARENT, { purpose: "a".repeat(65) }),
      () => runs.startChild(PARENT, { environment: "mars" }),
      () => runs.startChild(PARENT, { environment: "" }),
      () => runs.startChild(PARENT, { idempotencyKey: "has space" }),
      () => runs.startChild(PARENT, { idempotencyKey: "x".repeat(257) }),
      () => runs.startChild(PARENT, { idempotencyKey: "" }),
      () => attach(rec, { ctx: { ...CTX, agentId: "nope" } }).runs.startChild(PARENT),
      () => attach(rec, { controlBaseUrl: "" }).runs.startChild(PARENT), // no control-api base URL
      () => attach(rec, { controlToken: undefined }).runs.startChild(PARENT), // no control-api token
    ];
    for (const [index, call] of refused.entries()) {
      await expect(call(), String(index)).rejects.toThrow();
    }
    expect(rec.calls).toEqual([]);
    expect(RUN_ENVIRONMENTS).toHaveLength(8);
    for (const environment of RUN_ENVIRONMENTS) { // the eight of the OpenAPI enum are all accepted, with the widest key
      const run = await attach(reply(201, answer({ environment }))).runs.startChild(PARENT, { environment, idempotencyKey: "a:b/c.d_e-f" });
      expect(run.environment).toBe(environment);
    }
  });

  it("the answer is kept only when it is the run asked for", async () => {
    const bad: unknown[] = [
      answer({ parent_run_id: OTHER }), answer({}, ["parent_run_id"]), answer({ id: "nope" }), answer({ id: CHILD.toUpperCase() }),
      answer({ id: 7 }), answer({}, ["id"]), answer({ root_run_id: "nope" }), answer({ root_run_id: 7 }), answer({}, ["root_run_id"]),
      answer({ peer_call_id: PEER }), // none was sent
      answer({ state: "failed" }), answer({}, ["state"]), answer({ purpose: "other" }), answer({ environment: "ci" }),
      answer({ agent_version_id: OTHER }), [answer()], "text", null, { id: LEAK },
    ];
    const expectedMessage = (status: number) => `: ${BAD_RUN_ANSWER} (status=${status}, request_id=)`;
    for (const [index, doc] of bad.entries()) {
      const e = await thrown(attach(reply(201, doc)).runs.startChild(PARENT, { idempotencyKey: KEY }));
      expect(e.constructor, String(index)).toBe(ErrorV1);
      expect([e.status, e.message], String(index)).toEqual([201, expectedMessage(201)]);
    }
    let e = await thrown(attach(reply(201, answer())).runs.startChild(PARENT, { peerCallId: PEER, idempotencyKey: KEY })); // a peer call was sent and the platform did not record it
    expect(e.message).toBe(expectedMessage(201));
    for (const status of [200, 202]) { // a start answers 201 only
      e = await thrown(attach(reply(status, answer())).runs.startChild(PARENT, { idempotencyKey: KEY }));
      expect([e.status, e.message]).toEqual([status, expectedMessage(status)]);
    }
    e = await thrown(attach(reply(201, new TextEncoder().encode("<html>" + LEAK + "</html>"))).runs.startChild(PARENT, { idempotencyKey: KEY })); // not JSON: the body is not kept
    expect(e.message).not.toContain(LEAK);
    expect(e.message).toBe(expectedMessage(201));
  });

  it("a refusal is the client's error class", async () => {
    const classes: [number, unknown][] = [[400, ErrorV1], [401, Unauthenticated], [403, PermissionDenied], [404, ErrorV1], [409, ErrorV1],
      [429, RateLimited], [503, Unavailable]];
    for (const [status, cls] of classes) {
      const e = await thrown(attach(refusal(status)).runs.startChild(PARENT, { idempotencyKey: KEY }));
      expect(e.constructor, String(status)).toBe(cls);
      expect(e.status).toBe(status);
    }
    const e = await thrown(attach(refusal(403, { reason_class: "policy_denied", decision_id: DECISION })).runs.startChild(PARENT, { idempotencyKey: KEY }));
    expect([e.reasonClass, e.decisionId]).toEqual(["policy_denied", DECISION]); // the fields added are kept
  });

  it("the names are exported", () => {
    for (const name of ["RunsClient", "ChildRun", "RUN_ENVIRONMENTS", "BAD_RUN_ANSWER"]) expect((sdk as any)[name], name).toBeDefined();
    expect(sdk.RunsClient).toBe(RunsClient);
    expect([...sdk.RUN_ENVIRONMENTS]).toEqual(["local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"]);
    expect(attach(reply(201, answer())).runs).toBeInstanceOf(RunsClient);
  });
});
