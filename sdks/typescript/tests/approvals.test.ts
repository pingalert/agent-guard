// the approval of a held tool call (ApprovalRequired details,
// client.approvals) and the model client's defaults. No network: a scripted
// transport. Imported by recorded-server.test.ts so the CI command that names
// that file runs these.

import { describe, it, expect } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  AgentGuardClient, ApprovalRequired, ApprovalsClient, ErrorV1, PermissionDenied, Unavailable,
  type Transport,
} from "../src/client";
import { InvalidIDError, isValidUuidV7, type AttachContext } from "../src/envelope";

const TENANT = "01999999-0000-7000-8000-000000000001";
const AGENT = "01999999-0000-7000-8000-0000000000b1";
const RUN = "01999999-0000-7000-8000-0000000000b3";
const ACTION = "01999999-0000-7000-8000-0000000000c1";
const APPROVAL = "01999999-0000-7000-8000-0000000000e1";
const RES = { type: "tool", id: "01999999-0000-7000-8000-0000000000d1" };
const TOOL = "http://tool.invalid", MODEL = "http://model.invalid", CONTROL = "http://control.invalid";
const TOOL_TOKEN = "tool-gw-bearer-value", CONTROL_TOKEN = "control-api-bearer-value";

const CTX: AttachContext = {
  tenantId: TENANT, principal: { id: AGENT, type: "PRINCIPAL_TYPE_V1_AGENT" }, agentId: AGENT,
  agentVersionId: "01999999-0000-7000-8000-0000000000b2", agentRunId: RUN, packId: "agp.tools", purpose: "support.agent",
  environment: "local", policy: { bundleId: "demo", version: "demo-authz-v1", digest: "sha256:" + "0".repeat(64) },
  classification: [], labels: {},
};

const BREAKDOWN = [
  { factor: "base_risk", points: 36 }, { factor: "environment", points: 0 }, { factor: "blast_radius", points: 24 },
  { factor: "reversibility", points: 0 }, { factor: "trust", points: 3 }, { factor: "chain_depth", points: 16 }, { factor: "labels", points: 0 },
];
// The gateway's 412 for the demo's billing.lookup (task-d15ca report, section 4).
const HOLD_DETAILS = ["reason=hitl_required", "risk_score=79", "risk_breakdown=" + JSON.stringify(BREAKDOWN)];

type Reply = [number, unknown];
type Call = { method: string; url: string; headers: Record<string, string>; body: any };

const errorDoc = (code: string, message = "failed precondition", details?: unknown) =>
  ({ code, message, request_id: "req-1", ...(details === undefined ? {} : { details }) });
const HOLD_412: Reply = [412, errorDoc("ERROR_CODE_V1_FAILED_PRECONDITION", "failed precondition", HOLD_DETAILS)];

const approval = (state = "pending", resume = "waiting") => ({
  id: APPROVAL, tenant_id: TENANT, kind: "tool_invocation", agent_run_id: RUN, capability: "billing.lookup", tool_version: 1,
  risk_score: 79, state, requester_principal_id: AGENT, token_state: "none", resume_state: resume,
});

// Answers from a list of [status, document], in order (the last one repeats), and records every request.
function script(...replies: Reply[]) {
  const calls: Call[] = [];
  const transport: Transport = async (method, url, headers, body) => {
    calls.push({ method, url, headers: { ...headers }, body: body.length ? JSON.parse(Buffer.from(body).toString("utf-8")) : undefined });
    const [status, doc] = replies.length > 1 ? replies.shift()! : replies[0];
    return { status, headers: {}, body: new TextEncoder().encode(JSON.stringify(doc)) };
  };
  return { calls, transport };
}

function mk(transport: Transport, extra: Partial<ConstructorParameters<typeof AgentGuardClient>[0]> = {}, ctx = CTX) {
  return new AgentGuardClient({
    toolBaseUrl: TOOL, modelBaseUrl: MODEL, ctx, transport, token: TOOL_TOKEN, controlBaseUrl: CONTROL, controlToken: CONTROL_TOKEN, ...extra,
  });
}

async function held(c: AgentGuardClient, extra: object = {}): Promise<ApprovalRequired> {
  const e = await c.tool.invoke("billing.lookup", 1, { account: "acme-4521" }, { resource: RES, actionId: ACTION, ...extra }).catch((x) => x);
  expect(e).toBeInstanceOf(ApprovalRequired);
  return e;
}

describe("the 412 details", () => {
  it("parses reason, score and breakdown", async () => {
    const hold = await held(mk(script(HOLD_412).transport));
    expect([hold.status, hold.code, hold.requestId]).toEqual([412, "ERROR_CODE_V1_FAILED_PRECONDITION", "req-1"]);
    expect([hold.reason, hold.riskScore, hold.riskBreakdown]).toEqual(["hitl_required", 79, BREAKDOWN]);
    expect(hold.details).toEqual(HOLD_DETAILS);
  });

  it("leaves them undefined when details are absent", async () => {
    for (const details of [undefined, [], "reason=hitl_required", { reason: "hitl_required" }]) {
      const hold = await held(mk(script([412, errorDoc("ERROR_CODE_V1_FAILED_PRECONDITION", "m", details)]).transport));
      expect([hold.reason, hold.riskScore, hold.riskBreakdown]).toEqual([undefined, undefined, undefined]);
    }
  });

  it("a hold without a score has only its reason", async () => {
    for (const reason of ["step_up_required", "delegation_depth_exceeded"]) {
      const hold = await held(mk(script([412, errorDoc("ERROR_CODE_V1_FAILED_PRECONDITION", "m", ["reason=" + reason])]).transport));
      expect([hold.reason, hold.riskScore, hold.riskBreakdown]).toEqual([reason, undefined, undefined]);
    }
  });

  it("malformed entries are undefined and never throw", () => {
    const cases: Array<[string, number | undefined, unknown]> = [
      ["risk_score=101", undefined, undefined], ["risk_score=-1", undefined, undefined], ["risk_score=7.5", undefined, undefined],
      ["risk_score=", undefined, undefined], ["risk_score=0079", undefined, undefined], ["risk_score=79\n", undefined, undefined],
      ["risk_score=100", 100, undefined],
      ["risk_breakdown=not json", undefined, undefined], ["risk_breakdown={}", undefined, undefined], ["risk_breakdown=[1]", undefined, undefined],
      ['risk_breakdown=[{"factor":"a"}]', undefined, undefined], ['risk_breakdown=[{"factor":"a","points":"3"}]', undefined, undefined],
      ['risk_breakdown=[{"factor":"a","points":true}]', undefined, undefined], ['risk_breakdown=[{"factor":"a","points":1,"x":2}]', undefined, undefined],
      ["risk_breakdown=" + JSON.stringify(Array(17).fill({ factor: "f", points: 1 })), undefined, undefined],
      ['risk_breakdown=[{"factor":"a","points":3}]', undefined, [{ factor: "a", points: 3 }]],
      ["risk_breakdown=[]", undefined, []],
    ];
    for (const [entry, score, breakdown] of cases) {
      const hold = new ApprovalRequired(412, "ERROR_CODE_V1_FAILED_PRECONDITION", "m", "r", [entry, 7, null, "no-equals", "=x"] as any);
      expect([entry, hold.reason, hold.riskScore, hold.riskBreakdown]).toEqual([entry, undefined, score, breakdown]);
    }
  });

  it("the first of a repeated key wins and a value may hold equals signs", () => {
    const hold = new ApprovalRequired(412, "c", "m", "r", ["reason=a=b", "reason=second", "risk_score=5", "risk_score=9"]);
    expect([hold.reason, hold.riskScore]).toEqual(["a=b", 5]);
  });

  it("other typed errors are unchanged", async () => {
    const r = script([403, errorDoc("ERROR_CODE_V1_PERMISSION_DENIED", "forbidden", ["reason=policy_risk_high", "risk_score=90"])]);
    const e: any = await mk(r.transport).tool.invoke("crm.export", 1, {}, { resource: RES }).catch((x) => x);
    expect(e).toBeInstanceOf(PermissionDenied);
    expect(e.reason).toBeUndefined(); // only a 412 says why
    expect("riskScore" in e || "riskBreakdown" in e || "invocation" in e).toBe(false);
    expect(e.details).toEqual(["reason=policy_risk_high", "risk_score=90"]);
  });
});

describe("the held invocation", () => {
  it("is what was sent", async () => {
    const r = script(HOLD_412);
    const hold = await held(mk(r.transport));
    expect(hold.invocation).toEqual({ envelope: r.calls[0].body.envelope, tool_version: 1, arguments: { account: "acme-4521" } });
    expect(Object.keys(hold.invocation!).sort()).toEqual(["arguments", "envelope", "tool_version"]); // no dry_run: control-api refuses unknown fields
    expect((hold.invocation!.envelope as any).principal).toEqual({ id: AGENT, type: "PRINCIPAL_TYPE_V1_AGENT" });
  });

  it("is absent for a dry run", async () => {
    expect((await held(mk(script(HOLD_412).transport), { dryRun: true })).invocation).toBeUndefined();
  });

  it("is seen by the after hook, and later argument changes do not reach it", async () => {
    const seen: unknown[] = [];
    const args: Record<string, unknown> = { account: "acme-4521" };
    const c = mk(script(HOLD_412).transport, { onAfterTool: (_call, outcome) => { seen.push(structuredClone(outcome.invocation.arguments)); } });
    const hold: any = await c.tool.invoke("billing.lookup", 1, args, { resource: RES }).catch((x) => x);
    args.account = "changed";
    expect(seen).toEqual([{ account: "acme-4521" }]);
    expect(hold.invocation.arguments).toEqual({ account: "acme-4521" });
  });
});

describe("approvals.request", () => {
  it("files exactly the refused envelope with the gateway's score and breakdown", async () => {
    const r = script(HOLD_412, [201, approval()]);
    const c = mk(r.transport);
    const filed = await c.approvals.request(await held(c));
    expect([filed.id, filed.state]).toEqual([APPROVAL, "pending"]);
    const [tool, post] = r.calls;
    expect([post.method, post.url]).toEqual(["POST", CONTROL + "/v1/approvals"]);
    expect(post.headers).toEqual({
      Accept: "application/json", "Content-Type": "application/json", Authorization: "Bearer " + CONTROL_TOKEN, "Idempotency-Key": "approval." + ACTION,
    });
    expect(post.body).toEqual({
      invocation: { envelope: tool.body.envelope, tool_version: 1, arguments: { account: "acme-4521" } }, risk_score: 79, risk_breakdown: BREAKDOWN,
    });
  });

  it("sends each token to its own service only", async () => {
    const r = script(HOLD_412, [201, approval()], [200, approval()], [200, { model: "m", output: "x" }]);
    const c = mk(r.transport, { modelHeaders: { "X-Ent-Local-Role": "agent-owner" } });
    const filed = await c.approvals.request(await held(c));
    await c.approvals.get(filed.id);
    await c.model.complete("m", "prompts/p.txt");
    const [tool, post, get, model] = r.calls;
    expect(tool.headers.Authorization).toBe("Bearer " + TOOL_TOKEN);
    for (const request of [post, get]) {
      expect(request.headers.Authorization).toBe("Bearer " + CONTROL_TOKEN);
      // A bearer with an identity header is 401 at control-api: nothing but the bearer names the caller.
      expect(Object.keys(request.headers).filter((name) => /^x-ent-|^cookie$/i.test(name))).toEqual([]);
      expect(JSON.stringify(request)).not.toContain(TOOL_TOKEN);
    }
    expect(model.headers.Authorization).toBeUndefined();
    expect(JSON.stringify(tool) + JSON.stringify(model)).not.toContain(CONTROL_TOKEN);
    expect(JSON.stringify(model)).not.toContain(TOOL_TOKEN);
  });

  it("reads the control token file on every call", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agp-approvals-"));
    const tokenFile = path.join(dir, "control-api-token");
    try {
      fs.writeFileSync(tokenFile, "first\n");
      const r = script([200, approval()]);
      const c = mk(r.transport, { controlToken: undefined, controlTokenFile: tokenFile });
      await c.approvals.get(APPROVAL);
      fs.writeFileSync(tokenFile, "second\n");
      await c.approvals.get(APPROVAL);
      expect(r.calls.map((call) => call.headers.Authorization)).toEqual(["Bearer first", "Bearer second"]);
      fs.writeFileSync(tokenFile, "");
      await expect(c.approvals.get(APPROVAL)).rejects.toThrow(/empty/);
      expect(r.calls.length).toBe(2);
      expect(() => mk(r.transport, { controlToken: "a", controlTokenFile: "b" })).toThrow(/mutually exclusive/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("uses an explicit invocation and key", async () => {
    const r = script(HOLD_412, [201, approval()]);
    const c = mk(r.transport);
    const hold = await held(c);
    await c.approvals.request(hold, { envelope: { ...hold.invocation!.envelope }, tool_version: 2, arguments: { account: "other" } }, { idempotencyKey: "my/key:1" });
    expect(r.calls[1].headers["Idempotency-Key"]).toBe("my/key:1");
    expect([r.calls[1].body.invocation.tool_version, r.calls[1].body.invocation.arguments]).toEqual([2, { account: "other" }]);
  });

  it("files a breakdown the gateway dropped as empty", async () => {
    const r = script([412, errorDoc("ERROR_CODE_V1_FAILED_PRECONDITION", "m", ["reason=hitl_required", "risk_score=79"])], [201, approval()]);
    const c = mk(r.transport);
    await c.approvals.request(await held(c));
    expect([r.calls[1].body.risk_score, r.calls[1].body.risk_breakdown]).toEqual([79, []]);
  });

  it("refuses what cannot be filed before the network", async () => {
    const r = script(HOLD_412);
    const c = mk(r.transport);
    const hold = await held(c);
    const inv = hold.invocation!;
    const stepUp = new ApprovalRequired(412, "ERROR_CODE_V1_FAILED_PRECONDITION", "m", "r", ["reason=step_up_required"]);
    stepUp.invocation = inv;
    const bare = new ApprovalRequired(412, "c", "m", "r", HOLD_DETAILS); // not thrown by invoke: no invocation
    const cases: Array<[() => Promise<unknown>, RegExp, boolean]> = [
      [() => c.approvals.request(new ErrorV1(412, "c", "m") as any), /only an ApprovalRequired/, false],
      [() => c.approvals.request(stepUp), /step_up_required/, false],
      [() => c.approvals.request(bare), /exactly/, false],
      [() => c.approvals.request(hold, { ...inv, dry_run: false } as any), /exactly/, false],
      [() => c.approvals.request(hold, { envelope: [], tool_version: 1, arguments: {} } as any), /objects/, false],
      [() => c.approvals.request(hold, { ...inv, envelope: { ...inv.envelope, labels: { agent_run_id: "run-7" } } }), /agent_run_id/, true],
      [() => c.approvals.request(hold, { ...inv, envelope: { ...inv.envelope, action_id: "x" } }), /action_id/, true],
      [() => c.approvals.request(hold, undefined, { idempotencyKey: "hitl-1" }), /idempotencyKey/, false],
      [() => c.approvals.request(hold, undefined, { idempotencyKey: "has space" }), /idempotencyKey/, false],
      [() => c.approvals.request(hold, undefined, { idempotencyKey: "k\n" }), /idempotencyKey/, false],
      [() => c.approvals.request(hold, undefined, { idempotencyKey: "k".repeat(257) }), /idempotencyKey/, false],
      [() => c.approvals.get("../v1/agents"), /approval_id/, true],
      [() => c.approvals.result(APPROVAL + "/x"), /approval_id/, true],
      [() => mk(r.transport, { controlToken: undefined }).approvals.request(hold), /control-api token/, false],
      [() => mk(r.transport, { controlBaseUrl: undefined }).approvals.request(hold), /base URL/, false],
    ];
    for (const [call, text, invalidId] of cases) {
      const e: any = await call().catch((x) => x);
      expect(e).toBeInstanceOf(Error);
      expect(String(e.message)).toMatch(text);
      expect(e instanceof InvalidIDError).toBe(invalidId);
      expect(String(e.message)).not.toContain(CONTROL_TOKEN);
    }
    expect(r.calls.length).toBe(1); // only the tool call was ever sent
  });

  it("a refusal at filing is a typed error", async () => {
    const cases: Array<[number, string, string, typeof ErrorV1]> = [
      [400, "ERROR_CODE_V1_INVALID_ARGUMENT", "risk_score_understated", ErrorV1],
      [403, "ERROR_CODE_V1_PERMISSION_DENIED", "forbidden", PermissionDenied],
      [409, "ERROR_CODE_V1_ALREADY_EXISTS", "conflict", ErrorV1],
    ];
    for (const [status, code, message, kind] of cases) {
      const r = script(HOLD_412, [status, errorDoc(code, message)]);
      const c = mk(r.transport);
      const e: any = await c.approvals.request(await held(c)).catch((x) => x);
      expect(e).toBeInstanceOf(kind);
      expect(e.status).toBe(status);
      expect(e.message).toContain(message);
    }
  });
});

describe("approvals reads", () => {
  it("get and result are bodiless GETs", async () => {
    const result = { schema_version: "approval-result.v1", approval_id: APPROVAL, state: "available", output: { balance: 0 } };
    const r = script([200, approval("approved", "resumed")], [200, result]);
    const c = mk(r.transport);
    expect((await c.approvals.get(APPROVAL)).resume_state).toBe("resumed");
    expect(await c.approvals.result(APPROVAL)).toEqual(result);
    expect(r.calls.map((call) => [call.method, call.url, call.body])).toEqual([
      ["GET", `${CONTROL}/v1/approvals/${APPROVAL}`, undefined], ["GET", `${CONTROL}/v1/approvals/${APPROVAL}/result`, undefined],
    ]);
    for (const call of r.calls) expect(call.headers).toEqual({ Accept: "application/json", Authorization: "Bearer " + CONTROL_TOKEN });
  });

  it("drops a trailing slash on the base URL", async () => {
    const r = script([200, approval()]);
    await mk(r.transport, { controlBaseUrl: CONTROL + "/" }).approvals.get(APPROVAL);
    expect(r.calls[0].url).toBe(`${CONTROL}/v1/approvals/${APPROVAL}`);
  });
});

describe("approvals.wait", () => {
  const AVAILABLE = { schema_version: "approval-result.v1", approval_id: APPROVAL, state: "available", output: { balance: 1250 }, withheld_reason: null };
  const conflict = (reason: string): Reply => [409, errorDoc("ERROR_CODE_V1_ALREADY_EXISTS", reason, ["reason=" + reason])];
  const UNAVAILABLE: Reply = [503, errorDoc("ERROR_CODE_V1_UNAVAILABLE", "unavailable")];

  function waiter(...replies: Reply[]) {
    const r = script(...replies);
    const sleeps: number[] = [];
    let now = 0;
    const approvals = new ApprovalsClient(CONTROL, CTX, r.transport, {
      token: CONTROL_TOKEN, sleep: async (ms) => { sleeps.push(ms); now += ms; }, clock: () => now,
    });
    return { approvals, sleeps, calls: r.calls };
  }

  it("approved and resumed returns the output", async () => {
    const w = waiter([200, approval()], [200, approval("approved", "waiting")], [200, approval("approved", "resumed")], [200, AVAILABLE]);
    const outcome = await w.approvals.wait(APPROVAL, { timeoutMs: 60_000, pollMs: 2000 });
    expect([outcome.state, outcome.output, outcome.withheldReason]).toEqual(["approved", { balance: 1250 }, undefined]);
    expect([outcome.approval!.resume_state, outcome.result]).toEqual(["resumed", AVAILABLE]);
    expect(w.sleeps).toEqual([2000, 2000]);
    expect(w.calls.map((call) => call.url.split("/").pop())).toEqual([APPROVAL, APPROVAL, APPROVAL, "result"]);
  });

  it("denied and expired end the wait without reading a result", async () => {
    for (const state of ["denied", "expired"]) {
      const w = waiter([200, approval()], [200, approval(state)]);
      const outcome = await w.approvals.wait(APPROVAL, { timeoutMs: 60_000 });
      expect([outcome.state, outcome.output, outcome.approval!.state]).toEqual([state, undefined, state]);
      expect(w.calls.length).toBe(2);
    }
  });

  it("a failed resume is resume_failed", async () => {
    const w = waiter([200, approval("approved", "failed")]);
    expect((await w.approvals.wait(APPROVAL, { timeoutMs: 60_000 })).state).toBe("resume_failed");
    expect(w.sleeps).toEqual([]);
  });

  it("the result route's typed 409 decides the outcome", async () => {
    const cases: Array<[string, string, string | undefined]> = [
      ["resume_failed", "resume_failed", undefined], ["approval_denied", "denied", undefined],
      ["approval_expired", "expired", undefined], ["result_unavailable", "approved", "result_unavailable"],
    ];
    for (const [reason, state, withheld] of cases) {
      const w = waiter([200, approval("approved", "resumed")], conflict(reason));
      const outcome = await w.approvals.wait(APPROVAL, { timeoutMs: 60_000 });
      expect([reason, outcome.state, outcome.output, outcome.withheldReason]).toEqual([reason, state, undefined, withheld]);
    }
  });

  it("a withheld result is approved without output", async () => {
    const withheld = { ...AVAILABLE, state: "withheld", output: null, withheld_reason: "too_large" };
    const outcome = await waiter([200, approval("approved", "resumed")], [200, withheld]).approvals.wait(APPROVAL, { timeoutMs: 60_000 });
    expect([outcome.state, outcome.output, outcome.withheldReason, outcome.result]).toEqual(["approved", undefined, "too_large", withheld]);
  });

  it("a result that is not readable yet is polled again", async () => {
    const w = waiter([200, approval("approved", "resumed")], [404, errorDoc("ERROR_CODE_V1_NOT_FOUND", "not found")],
      [200, approval("approved", "resumed")], [200, AVAILABLE]);
    expect((await w.approvals.wait(APPROVAL, { timeoutMs: 60_000, pollMs: 1000 })).output).toEqual({ balance: 1250 });
    expect(w.sleeps).toEqual([1000]);
  });

  it("times out with the last approval read", async () => {
    let w = waiter([200, approval()]);
    const outcome = await w.approvals.wait(APPROVAL, { timeoutMs: 5000, pollMs: 2000 });
    expect([outcome.state, outcome.approval!.state, outcome.output]).toEqual(["timed_out", "pending", undefined]);
    expect(w.sleeps).toEqual([2000, 2000]); // reads at 0, 2 and 4 s; a fourth would be past the 5 s
    expect(w.calls.length).toBe(3);
    w = waiter([200, approval()]);
    expect((await w.approvals.wait(APPROVAL, { timeoutMs: 0 })).state).toBe("timed_out");
    expect([w.calls.length, w.sleeps]).toEqual([1, []]); // read once even with no time
  });

  it("a 503 is tried again and any other refusal is thrown", async () => {
    let w = waiter(UNAVAILABLE, [200, approval("approved", "resumed")], UNAVAILABLE, [200, approval("denied")]);
    expect((await w.approvals.wait(APPROVAL, { timeoutMs: 60_000, pollMs: 1000 })).state).toBe("denied");
    expect(w.sleeps).toEqual([1000, 1000]);
    w = waiter(UNAVAILABLE);
    const outcome = await w.approvals.wait(APPROVAL, { timeoutMs: 2000, pollMs: 1000 });
    expect([outcome.state, outcome.approval]).toEqual(["timed_out", undefined]);
    for (const [status, code] of [[404, "ERROR_CODE_V1_NOT_FOUND"], [401, "ERROR_CODE_V1_UNAUTHENTICATED"], [403, "ERROR_CODE_V1_PERMISSION_DENIED"]] as const) {
      const e: any = await waiter([status, errorDoc(code, "refused")]).approvals.wait(APPROVAL, { timeoutMs: 60_000 }).catch((x) => x);
      expect(e).toBeInstanceOf(ErrorV1);
      expect(e.status).toBe(status);
    }
    w = waiter([200, approval("approved", "resumed")], [400, errorDoc("ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")]);
    await expect(w.approvals.wait(APPROVAL, { timeoutMs: 60_000 })).rejects.toBeInstanceOf(ErrorV1);
  });

  it("refuses bad arguments before the network", async () => {
    const w = waiter([200, approval()]);
    for (const opts of [{ timeoutMs: -1 }, { timeoutMs: 5000, pollMs: 0 }, { timeoutMs: 5000, pollMs: -2 }, { timeoutMs: Number.NaN }]) {
      await expect(w.approvals.wait(APPROVAL, opts)).rejects.toThrow(/pollMs must be positive/);
    }
    await expect(w.approvals.wait("not-an-id", { timeoutMs: 5000 })).rejects.toBeInstanceOf(InvalidIDError);
    expect(w.calls).toEqual([]);
    const down = new ApprovalsClient(CONTROL, CTX, script([503, {}]).transport, { token: CONTROL_TOKEN });
    await expect(down.get(APPROVAL)).rejects.toBeInstanceOf(Unavailable);
  });
});

// The model gateway refuses an upper-case classification token and an
// idempotency key with a `/` (internal/exec/modelgw/proxy.go `validate`); the
// SDK's defaults must be ones it accepts.
describe("model defaults", () => {
  function gatewayPatterns(): [RegExp, RegExp] {
    const source = fs.readFileSync(path.join(__dirname, "..", "..", "..", "internal", "exec", "modelgw", "proxy.go"), "utf-8");
    const token = /token\s+= regexp\.MustCompile\(`([^`]+)`\)/.exec(source)![1];
    const key = /idempotencyKey = regexp\.MustCompile\(`([^`]+)`\)/.exec(source)![1];
    expect([token, key]).toEqual(["^[a-z][a-z0-9._-]{0,63}$", "^[A-Za-z0-9._:-]{1,128}$"]);
    return [new RegExp(token), new RegExp(key)];
  }

  it("the default request is one the gateway accepts", async () => {
    const [token, key] = gatewayPatterns();
    const r = script([200, { model: "mock-echo", output: "x" }]);
    await mk(r.transport, {}, { ...CTX, classification: ["INTERNAL", "PII"] }).model.complete("mock-echo", "demo/agent/support-copilot-summary.txt");
    const sent = r.calls[0].body;
    expect(Object.keys(sent).sort()).toEqual(["agent_id", "agent_run_id", "classification", "idempotency_key", "model", "prompt_ref", "purpose"]);
    expect([sent.purpose, sent.classification, sent.model, sent.prompt_ref, sent.agent_id, sent.agent_run_id])
      .toEqual(["support.agent", ["internal", "pii"], "mock-echo", "demo/agent/support-copilot-summary.txt", AGENT, RUN]);
    expect(isValidUuidV7(sent.idempotency_key)).toBe(true);
    expect(token.test(sent.purpose)).toBe(true);
    expect(sent.classification.every((label: string) => token.test(label))).toBe(true);
    expect(key.test(sent.idempotency_key)).toBe(true);
    // What the defaults used to be, and why the gateway answered 400.
    expect(token.test("INTERNAL")).toBe(false);
    expect(key.test("demo/agent/support-copilot-summary.txt")).toBe(false);
  });

  it("each call gets its own key and an empty classification stays empty", async () => {
    const r = script([200, { output: "x" }]);
    const c = mk(r.transport);
    await c.model.complete("m", "prompts/p.txt");
    await c.model.complete("m", "prompts/p.txt");
    expect(r.calls[0].body.idempotency_key).not.toBe(r.calls[1].body.idempotency_key);
    expect(r.calls[0].body.classification).toEqual([]);
  });

  it("explicit values are sent as given", async () => {
    const r = script([200, { output: "x" }]);
    await mk(r.transport, {}, { ...CTX, classification: ["INTERNAL"] }).model.complete("m", "p", { classification: ["Mixed"], idempotencyKey: "turn-7" });
    expect([r.calls[0].body.classification, r.calls[0].body.idempotency_key]).toEqual([["Mixed"], "turn-7"]);
  });
});
