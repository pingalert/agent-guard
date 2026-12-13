// attach fixes: envelope contents, token file, model headers, typed
// errors and hooks. No network: a recording transport. Imported by
// recorded-server.test.ts so the CI command that names that file runs these.

import { describe, it, expect } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  AgentGuardClient, ApprovalRequired, ErrorV1, PermissionDenied, RateLimited, Unauthenticated, Unavailable,
  type Transport, type ToolCall,
} from "../src/client";
import { buildEnvelope, type AttachContext, type Principal } from "../src/envelope";

const CTX: AttachContext = {
  tenantId: "01999999-0000-7000-8000-000000000001",
  principal: { id: "01999999-0000-7000-8000-0000000000aa", type: "PRINCIPAL_TYPE_V1_AGENT" },
  agentId: "01999999-0000-7000-8000-0000000000b1",
  agentVersionId: "01999999-0000-7000-8000-0000000000b2",
  agentRunId: "01999999-0000-7000-8000-0000000000b3",
  packId: "agp-tools", purpose: "support.triage", environment: "local",
  policy: { bundleId: "platform-authz", version: "platform-authz-v1", digest: "sha256:" + "0".repeat(64) },
  classification: [], labels: {},
};
const DELEGATOR: Principal = { id: "01999999-0000-7000-8000-0000000000a0", type: "PRINCIPAL_TYPE_V1_USER" };
const OTHER: Principal = { id: "01999999-0000-7000-8000-0000000000a1", type: "PRINCIPAL_TYPE_V1_SERVICE" };
const RES = { type: "dataset", id: "01999999-0000-7000-8000-0000000000d1" };
const OK = new TextEncoder().encode(JSON.stringify({ decision: "allow", output: {} }));
const ENVELOPE_FIELDS = [
  "version", "action_id", "tenant_id", "principal", "delegation_chain", "purpose", "capability", "resource",
  "environment", "classification", "labels", "risk", "policy", "trace", "occurred_at", "idempotency_key",
].sort();

type Call = { method: string; url: string; headers: Record<string, string>; body: any };

function recorder(status = 200, headers: Record<string, string> = {}, body: Uint8Array = OK) {
  const calls: Call[] = [];
  const transport: Transport = async (method, url, h, b) => {
    calls.push({ method, url, headers: { ...h }, body: JSON.parse(Buffer.from(b).toString("utf-8")) });
    return { status, headers, body };
  };
  return { calls, transport };
}

function mk(transport: Transport, extra: Partial<ConstructorParameters<typeof AgentGuardClient>[0]> = {}, ctx = CTX) {
  return new AgentGuardClient({ toolBaseUrl: "http://tool.invalid", modelBaseUrl: "http://model.invalid", ctx, transport, ...extra });
}

const invoke = (c: AgentGuardClient, extra: object = {}) =>
  c.tool.invoke("dataset.read", 1, { a: 1 }, { resource: RES, dryRun: true, ...extra });

const errBody = (code: string) =>
  new TextEncoder().encode(JSON.stringify({ code, message: "m", request_id: "01999999-0000-7000-8000-0000000000e1", details: [] }));

describe("envelope", () => {
  it("has only known fields and the INTERNAL default", async () => {
    const r = recorder();
    await invoke(mk(r.transport));
    const env = r.calls[0].body.envelope;
    expect(Object.keys(env).sort()).toEqual(ENVELOPE_FIELDS);
    expect(env.classification).toEqual(["INTERNAL"]);
    expect(env.delegation_chain).toEqual([]);
  });

  it("keeps an explicit classification", async () => {
    const r = recorder();
    await invoke(mk(r.transport, {}, { ...CTX, classification: ["CONFIDENTIAL"] }));
    expect(r.calls[0].body.envelope.classification).toEqual(["CONFIDENTIAL"]);
  });

  it("labels carry the run and version ids", async () => {
    const r = recorder();
    await invoke(mk(r.transport, {}, { ...CTX, labels: { team: "support" } }));
    expect(r.calls[0].body.envelope.labels).toEqual({
      team: "support", agent_run_id: CTX.agentRunId, agent_version_id: CTX.agentVersionId,
    });
  });

  it("a conflicting label throws before any network call; the same value is fine", async () => {
    await invoke(mk(recorder().transport, {}, { ...CTX, labels: { agent_run_id: CTX.agentRunId } }));
    const r = recorder();
    await expect(invoke(mk(r.transport, {}, { ...CTX, labels: { agent_version_id: "other" } }))).rejects.toThrow(/conflicts/);
    expect(r.calls).toEqual([]);
  });

  it("label rules follow the gateway", async () => {
    const many: Record<string, string> = {};
    for (let i = 0; i < 31; i++) many[`k${i}`] = "v"; // 31 + 2 injected = 33
    const bad: Record<string, string>[] = [
      many, { api_key: "x" }, { note: "Bearer abc" }, { note: "AKIA" + "A".repeat(16) },
      { ["k".repeat(65)]: "v" }, { note: "x".repeat(257) }, { note: "café" }, { note: "a\n" },
    ];
    for (const labels of bad) {
      const r = recorder();
      await expect(invoke(mk(r.transport, {}, { ...CTX, labels }))).rejects.toThrow();
      expect(r.calls).toEqual([]);
    }
    const ok: Record<string, string> = {};
    for (let i = 0; i < 30; i++) ok[`k${i}`] = "v";
    await invoke(mk(recorder().transport, {}, { ...CTX, labels: ok }));
  });

  it("delegation chain default, override and explicit empty", async () => {
    const r = recorder();
    const c = mk(r.transport, {}, { ...CTX, delegationChain: [DELEGATOR] });
    await invoke(c);
    await invoke(c, { delegationChain: [OTHER] });
    await invoke(c, { delegationChain: [] });
    expect(r.calls.map((x) => x.body.envelope.delegation_chain)).toEqual([[DELEGATOR], [OTHER], []]);
  });

  it("a bad chain member throws before any network call", async () => {
    const r = recorder();
    await expect(invoke(mk(r.transport), { delegationChain: [{ id: "nope", type: "PRINCIPAL_TYPE_V1_USER" }] })).rejects.toThrow();
    expect(r.calls).toEqual([]);
  });

  it("ids with a trailing newline are rejected", () => {
    expect(() => buildEnvelope(CTX, "x.y", RES, { actionId: "01999999-0000-7000-8000-0000000000c1\n" })).toThrow();
  });

  it("buildEnvelope: explicit chain overrides the context", () => {
    const env: any = buildEnvelope({ ...CTX, delegationChain: [DELEGATOR] }, "x.y", RES, { delegationChain: [OTHER] });
    expect(env.delegation_chain[0].id).toBe(OTHER.id);
  });
});

describe("auth", () => {
  it("re-reads the token file on every call", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agp-tok-"));
    const f = path.join(dir, "tok");
    try {
      fs.writeFileSync(f, "fake-token-one\n");
      const r = recorder();
      const c = mk(r.transport, { tokenFile: f });
      await invoke(c);
      fs.writeFileSync(f, "  fake-token-two \n");
      await invoke(c);
      expect(r.calls[0].headers.Authorization).toBe("Bearer fake-token-one");
      expect(r.calls[1].headers.Authorization).toBe("Bearer fake-token-two");
      fs.writeFileSync(f, "\n");
      await expect(invoke(c)).rejects.toThrow(/empty/);
      expect(r.calls.length).toBe(2);
    } finally {
      fs.rmSync(f, { force: true });
      fs.rmdirSync(dir);
    }
  });

  it("a missing token file fails before any send and does not leak token contents", async () => {
    const r = recorder();
    const e: any = await invoke(mk(r.transport, { tokenFile: path.join(os.tmpdir(), "agp-absent-token-file") })).catch((x) => x);
    expect(e).toBeInstanceOf(Error);
    expect(r.calls).toEqual([]);
    expect(String(e.message)).not.toContain("fake-token");
  });

  it("token and tokenFile together throw", () => {
    expect(() => mk(recorder().transport, { token: "fake", tokenFile: "/nonexistent" })).toThrow(/mutually exclusive/);
  });

  it("the model client sends no Authorization but does send modelHeaders", async () => {
    const r = recorder(200, {}, new TextEncoder().encode("{}"));
    const c = mk(r.transport, { token: "fake-static-token", modelHeaders: { "X-Demo": "1" } });
    await c.model.complete("m", "prompts/p.txt");
    expect(r.calls[0].headers.Authorization).toBeUndefined();
    expect(r.calls[0].headers["X-Demo"]).toBe("1");
    await invoke(c);
    expect(r.calls[1].headers.Authorization).toBe("Bearer fake-static-token");
    expect(r.calls[1].headers["X-Demo"]).toBeUndefined();
  });
});

// the model client attributes a completion to the attach context's
// agent and run, and to a trace when the caller gives one.
describe("model attribution", () => {
  const TRACE = { traceId: "4bf92f3577b34da6a3ce929d0e0e4736", spanId: "00f067aa0ba902b7" };
  // Field names the model gateway accepts (unknown fields are rejected).
  const FIELDS = ["purpose", "classification", "model", "prompt_ref", "idempotency_key", "agent_id", "agent_run_id", "trace_id"];
  const EMPTY = new TextEncoder().encode("{}");

  it("sends the agent and the run from the context", async () => {
    const r = recorder(200, {}, EMPTY);
    await mk(r.transport).model.complete("m", "prompts/p.txt");
    const sent = r.calls[0].body;
    expect(sent.agent_id).toBe(CTX.agentId);
    expect(sent.agent_run_id).toBe(CTX.agentRunId);
    expect("trace_id" in sent).toBe(false); // no trace was given
    expect(Object.keys(sent).every((k) => FIELDS.includes(k))).toBe(true);
    // The agent version is not a field of the model gateway and is never sent.
    expect(JSON.stringify(sent)).not.toContain(CTX.agentVersionId);
  });

  it("sends only the trace id of a trace", async () => {
    const r = recorder(200, {}, EMPTY);
    await mk(r.transport).model.complete("m", "prompts/p.txt", { trace: TRACE });
    const sent = r.calls[0].body;
    expect(sent.trace_id).toBe(TRACE.traceId);
    expect(JSON.stringify(sent)).not.toContain(TRACE.spanId);
    expect(Object.keys(sent).every((k) => FIELDS.includes(k))).toBe(true);
  });

  it("leaves out an id that is not a UUIDv7", async () => {
    const cases: Array<[keyof AttachContext, string, string, string]> = [
      ["agentId", "support-copilot", "agent_id", "agent_run_id"],
      ["agentRunId", "run-1", "agent_run_id", "agent_id"],
      ["agentId", "01999999-0000-4000-8000-0000000000b1", "agent_id", "agent_run_id"],
      ["agentRunId", "01999999-0000-7000-8000-0000000000B3", "agent_run_id", "agent_id"],
    ];
    for (const [field, value, wire, other] of cases) {
      const r = recorder(200, {}, EMPTY);
      await mk(r.transport, {}, { ...CTX, [field]: value }).model.complete("m", "prompts/p.txt");
      expect(wire in r.calls[0].body).toBe(false);
      expect(typeof r.calls[0].body[other]).toBe("string");
    }
  });

  it("refuses a malformed trace before the network", async () => {
    const bad: any[] = [{}, { traceId: "" }, { traceId: "4bf92f3577b34da6a3ce929d0e0e473" }, { traceId: "4BF92F3577B34DA6A3CE929D0E0E4736" },
      { traceId: "0".repeat(32) }, { traceId: 7 }, { spanId: "00f067aa0ba902b7" }, null];
    for (const trace of bad) {
      const r = recorder(200, {}, EMPTY);
      await expect(mk(r.transport).model.complete("m", "prompts/p.txt", { trace })).rejects.toThrow(/trace_id/);
      expect(r.calls.length).toBe(0);
    }
  });

  it("keeps the explicit arguments and the tool body unchanged", async () => {
    const r = recorder(200, {}, EMPTY);
    await mk(r.transport).model.complete("m", "prompts/p.txt", { purpose: "eval.judge", classification: ["internal"], idempotencyKey: "k-1" });
    const sent = r.calls[0].body;
    expect([sent.purpose, sent.classification, sent.model, sent.prompt_ref, sent.idempotency_key])
      .toEqual(["eval.judge", ["internal"], "m", "prompts/p.txt", "k-1"]);
    const t = recorder();
    await invoke(mk(t.transport));
    expect(Object.keys(t.calls[0].body).sort()).toEqual(["arguments", "dry_run", "envelope", "tool_version"]);
  });
});

describe("typed errors", () => {
  const cases: [number, string, typeof ErrorV1][] = [
    [412, "ERROR_CODE_V1_FAILED_PRECONDITION", ApprovalRequired],
    [403, "ERROR_CODE_V1_PERMISSION_DENIED", PermissionDenied],
    [401, "ERROR_CODE_V1_UNAUTHENTICATED", Unauthenticated],
    [503, "ERROR_CODE_V1_UNAVAILABLE", Unavailable],
    [429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED", RateLimited],
  ];
  for (const [status, code, Cls] of cases) {
    it(`${status} raises ${Cls.name}`, async () => {
      const c = mk(recorder(status, { "Retry-After": "7" }, errBody(code)).transport);
      const e: any = await invoke(c).catch((x) => x);
      expect(e).toBeInstanceOf(Cls);
      expect(e).toBeInstanceOf(ErrorV1);
      expect([e.status, e.code, e.reason]).toEqual([status, code, undefined]);
      expect(e.requestId).toBeTruthy();
    });
  }

  it("retryAfter from the header, case-insensitive; undefined when absent", async () => {
    const code = "ERROR_CODE_V1_RESOURCE_EXHAUSTED";
    const a: any = await invoke(mk(recorder(429, { "retry-after": "7" }, errBody(code)).transport)).catch((x) => x);
    expect(a.retryAfter).toBe(7);
    const b: any = await invoke(mk(recorder(429, {}, errBody(code)).transport)).catch((x) => x);
    expect(b.retryAfter).toBeUndefined();
  });

  it("an unparseable body on a non-503 status is a plain ErrorV1", async () => {
    for (const status of [500, 400, 404]) {
      for (const body of ["oops", "{}", "[]"]) {
        const e: any = await invoke(mk(recorder(status, {}, new TextEncoder().encode(body)).transport)).catch((x) => x);
        expect(e.constructor).toBe(ErrorV1);
        expect(e.status).toBe(status);
      }
    }
  });

  it("code is empty when the body supplies none; a supplied code is kept", async () => {
    for (const [status, Cls] of [[400, ErrorV1], [403, PermissionDenied], [503, Unavailable]] as const) {
      const e: any = await invoke(mk(recorder(status, {}, new TextEncoder().encode("oops")).transport)).catch((x) => x);
      expect(e.constructor).toBe(Cls);
      expect(e.code).toBe("");
    }
    const k: any = await invoke(mk(recorder(400, {}, errBody("ERROR_CODE_V1_INVALID_ARGUMENT")).transport)).catch((x) => x);
    expect(k.code).toBe("ERROR_CODE_V1_INVALID_ARGUMENT");
  });

  it("a supplied code still maps on an unlisted status", async () => {
    const e: any = await invoke(mk(recorder(502, {}, errBody("ERROR_CODE_V1_UNAVAILABLE")).transport)).catch((x) => x);
    expect(e).toBeInstanceOf(Unavailable);
  });

  it("prototype-key codes do not resolve to a class", async () => {
    for (const code of ["toString", "constructor", "__proto__", "hasOwnProperty"]) {
      const body = new TextEncoder().encode(`{"code":"${code}","message":"m"}`);
      const e: any = await invoke(mk(recorder(400, {}, body).transport)).catch((x) => x);
      expect(e.constructor).toBe(ErrorV1);
      expect(e.code).toBe(code);
      const f: any = await invoke(mk(recorder(403, {}, body).transport)).catch((x) => x);
      expect(f).toBeInstanceOf(PermissionDenied);
    }
  });

  it("other statuses are plain ErrorV1; an unparseable 503 is Unavailable", async () => {
    const a: any = await invoke(mk(recorder(409, {}, errBody("ERROR_CODE_V1_ALREADY_EXISTS")).transport)).catch((x) => x);
    expect(a.constructor).toBe(ErrorV1);
    const b: any = await invoke(mk(recorder(503, {}, new TextEncoder().encode("<html>")).transport)).catch((x) => x);
    expect(b).toBeInstanceOf(Unavailable);
  });
});

describe("hooks", () => {
  it("runs before, send, after in order with the call record", async () => {
    const events: string[] = [];
    const seen: ToolCall[] = [];
    const base = recorder();
    const transport: Transport = async (...a) => { events.push("send"); return base.transport(...a); };
    const c = mk(transport, {
      onBeforeTool: (call) => { events.push("before"); seen.push(call); },
      onAfterTool: (call, outcome) => { events.push("after"); expect(outcome.decision).toBe("allow"); },
    });
    await invoke(c, { actionId: "01999999-0000-7000-8000-0000000000c1", idempotencyKey: "k-1" });
    expect(events).toEqual(["before", "send", "after"]);
    expect(seen[0]).toEqual({
      capability: "dataset.read", toolVersion: 1, arguments: { a: 1 }, resource: RES, dryRun: true,
      actionId: "01999999-0000-7000-8000-0000000000c1", idempotencyKey: "k-1",
    });
    expect(Object.isFrozen(seen[0])).toBe(true);
  });

  it("a veto sends nothing and skips the after hook", async () => {
    const r = recorder();
    let after = 0;
    const c = mk(r.transport, { onBeforeTool: () => { throw new Error("vetoed"); }, onAfterTool: () => { after++; } });
    await expect(invoke(c)).rejects.toThrow("vetoed");
    expect(r.calls).toEqual([]);
    expect(after).toBe(0);
  });

  it("after gets the ErrorV1 and it is still thrown; hook exceptions are not swallowed", async () => {
    const seen: unknown[] = [];
    const c = mk(recorder(403, {}, errBody("ERROR_CODE_V1_PERMISSION_DENIED")).transport, { onAfterTool: (_c, o) => { seen.push(o); } });
    const e = await invoke(c).catch((x) => x);
    expect(e).toBeInstanceOf(PermissionDenied);
    expect(seen[0]).toBe(e);
    const boom = { onAfterTool: () => { throw new Error("hook failed"); } };
    await expect(invoke(mk(recorder().transport, boom))).rejects.toThrow("hook failed");
    await expect(invoke(mk(recorder(403, {}, errBody("ERROR_CODE_V1_PERMISSION_DENIED")).transport, boom))).rejects.toThrow("hook failed");
  });

  it("a throwing after hook keeps the original ErrorV1 as cause", async () => {
    const c = mk(recorder(403, {}, errBody("ERROR_CODE_V1_PERMISSION_DENIED")).transport, {
      onAfterTool: () => { throw new Error("hook failed"); },
    });
    const e: any = await invoke(c).catch((x) => x);
    expect(e.message).toBe("hook failed");
    expect(e.cause).toBeInstanceOf(PermissionDenied);
    const c2 = mk(recorder(403, {}, errBody("ERROR_CODE_V1_PERMISSION_DENIED")).transport, {
      onAfterTool: () => { throw "plain string"; },
    });
    const e2: any = await invoke(c2).catch((x) => x);
    expect(e2.cause).toBeInstanceOf(PermissionDenied);
  });

  it("hook rethrowing the same ErrorV1: rethrown as-is, no cause", async () => {
    const c = mk(recorder(403, {}, errBody("ERROR_CODE_V1_PERMISSION_DENIED")).transport, {
      onAfterTool: (_c, o) => { throw o; },
    });
    const e: any = await invoke(c).catch((x) => x);
    expect(e).toBeInstanceOf(PermissionDenied);
    expect(e.cause).toBeUndefined();
  });

  it("hook error with an existing cause keeps it; frozen error rethrown unchanged", async () => {
    const own = new Error("own cause");
    const withCause = new Error("hook failed", { cause: own });
    const a: any = await invoke(mk(recorder(403, {}, errBody("ERROR_CODE_V1_PERMISSION_DENIED")).transport, {
      onAfterTool: () => { throw withCause; },
    })).catch((x) => x);
    expect(a).toBe(withCause);
    expect(a.cause).toBe(own);
    const frozen = Object.freeze(new Error("frozen"));
    const b: any = await invoke(mk(recorder(403, {}, errBody("ERROR_CODE_V1_PERMISSION_DENIED")).transport, {
      onAfterTool: () => { throw frozen; },
    })).catch((x) => x);
    expect(b).toBe(frozen);
    expect(b).not.toBeInstanceOf(TypeError);
  });

  it("mutating the record does not change the request", async () => {
    const r = recorder();
    await invoke(mk(r.transport, { onBeforeTool: (call) => { (call.arguments as any).evil = 1; } }));
    expect(r.calls[0].body.arguments).toEqual({ a: 1 });
  });
});
