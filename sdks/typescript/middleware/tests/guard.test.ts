import { describe, it, expect } from "vitest";
import { ApprovalRequired, PermissionDenied, Steered, ErrorV1 } from "@pingalert/agent-guard-attach";
import { readFileSync } from "node:fs";
import { Guard, agentGuardMiddleware, verdictText } from "../src";

const FP = "ERROR_CODE_V1_FAILED_PRECONDITION";
const steer = (tool: string | null = "crm.export_summary", args: string | null = '{"limit":100}') =>
  new Steered(412, FP, "steered", "r1", ["reason=steer", ...(tool ? [`tool=${tool}`] : []), "steer_reason=Export the summary.", ...(args ? [`args_json=${args}`] : [])]);
const hold = () => new ApprovalRequired(412, FP, "held", "r2", ["reason=hitl_required", "risk_score=79"]);
const denied = (m = "risk_high") => new PermissionDenied(403, "ERROR_CODE_V1_PERMISSION_DENIED", m, "r3");
const APPROVAL = "01999999-0000-7000-8000-0000000000a1";

function fake(script: Record<string, unknown[]>, outcome?: any) {
  const calls: any[] = [], filed: unknown[] = [], waited: any[] = [];
  const queues = Object.fromEntries(Object.entries(script).map(([k, v]) => [k, [...v]]));
  const client: any = {
    tool: { async invoke(capability: string, version: number, args: unknown, opts: any) {
      calls.push({ capability, version, args, opts });
      const answer = queues[capability].shift();
      if (answer instanceof Error) throw answer;
      return answer;
    } },
    approvals: {
      async request(e: unknown) { filed.push(e); return { id: APPROVAL, state: "pending" }; },
      async wait(id: string, o: unknown) { waited.push([id, o]); return outcome ?? { state: "timed_out" }; },
    },
  };
  return { client, calls, filed, waited };
}

describe("Guard", () => {
  it("allow returns the output and sends envelope inputs", async () => {
    const f = fake({ "kb.search": [{ output: { hits: 2 } }] });
    const v = await new Guard(f.client).call("kb.search", { q: "x" });
    expect([v.kind, v.output, v.capability]).toEqual(["allow", { hits: 2 }, "kb.search"]);
    expect(f.calls[0].version).toBe(1);
    expect(f.calls[0].opts.resource.type).toBe("tool");
    expect(f.calls[0].opts.trace.traceId).toHaveLength(32);
    expect(f.calls[0].opts.trace.spanId).toHaveLength(16);
  });

  it("deny", async () => {
    const v = await new Guard(fake({ a: [denied()] }).client).call("a", {});
    expect(v.kind).toBe("deny");
    expect(verdictText(v)).toContain("risk_high");
  });

  it("steer is returned when not followed", async () => {
    const f = fake({ a: [steer()] });
    const v = await new Guard(f.client).call("a", {});
    expect([v.kind, v.tool, v.args, v.reason]).toEqual(["steer", "crm.export_summary", { limit: 100 }, "Export the summary."]);
    expect(f.calls).toHaveLength(1);
  });

  it("followSteer calls the alternative with its arguments, once", async () => {
    const f = fake({ a: [steer()], "crm.export_summary": [{ output: "ok" }] });
    const v = await new Guard(f.client, { followSteer: true }).call("a", { limit: 5000 });
    expect([v.kind, v.output, v.capability, v.steeredFrom]).toEqual(["allow", "ok", "crm.export_summary", "a"]);
    expect(f.calls[1].args).toEqual({ limit: 100 });
    const g = fake({ a: [steer("b")], b: [steer("c")] });
    const w = await new Guard(g.client, { followSteer: true }).call("a", {});
    expect([w.kind, w.tool, w.steeredFrom, g.calls.length]).toEqual(["steer", "c", "a", 2]);
  });

  it("followSteer keeps the original arguments when the policy named none, and ignores a steer without a tool", async () => {
    const f = fake({ a: [steer("b", null)], b: [{ output: 1 }] });
    await new Guard(f.client, { followSteer: true }).call("a", { x: 1 });
    expect(f.calls[1].args).toEqual({ x: 1 });
    const g = fake({ a: [steer(null)] });
    expect((await new Guard(g.client, { followSteer: true }).call("a", {})).kind).toBe("steer");
  });

  it("approval is filed by default, not when undefined, and waited on when asked", async () => {
    const f = fake({ a: [hold()] });
    const v = await new Guard(f.client).call("a", {});
    expect([v.kind, v.approvalId, f.filed.length, f.waited.length]).toEqual(["approval", APPROVAL, 1, 0]);
    const g = fake({ a: [hold()] });
    const n = await new Guard(g.client, { approvalTimeoutMs: undefined }).call("a", {});
    expect([n.kind, n.approvalId, g.filed.length, n.error instanceof ApprovalRequired]).toEqual(["approval", undefined, 0, true]);
    const h = fake({ a: [hold()] }, { state: "approved", output: { balance: 3 } });
    const w = await new Guard(h.client, { approvalTimeoutMs: 30000 }).call("a", {});
    expect([w.kind, w.output, w.approvalState, h.waited[0][1]]).toEqual(["allow", { balance: 3 }, "approved", { timeoutMs: 30000 }]);
    const d = fake({ a: [hold()] }, { state: "denied" });
    const x = await new Guard(d.client, { approvalTimeoutMs: 1 }).call("a", {});
    expect([x.kind, x.approvalState, verdictText(x)]).toEqual(["approval", "denied", `a was denied (approval ${APPROVAL}); it did not run.`]);
  });

  it("other refusals propagate", async () => {
    const f = fake({ a: [new ErrorV1(503, "ERROR_CODE_V1_UNAVAILABLE", "down")] });
    await expect(new Guard(f.client).call("a", {})).rejects.toBeInstanceOf(ErrorV1);
  });
});

describe("LangGraph middleware", () => {
  const message = (f: any) => f;
  const request = { toolCall: { name: "kb.search", args: { q: "x" }, id: "call_1" } };
  const mw = (script: Record<string, unknown[]>, o = {}) => agentGuardMiddleware(new Guard(fake(script).client, o), { toolMessage: message });

  it("package.json names @pingalert/agent-guard and depends on the renamed client", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    expect([pkg.name, Object.keys(pkg.dependencies)]).toEqual(["@pingalert/agent-guard", ["@pingalert/agent-guard-attach"]]);
  });

  it("the middleware is named AgentGuardMiddleware", () => {
    expect((agentGuardMiddleware(new Guard(fake({}).client)) as any).name).toBe("AgentGuardMiddleware");
  });

  it("allow is a success message and the handler is not called", async () => {
    const out: any = await mw({ "kb.search": [{ output: { hits: 1 } }] }).wrapToolCall(request, () => { throw new Error("the framework ran the tool"); });
    expect(out).toEqual({ content: '{"hits":1}', tool_call_id: "call_1", name: "kb.search", status: "success" });
  });

  it("deny, steer and approval are error messages with the reason", async () => {
    const d: any = await mw({ "kb.search": [denied()] }).wrapToolCall(request);
    expect([d.status, d.content]).toEqual(["error", expect.stringContaining("risk_high")]);
    const s: any = await mw({ "kb.search": [steer()] }).wrapToolCall(request);
    expect([s.status, s.content]).toEqual(["error", expect.stringContaining("crm.export_summary")]);
    const a: any = await mw({ "kb.search": [hold()] }).wrapToolCall(request);
    expect([a.status, a.content]).toEqual(["error", expect.stringContaining(APPROVAL)]);
  });

  it("followSteer answers with the alternative's output", async () => {
    const out: any = await mw({ "kb.search": [steer()], "crm.export_summary": [{ output: "done" }] }, { followSteer: true }).wrapToolCall(request);
    expect([out.status, out.name, out.content]).toEqual(["success", "crm.export_summary", "done"]);
  });
});
