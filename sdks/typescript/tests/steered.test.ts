// steer verdict: the gateway's 412 FAILED_PRECONDITION whose details carry
// reason=steer, tool=, steer_reason= and args_json= is thrown as a typed Steered
// error carrying the alternative, before the 412 -> ApprovalRequired mapping. No network: a
// recording transport. Imported by recorded-server.test.ts so the CI command
// that names that file runs these.

import { describe, it, expect } from "vitest";
import { AgentGuardClient, ApprovalRequired, ErrorV1, PermissionDenied, Steered, type Transport } from "../src/client";
import { type AttachContext } from "../src/envelope";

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
const RES = { type: "dataset", id: "01999999-0000-7000-8000-0000000000d1" };
const REQUEST_ID = "01999999-0000-7000-8000-0000000000e1";

const FP = "ERROR_CODE_V1_FAILED_PRECONDITION";

function client(status: number, details: unknown, code = FP) {
  const body = new TextEncoder().encode(JSON.stringify({ code, message: "steered", request_id: REQUEST_ID, details }));
  const transport: Transport = async () => ({ status, headers: {}, body });
  return new AgentGuardClient({ toolBaseUrl: "http://tool.invalid", modelBaseUrl: "http://model.invalid", ctx: CTX, transport });
}

const invoke = (c: AgentGuardClient) => c.tool.invoke("crm.export", 1, { limit: 5000 }, { resource: RES }).catch((x: unknown) => x);

describe("steered", () => {
  it("carries the alternative", async () => {
    const details = ["reason=steer", "tool=crm.export_summary", "steer_reason=Export the summary, not the raw records.", 'args_json={"limit":100}'];
    const e: any = await invoke(client(412, details));
    expect(e).toBeInstanceOf(Steered);
    expect(e).toBeInstanceOf(ErrorV1);
    expect(e).not.toBeInstanceOf(PermissionDenied);
    expect(e).not.toBeInstanceOf(ApprovalRequired);
    expect([e.status, e.code, e.requestId]).toEqual([412, FP, REQUEST_ID]);
    expect([e.tool, e.reason, e.arguments]).toEqual(["crm.export_summary", "Export the summary, not the raw records.", { limit: 100 }]);
    expect(e.details).toEqual(details);
  });

  it("splits each detail on the first =", async () => {
    const e: any = await invoke(client(412, ["reason=steer", "tool=kb.search", "steer_reason=a=b means c", 'args_json={"q":"x=y"}']));
    expect([e.reason, e.arguments]).toEqual(["a=b means c", { q: "x=y" }]);
  });

  it("decodes the hex-encoded tool and arguments", async () => {
    const hex = (text: string) => Array.from(new TextEncoder().encode(text), (b) => b.toString(16).padStart(2, "0")).join("");
    const tool = "auth.token_refresh";
    let e: any = await invoke(client(412, ["reason=steer", "tool_hex=" + hex(tool), "args_json_hex=" + hex('{"max_tokens":100}')]));
    expect(e).toBeInstanceOf(Steered);
    expect([e.tool, e.arguments]).toEqual([tool, { max_tokens: 100 }]);
    e = await invoke(client(412, ["reason=steer", "tool=kb.search", "tool_hex=" + hex(tool)]));
    expect(e.tool).toEqual("kb.search");
    for (const bad of ["zz", "abc", "ABCD", "ff", ""]) {
      e = await invoke(client(412, ["reason=steer", "tool_hex=" + bad, "args_json_hex=" + bad]));
      expect([e.tool, e.arguments]).toEqual([undefined, undefined]);
    }
  });

  it("has no arguments or reason when the policy named none", async () => {
    const e: any = await invoke(client(412, ["reason=steer", "tool=crm.export_summary"]));
    expect([e.tool, e.reason, e.arguments]).toEqual(["crm.export_summary", "", undefined]);
  });

  it("never throws while parsing malformed details", async () => {
    for (const details of [["reason=steer"], ["reason=steer", "tool=", "args_json=[1]"], ["reason=steer", "args_json=not json"],
      ["reason=steer", 'args_json="x"', 7, null, "noequals"]]) {
      const e: any = await invoke(client(412, details));
      expect(e).toBeInstanceOf(Steered);
      expect([e.tool, e.reason, e.arguments]).toEqual([undefined, "", undefined]);
    }
  });

  it("is only a 412 FAILED_PRECONDITION with reason=steer", async () => {
    const steer = ["reason=steer", "tool=crm.export_summary"];
    for (const [status, code, details] of [
      [412, FP, ["reason=hitl_required", "risk_score=80"]], [412, FP, []], [412, FP, ["tool=crm.export_summary", "steer_reason=reason=steer"]],
      [412, "ERROR_CODE_V1_PERMISSION_DENIED", steer], [403, FP, steer], [422, FP, steer], [422, "steer", { tool: "crm.export_summary" }],
    ] as const) {
      const e: any = await invoke(client(status, details, code));
      expect(e).toBeInstanceOf(ErrorV1);
      expect(e).not.toBeInstanceOf(Steered);
    }
    const hold: any = await invoke(client(412, ["reason=hitl_required"]));
    expect(hold).toBeInstanceOf(ApprovalRequired);
    expect(hold.reason).toBe("hitl_required");
  });
});
