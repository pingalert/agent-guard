// the gateway's error body names a reason_class and a decision_id; the SDK throws a class
// per reason, exposes both fields and a fixed remediation hint, and treats a body without them (an older
// gateway) or with a value it does not know as the generic class. No network: a recording transport.
// Imported by recorded-server.test.ts so the CI command that names that file runs these.

import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import {
  AgentGuardClient, ApprovalDenied, ApprovalRequired, EnvironmentMismatch, ErrorV1, GENERIC_REMEDIATION, IdentityMismatch,
  KillEngaged, PermissionDenied, PolicyDenied, REASON_CLASSES, REMEDIATION, RateLimited, Steered, TenantSuspended,
  Unauthenticated, Unavailable, type Transport,
} from "../src/client";
import * as sdk from "../src/index";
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
const DECISION = "01999999-0000-7000-8000-0000000000f1";
const REQUEST_ID = "01999999-0000-7000-8000-0000000000e1";
const CODES: Record<number, string> = {
  401: "ERROR_CODE_V1_UNAUTHENTICATED", 403: "ERROR_CODE_V1_PERMISSION_DENIED", 412: "ERROR_CODE_V1_FAILED_PRECONDITION",
  429: "ERROR_CODE_V1_RESOURCE_EXHAUSTED", 503: "ERROR_CODE_V1_UNAVAILABLE", 400: "ERROR_CODE_V1_INVALID_ARGUMENT",
};
// The hint texts are the same in the Python SDK (sdks/python/tests/test_error_classes.py pins the same digest).
const HINTS_SHA256 = "9d1c2435cc4152e26fb148a5ea0f2ca5453783b61b21a7d112caf7aaa5af78f1";

async function raised(status: number, fields: Record<string, unknown> = {}, headers: Record<string, string> = {}): Promise<any> {
  const body = new TextEncoder().encode(JSON.stringify({ code: CODES[status], message: "refused", request_id: REQUEST_ID, details: [], ...fields }));
  const transport: Transport = async () => ({ status, headers, body });
  const client = new AgentGuardClient({ toolBaseUrl: "http://tool.invalid", modelBaseUrl: "http://model.invalid", ctx: CTX, transport });
  try {
    await client.tool.invoke("crm.export", 1, { limit: 5000 }, { resource: RES });
  } catch (error) {
    return error;
  }
  throw new Error(`status ${status} did not throw`);
}

describe("error classes", () => {
  it("a 403 is the class of its reason", async () => {
    const expected: Record<string, unknown> = {
      policy_denied: PolicyDenied, kill_engaged: KillEngaged, identity: IdentityMismatch,
      environment: EnvironmentMismatch, approval_required: ApprovalDenied, tenant_suspended: TenantSuspended,
    };
    for (const [reasonClass, cls] of Object.entries(expected)) {
      const e = await raised(403, { reason_class: reasonClass, decision_id: DECISION });
      expect(e.constructor, reasonClass).toBe(cls);
      expect(e).toBeInstanceOf(PermissionDenied);
      expect([e.status, e.reasonClass, e.decisionId, e.requestId]).toEqual([403, reasonClass, DECISION, REQUEST_ID]);
      expect(e.remediation).toBe(REMEDIATION[reasonClass as keyof typeof REMEDIATION]);
    }
    for (const reasonClass of REASON_CLASSES.filter((c) => !(c in expected))) { // quota, steered, dependency on a 403
      const e = await raised(403, { reason_class: reasonClass });
      expect(e.constructor, reasonClass).toBe(PermissionDenied);
      expect([e.reasonClass, e.decisionId]).toEqual([reasonClass, undefined]);
    }
  });

  it("other statuses keep their class and gain the fields", async () => {
    let e = await raised(401, { reason_class: "identity" });
    expect(e.constructor).toBe(Unauthenticated);
    expect([e.reasonClass, e.decisionId, e.remediation]).toEqual(["identity", undefined, REMEDIATION.identity]);
    e = await raised(412, { reason_class: "approval_required", decision_id: DECISION, details: ["reason=hitl_required", "risk_score=79"] });
    expect(e.constructor).toBe(ApprovalRequired);
    expect([e.reasonClass, e.decisionId, e.reason, e.riskScore]).toEqual(["approval_required", DECISION, "hitl_required", 79]);
    e = await raised(412, { reason_class: "identity", details: ["reason=step_up_required"] });
    expect(e.constructor).toBe(ApprovalRequired);
    expect([e.reasonClass, e.reason]).toEqual(["identity", "step_up_required"]);
    e = await raised(412, { reason_class: "steered", decision_id: DECISION, details: ["reason=steer", "tool=kb.search"] });
    expect(e.constructor).toBe(Steered);
    expect([e.reasonClass, e.decisionId, e.tool, e.remediation]).toEqual(["steered", DECISION, "kb.search", REMEDIATION.steered]);
    e = await raised(429, { reason_class: "quota", decision_id: DECISION }, { "Retry-After": "7" });
    expect(e.constructor).toBe(RateLimited);
    expect([e.reasonClass, e.decisionId, e.retryAfter]).toEqual(["quota", DECISION, 7]);
    e = await raised(503, { reason_class: "dependency", decision_id: DECISION });
    expect(e.constructor).toBe(Unavailable);
    expect([e.reasonClass, e.remediation]).toEqual(["dependency", REMEDIATION.dependency]);
  });

  it("a body without the fields is the generic class", async () => {
    const generic: [number, unknown][] = [[403, PermissionDenied], [401, Unauthenticated], [412, ApprovalRequired], [429, RateLimited],
      [503, Unavailable], [400, ErrorV1]];
    for (const [status, cls] of generic) {
      const e = await raised(status); // what a gateway older than sends
      expect(e.constructor, String(status)).toBe(cls);
      expect([e.reasonClass, e.decisionId, e.remediation]).toEqual([undefined, undefined, GENERIC_REMEDIATION]);
    }
    const old = await raised(412, { details: ["reason=steer", "tool=kb.search"] }); // an older gateway's steer
    expect(old.constructor).toBe(Steered);
    expect([old.reasonClass, old.decisionId, old.tool]).toEqual([undefined, undefined, "kb.search"]);
    const byHand = new PermissionDenied(403, CODES[403], "m"); // built by hand, as the fakes do
    expect([byHand.reasonClass, byHand.decisionId, byHand.remediation]).toEqual([undefined, undefined, GENERIC_REMEDIATION]);
  });

  it("an unknown or malformed value is ignored", async () => {
    for (const bad of ["quota ", "POLICY_DENIED", "future_class", "", 7, null, ["policy_denied"], { a: 1 }, true, "toString", "__proto__"]) {
      const e = await raised(403, { reason_class: bad });
      expect(e.constructor, JSON.stringify(bad)).toBe(PermissionDenied);
      expect([e.reasonClass, e.remediation]).toEqual([undefined, GENERIC_REMEDIATION]);
    }
    for (const bad of ["not-a-uuid", "01999999-0000-4000-8000-0000000000f1", DECISION.toUpperCase(), "", 5, null, [DECISION], { a: 1 }]) {
      const e = await raised(403, { reason_class: "policy_denied", decision_id: bad });
      expect(e.constructor, JSON.stringify(bad)).toBe(PolicyDenied);
      expect(e.decisionId).toBeUndefined();
    }
  });

  it("a hint is fixed text, never the server's", async () => {
    const leak = "LEAK-the-server-said-this";
    let e = await raised(403, { reason_class: "kill_engaged", decision_id: DECISION, message: leak, details: [leak] });
    expect(e.remediation).not.toContain(leak);
    expect(e.remediation).toBe(REMEDIATION.kill_engaged);
    e = await raised(403, { reason_class: leak });
    expect([e.reasonClass, e.remediation]).toEqual([undefined, GENERIC_REMEDIATION]);
    expect(Object.keys(REMEDIATION).sort()).toEqual([...REASON_CLASSES].sort());
    for (const reasonClass of REASON_CLASSES) expect(REMEDIATION[reasonClass].trim(), reasonClass).not.toBe("");
    const text = REASON_CLASSES.map((k) => `${k}=${REMEDIATION[k]}`).join("\n") + "\ngeneric=" + GENERIC_REMEDIATION;
    expect(createHash("sha256").update(text).digest("hex")).toBe(HINTS_SHA256);
  });

  it("the reason classes are the gateway's and every class is exported", () => {
    expect([...REASON_CLASSES]).toEqual(["policy_denied", "kill_engaged", "quota", "identity", "environment", "approval_required",
      "steered", "dependency", "tenant_suspended"]);
    for (const name of ["PolicyDenied", "KillEngaged", "IdentityMismatch", "EnvironmentMismatch", "ApprovalDenied", "TenantSuspended"]) {
      const cls = (sdk as any)[name];
      expect(cls, name).toBeDefined();
      expect(cls.prototype).toBeInstanceOf(PermissionDenied);
    }
    expect(sdk.REMEDIATION).toBe(REMEDIATION);
    expect(sdk.GENERIC_REMEDIATION).toBe(GENERIC_REMEDIATION);
  });

  it("the message is unchanged", async () => {
    const e = await raised(403, { reason_class: "policy_denied", decision_id: DECISION });
    expect(e.message).toBe(`${CODES[403]}: refused (status=403, request_id=${REQUEST_ID})`);
  });
});
