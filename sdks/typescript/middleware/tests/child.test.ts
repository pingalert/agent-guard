// the Guard opens a child run and answers the model in fixed text: ids the SDK validated, or the text of
// the refused status, never a word the platform wrote. No network: a recording transport.
import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { AgentGuardClient, BAD_RUN_ANSWER, ChildRun, ErrorV1, type AttachContext, type Transport } from "@pingalert/agent-guard-attach";
import { CHILD_REFUSALS, Guard, childVerdictText, type ChildVerdict } from "../src";

const AGENT = "01999999-0000-7000-8000-0000000000b1";
const VERSION = "01999999-0000-7000-8000-0000000000b2";
const PARENT = "01999999-0000-7000-8000-0000000000c1";
const CHILD = "01999999-0000-7000-8000-0000000000c3";
const ROOT = "01999999-0000-7000-8000-0000000000c4";
const DECISION = "01999999-0000-7000-8000-0000000000f1";
const REQUEST_ID = "01999999-0000-7000-8000-0000000000e1";
const KEY = "child-run.test-1";
const LEAK = "LEAK-the-server-said-this";
const CODES: Record<number, string> = {
  400: "ERROR_CODE_V1_INVALID_ARGUMENT", 401: "ERROR_CODE_V1_UNAUTHENTICATED", 403: "ERROR_CODE_V1_PERMISSION_DENIED",
  404: "ERROR_CODE_V1_NOT_FOUND", 409: "ERROR_CODE_V1_ALREADY_EXISTS", 412: "ERROR_CODE_V1_FAILED_PRECONDITION",
  429: "ERROR_CODE_V1_RESOURCE_EXHAUSTED", 500: "ERROR_CODE_V1_INTERNAL", 503: "ERROR_CODE_V1_UNAVAILABLE",
};
// The refusal texts are the same in the Python SDK (sdks/python/tests/test_child_runs.py pins the same digest).
const REFUSALS_SHA256 = "73e2e5f2c0831aee9155e03e6e3e7c1aa551ec70fd9bf849caf6a6801e5f6142";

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

const created = { id: CHILD, tenant_id: CTX.tenantId, agent_version_id: VERSION, purpose: "support.triage", environment: "local",
  state: "running", started_at: "2026-11-29T00:00:03Z", ended_at: null, attached: true, parent_run_id: PARENT, root_run_id: ROOT };

function guard(status: number, body: unknown) {
  const calls: unknown[] = [];
  const raw = new TextEncoder().encode(JSON.stringify(body));
  const transport: Transport = async (method, url, headers, sent) => {
    calls.push([method, url, headers, sent]);
    return { status, headers: {}, body: raw };
  };
  const client = new AgentGuardClient({ toolBaseUrl: "http://tool.invalid", modelBaseUrl: "http://model.invalid", ctx: CTX, transport,
    token: "tool-gw-bearer-value", controlBaseUrl: "http://control.invalid", controlToken: "control-api-bearer-value" });
  return { guard: new Guard(client), calls };
}

const refusal = (status: number, fields: Record<string, unknown> = {}) =>
  guard(status, { code: CODES[status], message: LEAK, request_id: REQUEST_ID, details: [LEAK], ...fields });

describe("guard child runs", () => {
  it("an opened child reads back with ids only", async () => {
    const verdict = await guard(201, created).guard.startChild(PARENT, { idempotencyKey: KEY });
    expect([verdict.kind, verdict.opened, verdict.status, verdict.error]).toEqual(["opened", true, 0, undefined]);
    expect(verdict.run).toEqual(new ChildRun(CHILD, PARENT, ROOT, undefined, VERSION, "support.triage", "local"));
    expect(childVerdictText(verdict)).toBe(`Child run ${CHILD} opened under run ${PARENT}.`);
  });

  it("a refusal reads back as fixed text, never the server's", async () => {
    for (const status of [400, 403, 404, 409, 412]) {
      const verdict = await refusal(status, { reason_class: "policy_denied", decision_id: DECISION }).guard.startChild(PARENT);
      expect([verdict.kind, verdict.opened, verdict.status, verdict.run], String(status)).toEqual(["refused", false, status, undefined]);
      expect(verdict.error?.status).toBe(status);
      expect(childVerdictText(verdict)).toBe(CHILD_REFUSALS.get(status));
      for (const serverText of [LEAK, DECISION, REQUEST_ID]) expect(childVerdictText(verdict)).not.toContain(serverText);
    }
  });

  it("other refusals propagate", async () => {
    for (const status of [401, 429, 500, 503]) {
      const e: any = await refusal(status).guard.startChild(PARENT).then(() => undefined, (error) => error);
      expect(e, String(status)).toBeInstanceOf(ErrorV1);
      expect(e.status).toBe(status);
    }
    const bad: any = await guard(201, {}).guard.startChild(PARENT).then(() => undefined, (error) => error); // a bad answer is not an answer about the child
    expect(bad.message).toBe(`: ${BAD_RUN_ANSWER} (status=201, request_id=)`);
    const rec = guard(201, created);
    const invalid: any = await rec.guard.startChild("not-a-uuid").then(() => undefined, (error) => error); // a bad argument is the caller's, and nothing is sent
    expect(invalid).toBeInstanceOf(Error);
    expect(invalid).not.toBeInstanceOf(ErrorV1);
    expect(rec.calls).toEqual([]);
  });

  it("the refusal texts are pinned", () => {
    expect([...CHILD_REFUSALS.keys()].sort((a, b) => a - b)).toEqual([400, 403, 404, 409, 412]);
    for (const [status, text] of CHILD_REFUSALS) expect(text.startsWith("The child run was not opened: "), String(status)).toBe(true);
    const text = [...CHILD_REFUSALS.keys()].sort((a, b) => a - b).map((s) => `${s}=${CHILD_REFUSALS.get(s)}`).join("\n");
    expect(createHash("sha256").update(text).digest("hex")).toBe(REFUSALS_SHA256);
    const none: ChildVerdict = { kind: "refused", opened: false, status: 500 };
    expect(childVerdictText(none)).toBe(""); // no text for a status that is not an answer
    expect(childVerdictText({ kind: "refused", opened: false, status: 404 })).toBe(CHILD_REFUSALS.get(404));
  });
});
