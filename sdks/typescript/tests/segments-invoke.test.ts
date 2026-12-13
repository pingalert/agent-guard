// ToolGatewayClient.invoke posts declared segments and intent, and refuses bad ones before any I/O.

import { describe, it, expect } from "vitest";
import { AgentGuardClient, ApprovalRequired, ErrorV1, type Transport } from "../src/client";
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
const FP = "ERROR_CODE_V1_FAILED_PRECONDITION";

function make(reply: { status: number; json: unknown } = { status: 200, json: { output: "ok" } }) {
  const sent: any[] = [];
  const transport: Transport = async (_method, _url, _headers, body) => {
    sent.push(JSON.parse(new TextDecoder().decode(body)));
    return { status: reply.status, headers: {}, body: new TextEncoder().encode(JSON.stringify(reply.json)) };
  };
  const client = new AgentGuardClient({ toolBaseUrl: "http://tool.invalid", modelBaseUrl: "http://model.invalid", ctx: CTX, transport });
  return { client, sent };
}
const seg = (text = "t", origin = "tool_output") => ({ origin, text });
const BASE = ["envelope", "tool_version", "arguments", "dry_run"];

describe("invoke segments", () => {
  it("invoke posts segments and intent after dry_run, and no extra key without segments", async () => {
    const { client, sent } = make();
    const segments = [seg("a", "user"), seg("b")];
    const intent = { tool: "kb.search", arguments: { q: "x" } };
    await client.tool.invoke("kb.search", 1, { q: "x" }, { resource: RES, segments, intent });
    expect(Object.keys(sent[0])).toEqual([...BASE, "segments", "intent"]);
    expect(sent[0].segments).toEqual(segments);
    expect(sent[0].intent).toEqual(intent);
    await client.tool.invoke("kb.search", 1, { q: "x" }, { resource: RES });
    await client.tool.invoke("kb.search", 1, { q: "x" }, { resource: RES, segments: [] });
    await client.tool.invoke("kb.search", 1, { q: "x" }, { resource: RES, segments: [], intent });
    await client.tool.invoke("kb.search", 1, { q: "x" }, { resource: RES, intent });
    for (const body of sent.slice(1)) expect(Object.keys(body)).toEqual(BASE);
    await client.tool.invoke("kb.search", 1, { q: "x" }, { resource: RES, segments: [seg()] });
    expect(Object.keys(sent[5])).toEqual([...BASE, "segments"]);
  });

  it("invoke refuses bad segments before any network call", async () => {
    const { client, sent } = make();
    let hooked = 0;
    client.tool.onBeforeTool = () => { hooked++; };
    const marker = "LEAK-MARKER-9";
    const cases: any[] = [
      { segments: Array.from({ length: 17 }, () => seg()) },
      { segments: [seg(marker, "admin")] },
      { segments: [{ origin: "user", text: 42 as any }] },
      { segments: [seg(marker)], intent: { tool: "search", arguments: {} } },
    ];
    for (const extra of cases) {
      const err: any = await client.tool.invoke("kb.search", 1, {}, { resource: RES, ...extra }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(Error);
      expect(err).not.toBeInstanceOf(ErrorV1);
      expect(String(err.message)).not.toContain(marker);
    }
    expect(sent).toHaveLength(0);
    expect(hooked).toBe(0);
    await client.tool.invoke("kb.search", 1, {}, { resource: RES, segments: Array.from({ length: 16 }, () => seg()) });
    expect(sent[0].segments).toHaveLength(16);
  });

  it("a held call's invocation carries no segments", async () => {
    const { client } = make({ status: 412, json: { code: FP, message: "held", request_id: "r", details: ["reason=hitl_required"] } });
    const err: any = await client.tool.invoke("kb.search", 1, { q: "x" }, {
      resource: RES, segments: [seg("a", "user")], intent: { tool: "kb.search", arguments: { q: "x" } },
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApprovalRequired);
    expect(Object.keys(err.invocation).sort()).toEqual(["arguments", "envelope", "tool_version"]);
  });
});
