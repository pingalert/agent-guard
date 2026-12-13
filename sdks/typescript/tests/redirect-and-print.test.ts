// No transport follows a redirect, and no printable form of a
// client shows a token or a model header. Real loopback listeners; made-up secrets. Imported by
// recorded-server.test.ts so the CI command that names that file runs these.

import { describe, it, expect, afterEach, vi } from "vitest";
import * as http from "node:http";
import * as util from "node:util";
import { AgentGuardClient, ErrorV1, fetchTransport } from "../src/client";
import type { AttachContext } from "../src/envelope";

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
const TOOL_TOKEN = "tool-secret-aaa111", CONTROL_TOKEN = "control-secret-bbb222", MODEL_HEADER = "model-header-secret-ccc333";

type Seen = { headers: http.IncomingHttpHeaders; url: string };
const servers: http.Server[] = [];

async function listen(redirectTo?: string): Promise<{ url: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = http.createServer((req, res) => {
    req.resume();
    seen.push({ headers: req.headers, url: req.url ?? "" });
    if (redirectTo) {
      res.writeHead(302, { Location: redirectTo + (req.url ?? ""), "Content-Length": "0" });
      res.end();
    } else {
      const body = '{"decision":"allow","output":{}}';
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) });
      res.end(body);
    }
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { url: `http://127.0.0.1:${(server.address() as { port: number }).port}`, seen };
}

afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((resolve) => { s.closeAllConnections(); s.close(() => resolve()); })));
});

function clientFor(url: string) {
  return new AgentGuardClient({
    toolBaseUrl: url, modelBaseUrl: url, ctx: CTX, token: TOOL_TOKEN, modelHeaders: { "X-Model-Key": MODEL_HEADER },
    controlBaseUrl: url, controlToken: CONTROL_TOKEN,
  });
}

describe("no redirect is followed (F1)", () => {
  for (const [name, call] of [
    ["tool", (c: AgentGuardClient) => c.tool.invoke("dataset.read", 1, { a: 1 }, { resource: RES, dryRun: true })],
    ["approvals", (c: AgentGuardClient) => c.approvals.get("01999999-0000-7000-8000-0000000000e1")],
    ["model", (c: AgentGuardClient) => c.model.complete("m", "prompts/p.txt")],
  ] as const) {
    it(`the ${name} client gets the 302 as its error and nothing reaches the target`, async () => {
      const target = await listen();
      const redirector = await listen(target.url);
      const err = await call(clientFor(redirector.url)).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ErrorV1);
      expect((err as ErrorV1).status).toBe(302);
      expect(redirector.seen).toHaveLength(1);
      expect(target.seen).toEqual([]);
    });
  }
});

describe("no printable form shows a token or a header (F2)", () => {
  it("console.log, util.inspect, JSON.stringify, String and Object.keys", () => {
    const c = new AgentGuardClient({
      toolBaseUrl: "http://t", modelBaseUrl: "http://m", ctx: CTX, token: TOOL_TOKEN, modelHeaders: { "X-Model-Key": MODEL_HEADER },
      controlBaseUrl: "http://c", controlToken: CONTROL_TOKEN,
    });
    for (const obj of [c, c.tool, c.model, c.approvals]) {
      const forms = [
        util.inspect(obj, { depth: 10, showHidden: true }), JSON.stringify(obj), String(obj), Object.keys(obj).join(","),
        util.format("%o", obj), util.format("%j", obj),
      ];
      for (const form of forms) for (const secret of [TOOL_TOKEN, CONTROL_TOKEN, MODEL_HEADER]) expect(form).not.toContain(secret);
    }
  });

  it("the secrets are still sent", async () => {
    const target = await listen();
    await clientFor(target.url).tool.invoke("dataset.read", 1, { a: 1 }, { resource: RES, dryRun: true });
    expect(target.seen[0].headers.authorization).toBe(`Bearer ${TOOL_TOKEN}`);
    await clientFor(target.url).model.complete("m", "p");
    expect(target.seen[1].headers["x-model-key"]).toBe(MODEL_HEADER);
  });
});

describe("fetchTransport body", () => {
  afterEach(() => { vi.unstubAllGlobals(); });
  it("hands fetch an own copy of the bytes, and no body for an empty one", async () => {
    const calls: { body: unknown }[] = [];
    vi.stubGlobal("fetch", async (_url: string, init: { body?: unknown }) => { calls.push({ body: init.body }); return new Response("{}", { status: 200 }); });
    const payload = new Uint8Array([1, 2, 3]);
    await fetchTransport("POST", "http://127.0.0.1:1/x", {}, payload);
    await fetchTransport("GET", "http://127.0.0.1:1/x", {}, new Uint8Array());
    expect(calls[0].body).toBeInstanceOf(Uint8Array);
    expect(calls[0].body).not.toBe(payload);
    expect(Array.from(calls[0].body as Uint8Array)).toEqual([1, 2, 3]);
    expect(calls[1].body).toBeUndefined();
  });
});
