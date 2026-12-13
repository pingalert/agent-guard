// Unit tests for the @pingalert/agent-guard-attach SDK against a recorded local stub server.
//
// Fixture format: this repo's httprr v1 convention, first established by
// internal/modules/dataeval/graders/llmjudge/httptest_integration_test.go
// (header line "httprr trace v1\n", then per-exchange "<reqlen> <resplen>\n"
// followed by the raw request bytes then the raw response bytes). Requests
// are serialized canonically with a fixed Host header and WITHOUT
// credentials, so the fixture never carries a secret.
//
// Set AGP_ATTACH_RECORD=1 to re-record sdks/typescript/tests/testdata/recorded-gw.httprr
// from a real local http stub over a real loopback socket, driven by the
// SDK's own production (fetch) transport. Default CI never sets this: it
// replays the fixture and never dials the network -- an unexpected request
// (one that does not match the next recorded exchange) fails instead of
// reaching out.

import { describe, it, expect } from "vitest";
import * as fs from "node:fs";
import * as path from "node:path";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import {
  AgentGuardClient,
  ErrorV1,
  ReplayMismatchError,
  fetchTransport,
  type Transport,
} from "../src/client";
import { type AttachContext } from "../src/envelope";
import { REQUIRED_ATTRIBUTES, MissingAttributesError, buildAttributes } from "../src/otel";
// attach-fix tests ride along so the CI command naming this file runs them.
import "./attach-fixes.test";
// approvals tests ride along for the same reason.
import "./approvals.test";
// steer tests ride along for the same reason.
import "./steered.test";
import "./redirect-and-print.test";
// d error classes and hints ride along for the same reason.
import "./error-classes.test";
// d child runs ride along for the same reason.
import "./child-runs.test";

const TESTS_DIR = __dirname;
const FIXTURE_PATH = path.join(TESTS_DIR, "testdata", "recorded-gw.httprr");
const HTTPRR_HEADER = "httprr trace v1\n";
const RECORDED_HOST = "gw.recorded.invalid";
const OBSERVE_GATE_SRC = path.join(
  TESTS_DIR, "..", "..", "..", "internal", "exec", "toolgw", "observe", "coverage.go"
);

// --- httprr v1 canonical serialization (test-only) --------------------------

function serializeRequest(method: string, url: string, headers: Record<string, string>, body: Buffer): Buffer {
  const u = new URL(url);
  let requestUri = u.pathname || "/";
  if (u.search) requestUri += u.search;
  const lines = [`${method} ${requestUri} HTTP/1.1`, `Host: ${RECORDED_HOST}`];
  for (const h of ["Accept", "Content-Type"]) {
    lines.push(`${h}: ${headers[h] ?? ""}`);
  }
  lines.push(`Content-Length: ${body.length}`);
  const head = Buffer.from(lines.join("\n") + "\n\n", "utf-8");
  return Buffer.concat([head, body]);
}

function serializeResponse(status: number, reason: string, headers: Record<string, string>, body: Buffer): Buffer {
  const lines = [`HTTP/1.1 ${String(status).padStart(3, "0")} ${reason}`];
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = v;
  for (const h of ["Cache-Control", "Content-Type"]) {
    const v = lower[h.toLowerCase()];
    if (v) lines.push(`${h}: ${v}`);
  }
  lines.push(`Content-Length: ${body.length}`);
  const head = Buffer.from(lines.join("\n") + "\n\n", "utf-8");
  return Buffer.concat([head, body]);
}

function parseResponseBytes(raw: Buffer): { status: number; headers: Record<string, string>; body: Buffer } {
  const sep = raw.indexOf("\n\n");
  const head = raw.subarray(0, sep).toString("utf-8");
  const body = raw.subarray(sep + 2);
  const lines = head.split("\n");
  const status = parseInt(lines[0].split(" ")[1], 10);
  const headers: Record<string, string> = {};
  for (const line of lines.slice(1)) {
    const idx = line.indexOf(":");
    if (idx >= 0) headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return { status, headers, body };
}

type Exchange = { req: Buffer; resp: Buffer };

function encodeTrace(exchanges: Exchange[]): Buffer {
  const parts: Buffer[] = [Buffer.from(HTTPRR_HEADER, "utf-8")];
  for (const { req, resp } of exchanges) {
    parts.push(Buffer.from(`${req.length} ${resp.length}\n`, "utf-8"));
    parts.push(req);
    parts.push(resp);
  }
  return Buffer.concat(parts);
}

function decodeTrace(data: Buffer): Exchange[] {
  const header = Buffer.from(HTTPRR_HEADER, "utf-8");
  if (!data.subarray(0, header.length).equals(header)) {
    throw new Error("httprr: bad header");
  }
  let rest = data.subarray(header.length);
  const xs: Exchange[] = [];
  while (rest.length > 0) {
    const nl = rest.indexOf(0x0a);
    const [n1, n2] = rest.subarray(0, nl).toString("ascii").split(" ").map(Number);
    rest = rest.subarray(nl + 1);
    const req = rest.subarray(0, n1);
    const resp = rest.subarray(n1, n1 + n2);
    xs.push({ req, resp });
    rest = rest.subarray(n1 + n2);
  }
  if (xs.length === 0) throw new Error("httprr: empty trace");
  return xs;
}

function replayTransport(exchanges: Exchange[]): Transport & { nextIndex: () => number } {
  let next = 0;
  const t: Transport = async (method, url, headers, body) => {
    const reqBytes = serializeRequest(method, url, headers, Buffer.from(body));
    if (next >= exchanges.length || !exchanges[next].req.equals(reqBytes)) {
      throw new ReplayMismatchError("httprr replay: unexpected request");
    }
    const { resp } = exchanges[next];
    next += 1;
    const parsed = parseResponseBytes(resp);
    return { status: parsed.status, headers: parsed.headers, body: parsed.body };
  };
  (t as any).nextIndex = () => next;
  return t as Transport & { nextIndex: () => number };
}

function recordingTransport(base: Transport): { transport: Transport; exchanges: Exchange[] } {
  const exchanges: Exchange[] = [];
  const reasons: Record<number, string> = { 200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found" };
  const transport: Transport = async (method, url, headers, body) => {
    const reqBytes = serializeRequest(method, url, headers, Buffer.from(body));
    const res = await base(method, url, headers, body);
    const respBytes = serializeResponse(res.status, reasons[res.status] ?? "Error", res.headers, Buffer.from(res.body));
    exchanges.push({ req: reqBytes, resp: respBytes });
    return res;
  };
  return { transport, exchanges };
}

// --- local stub gateway (real Node http server over a real loopback socket) -

async function withStub<T>(fn: (baseUrl: string) => Promise<T>): Promise<T> {
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks);
      const parsed = raw.length ? JSON.parse(raw.toString("utf-8")) : {};
      const write = (status: number, payload: unknown) => {
        const body = Buffer.from(JSON.stringify(payload), "utf-8");
        res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", "Content-Length": String(body.length) });
        res.end(body);
      };
      if (req.url === "/v1/tool-gateway/invoke") {
        const env = parsed.envelope ?? {};
        if (env.capability === "denied.capability") {
          write(403, { code: "ERROR_CODE_V1_PERMISSION_DENIED", message: "denied", request_id: env.action_id ?? "" });
          return;
        }
        write(200, {
          request_id: env.action_id ?? "",
          action_id: env.action_id ?? "",
          capability: env.capability,
          tool_version: parsed.tool_version,
          dry_run: Boolean(parsed.dry_run),
          decision: "allow",
          output: { echo: parsed.arguments },
          redactions: [],
        });
        return;
      }
      if (req.url === "/api/v1/model-gateway/completions") {
        write(200, {
          model: parsed.model,
          output: '{"score":95}',
          usage: { input_tokens: 10, output_tokens: 3 },
          cost_micros: 130,
          idempotency_key: parsed.idempotency_key,
        });
        return;
      }
      write(404, { code: "ERROR_CODE_V1_NOT_FOUND", message: "not found", request_id: "" });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  try {
    return await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

// --- fixed, deterministic context/ids so record and replay byte-match ------

function fixedCtx(): AttachContext {
  return {
    tenantId: "01999999-0000-7000-8000-000000000001",
    principal: { id: "01999999-0000-7000-8000-0000000000aa", type: "PRINCIPAL_TYPE_V1_AGENT" },
    agentId: "01999999-0000-7000-8000-0000000000b1",
    agentVersionId: "01999999-0000-7000-8000-0000000000b2",
    agentRunId: "01999999-0000-7000-8000-0000000000b3",
    packId: "agp-tools",
    purpose: "support.triage",
    environment: "staging",
    policy: { bundleId: "platform-authz", version: "platform-authz-v1", digest: "sha256:b4a16e58aee20a151ff0978bde07b7404d77eaaa7cc8637ebc0ae188b73639c6" },
    classification: [],
    labels: {},
  };
}

const FIXED_ACTION_ID = "01999999-0000-7000-8000-0000000000c1";
const FIXED_RESOURCE_ID = "01999999-0000-7000-8000-0000000000d1";
const FIXED_TRACE = { traceId: "0123456789abcdef0123456789abcdef", spanId: "0123456789abcdef" };
const FIXED_OCCURRED_AT = "2026-09-29T12:00:00Z";

async function runScenario(client: AgentGuardClient) {
  const results: unknown[] = [];
  results.push(await client.tool.invoke("dataset.read", 1, { dataset: "support-tickets", limit: 3 }, {
    resource: { type: "dataset", id: FIXED_RESOURCE_ID }, dryRun: true, actionId: FIXED_ACTION_ID,
    idempotencyKey: "attach-sdk-test-1", occurredAt: FIXED_OCCURRED_AT, trace: FIXED_TRACE,
  }));
  try {
    await client.tool.invoke("denied.capability", 1, {}, {
      resource: { type: "dataset", id: FIXED_RESOURCE_ID }, dryRun: true, actionId: FIXED_ACTION_ID,
      idempotencyKey: "attach-sdk-test-2", occurredAt: FIXED_OCCURRED_AT, trace: FIXED_TRACE,
    });
    results.push(null);
  } catch (e) {
    results.push(e instanceof ErrorV1 ? e.code : e);
  }
  results.push(await client.model.complete("fake-judge-small", "prompts/p1.txt", {
    purpose: "eval.llm_judge", idempotencyKey: "attach-sdk-test-3", trace: FIXED_TRACE,
  }));
  return results;
}

describe("agent_guard_attach recorded server", () => {
  it("records or replays the fixture exactly", async () => {
    if (process.env.AGP_ATTACH_RECORD === "1") {
      await withStub(async (baseUrl) => {
        const { transport, exchanges } = recordingTransport(fetchTransport);
        const client = new AgentGuardClient({ toolBaseUrl: baseUrl, modelBaseUrl: baseUrl, ctx: fixedCtx(), transport });
        await runScenario(client);
        fs.writeFileSync(FIXTURE_PATH, encodeTrace(exchanges));
      });
      return;
    }
    const exchanges = decodeTrace(fs.readFileSync(FIXTURE_PATH));
    const transport = replayTransport(exchanges);
    const client = new AgentGuardClient({ toolBaseUrl: "http://127.0.0.1:18080", modelBaseUrl: "http://127.0.0.1:18080", ctx: fixedCtx(), transport });
    const results = await runScenario(client);
    expect((results[0] as any).decision).toBe("allow");
    expect(results[1]).toBe("ERROR_CODE_V1_PERMISSION_DENIED");
    expect((results[2] as any).model).toBe("fake-judge-small");
  });

  it("rejects an unexpected request during replay instead of reaching the network", async () => {
    const exchanges = decodeTrace(fs.readFileSync(FIXTURE_PATH));
    const transport = replayTransport(exchanges);
    const client = new AgentGuardClient({ toolBaseUrl: "http://127.0.0.1:18080", modelBaseUrl: "http://127.0.0.1:18080", ctx: fixedCtx(), transport });
    await expect(client.tool.invoke("some.other.capability", 1, {}, {
      resource: { type: "dataset", id: FIXED_RESOURCE_ID }, dryRun: true, actionId: FIXED_ACTION_ID,
      idempotencyKey: "unexpected", occurredAt: FIXED_OCCURRED_AT, trace: FIXED_TRACE,
    })).rejects.toThrow(ReplayMismatchError);
  });

  it("fails closed when a required OTel attribute is omitted", () => {
    const ctx = { ...fixedCtx(), agentRunId: "" };
    expect(() => buildAttributes(ctx, "dataset.read")).toThrow(MissingAttributesError);
    try {
      buildAttributes(ctx, "dataset.read");
    } catch (e) {
      expect(String(e)).toContain("platform.agent_run.id");
    }
  });

  it("fails before any network call when a required OTel attribute is missing", async () => {
    const ctx = { ...fixedCtx(), packId: "" };
    const exchanges = decodeTrace(fs.readFileSync(FIXTURE_PATH));
    const transport = replayTransport(exchanges);
    const client = new AgentGuardClient({ toolBaseUrl: "http://127.0.0.1:18080", modelBaseUrl: "http://127.0.0.1:18080", ctx, transport });
    await expect(client.tool.invoke("dataset.read", 1, {}, {
      resource: { type: "dataset", id: FIXED_RESOURCE_ID }, dryRun: true, actionId: FIXED_ACTION_ID,
      idempotencyKey: "attach-sdk-test-1", occurredAt: FIXED_OCCURRED_AT, trace: FIXED_TRACE,
    })).rejects.toThrow(MissingAttributesError);
    expect(transport.nextIndex()).toBe(0);
  });

  it("rejects a non-canonical-UUIDv7 action_id before sending", async () => {
    const client = new AgentGuardClient({
      toolBaseUrl: "http://127.0.0.1:18080", modelBaseUrl: "http://127.0.0.1:18080", ctx: fixedCtx(),
      transport: async () => { throw new Error("network touched"); },
    });
    await expect(client.tool.invoke("dataset.read", 1, {}, {
      resource: { type: "dataset", id: FIXED_RESOURCE_ID }, dryRun: true, actionId: "not-a-uuid",
      idempotencyKey: "x", occurredAt: FIXED_OCCURRED_AT, trace: FIXED_TRACE,
    })).rejects.toThrow();
  });

  it("keeps the OTel attribute names identical to internal/exec/toolgw/observe", () => {
    const src = fs.readFileSync(OBSERVE_GATE_SRC, "utf-8");
    const block = src.match(/AttrTenantID\s*=\s*"[^"]+"[\s\S]*?\)/);
    expect(block).not.toBeNull();
    const names = Array.from((block as RegExpMatchArray)[0].matchAll(/=\s*"(platform\.[a-zA-Z0-9_.]+)"/g)).map((m) => m[1]);
    expect(names).toEqual([...REQUIRED_ATTRIBUTES]);
  });
});
