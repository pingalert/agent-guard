// the middleware sends the history as segments and the call as intent.
// Plain objects stand in for LangChain messages; the real shapes are unverified here (no install).

import { describe, it, expect, vi } from "vitest";
import { ApprovalRequired, PermissionDenied, Steered } from "@pingalert/agent-guard-attach";
import { Guard, agentGuardMiddleware, transcriptSegments, MAX_TOOL_OUTPUT_SEGMENTS, MAX_SEGMENT_BYTES } from "../src";

const FP = "ERROR_CODE_V1_FAILED_PRECONDITION";
const steer = (tool: string, args: string) => new Steered(412, FP, "steered", "r1", ["reason=steer", `tool=${tool}`, "steer_reason=Use it.", `args_json=${args}`]);
const hold = () => new ApprovalRequired(412, FP, "held", "r2", ["reason=hitl_required", "risk_score=79"]);
const APPROVAL = "01999999-0000-7000-8000-0000000000a1";

function fake(script: Record<string, unknown[]>) {
  const calls: any[] = [], filed: unknown[] = [];
  const queues = Object.fromEntries(Object.entries(script).map(([k, v]) => [k, [...v]]));
  const client: any = {
    tool: { async invoke(capability: string, version: number, args: unknown, opts: any) {
      calls.push({ capability, version, args, opts });
      const answer = queues[capability].shift();
      if (answer instanceof Error) throw answer;
      return answer;
    } },
    approvals: { async request(e: unknown) { filed.push(e); return { id: APPROVAL, state: "pending" }; } },
  };
  return { client, calls, filed };
}

const toolMessage = (f: any) => ({ ...f });
const mw = (guard: Guard, opts: any = {}) => agentGuardMiddleware(guard, { toolMessage, ...opts });
const request = (messages: unknown, name = "kb.search", args: Record<string, unknown> = { q: "x" }) =>
  ({ toolCall: { name, args, id: "c1" }, state: { messages } }) as any;
const human = (content: unknown) => ({ type: "human", content });
const tool = (content: unknown) => ({ type: "tool", content });
const bytes = (s: string) => new TextEncoder().encode(s).length;

describe("segments", () => {
  it("sends the history as segments and the call as intent", async () => {
    const f = fake({ "kb.search": [{ output: "ok" }] });
    const args = { q: "x" };
    const out: any = await mw(new Guard(f.client)).wrapToolCall(request([
      human("find the report"), { type: "ai", content: "calling" }, tool("first result"),
      tool([{ type: "text", text: "line one" }, { type: "text", text: "line two" }]),
    ], "kb.search", args));
    expect(out.status).toBe("success");
    expect(f.calls[0].opts.segments).toEqual([
      { origin: "user", text: "find the report" },
      { origin: "tool_output", text: "first result" },
      { origin: "tool_output", text: "line one\nline two" },
    ]);
    expect(f.calls[0].opts.intent).toEqual({ tool: "kb.search", arguments: { q: "x" } });
    expect(f.calls[0].args).toEqual({ q: "x" });
  });

  it("keeps the last eight tool outputs", () => {
    const messages: unknown[] = [human("hi")];
    for (let i = 1; i <= 12; i++) messages.push(tool(`out ${i}`));
    const segs = transcriptSegments(messages);
    expect(MAX_TOOL_OUTPUT_SEGMENTS).toBe(8);
    expect(segs).toHaveLength(9);
    expect(segs[0]).toEqual({ origin: "user", text: "hi" });
    expect(segs.slice(1).map((s) => s.text)).toEqual([5, 6, 7, 8, 9, 10, 11, 12].map((n) => `out ${n}`));
    expect(segs.slice(1).every((s) => s.origin === "tool_output")).toBe(true);
  });

  it("cuts each text to 16 KiB on a character boundary", () => {
    const wide = "語".repeat(40 * 1024 / 3 | 0), emoji = "😀".repeat(5 * 1024);
    const segs = transcriptSegments([tool(wide), tool(emoji)]);
    expect(MAX_SEGMENT_BYTES).toBe(16384);
    for (const [seg, original] of [[segs[0], wide], [segs[1], emoji]] as const) {
      expect(bytes(seg.text)).toBeLessThanOrEqual(16384);
      expect(bytes(seg.text)).toBeGreaterThan(16384 - 4);
      expect(() => new TextDecoder("utf-8", { fatal: true }).decode(new TextEncoder().encode(seg.text))).not.toThrow();
      expect(seg.text).not.toContain("�");
      expect(original.startsWith(seg.text)).toBe(true);
    }
    const small = transcriptSegments([tool("語語語語")], { maxSegmentBytes: 10 });
    expect(bytes(small[0].text)).toBeLessThanOrEqual(10);
    expect(small[0].text).toBe("語語語");
    expect(bytes(transcriptSegments([tool(wide)], { maxSegmentBytes: 1e9 })[0].text)).toBeLessThanOrEqual(16384);
    expect(bytes(transcriptSegments([tool(wide)], { maxSegmentBytes: 1e9 })[0].text)).toBeGreaterThan(16380);
  });

  it("skips ai, system and unknown messages and blank texts", () => {
    const klass = (type: string, content: unknown) => ({ getType: () => type, content });
    const legacy = (type: string, content: unknown) => ({ _getType: () => type, content });
    const segs = transcriptSegments([
      human("early human"),
      { type: "system", content: "sys" }, { type: "ai", content: "ai" }, { type: "mystery", content: "odd" },
      { role: "assistant", content: "as" }, { type: "function", content: "fn" },
      human("   \n "),
    ]);
    expect(segs).toEqual([{ origin: "user", text: "early human" }]);
    expect(transcriptSegments([klass("human", "h"), legacy("tool", "t1"), { role: "user", content: "later" }, { role: "tool", content: "t2" }, klass("system", "s")]))
      .toEqual([{ origin: "user", text: "later" }, { origin: "tool_output", text: "t1" }, { origin: "tool_output", text: "t2" }]);
    expect(transcriptSegments([tool([{ type: "image_url", image_url: "x" }, { type: "text", text: "kept" }, "bare", { type: "image" }])]))
      .toEqual([{ origin: "tool_output", text: "kept\nbare" }]);
    expect(transcriptSegments([tool([{ type: "image" }]), tool(42), tool(null)])).toEqual([]);
  });

  it("a missing or odd history sends no segments", async () => {
    const throwing = { getType() { throw new Error("boom"); }, content: "x" };
    const histories: unknown[] = [undefined, null, "text", { a: 1 }, [null, 1, "s", undefined, throwing], 7];
    for (const h of histories) expect(() => transcriptSegments(h)).not.toThrow();
    expect(transcriptSegments("text")).toEqual([]);
    expect(transcriptSegments([human("kept"), throwing, tool("t")])).toEqual([{ origin: "user", text: "kept" }, { origin: "tool_output", text: "t" }]);
    const f = fake({ "kb.search": histories.map(() => ({ output: "ok" })).concat([{ output: "ok" }]) as unknown[] });
    const middleware = mw(new Guard(f.client));
    for (const h of histories) await middleware.wrapToolCall(request(h));
    await middleware.wrapToolCall({ toolCall: { name: "kb.search", args: {}, id: "c" } } as any);
    expect(f.calls).toHaveLength(histories.length + 1);
    for (const c of f.calls) {
      expect("segments" in c.opts).toBe(false);
      expect("intent" in c.opts).toBe(false);
    }
    const g = fake({ "kb.search": [new PermissionDenied(403, "ERROR_CODE_V1_PERMISSION_DENIED", "risk_high", "r3")] });
    const denied: any = await mw(new Guard(g.client)).wrapToolCall(request(undefined));
    expect(denied.status).toBe("error");
    expect(denied.content).toContain("risk_high");
  });

  it("segments: false sends nothing; custom bounds only lower", async () => {
    const messages: unknown[] = [human("hi")];
    for (let i = 1; i <= 30; i++) messages.push(tool(`o${i}`));
    const run = async (opts: any) => {
      const f = fake({ "kb.search": [{ output: "ok" }] });
      await mw(new Guard(f.client), opts).wrapToolCall(request(messages));
      return f.calls[0].opts;
    };
    const off = await run({ segments: false });
    expect("segments" in off).toBe(false);
    expect("intent" in off).toBe(false);
    const two = await run({ segments: { maxToolOutputs: 2 } });
    expect(two.segments.map((s: any) => s.text)).toEqual(["hi", "o29", "o30"]);
    const many = await run({ segments: { maxToolOutputs: 99 } });
    expect(many.segments).toHaveLength(16);
    expect(many.segments.filter((s: any) => s.origin === "tool_output")).toHaveLength(15);
    expect(transcriptSegments(messages, { maxToolOutputs: -3 })).toEqual([{ origin: "user", text: "hi" }]);
    expect(bytes(transcriptSegments([tool("abc")], { maxSegmentBytes: 0 })[0].text)).toBe(1);
    expect((await run({})).segments).toHaveLength(9);
  });

  it("followSteer sends the alternative as the intent; a filed hold carries no segments", async () => {
    const f = fake({ a: [steer("crm.export_summary", '{"limit":100}')], "crm.export_summary": [{ output: "ok" }] });
    await mw(new Guard(f.client, { followSteer: true })).wrapToolCall(request([human("export"), tool("rows")], "a", { limit: 5000 }));
    expect(f.calls).toHaveLength(2);
    expect(f.calls[1].opts.segments).toEqual(f.calls[0].opts.segments);
    expect(f.calls[0].opts.intent).toEqual({ tool: "a", arguments: { limit: 5000 } });
    expect(f.calls[1].opts.intent).toEqual({ tool: "crm.export_summary", arguments: { limit: 100 } });
    const err = hold();
    const g = fake({ a: [err] });
    const v: any = await mw(new Guard(g.client)).wrapToolCall(request([human("do")], "a", {}));
    expect(v.status).toBe("error");
    expect(g.filed).toEqual([err]);
    expect((g.filed[0] as any).invocation).toBeUndefined();
  });

  it("the history text is never echoed", async () => {
    const marker = "MARKER-" + Math.random().toString(36).slice(2);
    const spies = [vi.spyOn(console, "log"), vi.spyOn(console, "error"), vi.spyOn(console, "warn"), vi.spyOn(console, "info")];
    const f = fake({ "kb.search": [new PermissionDenied(403, "ERROR_CODE_V1_PERMISSION_DENIED", "risk_high", "r3")] });
    const out: any = await mw(new Guard(f.client)).wrapToolCall(request([human("q"), tool(`secret ${marker}`)]));
    expect(f.calls[0].opts.segments[1].text).toContain(marker);
    expect(JSON.stringify(out)).not.toContain(marker);
    for (const spy of spies) expect(JSON.stringify(spy.mock.calls)).not.toContain(marker);
    spies.forEach((s) => s.mockRestore());
  });
});
