// LangGraph / LangChain.js adapter: a tool-call middleware.
//
// Targets `wrapToolCall(request, handler)` of `createMiddleware({ name, wrapToolCall })` from
// `langchain` 1.0.0 (`createAgent({ middleware: [...] })`, on @langchain/langgraph 1.0.0). `request.toolCall`
// is `{ name, args, id }`; the hook returns a `ToolMessage`.
//
// The gateway executes the tool, so `handler` (the framework's own tool run) is not called: an allow
// answers with the gateway's output as a success ToolMessage; deny, a steer that is not followed and
// a hold answer with status "error" and the reason, the framework's tool-error path.
//
// `@langchain/core` is imported lazily (and only when no `toolMessage` factory is given); it is not a
// dependency. Use: `createMiddleware(agentGuardMiddleware(guard))`.

import { verdictText, type Guard } from "./core.ts";
import { transcriptSegments, type SegmentOptions } from "./segments.ts";

export type ToolMessageFactory = (fields: { content: string; tool_call_id: string; name: string; status: "success" | "error" }) => unknown;

export interface ToolCallRequest {
  toolCall: { name: string; args?: Record<string, unknown>; id: string };
  // The agent state; `messages` is the model history (LangGraph MessagesAnnotation). Read, never written.
  state?: { messages?: unknown };
}

async function defaultToolMessage(): Promise<ToolMessageFactory> {
  const module = "@langchain/core/messages"; // a variable: resolved at run time, not at compile time
  const { ToolMessage } = await import(/* @vite-ignore */ module);
  return (fields) => new ToolMessage(fields);
}

// `segments` (default on): the latest human message and the last tool outputs of `request.state.messages` go to
// the gateway as transcript segments, with the call as intent. `false` turns it off; options only lower the
// bounds (8 tool outputs and a 16 KiB head each, at most 16 segments). The history is read and never written,
// logged or put into an error message. Fail-soft: no readable history sends the call as before.
export function agentGuardMiddleware(guard: Guard, opts: { toolMessage?: ToolMessageFactory; segments?: false | SegmentOptions } = {}) {
  return {
    name: "AgentGuardMiddleware",
    async wrapToolCall(request: ToolCallRequest, _handler?: unknown): Promise<unknown> {
      const call = request.toolCall;
      const make = opts.toolMessage ?? (await defaultToolMessage());
      const segments = opts.segments === false ? [] : transcriptSegments(request.state?.messages, opts.segments);
      const verdict = await guard.call(call.name, { ...(call.args ?? {}) }, { segments });
      if (verdict.kind === "allow") {
        const content = typeof verdict.output === "string" ? verdict.output : JSON.stringify(verdict.output);
        return make({ content, tool_call_id: call.id, name: verdict.capability, status: "success" });
      }
      return make({ content: verdictText(verdict), tool_call_id: call.id, name: call.name, status: "error" });
    },
  };
}
