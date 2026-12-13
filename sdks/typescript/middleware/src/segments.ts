// Transcript segments from the agent's message history, framework-neutral and pure.
//
// The latest human message becomes one `user` segment and the last tool outputs become `tool_output`
// segments, oldest first, for the gateway's instruction-authority check. Bounds: at most 8 tool outputs
// (MAX_TOOL_OUTPUT_SEGMENTS) plus the user segment, so 9 segments, under the gateway's 16; each text keeps
// its first 16 KiB (MAX_SEGMENT_BYTES) of UTF-8, cut on a code point. A caller can lower the bounds, never
// exceed the ceiling (15 tool outputs plus the user segment is 16, the gateway cap). `ai` and `system`
// messages are not sent.
//
// The history is read only: it is never written, logged or put into an error message, and this never throws
// (a bad history yields no segments; the call then goes to the gateway as before).

import type { DeclaredSegment } from "@pingalert/agent-guard-attach";

export const MAX_TOOL_OUTPUT_SEGMENTS = 8;
export const MAX_SEGMENT_BYTES = 16 << 10;
const MAX_TOOL_OUTPUT_CEILING = 15;

export interface SegmentOptions {
  maxToolOutputs?: number;
  maxSegmentBytes?: number;
}

function clamp(value: unknown, fallback: number, low: number, high: number): number {
  return typeof value === "number" && Number.isFinite(value) ? Math.min(high, Math.max(low, Math.floor(value))) : fallback;
}

function kindOf(message: any): string {
  if (typeof message.getType === "function") return String(message.getType());
  if (typeof message._getType === "function") return String(message._getType());
  if (typeof message.type === "string") return message.type;
  return typeof message.role === "string" ? message.role : "";
}

function textOf(content: unknown): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  const parts: string[] = [];
  for (const block of content) {
    if (typeof block === "string") parts.push(block);
    else if (block && typeof block === "object" && (block as any).type === "text" && typeof (block as any).text === "string") parts.push((block as any).text);
  }
  return parts.join("\n");
}

// The head of `text` of at most `limit` UTF-8 bytes, ending on a code point boundary (a surrogate pair is one).
function head(text: string, limit: number): string {
  let used = 0, end = 0;
  for (const point of text) {
    const size = (point.codePointAt(0) as number) < 0x80 ? 1 : (point.codePointAt(0) as number) < 0x800 ? 2 : (point.codePointAt(0) as number) < 0x10000 ? 3 : 4;
    if (used + size > limit) break;
    used += size;
    end += point.length;
  }
  return text.slice(0, end);
}

export function transcriptSegments(messages: unknown, opts: SegmentOptions = {}): DeclaredSegment[] {
  try {
    if (!Array.isArray(messages)) return [];
    const maxOutputs = clamp(opts?.maxToolOutputs, MAX_TOOL_OUTPUT_SEGMENTS, 0, MAX_TOOL_OUTPUT_CEILING);
    const maxBytes = clamp(opts?.maxSegmentBytes, MAX_SEGMENT_BYTES, 1, MAX_SEGMENT_BYTES);
    let user: string | undefined;
    const outputs: string[] = [];
    for (const message of messages) {
      if (!message || typeof message !== "object") continue;
      let kind: string, text: string;
      try {
        kind = kindOf(message);
        if (kind !== "human" && kind !== "user" && kind !== "tool") continue;
        text = textOf((message as any).content);
      } catch {
        continue; // one unreadable message is skipped, the rest is still read
      }
      if (text.trim() === "") continue;
      if (kind === "tool") outputs.push(text);
      else user = text;
    }
    const segments: DeclaredSegment[] = [];
    if (user !== undefined) segments.push({ origin: "user", text: head(user, maxBytes) });
    for (const text of maxOutputs > 0 ? outputs.slice(-maxOutputs) : []) segments.push({ origin: "tool_output", text: head(text, maxBytes) });
    return segments;
  } catch {
    return [];
  }
}
