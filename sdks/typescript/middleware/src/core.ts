// The framework-neutral core: one governed tool call and what the gateway answered.
//
// The gateway both decides and executes: `Guard.call` invokes the tool through the attach client
// and returns a `Verdict`: allow (the call ran; `output`), deny (403), steer (412 steer; `tool`,
// `args`, `reason` name the approved alternative), approval (412 hold). With `followSteer` the Guard
// calls the alternative itself, once, and returns that call's verdict with `steeredFrom` set. Any other
// refusal (401, 429, 5xx) is not a policy answer and propagates.

import {
  ApprovalRequired, ErrorV1, PermissionDenied, Steered, newUuidV7,
  type AgentGuardClient, type ChildRun, type DeclaredSegment, type StartChildOptions,
} from "@pingalert/agent-guard-attach";

export type VerdictKind = "allow" | "deny" | "steer" | "approval";

// what the platform answered to a child run's start (`Guard.startChild`). The refusal texts are fixed per
// status: nothing the platform wrote reaches them. The Python Guard holds the same texts; a test in each pins them.
// A 401, 429, 5xx or a bad answer is not an answer about the child and propagates, as for a tool call.
export type ChildVerdictKind = "opened" | "refused";

export interface ChildVerdict {
  kind: ChildVerdictKind;
  opened: boolean;
  run?: ChildRun; // opened: the child run
  status: number; // refused: the HTTP status (a key of CHILD_REFUSALS); 0 when opened
  error?: ErrorV1; // refused: the client's error
}

export const CHILD_REFUSALS = new Map<number, string>([
  [400, "The child run was not opened: the request was not valid. Check the parent run, the peer call and "
    + "the purpose; do not repeat it unchanged."],
  [403, "The child run was not opened: this agent is not allowed to start it. Tell the user; do not try "
    + "another way."],
  [404, "The child run was not opened: the parent run or the peer call was not found for this agent. "
    + "Do not repeat it unchanged."],
  [409, "The child run was not opened: the idempotency key was already used for a different request. "
    + "Use a new key for a new request."],
  [412, "The child run was not opened: a rule about the parent run, this agent or the peer call refused it. "
    + "Do not repeat it unchanged; tell the user."],
]);

// What a framework shows the model: ids the SDK validated, or the fixed refusal text of the status.
export function childVerdictText(v: ChildVerdict): string {
  if (v.kind === "opened" && v.run !== undefined) return `Child run ${v.run.id} opened under run ${v.run.parentRunId}.`;
  return CHILD_REFUSALS.get(v.status) ?? "";
}

export interface Verdict {
  kind: VerdictKind;
  capability: string; // the tool this verdict is about (the alternative's, once a steer was followed)
  output?: unknown;
  message: string;
  reason: string; // steer: the policy's explanation; approval: the hold reason
  tool?: string; // steer: the alternative tool
  args?: Record<string, unknown>; // steer: replacement arguments (undefined: the caller chooses)
  approvalId?: string;
  approvalState?: string; // approved / denied / expired / resume_failed / timed_out, once waited on
  steeredFrom?: string;
  error?: Error;
}

// Per-call context. `segments` are the transcript segments (see segments.ts); when non-empty they are sent
// with the call together with `intent = {tool, arguments}`, the call being made. A call held for approval is
// filed with the invocation as before, without segments (a named limit).
export interface CallContext {
  segments?: DeclaredSegment[];
}

export interface GuardOptions {
  toolVersion?: number; // default 1
  followSteer?: boolean; // default false
  // undefined: do not file the approval (the verdict carries the ApprovalRequired in `error`);
  // 0 (default): file it and return at once; > 0: file it and wait that many ms, and an approved
  // call that ran returns as an allow with the real output.
  approvalTimeoutMs?: number;
  resource?: () => { type: string; id: string };
  trace?: () => { traceId: string; spanId: string };
}

const hex = (bytes: number) => Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (b) => b.toString(16).padStart(2, "0")).join("");

export function verdictText(v: Verdict): string {
  switch (v.kind) {
    case "deny": {
      const base = `Denied by policy: ${v.message || "not permitted"}.`;
      const e = v.error; // a gateway that names the class adds the hint and the decision id
      if (!(e instanceof ErrorV1) || e.reasonClass === undefined) return base;
      return `${base} ${e.remediation}${e.decisionId ? ` Decision id: ${e.decisionId}.` : ""}`;
    }
    case "steer": {
      const alt = v.tool ? `Use ${v.tool}${v.args !== undefined ? ` with arguments ${JSON.stringify(v.args)}` : ""}` : "No alternative was named.";
      return `Steered by policy: ${v.reason || "an approved alternative exists"}. ${alt}`;
    }
    case "approval": {
      const outcome = ({ denied: "was denied", expired: "expired", resume_failed: "was approved but the held call failed",
        timed_out: "is still waiting for a decision" } as Record<string, string>)[v.approvalState ?? ""] ?? "needs a person's approval";
      return `${v.capability} ${outcome}${v.approvalId ? ` (approval ${v.approvalId})` : ""}; it did not run.`;
    }
    default:
      return "";
  }
}

export class Guard {
  private opts: GuardOptions & { toolVersion: number; followSteer: boolean };

  constructor(private client: AgentGuardClient, opts: GuardOptions = {}) {
    this.opts = { toolVersion: 1, followSteer: false, approvalTimeoutMs: 0, ...opts };
  }

  async call(capability: string, args: Record<string, unknown>, context: CallContext = {}): Promise<Verdict> {
    const first = await this.once(capability, args, context);
    if (first.kind === "steer" && this.opts.followSteer && first.tool) {
      const followed = await this.once(first.tool, first.args ?? args, context); // decided afresh; a second steer is not followed
      return { ...followed, steeredFrom: capability };
    }
    return first;
  }

  // Open a child run of parentRunId through client.runs (a subagent or handoff hook calls this). A 400, 403, 404,
  // 409 or 412 is the platform's answer about the child and returns as refused; any other refusal, and an
  // argument that is not in the server's format, propagates.
  async startChild(parentRunId: string, opts: StartChildOptions = {}): Promise<ChildVerdict> {
    try {
      const run = await this.client.runs.startChild(parentRunId, opts);
      return { kind: "opened", opened: true, run, status: 0 };
    } catch (error) {
      if (error instanceof ErrorV1 && CHILD_REFUSALS.has(error.status)) return { kind: "refused", opened: false, status: error.status, error };
      throw error;
    }
  }

  private async once(capability: string, args: Record<string, unknown>, context: CallContext): Promise<Verdict> {
    const resource = this.opts.resource ? this.opts.resource() : { type: "tool", id: newUuidV7() };
    const trace = this.opts.trace ? this.opts.trace() : { traceId: hex(16), spanId: hex(8) };
    try {
      // The intent is the call being made here, so a followed steer sends the alternative as its intent.
      const declared = context.segments && context.segments.length > 0 ? { segments: context.segments, intent: { tool: capability, arguments: args } } : {};
      const out = await this.client.tool.invoke(capability, this.opts.toolVersion, args, { resource, trace, ...declared });
      return { kind: "allow", capability, output: out?.output, message: "", reason: "" };
    } catch (error) {
      if (error instanceof Steered) { // before ApprovalRequired: both are 412
        return { kind: "steer", capability, message: error.message, reason: error.reason ?? "", tool: error.tool, args: error.arguments, error };
      }
      if (error instanceof ApprovalRequired) return this.approval(capability, error);
      if (error instanceof PermissionDenied) return { kind: "deny", capability, message: error.message, reason: "", error };
      throw error;
    }
  }

  private async approval(capability: string, error: ApprovalRequired): Promise<Verdict> {
    const held: Verdict = { kind: "approval", capability, message: error.message, reason: error.reason ?? "", error };
    if (this.opts.approvalTimeoutMs === undefined) return held;
    let approvalId: string;
    try {
      approvalId = (await this.client.approvals.request(error)).id;
    } catch (problem) {
      if (problem instanceof Error && !(problem as any).status) return { ...held, message: problem.message }; // a hold no approval releases
      throw problem;
    }
    const filed = { ...held, approvalId };
    if (this.opts.approvalTimeoutMs <= 0) return filed;
    const outcome = await this.client.approvals.wait(approvalId, { timeoutMs: this.opts.approvalTimeoutMs });
    if (outcome.state === "approved" && !outcome.withheldReason) {
      return { kind: "allow", capability, output: outcome.output, message: "", reason: "", approvalId, approvalState: outcome.state };
    }
    return { ...filed, approvalState: outcome.state, message: outcome.withheldReason ?? held.message };
  }
}
