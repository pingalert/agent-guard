// Attach SDK clients: wrap the Tool Gateway
// (POST /v1/tool-gateway/invoke) and Model Gateway
// (POST /api/v1/model-gateway/completions) base URLs, inject ActionEnvelopeV1,
// and emit the required OTel attributes before every call.
//
// Only pinned devDependencies are used at build/test time; the runtime
// transport uses the platform `fetch` global (Node 24.21.0 LTS), not a
// third-party HTTP client. A caller may pass any `transport` of shape
// `(method, url, headers, body) => Promise<{status, headers, body}>` -- this
// is how tests/recorded-server.test.ts substitutes an in-process httprr
// replay transport that never touches the network, and how a LangGraph node
// (examples/attach-langgraph) can attach the SDK without either package
// importing the other.

import { readFileSync } from "node:fs";
import {
  buildEnvelope, isValidUuidV7, newUuidV7, requireUuidV7,
  type AttachContext, type Principal, type Resource, type Risk, type TraceContext,
} from "./envelope.ts";
import { emit, type SpanLike } from "./otel.ts";

export interface TransportResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
}

export type Transport = (
  method: string,
  url: string,
  headers: Record<string, string>,
  body: Uint8Array,
) => Promise<TransportResponse>;

// The reason classes the gateway names on an error (api/openapi/platform-v1.yaml ErrorV1.reason_class).
export const REASON_CLASSES = [
  "policy_denied", "kill_engaged", "quota", "identity", "environment", "approval_required",
  "steered", "dependency", "tenant_suspended",
] as const;
export type ReasonClass = (typeof REASON_CLASSES)[number];

// What to do next, per class. Fixed texts: the gateway's own words never reach a hint. The Python SDK
// (sdks/python/src/agent_guard_attach/client.py) holds the same texts; a test in each pins them.
export const REMEDIATION: Record<ReasonClass, string> = {
  policy_denied: "Policy refused this call. Do not retry it or try to reach the same result another way; "
    + "tell the user, and ask an operator to review the decision if it looks wrong.",
  kill_engaged: "A kill switch is engaged for this agent, tool or tenant. Stop calling this tool and tell "
    + "the user; an operator must lift the kill.",
  quota: "A rate or budget limit was reached. Wait before retrying (honour Retry-After when it is given) "
    + "and lower the call rate.",
  identity: "The caller's identity was not accepted for this call. Re-authenticate as the agent itself; "
    + "do not retry as another principal.",
  environment: "This tool is not granted in this environment. Do not retry it here; tell the user, "
    + "and an operator can grant it if it is needed.",
  approval_required: "A person's approval is needed before this call can run. File it for approval and "
    + "wait; do not repeat the call.",
  steered: "Policy redirected this call to an approved alternative tool. Call the alternative instead; "
    + "the original tool did not run.",
  dependency: "A service the gateway depends on is unavailable. Retry later with backoff; if it persists, "
    + "tell an operator.",
  tenant_suspended: "This tenant is suspended. Stop calling tools and contact the tenant's administrator.",
};
export const GENERIC_REMEDIATION = "The gateway refused this call. Do not repeat it unchanged; give the request_id and the "
  + "decision_id (when there is one) to an operator.";

// Mirrors the P0 ErrorV1 contract (api/openapi/platform-v1.yaml).
export class ErrorV1 extends Error {
  status: number;
  code: string;
  requestId: string;
  details: string[];
  // The gateway sends no deny reason (it is only in the audit row), so this is
  // undefined for every error but a 412 (ApprovalRequired, which reads it from
  // `details`); callers must not parse `message` for one.
  reason?: string;
  // the two optional fields the tool gateway adds to an error body. Both are undefined
  // for a body without them (an older gateway), for a value outside the closed set and for a decisionId
  // that is not a UUIDv7; the SDK never keeps server text it did not validate.
  decisionId?: string;
  reasonClass?: ReasonClass;
  constructor(status: number, code: string, message: string, requestId = "", details: string[] = [], reason?: string) {
    super(`${code}: ${message} (status=${status}, request_id=${requestId})`);
    this.name = "ErrorV1";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = details;
    this.reason = reason;
  }
  // A fixed hint for the caller (and the model) on what to do next, chosen by reasonClass from REMEDIATION;
  // the generic hint when there is none. It never carries server text.
  get remediation(): string {
    return this.reasonClass === undefined ? GENERIC_REMEDIATION : REMEDIATION[this.reasonClass];
  }
}

export interface RiskFactor {
  factor: string;
  points: number;
}

// What ToolGatewayClient.invoke sent for a held call: the body control-api
// takes as `invocation` when the hold is filed for approval.
export interface Invocation {
  envelope: Record<string, unknown>;
  tool_version: number;
  arguments: Record<string, unknown>;
}

export const MAX_RISK_FACTORS = 16;

// A 412's `details` (`key=value` strings) as a map, each entry split on the
// first `=`; the first entry of a key wins and anything else is skipped.
function detailMap(details: unknown): Map<string, string> {
  const found = new Map<string, string>();
  for (const entry of Array.isArray(details) ? details : []) {
    if (typeof entry !== "string") continue;
    const at = entry.indexOf("=");
    if (at < 0) continue;
    const key = entry.slice(0, at);
    if (!found.has(key)) found.set(key, entry.slice(at + 1));
  }
  return found;
}

// A steer detail: the plain `key=` value, else the `<key>_hex=` form the
// gateway uses when the plain value holds a word the ErrorV1 checks reject
// (lowercase hex of UTF-8); undefined when neither decodes.
function steerValue(found: Map<string, string>, key: string): string | undefined {
  if (found.has(key)) return found.get(key);
  const encoded = found.get(key + "_hex");
  if (encoded === undefined || !/^(?:[0-9a-f]{2})+$/.test(encoded)) return undefined;
  const bytes = new Uint8Array(encoded.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(encoded.slice(2 * i, 2 * i + 2), 16);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

// reason, riskScore and riskBreakdown from a 412's `details`: a list of
// `key=value` strings split on the first `=`. An absent or malformed entry is
// undefined; nothing throws.
function holdDetails(details: unknown): { reason?: string; riskScore?: number; riskBreakdown?: RiskFactor[] } {
  const found = detailMap(details);
  const out: { reason?: string; riskScore?: number; riskBreakdown?: RiskFactor[] } = {};
  if (found.get("reason")) out.reason = found.get("reason");
  const score = found.get("risk_score") ?? "";
  if (/^[0-9]{1,3}$/.test(score) && Number(score) <= 100) out.riskScore = Number(score);
  try {
    const parsed: unknown = JSON.parse(found.get("risk_breakdown") ?? "");
    if (Array.isArray(parsed) && parsed.length <= MAX_RISK_FACTORS && parsed.every((line) =>
      line !== null && typeof line === "object" && !Array.isArray(line) && Object.keys(line).sort().join(",") === "factor,points"
      && typeof line.factor === "string" && Number.isInteger(line.points))) {
      out.riskBreakdown = parsed as RiskFactor[];
    }
  } catch { /* absent or not JSON: undefined */ }
  return out;
}

// 412 FAILED_PRECONDITION: the call is held. The gateway says why in
// `details`, and this error carries it parsed:
//   reason         hitl_required, step_up_required or delegation_depth_exceeded
//                  (undefined when the gateway sent no details)
//   riskScore      0..100, for hitl_required only
//   riskBreakdown  a list of {factor, points}, for hitl_required only
//   invocation     what ToolGatewayClient.invoke sent, so the held call can be
//                  filed for approval with client.approvals.request(error);
//                  undefined for a dry run and for an error not thrown by invoke
export class ApprovalRequired extends ErrorV1 {
  riskScore?: number;
  riskBreakdown?: RiskFactor[];
  invocation?: Invocation;
  constructor(status: number, code: string, message: string, requestId = "", details: string[] = [], reason?: string) {
    super(status, code, message, requestId, details, reason);
    const parsed = holdDetails(details);
    this.reason = reason ?? parsed.reason;
    this.riskScore = parsed.riskScore;
    this.riskBreakdown = parsed.riskBreakdown;
  }
}
// The gateway's steer answer: a 412 with this code and a `reason=steer` detail.
export const STEER_CODE = "ERROR_CODE_V1_FAILED_PRECONDITION";
export const STEER_REASON = "steer";

// 412 FAILED_PRECONDITION with a `reason=steer` detail: the gateway's
// policy steered the call to an approved alternative tool, and the original
// tool was NOT invoked. The gateway names the alternative in `details`
// (`key=value` strings, split on the first `=`, like every 412):
// `reason=steer`, `tool=<capability>`, `steer_reason=<text>` (absent when the
// policy gave none) and `args_json=<JSON object>` (absent when it named none).
// A tool or args JSON holding a word the ErrorV1 checks reject (a registered
// tool such as auth.token_refresh, an argument max_tokens) comes as
// `tool_hex=` / `args_json_hex=` (lowercase hex of the same text) instead and
// is decoded here. This error carries them parsed:
//   tool       the alternative tool (a capability name); undefined if the
//              gateway sent none
//   reason     the policy's explanation ("" when it gave none)
//   arguments  replacement arguments for the alternative, or undefined when
//              the policy named none (or args_json is not a JSON object) and
//              the caller chooses them
//   details    the raw list
// The alternative is advice, not permission: invoke it through the gateway
// like any other call, where it is decided afresh. A steer to a tool the
// caller is not entitled to never reaches the caller; it is a 403.
export class Steered extends ErrorV1 {
  tool?: string;
  arguments?: Record<string, unknown>;
  constructor(status: number, code: string, message: string, requestId = "", details: string[] = []) {
    super(status, code, message, requestId, details);
    const found = detailMap(details);
    this.tool = steerValue(found, "tool") || undefined;
    this.reason = found.get("steer_reason") ?? "";
    try {
      const parsed: unknown = JSON.parse(steerValue(found, "args_json") ?? "");
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        this.arguments = parsed as Record<string, unknown>;
      }
    } catch { /* absent or not JSON: undefined */ }
  }
}

// 403 PERMISSION_DENIED.
export class PermissionDenied extends ErrorV1 {}
// A gateway that names a reason_class raises the matching subclass of PermissionDenied (a PermissionDenied
// still); without one, or with a class this SDK does not know, it is PermissionDenied itself.
// 403, policy_denied: the policy refused the call.
export class PolicyDenied extends PermissionDenied {}
// 403, kill_engaged: a kill switch (agent, tool, tenant or upstream) stopped it.
export class KillEngaged extends PermissionDenied {}
// 403, identity: the caller's principal, tenant or workload identity was not accepted.
export class IdentityMismatch extends PermissionDenied {}
// 403, environment: the tool is not allowed in this environment.
export class EnvironmentMismatch extends PermissionDenied {}
// 403, approval_required: the call needs an approval it does not hold (a 412 hold is ApprovalRequired).
export class ApprovalDenied extends PermissionDenied {}
// 403, tenant_suspended.
export class TenantSuspended extends PermissionDenied {}
// 401 UNAUTHENTICATED.
export class Unauthenticated extends ErrorV1 {}
// 503 UNAVAILABLE.
export class Unavailable extends ErrorV1 {}
// 429 RESOURCE_EXHAUSTED. `retryAfter` is the Retry-After header in seconds,
// or undefined when it is absent or not a number.
export class RateLimited extends ErrorV1 {
  retryAfter?: number;
}

const ERRORS_BY_STATUS = new Map<number, typeof ErrorV1>([
  [412, ApprovalRequired], [403, PermissionDenied], [401, Unauthenticated], [503, Unavailable], [429, RateLimited],
]);
// A 403's class, by reason_class. Every other status keeps its own class above and gains the fields.
const DENIED_BY_CLASS = new Map<string, typeof PermissionDenied>([
  ["policy_denied", PolicyDenied], ["kill_engaged", KillEngaged], ["identity", IdentityMismatch],
  ["environment", EnvironmentMismatch], ["approval_required", ApprovalDenied], ["tenant_suspended", TenantSuspended],
]);
// A Map, not an object: a gateway-controlled code such as "toString" must not
// resolve to a prototype member.
const ERRORS_BY_CODE = new Map<string, typeof ErrorV1>([
  ["ERROR_CODE_V1_FAILED_PRECONDITION", ApprovalRequired],
  ["ERROR_CODE_V1_PERMISSION_DENIED", PermissionDenied],
  ["ERROR_CODE_V1_UNAUTHENTICATED", Unauthenticated],
  ["ERROR_CODE_V1_UNAVAILABLE", Unavailable],
  ["ERROR_CODE_V1_RESOURCE_EXHAUSTED", RateLimited],
]);

// Raised only by a test/example replay transport -- never by production
// code -- when a request does not match the next recorded exchange.
export class ReplayMismatchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ReplayMismatchError";
  }
}

export const fetchTransport: Transport = async (method, url, headers, body) => {
  // A redirect is never followed: no request goes to the target, so a bearer token or a header
  // never reaches another origin. A 3xx is the answer; in a runtime that hides it (an opaque
  // redirect, status 0) it is an error.
  const resp = await fetch(url, { method, headers, body: body.length ? new Uint8Array(body) : undefined, redirect: "manual" });
  if (resp.type === "opaqueredirect") {
    throw new ErrorV1(302, "", "the server answered with a redirect, which is not followed", "", []);
  }
  const buf = new Uint8Array(await resp.arrayBuffer());
  const outHeaders: Record<string, string> = {};
  resp.headers.forEach((v, k) => { outHeaders[k] = v; });
  return { status: resp.status, headers: outHeaders, body: buf };
};

function retryAfter(headers: Record<string, string>): number | undefined {
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (k.toLowerCase() === "retry-after") {
      const n = Number(v);
      return v.trim() !== "" && Number.isFinite(n) ? n : undefined;
    }
  }
  return undefined;
}

function raiseForError(status: number, body: Uint8Array, headers: Record<string, string> = {}): void {
  if (status >= 200 && status < 300) return;
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(Buffer.from(body).toString("utf-8"));
    if (doc === null || typeof doc !== "object" || Array.isArray(doc)) throw new Error("not an object");
  } catch {
    doc = { message: "unparseable error response" };
  }
  const supplied = typeof doc.code === "string" && doc.code !== "" ? doc.code : undefined;
  const code = supplied ?? "";
  const details = Array.isArray(doc.details) ? (doc.details as string[]) : [];
  const rawClass = doc.reason_class, rawId = doc.decision_id;
  const reasonClass = typeof rawClass === "string" && (REASON_CLASSES as readonly string[]).includes(rawClass) ? (rawClass as ReasonClass) : undefined;
  const decisionId = typeof rawId === "string" && isValidUuidV7(rawId) ? rawId : undefined;
  // A steer is a 412 too: tell it from a hold before the status table does.
  if (status === 412 && supplied === STEER_CODE && detailMap(details).get("reason") === STEER_REASON) {
    const steer = new Steered(status, code, (doc.message as string) ?? "", (doc.request_id as string) ?? "", details);
    steer.decisionId = decisionId;
    steer.reasonClass = reasonClass;
    throw steer;
  }
  // Status first; the code table only when the body really supplied a code,
  // so a 400/404/500 with an unparseable body stays a plain ErrorV1.
  let Cls = ERRORS_BY_STATUS.get(status) ?? (supplied !== undefined ? ERRORS_BY_CODE.get(supplied) : undefined) ?? ErrorV1;
  if (Cls === PermissionDenied) Cls = (reasonClass !== undefined ? DENIED_BY_CLASS.get(reasonClass) : undefined) ?? PermissionDenied;
  const err = new Cls(status, code, (doc.message as string) ?? "", (doc.request_id as string) ?? "", details);
  err.decisionId = decisionId;
  err.reasonClass = reasonClass;
  if (err instanceof RateLimited) err.retryAfter = retryAfter(headers);
  throw err;
}

export interface ClientAuth {
  token?: string;
  tokenFile?: string;
  extraHeaders?: Record<string, string>;
}

abstract class BaseClient {
  // A true private field: not an own property, so console.log, util.inspect, JSON.stringify and
  // Object.keys never show a token or a model header.
  readonly #auth: ClientAuth;

  constructor(
    protected baseUrl: string,
    protected ctx: AttachContext,
    protected transport: Transport,
    auth: ClientAuth = {},
  ) {
    if (auth.token && auth.tokenFile) throw new Error("token and tokenFile are mutually exclusive");
    this.#auth = { ...auth, extraHeaders: auth.extraHeaders ? { ...auth.extraHeaders } : undefined };
  }

  protected bearer(): string | undefined {
    if (this.#auth.tokenFile) {
      // Read on every call so a rotated token is picked up.
      const tok = readFileSync(this.#auth.tokenFile, "utf-8").trim();
      if (!tok) throw new Error("tokenFile is empty");
      return tok;
    }
    return this.#auth.token || undefined;
  }

  protected headers(): Record<string, string> {
    const h: Record<string, string> = { Accept: "application/json", "Content-Type": "application/json", ...this.#auth.extraHeaders };
    const tok = this.bearer();
    if (tok) h["Authorization"] = `Bearer ${tok}`;
    return h;
  }

  protected async post(path: string, payload: unknown, headers: Record<string, string> = {}): Promise<any> {
    const body = new TextEncoder().encode(JSON.stringify(payload));
    const res = await this.transport("POST", `${this.baseUrl}${path}`, { ...this.headers(), ...headers }, body);
    raiseForError(res.status, res.body, res.headers);
    return JSON.parse(Buffer.from(res.body).toString("utf-8"));
  }
}

// What a hook sees about one tool call (a copy: changing `arguments` or
// `resource` here does not change what is sent).
export interface ToolCall {
  readonly capability: string;
  readonly toolVersion: number;
  readonly arguments: Record<string, unknown>;
  readonly resource: Resource;
  readonly dryRun: boolean;
  readonly actionId: string;
  readonly idempotencyKey: string;
}

// May throw to veto: nothing is sent.
export type BeforeToolHook = (call: ToolCall) => void | Promise<void>;
// Receives the response or the thrown ErrorV1; exceptions are not swallowed.
// If it throws while an ErrorV1 is being handled, the hook's exception
// propagates and the original ErrorV1 is set as its `cause`. Not called for
// transport failures or vetoed calls.
export type AfterToolHook = (call: ToolCall, outcome: any | ErrorV1) => void | Promise<void>;

// What the caller declares about the model's context for the gateway's instruction-authority check.
// `origin` is one of user, system, tool_output, web, file; the gateway derives the authority from it.
export interface DeclaredSegment { origin: string; text: string }
export interface DeclaredIntent { tool: string; arguments: Record<string, unknown> }

// The gateway's own limits (internal/exec/toolgw/instruction.go), checked here so a bad declaration fails
// before any network call. The text of a segment is never put in an error message.
const MAX_DECLARED_SEGMENTS = 16;
const SEGMENT_ORIGINS = ["user", "system", "tool_output", "web", "file"];
const INTENT_TOOL = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;

function checkSegments(segments: DeclaredSegment[], intent: DeclaredIntent | undefined): void {
  if (segments.length > MAX_DECLARED_SEGMENTS) throw new Error(`at most ${MAX_DECLARED_SEGMENTS} segments may be declared, got ${segments.length}`);
  segments.forEach((segment, index) => {
    if (!segment || !SEGMENT_ORIGINS.includes(segment.origin)) throw new Error(`segment ${index}: origin must be one of ${SEGMENT_ORIGINS.join(", ")}`);
    if (typeof segment.text !== "string") throw new Error(`segment ${index}: text must be a string`);
  });
  if (intent !== undefined && !(typeof intent.tool === "string" && INTENT_TOOL.test(intent.tool))) {
    throw new Error("intent.tool must be a dotted capability name");
  }
}

export interface InvokeOptions {
  resource: Resource;
  // Declared context; sent only when non-empty. `intent` goes only together with segments. A held call's
  // filed invocation (ApprovalRequired.invocation) never carries them: a named limit.
  segments?: DeclaredSegment[];
  intent?: DeclaredIntent;
  dryRun?: boolean;
  actionId?: string;
  idempotencyKey?: string;
  risk?: Risk;
  occurredAt?: string;
  trace?: TraceContext;
  span?: SpanLike;
  // undefined uses ctx.delegationChain; an explicit [] sends no chain.
  delegationChain?: Principal[];
}

// Wraps the Tool Gateway base URL.
export class ToolGatewayClient extends BaseClient {
  static readonly INVOKE_PATH = "/v1/tool-gateway/invoke";

  constructor(
    baseUrl: string,
    ctx: AttachContext,
    transport: Transport,
    auth: ClientAuth = {},
    public onBeforeTool?: BeforeToolHook,
    public onAfterTool?: AfterToolHook,
  ) {
    super(baseUrl, ctx, transport, auth);
  }

  async invoke(capability: string, toolVersion: number, args: Record<string, unknown>, opts: InvokeOptions): Promise<any> {
    const segments = opts.segments && opts.segments.length > 0 ? opts.segments : undefined;
    if (segments) checkSegments(segments, opts.intent); // before the envelope and the hook: nothing is sent
    // Fail closed before any network call: build (and validate) the
    // envelope, then require every OTel attribute to be present.
    const envelope = buildEnvelope(this.ctx, capability, opts.resource, {
      actionId: opts.actionId,
      idempotencyKey: opts.idempotencyKey,
      risk: opts.risk,
      occurredAt: opts.occurredAt,
      trace: opts.trace,
      delegationChain: opts.delegationChain,
    });
    emit(opts.span, this.ctx, capability);
    const call: ToolCall = Object.freeze({
      capability,
      toolVersion,
      arguments: structuredClone(args),
      resource: structuredClone(opts.resource),
      dryRun: Boolean(opts.dryRun),
      actionId: envelope.action_id as string,
      idempotencyKey: envelope.idempotency_key as string,
    });
    if (this.onBeforeTool) await this.onBeforeTool(call); // may throw to veto: nothing is sent
    let out: any;
    try {
      out = await this.post(ToolGatewayClient.INVOKE_PATH, {
        envelope,
        tool_version: toolVersion,
        arguments: args,
        dry_run: Boolean(opts.dryRun),
        ...(segments ? { segments, ...(opts.intent ? { intent: opts.intent } : {}) } : {}),
      });
    } catch (err) {
      if (err instanceof ApprovalRequired && !opts.dryRun) {
        // What was sent, so the hold can be filed for approval as it is.
        err.invocation = { envelope, tool_version: toolVersion, arguments: structuredClone(args) };
      }
      if (err instanceof ErrorV1 && this.onAfterTool) {
        try {
          await this.onAfterTool(call, err);
        } catch (hookErr) {
          // The hook's exception propagates, but the gateway error stays
          // reachable as `cause`.
          if (hookErr === err) throw hookErr; // the hook rethrew the gateway error itself
          if (hookErr instanceof Error) {
            // Leave an existing cause alone; a frozen or non-extensible error is rethrown unchanged.
            if (hookErr.cause === undefined) {
              try {
                Object.defineProperty(hookErr, "cause", { value: err, configurable: true, writable: true });
              } catch { /* rethrown unchanged */ }
            }
            throw hookErr;
          }
          throw new Error(String(hookErr), { cause: err });
        }
      }
      throw err;
    }
    if (this.onAfterTool) await this.onAfterTool(call, out);
    return out;
  }
}

export interface CompleteOptions {
  purpose?: string;
  classification?: string[];
  idempotencyKey?: string;
  span?: SpanLike;
  // Optional, the shape invoke takes; only its trace id is sent (trace_id).
  trace?: TraceContext;
}

// Wraps the Model Gateway base URL.
export class ModelGatewayClient extends BaseClient {
  static readonly COMPLETIONS_PATH = "/api/v1/model-gateway/completions";
  static readonly CAPABILITY = "model.completions";

  // Defaults the gateway accepts: `classification` is the context's,
  // lower-cased (the gateway takes lower-case tokens; the envelope's are
  // upper-case), and `idempotencyKey` is a new UUIDv7 per call (the gateway
  // takes [A-Za-z0-9._:-]{1,128}, so a prompt ref with a `/` is not a key).
  // The gateway does not deduplicate on the key: a retry with the same key is
  // a second completion.
  //
  // The call is attributed to the attach context's agent and run (agent_id,
  // agent_run_id), so the model gateway links its audit row and its cost to
  // the run. Each id is sent only when it is a canonical UUIDv7: the gateway
  // refuses any other value, and a context that names its agent or run some
  // other way keeps working unattributed. The gateway answers 404, and
  // completes nothing, unless the run is `running` and the caller is the
  // run's agent or holds agent.manage.
  async complete(model: string, promptRef: string, opts: CompleteOptions = {}): Promise<any> {
    emit(opts.span, this.ctx, ModelGatewayClient.CAPABILITY);
    const payload: Record<string, unknown> = {
      purpose: opts.purpose ?? this.ctx.purpose,
      classification: opts.classification ?? (this.ctx.classification ?? []).map((c) => String(c).toLowerCase()),
      model,
      prompt_ref: promptRef,
      idempotency_key: opts.idempotencyKey || newUuidV7(),
    };
    if (isValidUuidV7(this.ctx.agentId)) payload.agent_id = this.ctx.agentId;
    if (isValidUuidV7(this.ctx.agentRunId)) payload.agent_run_id = this.ctx.agentRunId;
    if (opts.trace !== undefined) {
      const traceId = opts.trace?.traceId;
      if (typeof traceId !== "string" || !/^[0-9a-f]{32}$/.test(traceId) || /^0+$/.test(traceId)) {
        throw new Error("trace.trace_id must be 32 lowercase hex characters and not all zero");
      }
      payload.trace_id = traceId;
    }
    return this.post(ModelGatewayClient.COMPLETIONS_PATH, payload);
  }
}

export type ApprovalState = "approved" | "denied" | "expired" | "resume_failed" | "timed_out";

// What ApprovalsClient.wait returns.
//   state           approved (decided and the held call was resumed), denied,
//                   expired, resume_failed (approved, but the resumed call did
//                   not succeed) or timed_out (still undecided, or approved and
//                   not yet resumed, when the wait ended)
//   approval        the last approval document read
//   output          the resumed call's output (approved only; undefined when
//                   it is withheld)
//   withheldReason  why an approved call has no output here (too_large,
//                   invalid_response, result_unavailable, ...)
//   result          the approval-result.v1 document, when one was read
export interface ApprovalOutcome {
  state: ApprovalState;
  approval?: Record<string, any>;
  output?: unknown;
  withheldReason?: string;
  result?: Record<string, any>;
}

export interface ApprovalsOptions {
  // The agent's token for audience control-api (mutually exclusive).
  token?: string;
  tokenFile?: string;
  // Injectable for tests: sleep(ms) and clock() in milliseconds.
  sleep?: (ms: number) => Promise<void>;
  clock?: () => number;
}

export interface WaitOptions {
  // Milliseconds. The approval is always read at least once.
  timeoutMs: number;
  pollMs?: number;
}

const IDEMPOTENCY_KEY_RE = /^[a-zA-Z0-9._:/-]{1,256}$/;

// The approval of a held tool call, at control-api, as the agent itself.
//
// The bearer is the agent's token for audience control-api: a different token
// from the Tool Gateway's (a token has one audience, and each service refuses
// the other's). It is the request's only identity: control-api answers 401 to
// a bearer sent with a cookie or an identity header, so this client sends no
// extra header.
//
//   try {
//     await client.tool.invoke("billing.lookup", 1, args, { resource });
//   } catch (hold) {
//     if (!(hold instanceof ApprovalRequired)) throw hold;
//     const approval = await client.approvals.request(hold);
//     const outcome = await client.approvals.wait(approval.id, { timeoutMs: 600_000 });
//     if (outcome.state === "approved") use(outcome.output); // the held call ran once, on approval
//   }
export class ApprovalsClient extends BaseClient {
  static readonly APPROVALS_PATH = "/v1/approvals";
  private sleep: (ms: number) => Promise<void>;
  private clock: () => number;

  constructor(baseUrl: string, ctx: AttachContext, transport: Transport, opts: ApprovalsOptions = {}) {
    super(baseUrl, ctx, transport, { token: opts.token, tokenFile: opts.tokenFile });
    this.sleep = opts.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.clock = opts.clock ?? (() => performance.now());
  }

  protected headers(): Record<string, string> {
    if (!this.baseUrl) throw new Error("approvals need the control-api base URL (controlBaseUrl)");
    const h = super.headers();
    if (!h["Authorization"]) throw new Error("approvals need the agent's control-api token (controlToken or controlTokenFile)");
    return h;
  }

  private async read(path: string): Promise<any> {
    const { "Content-Type": _unused, ...headers } = this.headers();
    const res = await this.transport("GET", `${this.baseUrl}${path}`, headers, new Uint8Array(0));
    raiseForError(res.status, res.body, res.headers);
    return JSON.parse(Buffer.from(res.body).toString("utf-8"));
  }

  // File the held call for approval; resolves to the approval (id, state
  // "pending", ...). `invocation` is {envelope, tool_version, arguments}
  // exactly as sent to the gateway and defaults to error.invocation. The risk
  // score and breakdown filed are the ones the gateway put in the 412,
  // unchanged: control-api refuses a score lower than its own (400
  // risk_score_understated; invoke the tool again for a fresh 412).
  // `idempotencyKey` defaults to one derived from the envelope's action id,
  // so filing the same hold twice returns the same approval. Throws, before
  // anything is sent, for a hold that cannot be filed.
  async request(error: ApprovalRequired, invocation?: Invocation, opts: { idempotencyKey?: string } = {}): Promise<any> {
    if (!(error instanceof ApprovalRequired)) throw new Error("only an ApprovalRequired error can be filed for approval");
    if (error.riskScore === undefined) {
      throw new Error(`this hold carries no risk score (reason ${error.reason ?? "not given"}): only a hitl_required hold can be filed for approval`);
    }
    const inv: any = invocation ?? error.invocation;
    const isObject = (v: unknown) => v !== null && typeof v === "object" && !Array.isArray(v);
    if (!isObject(inv) || Object.keys(inv).sort().join(",") !== "arguments,envelope,tool_version") {
      throw new Error("invocation must be exactly {envelope, tool_version, arguments} as sent to the gateway");
    }
    if (!isObject(inv.envelope) || !isObject(inv.arguments) || !Number.isInteger(inv.tool_version)) {
      throw new Error("invocation.envelope and .arguments must be objects and .tool_version a number");
    }
    requireUuidV7(inv.envelope.action_id, "envelope.action_id");
    requireUuidV7(isObject(inv.envelope.labels) ? inv.envelope.labels.agent_run_id : "", "envelope.labels.agent_run_id");
    const key = opts.idempotencyKey || `approval.${inv.envelope.action_id}`;
    if (!IDEMPOTENCY_KEY_RE.test(key) || key.startsWith("hitl-")) {
      throw new Error("idempotencyKey must be 1..256 of [a-zA-Z0-9._:/-] and must not start with hitl-");
    }
    return this.post(ApprovalsClient.APPROVALS_PATH, {
      invocation: { envelope: inv.envelope, tool_version: inv.tool_version, arguments: inv.arguments },
      risk_score: error.riskScore,
      risk_breakdown: error.riskBreakdown ?? [],
    }, { "Idempotency-Key": key });
  }

  // The approval (a 404 ErrorV1 unless this agent filed it).
  async get(approvalId: string): Promise<any> {
    return this.read(`${ApprovalsClient.APPROVALS_PATH}/${requireUuidV7(approvalId, "approval_id")}`);
  }

  // The approval-result.v1 document of the resumed call: `state` is available
  // (with `output`) or withheld (with `withheld_reason`). Throws ErrorV1 404
  // until the call was resumed, and 409 with the reason as `details` entry
  // `reason=` when there will never be a result (resume_failed,
  // approval_denied, approval_expired, result_unavailable).
  async result(approvalId: string): Promise<any> {
    return this.read(`${ApprovalsClient.APPROVALS_PATH}/${requireUuidV7(approvalId, "approval_id")}/result`);
  }

  // Poll the approval every pollMs until it is decided and, when approved,
  // resumed; at most timeoutMs (it is always read at least once). A 503 while
  // polling is tried again; any other refusal is thrown.
  async wait(approvalId: string, opts: WaitOptions): Promise<ApprovalOutcome> {
    const pollMs = opts.pollMs ?? 2000;
    if (!(pollMs > 0) || !(opts.timeoutMs >= 0)) throw new Error("pollMs must be positive and timeoutMs not negative");
    requireUuidV7(approvalId, "approval_id");
    const deadline = this.clock() + opts.timeoutMs;
    let approval: Record<string, any> | undefined;
    for (;;) {
      try {
        approval = await this.get(approvalId);
        const outcome = await this.outcome(approvalId, approval!);
        if (outcome) return outcome;
      } catch (err) {
        if (!(err instanceof Unavailable)) throw err;
      }
      if (this.clock() + pollMs > deadline) return { state: "timed_out", approval };
      await this.sleep(pollMs);
    }
  }

  private async outcome(approvalId: string, approval: Record<string, any>): Promise<ApprovalOutcome | undefined> {
    if (approval.state === "denied" || approval.state === "expired") return { state: approval.state, approval };
    if (approval.resume_state === "failed") return { state: "resume_failed", approval };
    if (approval.resume_state !== "resumed") return undefined; // pending, or approved and waiting for the worker
    let result: Record<string, any>;
    try {
      result = await this.result(approvalId);
    } catch (err) {
      if (!(err instanceof ErrorV1) || err instanceof Unavailable) throw err;
      if (err.status === 404) return undefined; // resumed a moment ago; the result is not readable yet
      if (err.status !== 409) throw err;
      const reason = holdDetails(err.details).reason ?? "result_unavailable";
      const never: Record<string, ApprovalState> = { resume_failed: "resume_failed", approval_denied: "denied", approval_expired: "expired" };
      return Object.hasOwn(never, reason) ? { state: never[reason], approval } : { state: "approved", approval, withheldReason: reason };
    }
    if (result.state === "available") return { state: "approved", approval, output: result.output, result };
    return { state: "approved", approval, withheldReason: result.withheld_reason ?? "withheld", result };
  }
}

// child runs. The run-start route is control-api's POST /v1/agents/{agent}/runs; an agent
// principal starts a run of its own agent only, always attached, with an Idempotency-Key. The environments and
// the purpose pattern are the OpenAPI schema's.
export const RUN_ENVIRONMENTS = ["local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"] as const;
const RUN_PURPOSE_RE = /^[a-z][a-z0-9_.-]{0,63}$/;
// The only text an unusable answer to a run start carries: the server's body is never kept.
export const BAD_RUN_ANSWER = "the run answer was not a valid child run";

// A child run the platform started: its id and lineage, as the platform recorded them. peerCallId is
// undefined for a child of a run of the same agent.
export class ChildRun {
  constructor(
    readonly id: string,
    readonly parentRunId: string,
    readonly rootRunId: string,
    readonly peerCallId: string | undefined,
    readonly agentVersionId: string,
    readonly purpose: string,
    readonly environment: string,
  ) {
    Object.freeze(this);
  }

  // A copy of ctx for the child's own calls: this run and this version, everything else as it was.
  context(ctx: AttachContext): AttachContext {
    return { ...ctx, agentRunId: this.id, agentVersionId: this.agentVersionId };
  }
}

// The platform's answer, kept only when it is the run that was asked for (see RunsClient.startChild).
function childRun(status: number, answer: unknown, parent: string, peer: string | undefined, version: string, purpose: string, environment: string): ChildRun {
  const a = answer !== null && typeof answer === "object" && !Array.isArray(answer) ? (answer as Record<string, unknown>) : undefined;
  const valid = (v: unknown) => typeof v === "string" && isValidUuidV7(v);
  if (!(status === 201 && a !== undefined && valid(a.id) && a.parent_run_id === parent && valid(a.root_run_id)
    && (a.peer_call_id ?? undefined) === peer && a.agent_version_id === version && a.purpose === purpose
    && a.environment === environment && a.state === "running")) {
    throw new ErrorV1(status, "", BAD_RUN_ANSWER);
  }
  return new ChildRun(a.id as string, parent, a.root_run_id as string, peer, version, purpose, environment);
}

export interface RunsOptions {
  // The agent's token for audience control-api (mutually exclusive).
  token?: string;
  tokenFile?: string;
}

export interface StartChildOptions {
  peerCallId?: string;
  agentVersionId?: string;
  purpose?: string;
  environment?: string;
  idempotencyKey?: string;
}

// Child runs, at control-api, as the agent itself.
//
// The bearer is the agent's token for audience control-api (the same one `.approvals` uses; never the Tool
// Gateway's). It is the request's only identity, so this client sends no extra header.
//
//   const run = await client.runs.startChild(parentRunId);                        // a child of a run of this agent
//   const run = await client.runs.startChild(parentRunId, { peerCallId: peer });  // a child of another agent's run
//   const childCtx = run.context(ctx);                                            // the child's calls use this context
export class RunsClient extends BaseClient {
  constructor(baseUrl: string, ctx: AttachContext, transport: Transport, opts: RunsOptions = {}) {
    super(baseUrl, ctx, transport, { token: opts.token, tokenFile: opts.tokenFile });
  }

  protected headers(): Record<string, string> {
    if (!this.baseUrl) throw new Error("runs need the control-api base URL (controlBaseUrl)");
    const h = super.headers();
    if (!h["Authorization"]) throw new Error("runs need the agent's control-api token (controlToken or controlTokenFile)");
    return h;
  }

  // Start a run of this agent as a child of parentRunId (a running run of the tenant, in the same environment).
  // peerCallId is required when the parent is another agent's run and refused for a same-agent parent.
  // agentVersionId, purpose and environment default to the context's. idempotencyKey defaults to a fresh one;
  // pass the same key to retry, and the retry returns the same run. Throws, before anything is sent, for an
  // argument that is not in the server's format (InvalidIDError is one). A refusal throws the client's error
  // classes; an answer that is not the run asked for throws ErrorV1 with BAD_RUN_ANSWER.
  async startChild(parentRunId: string, opts: StartChildOptions = {}): Promise<ChildRun> {
    const agentId = requireUuidV7(this.ctx.agentId, "agent_id");
    const parent = requireUuidV7(parentRunId, "parent_run_id");
    const peer = opts.peerCallId !== undefined ? requireUuidV7(opts.peerCallId, "peer_call_id") : undefined;
    const version = requireUuidV7(opts.agentVersionId ?? this.ctx.agentVersionId, "agent_version_id");
    const purpose = opts.purpose ?? this.ctx.purpose;
    const environment = opts.environment ?? this.ctx.environment;
    if (!RUN_PURPOSE_RE.test(purpose)) throw new Error("purpose must match [a-z][a-z0-9_.-]{0,63}");
    if (!(RUN_ENVIRONMENTS as readonly string[]).includes(environment)) throw new Error("environment must be one of " + RUN_ENVIRONMENTS.join(", "));
    const key = opts.idempotencyKey ?? `child-run.${newUuidV7()}`;
    if (!IDEMPOTENCY_KEY_RE.test(key)) throw new Error("idempotencyKey must be 1..256 of [a-zA-Z0-9._:/-]");
    const payload = {
      agent_version_id: version, purpose, environment, attached: true, parent_run_id: parent,
      ...(peer !== undefined ? { peer_call_id: peer } : {}),
    };
    const headers = { ...this.headers(), "Idempotency-Key": key };
    const res = await this.transport("POST", `${this.baseUrl}/v1/agents/${agentId}/runs`, headers, new TextEncoder().encode(JSON.stringify(payload)));
    raiseForError(res.status, res.body, res.headers);
    let answer: unknown;
    try {
      answer = JSON.parse(Buffer.from(res.body).toString("utf-8"));
    } catch {
      answer = undefined;
    }
    return childRun(res.status, answer, parent, peer, version, purpose, environment);
  }
}

export interface AgentGuardClientOptions {
  toolBaseUrl: string;
  modelBaseUrl: string;
  ctx: AttachContext;
  transport?: Transport;
  // Agent bearer token for the TOOL client only (token and tokenFile are
  // mutually exclusive). tokenFile is re-read on every tool call.
  token?: string;
  tokenFile?: string;
  // Headers for the model gateway only: control-api rejects any Authorization
  // header in local, so the model client never sends the agent token.
  modelHeaders?: Record<string, string>;
  onBeforeTool?: BeforeToolHook;
  onAfterTool?: AfterToolHook;
  // control-api and the agent's token for audience control-api (controlToken
  // and controlTokenFile are mutually exclusive), used by `.approvals` and `.runs` only:
  // never sent to the Tool Gateway or the model gateway, as the tool token is
  // never sent to control-api. Without them `.approvals` throws when used.
  controlBaseUrl?: string;
  controlToken?: string;
  controlTokenFile?: string;
}

// The single attach entry point: wraps the tool and model gateway base URLs,
// and control-api's approvals and child runs, under one AttachContext. `.tool`,
// `.model`, `.approvals` and `.runs` are the wrapped clients.
export class AgentGuardClient {
  tool: ToolGatewayClient;
  model: ModelGatewayClient;
  approvals: ApprovalsClient;
  runs: RunsClient;

  constructor(opts: AgentGuardClientOptions) {
    const transport = opts.transport ?? fetchTransport;
    this.tool = new ToolGatewayClient(
      opts.toolBaseUrl, opts.ctx, transport, { token: opts.token, tokenFile: opts.tokenFile },
      opts.onBeforeTool, opts.onAfterTool,
    );
    this.model = new ModelGatewayClient(opts.modelBaseUrl, opts.ctx, transport, { extraHeaders: { ...opts.modelHeaders } });
    this.approvals = new ApprovalsClient((opts.controlBaseUrl ?? "").replace(/\/+$/, ""), opts.ctx, transport,
      { token: opts.controlToken, tokenFile: opts.controlTokenFile });
    this.runs = new RunsClient((opts.controlBaseUrl ?? "").replace(/\/+$/, ""), opts.ctx, transport,
      { token: opts.controlToken, tokenFile: opts.controlTokenFile });
  }
}
