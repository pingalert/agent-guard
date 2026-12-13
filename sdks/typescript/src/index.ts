// @pingalert/agent-guard-attach: the PingAlert Agent Guard TypeScript attach SDK.
//
// Wraps the Tool Gateway and Model Gateway base URLs, injects
// ActionEnvelopeV1 on every tool call, and fails closed before any network
// call if a required OTel attribute
// (internal/exec/toolgw/observe.RequiredAttributes) is missing. Only pinned
// devDependencies are used; no runtime dependency is added
// (deploy/toolchain.toml).

export {
  AgentGuardClient,
  ToolGatewayClient,
  ModelGatewayClient,
  ApprovalsClient,
  RunsClient,
  ChildRun,
  RUN_ENVIRONMENTS,
  BAD_RUN_ANSWER,
  type RunsOptions,
  type StartChildOptions,
  ErrorV1,
  ApprovalRequired,
  PermissionDenied,
  PolicyDenied,
  KillEngaged,
  IdentityMismatch,
  EnvironmentMismatch,
  ApprovalDenied,
  TenantSuspended,
  REASON_CLASSES,
  REMEDIATION,
  GENERIC_REMEDIATION,
  type ReasonClass,
  Unauthenticated,
  Unavailable,
  RateLimited,
  Steered,
  STEER_CODE,
  STEER_REASON,
  ReplayMismatchError,
  fetchTransport,
  type Transport,
  type TransportResponse,
  type InvokeOptions,
  type DeclaredSegment,
  type DeclaredIntent,
  type CompleteOptions,
  type AgentGuardClientOptions,
  type ToolCall,
  type BeforeToolHook,
  type AfterToolHook,
  type ClientAuth,
  type ApprovalOutcome,
  type ApprovalState,
  type ApprovalsOptions,
  type WaitOptions,
  type Invocation,
  type RiskFactor,
} from "./client.ts";

export {
  buildEnvelope,
  buildLabels,
  DEFAULT_CLASSIFICATION,
  isValidUuidV7,
  newUuidV7,
  InvalidIDError,
  type AttachContext,
  type Principal,
  type Policy,
  type Risk,
  type Resource,
  type TraceContext,
} from "./envelope.ts";

export { REQUIRED_ATTRIBUTES, MissingAttributesError, buildAttributes, emit, type SpanLike } from "./otel.ts";
