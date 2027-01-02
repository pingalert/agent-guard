export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type CallSpec = { id: string; method: HttpMethod; path: string; fields: string[] };
export type Call<P, T> = { readonly spec: CallSpec; readonly __types?: (params: P) => T };

const registry = new Map<string, CallSpec>();
const DOT_SEGMENT = /^\.{0,2}$/;
// A browser reads a backslash as a slash and drops tabs and line breaks, so each could turn a path into another host.
const UNSAFE_CHARACTER = /[\\\p{Cc}\p{Cf}]/u;

export function defineCall<P, T>(spec: CallSpec): Call<P, T> {
  if (!spec.path.startsWith('/')) throw new Error(`Unsafe call path: ${spec.id}`);
  if (spec.path.includes('//')) throw new Error(`Unsafe call path: ${spec.id}`);
  if (UNSAFE_CHARACTER.test(spec.path)) throw new Error(`Unsafe call path: ${spec.id}`);
  if (registry.has(spec.id)) throw new Error(`Duplicate call: ${spec.id}`);
  registry.set(spec.id, spec);
  return { spec };
}

export function registeredCalls(): readonly CallSpec[] {
  return Array.from(registry.values());
}

export function callPath<P>(call: Call<P, unknown>, params: P): string | null {
  let invalid = false;
  const path = call.spec.path.replace(/\{([^{}]+)\}/g, (_, name: string) => {
    const value = params != null && Object.hasOwn(params, name) ? params[name as keyof P] : undefined;
    const segment = value == null ? '' : String(value);
    if (DOT_SEGMENT.test(segment)) invalid = true;
    return encodeURIComponent(segment);
  });
  return invalid ? null : path;
}

type Empty = Record<string, never>;
type Page<T> = { items: T[]; next_cursor: string | null };

export const session = defineCall<Empty, {
  principal_id: string; display_name: string; role: string; capabilities: string[];
  tenant_id: string; tenant_name?: string; idle_expires_at: string; absolute_expires_at: string;
  bootstrap_admin: boolean; user_name?: string; groups: string[];
}>({
  id: 'auth.session', method: 'GET', path: '/auth/session',
  fields: ['principal_id', 'display_name', 'role', 'capabilities', 'tenant_id', 'tenant_name',
    'idle_expires_at', 'absolute_expires_at', 'bootstrap_admin', 'user_name', 'groups'],
});

export const logout = defineCall<Empty, null>({
  id: 'auth.logout', method: 'POST', path: '/auth/logout', fields: [],
});

export const setupStatus = defineCall<Empty, {
  state: 'ok' | 'incomplete'; checks: { check: string; status: 'ok' | 'failing' | 'unknown'; remedy: string }[];
}>({
  id: 'auth.setup_status', method: 'GET', path: '/auth/setup-status',
  fields: ['state', 'checks', 'checks.check', 'checks.status', 'checks.remedy'],
});

export const sessions = defineCall<Empty, {
  items: {
    ref: string; created_at: string; last_seen_at: string; idle_expires_at: string; absolute_expires_at: string;
    browser: 'chrome' | 'edge' | 'firefox' | 'safari' | 'other'; current: boolean;
  }[];
}>({
  id: 'auth.sessions.list', method: 'GET', path: '/auth/sessions',
  fields: ['items', 'items.ref', 'items.created_at', 'items.last_seen_at', 'items.idle_expires_at',
    'items.absolute_expires_at', 'items.browser', 'items.current'],
});

export const revokeSession = defineCall<{ ref: string }, null>({
  id: 'auth.sessions.revoke', method: 'DELETE', path: '/auth/sessions/{ref}', fields: [],
});

export const revokeAllSessions = defineCall<Empty, null>({
  id: 'auth.sessions.revoke_all', method: 'POST', path: '/auth/sessions/revoke-all', fields: [],
});

export const rbacEffective = defineCall<Empty, { actions: { action: string; decision: 'allow' | 'scoped' | 'deny' }[] }>({
  id: 'rbac.effective', method: 'GET', path: '/v1/rbac/effective', fields: ['actions', 'actions.action', 'actions.decision'],
});

export const packs = defineCall<Empty, { packs: { pack_id: string; enabled: boolean }[] }>({
  id: 'packs.list', method: 'GET', path: '/api/v1/packs', fields: ['packs', 'packs.pack_id', 'packs.enabled'],
});

export type EditionView = {
  edition: string;
  status: string;
  reason?: string;
  trust?: string;
  licence_id?: string;
  licensee?: string;
  not_before?: string;
  expires_at?: string;
  grace_until?: string;
  features: { id: string; enabled: boolean }[];
};
export const edition = defineCall<Empty, EditionView>({
  id: 'edition.get', method: 'GET', path: '/v1/edition',
  fields: ['edition', 'status', 'reason', 'trust', 'licence_id', 'licensee', 'not_before', 'expires_at', 'grace_until', 'features', 'features.id', 'features.enabled'],
});

export type SetupStepView = { status: 'pending' | 'done' | 'skipped'; at: string | null; by: string | null };
export type SetupView = {
  open: boolean; bootstrap_group_configured: boolean; scim_enabled: boolean;
  steps: Record<'identity' | 'scim' | 'role_mapping' | 'licence' | 'optional', SetupStepView>;
  finished_at: string | null; finished_by: string | null;
};
const SETUP_FIELDS = ['open', 'steps', 'steps.identity.status',
  'steps.scim.status', 'steps.role_mapping.status', 'steps.licence.status', 'steps.optional.status',
  'bootstrap_group_configured', 'scim_enabled', 'finished_at', 'finished_by',
  'steps.identity.at', 'steps.identity.by', 'steps.scim.at', 'steps.scim.by', 'steps.role_mapping.at', 'steps.role_mapping.by',
  'steps.licence.at', 'steps.licence.by', 'steps.optional.at', 'steps.optional.by'];
export const setup = defineCall<Empty, SetupView>({
  id: 'setup.get', method: 'GET', path: '/v1/setup', fields: SETUP_FIELDS,
});

// The setup checklist's writes: both answer the setup state.
export const setupFinish = defineCall<Empty, SetupView>({
  id: 'setup.finish', method: 'POST', path: '/v1/setup/finish', fields: SETUP_FIELDS,
});

export const setupStep = defineCall<{ step: string }, SetupView>({
  id: 'setup.step', method: 'POST', path: '/v1/setup/steps/{step}', fields: SETUP_FIELDS,
});

// The held-call view, every field but the stored invocation's key (the console never reads it).
export type HitlView = {
  id: string; tenant_id: string; kind: string; agent_run_id: string; capability: string; tool_version: number;
  resource: { type: string; id: string }; environment: string; args_sha256: string; risk_score: number;
  risk_breakdown: { factor: string; points: number }[]; state: 'pending' | 'approved' | 'denied' | 'expired';
  requester_principal_id: string; decider_principal_id: string | null; created_at: string; expires_at: string;
  decided_at: string | null; token_state: string; resume_state: string; resumed_at: string | null;
  agent_id: string | null; agent_name: string | null; high_consequence: boolean | null;
  co_approver_principal_ids: string[]; co_approvals_needed: number;
};
export type ApprovalArgumentsView = {
  schema_version: string; approval_id: string; args_sha256: string; state: 'redacted' | 'withheld'; arguments: unknown;
  withheld_reason: string | null; redaction: { rules_version: string; redacted_count: number };
};
export type ApprovalResultView = {
  schema_version: string; approval_id: string; state: 'available' | 'withheld'; output: unknown; withheld_reason: string | null;
  output_sha256: string; redactions: number; resumed_at: string | null;
};
const HITL_FIELDS = ['id', 'tenant_id', 'kind', 'agent_run_id', 'capability', 'tool_version', 'resource', 'resource.type',
  'resource.id', 'environment', 'args_sha256', 'risk_score', 'risk_breakdown', 'risk_breakdown.factor', 'risk_breakdown.points',
  'state', 'requester_principal_id', 'decider_principal_id', 'created_at', 'expires_at', 'decided_at', 'token_state',
  'resume_state', 'resumed_at', 'agent_id', 'agent_name', 'high_consequence', 'co_approver_principal_ids', 'co_approvals_needed'];
export const approvals = defineCall<Empty, { items: HitlView[] }>({
  id: 'approvals.list', method: 'GET', path: '/v1/approvals', fields: ['items', ...HITL_FIELDS.map(field => `items.${field}`)],
});

// The held-call detail: its view, its redacted arguments, its result, and the three decisions, each answering the view.
export const approval = defineCall<{ id: string }, HitlView>({
  id: 'approvals.get', method: 'GET', path: '/v1/approvals/{id}', fields: HITL_FIELDS,
});
export const approvalArguments = defineCall<{ id: string }, ApprovalArgumentsView>({
  id: 'approvals.arguments', method: 'GET', path: '/v1/approvals/{id}/arguments',
  fields: ['schema_version', 'approval_id', 'args_sha256', 'state', 'arguments', 'withheld_reason', 'redaction',
    'redaction.rules_version', 'redaction.redacted_count'],
});
export const approvalResult = defineCall<{ id: string }, ApprovalResultView>({
  id: 'approvals.result', method: 'GET', path: '/v1/approvals/{id}/result',
  fields: ['schema_version', 'approval_id', 'state', 'output', 'withheld_reason', 'output_sha256', 'redactions', 'resumed_at'],
});
export const approveApproval = defineCall<{ id: string }, HitlView>({
  id: 'approvals.approve', method: 'POST', path: '/v1/approvals/{id}/approve', fields: HITL_FIELDS,
});
export const coApproveApproval = defineCall<{ id: string }, HitlView>({
  id: 'approvals.co_approve', method: 'POST', path: '/v1/approvals/{id}/co-approve', fields: HITL_FIELDS,
});
export const denyApproval = defineCall<{ id: string }, HitlView>({
  id: 'approvals.deny', method: 'POST', path: '/v1/approvals/{id}/deny', fields: HITL_FIELDS,
});

// Change requests: the whole view, as the list and the single read return it.
export type ChangeRequestKind = 'policy_change' | 'break_glass' | 'entitlement_prod' | 'kill_recovery' | 'audit_admin' | 'tool_classification'
  | 'trusted_issuer' | 'tool_attributes' | 'sod_matrix' | 'role_mapping';
type ChangeRequestState = 'pending' | 'approved' | 'rejected' | 'expired';
/** What a tool or issuer change replaces. Only the single read sends it, and only for these three kinds. */
export type ToolClassificationReview = {
  version: { base_risk: BaseRisk; reversibility: Reversibility; classification: ClassificationState };
  previous: { tool_version: number; base_risk: BaseRisk; reversibility: Reversibility } | null;
  mcp: {
    server: string; name: string; digest: string; definition: Record<string, unknown>;
    injection: { score: number; signals: string[]; flagged: boolean } | null; quarantined_at: string | null;
  } | null;
};
export type ToolAttributesReview = {
  current: Pick<ToolAttributesView, 'output_classification' | 'reads_private_data' | 'ingests_untrusted_content' | 'external_egress' | 'output_schema'
    | 'revision'> | null;
};
export type TrustedIssuerReview = {
  current: Pick<TrustedIssuerView, 'name' | 'issuer' | 'audience' | 'jwks_uri' | 'agent_claim' | 'max_lifetime_seconds' | 'subjects' | 'revision'> | null;
};
export type ChangeRequestView = {
  id: string; tenant_id: string; kind: ChangeRequestKind; subject: string; payload: Record<string, unknown>; payload_digest: string;
  maker_principal_id: string; maker_role: string; checker_principal_id: string | null; checker_role: string | null;
  state: ChangeRequestState; execution_state: 'waiting' | 'executed' | 'failed' | 'recorded'; grant_expires_at?: string; chain_reset: boolean;
  evidence_ref: string | null; evidence_sha256: string | null; created_at: string; expires_at: string; decided_at: string | null;
  executed_at: string | null; approver_principal_ids: string[]; approvals_required: number; base_document?: Record<string, unknown> | null;
  review?: ToolClassificationReview | ToolAttributesReview | TrustedIssuerReview | null; names?: Record<string, string>;
};
const CHANGE_REQUEST_FIELDS = ['id', 'tenant_id', 'kind', 'subject', 'payload', 'payload_digest', 'maker_principal_id', 'maker_role',
  'checker_principal_id', 'checker_role', 'state', 'execution_state', 'grant_expires_at', 'chain_reset', 'evidence_ref', 'evidence_sha256',
  'created_at', 'expires_at', 'decided_at', 'executed_at', 'approver_principal_ids', 'approvals_required', 'base_document'];
const REVIEW_FIELDS = ['review', 'review.version', 'review.version.base_risk', 'review.version.reversibility', 'review.version.classification',
  'review.previous', 'review.previous.tool_version', 'review.previous.base_risk', 'review.previous.reversibility',
  'review.mcp', 'review.mcp.server', 'review.mcp.name', 'review.mcp.digest', 'review.mcp.definition', 'review.mcp.injection',
  'review.mcp.injection.score', 'review.mcp.injection.signals', 'review.mcp.injection.flagged', 'review.mcp.quarantined_at',
  'review.current', 'review.current.output_classification', 'review.current.reads_private_data', 'review.current.ingests_untrusted_content',
  'review.current.external_egress', 'review.current.output_schema', 'review.current.name', 'review.current.issuer', 'review.current.audience',
  'review.current.jwks_uri', 'review.current.agent_claim', 'review.current.max_lifetime_seconds', 'review.current.subjects', 'review.current.revision'];
export const changeRequests = defineCall<Empty, { items: ChangeRequestView[]; names?: Record<string, string> }>({
  id: 'change_requests.list', method: 'GET', path: '/v1/change-requests',
  fields: ['items', ...CHANGE_REQUEST_FIELDS.map(field => `items.${field}`), 'names'],
});

// Groups and roles, and the change-request review.
type MappingDocumentBody = { groups: Record<string, string>; precedence: string[] };

// A decision answers the whole view: a recorded approval keeps it pending with the approvals so far.
export const approveChangeRequest = defineCall<{ id: string }, ChangeRequestView>({
  id: 'change_requests.approve', method: 'POST', path: '/v1/change-requests/{id}/approve', fields: [...CHANGE_REQUEST_FIELDS],
});

export const createChangeRequest = defineCall<Empty, { id: string }>({
  id: 'change_requests.create', method: 'POST', path: '/v1/change-requests', fields: ['id'],
});

export const changeRequest = defineCall<{ id: string }, ChangeRequestView>({
  id: 'change_requests.get', method: 'GET', path: '/v1/change-requests/{id}', fields: [...CHANGE_REQUEST_FIELDS, ...REVIEW_FIELDS, 'names'],
});

export const rejectChangeRequest = defineCall<{ id: string }, ChangeRequestView>({
  id: 'change_requests.reject', method: 'POST', path: '/v1/change-requests/{id}/reject', fields: [...CHANGE_REQUEST_FIELDS],
});

export const roleMapping = defineCall<Empty, {
  revision: number; document: MappingDocumentBody | null; source: 'seed' | 'setup' | 'change_request' | null;
  change_id: string | null; created_by: string | null; created_at: string | null; bootstrap_admin_group: string | null;
}>({
  id: 'identity.role_mapping.get', method: 'GET', path: '/v1/identity/role-mapping',
  fields: ['revision', 'document', 'document.groups', 'document.precedence', 'source', 'change_id', 'created_by', 'created_at',
    'bootstrap_admin_group'],
});

export const roleMappingHistory = defineCall<Empty, Page<{
  revision: number; document: MappingDocumentBody; source: 'seed' | 'setup' | 'change_request';
  change_id: string | null; created_by: string | null; created_at: string;
}>>({
  id: 'identity.role_mapping.history', method: 'GET', path: '/v1/identity/role-mapping/history',
  fields: ['items', 'items.revision', 'items.document', 'items.document.groups', 'items.document.precedence', 'items.source',
    'items.change_id', 'items.created_by', 'items.created_at', 'next_cursor'],
});

// Identity provider and SCIM tokens.
export const identityProvider = defineCall<Empty, {
  protocol: 'oidc' | 'saml' | null; issuer: string | null; client_id: string | null; bootstrap_admin_group: string | null;
  scim_enabled: boolean; scim_base_url: string | null; last_login_at: string | null; last_scim_at: string | null;
  checks: { check: string; status: string }[];
}>({
  id: 'identity.provider', method: 'GET', path: '/v1/identity/provider',
  fields: ['protocol', 'issuer', 'client_id', 'bootstrap_admin_group', 'scim_enabled', 'scim_base_url', 'last_login_at',
    'last_scim_at', 'checks', 'checks.check', 'checks.status'],
});

export const createScimToken = defineCall<Empty, { id: string; token: string; created_at: string; scim_base_url?: string }>({
  id: 'identity.scim_tokens.create', method: 'POST', path: '/v1/identity/scim-tokens',
  fields: ['id', 'token', 'created_at', 'scim_base_url'],
});

export const scimTokens = defineCall<Empty, {
  items: { id: string; label: string; created_at: string; last_used_at: string | null; revoked_at: string | null }[];
}>({
  id: 'identity.scim_tokens.list', method: 'GET', path: '/v1/identity/scim-tokens',
  fields: ['items', 'items.id', 'items.label', 'items.created_at', 'items.last_used_at', 'items.revoked_at'],
});

export const revokeScimToken = defineCall<{ id: string }, null>({
  id: 'identity.scim_tokens.revoke', method: 'DELETE', path: '/v1/identity/scim-tokens/{id}', fields: [],
});

export const saveSetupRoleMapping = defineCall<Empty, { revision: number }>({
  id: 'setup.role_mapping.save', method: 'PUT', path: '/v1/setup/role-mapping', fields: ['revision'],
});

// Risk-context proposals and the policy advisor.
export type RiskSubject = string | { tool_name: string; tool_version: number };
export type RiskProposalView = {
  id: string; kind: 'trust' | 'blast'; subject: RiskSubject; value: number; base_revision: number;
  state: 'pending' | 'approved' | 'rejected' | 'expired'; proposed_by: string; decided_by: string | null;
  created_at: string; expires_at: string; decided_at: string | null;
};
const RISK_PROPOSAL_FIELDS = ['id', 'kind', 'subject', 'value', 'base_revision', 'state', 'proposed_by', 'decided_by', 'created_at', 'expires_at', 'decided_at'];
export const riskProposals = defineCall<Empty, Page<RiskProposalView>>({
  id: 'risk_proposals.list', method: 'GET', path: '/v1/risk/context/proposals',
  fields: ['items', ...RISK_PROPOSAL_FIELDS.map(field => `items.${field}`), 'next_cursor'],
});
export const createRiskProposal = defineCall<Empty, RiskProposalView>({
  id: 'risk_proposals.create', method: 'POST', path: '/v1/risk/context/proposals', fields: ['id', 'state'],
});
export const approveRiskProposal = defineCall<{ id: string }, RiskProposalView>({
  id: 'risk_proposals.approve', method: 'POST', path: '/v1/risk/context/proposals/{id}/approve', fields: ['id', 'state'],
});
export const rejectRiskProposal = defineCall<{ id: string }, RiskProposalView>({
  id: 'risk_proposals.reject', method: 'POST', path: '/v1/risk/context/proposals/{id}/reject', fields: ['id', 'state'],
});
export const toolBlast = defineCall<{ name: string; version: number }, {
  tool_name: string; tool_version: number; blast_radius: number; revision: number; updated_at: string; proposed_by: string; approved_by: string;
}>({
  id: 'risk.context.tool', method: 'GET', path: '/v1/risk/context/tools/{name}/versions/{version}',
  fields: ['tool_name', 'tool_version', 'blast_radius', 'revision', 'updated_at', 'proposed_by', 'approved_by'],
});
export type AdvisorProposalView = {
  id: string; status: 'open' | 'dismissed' | 'converted'; rule: 'always_approved' | 'clustered_denials' | 'unused_permission';
  title: string; summary: string; capability: string; agent_id: string | null; agent_name: string | null; reason: string | null;
  action: { kind: 'capped_pre_approval' | 'overlay_deny' | 'delegation_revoke' | 'delegation_narrow'; convertible: boolean; params: Record<string, unknown> };
  evidence: {
    from: string; to: string; counts: { calls: number; allowed: number; denied: number; held: number; approved: number };
    sample_decision_ids: string[]; decisions_query: string;
  };
  created_at: string; updated_at: string; dismissed_by: string | null; dismissed_at: string | null; dismiss_reason: string | null;
  converted_by: string | null; converted_at: string | null; draft_id: string | null;
};
const ADVISOR_FIELDS = ['id', 'status', 'rule', 'title', 'summary', 'capability', 'agent_id', 'agent_name', 'reason', 'action', 'action.kind',
  'action.convertible', 'action.params', 'evidence', 'evidence.from', 'evidence.to', 'evidence.counts', 'evidence.counts.calls',
  'evidence.counts.allowed', 'evidence.counts.denied', 'evidence.counts.held', 'evidence.counts.approved', 'evidence.sample_decision_ids',
  'evidence.decisions_query', 'created_at', 'updated_at', 'dismissed_by', 'dismissed_at', 'dismiss_reason', 'converted_by', 'converted_at', 'draft_id'];
export const advisorProposals = defineCall<Empty, Page<AdvisorProposalView>>({
  id: 'policy.advisor.proposals.list', method: 'GET', path: '/v1/policy/advisor/proposals',
  fields: ['items', ...ADVISOR_FIELDS.map(field => `items.${field}`), 'next_cursor'],
});
export const advisorProposal = defineCall<{ id: string }, AdvisorProposalView>({
  id: 'policy.advisor.proposals.get', method: 'GET', path: '/v1/policy/advisor/proposals/{id}', fields: [...ADVISOR_FIELDS],
});
export const dismissAdvisorProposal = defineCall<{ id: string }, AdvisorProposalView>({
  id: 'policy.advisor.proposals.dismiss', method: 'POST', path: '/v1/policy/advisor/proposals/{id}/dismiss', fields: ['id', 'status'],
});
export const convertAdvisorProposal = defineCall<{ id: string }, { proposal: AdvisorProposalView; draft_id: string }>({
  id: 'policy.advisor.proposals.convert', method: 'POST', path: '/v1/policy/advisor/proposals/{id}/convert',
  fields: ['proposal', 'proposal.id', 'proposal.status', 'draft_id'],
});
export const advisorStatus = defineCall<Empty, { enabled: boolean; window_days: number; last_run_at: string | null; open: number }>({
  id: 'policy.advisor.status', method: 'GET', path: '/v1/policy/advisor/status', fields: ['enabled', 'window_days', 'last_run_at', 'open'],
});
export const runAdvisor = defineCall<Empty, { ran_at: string; created: number; unchanged: number; open: number }>({
  id: 'policy.advisor.run', method: 'POST', path: '/v1/policy/advisor/run', fields: ['ran_at', 'created', 'unchanged', 'open'],
});

export type KillScope = 'agent_version' | 'agent' | 'tool' | 'purpose' | 'tenant';
export type KillStatus = 'engaged' | 'acknowledged' | 'reenabled' | 'expired';
export type EnforcementPoint = { point: string; applies: boolean; status: string; last_poll_at: string | null };
/** A kill as the list, the single read, acknowledge and re-enable answer it; `enforced_at` only on the single read. */
export type KillView = {
  id: string; scope: KillScope; scope_id: string; reason: string; expires_at: string | null; ack_at: string | null;
  reenabled_at?: string; mttk_ms: number | null; status: KillStatus; created_at: string; actor_principal_id: string;
  agent_id?: string; ack_principal_id: string | null; reenable_principal_id?: string; enforced_at?: EnforcementPoint[];
};
const KILL_FIELDS = ['id', 'scope', 'scope_id', 'reason', 'expires_at', 'ack_at', 'reenabled_at', 'mttk_ms', 'status', 'created_at',
  'actor_principal_id', 'agent_id', 'ack_principal_id', 'reenable_principal_id'];
export const kills = defineCall<Empty, Page<KillView>>({
  id: 'kills.list', method: 'GET', path: '/v1/kill',
  fields: ['items', ...KILL_FIELDS.map(field => `items.${field}`), 'next_cursor'],
});
// The kill switch: one kill with its enforcement coverage, then engage, acknowledge and re-enable.
export const kill = defineCall<{ id: string }, KillView>({
  id: 'kills.get', method: 'GET', path: '/v1/kill/{id}',
  fields: [...KILL_FIELDS, 'enforced_at', 'enforced_at.point', 'enforced_at.applies', 'enforced_at.status', 'enforced_at.last_poll_at'],
});
export const killEngage = defineCall<Empty, { id: string; scope: KillScope; scope_id: string; created_at: string }>({
  id: 'kills.engage', method: 'POST', path: '/v1/kill',
  fields: ['id', 'tenant_id', 'scope', 'scope_id', 'reason', 'expires_at', 'actor_principal_id', 'created_at', 'agent_id'],
});
export const killAck = defineCall<{ id: string }, KillView>({
  id: 'kills.ack', method: 'POST', path: '/v1/kill/{id}/ack', fields: KILL_FIELDS,
});
export const killReenable = defineCall<{ id: string }, KillView>({
  id: 'kills.reenable', method: 'POST', path: '/v1/kill/{id}/reenable', fields: KILL_FIELDS,
});

// Audit: the decision log, the audit trail, verdict signatures, replay and the compliance report.
export type DecisionOutcome = 'allowed' | 'denied' | 'failed' | 'flagged' | 'steered';
export type PolicyDecisionView = {
  id: string; at: string; outcome: DecisionOutcome; stage: string; reason: string; reasons: string[]; capability: string;
  tool_version: number | null; environment: string; dry_run: boolean; principal_type: 'agent' | 'user' | 'service';
  agent_id: string | null; agent_name: string | null; agent_version_id: string | null; agent_run_id: string | null;
  action_id: string | null; risk_score: number | null; risk_decision: 'allow' | 'step_up' | 'approve' | 'deny' | null;
  policy_bundle: string; delegation_id: string | null; approval_id: string | null; kill_id: string | null; request_id: string;
  trace_id: string | null; audit_event_id: string; alternative_tool: string | null;
  injection: { score: number; origin: 'tool_output' | 'web' | 'file'; signal: string | null } | null;
};
export type PolicyDecisionDetail = Omit<PolicyDecisionView, 'injection'> & {
  injection: { score: number; origin: 'tool_output' | 'web' | 'file'; signal: string | null; method: 'heuristic' | 'heuristic+model' | null } | null;
  history: { seq: number; tool: string; outcome: DecisionOutcome; taint_labels: string[]; at: string; run_id: string | null }[];
  chain_diagnostics: {
    position: number; kind: 'root' | 'agent' | 'peer_call' | 'delegation' | 'source'; id?: string;
    result: 'ok' | 'is_agent' | 'not_live' | 'missing' | 'unknown' | 'mismatch' | 'suspended' | 'revoked' | 'expired' | 'not_yet_valid' | 'tier' | 'invalid';
    field?: 'caller_agent_id' | 'callee_agent_id' | 'root_principal_id' | 'capability' | 'environment' | 'chain_depth';
    have_tier?: 'untrusted' | 'internal' | 'prod-write'; need_tier?: 'untrusted' | 'internal' | 'prod-write';
  }[];
};
export type DecisionSummary = {
  from: string; to: string; group_by: ('capability' | 'reason' | 'outcome' | 'agent_id' | 'stage' | 'policy_bundle')[];
  groups: { keys: Record<string, string | null>; count: number; allowed: number; denied: number; first_at: string; last_at: string; agent_name: string | null }[];
  total: number; truncated: boolean;
};
const DECISION_FIELDS = ['id', 'at', 'outcome', 'stage', 'reason', 'reasons', 'capability', 'tool_version', 'environment', 'dry_run',
  'principal_type', 'agent_id', 'agent_name', 'agent_version_id', 'agent_run_id', 'action_id', 'risk_score', 'risk_decision', 'policy_bundle',
  'delegation_id', 'approval_id', 'kill_id', 'request_id', 'trace_id', 'audit_event_id', 'alternative_tool', 'injection', 'injection.score',
  'injection.origin', 'injection.signal'];
export const policyDecisions = defineCall<Empty, Page<PolicyDecisionView>>({
  id: 'policy_decisions.list', method: 'GET', path: '/v1/policy-decisions',
  fields: ['items', ...DECISION_FIELDS.map(field => `items.${field}`), 'next_cursor'],
});
export const policyDecisionSummary = defineCall<Empty, DecisionSummary>({
  id: 'policy_decisions.summary', method: 'GET', path: '/v1/policy-decisions/summary',
  fields: ['from', 'to', 'group_by', 'groups', 'groups.keys', 'groups.count', 'groups.allowed', 'groups.denied', 'groups.first_at',
    'groups.last_at', 'groups.agent_name', 'total', 'truncated'],
});
export const policyDecision = defineCall<{ id: string }, PolicyDecisionDetail>({
  id: 'policy_decisions.get', method: 'GET', path: '/v1/policy-decisions/{id}',
  fields: [...DECISION_FIELDS, 'injection.method', 'history', 'history.seq', 'history.tool', 'history.outcome', 'history.taint_labels',
    'history.at', 'history.run_id', 'chain_diagnostics', 'chain_diagnostics.position', 'chain_diagnostics.kind', 'chain_diagnostics.id',
    'chain_diagnostics.result', 'chain_diagnostics.field', 'chain_diagnostics.have_tier', 'chain_diagnostics.need_tier'],
});

export type AuditEventView = {
  sequence: number; id: string; occurred_at: string; actor: string; action: string; resource: string; outcome: string; request_id: string;
  trace_id: string; policy_bundle: string; previous_hash: string; event_hash: string;
};
export type AgentTrailView = {
  agent_id: string; from: string; to: string; retention_class: 'agent_trail'; retention_days: number; truncated: boolean;
  items: {
    sequence: number; id: string; occurred_at: string; action: string; resource: string; outcome: string; request_id?: string;
    trace_id?: string; previous_hash: string; event_hash: string; hash_verified: boolean; payload_redacted?: Record<string, unknown>;
  }[];
  archive_segments: { segment_index: number; object_key: string; sha256: string }[];
};
export const auditEvents = defineCall<Empty, { items: AuditEventView[]; next_cursor?: string }>({
  id: 'audit.events', method: 'GET', path: '/api/v1/audit-events',
  fields: ['items', 'items.sequence', 'items.id', 'items.occurred_at', 'items.actor', 'items.action', 'items.resource', 'items.outcome',
    'items.request_id', 'items.trace_id', 'items.policy_bundle', 'items.previous_hash', 'items.event_hash', 'next_cursor'],
});
export const agentTrail = defineCall<{ id: string }, AgentTrailView>({
  id: 'audit.agent_trail', method: 'GET', path: '/api/v1/agents/{id}/evidence-trail',
  fields: ['agent_id', 'from', 'to', 'retention_class', 'retention_days', 'truncated', 'items', 'items.sequence', 'items.id', 'items.occurred_at',
    'items.action', 'items.resource', 'items.outcome', 'items.request_id', 'items.trace_id', 'items.previous_hash', 'items.event_hash',
    'items.hash_verified', 'items.payload_redacted', 'archive_segments', 'archive_segments.segment_index', 'archive_segments.object_key',
    'archive_segments.sha256'],
});

export type VerdictVerifyView = {
  decision_id: string; valid: boolean; signed_at: string | null; key_id: string | null;
  reason: 'verified' | 'retired_key' | 'unsigned' | 'unknown_key' | 'key_expired' | 'invalid_signature' | 'verdict_key_unavailable'
    | 'verdict_v1_retired' | 'key_tenant_mismatch';
  verdict_version: 1 | 2 | null; stage_signed: boolean;
};
export type ReplayView = {
  decision_id: string; recorded: string | null; replayed: 'allow' | 'deny' | 'require_approval' | 'steer' | null; same: boolean;
  reason: string; policy: string | null; replayed_reasons: string[]; recorded_alternative: string | null; replayed_alternative: string | null;
  recorded_alternative_args: Record<string, unknown> | null; replayed_alternative_args: Record<string, unknown> | null;
  recorded_alternative_reason: string | null; replayed_alternative_reason: string | null; recorded_stage: string | null;
  stage_replayed: 'policy' | null; recorded_stage_signed: boolean | null;
};
export type PublicKeyView = {
  algorithm: 'ed25519'; key_id: string; public_key: string;
  keys: { algorithm: 'ed25519'; key_id: string; public_key: string; status: 'active' | 'retired'; not_after: string | null; tenant_id: string | null }[];
};
export const decisionVerify = defineCall<{ id: string }, VerdictVerifyView>({
  id: 'governance.decisions.verify', method: 'GET', path: '/v1/governance/decisions/{id}/verify',
  fields: ['decision_id', 'valid', 'signed_at', 'key_id', 'reason', 'verdict_version', 'stage_signed'],
});
export const decisionReplay = defineCall<{ id: string }, ReplayView>({
  id: 'governance.decisions.replay', method: 'POST', path: '/v1/governance/decisions/{id}/replay',
  fields: ['decision_id', 'recorded', 'replayed', 'same', 'reason', 'policy', 'replayed_reasons', 'recorded_alternative', 'replayed_alternative',
    'recorded_alternative_args', 'replayed_alternative_args', 'recorded_alternative_reason', 'replayed_alternative_reason', 'recorded_stage',
    'stage_replayed', 'recorded_stage_signed'],
});
export const verdictPublicKey = defineCall<Empty, PublicKeyView>({
  id: 'governance.verdicts.public_key', method: 'GET', path: '/v1/governance/verdicts/public-key',
  fields: ['algorithm', 'key_id', 'public_key', 'keys', 'keys.algorithm', 'keys.key_id', 'keys.public_key', 'keys.status', 'keys.not_after',
    'keys.tenant_id'],
});

export type ComplianceReport = {
  version: 'compliance-report/v1'; tenant_id: string; window: { from: string; to: string };
  decisions: { total: number; by_outcome: Record<string, number> };
  approvals: { granted: number; refused: number; expired: number };
  kill_events: { total: number; by_scope: Record<string, number> };
  attestation_failures: number;
  audit_chain: {
    ok: boolean; events: number; truncated: boolean; rows_checked: number; cap: number; head_hash?: string; broken_at_sequence?: number;
    reason?: string;
  };
  evidence_index: { source: string; source_sha256: string; rows: unknown[] };
  manifest_sha256: string;
  signature: { key_id: string; algorithm: 'ed25519'; value: string } | null;
};
export type ReportVerifyView = {
  valid: boolean; key_id: string;
  reason: 'verified' | 'retired_key' | 'unsigned' | 'manifest_mismatch' | 'tenant_mismatch' | 'unknown_key' | 'key_expired'
    | 'invalid_signature' | 'invalid_body';
};
export const complianceReport = defineCall<Empty, ComplianceReport>({
  id: 'compliance.report', method: 'GET', path: '/v1/compliance/report',
  fields: ['version', 'tenant_id', 'window', 'window.from', 'window.to', 'decisions', 'decisions.total', 'decisions.by_outcome', 'approvals',
    'approvals.granted', 'approvals.refused', 'approvals.expired', 'kill_events', 'kill_events.total', 'kill_events.by_scope',
    'attestation_failures', 'audit_chain', 'audit_chain.ok', 'audit_chain.events', 'audit_chain.truncated', 'audit_chain.rows_checked',
    'audit_chain.cap', 'audit_chain.head_hash', 'audit_chain.broken_at_sequence', 'audit_chain.reason', 'evidence_index',
    'evidence_index.source', 'evidence_index.source_sha256', 'evidence_index.rows', 'manifest_sha256', 'signature', 'signature.key_id',
    'signature.algorithm', 'signature.value'],
});
export const complianceVerify = defineCall<Empty, ReportVerifyView>({
  id: 'compliance.verify', method: 'POST', path: '/v1/compliance/report/verify', fields: ['valid', 'key_id', 'reason'],
});

// Policy Studio: templates, drafts with their last test run, published versions, and the writes. The audit replay
// reads the two lists as well, through the narrow views it names.
export type TemplateView = { id: string; title: string; description: string; version: number; digest: string };
export type TestCase = { name: string; input: Record<string, unknown>; expected_outcome: 'allow' | 'deny' | 'require_approval'; expected_reason?: string };
export type TestRunView = {
  passed: boolean; ran_at: string; content_digest: string; cases_digest: string; current: boolean;
  template_tests: { name: string; outcome: 'pass' | 'fail' | 'error' | 'timeout' }[];
  cases: { name: string; status: 'passed' | 'failed' | 'not_run'; expected_outcome: string; expected_reason?: string;
    actual: { outcome: string; reasons: string[]; obligations: string[] } | null }[];
  template_failed: number; cases_failed: number; timed_out: boolean; source: 'cases' | 'run'; run_id?: string;
  replay?: { totals: { decisions: number; same: number; different: number; not_evaluated: number }; timed_out: boolean };
};
export type DraftView = {
  id: string; template_id: string; template_digest: string; overlay: Record<string, unknown>; overlay_digest: string; content_digest: string;
  test_cases: TestCase[]; cases_digest: string; test_run: TestRunView | null; base_version: number; source_version: number;
  state: 'draft' | 'proposed' | 'published'; change_request_id: string | null; published_version: number | null; publish_failure: string | null;
  can_propose: boolean; document: { title: string; status: string } | null; revision: number; created_by: string; updated_by: string;
  created_at: string; updated_at: string;
};
export type VersionView = {
  version: number; template_id: string; template_digest: string; overlay?: Record<string, unknown>; overlay_unreadable?: boolean;
  overlay_digest: string; content_digest: string; signing_key_id: string; signature: string;
  signature_status?: 'verified' | 'invalid' | 'unknown_key' | 'not_configured'; change_request_id: string; draft_id: string;
  source_version: number | null; published_at: string; published_by: string; approved_by: string; current: boolean;
};
type DiffSide = { version: number; draft_id: string | null; template_id: string; template_digest: string; content_digest: string; signature_status?: string };
export type PolicyDiffView = {
  from: DiffSide; to: DiffSide; identical: boolean; template_changed: boolean; summary: string;
  sections: { property: string; kind: 'keyed' | 'set' | 'value'; key_fields?: string[]; added: unknown[]; removed: unknown[];
    changed: { key: unknown; from: unknown; to: unknown }[] }[];
};
export type PolicyVersionView = Pick<VersionView, 'version' | 'published_at' | 'current'>;
export type PolicyDraftView = Pick<DraftView, 'id' | 'state' | 'template_id' | 'base_version' | 'revision' | 'updated_at'>;
const DRAFT_FIELDS = ['id', 'template_id', 'template_digest', 'overlay', 'overlay_digest', 'content_digest', 'test_cases', 'test_cases.name',
  'test_cases.input', 'test_cases.expected_outcome', 'test_cases.expected_reason', 'cases_digest', 'test_run', 'base_version', 'source_version',
  'state', 'change_request_id', 'published_version', 'publish_failure', 'can_propose', 'document', 'revision', 'created_by', 'updated_by',
  'created_at', 'updated_at'];
const VERSION_FIELDS = ['version', 'template_id', 'template_digest', 'overlay_digest', 'content_digest', 'signing_key_id', 'signature',
  'change_request_id', 'draft_id', 'source_version', 'published_at', 'published_by', 'approved_by', 'current'];
const DIFF_SIDE = ['version', 'draft_id', 'template_id', 'template_digest', 'content_digest', 'signature_status'];
const DIFF_FIELDS = ['from', ...DIFF_SIDE.map(field => `from.${field}`), 'to', ...DIFF_SIDE.map(field => `to.${field}`), 'identical',
  'template_changed', 'sections', 'sections.property', 'sections.kind', 'sections.key_fields', 'sections.added', 'sections.removed',
  'sections.changed', 'sections.changed.key', 'sections.changed.from', 'sections.changed.to', 'summary'];
type DraftCreated = { id: string };
type Filed = { id: string; state: DraftView['state']; change_request_id: string | null };
export const policyTemplates = defineCall<Empty, { items: TemplateView[] }>({
  id: 'policy.templates.list', method: 'GET', path: '/v1/policy/templates',
  fields: ['items', 'items.id', 'items.title', 'items.description', 'items.version', 'items.digest'],
});
export const policyTemplate = defineCall<{ id: string }, TemplateView>({
  id: 'policy.templates.get', method: 'GET', path: '/v1/policy/templates/{id}', fields: ['id', 'title', 'description', 'version', 'digest'],
});
export const policyDrafts = defineCall<Empty, { items: DraftView[] }>({
  id: 'policy.drafts.list', method: 'GET', path: '/v1/policy/drafts', fields: ['items', ...DRAFT_FIELDS.map(field => `items.${field}`)],
});
export const policyDraft = defineCall<{ id: string }, DraftView>({
  id: 'policy.drafts.get', method: 'GET', path: '/v1/policy/drafts/{id}', fields: [...DRAFT_FIELDS],
});
export const createPolicyDraft = defineCall<Empty, DraftCreated>({
  id: 'policy.drafts.create', method: 'POST', path: '/v1/policy/drafts', fields: ['id'],
});
export const policyDraftFromDocument = defineCall<Empty, DraftCreated>({
  id: 'policy.drafts.from_document', method: 'POST', path: '/v1/policy/drafts/from-document', fields: ['id'],
});
export const updatePolicyDraft = defineCall<{ id: string }, DraftView>({
  id: 'policy.drafts.update', method: 'PUT', path: '/v1/policy/drafts/{id}', fields: [...DRAFT_FIELDS],
});
export const deletePolicyDraft = defineCall<{ id: string }, null>({
  id: 'policy.drafts.delete', method: 'DELETE', path: '/v1/policy/drafts/{id}', fields: [],
});
export const policyDraftDiff = defineCall<{ id: string }, PolicyDiffView>({
  id: 'policy.drafts.diff', method: 'GET', path: '/v1/policy/drafts/{id}/diff', fields: [...DIFF_FIELDS],
});
export const testPolicyDraft = defineCall<{ id: string }, DraftView>({
  id: 'policy.drafts.test', method: 'POST', path: '/v1/policy/drafts/{id}/test', fields: [...DRAFT_FIELDS],
});
export const testPolicyDraftWithRun = defineCall<{ id: string }, DraftView>({
  id: 'policy.drafts.testruns', method: 'POST', path: '/v1/policy/drafts/{id}/testruns', fields: [...DRAFT_FIELDS],
});
export const proposePolicyDraft = defineCall<{ id: string }, Filed>({
  id: 'policy.drafts.propose', method: 'POST', path: '/v1/policy/drafts/{id}/propose', fields: ['id', 'state', 'change_request_id'],
});
export const reopenPolicyDraft = defineCall<{ id: string }, Filed>({
  id: 'policy.drafts.reopen', method: 'POST', path: '/v1/policy/drafts/{id}/reopen', fields: ['id', 'state', 'change_request_id'],
});
export const policyVersions = defineCall<Empty, { items: VersionView[] }>({
  id: 'policy.versions.list', method: 'GET', path: '/v1/policy/versions', fields: ['items', ...VERSION_FIELDS.map(field => `items.${field}`)],
});
export const currentPolicyVersion = defineCall<Empty, { source: 'tenant' | 'platform_default'; version: VersionView | null }>({
  id: 'policy.versions.current', method: 'GET', path: '/v1/policy/versions/current', fields: ['source', 'version'],
});
export const policyVersion = defineCall<{ n: string }, VersionView>({
  id: 'policy.versions.get', method: 'GET', path: '/v1/policy/versions/{n}',
  fields: [...VERSION_FIELDS, 'overlay', 'overlay_unreadable', 'signature_status'],
});
export const policyVersionDiff = defineCall<{ a: string; b: string }, PolicyDiffView>({
  id: 'policy.versions.diff', method: 'GET', path: '/v1/policy/versions/{a}/diff/{b}', fields: [...DIFF_FIELDS],
});
export const rollbackPolicyVersion = defineCall<{ n: string }, Filed>({
  id: 'policy.versions.rollback', method: 'POST', path: '/v1/policy/versions/{n}/rollback', fields: ['id', 'state', 'change_request_id'],
});
export const principals = defineCall<Empty, Page<{ principal_id: string; user_name?: string; display_name: string }>>({
  id: 'principals.list', method: 'GET', path: '/v1/principals',
  fields: ['items', 'items.principal_id', 'items.user_name', 'items.display_name', 'next_cursor'],
});
export const identityPerson = defineCall<{ id: string }, {
  principal_id: string; display_name: string; user_name: string; groups: { principal_id: string; display_name: string }[];
  mapped_role: string | null; mapped_role_basis: 'bootstrap_group' | 'mapping' | 'none';
}>({
  id: 'identity.person', method: 'GET', path: '/v1/identity/people/{id}',
  fields: ['principal_id', 'display_name', 'user_name', 'groups', 'groups.principal_id', 'groups.display_name', 'mapped_role', 'mapped_role_basis'],
});
export const principalSessions = defineCall<{ id: string }, { items: {
  ref: string; created_at: string; last_seen_at: string; idle_expires_at: string; absolute_expires_at: string; browser: string;
}[] }>({
  id: 'principals.sessions', method: 'GET', path: '/v1/principals/{id}/sessions',
  fields: ['items', 'items.ref', 'items.created_at', 'items.last_seen_at', 'items.idle_expires_at', 'items.absolute_expires_at', 'items.browser'],
});
export const revokePrincipalSessions = defineCall<{ id: string }, { revoked: number }>({
  id: 'principals.sessions.revoke', method: 'POST', path: '/v1/principals/{id}/sessions/revoke', fields: ['revoked'],
});
export const roleBindings = defineCall<Empty, Page<{
  id: string; subject: { kind: 'principal' | 'group'; id: string }; scope: { kind: 'agent_set'; owner_group_id: string }; created_at: string;
}>>({
  id: 'rbac.role_bindings.list', method: 'GET', path: '/v1/rbac/role-bindings',
  fields: ['items', 'items.id', 'items.subject', 'items.subject.kind', 'items.subject.id', 'items.scope', 'items.scope.owner_group_id', 'items.created_at', 'next_cursor'],
});
export const createRoleBinding = defineCall<Empty, unknown>({
  id: 'rbac.role_bindings.create', method: 'POST', path: '/v1/rbac/role-bindings', fields: [],
});
export const revokeRoleBinding = defineCall<{ id: string }, null>({
  id: 'rbac.role_bindings.revoke', method: 'DELETE', path: '/v1/rbac/role-bindings/{id}', fields: [],
});

type A2aEnvironment = 'local' | 'ci' | 'staging' | 'prod-saas' | 'dedicated' | 'hybrid-control' | 'hybrid-dp' | 'airgap';
type TrustTier = 'untrusted' | 'internal' | 'prod-write';
export type PeerCallView = {
  id: string; tenant_id: string; caller_agent_id: string; callee_agent_id: string; root_principal_id: string;
  capability: string; environment: A2aEnvironment; trust_tier: TrustTier; chain_depth: number;
  state: 'active' | 'suspended' | 'revoked'; created_at: string; expires_at: string; revoked_at?: string; suspended_at?: string;
  source_kind: 'delegation' | 'peer_call'; source_id: string;
};
export type CoverageView = {
  total: number; enforce: number; observe: number; unknown: number; enforce_percent: number | null;
  items: { peer_call_id: string; caller_agent_id: string; callee_agent_id: string; capability: string; environment: A2aEnvironment; trust_tier: TrustTier; chain_depth: number; mode: 'enforce' | 'observe' | 'unknown'; coverage_percent: number | null }[];
};
const PEER_CALL_FIELDS = ['id', 'tenant_id', 'caller_agent_id', 'callee_agent_id', 'root_principal_id', 'capability',
  'environment', 'trust_tier', 'chain_depth', 'state', 'created_at', 'expires_at', 'revoked_at', 'suspended_at', 'source_kind', 'source_id'];
export const peerCalls = defineCall<Empty, { items: PeerCallView[] }>({
  id: 'a2a.peer_calls.list', method: 'GET', path: '/v1/a2a/peer-calls',
  fields: ['items', ...PEER_CALL_FIELDS.map(field => `items.${field}`)],
});
export const peerCall = defineCall<{ id: string }, PeerCallView>({
  id: 'a2a.peer_calls.get', method: 'GET', path: '/v1/a2a/peer-calls/{id}', fields: PEER_CALL_FIELDS,
});
export const peerCallRevoke = defineCall<{ id: string }, unknown>({
  id: 'a2a.peer_calls.revoke', method: 'POST',
  path: '/v1/a2a/peer-calls/{id}/revoke', fields: [],
});
export const a2aCoverage = defineCall<Empty, CoverageView>({
  id: 'a2a.coverage', method: 'GET', path: '/v1/a2a/coverage',
  fields: ['total', 'enforce', 'observe', 'unknown', 'enforce_percent', 'items', 'items.peer_call_id', 'items.caller_agent_id',
    'items.callee_agent_id', 'items.capability', 'items.environment', 'items.trust_tier', 'items.chain_depth', 'items.mode', 'items.coverage_percent'],
});

// Delegations: a person's authority granted to an agent, and the peer calls its grantor makes from one.
type DelegationEnvironment = 'local' | 'ci' | 'staging' | 'prod-saas' | 'dedicated' | 'hybrid-control' | 'hybrid-dp';
export type DelegationView = {
  id: string; tenant_id: string; grantor_principal_id: string; grantee_principal_id: string; parent_delegation_id?: string;
  capabilities: string[]; environments: DelegationEnvironment[]; not_before: string; expires_at: string; chain_depth: number;
  sponsor_principal_id: string; state: 'active' | 'revoked'; created_at: string; sponsor_status: 'ok' | 'orphan';
};
const DELEGATION_FIELDS = ['id', 'tenant_id', 'grantor_principal_id', 'grantee_principal_id', 'parent_delegation_id', 'capabilities',
  'environments', 'not_before', 'expires_at', 'chain_depth', 'sponsor_principal_id', 'state', 'created_at', 'sponsor_status'];
export const delegations = defineCall<Empty, { items: DelegationView[] }>({
  id: 'delegations.list', method: 'GET', path: '/v1/delegations', fields: ['items', ...DELEGATION_FIELDS.map(field => `items.${field}`)],
});
export const delegation = defineCall<{ id: string }, DelegationView>({
  id: 'delegations.get', method: 'GET', path: '/v1/delegations/{id}', fields: [...DELEGATION_FIELDS],
});
export const delegationCreate = defineCall<Empty, DelegationView>({
  id: 'delegations.create', method: 'POST', path: '/v1/delegations', fields: ['id', 'state'],
});
export const delegationRevoke = defineCall<{ id: string }, DelegationView>({
  id: 'delegations.revoke', method: 'POST', path: '/v1/delegations/{id}/revoke', fields: ['id', 'state'],
});
export const peerCallCreate = defineCall<Empty, PeerCallView>({
  id: 'a2a.peer_calls.create', method: 'POST', path: '/v1/a2a/peer-calls', fields: ['id'],
});

type AgentMode = 'hosted' | 'attached' | 'protocol' | 'external' | 'discovered';
export type AgentView = {
  id: string; tenant_id: string; name: string; origin: AgentMode; attachment_mode: AgentMode;
  control_mode: 'observe' | 'enforce'; observation_traces: 'off' | 'optional' | 'required';
  sponsor_principal_id: string; qualify_eligible: boolean; state: 'active' | 'suspended_pending_sponsor';
  sponsor_grace_until?: string;
  connector_kind?: 'cloud_agent' | 'unusual_sa' | 'mcp_list' | 'http_inventory' | 'aws_agent_registry' | 'google_agent_registry';
  region?: string; account?: string; version: number; created_at: string; updated_at: string;
};
export type AgentVersionView = {
  id: string; agent_id: string; ordinal: number; artifact_digest: string; config_digest: string;
  model_digest?: string; prompt_digest?: string; tool_digest?: string; policy_digest?: string; created_at: string;
};
export type RunView = {
  id: string; agent_id: string; agent_name: string; agent_version_id: string; agent_version_ordinal: number;
  purpose: string; environment: 'local' | 'ci' | 'staging' | 'prod-saas' | 'dedicated' | 'hybrid-control' | 'hybrid-dp' | 'airgap';
  state: 'running' | 'succeeded' | 'failed' | 'cancelled' | 'taint_lost';
  started_at: string; ended_at: string | null; attached: boolean;
};

export const agents = defineCall<Empty, { items: AgentView[] }>({
  id: 'agents.list', method: 'GET', path: '/v1/agents',
  fields: ['items', 'items.id', 'items.name', 'items.sponsor_principal_id', 'items.tenant_id', 'items.origin', 'items.attachment_mode',
    'items.control_mode', 'items.observation_traces', 'items.qualify_eligible', 'items.state', 'items.sponsor_grace_until',
    'items.connector_kind', 'items.region', 'items.account', 'items.version', 'items.created_at', 'items.updated_at'],
});
export const agent = defineCall<{ id: string }, AgentView>({
  id: 'agents.get', method: 'GET', path: '/v1/agents/{id}',
  fields: ['id', 'tenant_id', 'name', 'origin', 'attachment_mode', 'control_mode', 'observation_traces', 'sponsor_principal_id',
    'qualify_eligible', 'state', 'sponsor_grace_until', 'version', 'created_at', 'updated_at'],
});
// A run's detail: its timeline, its tree, its own read with its lineage, and the two writes.
export type RunTotals = { tool_calls: number; allowed: number; denied: number; approvals: number; model_calls: number; cost_micros: number };
export type TimelineEvent = {
  id: string; at: string; kind: string; outcome: string | null; reason: string | null; capability: string | null;
  risk_score: number | null; approval_id: string | null; kill_id: string | null; request_id: string | null;
};
export type TimelineView = { run: RunView; events: TimelineEvent[]; totals: RunTotals; truncated: boolean };
export type RunTreeNode = {
  id: string; agent_id: string; agent_name: string; agent_version_ordinal: number; state: RunView['state'];
  parent_run_id: string | null; peer_call_state: 'active' | 'suspended' | 'revoked' | 'expired' | null; depth: number | null;
  taint_labels: string[];
};
export type RunTreeView = { root_run_id: string; nodes: RunTreeNode[]; truncated: boolean };
const RUN_VIEW_FIELDS = ['id', 'agent_id', 'agent_name', 'agent_version_id', 'agent_version_ordinal', 'purpose', 'environment',
  'state', 'started_at', 'ended_at', 'attached'];

export const agentRunTimeline = defineCall<{ run: string }, TimelineView>({
  id: 'agent_runs.timeline', method: 'GET', path: '/v1/agent-runs/{run}/timeline',
  fields: ['run', ...RUN_VIEW_FIELDS.map(field => `run.${field}`), 'events', 'events.id', 'events.at', 'events.kind', 'events.outcome',
    'events.reason', 'events.capability', 'events.risk_score', 'events.approval_id', 'events.kill_id', 'events.request_id', 'totals',
    'totals.tool_calls', 'totals.allowed', 'totals.denied', 'totals.approvals', 'totals.model_calls', 'totals.cost_micros', 'truncated'],
});
export const agentRunTree = defineCall<{ root: string }, RunTreeView>({
  id: 'agent_runs.tree', method: 'GET', path: '/v1/agent-runs/{root}/tree',
  fields: ['root_run_id', 'nodes', 'nodes.id', 'nodes.agent_id', 'nodes.agent_name', 'nodes.agent_version_ordinal', 'nodes.state',
    'nodes.parent_run_id', 'nodes.peer_call_state', 'nodes.depth', 'nodes.taint_labels', 'truncated'],
});
export const agentRun = defineCall<{ id: string; run: string }, { id: string; state: string; parent_run_id?: string; root_run_id?: string }>({
  id: 'agents.run', method: 'GET', path: '/v1/agents/{id}/runs/{run}', fields: ['id', 'state', 'parent_run_id', 'root_run_id'],
});
export const endAgentRun = defineCall<{ id: string; run: string }, RunView>({
  id: 'agents.runs.end', method: 'POST', path: '/v1/agents/{id}/runs/{run}/end', fields: RUN_VIEW_FIELDS,
});
export const resumeAgentRun = defineCall<{ id: string; run: string }, RunView>({
  id: 'agents.runs.taint_resume', method: 'POST', path: '/v1/agents/{id}/runs/{run}/taint-resume', fields: RUN_VIEW_FIELDS,
});
export const agentVersions = defineCall<{ id: string }, { items: AgentVersionView[] }>({
  id: 'agents.versions', method: 'GET', path: '/v1/agents/{id}/versions',
  fields: ['items', 'items.id', 'items.agent_id', 'items.ordinal', 'items.artifact_digest', 'items.config_digest',
    'items.model_digest', 'items.prompt_digest', 'items.tool_digest', 'items.policy_digest', 'items.created_at'],
});
export const agentRuns = defineCall<Empty, Page<RunView>>({
  id: 'agent_runs.list', method: 'GET', path: '/v1/agent-runs',
  fields: ['items', 'items.id', 'items.agent_id', 'items.agent_name', 'items.agent_version_id', 'items.agent_version_ordinal',
    'items.purpose', 'items.environment', 'items.state', 'items.started_at', 'items.ended_at', 'items.attached', 'next_cursor'],
});
export const agentTrust = defineCall<{ agent_id: string }, {
  agent_id: string; trust_score: number; revision: number; updated_at: string; proposed_by: string; approved_by: string;
}>({
  id: 'risk.context.agent', method: 'GET', path: '/v1/risk/context/agents/{agent_id}',
  fields: ['agent_id', 'trust_score', 'revision', 'updated_at', 'proposed_by', 'approved_by'],
});
export const updateAgent = defineCall<{ id: string }, unknown>({
  id: 'agents.update', method: 'PATCH', path: '/v1/agents/{id}', fields: [],
});

// Context access: source access lists and destinations.
export type AclView = {
  tenant_id: string; source_id: string; allow_principals: string[]; allow_purposes: string[];
  max_classification: 'public' | 'internal' | 'confidential' | 'secret'; allow_regions: string[]; injection_threshold: number;
  on_injection: 'deny' | 'quarantine' | 'label'; version: number; policy_digest: string; updated_at: string;
};
const ACL_FIELDS = ['tenant_id', 'source_id', 'allow_principals', 'allow_purposes', 'max_classification', 'allow_regions',
  'injection_threshold', 'on_injection', 'version', 'policy_digest', 'updated_at'];
export const contextSources = defineCall<Empty, Page<AclView>>({
  id: 'context.sources.list', method: 'GET', path: '/v1/context/sources', fields: ['items', ...ACL_FIELDS.map(field => `items.${field}`), 'next_cursor'],
});
export const contextAcl = defineCall<{ source_id: string }, AclView>({
  id: 'context.acl.get', method: 'GET', path: '/v1/context/sources/{source_id}/acl', fields: ACL_FIELDS,
});
export const contextAclPut = defineCall<{ source_id: string }, AclView>({
  id: 'context.acl.put', method: 'PUT', path: '/v1/context/sources/{source_id}/acl', fields: ACL_FIELDS,
});
export type DestinationView = { destination_ref: string; kind: 'model' | 'tool'; id: string; visibility: 'public' | 'private'; version: number; updated_at: string };
const DESTINATION_FIELDS = ['destination_ref', 'kind', 'id', 'visibility', 'version', 'updated_at'];
export const contextDestinations = defineCall<Empty, Page<DestinationView>>({
  id: 'context.destinations.list', method: 'GET', path: '/v1/context/destinations',
  fields: ['items', ...DESTINATION_FIELDS.map(field => `items.${field}`), 'next_cursor'],
});
export const contextDestinationPut = defineCall<Empty, DestinationView>({
  id: 'context.destinations.put', method: 'PUT', path: '/v1/context/destinations', fields: DESTINATION_FIELDS,
});

// Marketplace: the catalogue and pending listings, approve and clone.
export type ListingView = {
  id: string; tenant_id: string; kind: 'agent' | 'composite'; agent_id: string; agent_version_id: string; artifact_digest: string;
  config_digest: string; origin: 'hosted' | 'attached' | 'protocol' | 'external'; attachment_mode: 'hosted' | 'attached' | 'protocol' | 'external';
  control_mode: 'observe' | 'enforce'; observation_traces: 'off' | 'optional' | 'required'; sbom_digest: string | null; signature: string | null;
  signing_key_id: string | null; components: { listing_id: string; artifact_digest: string }[]; state: 'pending' | 'approved';
  signed_statement: string; created_at: string; approved_at: string | null;
};
const LISTING_FIELDS = ['id', 'tenant_id', 'kind', 'agent_id', 'agent_version_id', 'artifact_digest', 'config_digest', 'origin', 'attachment_mode',
  'control_mode', 'observation_traces', 'sbom_digest', 'signature', 'signing_key_id', 'components', 'components.listing_id',
  'components.artifact_digest', 'state', 'signed_statement', 'created_at', 'approved_at'];
export const marketplaceListings = defineCall<Empty, { items: ListingView[] }>({
  id: 'marketplace.listings.list', method: 'GET', path: '/v1/marketplace/listings', fields: ['items', ...LISTING_FIELDS.map(field => `items.${field}`)],
});
export const marketplaceListing = defineCall<{ id: string }, ListingView>({
  id: 'marketplace.listings.get', method: 'GET', path: '/v1/marketplace/listings/{id}', fields: LISTING_FIELDS,
});
export const marketplaceApprove = defineCall<{ id: string }, ListingView>({
  id: 'marketplace.listings.approve', method: 'POST', path: '/v1/marketplace/listings/{id}/approve', fields: LISTING_FIELDS,
});
export type CloneView = {
  id: string; tenant_id: string; listing_id: string; agent_id: string; agent_version_id: string; artifact_digest: string; config_digest: string;
  state: 'completed'; created_at: string; completed_at: string;
};
export const marketplaceClone = defineCall<{ id: string }, CloneView>({
  id: 'marketplace.listings.clone', method: 'POST', path: '/v1/marketplace/listings/{id}/clone',
  fields: ['id', 'tenant_id', 'listing_id', 'agent_id', 'agent_version_id', 'artifact_digest', 'config_digest', 'state', 'created_at', 'completed_at'],
});

// The agent sponsor policy: the grace period of an agent whose sponsor has left.
export type SponsorPolicyView = { grace_period_hours: number; source: 'default' | 'tenant'; version?: number; updated_at?: string };
const SPONSOR_POLICY_FIELDS = ['grace_period_hours', 'source', 'version', 'updated_at'];
export const sponsorPolicy = defineCall<Empty, SponsorPolicyView>({
  id: 'agents.sponsor_policy.get', method: 'GET', path: '/v1/agent-sponsor-policy', fields: SPONSOR_POLICY_FIELDS,
});
export const sponsorPolicyPut = defineCall<Empty, SponsorPolicyView>({
  id: 'agents.sponsor_policy.put', method: 'PUT', path: '/v1/agent-sponsor-policy', fields: SPONSOR_POLICY_FIELDS,
});

// Tools, their immutable versions, and the MCP servers they bind to.
export type BaseRisk = 'low' | 'medium' | 'high';
export type Reversibility = 'reversible' | 'compensable' | 'irreversible';
export type ClassificationState = 'legacy' | 'declared' | 'pending_classification' | 'approved';
export type OutputClassification = 'public' | 'internal' | 'confidential' | 'secret';
/** `version` is the number a change sends back as If-Match. */
export type ToolView = {
  tenant_id: string; name: string; description: string; mcp_server_ref: string | null; version: number; created_at: string; updated_at: string;
};
export type ToolAttributesView = {
  state: 'unset' | 'approved'; output_classification: OutputClassification; reads_private_data: boolean; ingests_untrusted_content: boolean;
  external_egress: boolean; output_schema: Record<string, unknown> | null; revision: number; change_request_id: string | null;
  approved_by: string | null; approved_at: string | null;
};
export type McpDefinitionView = {
  server: string; name: string; definition: Record<string, unknown>; digest: string;
  quarantine: { observed_digest: string | null; quarantined_at: string } | null;
  injection: {
    score: number; signals: string[]; flagged: boolean; scored_at: string | null;
    model: { status: 'scored' | 'unusable' | 'unavailable' | 'not_entitled'; classifier: string | null; score: number | null } | null;
  };
};
export type ToolVersionView = {
  tenant_id: string; name: string; ordinal: number; description: string | null; json_schema: Record<string, unknown>; base_risk: BaseRisk;
  reversibility: Reversibility; environments: DelegationEnvironment[]; classification: ClassificationState; classified_by: string | null;
  approved_by: string | null; classification_change_request_id: string | null; output_attributes: ToolAttributesView;
  mcp_definition?: McpDefinitionView | null; created_at: string;
};
/** `endpoint_ref` is an opaque scheme:name reference the operator resolves, never an address. */
export type McpServerView = { tenant_id: string; name: string; endpoint_ref: string; declared_tools: string[]; created_at: string };
const TOOL_FIELDS = ['tenant_id', 'name', 'description', 'mcp_server_ref', 'version', 'created_at', 'updated_at'];
const TOOL_VERSION_FIELDS = ['tenant_id', 'name', 'ordinal', 'description', 'json_schema', 'base_risk', 'reversibility', 'environments',
  'classification', 'classified_by', 'approved_by', 'classification_change_request_id', 'output_attributes', 'output_attributes.state',
  'output_attributes.output_classification', 'output_attributes.reads_private_data', 'output_attributes.ingests_untrusted_content',
  'output_attributes.external_egress', 'output_attributes.output_schema', 'output_attributes.revision', 'output_attributes.change_request_id',
  'output_attributes.approved_by', 'output_attributes.approved_at', 'mcp_definition', 'mcp_definition.server', 'mcp_definition.name',
  'mcp_definition.definition', 'mcp_definition.digest', 'mcp_definition.quarantine', 'mcp_definition.quarantine.observed_digest',
  'mcp_definition.quarantine.quarantined_at', 'mcp_definition.injection', 'mcp_definition.injection.score', 'mcp_definition.injection.signals',
  'mcp_definition.injection.flagged', 'mcp_definition.injection.scored_at', 'mcp_definition.injection.model',
  'mcp_definition.injection.model.status', 'mcp_definition.injection.model.classifier', 'mcp_definition.injection.model.score', 'created_at'];
const MCP_SERVER_FIELDS = ['tenant_id', 'name', 'endpoint_ref', 'declared_tools', 'created_at'];
export const tools = defineCall<Empty, { items: ToolView[] }>({
  id: 'tools.list', method: 'GET', path: '/v1/tools', fields: ['items', ...TOOL_FIELDS.map(field => `items.${field}`)],
});
export const tool = defineCall<{ name: string }, ToolView>({
  id: 'tools.get', method: 'GET', path: '/v1/tools/{name}', fields: [...TOOL_FIELDS],
});
export const createTool = defineCall<Empty, ToolView>({
  id: 'tools.create', method: 'POST', path: '/v1/tools', fields: [...TOOL_FIELDS],
});
export const updateTool = defineCall<{ name: string }, ToolView>({
  id: 'tools.update', method: 'PATCH', path: '/v1/tools/{name}', fields: [...TOOL_FIELDS],
});
export const deleteTool = defineCall<{ name: string }, null>({
  id: 'tools.delete', method: 'DELETE', path: '/v1/tools/{name}', fields: [],
});
export const toolVersions = defineCall<{ name: string }, { items: ToolVersionView[] }>({
  id: 'tools.versions.list', method: 'GET', path: '/v1/tools/{name}/versions',
  fields: ['items', ...TOOL_VERSION_FIELDS.map(field => `items.${field}`)],
});
export const toolVersion = defineCall<{ name: string; ordinal: number }, ToolVersionView>({
  id: 'tools.versions.get', method: 'GET', path: '/v1/tools/{name}/versions/{ordinal}', fields: [...TOOL_VERSION_FIELDS],
});
export const createToolVersion = defineCall<{ name: string }, ToolVersionView>({
  id: 'tools.versions.create', method: 'POST', path: '/v1/tools/{name}/versions', fields: [...TOOL_VERSION_FIELDS],
});
export const validateToolArgs = defineCall<{ name: string; ordinal: number }, { valid: true }>({
  id: 'tools.versions.validate_args', method: 'POST', path: '/v1/tools/{name}/versions/{ordinal}/validate-args', fields: ['valid'],
});
export const mcpServers = defineCall<Empty, { items: McpServerView[] }>({
  id: 'mcp_servers.list', method: 'GET', path: '/v1/mcp-servers', fields: ['items', ...MCP_SERVER_FIELDS.map(field => `items.${field}`)],
});
export const mcpServer = defineCall<{ name: string }, McpServerView>({
  id: 'mcp_servers.get', method: 'GET', path: '/v1/mcp-servers/{name}', fields: [...MCP_SERVER_FIELDS],
});
export const createMcpServer = defineCall<Empty, McpServerView>({
  id: 'mcp_servers.create', method: 'POST', path: '/v1/mcp-servers', fields: [...MCP_SERVER_FIELDS],
});

// Registry connectors and their sync.
export type ConnectorKind = 'http_inventory' | 'aws_agent_registry' | 'google_agent_registry';
/** `auth_ref` names the credential in the operator's store; the credential itself is never returned. */
export type ConnectorConfigView = {
  id: string; kind: ConnectorKind; name: string; enabled: boolean;
  config: { endpoint: string; region?: string; project?: string; location?: string }; auth_ref: string;
  created_by: string; created_at: string; updated_by: string; updated_at: string; deleted_at?: string;
};
export type ConnectorSyncView = {
  connector_id: string; kind: ConnectorKind; source_feed: string; transport: 'recorded' | 'https'; observed: number; created: number;
  existing: number; quarantined: number; quarantine_reasons: Record<string, number>;
};
const CONNECTOR_FIELDS = ['id', 'kind', 'name', 'enabled', 'config', 'config.endpoint', 'config.region', 'config.project', 'config.location',
  'auth_ref', 'created_by', 'created_at', 'updated_by', 'updated_at', 'deleted_at'];
export const connectorConfigs = defineCall<Empty, Page<ConnectorConfigView>>({
  id: 'shadow.connector_configs.list', method: 'GET', path: '/v1/shadow/connector-configs',
  fields: ['items', ...CONNECTOR_FIELDS.map(field => `items.${field}`), 'next_cursor'],
});
export const connectorConfig = defineCall<{ id: string }, ConnectorConfigView>({
  id: 'shadow.connector_configs.get', method: 'GET', path: '/v1/shadow/connector-configs/{id}', fields: [...CONNECTOR_FIELDS],
});
export const createConnector = defineCall<Empty, ConnectorConfigView>({
  id: 'shadow.connector_configs.create', method: 'POST', path: '/v1/shadow/connector-configs', fields: [...CONNECTOR_FIELDS],
});
export const updateConnector = defineCall<{ id: string }, ConnectorConfigView>({
  id: 'shadow.connector_configs.update', method: 'PATCH', path: '/v1/shadow/connector-configs/{id}', fields: [...CONNECTOR_FIELDS],
});
export const deleteConnector = defineCall<{ id: string }, null>({
  id: 'shadow.connector_configs.delete', method: 'DELETE', path: '/v1/shadow/connector-configs/{id}', fields: [],
});
export const syncConnector = defineCall<{ id: string }, ConnectorSyncView>({
  id: 'shadow.connectors.sync', method: 'POST', path: '/v1/shadow/connectors/{id}/sync',
  fields: ['connector_id', 'kind', 'source_feed', 'transport', 'observed', 'created', 'existing', 'quarantined', 'quarantine_reasons'],
});

// Trusted issuers: read here, changed only through a change request.
export type TrustedIssuerView = {
  id: string; name: string; issuer: string; audience: string; jwks_uri: string; agent_claim: 'sub'; max_lifetime_seconds: number;
  subjects: Record<string, string>; revision: number; change_request_id: string; created_at: string; updated_at: string;
};
const TRUSTED_ISSUER_FIELDS = ['id', 'name', 'issuer', 'audience', 'jwks_uri', 'agent_claim', 'max_lifetime_seconds', 'subjects', 'revision',
  'change_request_id', 'created_at', 'updated_at'];
export const trustedIssuers = defineCall<Empty, { items: TrustedIssuerView[] }>({
  id: 'trusted_issuers.list', method: 'GET', path: '/v1/trusted-issuers', fields: ['items', ...TRUSTED_ISSUER_FIELDS.map(field => `items.${field}`)],
});
export const trustedIssuer = defineCall<{ name: string }, TrustedIssuerView>({
  id: 'trusted_issuers.get', method: 'GET', path: '/v1/trusted-issuers/{name}', fields: [...TRUSTED_ISSUER_FIELDS],
});

// Event subscriptions, their deliveries, the audit stream of a stream format, and SIEM exports.
export type SubscriptionFormat = 'cloudevents' | 'ocsf' | 'sentinel' | 'secops';
/** `secret_ref` names the signing secret in the operator's store; the secret itself is never returned. */
export type EventSubscriptionView = {
  id: string; event_types: string[]; endpoint: string; secret_ref: string; format: SubscriptionFormat; state: 'active' | 'deleted';
  created_by: string; created_at: string; deleted_at?: string;
};
export type EventDeliveryView = {
  id: string; subscription_id: string; event_id: string; event_type: string; replay_of?: string; state: 'pending' | 'delivered' | 'dead';
  attempts: number; last_status: number; reason: string; created_at: string; next_attempt_at?: string; settled_at?: string;
};
export type EventStreamView = {
  subscription_id: string; state: 'active' | 'halted'; start_sequence: number; cursor_sequence: number; attempts: number; last_status: number;
  reason: string; batches_delivered: number; events_delivered: number; next_event_id?: string; oldest_pending_at?: string;
  next_attempt_at?: string; halted_at?: string; updated_at: string;
};
export type ExportFailure = 'endpoint_not_allowed' | 'secret_unavailable' | 'delivery_rejected' | 'deadline_exceeded' | 'tenant_not_active';
export type AuditExportView = {
  id: string; state: 'queued' | 'running' | 'succeeded' | 'failed'; kind: 'splunk_hec'; endpoint: string; index: string; hec_token_ref: string;
  signing_secret_ref: string; from: string; to: string; head_sequence: number; cursor_sequence: number; events_exported: number;
  batches_delivered: number; truncated: boolean; failure_reason?: ExportFailure; requested_by: string; created_at: string;
  started_at?: string; finished_at?: string; deadline_at: string;
};
const SUBSCRIPTION_FIELDS = ['id', 'event_types', 'endpoint', 'secret_ref', 'format', 'state', 'created_by', 'created_at', 'deleted_at'];
const STREAM_FIELDS = ['subscription_id', 'state', 'start_sequence', 'cursor_sequence', 'attempts', 'last_status', 'reason', 'batches_delivered',
  'events_delivered', 'next_event_id', 'oldest_pending_at', 'next_attempt_at', 'halted_at', 'updated_at'];
const EXPORT_FIELDS = ['id', 'state', 'kind', 'endpoint', 'index', 'hec_token_ref', 'signing_secret_ref', 'from', 'to', 'head_sequence',
  'cursor_sequence', 'events_exported', 'batches_delivered', 'truncated', 'failure_reason', 'requested_by', 'created_at', 'started_at',
  'finished_at', 'deadline_at'];
export const eventSubscriptions = defineCall<Empty, { items: EventSubscriptionView[] }>({
  id: 'event_subscriptions.list', method: 'GET', path: '/v1/event-subscriptions',
  fields: ['items', ...SUBSCRIPTION_FIELDS.map(field => `items.${field}`)],
});
export const eventSubscription = defineCall<{ id: string }, EventSubscriptionView>({
  id: 'event_subscriptions.get', method: 'GET', path: '/v1/event-subscriptions/{id}', fields: [...SUBSCRIPTION_FIELDS],
});
export const createEventSubscription = defineCall<Empty, EventSubscriptionView>({
  id: 'event_subscriptions.create', method: 'POST', path: '/v1/event-subscriptions', fields: [...SUBSCRIPTION_FIELDS],
});
export const deleteEventSubscription = defineCall<{ id: string }, null>({
  id: 'event_subscriptions.delete', method: 'DELETE', path: '/v1/event-subscriptions/{id}', fields: [],
});
export const eventDeliveries = defineCall<{ id: string }, { items: EventDeliveryView[] }>({
  id: 'event_subscriptions.deliveries', method: 'GET', path: '/v1/event-subscriptions/{id}/deliveries',
  fields: ['items', 'items.id', 'items.subscription_id', 'items.event_id', 'items.event_type', 'items.replay_of', 'items.state', 'items.attempts',
    'items.last_status', 'items.reason', 'items.created_at', 'items.next_attempt_at', 'items.settled_at'],
});
export const replayDeliveries = defineCall<{ id: string }, { replayed: number }>({
  id: 'event_subscriptions.replay', method: 'POST', path: '/v1/event-subscriptions/{id}/replay', fields: ['replayed'],
});
export const eventStream = defineCall<{ id: string }, EventStreamView>({
  id: 'event_subscriptions.stream', method: 'GET', path: '/v1/event-subscriptions/{id}/stream', fields: [...STREAM_FIELDS],
});
export const resumeEventStream = defineCall<{ id: string }, EventStreamView>({
  id: 'event_subscriptions.stream.resume', method: 'POST', path: '/v1/event-subscriptions/{id}/stream/resume', fields: [...STREAM_FIELDS],
});
export const auditExports = defineCall<Empty, { items: AuditExportView[] }>({
  id: 'audit.exports.list', method: 'GET', path: '/v1/audit/exports', fields: ['items', ...EXPORT_FIELDS.map(field => `items.${field}`)],
});
export const auditExport = defineCall<{ id: string }, AuditExportView>({
  id: 'audit.exports.get', method: 'GET', path: '/v1/audit/exports/{id}', fields: [...EXPORT_FIELDS],
});
export const startAuditExport = defineCall<Empty, AuditExportView>({
  id: 'audit.exports.start', method: 'POST', path: '/v1/audit/exports', fields: [...EXPORT_FIELDS],
});

// Data planes. The last page's next_cursor is empty, not null.
export type DataPlaneView = {
  dataplane_id: string; display_name: string; state: 'active' | 'retired'; last_heartbeat_at: string | null; bundle_digest: string | null;
  kill_snapshot_digest: string | null; stale: boolean;
};
const DATA_PLANE_FIELDS = ['dataplane_id', 'display_name', 'state', 'last_heartbeat_at', 'bundle_digest', 'kill_snapshot_digest', 'stale'];
export const dataPlanes = defineCall<Empty, { items: DataPlaneView[]; next_cursor: string }>({
  id: 'hybrid.dataplanes.list', method: 'GET', path: '/v1/hybrid/dataplanes',
  fields: ['items', ...DATA_PLANE_FIELDS.map(field => `items.${field}`), 'next_cursor'],
});
export const registerDataPlane = defineCall<Empty, DataPlaneView>({
  id: 'hybrid.dataplanes.register', method: 'POST', path: '/v1/hybrid/dataplanes', fields: [...DATA_PLANE_FIELDS],
});
export const retireDataPlane = defineCall<{ id: string }, DataPlaneView>({
  id: 'hybrid.dataplanes.retire', method: 'POST', path: '/v1/hybrid/dataplanes/{id}/retire', fields: [...DATA_PLANE_FIELDS],
});
