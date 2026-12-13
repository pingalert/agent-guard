// Typed client and tolerant parsing for the Policy Studio (pack agp.policy). Contract: the
// Policy Studio routes (docs/operator/policy-studio.md)
// and internal/modules/governance/sod/policystudio (http.go, model.go, diff.go), which are the truth.
// Parsing is tolerant: an unknown state, outcome or signature status is kept as raw text (rendered
// with a neutral badge), an extra field is ignored, a missing optional field is null or empty, and
// arrays are never null. Server pages read through govRead; the browser writes through policyCall,
// which (unlike govWrite) keeps the JSON pointers that follow the fixed reason in details[], because
// the draft form shows each one next to the field it names.

import { apiFetch } from './transport';
import { isObj, list, newKey, strings, type Json } from './gov';

// ---- vocabularies (closed lists the form offers; unknown values stay readable as raw text) ----

export const PRINCIPAL_TYPES = ['agent', 'user', 'service'] as const;
export const MAX_RISKS = ['low', 'medium'] as const;
export const ENVIRONMENTS = ['local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp', 'airgap'] as const;
export const CASE_OUTCOMES = ['allow', 'deny', 'require_approval'] as const;
export const DRAFT_STATES = ['draft', 'proposed', 'published'] as const;

// ---- types ----

export interface CapabilityRule { capability: string; principal_types: string[]; max_risk: string; /** Empty: every environment. */ environments: string[] }
export interface AgentCapability { agent_id: string; capability: string }
export interface PreApproval { agent_id: string; capability: string; max_per_day: number }

export interface Overlay {
  capabilities: CapabilityRule[];
  deny_capabilities: string[];
  deny_agent_capabilities: AgentCapability[];
  pre_approvals: PreApproval[];
  /** Top-level properties this client does not know (a newer template); written back unchanged on save. */
  extra: Json;
}

export interface PolicyTemplate { id: string; title: string; description: string; version: number; digest: string; source: string; tests: string; default_overlay: Overlay }

export interface PolicyCase { name: string; input: Json; expected_outcome: string; expected_reason: string }
export interface CaseActual { outcome: string; reasons: string[] }
export interface CaseResult { name: string; status: string; expected_outcome: string; expected_reason: string; actual: CaseActual | null }
export interface TemplateTestResult { name: string; outcome: string }
/** one recorded decision of a replayed run against the draft. reason is set only when it was not evaluated. */
export interface ReplayedDecision {
  decision_id: string; recorded_outcome: string | null; recorded_alternative: string | null;
  draft_outcome: string | null; draft_alternative: string | null; draft_reason: string; same: boolean;
  /** Raw text; usually input_unavailable, unsigned, signature_invalid, unknown_key, key_expired, verdict_key_unavailable, input_invalid or not_run; '' when evaluated. */
  reason: string;
}
export interface ReplayTotals { decisions: number; same: number; different: number; not_evaluated: number }
/** decisions is empty in a list of drafts (the server leaves them out; the totals stay). */
export interface RunReplay { decisions: ReplayedDecision[]; totals: ReplayTotals; timed_out: boolean }
export interface TestRun {
  passed: boolean; ran_at: string; current: boolean; template_tests: TemplateTestResult[]; cases: CaseResult[];
  template_failed: number; cases_failed: number; timed_out: boolean;
  /** Raw text; cases (POST .../test) or run (POST .../testruns with a recorded run). */
  source: string; run_id: string | null; replay: RunReplay | null;
}

/** how a draft from a document was written (POST /v1/policy/drafts/from-document). */
export interface DraftProvenance {
  /** Raw text; usually model or template. */
  method: string; model_id: string | null; prompt_version: string; prompt_sha256: string; response_sha256: string; created_by: string;
}
export interface DocumentError { code: string; pointer: string }
export interface DraftDocument {
  title: string; source_name: string | null;
  /** Raw text; usually validated (the drafted overlay passed its tests on the server) or needs_review. */
  status: string;
  /** Raw text: document (the draft's overlay was drafted from the document) or base (the current version or template default). */
  overlay_from: string;
  errors: DocumentError[]; notes: string;
  /** Empty in a list, and when the server could not store them. rego is the model's optional sketch: never enforced. */
  rego: string; prompt: string; answer: string;
  provenance: DraftProvenance;
}

export interface Draft {
  id: string; template_id: string; template_digest: string; overlay: Overlay; overlay_digest: string; content_digest: string;
  test_cases: PolicyCase[]; test_run: TestRun | null; base_version: number; source_version: number;
  /** Raw text; usually one of DRAFT_STATES. */
  state: string; change_request_id: string | null; published_version: number | null;
  /** Raw text (publish refusal reasons, change_rejected, change_expired, execution_failed, execution_stranded) or null. */
  publish_failure: string | null;
  can_propose: boolean; revision: number; created_by: string; updated_by: string; created_at: string; updated_at: string;
  /** Set for a draft from a document, else null. */
  document: DraftDocument | null;
}

export interface PolicyVersion {
  version: number; template_id: string; template_digest: string; overlay: Overlay | null; overlay_digest: string; content_digest: string;
  signing_key_id: string; signature: string;
  /** Raw text; usually verified, invalid, unknown_key or not_configured; '' in a list. */
  signature_status: string;
  change_request_id: string; draft_id: string; source_version: number | null; published_at: string; published_by: string; approved_by: string; current: boolean;
}

export interface CurrentPolicy { source: string; version: PolicyVersion | null }

/** signature_status is set for a version side only (verified, invalid, unknown_key, not_configured); null for a draft or the platform default. */
export interface DiffSide { version: number; draft_id: string | null; template_id: string; template_digest: string; content_digest: string; signature_status: string | null }
export interface DiffChange { key: unknown; from: unknown; to: unknown }
export interface DiffSection { property: string; kind: string; key_fields: string[]; added: unknown[]; removed: unknown[]; changed: DiffChange[] }
export interface PolicyDiff { from: DiffSide; to: DiffSide; identical: boolean; template_changed: boolean; sections: DiffSection[]; summary: string }

// ---- parsing ----

const str = (v: unknown): string => (typeof v === 'string' ? v : '');
const strOrNull = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null);
const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
const numOrNull = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);

const OVERLAY_KEYS = ['capabilities', 'deny_capabilities', 'deny_agent_capabilities', 'pre_approvals'];

export function toOverlay(raw: unknown): Overlay | null {
  if (!isObj(raw)) return null;
  const extra: Json = {};
  for (const [k, v] of Object.entries(raw)) if (!OVERLAY_KEYS.includes(k)) extra[k] = v;
  return {
    capabilities: list(raw.capabilities).filter(isObj).map((c) => ({
      capability: str(c.capability), principal_types: strings(c.principal_types), max_risk: str(c.max_risk), environments: strings(c.environments),
    })),
    deny_capabilities: strings(raw.deny_capabilities),
    deny_agent_capabilities: list(raw.deny_agent_capabilities).filter(isObj).map((c) => ({ agent_id: str(c.agent_id), capability: str(c.capability) })),
    pre_approvals: list(raw.pre_approvals).filter(isObj).map((c) => ({ agent_id: str(c.agent_id), capability: str(c.capability), max_per_day: num(c.max_per_day) })),
    extra,
  };
}

const EMPTY_OVERLAY: Overlay = { capabilities: [], deny_capabilities: [], deny_agent_capabilities: [], pre_approvals: [], extra: {} };

/** The wire form of an overlay: empty optional lists and empty environments are left out. */
export function overlayBody(o: Overlay): Json {
  const body: Json = { ...o.extra, capabilities: o.capabilities.map((c) => {
    const rule: Json = { capability: c.capability, principal_types: c.principal_types, max_risk: c.max_risk };
    if (c.environments.length > 0) rule.environments = c.environments;
    return rule;
  }) };
  if (o.deny_capabilities.length > 0) body.deny_capabilities = o.deny_capabilities;
  if (o.deny_agent_capabilities.length > 0) body.deny_agent_capabilities = o.deny_agent_capabilities.map((c) => ({ agent_id: c.agent_id, capability: c.capability }));
  if (o.pre_approvals.length > 0) body.pre_approvals = o.pre_approvals.map((c) => ({ agent_id: c.agent_id, capability: c.capability, max_per_day: c.max_per_day }));
  return body;
}

export function toTemplate(raw: unknown): PolicyTemplate | null {
  if (!isObj(raw)) return null;
  const id = str(raw.id);
  if (!id) return null;
  return {
    id, title: str(raw.title) || id, description: str(raw.description), version: num(raw.version), digest: str(raw.digest),
    source: str(raw.source), tests: str(raw.tests), default_overlay: toOverlay(raw.default_overlay) ?? EMPTY_OVERLAY,
  };
}

export function toTemplates(raw: unknown): PolicyTemplate[] {
  return isObj(raw) ? list(raw.items).map(toTemplate).filter((t): t is PolicyTemplate => t !== null) : [];
}

function toCase(raw: unknown): PolicyCase | null {
  if (!isObj(raw)) return null;
  return { name: str(raw.name), input: isObj(raw.input) ? raw.input : {}, expected_outcome: str(raw.expected_outcome), expected_reason: str(raw.expected_reason) };
}

function toTestRun(raw: unknown): TestRun | null {
  if (!isObj(raw)) return null;
  return {
    passed: raw.passed === true, ran_at: str(raw.ran_at), current: raw.current === true,
    template_tests: list(raw.template_tests).filter(isObj).map((t) => ({ name: str(t.name), outcome: str(t.outcome) })),
    cases: list(raw.cases).filter(isObj).map((c) => ({
      name: str(c.name), status: str(c.status), expected_outcome: str(c.expected_outcome), expected_reason: str(c.expected_reason),
      actual: isObj(c.actual) ? { outcome: str(c.actual.outcome), reasons: strings(c.actual.reasons) } : null,
    })),
    template_failed: num(raw.template_failed), cases_failed: num(raw.cases_failed), timed_out: raw.timed_out === true,
    source: str(raw.source) || 'cases', run_id: strOrNull(raw.run_id), replay: toReplay(raw.replay),
  };
}

function toReplay(raw: unknown): RunReplay | null {
  if (!isObj(raw)) return null;
  const t = isObj(raw.totals) ? raw.totals : {};
  return {
    decisions: list(raw.decisions).filter(isObj).map((d) => ({
      decision_id: str(d.decision_id), recorded_outcome: strOrNull(d.recorded_outcome), recorded_alternative: strOrNull(d.recorded_alternative),
      draft_outcome: strOrNull(d.draft_outcome), draft_alternative: strOrNull(d.draft_alternative), draft_reason: str(d.draft_reason),
      same: d.same === true, reason: str(d.reason),
    })),
    totals: { decisions: num(t.decisions), same: num(t.same), different: num(t.different), not_evaluated: num(t.not_evaluated) },
    timed_out: raw.timed_out === true,
  };
}

export function toDocument(raw: unknown): DraftDocument | null {
  if (!isObj(raw)) return null;
  const p = isObj(raw.provenance) ? raw.provenance : {};
  return {
    title: str(raw.title), source_name: strOrNull(raw.source_name), status: str(raw.status) || 'unknown', overlay_from: str(raw.overlay_from),
    errors: list(raw.errors).filter(isObj).map((e) => ({ code: str(e.code), pointer: str(e.pointer) })),
    notes: str(raw.notes), rego: str(raw.rego), prompt: str(raw.prompt), answer: str(raw.answer),
    provenance: {
      method: str(p.method) || 'unknown', model_id: strOrNull(p.model_id), prompt_version: str(p.prompt_version),
      prompt_sha256: str(p.prompt_sha256), response_sha256: str(p.response_sha256), created_by: str(p.created_by),
    },
  };
}

export function toDraft(raw: unknown): Draft | null {
  if (!isObj(raw)) return null;
  const id = str(raw.id);
  if (!id) return null;
  return {
    id, template_id: str(raw.template_id), template_digest: str(raw.template_digest), overlay: toOverlay(raw.overlay) ?? EMPTY_OVERLAY,
    overlay_digest: str(raw.overlay_digest), content_digest: str(raw.content_digest),
    test_cases: list(raw.test_cases).map(toCase).filter((c): c is PolicyCase => c !== null), test_run: toTestRun(raw.test_run),
    base_version: num(raw.base_version), source_version: num(raw.source_version), state: str(raw.state) || 'unknown',
    change_request_id: strOrNull(raw.change_request_id), published_version: numOrNull(raw.published_version), publish_failure: strOrNull(raw.publish_failure),
    can_propose: raw.can_propose === true, revision: num(raw.revision), created_by: str(raw.created_by), updated_by: str(raw.updated_by),
    created_at: str(raw.created_at), updated_at: str(raw.updated_at), document: toDocument(raw.document),
  };
}

export function toDrafts(raw: unknown): Draft[] {
  return isObj(raw) ? list(raw.items).map(toDraft).filter((d): d is Draft => d !== null) : [];
}

export function toVersion(raw: unknown): PolicyVersion | null {
  if (!isObj(raw)) return null;
  const version = numOrNull(raw.version);
  if (version === null) return null;
  return {
    version, template_id: str(raw.template_id), template_digest: str(raw.template_digest), overlay: toOverlay(raw.overlay), overlay_digest: str(raw.overlay_digest),
    content_digest: str(raw.content_digest), signing_key_id: str(raw.signing_key_id), signature: str(raw.signature), signature_status: str(raw.signature_status),
    change_request_id: str(raw.change_request_id), draft_id: str(raw.draft_id), source_version: numOrNull(raw.source_version), published_at: str(raw.published_at),
    published_by: str(raw.published_by), approved_by: str(raw.approved_by), current: raw.current === true,
  };
}

export function toVersions(raw: unknown): PolicyVersion[] {
  return isObj(raw) ? list(raw.items).map(toVersion).filter((v): v is PolicyVersion => v !== null) : [];
}

export function toCurrent(raw: unknown): CurrentPolicy | null {
  if (!isObj(raw)) return null;
  return { source: str(raw.source), version: toVersion(raw.version) };
}

function toSide(raw: unknown): DiffSide {
  const o = isObj(raw) ? raw : {};
  return { version: num(o.version), draft_id: strOrNull(o.draft_id), template_id: str(o.template_id), template_digest: str(o.template_digest), content_digest: str(o.content_digest), signature_status: strOrNull(o.signature_status) };
}

export function toDiff(raw: unknown): PolicyDiff | null {
  if (!isObj(raw)) return null;
  return {
    from: toSide(raw.from), to: toSide(raw.to), identical: raw.identical === true, template_changed: raw.template_changed === true,
    sections: list(raw.sections).filter(isObj).map((s) => ({
      property: str(s.property), kind: str(s.kind), key_fields: strings(s.key_fields), added: list(s.added), removed: list(s.removed),
      changed: list(s.changed).filter(isObj).map((c) => ({ key: c.key ?? null, from: c.from ?? null, to: c.to ?? null })),
    })),
    summary: str(raw.summary),
  };
}

// ---- paths ----

export const POLICY_PATH = '/governance/policy';
export const DRAFT_PAGE = '/governance/policy/draft';
export const draftHref = (id: string): string => `${DRAFT_PAGE}?draft=${encodeURIComponent(id)}`;
export const versionHref = (n: number): string => `${POLICY_PATH}?version=${n}#selected`;
export const changeRequestHref = (id: string): string => `/governance/change-requests?id=${encodeURIComponent(id)}#detail`;

export const P = {
  templates: '/v1/policy/templates',
  drafts: '/v1/policy/drafts',
  draft: (id: string) => `/v1/policy/drafts/${encodeURIComponent(id)}`,
  draftDiff: (id: string) => `/v1/policy/drafts/${encodeURIComponent(id)}/diff`,
  /** POST {source: 'run', run_id}: the draft's test run with a recorded run replayed. */
  draftTestRuns: (id: string) => `/v1/policy/drafts/${encodeURIComponent(id)}/testruns`,
  current: '/v1/policy/versions/current',
  versions: '/v1/policy/versions',
  version: (n: number) => `/v1/policy/versions/${n}`,
  versionDiff: (a: number, b: number) => `/v1/policy/versions/${a}/diff/${b}`,
  fromDocument: '/v1/policy/drafts/from-document',
} as const;

/** the largest document the server drafts from (bytes of UTF-8 text). */
export const MAX_DOCUMENT_BYTES = 64 * 1024;

// ---- writes (browser) ----

export type PolicyResult =
  | { ok: true; status: number; body: unknown }
  | { ok: false; status: number; reason: string; pointers: string[]; message: string };

const REASON = /^[a-z][a-z0-9_]{0,63}$/;
const POINTER = /^\/[A-Za-z0-9_/.~-]{0,200}$/;
const MESSAGE = /^[A-Za-z0-9 _.,:;'()/-]{1,200}$/;

/**
 * One write against the same-origin API. The CSRF double-submit is added by apiFetch; every call carries a
 * fresh Idempotency-Key ("ui-policy-<kind>-<uuid>"). On a refusal details[0] is the fixed reason and the
 * JSON pointers (at most 16) follow it. status 0 means the request never got an answer.
 */
export async function policyCall(method: 'POST' | 'PUT' | 'DELETE', path: string, kind: string, body?: unknown): Promise<PolicyResult> {
  try {
    const headers: Record<string, string> = { 'Idempotency-Key': newKey(`policy-${kind}`) };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await apiFetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    let parsed: unknown = null;
    try { parsed = (await response.json()) as unknown; } catch { parsed = null; }
    if (response.ok) return { ok: true, status: response.status, body: parsed };
    const details = isObj(parsed) ? strings(parsed.details) : [];
    const reason = details.find((d) => REASON.test(d)) ?? '';
    const pointers = details.filter((d) => POINTER.test(d)).slice(0, 16);
    const message = isObj(parsed) && typeof parsed.message === 'string' && MESSAGE.test(parsed.message) ? parsed.message : '';
    return { ok: false, status: response.status, reason, pointers, message };
  } catch {
    return { ok: false, status: 0, reason: '', pointers: [], message: '' };
  }
}

// ---- words ----

/** Every refusal reason the studio routes carry (report 5.2 to 5.13), as one plain sentence. */
export const REASON_COPY: Readonly<Record<string, string>> = {
  revision_conflict: 'Someone else changed this draft since you opened it, or it changed while the tests ran. Reload to see the current version; your unsaved edits are lost when you reload.',
  overlay_invalid: 'The overlay is not valid. The fields the server names are marked below.',
  test_cases_invalid: 'A test case is not valid. The fields the server names are marked below.',
  draft_not_editable: 'This draft is already proposed or published, so it can no longer be changed.',
  draft_not_proposed: 'This draft is not waiting on a change request, so there is nothing to reopen.',
  change_request_pending: 'The change request is still open (waiting for a decision or for the publish step). Reopen is possible once it is rejected, expired or failed.',
  test_run_missing: 'Run the tests first: a draft can only be proposed with a passing test run.',
  test_run_stale: 'The draft changed after the last test run. Run the tests again, then propose.',
  test_run_failed: 'The last test run did not pass. Fix the failing tests, then run them again.',
  no_change: 'This is the same content as the version in force, so there is nothing to change.',
  conflicting_roles: 'Your role cannot propose this change. Proposing needs the admin or operator role (the approver is a change approver, never you).',
  human_principal_required: 'Only a signed-in person can do this, not a service or an agent.',
  policy_signing_unavailable: 'Policy signing is not set up on this installation, so a version cannot be published. Ask the platform operator.',
  change_requests_unavailable: 'Change requests are not available (the workflow service or the identity pack is off), so nothing can be proposed.',
  policy_test_busy: 'The server is running other policy tests. Try again in a moment.',
  run_not_found: 'That agent run was not found in this tenant. Pick a run from the list.',
  run_too_large: 'That run recorded more than 500 decisions, which is more than one replay evaluates. Pick a shorter run.',
  policy_sandbox_unavailable: 'The policy test sandbox is not available on this installation.',
  too_many_drafts: 'There are already 50 unpublished drafts. Delete or finish one first.',
  no_published_version: 'Nothing has been published yet, so there is no current version to copy. Start from the template instead.',
  current_version_unverified: 'The version in force failed verification (its content or signature does not match what was published), so nothing can be copied from it. Roll back to the last verified version, or start from the template.',
  source_version_unverified: 'That version failed verification (its content or signature does not match what was published), so nothing can be copied from it. Choose a verified version.',
  unknown_template: 'That template is not shipped with this installation.',
  idempotency_key_reused: 'That request was already sent with different content. Try again.',
  document_too_large: 'The document is larger than 64 KiB. Shorten it, or split it into several drafts.',
  document_invalid: 'The title, the text or the file name is not valid: a title of 1 to 120 characters on one line, and plain text.',
  policy_model_unavailable: 'The model could not draft this document right now (the model gateway refused or failed, for example its budget is spent). Nothing was saved. Try again later.',
};

/** each validation error of a drafted answer, as one plain sentence. */
export const DOCUMENT_ERROR_COPY: Readonly<Record<string, string>> = {
  answer_too_large: 'The answer was longer than 128 KiB, so it was neither stored nor read.',
  answer_not_json: 'The answer was not one JSON object of the expected shape {template_id, overlay, tests, notes, rego?}.',
  template_unknown: 'The answer names no template this installation ships, so the draft was saved with its base overlay, not a drafted one.',
  overlay_invalid: 'The drafted overlay does not validate against the template\'s schema, so the draft was saved with its base overlay, not a drafted one.',
  tests_too_many: 'There were more than 50 tests; only the first 50 were read.',
  tests_missing: 'No test could be used, so nothing checks the overlay against the document.',
  test_invalid: 'This test is not a valid test case (its name, its input or its expected outcome).',
  test_expect_unsupported: 'This test expects an outcome the template never answers (tool-access answers allow or deny; approval holds belong to the risk gate).',
  test_mismatch: 'The drafted overlay decides this test differently from what it expects (the server\'s test run).',
  test_not_run: 'This test could not be run against the drafted overlay in time.',
  template_tests_failed: 'The template\'s own tests failed over the drafted overlay.',
  not_expressible: 'This sentence of the document cannot be put in the overlay (a condition, an approval, or no capability id); a person must decide it.',
  no_sentence_recognised: 'The template matcher recognised no sentence ("deny X when Y", "require approval for Z", "never allow W").',
};

/** Why an approved or closed change request left the draft editable again (publish_failure), in words. */
export const PUBLISH_FAILURE_COPY: Readonly<Record<string, string>> = {
  change_rejected: 'The change request was rejected, so nothing was published. Edit the draft and propose again.',
  change_expired: 'The change request expired without a decision, so nothing was published. Propose again.',
  execution_failed: 'The change request was approved but publishing failed. Reopen and propose again, or ask the platform operator.',
  execution_stranded: 'The change request was approved but never finished publishing, so the draft was reopened after waiting 15 minutes. Propose again, and ask the platform operator to check the workflow worker.',
  signing_unavailable: 'The change was approved but could not be signed (policy signing is not set up), so it was not published. The draft was reopened.',
  template_changed: 'The change was approved but the template was updated in the meantime, so it was not published. Run the tests again and propose again.',
  draft_changed: 'The change was approved but the draft no longer matched what was approved, so it was not published. Run the tests again and propose again.',
  test_run_missing: 'The change was approved but the draft had no passing test run when publishing, so it was not published. Run the tests and propose again.',
  rollback_source_changed: 'The rollback was approved but the earlier version no longer matches, so it was not published. Start a new rollback.',
  base_changed: 'The change was approved, but another version was published first, so it was not published. Review the diff against the new current version and propose it again.',
  current_version_unverified: 'The change was approved, but the version in force failed verification at publish time and the change request did not say so, so it was not published. Propose again: the new request tells the approver.',
  source_version_unverified: 'The rollback was approved, but the version it goes back to failed verification, so it was not published. Roll back to a verified version.',
  pack_off: 'The change was approved while Policy Studio was switched off for this tenant, so it was not published.',
  payload_invalid: 'The change request did not describe a valid draft, so nothing was published.',
  draft_missing: 'The draft named by the change request no longer exists, so nothing was published.',
  draft_not_proposed: 'The draft was no longer waiting on this change request, so nothing was published.',
};

export function publishFailureCopy(code: string): string {
  return PUBLISH_FAILURE_COPY[code] ?? `The last change was not published (${code}).`;
}

/** One line for a refused or failed write. Pointers are shown next to their fields by the form, not here. */
export function policyFailure(action: string, r: Extract<PolicyResult, { ok: false }>, role?: string | null, mayHaveFiled = false): string {
  if (mayHaveFiled && (r.status === 0 || r.status >= 500)) return `${action}: the service failed${r.status ? ` (${r.status})` : ' to answer'}. The request may have been filed. Check the change requests list before you try again.`;
  if (r.status === 0) return `${action}: the service did not answer. Nothing was changed.`;
  if (r.status === 401) return 'Your session has ended. Sign in again to continue.';
  const known = REASON_COPY[r.reason];
  if (known) return `${action} refused: ${known}`;
  if (r.status === 403) return `${action} refused: ${role ? `your role (${role}) cannot do this` : 'your role cannot do this'}.`;
  if (r.status === 404) return `${action}: not found, or Policy Studio is not enabled.`;
  if (r.status === 503) return `${action}: the service is unavailable (503). Nothing was changed.`;
  return `${action} refused (${r.status})${r.reason ? `: ${r.reason}` : r.message ? `: ${r.message}` : ''}.`;
}

export const SIGNATURE_COPY: Readonly<Record<string, string>> = {
  verified: 'The signature was checked against the platform public key.',
  invalid: 'The signature does not verify. The Tool Gateway will not use this version.',
  unknown_key: 'The signing key is not one this service trusts, so the signature could not be checked here.',
  not_configured: 'This service has no public key configured, so it cannot check the signature; the Tool Gateway checks it itself.',
};

export const who = (types: readonly string[]): string => types.map((t) => (t === 'agent' ? 'agents' : t === 'user' ? 'people' : t === 'service' ? 'services' : t)).join(', ') || '—';

/** "sha256:af9c9ca4…" for a long digest; the full value belongs in a title attribute. */
export function shortDigest(digest: string): string {
  if (!digest) return '—';
  const m = /^(sha256:)?([0-9a-f]{16,})$/.exec(digest);
  return m ? `${m[1] ?? ''}${m[2].slice(0, 10)}…` : digest;
}

// ---- new draft from a chosen template ----

/** The create body for "New draft from template…": start from the current version's overlay when it uses that template, else from the template's default. */
export function draftCreateBody(templateId: string, currentTemplateId: string | null): Json {
  return currentTemplateId !== null && currentTemplateId === templateId ? { source: 'current' } : { source: 'template', template_id: templateId };
}

// ---- verdict signing keys (GET /v1/governance/verdicts/public-key) ----

export interface SigningKey { key_id: string; status: string; not_after: string | null }
export function toSigningKeys(raw: unknown): SigningKey[] {
  if (!isObj(raw)) return [];
  return list(raw.keys).filter(isObj).map((k) => ({ key_id: str(k.key_id), status: str(k.status), not_after: strOrNull(k.not_after) })).filter((k) => k.key_id !== '');
}
