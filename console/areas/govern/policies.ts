import type { PageState } from '../../design';
import {
  type DraftView, type PolicyDiffView, type TemplateView, type TestRunView, type VersionView, createPolicyDraft, deletePolicyDraft, policyDraftFromDocument, proposePolicyDraft,
  reopenPolicyDraft, rollbackPolicyVersion, testPolicyDraft, testPolicyDraftWithRun, updatePolicyDraft,
} from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { pageQuery } from '../../lib/api/paging';
import type { ConsoleSession } from '../../lib/session/session';
import type { Badge } from '../operate/labels';

export type { DraftView, VersionView };

export const POLICIES_PATH = '/govern/policies';
export const NEW_DRAFT_PATH = '/govern/policies/new';
export const READ_CAPABILITY = 'agent.manage';
export const DRAFT_CAPABILITY = 'policy.draft';
export const PROPOSE_CAPABILITY = 'policy.propose';
export const POLICY_VIEWS = { view: ['drafts', 'versions'] } as const;
export const ADVISOR_PATH = '/govern/policies/advisor';
export const DRAFT_FILTERS = { state: ['draft', 'proposed', 'published'] } as const;
export type PolicyView = typeof POLICY_VIEWS.view[number];
export type DraftAction = 'save' | 'test' | 'propose' | 'delete' | 'reopen';
export type Failure = Exclude<ApiOutcome<never>, { kind: 'ok' }>;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const WHOLE = /^(0|[1-9][0-9]{0,9})$/;
// How long an approved change request may wait to publish before its draft may be reopened (the API's rule).
const STRANDED_AFTER_MS = 15 * 60_000;
// Not the session module's can(): client components import this module, and the browser bundle must not load the server's session reader.
const holds = (session: ConsoleSession, capability: string): boolean => session.capabilities.includes(capability);

export const isUuid = (id: string): boolean => UUID.test(id);
export const isVersionNumber = (text: string): boolean => WHOLE.test(text) && text !== '0';
export const draftHref = (id: string): string => `${POLICIES_PATH}/drafts/${encodeURIComponent(id)}`;
export const versionHref = (n: number): string => `${POLICIES_PATH}/versions/${n}`;
export const viewHref = (view: PolicyView): string => (view === 'drafts' ? POLICIES_PATH : `${POLICIES_PATH}?view=${view}`);
export const versionText = (n: number): string => (n === 0 ? 'Platform default' : `Version ${n}`);
// Mirrors the advisor screens' read rule (the API's: agent.manage or audit.read); they own their route, so the tab needs no import from them.
export const mayReadAdvisor = (session: ConsoleSession): boolean => holds(session, 'agent.manage') || holds(session, 'audit.read');

/** The list's address: the tab, and the state filter on drafts only. Neither list has pages, so a cursor is a bad address. */
export function policiesPage(searchParams: URLSearchParams): { view: PolicyView; page: PageState } {
  const query = pageQuery(searchParams, { ...POLICY_VIEWS, ...DRAFT_FILTERS });
  const view = (query.filters.view ?? 'drafts') as PolicyView;
  const filters: Record<string, string> = query.filters.state ? { state: query.filters.state } : {};
  const invalid = query.invalid || searchParams.has('cursor') || (view !== 'drafts' && filters.state !== undefined);
  return { view, page: { filters, invalid } };
}

/** The version detail's comparison: ?against= a whole number below this version (0 is the platform default); none compares with the one before. */
export function againstOf(n: number, searchParams: URLSearchParams): number | null {
  const values = searchParams.getAll('against');
  if (values.length === 0) return n - 1;
  if (values.length > 1 || !WHOLE.test(values[0])) return null;
  const against = Number(values[0]);
  return against < n ? against : null;
}

/**
 * What this person may do to a draft: save, test and delete an editable one with policy.draft; propose it as well with
 * policy.propose once it holds a passing run of exactly its content; reopen a proposed one whose change request is closed.
 */
export function draftActions(session: ConsoleSession, draft: Pick<DraftView, 'state' | 'can_propose'>, changeClosed = false): DraftAction[] {
  if (!holds(session, DRAFT_CAPABILITY)) return [];
  if (draft.state === 'proposed') return changeClosed ? ['reopen'] : [];
  if (draft.state !== 'draft') return [];
  const actions: DraftAction[] = ['save', 'test'];
  if (draft.can_propose && holds(session, PROPOSE_CAPABILITY)) actions.push('propose');
  actions.push('delete');
  return actions;
}

/** Whether a proposed draft's change request can no longer publish it: rejected, expired, failed, or approved and stuck. */
export function changeClosed(change: { state: string; execution_state: string; decided_at: string | null }, now: Date): boolean {
  if (change.state === 'rejected' || change.state === 'expired') return true;
  if (change.state !== 'approved') return false;
  if (change.execution_state === 'failed') return true;
  return change.execution_state === 'waiting' && change.decided_at !== null && Date.parse(change.decided_at) + STRANDED_AFTER_MS <= now.getTime();
}

/** A JSON editor's text as a value. Text that does not parse is refused here, before any request. */
export function parseJsonField(text: string): { value: unknown } | { error: 'json' } {
  try {
    return { value: JSON.parse(text) };
  } catch {
    return { error: 'json' };
  }
}

const POINTER_FIELDS: Readonly<Record<string, 'overlay' | 'test_cases'>> = { overlay_invalid: 'overlay', test_cases_invalid: 'test_cases' };

/** A 400 overlay_invalid or test_cases_invalid as the field it belongs under and its JSON pointers (names and indices only). */
export function pointerProblems(outcome: ApiOutcome<never>): { field: 'overlay' | 'test_cases'; pointers: string[] } | null {
  if (outcome.kind !== 'field' || outcome.reason === undefined || !Object.hasOwn(POINTER_FIELDS, outcome.reason)) return null;
  return { field: POINTER_FIELDS[outcome.reason], pointers: outcome.pointers ?? [] };
}

/** Fixed copy for each refusal the studio names; the API's message is never shown. */
export const STUDIO_TEXT: Readonly<Record<string, string>> = {
  revision_conflict: 'Someone else saved this draft since you loaded it.',
  unknown_template: 'This template is no longer offered. Choose another template.',
  overlay_invalid: 'The template no longer accepts these settings, so nothing was copied. Start from the template instead.',
  test_cases_invalid: 'A test case was not accepted. Check the test cases and try again.',
  draft_not_editable: 'This draft has been proposed or published, so it can no longer be changed. Reload to see it.',
  too_many_drafts: 'Your organisation already has 50 unpublished drafts. Delete one before starting another.',
  no_published_version: 'No policy version has been published yet. Start from a template instead.',
  test_run_missing: 'Test this draft before you propose it.',
  test_run_stale: 'The draft changed after its last test run. Test it again, then propose it.',
  test_run_failed: 'The last test run did not pass. Fix the draft, test it again, then propose it.',
  policy_test_busy: 'Too many tests are running right now. Try again in a moment.',
  policy_sandbox_unavailable: 'Policy tests cannot run on this installation right now. Try again later, or ask your administrator.',
  policy_signing_unavailable: 'Policy signing is not set up on this installation, so nothing can be proposed. Ask your administrator.',
  change_requests_unavailable: 'Change requests are turned off, so nothing can be proposed. Ask your administrator to turn them on.',
  draft_not_proposed: 'This draft is not waiting on a change request, so there is nothing to reopen. Reload to see it.',
  change_request_pending: 'Its change request can still publish this draft, so it cannot be reopened yet.',
  no_change: 'This is the same as the policy in force, so there is nothing to propose.',
  current_version_unverified: 'The policy in force does not pass its signature check, so nothing can be copied from it. Ask your administrator.',
  source_version_unverified: 'That version does not pass its signature check, so nothing can be copied from it. Choose another version.',
  human_principal_required: 'Only a person can change policy drafts.',
  conflicting_roles: 'Your role cannot propose policy changes. An admin or an operator must propose it.',
  document_invalid: 'The title or the description was not accepted. Check them and try again.',
  document_too_large: 'The description is too long. Use at most 65,536 bytes.',
  policy_model_unavailable: 'Drafting from a description is not available on this installation right now. Start from a template instead.',
  run_not_found: 'No recorded agent run has that ID in your organisation.',
  run_too_large: 'That run has too many decisions to replay. Test without it.',
};

/** Why an approved draft was not published, as the reopened draft records it. */
export const PUBLISH_FAILURE_TEXT: Readonly<Record<string, string>> = {
  change_rejected: 'Its change request was rejected.',
  change_expired: 'Its change request expired before anyone approved it.',
  execution_failed: 'Its change request was approved, but publishing failed.',
  execution_stranded: 'Its change request was approved, but publishing did not finish.',
  signing_unavailable: 'It was approved, but it could not be signed.',
  template_changed: 'The template changed after it was proposed. Test it again and propose it again.',
  draft_changed: 'The draft changed after it was proposed.',
  test_run_missing: 'It had no passing test run when it was approved.',
  rollback_source_changed: 'The version it rolls back to changed.',
  base_changed: 'Another version was published after it was proposed. Test it again and propose it again.',
  current_version_unverified: 'The policy in force did not pass its signature check.',
  source_version_unverified: 'The version it rolls back to did not pass its signature check.',
};
export const PUBLISH_FAILURE_FALLBACK = 'It was not published.';

export function studioText(reason: string): string | null {
  return Object.hasOwn(STUDIO_TEXT, reason) ? STUDIO_TEXT[reason] : null;
}

export function publishFailureText(reason: string): string {
  return Object.hasOwn(PUBLISH_FAILURE_TEXT, reason) ? PUBLISH_FAILURE_TEXT[reason] : PUBLISH_FAILURE_FALLBACK;
}

/** A refusal the studio names gets its fixed copy; anything else is a failure the page's outcome state shows. */
function refusalOr(outcome: Failure): { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure } {
  const reason = (outcome as { reason?: string }).reason;
  return reason !== undefined && studioText(reason) !== null ? { kind: 'refused', reason } : { kind: 'failed', outcome };
}

function isDraft(value: unknown): value is DraftView {
  if (!value || typeof value !== 'object') return false;
  const draft = value as Record<string, unknown>;
  return typeof draft.id === 'string' && UUID.test(draft.id) && typeof draft.template_id === 'string' && typeof draft.state === 'string'
    && Number.isInteger(draft.revision) && Number.isInteger(draft.base_version) && typeof draft.can_propose === 'boolean'
    && !!draft.overlay && typeof draft.overlay === 'object' && Array.isArray(draft.test_cases)
    && (draft.test_run === null || (!!draft.test_run && typeof draft.test_run === 'object'))
    && typeof draft.updated_by === 'string' && typeof draft.updated_at === 'string';
}

function isVersion(value: unknown): value is VersionView {
  if (!value || typeof value !== 'object') return false;
  const version = value as Record<string, unknown>;
  return Number.isInteger(version.version) && (version.version as number) > 0 && typeof version.template_id === 'string'
    && typeof version.signing_key_id === 'string' && typeof version.current === 'boolean' && typeof version.published_at === 'string'
    && typeof version.approved_by === 'string' && typeof version.published_by === 'string';
}

/** One read of a draft or a version, field by field; null when it does not read. */
export const readDraft = (value: unknown): DraftView | null => (isDraft(value) ? value : null);
export const readVersion = (value: unknown): VersionView | null => (isVersion(value) ? value : null);

function isDiffSide(value: unknown): boolean {
  return !!value && typeof value === 'object' && Number.isInteger((value as { version?: unknown }).version);
}

/** A structured diff, or null when it does not read. */
export function readDiff(value: unknown): PolicyDiffView | null {
  if (!value || typeof value !== 'object') return null;
  const diff = value as Record<string, unknown>;
  const sections = diff.sections;
  if (!isDiffSide(diff.from) || !isDiffSide(diff.to) || typeof diff.identical !== 'boolean' || typeof diff.template_changed !== 'boolean'
    || typeof diff.summary !== 'string' || !Array.isArray(sections)) return null;
  return sections.every(section => !!section && typeof section === 'object' && typeof section.property === 'string') ? diff as PolicyDiffView : null;
}

/** The template picker's entries; null when any does not read. */
export function readTemplates(items: unknown): Pick<TemplateView, 'id' | 'title' | 'description'>[] | null {
  if (!Array.isArray(items)) return null;
  const read = items.map(item => (item && typeof item === 'object' && typeof item.id === 'string' && item.id !== '' && typeof item.title === 'string'
    && typeof item.description === 'string' ? { id: item.id as string, title: item.title as string, description: item.description as string } : null));
  return read.every(item => item !== null) ? read as Pick<TemplateView, 'id' | 'title' | 'description'>[] : null;
}

/** A list's items: one item that does not read makes the whole list null, never a shorter list. */
export function readDrafts(items: unknown): DraftView[] | null {
  return Array.isArray(items) && items.every(isDraft) ? items : null;
}

/** The published versions with the one in force on top, the rest newest first as the API lists them. */
export function readVersions(items: unknown): VersionView[] | null {
  if (!Array.isArray(items) || !items.every(isVersion)) return null;
  return [...items.filter(item => item.current), ...items.filter(item => !item.current)];
}

/** The last test run as a badge: passed only while it ran on exactly the draft's content. */
export function testBadge(run: Pick<TestRunView, 'passed' | 'current'> | null): Badge {
  if (run === null) return { status: 'pending', label: 'Not tested' };
  if (!run.passed) return { status: 'denied', label: 'Failed' };
  return run.current ? { status: 'allowed', label: 'Passed' } : { status: 'pending', label: 'Out of date' };
}

export const TEMPLATE_TEST_OUTCOME: Readonly<Record<string, Badge>> = {
  pass: { status: 'allowed', label: 'Passed' },
  fail: { status: 'denied', label: 'Failed' },
  error: { status: 'denied', label: 'Error' },
  timeout: { status: 'pending', label: 'Timed out' },
};

export const CASE_STATUS: Readonly<Record<string, Badge>> = {
  passed: { status: 'allowed', label: 'Passed' },
  failed: { status: 'denied', label: 'Failed' },
  not_run: { status: 'pending', label: 'Not run' },
};

export const JSON_LIMIT = 65_536;
export const CUT_TEXT = 'Only the first 65,536 characters are shown.';

/** An overlay, test cases or a diff as two-space JSON text, cut at 65,536 characters. */
export function jsonText(value: unknown): { text: string; cut: boolean } {
  const full = JSON.stringify(value, null, 2) ?? 'null';
  return full.length > JSON_LIMIT ? { text: full.slice(0, JSON_LIMIT), cut: true } : { text: full, cut: false };
}

export type SaveResult = { kind: 'saved'; draft: DraftView } | { kind: 'changed' } | { kind: 'invalid'; field: 'overlay' | 'test_cases'; pointers: string[] }
  | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure };

/** Save sends the revision the editor holds: another save first answers 409 revision_conflict, and the person's text stays. */
export async function saveDraft(draft: Pick<DraftView, 'id' | 'revision'>, overlay: unknown, cases: unknown, key: string): Promise<SaveResult> {
  const outcome = await mutate(updatePolicyDraft, { id: draft.id }, { revision: draft.revision, overlay, test_cases: cases }, { idempotencyKey: key });
  if (outcome.kind === 'ok') return isDraft(outcome.data) ? { kind: 'saved', draft: outcome.data } : { kind: 'failed', outcome: { kind: 'retry' } };
  if (outcome.kind === 'conflict' && outcome.reason === 'revision_conflict') return { kind: 'changed' };
  const invalid = pointerProblems(outcome);
  if (invalid !== null) return { kind: 'invalid', ...invalid };
  return refusalOr(outcome);
}

export type TestResult = { kind: 'tested'; passed: boolean } | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure };

/** Test runs the template's tests and the cases on the server, and replays a recorded agent run's decisions when one is named. */
export async function testDraft(id: string, runId: string | undefined, key: string): Promise<TestResult> {
  const outcome = runId === undefined
    ? await mutate(testPolicyDraft, { id }, {}, { idempotencyKey: key })
    : await mutate(testPolicyDraftWithRun, { id }, { source: 'run', run_id: runId }, { idempotencyKey: key });
  if (outcome.kind !== 'ok') return refusalOr(outcome);
  const passed = outcome.data?.test_run?.passed;
  return typeof passed === 'boolean' ? { kind: 'tested', passed } : { kind: 'failed', outcome: { kind: 'retry' } };
}

export type FileResult = { kind: 'proposed'; changeId: string } | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure };

function filed(outcome: ApiOutcome<{ change_request_id: string | null }>): FileResult {
  if (outcome.kind !== 'ok') return refusalOr(outcome);
  const changeId = outcome.data?.change_request_id;
  return typeof changeId === 'string' && UUID.test(changeId) ? { kind: 'proposed', changeId } : { kind: 'failed', outcome: { kind: 'retry' } };
}

/** Propose files the change request that publishes the draft. One key per intended proposal, sent once: a second click replays it. */
export async function proposeDraft(id: string, key: string): Promise<FileResult> {
  return filed(await mutate(proposePolicyDraft, { id }, {}, { idempotencyKey: key, retry: false }));
}

/** Rollback files the change request that republishes version n as a new version, under the same rule as propose. */
export async function rollbackTo(n: number, key: string): Promise<FileResult> {
  return filed(await mutate(rollbackPolicyVersion, { n: String(n) }, {}, { idempotencyKey: key, retry: false }));
}

export type DraftWriteResult = { kind: 'done' } | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure };

export async function deleteDraft(id: string, key: string): Promise<DraftWriteResult> {
  const outcome = await mutate(deletePolicyDraft, { id }, undefined, { idempotencyKey: key });
  return outcome.kind === 'ok' ? { kind: 'done' } : refusalOr(outcome);
}

export async function reopenDraft(id: string, key: string): Promise<DraftWriteResult> {
  const outcome = await mutate(reopenPolicyDraft, { id }, {}, { idempotencyKey: key });
  return outcome.kind === 'ok' ? { kind: 'done' } : refusalOr(outcome);
}

export type DraftSource = { source: 'template'; templateId: string } | { source: 'current' } | { source: 'version'; version: number }
  | { source: 'document'; title: string; text: string };
export type CreateResult = { kind: 'created'; id: string } | { kind: 'refused'; reason: string } | { kind: 'failed'; outcome: Failure };
export const DOCUMENT_TITLE_MAX = 120;
export const DOCUMENT_TEXT_MAX = 65_536;

/** What the new-draft form cannot send: a title of 1 to 120 characters and a description of 1 to 65,536 bytes. */
export function documentProblems(title: string, text: string): ('title' | 'text')[] {
  const problems: ('title' | 'text')[] = [];
  const length = [...title.trim()].length;
  if (length === 0 || length > DOCUMENT_TITLE_MAX) problems.push('title');
  const bytes = new TextEncoder().encode(text).length;
  if (text.trim() === '' || bytes > DOCUMENT_TEXT_MAX) problems.push('text');
  return problems;
}

export type NewDraftForm = { source: DraftSource['source']; templateId: string; version: string; title: string; text: string };
export type NewDraftProblem = 'template' | 'version' | 'title' | 'text';

/** The new-draft form as the draft to create, or what it is missing: a listed template or version, or a title and description that fit. */
export function newDraftInput(form: NewDraftForm, templateIds: readonly string[], versions: readonly number[]): { input: DraftSource } | { problems: NewDraftProblem[] } {
  switch (form.source) {
    case 'template': return templateIds.includes(form.templateId) ? { input: { source: 'template', templateId: form.templateId } } : { problems: ['template'] };
    case 'current': return { input: { source: 'current' } };
    case 'version': return isVersionNumber(form.version) && versions.includes(Number(form.version))
      ? { input: { source: 'version', version: Number(form.version) } } : { problems: ['version'] };
    case 'document': {
      const problems = documentProblems(form.title, form.text);
      return problems.length > 0 ? { problems } : { input: { source: 'document', title: form.title, text: form.text } };
    }
  }
}

export function createBody(input: Exclude<DraftSource, { source: 'document' }>): Record<string, unknown> {
  switch (input.source) {
    case 'template': return { source: 'template', template_id: input.templateId };
    case 'current': return { source: 'current' };
    case 'version': return { source: 'version', version: input.version };
  }
}

/** A new draft from a template, the version in force, an earlier version, or a written description. */
export async function createDraft(input: DraftSource, key: string): Promise<CreateResult> {
  const outcome = input.source === 'document'
    ? await mutate(policyDraftFromDocument, {}, { title: input.title.trim(), text: input.text }, { idempotencyKey: key })
    : await mutate(createPolicyDraft, {}, createBody(input), { idempotencyKey: key });
  if (outcome.kind !== 'ok') return refusalOr(outcome);
  const id = outcome.data?.id;
  return typeof id === 'string' && UUID.test(id) ? { kind: 'created', id } : { kind: 'failed', outcome: { kind: 'retry' } };
}

export const POLICIES_INTRO = 'The policy every agent tool call is checked against. Edit a draft, test it on the server, then propose it: someone else approves it before it is published.';
export const CHANGED_TEXT = 'Someone else saved this draft since you loaded it. Your text is still here: copy what you need, reload, then save again.';
export const DIRTY_TEXT = 'You have unsaved changes. Save them before you test or propose this draft.';
export const JSON_PROBLEM_TEXT = 'This is not valid JSON. Fix it before saving.';
export const POINTER_PROBLEM_TEXT = 'The server did not accept these parts:';
export const SAVED_TEXT = 'Draft saved. Test it again before you propose it.';
export const PROPOSED_TEXT = 'Change request filed. Someone else must approve it before the policy is published.';
export const ROLLBACK_TEXT = 'Change request filed. Once someone else approves it, this version is published again as a new version.';
export const PASSED_TEXT = 'All tests passed.';
export const FAILED_TEXT = 'Some tests did not pass. See the last test run below.';
export const REOPENED_TEXT = 'The draft can be edited again.';
export const STALE_RUN_TEXT = 'The draft changed after this run. Test it again before you propose it.';
export const TIMED_OUT_TEXT = 'The run reached its time limit, so some tests did not run.';
export const RUN_ID_PROBLEM_TEXT = 'Enter the ID of an agent run, or leave it empty.';
export const RETRY_TEXT = 'No answer came back, so this may already have been done. Select it again to send the same request.';
export const DIFF_UNAVAILABLE_TEXT = 'The differences cannot be shown right now. Refresh to try again.';
export const NEW_DRAFT_INTRO = 'Start from a template, from a published version, or from a written description. The draft is yours to edit and test until you propose it.';
export const OVERLAY_HINT = 'The template settings as JSON. The server checks them against the template when you save.';
export const CASES_HINT = 'A JSON list of cases: each has a name, an input in the gateway policy input shape and an expected_outcome of allow, deny or require_approval.';
export const SOURCE_TEXT: Readonly<Record<DraftSource['source'], string>> = {
  template: 'A template', current: 'The version in force', version: 'An earlier version', document: 'A written description',
};
export const NEW_DRAFT_PROBLEM_TEXT: Readonly<Record<NewDraftProblem, string>> = {
  template: 'Choose a template.', version: 'Choose a version.', title: 'Give a title of 1 to 120 characters.',
  text: 'Write a description of at most 65,536 bytes.',
};
export const UNREADABLE_TEXT = 'The stored settings of this version cannot be read, so they are not shown.';
