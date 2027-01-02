import { utcTitle } from '../../design';
import { type ComplianceReport, complianceReport, complianceVerify, type ReportVerifyView } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { type Badge, SCOPE_TEXT } from '../operate/labels';
import { DECISION_OUTCOME, fixedText, REPORT_VERIFY_TEXT, SIGNATURE_STATE, verifyBadge } from './labels';
import { presetWindow, type Window, windowOf } from './query';

export const COMPLIANCE_PATH = '/audit/compliance';
export const COMPLIANCE_TITLE = 'Compliance report';
export const COMPLIANCE_CAPABILITY = 'audit.read';
export const SIGNED_EVIDENCE = 'evidence.signed_packs';
export const REPORT_MAX_DAYS = 92;
export const REPORT_DEFAULT_DAYS = 30;
export const VERIFY_MAX_BYTES = 4 * 1024 * 1024;
export const REPORT_PRESETS = [['7d', 'Last 7 days'], ['30d', 'Last 30 days'], ['90d', 'Last 90 days']] as const;

export const INTRO_TEXT = 'Choose a window of up to 92 days to build the signed report of the policy decisions, approvals, kill switch events and audit chain of your organisation. Each build checks the audit chain and is recorded in the audit trail.';
export const VERIFY_TITLE = 'Verify a downloaded report';
export const VERIFY_INTRO = 'Choose a report you downloaded as JSON, unchanged. The console sends the file as it is and shows whether its contents and signature still hold. The file is not shown or kept.';
export const CHAIN_BROKEN_TEXT = 'An audit event does not match its hash or does not link to the event before it. Treat the audit trail from that event on as unverified.';
export const NO_EVENTS_TEXT = 'There are no audit events in this window.';
export const TOO_LARGE_TEXT = 'This file is larger than 4 MiB, more than any compliance report. Choose the JSON file you downloaded from this page.';
export const NOT_JSON_TEXT = 'This file is not JSON. Choose the JSON file you downloaded from this page, not the CSV.';
export const UNKNOWN_REASON_TEXT = 'The check gave an answer this console does not know.';

export const CHAIN_INTACT: Badge = { status: 'allowed', label: 'Chain intact' };
export const NO_EVENTS: Badge = { status: 'pending', label: 'No events' };
export const SIGNED: Badge = { status: 'allowed', label: 'Signed' };
export const NOT_CHECKED: Badge = { status: 'denied', label: 'Not checked' };

const REPORT_RULE = { maxDays: REPORT_MAX_DAYS, defaultHours: REPORT_DEFAULT_DAYS * 24 };
const OUTCOME_ORDER = Object.keys(DECISION_OUTCOME);
const SCOPE_ORDER = Object.keys(SCOPE_TEXT);

/** What the address asks for: no window shows the form (nothing is read); a window builds the report; a bad one is refused. */
export function reportRequest(params: URLSearchParams, now: Date): { kind: 'form'; window: Window } | { kind: 'build'; window: Window } | { kind: 'invalid' } {
  const { window, invalid } = windowOf(params, now, REPORT_RULE);
  if (invalid) return { kind: 'invalid' };
  return { kind: params.get('from') ? 'build' : 'form', window };
}

export function reportPresets(now: Date): { label: string; window: Window }[] {
  return REPORT_PRESETS.map(([id, label]) => ({ label, window: presetWindow(id, now) }));
}

/** This page built for a window: the address a retry goes back to. */
export function reportHref(window: Window): string {
  return `${COMPLIANCE_PATH}?${new URLSearchParams({ from: window.from, to: window.to })}`;
}

export function downloadHref(window: Window, format: 'json' | 'csv'): string {
  return `${complianceReport.spec.path}?${new URLSearchParams({ from: window.from, to: window.to, format })}`;
}

export function downloadName(window: Window, format: 'json' | 'csv'): string {
  return `compliance-report-${window.from.slice(0, 10)}-${window.to.slice(0, 10)}.${format}`;
}

/** An instant as `YYYY-MM-DD HH:MM:SS UTC`, or "Unknown time". */
export function utcText(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unknown time' : utcTitle(date);
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Whether a read is a report the summary can show. */
export function isReport(value: unknown): value is ComplianceReport {
  if (!isObject(value)) return false;
  const { window, decisions, approvals, kill_events: kills, audit_chain: chain, evidence_index: index, signature } = value;
  return isObject(window) && typeof window.from === 'string' && typeof window.to === 'string'
    && isObject(decisions) && typeof decisions.total === 'number' && isObject(decisions.by_outcome)
    && isObject(approvals) && isObject(kills) && typeof kills.total === 'number' && isObject(kills.by_scope)
    && typeof value.attestation_failures === 'number' && isObject(chain) && typeof chain.ok === 'boolean'
    && isObject(index) && Array.isArray(index.rows) && typeof index.source_sha256 === 'string'
    && typeof value.manifest_sha256 === 'string' && (signature === null || (isObject(signature) && typeof signature.key_id === 'string'));
}

/** The keys of `counts` in the order of `known`, then any other key in sorted order. */
function ordered(counts: Readonly<Record<string, number>>, known: readonly string[]): string[] {
  const keys = Object.keys(counts);
  return [...known.filter(key => keys.includes(key)), ...keys.filter(key => !known.includes(key)).sort()];
}

const eventCount = (n: number): string => `${n} event${n === 1 ? '' : 's'}`;

export type ReportSummary = {
  decisions: { total: number; rows: { outcome: string; badge: Badge | null; count: number }[] };
  approvals: { granted: number; refused: number; expired: number };
  kills: { total: number; rows: { scope: string; text: string | null; count: number }[] };
  attestationFailures: number;
  chain: { badge: Badge; text: string; reason: string | null };
  evidence: { rows: number; sourceDigest: string };
  manifest: string;
  signature: { badge: Badge; keyId: string | null };
};

function chainOf(chain: ComplianceReport['audit_chain']): ReportSummary['chain'] {
  if (!chain.ok) {
    const label = chain.broken_at_sequence === undefined ? 'Chain broken' : `Chain broken at sequence ${chain.broken_at_sequence}`;
    return { badge: { status: 'denied', label }, text: CHAIN_BROKEN_TEXT, reason: chain.reason ?? null };
  }
  if (chain.truncated) {
    return { badge: CHAIN_INTACT, text: `Checked the first ${eventCount(chain.rows_checked)}, the most one report checks. Later events in this window were not checked.`, reason: null };
  }
  if (chain.events === 0) return { badge: NO_EVENTS, text: NO_EVENTS_TEXT, reason: null };
  return { badge: CHAIN_INTACT, text: `Checked ${eventCount(chain.rows_checked)}: every event matches its hash and links to the one before it.`, reason: null };
}

/** What the page shows of a report: counts, the chain check, the evidence index's size and digest (never its rows), the manifest and the signature. */
export function reportSummary(r: ComplianceReport): ReportSummary {
  return {
    decisions: { total: r.decisions.total, rows: ordered(r.decisions.by_outcome, OUTCOME_ORDER).map(outcome => ({
      outcome, badge: Object.hasOwn(DECISION_OUTCOME, outcome) ? DECISION_OUTCOME[outcome] : null, count: r.decisions.by_outcome[outcome] })) },
    approvals: { granted: r.approvals.granted, refused: r.approvals.refused, expired: r.approvals.expired },
    kills: { total: r.kill_events.total, rows: ordered(r.kill_events.by_scope, SCOPE_ORDER).map(scope => ({
      scope, text: fixedText(SCOPE_TEXT, scope), count: r.kill_events.by_scope[scope] })) },
    attestationFailures: r.attestation_failures,
    chain: chainOf(r.audit_chain),
    evidence: { rows: r.evidence_index.rows.length, sourceDigest: r.evidence_index.source_sha256 },
    manifest: r.manifest_sha256,
    signature: r.signature === null ? { badge: SIGNATURE_STATE.unsigned, keyId: null } : { badge: SIGNED, keyId: r.signature.key_id },
  };
}

export type VerifyResult = { kind: 'result'; view: ReportVerifyView } | { kind: 'too_large' } | { kind: 'not_json' } | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };

/** Checks a downloaded report: refused here when too large or not JSON, else posted exactly as read. */
export async function verifyReport(text: string, key: string): Promise<VerifyResult> {
  if (new TextEncoder().encode(text).length > VERIFY_MAX_BYTES) return { kind: 'too_large' };
  try {
    JSON.parse(text);
  } catch {
    return { kind: 'not_json' };
  }
  const outcome = await mutate(complianceVerify, {}, undefined, { rawBody: text, idempotencyKey: key });
  if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
  const view = outcome.data;
  if (!isObject(view) || typeof view.valid !== 'boolean' || typeof view.reason !== 'string') return { kind: 'failed', outcome: { kind: 'retry' } };
  return { kind: 'result', view };
}

/** The answer of a check as a badge, fixed copy, the signing key and, for an answer the console does not know, the answer as code. */
export function verifyNotice(result: Exclude<VerifyResult, { kind: 'failed' }>): { badge: Badge; text: string; keyId: string | null; code: string | null } {
  if (result.kind === 'too_large') return { badge: NOT_CHECKED, text: TOO_LARGE_TEXT, keyId: null, code: null };
  if (result.kind === 'not_json') return { badge: NOT_CHECKED, text: NOT_JSON_TEXT, keyId: null, code: null };
  const { valid, reason, key_id: keyId } = result.view;
  const text = fixedText(REPORT_VERIFY_TEXT, reason);
  return { badge: verifyBadge(valid, reason), text: text ?? UNKNOWN_REASON_TEXT, keyId: keyId ? keyId : null, code: text === null ? reason : null };
}
