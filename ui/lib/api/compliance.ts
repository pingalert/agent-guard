// client for the compliance report export, GET /v1/compliance/report?from=&to=&format=json|csv
// (scope audit.read; the control API audits every export). The browser calls the same-origin
// public route through apiFetch; the tenant and identity are the control API's decision.

import { apiFetch } from './transport';
import { licenceRequiredFrom } from './licence';

export type ReportFormat = 'json' | 'csv';

/** The widest window the route accepts (92 days). */
export const MAX_REPORT_WINDOW_MS = 92 * 24 * 60 * 60 * 1000;

export type ReportResult =
  | { status: 'ok'; filename: string; mime: string; body: string }
  | { status: 'licence_required'; feature: string }
  | { status: 'invalid' | 'forbidden' | 'not_entitled' | 'unauthorized' | 'unavailable' };

/** The request path. Empty bounds are left out so the control API applies its default (last 30 days). */
export function complianceReportPath(from: string, to: string, format: ReportFormat): string {
  const q = new URLSearchParams();
  if (from) q.set('from', from);
  if (to) q.set('to', to);
  q.set('format', format);
  return `/v1/compliance/report?${q.toString()}`;
}

/** A message for a window that cannot be exported, or null; the control API checks it again. */
export function validateReportWindow(from: string, to: string): string | null {
  const start = from ? Date.parse(from) : null, end = to ? Date.parse(to) : null;
  if ((start !== null && Number.isNaN(start)) || (end !== null && Number.isNaN(end))) return 'Enter the window as RFC 3339 timestamps.';
  if (start !== null && end !== null) {
    if (start >= end) return 'The window start must be before its end.';
    if (end - start > MAX_REPORT_WINDOW_MS) return 'The report window is limited to 92 days.';
  }
  return null;
}

/** Fetches the report. The body is returned as text so a download is byte-for-byte what was digested. */
export async function fetchComplianceReport(from: string, to: string, format: ReportFormat): Promise<ReportResult> {
  try {
    const response = await apiFetch(complianceReportPath(from, to, format), { headers: { Accept: format === 'csv' ? 'text/csv' : 'application/json' } });
    if (response.status === 400) return { status: 'invalid' };
    if (response.status === 401) return { status: 'unauthorized' };
    if (response.status === 403) {
      const licence = await licenceRequiredFrom(response);
      return licence ? { status: 'licence_required', feature: licence.feature } : { status: 'forbidden' };
    }
    if (response.status === 404) return { status: 'not_entitled' };
    if (!response.ok) return { status: 'unavailable' };
    return { status: 'ok', filename: `compliance-report.${format}`, mime: format === 'csv' ? 'text/csv' : 'application/json', body: await response.text() };
  } catch {
    return { status: 'unavailable' };
  }
}

// ---- verify a previously exported report (POST /v1/compliance/report/verify, audit.read) ----

export interface ReportVerification { valid: boolean; key_id: string; reason: string }
export type VerifyResult =
  | { status: 'ok'; verification: ReportVerification }
  | { status: 'not_json' | 'invalid' | 'unauthorized' | 'forbidden' | 'not_entitled' | 'unavailable' };

export function toReportVerification(raw: unknown): ReportVerification | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const o = raw as Record<string, unknown>;
  if (typeof o.valid !== 'boolean') return null;
  return { valid: o.valid, key_id: typeof o.key_id === 'string' ? o.key_id : '', reason: typeof o.reason === 'string' ? o.reason : '' };
}

/** Posts the exported document's text as it is (whitespace changes only are allowed). A file that is not JSON is refused here. */
export async function verifyComplianceReport(text: string): Promise<VerifyResult> {
  try { JSON.parse(text); } catch { return { status: 'not_json' }; }
  try {
    const response = await apiFetch('/v1/compliance/report/verify', { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: text });
    if (response.status === 400) return { status: 'invalid' };
    if (response.status === 401) return { status: 'unauthorized' };
    if (response.status === 403) return { status: 'forbidden' };
    if (response.status === 404) return { status: 'not_entitled' };
    if (!response.ok) return { status: 'unavailable' };
    const verification = toReportVerification((await response.json()) as unknown);
    return verification ? { status: 'ok', verification } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}
