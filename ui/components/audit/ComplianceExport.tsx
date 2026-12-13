/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// "Export compliance report" on the audit trail page. Calls the public route through
// ui/lib/api/compliance.ts and hands the answer to the browser as a file. Every export is
// audited by the control API (audit.read).
import { useState } from 'react';
import { fetchComplianceReport, validateReportWindow, type ReportFormat, type ReportResult } from '../../lib/api/compliance';
import { Button } from '../ui/Button';
import { SelectField, TextField, FormActions, FormGrid } from '../ui/Form';
import { Alert } from '../ui/States';
import { LicenceRequired } from '../ui/LicenceRequired';

const COPY: Record<Exclude<ReportResult['status'], 'ok' | 'licence_required'>, string> = {
  invalid: 'The control API rejected this window or format.',
  unauthorized: 'Sign in again to export.',
  forbidden: 'Exporting the compliance report needs the auditor or admin role.',
  not_entitled: 'The compliance report is not enabled for this workspace (it follows the policy pack).',
  unavailable: 'The report is unavailable; nothing was exported.',
};

function download(result: Extract<ReportResult, { status: 'ok' }>) {
  const url = URL.createObjectURL(new Blob([result.body], { type: result.mime }));
  const link = document.createElement('a');
  link.href = url;
  link.download = result.filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export function ComplianceExport({ defaultFrom, defaultTo }: { defaultFrom: string; defaultTo: string }) {
  const [from, setFrom] = useState(defaultFrom);
  const [to, setTo] = useState(defaultTo);
  const [format, setFormat] = useState<ReportFormat>('json');
  const [busy, setBusy] = useState(false);
  const [licence, setLicence] = useState<string | null>(null);
  const [message, setMessage] = useState<{ tone: 'danger' | 'success'; text: string } | null>(null);

  async function onExport() {
    const problem = validateReportWindow(from, to);
    if (problem) return setMessage({ tone: 'danger', text: problem });
    setBusy(true);
    setMessage(null);
    setLicence(null);
    const result = await fetchComplianceReport(from, to, format);
    setBusy(false);
    if (result.status === 'licence_required') return setLicence(result.feature);
    if (result.status !== 'ok') return setMessage({ tone: 'danger', text: COPY[result.status] });
    download(result);
    setMessage({ tone: 'success', text: `Exported ${result.filename}. The export is recorded in the audit log.` });
  }

  return <div className="form-panel" data-testid="compliance-export">
    <FormGrid>
      <TextField id="compliance-from" label="From" value={from} onChange={(e) => setFrom(e.target.value)} placeholder="2026-09-14T00:00:00Z" help="RFC 3339, UTC. Empty: 30 days before To." />
      <TextField id="compliance-to" label="To" value={to} onChange={(e) => setTo(e.target.value)} placeholder="2026-10-14T00:00:00Z" help="At most 92 days after From. Empty: now." />
      <SelectField id="compliance-format" label="Format" value={format} onChange={(e) => setFormat(e.target.value as ReportFormat)}>
        <option value="json">JSON (with manifest digest)</option>
        <option value="csv">CSV</option>
      </SelectField>
    </FormGrid>
    <FormActions><Button type="button" variant="primary" disabled={busy} onClick={onExport}>Export compliance report</Button></FormActions>
    {licence ? <LicenceRequired feature={licence} /> : null}
    {message ? <Alert tone={message.tone === 'danger' ? 'danger' : 'neutral'} role="status">{message.text}</Alert> : null}
  </div>;
}
