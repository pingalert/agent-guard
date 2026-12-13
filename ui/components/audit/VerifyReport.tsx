/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// "Verify a report" on the audit trail page: reads a previously exported compliance report (JSON) in the
// browser and posts it to POST /v1/compliance/report/verify. Shows valid or invalid, the key id and the reason.
import { useState } from 'react';
import { verifyComplianceReport, type VerifyResult } from '../../lib/api/compliance';
import { Alert } from '../ui/States';

const COPY: Record<Exclude<VerifyResult['status'], 'ok'>, string> = {
  not_json: 'That file is not JSON. Choose the JSON report you exported.',
  invalid: 'The service could not read this as an exported report. Choose the exact JSON file that was exported.',
  unauthorized: 'Sign in again to verify.',
  forbidden: 'Verifying a report needs the auditor or admin role.',
  not_entitled: 'The compliance report is not enabled for this workspace.',
  unavailable: 'Verification is unavailable; nothing was checked.',
};

export function VerifyReport() {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<VerifyResult | null>(null);

  async function onFile(file: File | undefined) {
    if (!file) return;
    setBusy(true);
    setResult(null);
    let text = '';
    try { text = await file.text(); } catch { text = ''; }
    setResult(await verifyComplianceReport(text));
    setBusy(false);
  }

  return <div className="form-panel" data-testid="verify-report">
    <div className="field">
      <label htmlFor="verify-report-file">Verify a report</label>
      <input id="verify-report-file" type="file" accept="application/json,.json" disabled={busy} onChange={(e) => void onFile(e.target.files?.[0])} />
      <p className="muted small">Choose a compliance report you exported earlier (JSON). The file is read in your browser and checked against the workspace's signing keys.</p>
    </div>
    {busy ? <p className="muted small" role="status">Verifying…</p> : null}
    {result && result.status !== 'ok' ? <Alert tone="danger" role="status">{COPY[result.status]}</Alert> : null}
    {result && result.status === 'ok' ? <Alert tone={result.verification.valid ? 'success' : 'danger'} role="status" data-testid="verify-report-result">
      <strong>{result.verification.valid ? 'Valid' : 'Invalid'}</strong>
      <dl className="detail-list">
        <dt>Key id</dt><dd className="mono">{result.verification.key_id || '—'}</dd>
        {result.verification.valid ? null : <><dt>Reason</dt><dd className="mono">{result.verification.reason || '—'}</dd></>}
      </dl>
    </Alert> : null}
  </div>;
}
