/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// "Verify signature" on the decision page: GET /v1/governance/decisions/{id}/verify, then the outcome
// (reason: verified, retired_key, unsigned, ...) and the key id.
import { useState } from 'react';
import { verifyDecision, type BrowserRead, type DecisionVerification } from '../../lib/api/decisions';
import { Button } from '../ui/Button';
import { Alert } from '../ui/States';

const PROBLEM: Record<Exclude<BrowserRead<DecisionVerification>['status'], 'ok'>, string> = {
  unauthorized: 'Sign in again to verify.',
  forbidden: 'Verifying a decision needs the auditor, admin or agent-owner role.',
  not_found: 'This decision was not found in your workspace.',
  unavailable: 'Verification is unavailable; nothing was checked.',
};

export function VerifyDecision({ id }: { id: string }) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<BrowserRead<DecisionVerification> | null>(null);
  async function run() {
    setBusy(true);
    setResult(null);
    setResult(await verifyDecision(id));
    setBusy(false);
  }
  return <div className="stack-tight" data-testid="verify-decision">
    <div className="button-row"><Button data-action="verify-signature" disabled={busy} onClick={() => void run()}>{busy ? 'Verifying…' : 'Verify signature'}</Button></div>
    {result && result.status !== 'ok' ? <Alert tone="danger">{PROBLEM[result.status]}</Alert> : null}
    {result && result.status === 'ok' ? <Alert tone={result.value.valid ? 'success' : 'danger'} data-testid="verify-decision-result">
      <strong>{result.value.valid ? 'Signature valid' : 'Signature not valid'}</strong>
      <dl className="detail-list">
        <dt>Outcome</dt><dd className="mono">{result.value.reason}</dd>
        <dt>Key id</dt><dd className="mono">{result.value.key_id ?? '—'}</dd>
        {result.value.signed_at ? <><dt>Signed at</dt><dd className="mono">{result.value.signed_at}</dd></> : null}
      </dl>
    </Alert> : null}
  </div>;
}
