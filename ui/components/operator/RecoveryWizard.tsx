/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own
// jsx transform, exercised by ui/e2e/kill-recovery.spec.ts).
'use client';
import { forbiddenCopy } from '../../lib/access';
import { useAccess } from '../access';
// Operator recovery wizard: acknowledge -> confirm scope -> re-enable.
//
// Structural enforcement, not CSS-hidden (same rule as ui/components/agents/InventoryList.tsx):
// this component renders solely from `row.state` (already fail-closed by
// ui/lib/api/kill.ts `toRecoveryView`, itself trusting only the server's authoritative
// `status` field) and never re-derives the recovery state itself. An 'engaged' row gets
// only an Acknowledge control; a 'reenabled', 'expired' or 'invalid' row gets no mutating
// control at all -- there is no hidden acknowledge/re-enable button to reveal. 'expired' is
// terminal: the server refuses both acknowledge and
// re-enable for it, and this wizard never offers either.
//
// Recovery must never silently un-kill: the re-enable submit button stays disabled until
// the operator types the kill's own scope id into the confirmation field and it matches
// exactly (ui/lib/api/kill.ts `canReenable`, the same fail-closed rule the server enforces
// -- spec "re-enable of a different scope fails closed"). This module never derives that
// confirmation from the row automatically.
import { useState } from 'react';
import { acknowledgeKill, canReenable, reenableKill, type RecoveryViewRow } from '../../lib/api/kill';
import { Button } from '../ui/Button';
import { FormActions, TextAreaField, TextField } from '../ui/Form';
import { StateBadge } from '../ui/Badge';
import { Alert } from '../ui/States';

export interface RecoveryWizardProps {
  row: RecoveryViewRow;
  onChange?: (next: RecoveryViewRow) => void;
}

const STATE_LABEL: Record<RecoveryViewRow['state'], string> = {
  engaged: 'Engaged — denying calls',
  acknowledged: 'Acknowledged — awaiting confirmed re-enable',
  reenabled: 'Recovered',
  expired: 'Expired — no longer denying',
  invalid: 'Unavailable',
};

export function RecoveryWizard({ row, onChange }: RecoveryWizardProps) {
  const [confirmScopeId, setConfirmScopeId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [evidence, setEvidence] = useState('');
  const role = useAccess()?.role;

  if (row.state === 'invalid') {
    return (
      <section className="recovery-wizard" data-state="invalid">
        <Alert tone="danger">This kill&apos;s recovery state could not be verified. No action is available.</Alert>
      </section>
    );
  }

  const canConfirmReenable = canReenable(row, row.scope, confirmScopeId);

  async function handleAcknowledge() {
    setBusy(true);
    setError(null);
    const result = await acknowledgeKill(row.id);
    setBusy(false);
    if (result.status === 'ok') {
      onChange?.(result.data);
    } else if (result.status === 'invalid') {
      setError(result.message);
    } else if (result.status === 'forbidden') {
      setError(forbiddenCopy(role));
    } else {
      setError('Acknowledge failed: ' + result.status);
    }
  }

  async function handleReenable() {
    if (!canConfirmReenable) return; // structural guard, mirrors the disabled button below
    setBusy(true);
    setError(null);
    const result = await reenableKill(row.id, row.scope, confirmScopeId, evidence || undefined);
    setBusy(false);
    if (result.status === 'ok') {
      onChange?.(result.data);
    } else if (result.status === 'invalid') {
      setError(result.message);
    } else if (result.status === 'forbidden') {
      setError(forbiddenCopy(role));
    } else if (result.status === 'conflict') {
      setError('Another re-enable with different details already completed for this kill.');
    } else {
      setError('Re-enable failed: ' + result.status);
    }
  }

  return (
    <section className="recovery-wizard panel" data-state={row.state} data-kill-id={row.id}>
      <div className="panel-header"><h2>Recovery <StateBadge state={row.state} label={STATE_LABEL[row.state]} /></h2></div>
      <dl className="meta-list">
        <dt>Scope</dt>
        <dd data-testid="scope">{row.scope}</dd>
        <dt>Scope ID</dt>
        <dd data-testid="scope-id"><code>{row.scope_id}</code></dd>
        <dt>Reason</dt>
        <dd data-testid="reason">{row.reason}</dd>
        {row.mttk_ms !== null ? (
          <>
            <dt>MTTK</dt>
            <dd data-testid="mttk-ms">{row.mttk_ms} ms</dd>
          </>
        ) : null}
      </dl>

      {error ? <Alert tone="danger" data-testid="recovery-error">{error}</Alert> : null}

      {row.state === 'engaged' ? (
        <FormActions>
          <Button variant="primary" data-action="acknowledge" disabled={busy} onClick={handleAcknowledge}>Acknowledge kill</Button>
        </FormActions>
      ) : null}

      {row.state === 'acknowledged' ? (
        <form
          data-testid="reenable-form"
          className="form-panel"
          onSubmit={(event) => {
            event.preventDefault();
            void handleReenable();
          }}
        >
          <TextField id={`confirm-scope-id-${row.id}`} data-testid="confirm-scope-id" label={<>Type the scope id (<code>{row.scope_id}</code>) to confirm re-enable</>}
            value={confirmScopeId} onChange={(event) => setConfirmScopeId(event.target.value)} autoComplete="off" />
          <TextAreaField id={`evidence-${row.id}`} data-testid="evidence" label="Post-incident evidence (optional)" value={evidence}
            onChange={(event) => setEvidence(event.target.value)} />
          <FormActions>
            <Button type="submit" variant="primary" data-action="reenable" disabled={busy} data-testid="reenable-submit"
              disabledReason={canConfirmReenable ? undefined : 'Type the exact scope id to enable this.'}>
              Re-enable this scope
            </Button>
          </FormActions>
        </form>
      ) : null}

      {row.state === 'reenabled' ? <Alert tone="success" data-testid="recovered-notice">This scope has been safely re-enabled.</Alert> : null}

      {row.state === 'expired' ? (
        <Alert tone="neutral" data-testid="expired-notice">
          This kill&apos;s expiry has passed; it is no longer denying calls. Expired is terminal -- acknowledge and re-enable are
          both unavailable.
        </Alert>
      ) : null}
    </section>
  );
}
