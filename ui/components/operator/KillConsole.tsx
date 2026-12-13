/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own
// jsx transform, exercised by ui/e2e/kill-recovery.spec.ts).
'use client';
// Operator kill console: engage a scoped kill (scope, scope_id, reason,
// optional expiry) and hand each engaged kill straight to a RecoveryWizard so acknowledge
// and confirmed re-enable are always the very next available action, never a separate,
// easy-to-skip step. Structural enforcement, not CSS-hidden: the engage form requires
// scope, scope_id and reason (native `required`) and this component never engages with an
// empty/whitespace reason (spec "Require scope, reason, expiry, acknowledgement").
import { useState } from 'react';
import { engageKill, fetchKillRecovery, fetchKills, KNOWN_SCOPES, orderKills, toRecoveryView, type KillApiResult, type KillScope, type RecoveryViewRow } from '../../lib/api/kill';
import { fromUtcInput } from '../../lib/api/gov';
import { RecoveryWizard } from './RecoveryWizard';
import { forbiddenCopy, KILL_ENGAGE } from '../../lib/access';
import { useActionGate } from '../access';
import { Panel } from '../ui/PageHeader';
import { Button } from '../ui/Button';
import { FormActions, FormGrid, SelectField, TextField } from '../ui/Form';
import { Alert, EmptyState } from '../ui/States';

// engaging, acknowledging and re-enabling a kill need kill.engage (operator or admin, internal/shared/kill).

const KILL_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** Why the list is not shown; null when it was read. A refusal for the role is not an outage. */
function listProblem(status: KillApiResult<unknown>['status'], role: string): string | null {
  if (status === 'ok') return null;
  if (status === 'forbidden') return forbiddenCopy(role);
  if (status === 'not_entitled') return 'This control API does not serve the kill routes.';
  if (status === 'unauthorized') return 'Sign in again to see the kills of this tenant.';
  return 'The kill list could not be read. Reload the page, or look a kill up by its id.';
}

// the console opens with the tenant's kills (GET /v1/kill, read by the page): `initial` is the first page,
// newest first, plus the kill a link names (/operator/kill?kill=<id>, from a run timeline or the decision log) when
// that page does not hold it. They are shown engaged first, then acknowledged, then the finished ones; `focusId` (the
// linked kill) leads. `nextCursor` is the next page, read on demand; `listStatus` says why there is no list.
export function KillConsole({ initial = [], focusId = '', nextCursor = null, listStatus = 'ok' }: {
  initial?: readonly RecoveryViewRow[]; focusId?: string; nextCursor?: string | null; listStatus?: KillApiResult<unknown>['status'];
}) {
  const [scope, setScope] = useState<KillScope>('agent');
  const [scopeId, setScopeId] = useState('');
  const [reason, setReason] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [engaged, setEngaged] = useState<RecoveryViewRow[]>(() => orderKills(initial, focusId));
  const [cursor, setCursor] = useState<string | null>(nextCursor);
  const [moreBusy, setMoreBusy] = useState(false);
  const [moreError, setMoreError] = useState<string | null>(null);

  const gate = useActionGate(KILL_ENGAGE);
  // a kill that is not on the pages shown (an older one) can still be looked up by id
  // (GET /v1/kill/{id}) and handed to the same RecoveryWizard.
  const [lookupId, setLookupId] = useState('');
  const [lookupBusy, setLookupBusy] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  async function handleLookup(event: React.FormEvent) {
    event.preventDefault();
    const id = lookupId.trim();
    if (!KILL_ID.test(id)) { setLookupError('Enter a kill id (UUID).'); return; }
    setLookupBusy(true);
    setLookupError(null);
    const result = await fetchKillRecovery(id);
    setLookupBusy(false);
    if (result.status === 'ok') {
      setEngaged((prev) => [result.data, ...prev.filter((r) => r.id !== result.data.id)]);
      setLookupId('');
    } else {
      setLookupError(result.status === 'not_entitled' ? 'No kill with that id in this tenant.' : result.status === 'forbidden' ? forbiddenCopy(gate.role)
        : result.status === 'invalid' ? result.message : 'Look-up failed: ' + result.status);
    }
  }
  // The next page of the list (older kills), appended below what is shown, in the same order.
  async function handleMore() {
    if (!cursor) return;
    setMoreBusy(true);
    setMoreError(null);
    const result = await fetchKills(cursor);
    setMoreBusy(false);
    if (result.status !== 'ok') { setMoreError(listProblem(result.status, gate.role)); return; }
    setEngaged((prev) => [...prev, ...orderKills(result.data.rows).filter((row) => !prev.some((p) => p.id === row.id))]);
    setCursor(result.data.nextCursor);
  }
  const problem = listProblem(listStatus, gate.role);
  const denying = engaged.filter((row) => row.state === 'engaged' || row.state === 'acknowledged').length;
  const canEngage = gate.allowed && scopeId.trim().length > 0 && reason.trim().length > 0 && !busy;

  async function handleEngage(event: React.FormEvent) {
    event.preventDefault();
    if (!canEngage) return;
    setBusy(true);
    setError(null);
    // the expiry field is read as UTC and sent as RFC3339 (the handler's format).
    const result = await engageKill(scope, scopeId.trim(), reason.trim(), fromUtcInput(expiresAt) || undefined);
    setBusy(false);
    if (result.status !== 'ok') {
      setError(result.status === 'invalid' ? result.message : result.status === 'forbidden' ? forbiddenCopy(gate.role) : 'Engage failed: ' + result.status);
      return;
    }
    // A just-engaged kill is 'engaged' by construction (its expires_at, if any, was
    // required to be in the future at engage time); status is set explicitly rather than
    // left for toRecoveryView to guess, since the engage response carries no status field
    // of its own.
    const row = toRecoveryView({ id: result.data.id, scope: result.data.scope, scope_id: result.data.scope_id, reason: result.data.reason, expires_at: fromUtcInput(expiresAt) || null, ack_at: null, status: 'engaged' });
    setEngaged((prev) => [row, ...prev.filter((r) => r.id !== row.id)]);
    setScopeId('');
    setReason('');
    setExpiresAt('');
  }

  // the engage form is a panel (danger action, reason shown when off); each engaged kill
  // is a recovery panel below it. The page header carries the title and the explanation.
  return (
    <section className="kill-console" aria-label="Kill console">
      <Panel title="Engage a kill" description="Scope, scope ID and reason are required.">
        <form data-testid="engage-form" onSubmit={(event) => void handleEngage(event)} className="form-panel">
          <FormGrid>
            <SelectField id="scope" label="Scope" data-testid="scope-select" value={scope} onChange={(event) => setScope(event.target.value as KillScope)}>
              {KNOWN_SCOPES.map((value) => <option key={value} value={value}>{value}</option>)}
            </SelectField>
            <TextField id="scope-id" label="Scope ID" data-testid="scope-id-input" required value={scopeId} onChange={(event) => setScopeId(event.target.value)} autoComplete="off" />
            <TextField id="expires-at" label="Expiry (optional, UTC)" data-testid="expires-at-input" type="datetime-local" value={expiresAt}
              onChange={(event) => setExpiresAt(event.target.value)} help="Leave empty for a kill that stays until recovered." />
          </FormGrid>
          <TextField id="reason" label="Reason" data-testid="reason-input" required value={reason} onChange={(event) => setReason(event.target.value)}
            help="Recorded in the audit trail." />
          <FormActions>
            <Button type="submit" variant="danger" data-action="engage" disabled={!canEngage} data-testid="engage-submit"
              denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>
              {busy ? 'Engaging…' : 'Engage kill'}
            </Button>
          </FormActions>
          {error ? <Alert tone="danger" data-testid="engage-error">{error}</Alert> : null}
        </form>
      </Panel>

      <Panel title="Look up a kill" description="Every kill of this tenant is listed below, newest first. A kill that is not on the pages shown can be opened by its id.">
        <form data-testid="lookup-form" onSubmit={(event) => void handleLookup(event)} className="filter-bar">
          <TextField id="kill-lookup-id" label="Kill id" className="mono" value={lookupId} onChange={(event) => setLookupId(event.target.value)} autoComplete="off" placeholder="UUID" />
          <Button type="submit" variant="secondary" data-action="lookup-kill" disabled={lookupBusy || !gate.allowed}
            denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{lookupBusy ? 'Looking up…' : 'Look up'}</Button>
        </form>
        {lookupError ? <Alert tone="danger" data-testid="lookup-error">{lookupError}</Alert> : null}
      </Panel>

      <div data-testid="engaged-list" className="recovery-list">
        {problem && engaged.length > 0 ? <Alert tone="neutral" data-testid="kill-list-problem">{problem}</Alert> : null}
        {engaged.length === 0 ? (
          problem
            ? <EmptyState title="No kills to show" data-testid="no-kills">{problem}</EmptyState>
            : <EmptyState title="No kills in this tenant" data-testid="no-kills">Nothing has been engaged in this tenant. A kill engaged above or through the API appears in this list.</EmptyState>
        ) : (
          <>
            <p className="muted" data-testid="kill-list-summary">
              {engaged.length} {engaged.length === 1 ? 'kill' : 'kills'} shown, {denying} still denying calls. Engaged first, then acknowledged, then recovered and expired; newest first in each group.
            </p>
            {engaged.map((row) => (
              <RecoveryWizard
                key={row.id}
                row={row}
                onChange={(next) => setEngaged((prev) => prev.map((r) => (r.id === next.id ? next : r)))}
              />
            ))}
          </>
        )}
        {cursor ? (
          <div className="button-row">
            <Button variant="secondary" data-action="older-kills" disabled={moreBusy} onClick={() => void handleMore()}>{moreBusy ? 'Loading…' : 'Show older kills'}</Button>
          </div>
        ) : null}
        {moreError ? <Alert tone="danger" data-testid="kill-list-more-error">{moreError}</Alert> : null}
      </div>
    </section>
  );
}
