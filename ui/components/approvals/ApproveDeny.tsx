/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own
// jsx transform, exercised by ui/e2e/approval-approve.spec.ts).
'use client';
// Minimal HITL inbox controls. ApproveDeny posts the public
// approve/deny HTTP for one pending ApprovalRequest; ApprovalRows lists pending requests
// with exactly that control. Structural, not CSS-hidden: a request that is not pending
// renders no button at all, and a button is disabled while its decision is in flight.
// No arguments or risk breakdown are rendered here (owns the
// rich /approvals/inbox view and must not rewrite this file or ui/lib/api/approvals.ts).
import { useState } from 'react';
import { MAX_DECISION_REASON, newDecisionKey, submitCoApprove, submitDecision, type ApprovalRequestV1, type ApprovalsTransport, type Decision, type DecisionResult } from '../../lib/api/approvals';
import { NoAccess, useActionGate } from '../access';
import { Button } from '../ui/Button';
import { TextField } from '../ui/Form';
import { DataTable } from '../ui/DataTable';
import { StateBadge } from '../ui/Badge';
import { Alert, EmptyState } from '../ui/States';
import { APPROVAL_DECIDE, APPROVAL_DENY, forbiddenCopy } from '../../lib/access';
import { personLabel } from '../../lib/directory';

// approve and co-approve need approval.decide; deny needs approval.deny, which an agent owner holds only on its own agents.

const RESULT_COPY: Record<Exclude<DecisionResult['status'], 'ok'>, string> = {
  unauthorized: 'Sign in again to decide.',
  forbidden: `${forbiddenCopy()} The requester never approves their own call.`,
  not_entitled: 'HITL approvals are not enabled.',
  conflict: 'This decision conflicts with an earlier one.',
  run_ended: 'The run of this call has ended, so the request expired and nothing was approved.',
  already_decided: 'This request was already decided or has expired.',
  invalid: 'The decision was rejected.',
  unavailable: 'The approval service is unavailable; nothing was decided.',
};

/** The same-origin public API (/v1, forwarded by ui/proxy.ts or the ingress). */
export const DEFAULT_TRANSPORT: ApprovalsTransport = { base: '' };

/**
 * the issued-token and resume states of a request, and what they mean locally: an
 * approval issues a one-use token and the workflow resumes the held call at the Tool Gateway. Locally
 * that works for a call an agent filed; a call a person filed has no agent credential, so its resume
 * fails and the token is revoked.
 */
export function TokenResume({ approval }: { approval: Pick<ApprovalRequestV1, 'state' | 'token_state' | 'resume_state'> }) {
  return <span className="button-row" data-testid="token-resume">
    <span className="cell-sub">token</span><StateBadge state={approval.token_state} data-testid="token-state" />
    <span className="cell-sub">resume</span><StateBadge state={approval.resume_state} data-testid="resume-state" />
  </span>;
}

export const COMPOSE_RESUME_NOTE = 'After approval the platform resumes the held call. A call filed by a person is not resumed in the local stack; a call filed by an agent is.';
export const CO_APPROVE_NOTE = 'High-consequence calls need two distinct approvers: one co-approves, another approves. Neither may be the requester or the agent owner.';

export function ApproveDeny({ approval, transport = DEFAULT_TRANSPORT }: { approval: ApprovalRequestV1; transport?: ApprovalsTransport }) {
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<string | null>(null);
  const [reason, setReason] = useState('');
  const [coApproved, setCoApproved] = useState<string | null>(null);
  const [decidedRow, setDecidedRow] = useState<ApprovalRequestV1 | null>(null);
  const gate = useActionGate(APPROVAL_DECIDE);
  const denyGate = useActionGate(APPROVAL_DENY);
  if (approval.state !== 'pending') {
    return <div className="stack-tight">
      <p className="approval-decided" data-testid="decision-status" data-state={approval.state}>Decided: <StateBadge state={approval.state} /></p>
      {approval.state === 'approved' ? <><TokenResume approval={approval} />{approval.resume_state === 'failed' ? <p className="action-reason">{COMPOSE_RESUME_NOTE}</p> : null}</> : null}
    </div>;
  }

  async function decide(decision: Decision) {
    setBusy(true);
    const result = await submitDecision(transport, approval.id, decision, newDecisionKey(decision, approval.id), reason);
    if (result.status === 'ok') setDecidedRow(result.approval);
    setOutcome(result.status === 'ok' ? `Decided: ${result.approval.state}`
      : result.status === 'forbidden' ? `${forbiddenCopy(gate.role)} The requester never approves their own call.` : RESULT_COPY[result.status]);
    setBusy(false);
  }

  async function coApprove() {
    setBusy(true);
    const result = await submitCoApprove(transport, approval.id, newDecisionKey('co-approve', approval.id));
    setBusy(false);
    if (result.status === 'ok') {
      setCoApproved('Co-approval recorded. The request stays pending until a different approver approves it.');
      setOutcome(null);
    } else {
      setOutcome(result.status === 'forbidden' ? `${forbiddenCopy(gate.role)} The requester and the agent owner never count as approvers.`
        : result.status === 'already_decided' ? 'This request was already decided or has expired.' : RESULT_COPY[result.status]);
    }
  }

  // Approve (primary) and Deny (danger); one reason line when the role cannot decide,
  // and the answer inline (a badge for the decided state, an alert for a refusal).
  const decided = outcome?.startsWith('Decided: ') ? outcome.slice('Decided: '.length) : null;
  return (
    <div className="approve-deny" data-approval-id={approval.id}>
      {(gate.allowed || denyGate.allowed) && decided === null ? <TextField id={`reason-${approval.id}`} label="Reason (optional)" maxLength={MAX_DECISION_REASON} value={reason}
        onChange={(e) => setReason(e.target.value)} help="Recorded with the decision in the audit trail." data-testid="decision-reason" /> : null}
      <div className="button-row">
        <Button variant="primary" size="sm" data-decision="approve" data-approval-id={approval.id} disabled={busy || !gate.allowed || decided !== null}
          denied={!gate.allowed} title={gate.allowed ? undefined : gate.reason} onClick={() => decide('approve')}>Approve</Button>
        <Button variant="danger" size="sm" data-decision="deny" data-approval-id={approval.id} disabled={busy || !denyGate.allowed || decided !== null}
          denied={!denyGate.allowed} title={denyGate.allowed ? undefined : denyGate.reason} onClick={() => decide('deny')}>Deny</Button>
        <Button size="sm" data-decision="co-approve" data-approval-id={approval.id} disabled={busy || !gate.allowed || decided !== null || coApproved !== null}
          denied={!gate.allowed} title={gate.allowed ? CO_APPROVE_NOTE : gate.reason} onClick={() => void coApprove()}>Co-approve</Button>
      </div>
      {gate.allowed ? <p className="action-reason">{CO_APPROVE_NOTE}</p> : <p className="action-reason"><NoAccess />{gate.reason}</p>}
      {outcome === null || decided !== null
        ? <p role="status" data-testid="decision-status" className="status-line">{decided !== null ? <>Decided: <StateBadge state={decided} /></> : busy ? 'Deciding…' : 'Awaiting decision'}</p>
        : <Alert tone="danger" data-testid="decision-status">{outcome}</Alert>}
      {coApproved ? <Alert tone="success" data-testid="co-approve-status">{coApproved}</Alert> : null}
      {decidedRow && decidedRow.state === 'approved' ? <div className="stack-tight"><TokenResume approval={decidedRow} />
        <p className="action-reason">{COMPOSE_RESUME_NOTE} Reload to see the final resume state.</p></div> : null}
    </div>
  );
}

/** The pending inbox: one row per request with its capability, environment and deadline. */
export function ApprovalRows({ items, transport, state = 'pending' }: { items: ApprovalRequestV1[]; transport?: ApprovalsTransport; state?: ApprovalRequestV1['state'] }) {
  // the page asks the server for one state (pending by default), so the rows are that state's.
  const rows = items.filter((item) => item.state === state);
  return (
    <DataTable label={`${state[0].toUpperCase()}${state.slice(1)} approval requests`} testId="approvals-list" rows={rows} rowKey={(item) => item.id}
      rowAttrs={(item) => ({ 'data-approval-id': item.id })}
      empty={<EmptyState title={state === 'pending' ? 'Nothing to decide' : `No ${state} requests`} className="approvals-empty" data-testid="approvals-empty">
        {state === 'pending' ? 'No tool calls are waiting for approval.' : `No tool call requests are ${state}.`}</EmptyState>}
      columns={[
        { key: 'call', header: 'Tool call', cell: (item) => <span className="approval-capability"><code>{item.capability}</code><span className="cell-sub">v{item.tool_version} in {item.environment}</span></span> },
        { key: 'state', header: 'State', cell: (item) => <span className="stack-tight"><StateBadge state={item.state} /><TokenResume approval={item} /></span> },
        { key: 'who', header: 'Requested by', cell: (item) => <span className="approval-meta"><span title={item.requester_principal_id}>{personLabel(item.requester_principal_id)}</span>
          <span className="cell-sub">run <code title={item.agent_run_id}>…{item.agent_run_id.slice(-8)}</code></span></span> },
        { key: 'expires', header: 'Expires', cell: (item) => <span className="mono">{item.expires_at.replace('T', ' ').replace(/\.\d+/, '').replace('Z', ' UTC')}</span> },
        { key: 'decision', header: 'Decision', cell: (item) => <ApproveDeny approval={item} transport={transport} /> },
      ]} />
  );
}
