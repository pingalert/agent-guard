/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// risk-context proposals. Propose (POST /v1/risk/context/proposals {kind, subject (trust: the
// agent id string; blast: {tool_name, tool_version}), value,
// base_revision}) a trust score (0..100) or a blast radius (1..5) on top of the current revision;
// a different person approves (POST .../{id}/approve; 403 self_approval, 409 revision_conflict,
// 412 not pending or expired after 7 days), and anyone including the proposer may reject.
// the page reads the tenant's proposals (GET /v1/risk/context/proposals) and hands them in:
// `pending` are decided here with the same approve and reject calls, `decided` are the most recently
// decided ones. Every write refreshes the page, so both lists are always the server's. Deciding by a
// typed id is offered only when the pending list is incomplete or could not be read.
import { useState, type FormEvent, type ReactNode } from 'react';
import { govWrite, text, utc, UUID, type Json } from '../../lib/api/gov';
import { Panel } from '../ui/PageHeader';
import { Button } from '../ui/Button';
import { DataTable } from '../ui/DataTable';
import { StateBadge } from '../ui/Badge';
import { FormActions, FormGrid, SelectField, TextField } from '../ui/Form';
import { Alert, EmptyState } from '../ui/States';
import { OutcomeAlert, ShortId, useAction, Who } from './shared';
import { useAccess, useActionGate, useGate } from '../access';
import { RISKCONTEXT_APPROVE, RISKCONTEXT_REJECT } from '../../lib/access';

const MANAGE = ['agent.manage'] as const;

type Prefill = { agentId: string; trustRevision: number; toolName: string; toolVersion: string; blastRevision: number };

type Named = { id: string; name: string };

function subjectText(p: Json, agents: readonly Named[]): string {
  const s = p.subject;
  if (typeof s === 'string' && s) return agents.find((a) => a.id === s)?.name ?? `agent …${s.slice(-8)}`;
  if (s && typeof s === 'object' && !Array.isArray(s)) {
    const o = s as Json;
    return o.agent_id ? `agent …${text(o.agent_id).slice(-8)}` : `${text(o.tool_name)} v${text(o.tool_version)}`;
  }
  return '—';
}

function what(p: Json, agents: readonly Named[]) {
  return <span><ShortId id={p.id} /><span className="cell-sub">{text(p.kind) === 'blast' ? 'blast radius' : 'trust score'} · {subjectText(p, agents)}</span></span>;
}

function amount(p: Json) {
  return <span className="mono">{text(p.value)}<span className="cell-sub">base rev {text(p.base_revision)}</span></span>;
}

export function RiskProposals({ agents, tools, prefill, pending, pendingMore, decided, listProblem }: {
  agents: Named[]; tools: string[]; prefill: Prefill;
  /** The tenant's pending proposals, newest first; pendingMore when the server holds more than these. */
  pending: Json[]; pendingMore: boolean;
  /** The most recently decided proposals (approved, rejected, expired), latest decision first. */
  decided: Json[];
  /** Why the lists could not be read, rendered by the page; null when they were. */
  listProblem: ReactNode;
}) {
  const gate = useGate(MANAGE);
  const approveGate = useActionGate(RISKCONTEXT_APPROVE);
  const rejectGate = useActionGate(RISKCONTEXT_REJECT);
  const me = (useAccess()?.principalId ?? '').toLowerCase();
  const create = useAction();
  const decide = useAction();
  const [kind, setKind] = useState<'trust' | 'blast'>(prefill.toolName && !prefill.agentId ? 'blast' : 'trust');
  const [agentId, setAgentId] = useState(prefill.agentId);
  const [toolName, setToolName] = useState(prefill.toolName);
  const [toolVersion, setToolVersion] = useState(prefill.toolVersion || '1');
  const [value, setValue] = useState('50');
  const [revision, setRevision] = useState(String(kind === 'trust' ? prefill.trustRevision : prefill.blastRevision));
  const [byId, setById] = useState('');

  async function propose(event: FormEvent) {
    event.preventDefault();
    // A trust subject is the plain agent id; a blast subject is {tool_name, tool_version} (riskcontext.Subject).
    const subject = kind === 'trust' ? agentId : { tool_name: toolName.trim(), tool_version: Number(toolVersion) };
    const body = { kind, subject, value: Number(value), base_revision: Number(revision) };
    await create.run('Propose', () => govWrite('POST', '/v1/risk/context/proposals', 'rc-propose', body),
      (b) => <>Proposed: <code>{text(b.id)}</code> is <strong>{text(b.state)}</strong>. It is listed under Decide proposals; another person approves it.</>);
  }

  async function decideOne(id: string, decision: 'approve' | 'reject') {
    await decide.run(decision === 'approve' ? 'Approve' : 'Reject', () => govWrite('POST', `/v1/risk/context/proposals/${id}/${decision}`, `rc-${decision}`, {}),
      (b) => <>Proposal <code>{text(b.id) || id}</code> is now <strong>{text(b.state)}</strong>{decision === 'approve' ? '; the new value is written at the next revision. Look it up again to see it.' : '.'}</>);
  }

  return <div className="gov-split">
    <Panel title="Propose a value" description="A proposal starts from the revision you saw; if the value moved on, approval fails with revision_conflict.">
      <form className="form-panel" aria-label="Propose a risk-context value" onSubmit={(e) => void propose(e)}>
        <SelectField id="rc-kind" label="Kind" value={kind} onChange={(e) => {
          const next = e.target.value === 'blast' ? 'blast' : 'trust';
          setKind(next); setValue(next === 'trust' ? '50' : '3'); setRevision(String(next === 'trust' ? prefill.trustRevision : prefill.blastRevision));
        }}>
          <option value="trust">Agent trust score (0 to 100)</option>
          <option value="blast">Tool blast radius (1 to 5)</option>
        </SelectField>
        <FormGrid>
          {kind === 'trust' ? <SelectField id="rc-p-agent" label="Agent" value={agentId} required onChange={(e) => setAgentId(e.target.value)}>
            <option value="">Choose an agent</option>
            {agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </SelectField> : <>
            {tools.length > 0 ? <SelectField id="rc-p-tool" label="Tool" value={toolName} required onChange={(e) => setToolName(e.target.value)}>
              <option value="">Choose a tool</option>
              {tools.map((t) => <option key={t} value={t}>{t}</option>)}
            </SelectField> : <TextField id="rc-p-tool" label="Tool name" required value={toolName} onChange={(e) => setToolName(e.target.value)} />}
            <TextField id="rc-p-tv" label="Tool version" type="number" min={1} required value={toolVersion} onChange={(e) => setToolVersion(e.target.value)} />
          </>}
          <TextField id="rc-p-value" label={kind === 'trust' ? 'Trust score' : 'Blast radius'} type="number" required min={kind === 'trust' ? 0 : 1} max={kind === 'trust' ? 100 : 5}
            value={value} onChange={(e) => setValue(e.target.value)} />
          <TextField id="rc-p-rev" label="Base revision" type="number" min={0} required value={revision} onChange={(e) => setRevision(e.target.value)}
            help="Filled from the lookup above; 0 when nothing is recorded." />
        </FormGrid>
        <FormActions>
          <Button type="submit" variant="primary" data-action="propose-risk" disabled={create.busy || (kind === 'trust' ? !agentId : !toolName)}
            denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{create.busy ? 'Proposing…' : 'Propose'}</Button>
        </FormActions>
        <OutcomeAlert outcome={create.outcome} />
      </form>
    </Panel>
    <Panel title="Decide proposals" description="The proposer cannot approve their own proposal (self_approval) but may reject it. Proposals expire after 7 days.">
      {listProblem}
      <DataTable label="Pending proposals" testId="risk-pending" rows={pending} rowKey={(p, i) => text(p.id) || String(i)} rowAttrs={(p) => ({ 'data-proposal-id': text(p.id) })}
        empty={listProblem ? null : <EmptyState title="No pending proposals" data-testid="risk-pending-empty">Nothing is waiting for a decision. A proposal made on the left appears here for another person to approve.</EmptyState>}
        columns={[
          { key: 'id', header: 'Proposal', cell: (p) => what(p, agents) },
          { key: 'value', header: 'Value', cell: amount },
          { key: 'by', header: 'Proposed by', cell: (p) => <span><Who id={p.proposed_by} /><span className="cell-sub">{utc(p.created_at)}</span></span> },
          { key: 'expires', header: 'Expires', cell: (p) => <span className="mono">{utc(p.expires_at)}</span> },
          { key: 'act', header: 'Decision', cell: (p) => {
            const own = me !== '' && text(p.proposed_by).toLowerCase() === me;
            return <div className="button-row">
              <Button size="sm" variant="primary" disabled={decide.busy || !approveGate.allowed || own}
                title={own ? 'You proposed this one. Another person approves it.' : approveGate.allowed ? undefined : approveGate.reason} onClick={() => void decideOne(text(p.id), 'approve')}>Approve</Button>
              <Button size="sm" variant="danger" disabled={decide.busy || !rejectGate.allowed} title={rejectGate.allowed ? undefined : rejectGate.reason}
                onClick={() => void decideOne(text(p.id), 'reject')}>Reject</Button>
            </div>;
          } },
        ]} />
      {pendingMore ? <Alert tone="neutral" data-testid="risk-pending-more">Only the newest {pending.length} pending proposals are listed. Decide an older one by its id.</Alert> : null}
      {pendingMore || listProblem ? <form className="inline-form" aria-label="Decide a proposal by id" onSubmit={(e) => { e.preventDefault(); }}>
        <TextField id="rc-by-id" label="Proposal id" className="mono" value={byId} onChange={(e) => setById(e.target.value.trim())} placeholder="UUID" />
        <div className="button-row">
          <Button size="sm" variant="primary" data-action="approve-proposal" disabled={decide.busy || !UUID.test(byId)} onClick={() => void decideOne(byId, 'approve')}
            denied={!approveGate.allowed} disabledReason={approveGate.allowed ? undefined : approveGate.reason}>Approve</Button>
          <Button size="sm" variant="danger" data-action="reject-proposal" disabled={decide.busy || !UUID.test(byId)} onClick={() => void decideOne(byId, 'reject')}
            denied={!rejectGate.allowed} disabledReason={rejectGate.allowed ? undefined : rejectGate.reason}>Reject</Button>
        </div>
      </form> : null}
      <OutcomeAlert outcome={decide.outcome} />
      <h3>Decided proposals</h3>
      <p className="muted small">The newest proposals of each outcome, latest decision first. A proposal filed long ago and decided just now may not be in this short list.</p>
      <DataTable label="Recently decided proposals" testId="risk-decided" rows={decided} rowKey={(p, i) => text(p.id) || String(i)}
        empty={listProblem ? null : <EmptyState title="No decided proposals yet" data-testid="risk-decided-empty">Approved, rejected and expired proposals appear here, the latest decision first.</EmptyState>}
        columns={[
          { key: 'id', header: 'Proposal', cell: (p) => what(p, agents) },
          { key: 'value', header: 'Value', cell: amount },
          { key: 'state', header: 'State', cell: (p) => <StateBadge state={text(p.state) || 'unknown'} /> },
          { key: 'by', header: 'Proposed by', cell: (p) => <Who id={p.proposed_by} /> },
          { key: 'decided', header: 'Decided', cell: (p) => <span>{p.decided_by ? <Who id={p.decided_by} /> : <span className="muted">Nobody (expired)</span>}<span className="cell-sub">{utc(p.decided_at)}</span></span> },
        ]} />
    </Panel>
  </div>;
}
