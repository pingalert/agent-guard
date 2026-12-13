/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// the advisor's proposal cards with "load more" on next_cursor, and the actions on an open
// proposal: dismiss with a reason, add to the policy draft (convert) or, for the delegation kinds,
// a link to the delegations page. The advisor proposes and a person decides; converting publishes
// nothing, the draft still goes through the test run and the two-person change request.
import { useState, type FormEvent } from 'react';
import Link from 'next/link';
import {
  convertProposal, decisionsHref, describeAction, dismissProposal, DISMISS_REASON_MAX, fetchProposal, fetchProposalsPage, proposalStatusTone,
  ruleBadge, type AdvisorFilter, type AdvisorWrite, type Proposal,
} from '../../lib/api/advisor';
import { draftHref } from '../../lib/api/policy';
import { forbiddenCopy, POLICY_DRAFT } from '../../lib/access';
import { utcSeconds } from '../../lib/api/runs';
import { useActionGate, useGate } from '../access';
import { Badge, stateLabel } from '../ui/Badge';
import { Button } from '../ui/Button';
import { TextAreaField } from '../ui/Form';
import { Alert, EmptyState } from '../ui/States';
import { Who } from './shared';

type Note = { tone: 'success' | 'warning' | 'info'; text: string; draft?: string };

// The draft a proposal was added to. Without its id the page opens the newest open draft, which stops being this one once it is proposed.
const DRAFT_PAGE = '/governance/policy/draft';
const draftLink = (id: string | null | undefined): string => (id ? draftHref(id) : DRAFT_PAGE);

function Card({ proposal, onChange }: { proposal: Proposal; onChange: (next: Proposal) => void }) {
  const gate = useActionGate(POLICY_DRAFT);
  const [busy, setBusy] = useState(false);
  const [dismissing, setDismissing] = useState(false);
  const [reason, setReason] = useState('');
  const [note, setNote] = useState<Note | null>(null);
  const { evidence: ev, action } = proposal;
  const open = proposal.status === 'open';

  // A refused write in plain words; not_open and not_convertible refresh the card.
  async function refused<T>(result: Extract<AdvisorWrite<T>, { ok: false }>) {
    if (result.status === 403) { setNote({ tone: 'warning', text: forbiddenCopy(gate.role) }); return; }
    if (result.status === 401) { setNote({ tone: 'warning', text: 'Your session has ended. Sign in again to continue.' }); return; }
    if (result.status === 409 && (result.code === 'not_open' || result.code === 'not_convertible')) {
      setNote({
        tone: 'info',
        text: result.code === 'not_open' ? 'This proposal is no longer open; someone else may have decided it. It is refreshed below.'
          : 'This proposal cannot be added to the policy draft; a person applies it on the delegations page.',
      });
      const fresh = await fetchProposal(proposal.id);
      if (fresh.status === 'ok') onChange(fresh.value);
      return;
    }
    if (result.status === 404) { setNote({ tone: 'warning', text: 'This proposal was not found, or the advisor is not enabled.' }); return; }
    // an always-approved proposal is checked again when it is converted.
    if (result.status === 412 && result.code === 'proposal_stale') {
      setNote({ tone: 'warning', text: 'This proposal no longer holds: since its evidence was gathered a person denied an approval of this agent and capability, or the gateway denied the call. Nothing was changed. Run the advisor again or dismiss it.' });
      return;
    }
    setNote({ tone: 'warning', text: 'The request could not be completed right now. Nothing was changed. Try again.' });
  }

  async function dismiss(event: FormEvent) {
    event.preventDefault();
    const trimmed = reason.trim();
    if (trimmed.length < 1 || trimmed.length > DISMISS_REASON_MAX) return;
    setBusy(true);
    setNote(null);
    const result = await dismissProposal(proposal.id, trimmed);
    setBusy(false);
    if (result.ok) { setDismissing(false); setReason(''); onChange(result.value); } else await refused(result);
  }

  async function convert() {
    setBusy(true);
    setNote(null);
    const result = await convertProposal(proposal.id);
    setBusy(false);
    if (result.ok) {
      if (result.value.proposal) onChange(result.value.proposal);
      setNote({
        tone: 'success', text: 'Added to the policy draft. Nothing is published yet: the draft still needs a test run and a second person to approve it.',
        draft: draftLink(result.value.draft_id ?? result.value.proposal?.draft_id),
      });
    } else await refused(result);
  }

  return <article className="panel stack-tight advisor-card" data-testid="advisor-proposal" data-status={proposal.status} data-rule={proposal.rule}>
    <div className="advisor-card__head">
      <h3 className="advisor-card__title">{proposal.title || 'Untitled proposal'}</h3>
      <span className="button-row">
        <Badge tone={ruleBadge(proposal.rule).tone} data-rule={proposal.rule}>{ruleBadge(proposal.rule).label}</Badge>
        {open ? null : <Badge tone={proposalStatusTone(proposal.status)} data-state={proposal.status}>{stateLabel(proposal.status)}</Badge>}
      </span>
    </div>
    {proposal.summary ? <p>{proposal.summary}</p> : null}
    <p><strong>Proposed action.</strong> {describeAction(action, proposal.agent_name)}</p>

    <div className="stack-tight" data-testid="advisor-evidence">
      <p className="muted">
        Evidence from {utcSeconds(ev.from)} to {utcSeconds(ev.to)}: {ev.calls} calls · {ev.allowed} allowed · {ev.denied} denied · {ev.held} held · {ev.approved} approved
      </p>
      <p>
        {ev.decisions_query ? <Link href={decisionsHref(ev.decisions_query)}>View the decisions</Link> : null}
        {ev.sample_decision_ids.length > 0 ? <span className="cell-sub">Sample decisions:{' '}
          {ev.sample_decision_ids.map((id) => <span key={id} className="mono advisor-sample">{id}</span>)}</span> : null}
      </p>
    </div>

    {proposal.status === 'dismissed' ? <p className="muted" data-testid="advisor-dismissed">
      Dismissed by {proposal.dismissed_by ? <Who id={proposal.dismissed_by} /> : 'unknown'} on {utcSeconds(proposal.dismissed_at)}
      {proposal.dismiss_reason ? <>: {proposal.dismiss_reason}</> : null}</p> : null}
    {proposal.status === 'converted' ? <p className="muted" data-testid="advisor-converted">
      Added to the policy draft by {proposal.converted_by ? <Who id={proposal.converted_by} /> : 'unknown'} on {utcSeconds(proposal.converted_at)}.{' '}
      <Link href={draftLink(proposal.draft_id)}>Open the policy draft</Link></p> : null}

    {open && gate.allowed ? <div className="stack-tight" data-testid="advisor-actions">
      <div className="button-row">
        {action.convertible
          ? <Button variant="primary" data-action="advisor-convert" disabled={busy} onClick={() => void convert()}>{busy && !dismissing ? 'Adding…' : 'Add to policy draft'}</Button>
          : <a className="btn btn-secondary" href="/agents/delegations">Apply on the delegations page</a>}
        <Button variant="secondary" data-action="advisor-dismiss" disabled={busy} aria-expanded={dismissing} onClick={() => setDismissing(!dismissing)}>Dismiss</Button>
      </div>
      {dismissing ? <form className="form-panel" aria-label="Dismiss this proposal" onSubmit={(e) => void dismiss(e)}>
        <TextAreaField id={`advisor-dismiss-${proposal.id}`} label="Reason for dismissing" rows={2} required maxLength={DISMISS_REASON_MAX} value={reason}
          onChange={(e) => setReason(e.target.value)} help={`Required, up to ${DISMISS_REASON_MAX} characters. A dismissed proposal is final: the advisor does not raise this finding again.`} />
        <div className="button-row">
          <Button type="submit" variant="danger" disabled={busy || reason.trim().length === 0}>{busy ? 'Dismissing…' : 'Dismiss proposal'}</Button>
          <Button variant="ghost" disabled={busy} onClick={() => { setDismissing(false); setReason(''); }}>Cancel</Button>
        </div>
      </form> : null}
    </div> : null}
    {note ? <Alert tone={note.tone} role="status" data-testid="advisor-note">{note.text}{note.draft ? <> <Link href={note.draft}>Open the policy draft</Link></> : null}</Alert> : null}
  </article>;
}

export function AdvisorList({ initial, nextCursor, filter, lastRunAt }: { initial: Proposal[]; nextCursor: string | null; filter: AdvisorFilter; lastRunAt: string | null }) {
  const [rows, setRows] = useState<Proposal[]>(initial);
  const [cursor, setCursor] = useState<string | null>(nextCursor);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const gate = useGate(['audit.read', 'agent.manage']);

  async function more() {
    if (!cursor || busy) return;
    setBusy(true);
    setProblem(null);
    const result = await fetchProposalsPage({ ...filter, cursor });
    setBusy(false);
    if (result.status === 'ok') {
      const seen = new Set(rows.map((r) => r.id));
      setRows([...rows, ...result.value.items.filter((r) => !seen.has(r.id))]);
      setCursor(result.value.next_cursor);
    } else if (result.status === 'forbidden') setProblem(forbiddenCopy(gate.role));
    else if (result.status === 'unauthorized') setProblem('Your session has ended. Sign in again to continue.');
    else setProblem('More proposals could not be loaded right now. Try again.');
  }

  const replace = (next: Proposal) => setRows((current) => current.map((r) => (r.id === next.id ? next : r)));
  const filtered = Boolean(filter.rule) || (filter.status ?? 'open') !== 'open';

  return <div className="stack">
    {rows.length === 0
      ? <EmptyState title="Nothing to propose">{filtered ? 'No proposal matches these filters.'
        : `The advisor has nothing to propose. It last ran ${lastRunAt ? `on ${utcSeconds(lastRunAt)}` : 'never'}.`}</EmptyState>
      : <div className="stack" data-testid="advisor-list">{rows.map((r) => <Card key={r.id} proposal={r} onChange={replace} />)}</div>}
    {problem ? <Alert tone="warning">{problem}</Alert> : null}
    {cursor ? <div className="button-row"><Button variant="secondary" onClick={() => void more()} disabled={busy} data-testid="advisor-load-more">{busy ? 'Loading…' : 'Load more'}</Button></div> : null}
  </div>;
}
