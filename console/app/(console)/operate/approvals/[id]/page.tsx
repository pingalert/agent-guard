import { type EffectiveAction, loadEffective } from '../../../../../areas/account/account';
import {
  CUT_TEXT, NO_RESULT_TEXT, READ_CAPABILITY, WAITING_RESULT_TEXT, approvalHref, argumentsText,
  isApprovalId, parseApproval, parseArguments, parseResult, withheldText,
} from '../../../../../areas/operate/approvals';
import { ApprovalLive } from '../../../../../areas/operate/ApprovalsLive';
import { CopyableId, DetailPanel, ErrorState, PermissionDenied } from '../../../../../design';
import { approval, approvalArguments, approvalResult } from '../../../../../lib/api/calls';
import type { ApiOutcome } from '../../../../../lib/api/errors';
import { reasonText } from '../../../../../lib/api/reasons';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../lib/shell/reads';

function Json({ value }: { value: unknown }) {
  const shown = argumentsText(value);
  return <>
    <pre className="ag-code">{shown.text}</pre>
    {shown.cut ? <p className="ag-home-muted">{CUT_TEXT}</p> : null}
  </>;
}

function Arguments({ id, outcome }: { id: string; outcome: ApiOutcome<unknown> }) {
  if (outcome.kind === 'conflict') return <DetailPanel title="Arguments" fields={[]}><p>{reasonText('arguments_integrity_failed')}</p></DetailPanel>;
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={approvalHref(id)} />;
  const shown = parseArguments(outcome.data);
  if (shown === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: approvalHref(id) }} />;
  return <DetailPanel title="Arguments" fields={[
    { label: 'State', value: shown.state === 'redacted' ? 'Redacted' : 'Withheld' },
    { label: 'Redactions', value: shown.redaction.redacted_count },
    { label: 'Redaction rules', value: shown.redaction.rules_version },
    { label: 'Digest', value: <CopyableId value={shown.args_sha256} label="arguments digest" /> },
  ]}>
    {shown.state === 'redacted' ? <Json value={shown.arguments} /> : <p>{withheldText(shown.withheld_reason)}</p>}
  </DetailPanel>;
}

function Result({ id, outcome }: { id: string; outcome: ApiOutcome<unknown> }) {
  let body;
  if (outcome.kind === 'not_found') body = <p>{WAITING_RESULT_TEXT}</p>;
  else if (outcome.kind === 'conflict') body = <p>{reasonText(outcome.reason) ?? NO_RESULT_TEXT}</p>;
  else if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={approvalHref(id)} />;
  else {
    const shown = parseResult(outcome.data);
    if (shown === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: approvalHref(id) }} />;
    body = shown.state === 'available' ? <Json value={shown.output} /> : <p>{withheldText(shown.withheld_reason)}</p>;
  }
  return <DetailPanel title="Result" fields={[]}>{body}</DetailPanel>;
}

export default async function ApprovalPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'approvals');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  if (!isApprovalId(id)) return <ErrorState variant="not_found" />;
  const [outcome, args] = await Promise.all([request(approval, { id }), request(approvalArguments, { id })]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={approvalHref(id)} />;
  const view = parseApproval(outcome.data);
  if (view === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: approvalHref(id) }} />;

  // The decision control stays mounted on a decided view, so its notice outlives the refresh after a decision.
  const own = view.requester_principal_id === session.principalId;
  const open = view.state === 'pending' && !own;
  const [result, effective] = await Promise.all([
    view.resume_state !== 'waiting' ? request(approvalResult, { id }) : null,
    open ? loadEffective() : null,
  ]);
  const held: EffectiveAction[] | null = effective?.kind === 'ok' ? effective.data : null;
  const viewer = { principalId: session.principalId, capabilities: session.capabilities };

  return <>
    <h1>Held call</h1>
    <ApprovalLive initial={view} viewer={viewer} effective={held} mayDecide={!own}
      links={{ agent: gateFor(session, packs, 'agents').kind === 'ok', run: gateFor(session, packs, 'runs').kind === 'ok' }} />
    <Arguments id={id} outcome={args} />
    {result ? <Result id={id} outcome={result} /> : null}
  </>;
}
