import { IssuerForm } from '../../../../../areas/setup/IssuerForm';
import {
  APPROVALS_OFF_TEXT, GATEWAY_TEXT, IDS_TEXT, ISSUERS_PATH, MANAGE_CAPABILITY, NO_AGENT_TEXT, UNCHECKED_TEXT, UNREAD_TEXT, WAITING_TEXT, agentName,
  agentOptions, agentsBlock, isIssuerName, issuerHref, readIssuer, readWaiting, requestHref,
} from '../../../../../areas/setup/issuers';
import { RemoveIssuer } from '../../../../../areas/setup/RemoveIssuer';
import { CopyableId, DataTable, DetailPanel, ErrorState, PermissionDenied, Timestamp } from '../../../../../design';
import { agents, changeRequests, trustedIssuer } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { changeRequestsOn, gateFor } from '../../../../../lib/nav';
import { getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function TrustedIssuerPage({ params }: { params: Promise<{ name: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'issuers');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { name } = await params;
  if (!isIssuerName(name)) return <ErrorState variant="not_found" />;
  const href = issuerHref(name) ?? ISSUERS_PATH;
  const approvalsOn = changeRequestsOn(packs);
  const [outcome, listed, pending] = await Promise.all([request(trustedIssuer, { name }), request(agents, {}),
    approvalsOn ? request(changeRequests, {}, { query: { state: 'pending', kind: 'trusted_issuer' } }) : null]);
  if (outcome.kind === 'not_found') return <ErrorState variant="not_found" />;
  // Any other failed read keeps the page, so that a form with its entries and its answer outlives it.
  const issuer = outcome.kind === 'ok' ? readIssuer(outcome.data) : null;
  const known = listed.kind === 'ok' ? agentOptions(listed.data?.items) : null;
  const waiting = pending?.kind === 'ok' ? readWaiting(pending.data?.items, name, new Date()) : null;
  const blocked = !approvalsOn ? APPROVALS_OFF_TEXT : issuer === null ? UNREAD_TEXT : null;
  return <>
    <h1>{name}</h1>
    <p><a href={ISSUERS_PATH}>All trusted issuers</a></p>
    <RefreshOnFocus />
    {issuer === null ? outcome.kind === 'ok' ? <ErrorState variant="retry" action={{ label: 'Try again', href }} />
      : <OutcomeState outcome={outcome} capability={MANAGE_CAPABILITY} retryHref={href} /> : <>
      <DetailPanel title="Details" fields={[
        { label: 'Issuer', value: issuer.issuer },
        { label: 'Audience', value: issuer.audience },
        { label: 'Key set address', value: issuer.jwks_uri },
        { label: 'Longest token lifetime', value: `${issuer.max_lifetime_seconds.toLocaleString('en-GB')} seconds` },
        { label: 'Revision', value: issuer.revision },
        { label: 'Last changed', value: <Timestamp value={issuer.updated_at} /> },
        { label: 'Changed by request', value: approvalsOn ? <a href={requestHref(issuer.change_request_id)}>View the change request</a>
          : <CopyableId value={issuer.change_request_id} label="change request ID" /> },
      ]}><p>{GATEWAY_TEXT}</p></DetailPanel>
      <div className="ag-issuer-group">
        <DataTable caption="Token subjects and their agents" basePath={href} page={{ filters: {}, invalid: false }} rows={Object.entries(issuer.subjects)} rowKey={([subject]) => subject}
          columns={[
            { key: 'subject', header: 'Token subject', wrap: true, cell: ([subject]) => <code className="ag-code ag-issuer-text">{subject}</code> },
            { key: 'agent', header: 'Agent', wrap: true, cell: ([, id]) => (known === null || known.some(agent => agent.id === id) ? agentName(known, id) : <>{id}. {NO_AGENT_TEXT}</>) },
          ]} />
        {known === null ? <p className="ag-home-muted">{IDS_TEXT}</p> : null}
        {waiting?.ids[0] ? <p>{WAITING_TEXT} <a href={requestHref(waiting.ids[0])}>View the change request</a></p>
          : approvalsOn && !waiting?.whole ? <p className="ag-home-muted">{UNCHECKED_TEXT}</p> : null}
      </div>
    </>}
    <DetailPanel title="Change this issuer" fields={[]}>
      <IssuerForm tenantId={session.tenantId} name={name} issuer={issuer} taken={[]} agents={known ?? []} waiting={waiting}
        blocked={blocked ?? agentsBlock(known)} />
    </DetailPanel>
    <DetailPanel title="Remove this issuer" fields={[]}>
      <RemoveIssuer name={name} issuer={issuer} waiting={waiting} blocked={blocked} />
    </DetailPanel>
  </>;
}
