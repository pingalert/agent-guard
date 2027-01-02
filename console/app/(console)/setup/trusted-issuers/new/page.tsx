import { IssuerForm } from '../../../../../areas/setup/IssuerForm';
import {
  APPROVALS_OFF_TEXT, FULL_TEXT, GATEWAY_TEXT, ISSUERS_PATH, MAX_ISSUERS, agentOptions, agentsBlock, readAll, readIssuer,
} from '../../../../../areas/setup/issuers';
import { ErrorState, PermissionDenied } from '../../../../../design';
import { agents, trustedIssuers } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { changeRequestsOn, gateFor } from '../../../../../lib/nav';
import { getSession } from '../../../../../lib/session/session';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function NewTrustedIssuerPage() {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'issuers');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const approvalsOn = changeRequestsOn(packs);
  const [listed, named] = approvalsOn ? await Promise.all([request(trustedIssuers, {}), request(agents, {})]) : [null, null];
  // Without the registered issuers the form still works: the API refuses a name that is taken.
  const issuers = (listed?.kind === 'ok' ? readAll(listed.data?.items, readIssuer) : null) ?? [];
  const known = named?.kind === 'ok' ? agentOptions(named.data?.items) : null;
  const blocked = !approvalsOn ? APPROVALS_OFF_TEXT : issuers.length >= MAX_ISSUERS ? FULL_TEXT : agentsBlock(known);
  return <>
    <h1>New trusted issuer</h1>
    <p><a href={ISSUERS_PATH}>All trusted issuers</a></p>
    <p>{GATEWAY_TEXT}</p>
    <IssuerForm tenantId={session.tenantId} name={null} issuer={null} taken={issuers.map(issuer => issuer.name)} agents={known ?? []} waiting={null} blocked={blocked} />
  </>;
}
