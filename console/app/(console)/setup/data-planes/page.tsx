import {
  DATA_PLANES_PATH, DATA_PLANES_TEXT, DATA_PLANE_FEATURE, REPORTED_TEXT, isPlaneId, policyText, readPlane,
} from '../../../../areas/setup/dataplanes';
import { DataPlaneTable } from '../../../../areas/setup/DataPlaneTable';
import { MANAGE_CAPABILITY, readAll } from '../../../../areas/setup/issuers';
import { RegisterDataPlane } from '../../../../areas/setup/RegisterDataPlane';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { DetailPanel, ErrorState, PermissionDenied } from '../../../../design';
import { currentPolicyVersion, dataPlanes } from '../../../../lib/api/calls';
import { pageQuery } from '../../../../lib/api/paging';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { LicenceRequired } from '../../../../lib/shell/LicenceRequired';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks, readEdition } from '../../../../lib/shell/reads';

export default async function DataPlanesPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'dataplanes');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { label, features } = await readEdition();
  const licensed = features.includes(DATA_PLANE_FEATURE);
  // Without a label the edition was not read, which says nothing about the licence: the page stays and offers another try.
  if (!licensed && label !== null) return <><h1>Data planes</h1><LicenceRequired feature={DATA_PLANE_FEATURE} canManage /></>;
  const page = pageQuery(searchParamsOf(await searchParams), {});
  if (page.invalid || (page.cursor !== undefined && !isPlaneId(page.cursor))) {
    return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: DATA_PLANES_PATH }} />;
  }
  const [outcome, policy] = await Promise.all([!licensed ? { kind: 'retry' } as const : request(dataPlanes, {}, page.cursor === undefined ? undefined : { query: { cursor: page.cursor } }),
    gateFor(session, packs, 'policies').kind === 'ok' ? request(currentPolicyVersion, {}) : null]);
  const rows = outcome.kind === 'ok' && typeof outcome.data?.next_cursor === 'string' ? readAll(outcome.data.items, readPlane) : null;
  return <>
    <h1>Data planes</h1>
    <RefreshOnFocus />
    <p>{DATA_PLANES_TEXT}</p>
    <DetailPanel title="Policy and keys" fields={[
      { label: 'Policy in force', value: policy === null ? 'Policies are turned off here' : policyText(policy) },
      ...(gateFor(session, packs, 'keys').kind === 'ok' ? [{ label: 'Keys that check verdicts', value: <a href="/audit/keys">Verdict keys</a> }] : []),
    ]}><p>{REPORTED_TEXT}</p></DetailPanel>
    {/* The last page's next_cursor is empty. */}
    <DataPlaneTable rows={rows} page={page} nextCursor={outcome.kind === 'ok' && rows !== null ? outcome.data.next_cursor || null : null}>
      {outcome.kind === 'ok' ? <ErrorState variant="retry" action={{ label: 'Try again', href: DATA_PLANES_PATH }} />
        : <OutcomeState outcome={outcome} capability={MANAGE_CAPABILITY} retryHref={DATA_PLANES_PATH} canManageLicence />}
    </DataPlaneTable>
    <DetailPanel title="Register a data plane" fields={[]}><RegisterDataPlane tenantId={session.tenantId} rows={rows} /></DetailPanel>
  </>;
}
