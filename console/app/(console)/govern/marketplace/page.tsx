import { LISTING_STATE } from '../../../../areas/govern/labels';
import {
  CONTROL_TEXT, EMPTY_CATALOGUE_TEXT, EMPTY_PENDING_TEXT, KIND_TEXT, LISTING_VIEWS, MARKETPLACE_PATH, NOT_APPROVED_TEXT, READ_CAPABILITY,
  listingHref, readListings,
} from '../../../../areas/govern/marketplace';
import { badgeOf } from '../../../../areas/operate/labels';
import { agentNames, nameOf } from '../../../../areas/operate/peer-calls';
import { searchParamsOf, textOf } from '../../../../areas/setup/roles';
import { DataTable, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp, pageHref } from '../../../../design';
import { agents, marketplaceListings } from '../../../../lib/api/calls';
import { pageQuery } from '../../../../lib/api/paging';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

export default async function MarketplacePage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'marketplace');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = pageQuery(searchParamsOf(await searchParams), LISTING_VIEWS);
  // The API has no paging here, so a cursor in the address is not valid.
  if (page.invalid || page.cursor !== undefined) return <ErrorState variant="bad_address" action={{ label: 'Show the catalogue', href: MARKETPLACE_PATH }} />;
  const pending = page.filters.view === 'pending';
  const [outcome, named] = await Promise.all([
    request(marketplaceListings, {}, pending ? { query: { state: 'pending' } } : undefined), request(agents, {}),
  ]);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={MARKETPLACE_PATH} />;
  const rows = readListings(outcome.data?.items);
  if (rows === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: MARKETPLACE_PATH }} />;
  const names = agentNames(named.kind === 'ok' ? named.data?.items : null);
  return <>
    <h1>Marketplace</h1>
    <RefreshOnFocus />
    <nav aria-label="Marketplace">
      <ul className="ag-tabs">
        <li><a className="ag-rail-link" href={MARKETPLACE_PATH} aria-current={!pending ? 'page' : undefined}>Catalogue</a></li>
        <li><a className="ag-rail-link" href={pageHref(MARKETPLACE_PATH, { view: 'pending' })} aria-current={pending ? 'page' : undefined}>Waiting for approval</a></li>
      </ul>
    </nav>
    <DataTable caption={pending ? 'Listings waiting for approval' : 'Catalogue'} basePath={MARKETPLACE_PATH} page={page} rows={rows} rowKey={row => row.id}
      empty={<EmptyState title={pending ? EMPTY_PENDING_TEXT : EMPTY_CATALOGUE_TEXT} />}
      columns={[
        { key: 'agent', header: 'Agent', cell: row => <a href={listingHref(row.id)}>{nameOf(names, row.agent_id)}</a> },
        { key: 'kind', header: 'Kind', cell: row => textOf(KIND_TEXT, row.kind, row.kind) },
        { key: 'control', header: 'Control mode', cell: row => textOf(CONTROL_TEXT, row.control_mode, row.control_mode) },
        { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(LISTING_STATE, row.state)} /> },
        { key: 'submitted', header: 'Submitted', cell: row => <Timestamp value={row.created_at} /> },
        { key: 'approved', header: 'Approved', cell: row => (row.approved_at ? <Timestamp value={row.approved_at} /> : NOT_APPROVED_TEXT) },
      ]} />
  </>;
}
