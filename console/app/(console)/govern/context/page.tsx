import { AclEditor } from '../../../../areas/govern/AclEditor';
import {
  CLASSIFICATION_TEXT, CONTEXT_CAPABILITY, CONTEXT_PATH, CONTEXT_VIEWS, DESTINATION_FILTERS, INJECTION_TEXT, KIND_TEXT, NO_DESTINATIONS_TEXT,
  NO_SOURCES_TEXT, VISIBILITY_TEXT, contextPage, readAcl, readDestination, readPage, sourceHref,
} from '../../../../areas/govern/context';
import { DestinationForm } from '../../../../areas/govern/DestinationForm';
import { searchParamsOf, textOf } from '../../../../areas/setup/roles';
import { DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, Timestamp, pageHref } from '../../../../design';
import { contextDestinations, contextSources } from '../../../../lib/api/calls';
import { pageQuery } from '../../../../lib/api/paging';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

const KINDS: readonly { kind: string | undefined; label: string }[] = [{ kind: undefined, label: 'All kinds' }, { kind: 'model', label: 'Models' }, { kind: 'tool', label: 'Tools' }];

export default async function ContextPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'context');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = contextPage(pageQuery(searchParamsOf(await searchParams), { ...CONTEXT_VIEWS, ...DESTINATION_FILTERS }));
  if (page.invalid) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: CONTEXT_PATH }} />;
  const destinations = page.view === 'destinations';
  const query: Record<string, string> = {};
  if (destinations && page.filters.kind) query.kind = page.filters.kind;
  if (page.cursor) query.cursor = page.cursor;
  const tabs = <nav aria-label="Context access">
    <ul className="ag-tabs">
      <li><a className="ag-rail-link" href={CONTEXT_PATH} aria-current={!destinations ? 'page' : undefined}>Sources</a></li>
      <li><a className="ag-rail-link" href={pageHref(CONTEXT_PATH, { view: 'destinations' })} aria-current={destinations ? 'page' : undefined}>Destinations</a></li>
    </ul>
  </nav>;

  if (destinations) {
    const outcome = await request(contextDestinations, {}, { query });
    if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={CONTEXT_CAPABILITY} retryHref={CONTEXT_PATH} />;
    const shown = readPage(outcome.data, readDestination);
    if (shown === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: CONTEXT_PATH }} />;
    return <>
      <h1>Context access</h1>
      <RefreshOnFocus />
      {tabs}
      <nav aria-label="Destination kinds">
        <ul className="ag-inline-list">
          {KINDS.map(entry => <li key={entry.label}>
            <a href={pageHref(CONTEXT_PATH, entry.kind ? { view: 'destinations', kind: entry.kind } : { view: 'destinations' })}
              aria-current={page.filters.kind === entry.kind ? 'page' : undefined}>{entry.label}</a>
          </li>)}
        </ul>
      </nav>
      <DataTable caption="Destinations" basePath={CONTEXT_PATH} page={page} rows={shown.rows} rowKey={row => row.destination_ref}
        nextCursor={shown.nextCursor} empty={<EmptyState title={NO_DESTINATIONS_TEXT} />}
        columns={[
          { key: 'id', header: 'Model or tool', wrap: true, cell: row => row.id },
          { key: 'kind', header: 'Kind', cell: row => textOf(KIND_TEXT, row.kind, row.kind) },
          { key: 'visibility', header: 'Visibility', cell: row => textOf(VISIBILITY_TEXT, row.visibility, row.visibility) },
          { key: 'version', header: 'Version', numeric: true, cell: row => row.version },
          { key: 'updated', header: 'Last changed', cell: row => <Timestamp value={row.updated_at} /> },
        ]} />
      <DetailPanel title="Register a destination" fields={[]}>
        <DestinationForm />
      </DetailPanel>
    </>;
  }

  const outcome = await request(contextSources, {}, { query });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={CONTEXT_CAPABILITY} retryHref={CONTEXT_PATH} />;
  const shown = readPage(outcome.data, readAcl);
  if (shown === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: CONTEXT_PATH }} />;
  return <>
    <h1>Context access</h1>
    <RefreshOnFocus />
    {tabs}
    <DataTable caption="Source access lists" basePath={CONTEXT_PATH} page={page} rows={shown.rows} rowKey={row => row.source_id}
      nextCursor={shown.nextCursor} empty={<EmptyState title={NO_SOURCES_TEXT} />}
      columns={[
        { key: 'source', header: 'Source', cell: row => <a href={sourceHref(row.source_id)}><code className="ag-code">{row.source_id}</code></a> },
        { key: 'classification', header: 'Highest classification', cell: row => textOf(CLASSIFICATION_TEXT, row.max_classification, row.max_classification) },
        { key: 'principals', header: 'Principals', numeric: true, cell: row => row.allow_principals.length },
        { key: 'purposes', header: 'Purposes', wrap: true, cell: row => row.allow_purposes.join(', ') },
        { key: 'injection', header: 'On injection', cell: row => `${textOf(INJECTION_TEXT, row.on_injection, row.on_injection)} at ${row.injection_threshold}` },
        { key: 'version', header: 'Version', numeric: true, cell: row => row.version },
        { key: 'updated', header: 'Last changed', cell: row => <Timestamp value={row.updated_at} /> },
      ]} />
    <DetailPanel title="Add an access list" fields={[]}>
      <AclEditor sourceId={null} initial={null} />
    </DetailPanel>
  </>;
}
