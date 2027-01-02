import { DRAFT_STATE } from '../../../../areas/govern/labels';
import {
  ADVISOR_PATH, DRAFT_CAPABILITY, DRAFT_FILTERS, type DraftView, NEW_DRAFT_PATH, POLICIES_INTRO, POLICIES_PATH, type PolicyView, READ_CAPABILITY, type VersionView,
  draftHref, mayReadAdvisor, policiesPage, readDrafts, readVersions, testBadge, versionHref, versionText, viewHref,
} from '../../../../areas/govern/policies';
import { badgeOf } from '../../../../areas/operate/labels';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { type Column, CopyableId, DataTable, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../design';
import { policyDrafts, policyVersions } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { can, type ConsoleSession, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

const TABS: readonly { view: PolicyView; label: string }[] = [{ view: 'drafts', label: 'Drafts' }, { view: 'versions', label: 'Versions' }];
const STATE_OPTIONS = DRAFT_FILTERS.state.map(value => ({ value, label: DRAFT_STATE[value].label }));
const NO_PAGE = { filters: {}, invalid: false };

const who = (session: ConsoleSession, id: string) => (id === session.principalId ? 'You' : <CopyableId value={id} label="principal ID" />);

function draftColumns(session: ConsoleSession): readonly Column<DraftView>[] {
  return [
    { key: 'template', header: 'Template', cell: row => <a href={draftHref(row.id)}>{row.template_id}</a> },
    { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(DRAFT_STATE, row.state)} /> },
    { key: 'base', header: 'Based on', cell: row => versionText(row.base_version) },
    { key: 'tests', header: 'Tests', cell: row => <StatusBadge {...testBadge(row.test_run)} /> },
    { key: 'by', header: 'Updated by', cell: row => who(session, row.updated_by) },
    { key: 'at', header: 'Updated', cell: row => <Timestamp value={row.updated_at} /> },
  ];
}

function versionColumns(session: ConsoleSession): readonly Column<VersionView>[] {
  return [
    { key: 'version', header: 'Version', cell: row => <a href={versionHref(row.version)}>{versionText(row.version)}</a> },
    { key: 'template', header: 'Template', cell: row => row.template_id },
    { key: 'current', header: 'In force', cell: row => (row.current ? <StatusBadge status="allowed" label="In force" /> : 'No') },
    { key: 'key', header: 'Signing key', cell: row => <CopyableId value={row.signing_key_id} label="signing key ID" />, wrap: true },
    { key: 'published', header: 'Published', cell: row => <Timestamp value={row.published_at} /> },
    { key: 'approved', header: 'Approved by', cell: row => who(session, row.approved_by) },
  ];
}

export default async function PoliciesPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'policies');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { view, page } = policiesPage(searchParamsOf(await searchParams));
  const head = <>
    <h1>Policies</h1>
    <p>{POLICIES_INTRO}</p>
    <nav aria-label="Policy views">
      <ul className="ag-tabs">
        {TABS.map(tab => <li key={tab.view}>
          <a className="ag-rail-link" href={viewHref(tab.view)} aria-current={tab.view === view ? 'page' : undefined}>{tab.label}</a>
        </li>)}
        {mayReadAdvisor(session) ? <li><a className="ag-rail-link" href={ADVISOR_PATH}>Advisor</a></li> : null}
      </ul>
    </nav>
    <div className="ag-form-actions">
      <RefreshOnFocus />
      {can(session, DRAFT_CAPABILITY) ? <a className="ag-button ag-button-primary" href={NEW_DRAFT_PATH}>New draft</a> : null}
    </div>
  </>;
  if (page.invalid) return <>{head}<ErrorState variant="bad_address" action={{ label: 'Show the drafts', href: POLICIES_PATH }} /></>;
  if (view === 'versions') {
    const outcome = await request(policyVersions, {});
    if (outcome.kind !== 'ok') return <>{head}<OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={viewHref(view)} /></>;
    const rows = readVersions(outcome.data?.items);
    if (rows === null) return <>{head}<ErrorState variant="retry" action={{ label: 'Try again', href: viewHref(view) }} /></>;
    return <>{head}
      <DataTable caption="Published versions" basePath={viewHref(view)} columns={versionColumns(session)} rows={rows} rowKey={row => String(row.version)}
        page={NO_PAGE} empty={<EmptyState title="No published versions">The platform default policy is in force.</EmptyState>} />
    </>;
  }
  const outcome = await request(policyDrafts, {}, page.filters.state ? { query: { state: page.filters.state } } : undefined);
  if (outcome.kind !== 'ok') return <>{head}<OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={POLICIES_PATH} /></>;
  const rows = readDrafts(outcome.data?.items);
  if (rows === null) return <>{head}<ErrorState variant="retry" action={{ label: 'Try again', href: POLICIES_PATH }} /></>;
  return <>{head}
    <DataTable caption="Drafts" basePath={POLICIES_PATH} columns={draftColumns(session)} rows={rows} rowKey={row => row.id} page={page}
      filters={[{ key: 'state', label: 'State', options: STATE_OPTIONS }]} empty={<EmptyState title="No drafts" />} />
  </>;
}
