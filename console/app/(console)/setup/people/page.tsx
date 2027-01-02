import { IDP_NOTE, loadPeople, peoplePage, personHref, personName } from '../../../../areas/setup/people';
import { type Column, CopyableId, DataTable, EmptyState, ErrorState } from '../../../../design';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';

export default async function PeoplePage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const page = peoplePage(await searchParams);
  if (page.invalid) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: '/setup/people' }} />;
  const outcome = await loadPeople(page);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability="directory.read" retryHref="/setup/people" />;
  const kind = page.filters.kind === 'group' ? 'group' : 'user';
  const linked = can(session, 'entitlement.manage') || can(session, 'session.manage');
  const signInNames = can(session, 'agent.manage') || can(session, 'entitlement.manage');
  const { rows, nextCursor } = outcome.data;
  const columns: Column<typeof rows[number]>[] = [
    { key: 'name', header: 'Name', cell: row => kind === 'user' && linked ? <a href={personHref(row.id)}>{personName(row)}</a> : personName(row) },
  ];
  if (kind === 'user' && signInNames) columns.push({ key: 'userName', header: 'Sign-in name', cell: row => row.userName ?? '' });
  columns.push({ key: 'id', header: 'ID', cell: row => <CopyableId value={row.id} /> });

  return (
    <>
      <h1>People</h1>
      <p className="ag-home-muted">{IDP_NOTE}</p>
      <nav aria-label="Directory">
        <ul className="ag-tabs">
          <li><a className="ag-rail-link" href="/setup/people" aria-current={kind === 'user' ? 'page' : undefined}>People</a></li>
          <li><a className="ag-rail-link" href="/setup/people?kind=group" aria-current={kind === 'group' ? 'page' : undefined}>Groups</a></li>
        </ul>
      </nav>
      <DataTable caption={kind === 'user' ? 'People' : 'Groups'} basePath="/setup/people" columns={columns} rows={rows}
        rowKey={row => row.id} page={page} nextCursor={nextCursor} empty={<EmptyState title={kind === 'user' ? 'No people yet' : 'No groups yet'} />} />
    </>
  );
}
