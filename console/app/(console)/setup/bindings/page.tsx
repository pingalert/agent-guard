import { BindingForm, BindingList } from '../../../../areas/setup/BindingForm';
import { bindingPage, loadBindings, loadDirectory, pickerOptions, rowNames } from '../../../../areas/setup/bindings';
import { ErrorState } from '../../../../design/components/ErrorState';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';

export default async function BindingsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const page = bindingPage(await searchParams);
  if (page.invalid) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: '/setup/bindings' }} />;
  const outcome = await loadBindings(page.cursor);
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability="entitlement.manage" retryHref="/setup/bindings" />;
  const { names, signIn, people, groups: failedGroups, more } = await loadDirectory();
  const manage = can(session, 'entitlement.manage');
  const { subjects, groups } = pickerOptions(names, signIn);
  const rows = outcome.data.rows.map(row => ({ ...row, names: rowNames(row, names) }));
  return (
    <>
      <h1>Agent-owner bindings</h1>
      <p className="ag-home-muted">A binding lets people with the agent-owner role deny held tool calls, revoke delegations and reject trust proposals for the agents sponsored by members of an owner group. It never gives anyone a role.</p>
      {!manage ? null : failedGroups !== null ? <>
        <p>The groups could not be read, so a binding cannot be added now.</p>
        <OutcomeState outcome={failedGroups} capability="directory.read" retryHref="/setup/bindings" />
      </> : <>
        {people !== null ? <p>The people could not be read, so only groups can be chosen here. Reload the page to try again.</p> : null}
        {more ? <p>Only the first 200 people and the first 200 groups of your directory can be chosen here.</p> : null}
        <BindingForm subjects={subjects} groups={groups} />
      </>}
      <BindingList rows={rows} page={page} nextCursor={outcome.data.nextCursor} canManage={manage} />
    </>
  );
}
