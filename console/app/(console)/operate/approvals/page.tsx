import { APPROVALS_PATH, READ_CAPABILITY, STATE_TABS, inboxRows, inboxState, parseApprovals, stateHref } from '../../../../areas/operate/approvals';
import { InboxLive } from '../../../../areas/operate/ApprovalsLive';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { ErrorState, PermissionDenied } from '../../../../design';
import { approvals } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../lib/shell/reads';

export default async function ApprovalsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'approvals');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { state, invalid } = inboxState(searchParamsOf(await searchParams));
  if (invalid) return <ErrorState variant="bad_address" action={{ label: 'Show waiting requests', href: APPROVALS_PATH }} />;

  const outcome = await request(approvals, {}, { query: { state } });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={stateHref(state)} />;
  const items = parseApprovals(outcome.data?.items);
  if (items === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: stateHref(state) }} />;

  return <>
    <h1>Approvals</h1>
    <nav aria-label="Approval states">
      <ul className="ag-tabs">
        {STATE_TABS.map(tab => <li key={tab.state}>
          <a className="ag-rail-link" href={stateHref(tab.state)} aria-current={tab.state === state ? 'page' : undefined}>{tab.label}</a>
        </li>)}
      </ul>
    </nav>
    <InboxLive initial={inboxRows(items, state)} state={state} principalId={session.principalId} />
  </>;
}
