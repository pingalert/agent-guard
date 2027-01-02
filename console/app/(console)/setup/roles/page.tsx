import { CopyableId, DataTable, ErrorState, PermissionDenied, Timestamp } from '../../../../design';
import { changeRequestHref, changeRequestRows } from '../../../../areas/govern/change-requests';
import { MappingEditor, MappingTable } from '../../../../areas/setup/MappingEditor';
import {
  type MappingDocument, PROPOSE_PACKS, SOURCE_TEXT, canPropose, diffSummary, historyCursor, mappingDiff,
  parseRoleMappingPayload, saveMode, searchParamsOf, textOf,
} from '../../../../areas/setup/roles';
import { changeRequests, principals, roleMapping, roleMappingHistory, setup } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { can, getSession } from '../../../../lib/session/session';
import { enabledPacks } from '../../../../lib/shell/reads';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';

const CAPABILITY = 'entitlement.manage';
const BASE = '/setup/roles';

function documentOf(value: { groups: Record<string, string>; precedence: string[] } | null): MappingDocument | null {
  return value === null ? null : parseRoleMappingPayload({ document: value, base_revision: 0 })?.document ?? null;
}

export default async function RolesPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  if (!can(session, CAPABILITY)) return <PermissionDenied capability={CAPABILITY} />;
  const page = historyCursor(searchParamsOf(await searchParams));
  const packs = await enabledPacks();
  const proposeOn = canPropose(packs);
  const [mapping, history, setupView, pending, groups] = await Promise.all([
    request(roleMapping, {}),
    page.invalid ? null : request(roleMappingHistory, {}, page.cursor ? { query: { cursor: page.cursor } } : undefined),
    session.bootstrapAdmin ? request(setup, {}) : null,
    proposeOn ? request(changeRequests, {}, { query: { state: 'pending', kind: 'role_mapping' } }) : null,
    request(principals, {}, { query: { kind: 'group', limit: '200' } }),
  ]);
  if (mapping.kind !== 'ok') return <OutcomeState outcome={mapping} capability={CAPABILITY} retryHref={BASE} />;
  const current = mapping.data;
  const document = documentOf(current.document);
  // A stored mapping this console cannot read (a role it does not know, say) is never edited from scratch: saving an
  // empty draft over it would drop every group.
  const unreadable = current.document !== null && document === null;
  const bootstrapGroup = typeof current.bootstrap_admin_group === 'string' ? current.bootstrap_admin_group : null;
  // An approved change request closes the setup save for good, as the API does (setup_superseded).
  const open = setupView?.kind === 'ok' && setupView.data.open === true && current.source !== 'change_request';
  const mode = saveMode(session, setupView?.kind === 'ok' ? { open } : null);
  const suggestions = groups.kind === 'ok' && Array.isArray(groups.data?.items)
    ? groups.data.items.map(item => item?.display_name).filter((name): name is string => typeof name === 'string' && name !== '') : [];
  const pendingRows = pending?.kind === 'ok' ? changeRequestRows(pending.data.items) : null;
  return <>
    <h1>Groups and roles</h1>
    <p>People get their role when they sign in, from the groups their identity provider sends. The bootstrap admin group is always admin.</p>
    <section aria-label="Current mapping">
      <h2>Current mapping</h2>
      {current.revision === 0 ? <p>No mapping is saved yet.</p> : <p>
        Revision {current.revision}: {textOf(SOURCE_TEXT, current.source, 'Unknown source')}
        {current.change_id ? <> (<a href={changeRequestHref(current.change_id)}>change request</a>)</> : null}
        {current.created_by ? <> by <CopyableId value={current.created_by} label="principal ID" /></> : null}
        {current.created_at ? <> <Timestamp value={current.created_at} /></> : null}
      </p>}
      {mode === 'setup' && !unreadable ? <p>While setup is open you can save the mapping alone. After setup is finished, every change needs a second person to approve it.</p> : null}
      {unreadable ? <ErrorState variant="retry" action={{ label: 'Try again', href: BASE }} /> : mode === 'change_request' && !proposeOn ? <>
        <MappingTable document={document} bootstrapGroup={bootstrapGroup} caption="Groups and their roles" />
        <p>Changing the mapping needs a second person, through change requests, and they are turned off: the packs {PROPOSE_PACKS.join(' and ')} must both be on. Ask your administrator to turn them on.</p>
      </> : <MappingEditor mode={mode} base={{ revision: current.revision, document }}
        bootstrapGroup={bootstrapGroup} groupSuggestions={suggestions} />}
    </section>
    {pending ? <section aria-label="Pending changes">
      <h2>Pending changes</h2>
      {pending.kind !== 'ok' || pendingRows === null ? <ErrorState variant="retry" requestId={pending.kind === 'retry' ? pending.requestId : undefined} /> :
        pendingRows.length === 0 ? <p>No change is waiting for approval.</p> : <ul>
          {pendingRows.map(row => {
            const proposed = parseRoleMappingPayload(row.payload);
            return <li key={row.id}>
              <a href={changeRequestHref(row.id)}>Change request</a>{' '}
              {row.makerPrincipalId === session.principalId ? 'by you' : <>by <CopyableId value={row.makerPrincipalId} label="principal ID" /></>}{' '}
              <Timestamp value={row.createdAt} />:{' '}
              {proposed === null ? 'the proposed mapping could not be read' : unreadable ? `based on revision ${proposed.baseRevision}`
                : `${diffSummary(mappingDiff(document, proposed.document))}, based on revision ${proposed.baseRevision}`}
            </li>;
          })}
        </ul>}
    </section> : null}
    <section aria-label="History">
      <h2>History</h2>
      {history !== null && history.kind !== 'ok' ? <ErrorState variant="retry" requestId={history.kind === 'retry' ? history.requestId : undefined} /> :
        <DataTable caption="Mapping revisions" basePath={BASE} page={{ filters: {}, invalid: page.invalid, cursor: page.cursor }}
          rows={history?.kind === 'ok' ? history.data.items : []} rowKey={item => String(item.revision)}
          nextCursor={history?.kind === 'ok' ? history.data.next_cursor : null}
          columns={[
            { key: 'revision', header: 'Revision', numeric: true, cell: item => item.revision },
            { key: 'source', header: 'Source', cell: item => textOf(SOURCE_TEXT, item.source, String(item.source)) },
            { key: 'groups', header: 'Groups', numeric: true, cell: item => Object.keys(item.document?.groups ?? {}).length },
            { key: 'by', header: 'By', wrap: true, cell: item => (item.created_by ? <CopyableId value={item.created_by} label="principal ID" /> : 'Install') },
            { key: 'at', header: 'When', cell: item => <Timestamp value={item.created_at} /> },
            { key: 'change', header: 'Change request', cell: item => (item.change_id ? <a href={changeRequestHref(item.change_id)}>Open</a> : null) },
          ]} />}
    </section>
  </>;
}
