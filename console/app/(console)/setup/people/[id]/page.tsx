import { loadEffective, type SessionRow } from '../../../../../areas/account/account';
import { EndSessions, SessionsUnresolvable } from '../../../../../areas/setup/EndSessions';
import {
  PARTIAL_NOTE, ROLE_NOTE, basisText, browserLabel, isPersonId, loadDirectoryPerson, loadPerson, loadPersonSessions, personHref, personName,
} from '../../../../../areas/setup/people';
import { type Column, CopyableId, DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, Timestamp } from '../../../../../design';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';

const SCOPE = { allow: 'Across the organisation', scoped: 'On agents they sponsor or are bound to' };
const columns: Column<SessionRow>[] = [
  { key: 'browser', header: 'Browser', cell: row => browserLabel(row.browser) },
  { key: 'created', header: 'Signed in', cell: row => <Timestamp value={row.createdAt} /> },
  { key: 'lastSeen', header: 'Last active', cell: row => <Timestamp value={row.lastSeenAt} /> },
  { key: 'ends', header: 'Ends', cell: row => <Timestamp value={Date.parse(row.idleExpiresAt) < Date.parse(row.absoluteExpiresAt) ? row.idleExpiresAt : row.absoluteExpiresAt} /> },
];

export default async function PersonPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const { id } = await params;
  const manage = can(session, 'entitlement.manage');
  const sessionsAllowed = can(session, 'session.manage');
  const directory = can(session, 'directory.read');
  if (!manage && !sessionsAllowed && !directory) return <PermissionDenied capability="directory.read" />;
  if (!isPersonId(id)) return <ErrorState variant="not_found" />;
  const href = personHref(id);
  const person = manage ? await loadPerson(id) : null;
  if (person !== null && person.kind !== 'ok') return <OutcomeState outcome={person} capability="entitlement.manage" retryHref={href} />;
  const detail = person?.kind === 'ok' ? person.data : null;
  const entry = !manage && directory ? await loadDirectoryPerson(id) : null;
  // Someone who can end sessions still gets them: a person who left the directory may have some.
  if (entry !== null && entry.kind !== 'ok' && !sessionsAllowed) return <OutcomeState outcome={entry} capability="directory.read" retryHref={href} />;
  const who = detail ?? (entry?.kind === 'ok' ? entry.data : null);
  const [effective, sessions] = await Promise.all([
    detail?.mappedRole ? loadEffective(id, detail.mappedRole) : null,
    sessionsAllowed ? loadPersonSessions(id) : null,
  ]);
  const name = who ? personName(who) : id;

  return (
    <>
      <h1>{who ? name : 'Person'}</h1>
      <DetailPanel title="Details" fields={[
        ...(who ? [{ label: 'Name', value: name }] : []),
        // The directory leaves the sign-in name out for a reader who may not see it, so an empty one is not "Not given".
        ...(detail || who?.userName ? [{ label: 'Sign-in name', value: who?.userName || 'Not given' }] : []),
        { label: 'Person ID', value: <CopyableId value={id} label="person ID" /> },
      ]}>
        {!manage && !sessionsAllowed ? <p className="ag-home-muted">{PARTIAL_NOTE}</p> : null}
      </DetailPanel>
      {detail ? (
        <>
          <DetailPanel title="Groups and role" fields={[
            { label: 'Mapped role', value: detail.mappedRole ?? 'No role' },
            { label: 'Basis', value: basisText(detail.basis) },
            { label: 'Groups', value: detail.groups.length ? (
              <ul>{detail.groups.map(group => <li key={group.id}>{group.name || <CopyableId value={group.id} />}</li>)}</ul>
            ) : 'In no group' },
          ]}>
            <p className="ag-home-muted">{ROLE_NOTE}</p>
          </DetailPanel>
          <DetailPanel title="What this role allows" fields={effective?.kind === 'ok'
            ? effective.data.map(entry => ({ label: entry.action, value: SCOPE[entry.decision] })) : []}>
            {!effective ? <p>With no role, this person holds no capabilities.</p>
              : effective.kind !== 'ok' ? <OutcomeState outcome={effective} capability="entitlement.manage" retryHref={href} />
              : effective.data.length === 0 ? <p>This role holds no capabilities.</p> : null}
          </DetailPanel>
        </>
      ) : null}
      {sessions ? (
        <DetailPanel title="Sessions" fields={[]}
          actions={sessions.kind === 'ok' ? <EndSessions id={id} name={name} active={sessions.data.length > 0} /> : null}>
          {sessions.kind === 'ok' ? <DataTable caption="Sessions of this person" basePath={href} columns={columns} rows={sessions.data} rowKey={row => row.ref} page={{ filters: {}, invalid: false }} empty={<EmptyState title="No active sessions" />} /> : sessions.kind === 'conflict' ? <SessionsUnresolvable /> : <OutcomeState outcome={sessions} capability="session.manage" retryHref={href} />}
        </DetailPanel>
      ) : null}
    </>
  );
}
