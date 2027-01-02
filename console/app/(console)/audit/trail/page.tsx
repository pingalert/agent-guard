import type { ReactElement } from 'react';
import { type FilterField, FilterForm } from '../../../../areas/audit/FilterForm';
import { HASH_CHECK } from '../../../../areas/audit/labels';
import { presetWindow, WINDOW_PRESETS, windowOf } from '../../../../areas/audit/query';
import {
  actorOf, AGENT_INTRO, AGENT_PRESETS, AGENT_TRAIL_RULE, agentTrailQuery, CHAIN_NOTE, CHOOSE_AGENT_TEXT, ENTER_AGENT_TEXT, NO_EVENTS_TEXT, NO_SEGMENTS_TEXT,
  PAYLOAD_CUT_TEXT, parseAgentTrail, parseEvents, payloadText, THIS_AGENT, THIS_PERSON, TRAIL_CAPABILITY, TRAIL_INTRO, TRAIL_PATH,
  trailHref, trailQuery, trailView, TRUNCATED_TEXT,
} from '../../../../areas/audit/trail';
import { principalNames } from '../../../../areas/setup/bindings';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { CopyableId, DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp, utcTitle } from '../../../../design';
import { agents, agentTrail, auditEvents } from '../../../../lib/api/calls';
import type { ApiOutcome } from '../../../../lib/api/errors';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { readEdition, enabledPacks } from '../../../../lib/shell/reads';

const BAD_ADDRESS = <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: TRAIL_PATH }} />;
const byLabel = (a: { label: string }, b: { label: string }) => a.label.localeCompare(b.label);

/** A refused read: a filter or window the API refuses is a bad address; anything else is the shared outcome state. */
function refused(outcome: Exclude<ApiOutcome<unknown>, { kind: 'ok' }>): ReactElement {
  return outcome.kind === 'field' ? BAD_ADDRESS : <OutcomeState outcome={outcome} capability={TRAIL_CAPABILITY} retryHref={TRAIL_PATH} />;
}

function ViewTabs({ view }: { view: 'events' | 'agent' }): ReactElement {
  return (
    <ul className="ag-tabs" aria-label="View">
      <li><a href={TRAIL_PATH} aria-current={view === 'events' ? 'page' : undefined}>All events</a></li>
      <li><a href={`${TRAIL_PATH}?view=agent`} aria-current={view === 'agent' ? 'page' : undefined}>One agent&apos;s evidence trail</a></li>
    </ul>
  );
}

export default async function AuditTrailPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'trail');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const params = searchParamsOf(await searchParams);
  const view = trailView(params);
  const now = new Date();
  if (view === null) return <><h1>Audit trail</h1>{BAD_ADDRESS}</>;

  if (view === 'agent') {
    const asked = params.getAll('agent_id').some(value => value !== '');
    const target = asked ? agentTrailQuery(params, now) : null;
    if (target !== null && 'invalid' in target) return <><h1>Audit trail</h1>{BAD_ADDRESS}</>;
    // Only someone who manages agents can list them; an auditor enters the agent's ID.
    const listed = gateFor(session, packs, 'agents').kind === 'ok' ? await request(agents, {}) : null;
    const roster = listed?.kind === 'ok' && Array.isArray(listed.data?.items) ? listed.data.items : null;
    const agentId = target?.agentId ?? '';
    const name = roster?.find(item => item.id === agentId)?.name ?? null;
    const options = (roster ?? []).map(item => ({ value: item.id, label: item.name })).sort(byLabel);
    if (agentId !== '' && roster !== null && name === null) options.push({ value: agentId, label: THIS_AGENT });
    const agentField: FilterField = roster !== null
      ? { kind: 'select', name: 'agent_id', label: 'Agent', options }
      : { kind: 'text', name: 'agent_id', label: 'Agent ID', hint: 'The agent\'s ID, as shown on a decision or a run.' };
    const form = <FilterForm basePath={TRAIL_PATH} hidden={{ view: 'agent' }} window={target?.window ?? windowOf(params, now, AGENT_TRAIL_RULE).window}
      presets={AGENT_PRESETS.map(([id, label]) => ({ label, window: presetWindow(id, now) }))} fields={[agentField]} values={{ agent_id: agentId }} />;
    if (target === null) {
      return <>
        <h1>Audit trail</h1>
        <p>{AGENT_INTRO}</p>
        <ViewTabs view="agent" />
        {form}
        <EmptyState title={roster !== null ? CHOOSE_AGENT_TEXT : ENTER_AGENT_TEXT} />
      </>;
    }
    const outcome = await request(agentTrail, { id: target.agentId }, { query: target.window });
    if (outcome.kind !== 'ok') return refused(outcome);
    const trail = parseAgentTrail(outcome.data);
    if (trail === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: TRAIL_PATH }} />;
    const page = { filters: { view: 'agent', agent_id: target.agentId, from: target.window.from, to: target.window.to }, invalid: false };
    return <>
      <h1>Audit trail</h1>
      <p>{AGENT_INTRO}</p>
      <ViewTabs view="agent" />
      {form}
      <a className="ag-button" href={trailHref(params)}>Refresh</a>
      <DetailPanel title="Agent evidence trail" fields={[
        { label: 'Agent', value: name !== null ? <>{name} <CopyableId value={target.agentId} label="agent ID" /></> : <CopyableId value={target.agentId} label="agent ID" /> },
        { label: 'Window', value: `${utcTitle(new Date(target.window.from))} to ${utcTitle(new Date(target.window.to))}` },
        { label: 'Events', value: String(trail.items.length) },
      ]}>
        {trail.truncated ? <p>{TRUNCATED_TEXT}</p> : null}
      </DetailPanel>
      <DataTable caption="Agent events" basePath={TRAIL_PATH} page={page} rows={trail.items} rowKey={row => row.id}
        empty={<EmptyState title={NO_EVENTS_TEXT} />}
        columns={[
          { key: 'sequence', header: 'Sequence', numeric: true, cell: row => String(row.sequence) },
          { key: 'occurred', header: 'Occurred', cell: row => <Timestamp value={row.occurred_at} now={now} /> },
          { key: 'action', header: 'Action', cell: row => <code className="ag-code">{row.action}</code> },
          { key: 'resource', header: 'Resource', wrap: true, cell: row => row.resource },
          { key: 'outcome', header: 'Outcome', cell: row => row.outcome },
          { key: 'hash', header: 'Hash check', cell: row => <StatusBadge {...HASH_CHECK[String(row.hash_verified)]} /> },
          { key: 'payload', header: 'Payload', wrap: true, cell: row => {
            if (row.payload_redacted === undefined) return 'None';
            const payload = payloadText(row.payload_redacted);
            return <details className="ag-payload"><summary>Payload</summary><pre className="ag-pre">{payload.text}</pre>{payload.cut ? <p>{PAYLOAD_CUT_TEXT}</p> : null}</details>;
          } },
        ]} />
      <DataTable caption="Archive segments" basePath={TRAIL_PATH} page={page} rows={trail.archive_segments} rowKey={row => String(row.segment_index)}
        empty={<EmptyState title={NO_SEGMENTS_TEXT} />}
        columns={[
          { key: 'index', header: 'Segment', numeric: true, cell: row => String(row.segment_index) },
          { key: 'key', header: 'Object key', wrap: true, cell: row => row.object_key },
          { key: 'sha256', header: 'SHA-256', wrap: true, cell: row => <CopyableId value={row.sha256} label="segment hash" /> },
        ]} />
    </>;
  }

  const trail = trailQuery(params, now);
  if (trail.invalid) return <><h1>Audit trail</h1>{BAD_ADDRESS}</>;
  const outcome = await request(auditEvents, {}, { query: trail.query });
  if (outcome.kind !== 'ok') return refused(outcome);
  const parsed = parseEvents(outcome.data);
  if (parsed === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: TRAIL_PATH }} />;
  const { from, to, ...filters } = trail.page.filters;
  const person = filters.actor_principal_id ?? '';
  // The people list names the filter's choices only; rows show a kind and a pseudonymous ID, never a name.
  const people = can(session, 'directory.read')
    ? Array.from(await principalNames(), ([value, entry]) => ({ value, label: entry.name, kind: entry.kind }))
      .filter(entry => entry.kind === 'user').map(({ value, label }) => ({ value, label })).sort(byLabel)
    : [];
  if (person !== '' && !people.some(option => option.value === person)) people.push({ value: person, label: THIS_PERSON });
  const fields: FilterField[] = [
    { kind: 'text', name: 'action', label: 'Action', hint: 'Exact, or ending in a dot for every action that starts with it.' },
    { kind: 'text', name: 'outcome', label: 'Outcome' },
    { kind: 'text', name: 'resource', label: 'Resource' },
    { kind: 'text', name: 'request_id', label: 'Request ID' },
    ...(people.length > 0 ? [{ kind: 'select', name: 'actor_principal_id', label: 'Person', options: people } as const] : []),
  ];
  const complianceLinked = gateFor(session, packs, 'compliance').kind === 'ok' && (await readEdition()).features.includes('evidence.signed_packs');
  return <>
    <h1>Audit trail</h1>
    <p>{TRAIL_INTRO}</p>
    <ViewTabs view="events" />
    <FilterForm basePath={TRAIL_PATH} window={{ from, to }} presets={WINDOW_PRESETS.map(([id, label]) => ({ label, window: presetWindow(id, now) }))}
      fields={fields} values={filters} />
    <a className="ag-button" href={trailHref(params)}>Refresh</a>
    <p>{CHAIN_NOTE}{complianceLinked ? <> <a href="/audit/compliance">Compliance report</a></> : null}</p>
    <DataTable caption="Audit events" basePath={TRAIL_PATH} page={trail.page} rows={parsed.rows} nextCursor={parsed.nextCursor} rowKey={row => row.id}
      empty={<EmptyState title={NO_EVENTS_TEXT} />}
      columns={[
        { key: 'sequence', header: 'Sequence', numeric: true, cell: row => String(row.sequence) },
        { key: 'occurred', header: 'Occurred', cell: row => <Timestamp value={row.occurred_at} now={now} /> },
        { key: 'action', header: 'Action', cell: row => <code className="ag-code">{row.action}</code> },
        { key: 'resource', header: 'Resource', wrap: true, cell: row => row.resource },
        { key: 'outcome', header: 'Outcome', cell: row => row.outcome },
        { key: 'actor', header: 'Actor', wrap: true, cell: row => {
          const actor = actorOf(row.actor);
          return <>{actor.kind}{actor.digest !== null ? <> <CopyableId value={actor.digest} label="actor ID" /></> : null}</>;
        } },
        { key: 'request', header: 'Request', wrap: true, cell: row => (row.request_id ? <CopyableId value={row.request_id} label="request ID" /> : 'None') },
        { key: 'hash', header: 'Event hash', wrap: true, cell: row => <CopyableId value={row.event_hash} label="event hash" /> },
      ]} />
  </>;
}
