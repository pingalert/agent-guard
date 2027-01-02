import { PEER_CALL_STATE, badgeOf } from '../../../../areas/operate/labels';
import {
  LIMIT_TEXT, LIST_LIMIT, NO_EXPIRY_TEXT, PEER_CALL_FILTERS, PEER_CALLS_PATH, TRUST_TIER_TEXT, agentNames, coverageOf, coverageText,
  enforcedText, nameOf, peerCallHref, peerCallPage, peerCallState, readCoverage, readPeerCalls,
} from '../../../../areas/operate/peer-calls';
import { searchParamsOf, textOf } from '../../../../areas/setup/roles';
import { DataTable, DetailPanel, EmptyState, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../design';
import { a2aCoverage, agents, peerCalls } from '../../../../lib/api/calls';
import { pageQuery } from '../../../../lib/api/paging';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

export default async function PeerCallsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'peer-calls');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const page = pageQuery(searchParamsOf(await searchParams), PEER_CALL_FILTERS);
  if (page.invalid) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: PEER_CALLS_PATH }} />;

  const [list, covered, named] = await Promise.all([request(peerCalls, {}), request(a2aCoverage, {}), request(agents, {})]);
  if (list.kind !== 'ok') return <OutcomeState outcome={list} capability="agent.manage" retryHref={PEER_CALLS_PATH} />;
  const all = readPeerCalls(list.data?.items);
  if (all === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: PEER_CALLS_PATH }} />;
  const now = new Date();
  const shown = peerCallPage(all, page, now);
  if (shown === null) return <ErrorState variant="bad_address" action={{ label: 'Show the first page', href: PEER_CALLS_PATH }} />;
  const names = agentNames(named.kind === 'ok' ? named.data?.items : null);
  const coverage = covered.kind === 'ok' ? readCoverage(covered.data) : null;

  return <>
    <h1>Peer calls</h1>
    <RefreshOnFocus />
    <DetailPanel title="Coverage" fields={[
      { label: 'Live peer calls', value: coverage?.total.toString() ?? 'Unknown' },
      { label: 'Enforce', value: coverage?.enforce.toString() ?? 'Unknown' },
      { label: 'Observe', value: coverage?.observe.toString() ?? 'Unknown' },
      { label: 'Unknown', value: coverage?.unknown.toString() ?? 'Unknown' },
      { label: 'Enforced', value: enforcedText(coverage) },
    ]} />
    {all.length >= LIST_LIMIT ? <p>{LIMIT_TEXT}</p> : null}
    <DataTable caption="Peer calls" basePath={PEER_CALLS_PATH} page={page} rows={shown.rows} rowKey={row => row.id}
      nextCursor={shown.nextCursor} empty={<EmptyState title="No peer calls to show" />}
      filters={[{ key: 'state', label: 'State', options: PEER_CALL_FILTERS.state.map(value => ({ value, label: badgeOf(PEER_CALL_STATE, value).label })) }]}
      columns={[
        { key: 'agents', header: 'Caller → callee', cell: row => <a href={peerCallHref(row.id)}>{nameOf(names, row.caller_agent_id)} → {nameOf(names, row.callee_agent_id)}</a> },
        { key: 'capability', header: 'Capability', cell: row => row.capability },
        { key: 'environment', header: 'Environment', cell: row => row.environment },
        { key: 'trust', header: 'Trust tier', cell: row => textOf(TRUST_TIER_TEXT, row.trust_tier, row.trust_tier) },
        { key: 'depth', header: 'Depth', numeric: true, cell: row => row.chain_depth },
        { key: 'state', header: 'State', cell: row => {
          const badge = badgeOf(PEER_CALL_STATE, peerCallState(row, now));
          return <StatusBadge status={badge.status} label={badge.label} />;
        } },
        { key: 'mode', header: 'Mode', cell: row => coverageText(coverageOf(coverage, row.id)) },
        { key: 'expires', header: 'Expires', cell: row => (row.state === 'revoked' ? NO_EXPIRY_TEXT : <Timestamp value={row.expires_at} />) },
      ]} />
  </>;
}
