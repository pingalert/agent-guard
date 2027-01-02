'use client';

import { type ReactElement, type ReactNode, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, type Column, ConfirmDialog, CopyableId, DataTable, EmptyState, type PageState, StatusBadge, Timestamp, Toast } from '../../design';
import type { DataPlaneView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { badgeOf } from '../operate/labels';
import { CERTIFICATE_LEFT_TEXT, DATA_PLANES_PATH, GONE_TEXT, RETIRED_TEXT, RETIRE_TITLE, type RetireResult, retirePlane } from './dataplanes';
import { FailedNotice } from './IssuerFields';
import { signedOut, unanswered } from './issuers';
import { DATA_PLANE_STATE, STALE_HEARTBEAT_TEXT } from './setup-labels';

export function RetireNotice({ result }: { result: RetireResult }): ReactElement {
  switch (result.kind) {
    case 'retired': return <Toast tone="success" title={RETIRED_TEXT}><p>{CERTIFICATE_LEFT_TEXT}</p></Toast>;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} retryHref={DATA_PLANES_PATH} />;
  }
}

/** An active data plane may still report; a retired one never will. */
const nothing = (row: DataPlaneView): string => (row.state === 'active' ? 'None yet' : 'None');

/** The last heartbeat, and beside it that an active data plane has gone quiet. One that never sent any has nothing to go quiet. */
function heartbeat(row: DataPlaneView): ReactNode {
  if (row.last_heartbeat_at === null) return nothing(row);
  return <><Timestamp value={row.last_heartbeat_at} />{row.stale && row.state === 'active' ? <> <StatusBadge status="pending" label={STALE_HEARTBEAT_TEXT} /></> : null}</>;
}

const digest = (row: DataPlaneView, value: string | null, label: string): ReactNode => (value === null ? nothing(row) : <CopyableId value={value} label={label} />);

/**
 * The data planes and Retire. `rows` is null when they could not be read: the children then stand in the table's place,
 * and the answer to a retirement stays above them.
 */
export function DataPlaneTable({ rows, page, nextCursor, children }: {
  rows: readonly DataPlaneView[] | null; page: PageState; nextCursor: string | null; children?: ReactNode;
}): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [asked, setAsked] = useState<{ id: string; name: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [tried, setTried] = useState<string | null>(null);
  const [result, setResult] = useState<RetireResult | null>(null);
  // The answer was lost and the retirement was not.
  if (result !== null && unanswered(result) && rows?.some(row => row.dataplane_id === tried && row.state === 'retired')) {
    setResult({ kind: 'retired' });
    setKeys({ keep: keyKeeper() });
  }

  async function onConfirm() {
    if (busy || asked === null) return;
    setTried(asked.id);
    setBusy(true);
    const answer = await retirePlane(asked.id, keys.keep({ id: asked.id }));
    setBusy(false);
    setAsked(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind !== 'failed') router.refresh();
  }

  const columns: Column<DataPlaneView>[] = [
    { key: 'name', header: 'Name', wrap: true, cell: row => <span className="ag-issuer-text">{row.display_name}</span> },
    { key: 'id', header: 'ID', wrap: true, cell: row => <CopyableId value={row.dataplane_id} label="data plane ID" /> },
    { key: 'state', header: 'State', cell: row => <StatusBadge {...badgeOf(DATA_PLANE_STATE, row.state)} /> },
    { key: 'heartbeat', header: 'Last heartbeat', cell: heartbeat },
    { key: 'bundle', header: 'Policy bundle', wrap: true, cell: row => digest(row, row.bundle_digest, 'policy bundle digest') },
    { key: 'kills', header: 'Kill snapshot', wrap: true, cell: row => digest(row, row.kill_snapshot_digest, 'kill snapshot digest') },
    { key: 'retire', header: 'Retire', cell: row => (row.state === 'active'
      ? <Button variant="danger" disabled={busy} onClick={() => { setResult(null); setAsked({ id: row.dataplane_id, name: row.display_name }); }}>Retire</Button> : null) },
  ];
  return (
    <div className="ag-issuer-group">
      {result ? <RetireNotice result={result} /> : null}
      {rows === null ? children : <DataTable caption="Data planes" basePath={DATA_PLANES_PATH} columns={columns} rows={rows} rowKey={row => row.dataplane_id} page={page}
        nextCursor={nextCursor} empty={<EmptyState title={page.cursor === undefined ? 'No data planes yet' : 'No more data planes'} />} />}
      <ConfirmDialog open={asked !== null} title={RETIRE_TITLE} confirmLabel="Retire" destructive busy={busy}
        target={{ label: 'Data plane', name: asked?.name ?? '', id: asked?.id }} onConfirm={() => void onConfirm()} onCancel={() => setAsked(null)} />
    </div>
  );
}
