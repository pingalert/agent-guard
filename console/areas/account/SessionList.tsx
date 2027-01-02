'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, type Column, ConfirmDialog, type ConfirmTarget, DataTable, DetailPanel, EmptyState, Timestamp, Toast, utcTitle } from '../../design';
import { revokeAllSessions, revokeSession } from '../../lib/api/calls';
import { mutate } from '../../lib/api/mutate';
import type { SessionRow } from './account';

const BROWSER: Record<SessionRow['browser'], string> = {
  chrome: 'Chrome', edge: 'Edge', firefox: 'Firefox', safari: 'Safari', other: 'Other browser',
};
const EVERYWHERE: ConfirmTarget = { label: 'Ends', name: 'All your sessions' };
const FAILED = { one: 'The session could not be ended. Try again.', all: 'Sign out everywhere failed. Try again.' };

export type Pending = { kind: 'one'; row: SessionRow } | { kind: 'all' } | null;
export type SessionsState = { pending: Pending; busy: boolean; failed: 'one' | 'all' | null };

export function sessionTarget(row: SessionRow): ConfirmTarget {
  return { label: 'Session', name: `${BROWSER[row.browser]}, signed in ${utcTitle(new Date(row.createdAt))}` };
}

function endsAt(row: SessionRow): string {
  return Date.parse(row.idleExpiresAt) < Date.parse(row.absoluteExpiresAt) ? row.idleExpiresAt : row.absoluteExpiresAt;
}

function leave(): 'signed-out' {
  window.location.assign('/');
  return 'signed-out';
}

/** Ends one session. Ending this browser's own session, or a 401, signs out and goes to Home. */
export async function endSession(row: SessionRow): Promise<'ended' | 'signed-out' | 'failed'> {
  const outcome = await mutate(revokeSession, { ref: row.ref }, undefined);
  if (outcome.kind === 'unauthenticated') return leave();
  // 404: the session had already ended, for instance by the first of two attempts.
  if (outcome.kind !== 'ok' && outcome.kind !== 'not_found') return 'failed';
  return row.current ? leave() : 'ended';
}

/** Ends every session. A 204 or a 401 (a retry after the sessions were already ended) both mean signed out. */
export async function signOutEverywhere(): Promise<'signed-out' | 'failed'> {
  const outcome = await mutate(revokeAllSessions, {}, undefined);
  if (outcome.kind !== 'ok' && outcome.kind !== 'unauthenticated') return 'failed';
  return leave();
}

/** What a finished confirm leaves: the next state and whether to re-read the list. Null when signed out (leaving). */
export function settle(pending: Exclude<Pending, null>, result: 'ended' | 'signed-out' | 'failed'): { state: SessionsState; refresh: boolean } | null {
  if (result === 'signed-out') return null;
  return { state: { pending: null, busy: false, failed: result === 'failed' ? pending.kind : null }, refresh: result === 'ended' };
}

export function SessionsView({ rows, state, onEnd, onEverywhere, onConfirm, onCancel }: {
  rows: readonly SessionRow[]; state: SessionsState; onEnd: (row: SessionRow) => void; onEverywhere: () => void;
  onConfirm: () => void; onCancel: () => void;
}) {
  const columns: Column<SessionRow>[] = [
    { key: 'browser', header: 'Browser', cell: row => <>
      {BROWSER[row.browser]}
      {row.current ? <> <span className="ag-badge ag-status-allowed">This session</span></> : null}
    </> },
    { key: 'created', header: 'Signed in', cell: row => <Timestamp value={row.createdAt} /> },
    { key: 'seen', header: 'Last active', cell: row => <Timestamp value={row.lastSeenAt} /> },
    { key: 'ends', header: 'Ends', cell: row => <Timestamp value={endsAt(row)} /> },
    { key: 'end', header: 'Action', cell: row => <Button disabled={state.busy} onClick={() => onEnd(row)}>End</Button> },
  ];
  const { pending } = state;
  return <DetailPanel title="Sessions" fields={[{ label: 'Active sessions', value: rows.length }]}
    actions={<Button variant="danger" disabled={state.busy} onClick={onEverywhere}>Sign out everywhere</Button>}>
    {state.failed ? <Toast tone="error" title={FAILED[state.failed]} /> : null}
    <DataTable caption="Your sessions" basePath="/account" columns={columns} rows={rows} rowKey={row => row.ref}
      page={{ filters: {}, invalid: false }} empty={<EmptyState title="No active sessions" />} />
    <ConfirmDialog open={pending !== null} destructive busy={state.busy} onConfirm={onConfirm} onCancel={onCancel}
      title={pending?.kind === 'all' ? 'Sign out everywhere?' : 'End this session?'}
      confirmLabel={pending?.kind === 'all' ? 'Sign out everywhere' : 'End session'}
      target={pending?.kind === 'one' ? sessionTarget(pending.row) : EVERYWHERE} />
  </DetailPanel>;
}

export function SessionList({ rows }: { rows: readonly SessionRow[] }) {
  const router = useRouter();
  const [state, setState] = useState<SessionsState>({ pending: null, busy: false, failed: null });

  async function confirm() {
    const { pending } = state;
    if (pending === null || state.busy) return;
    setState({ pending, busy: true, failed: null });
    const result = pending.kind === 'all' ? await signOutEverywhere() : await endSession(pending.row);
    const next = settle(pending, result);
    // Signed out: the browser is leaving for Home, so the dialog stays busy.
    if (next === null) return;
    setState(next.state);
    if (next.refresh) router.refresh();
  }

  return <SessionsView rows={rows} state={state} onConfirm={() => void confirm()}
    onEnd={row => setState({ pending: { kind: 'one', row }, busy: false, failed: null })}
    onEverywhere={() => setState({ pending: { kind: 'all' }, busy: false, failed: null })}
    onCancel={() => { if (!state.busy) setState({ pending: null, busy: false, failed: null }); }} />;
}
