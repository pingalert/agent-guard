'use client';

import { useRouter } from 'next/navigation';
import { type FormEvent, type ReactElement, type ReactNode, useEffect, useState } from 'react';
import { Button } from '../../design/components/Button';
import { ConfirmDialog, type ConfirmTarget } from '../../design/components/ConfirmDialog';
import { CopyableId } from '../../design/components/CopyableId';
import { type Column, DataTable } from '../../design/components/DataTable';
import { DetailPanel } from '../../design/components/DetailPanel';
import { EmptyState } from '../../design/components/EmptyState';
import { type FieldErrors, Form, TextField } from '../../design/components/Form';
import { Timestamp } from '../../design/components/Timestamp';
import { Toast } from '../../design/components/Toast';
import { Icon } from '../../design/icons';
import { createScimToken, revokeScimToken } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import type { TokenRow } from './identity';

// The new token lives only in this panel's state: never in a URL, browser storage, a toast, a log or a server render.

export type TokenState = { shown: { token: string; scimBaseUrl?: string } | null; busy: boolean; message: string | null };
export type TokenEvent =
  | { type: 'start' }
  | { type: 'created'; token: string; scimBaseUrl?: string }
  | { type: 'acknowledged' }
  | { type: 'failed'; message: string };
export type CreateResult =
  | { kind: 'shown'; token: string; scimBaseUrl?: string }
  | { kind: 'lost_rotation' }
  | { kind: 'limit' }
  | { kind: 'failed'; outcome: ApiOutcome<never> };
export type Pending = { kind: 'rotate' | 'revoke'; row: TokenRow } | null;

export const INITIAL_TOKEN_STATE: TokenState = { shown: null, busy: false, message: null };
export const SHOWN_ONCE = 'Token generated. Copy it now: it is shown only once.';
export const LOST_ROTATION = 'This token was already rotated or revoked, perhaps in another tab or by another admin, so nothing was generated now. Reload and check the list before revoking anything. If it was your own rotation and you never saw its new token: Generate a new token, then revoke the one you never saw.';
export const LIMIT = 'This organisation already has 10 live tokens, the most it can have. Revoke one you no longer use, then try again.';
export const UNCONFIRMED = 'The token may have been generated but was not shown. If you were rotating, the old token may also have been revoked. Reload to check the list, give your identity provider a new token if it needs one, and revoke any token you never saw.';
export const BAD_LABEL = 'The label was not accepted. Use 1 to 64 characters.';
export const NO_PERMISSION = 'You do not have permission to manage SCIM tokens. This needs entitlement.manage.';
export const SIGNED_OUT = 'Your session has ended. Sign in again.';
export const REVOKE_GONE = 'This token no longer exists. Reload to see the current list.';
export const REVOKE_FAILED = 'The token could not be revoked. Try again in a moment.';

const DIALOG = {
  rotate: { title: 'Rotate this token?', confirm: 'Rotate token' },
  revoke: { title: 'Revoke this token?', confirm: 'Revoke token' },
} as const;
const PAGE = { filters: {}, invalid: false };

export function tokenPanel(state: TokenState, event: TokenEvent): TokenState {
  switch (event.type) {
    case 'start': return { shown: state.shown, busy: true, message: null };
    case 'created': return { shown: event.scimBaseUrl ? { token: event.token, scimBaseUrl: event.scimBaseUrl } : { token: event.token }, busy: false, message: null };
    case 'acknowledged': return { shown: null, busy: false, message: null };
    case 'failed': return { shown: state.shown, busy: false, message: event.message };
  }
}

/** Generates a token, or rotates `replaces`. Never retried: a second attempt would mint a second token. */
export async function createToken(label: string, replaces?: string): Promise<CreateResult> {
  const body = replaces === undefined ? { label } : { label, replaces };
  const outcome = await mutate(createScimToken, {}, body, { retry: false });
  if (outcome.kind === 'ok') {
    const data = outcome.data;
    if (typeof data?.token !== 'string' || !data.token) return { kind: 'failed', outcome: { kind: 'retry' } };
    const url = typeof data.scim_base_url === 'string' && data.scim_base_url ? data.scim_base_url : undefined;
    return url ? { kind: 'shown', token: data.token, scimBaseUrl: url } : { kind: 'shown', token: data.token };
  }
  if (outcome.kind === 'not_found' && replaces !== undefined) return { kind: 'lost_rotation' };
  if (outcome.kind === 'retry' && outcome.rateLimited) return { kind: 'limit' };
  return { kind: 'failed', outcome };
}

export function createMessage(result: CreateResult): string | null {
  if (result.kind === 'shown') return null;
  if (result.kind === 'lost_rotation') return LOST_ROTATION;
  if (result.kind === 'limit') return LIMIT;
  switch (result.outcome.kind) {
    case 'field': return BAD_LABEL;
    case 'forbidden': return NO_PERMISSION;
    case 'unauthenticated': return SIGNED_OUT;
    default: return UNCONFIRMED;
  }
}

/** Revoking is idempotent (an already revoked token answers 204 again), so the default single retry stays. */
export async function revokeToken(id: string): Promise<ApiOutcome<null>> {
  return mutate(revokeScimToken, { id }, undefined);
}

export function revokeMessage(outcome: ApiOutcome<unknown>): string | null {
  if (outcome.kind === 'ok') return null;
  if (outcome.kind === 'not_found') return REVOKE_GONE;
  if (outcome.kind === 'forbidden') return NO_PERMISSION;
  if (outcome.kind === 'unauthenticated') return SIGNED_OUT;
  return REVOKE_FAILED;
}

export function tokenTarget(row: TokenRow): ConfirmTarget {
  return { label: 'Token', name: row.label, id: row.id };
}

export function ScimTokensView({ tokens, children, canManage, state, pending, fields, onGenerate, onAsk, onConfirm, onCancel, onAcknowledge }: {
  tokens: readonly TokenRow[] | null; children?: ReactNode; canManage: boolean; state: TokenState; pending: Pending; fields: FieldErrors;
  onGenerate: (event: FormEvent<HTMLFormElement>) => void; onAsk: (pending: Exclude<Pending, null>) => void;
  onConfirm: () => void; onCancel: () => void; onAcknowledge: () => void;
}): ReactElement {
  const locked = state.busy || state.shown !== null;
  const columns: Column<TokenRow>[] = [
    { key: 'label', header: 'Label', cell: row => row.label },
    { key: 'created', header: 'Created', cell: row => <Timestamp value={row.createdAt} /> },
    { key: 'used', header: 'Last used', cell: row => row.lastUsedAt ? <Timestamp value={row.lastUsedAt} /> : 'Never' },
    { key: 'status', header: 'Status', cell: row => row.revokedAt === null
      ? <span className="ag-badge ag-status-allowed"><Icon name="check" /><span className="ag-badge-label">Live</span></span>
      : <span className="ag-badge ag-status-denied"><Icon name="close" /><span className="ag-badge-label">Revoked</span></span> },
  ];
  if (canManage) {
    columns.push({ key: 'actions', header: 'Actions', cell: row => row.revokedAt === null ? (
      <>
        <Button disabled={locked} onClick={() => onAsk({ kind: 'rotate', row })}>Rotate</Button>{' '}
        <Button variant="danger" disabled={locked} onClick={() => onAsk({ kind: 'revoke', row })}>Revoke</Button>
      </>
    ) : null });
  }
  const shownFields = state.shown ? [
    { label: 'Token', value: <CopyableId value={state.shown.token} label="token" /> },
    ...(state.shown.scimBaseUrl ? [{ label: 'SCIM base URL', value: <CopyableId value={state.shown.scimBaseUrl} label="SCIM base URL" /> }] : []),
  ] : [];
  return (
    <>
      {state.shown ? <Toast tone="success" title={SHOWN_ONCE} /> : null}
      {state.message ? <Toast tone="error" title={state.message} /> : null}
      {state.shown ? (
        <DetailPanel title="New SCIM token" fields={shownFields}>
          <p>Give it to your identity provider&apos;s SCIM client now. It cannot be shown again.</p>
          <Button variant="primary" onClick={onAcknowledge}>I have saved the token</Button>
        </DetailPanel>
      ) : null}
      {canManage && !state.shown && tokens !== null ? (
        <Form label="Generate a SCIM token" submitLabel="Generate token" busy={state.busy} fields={fields} onSubmit={onGenerate}>
          <TextField label="Label" name="label" hint="1 to 64 characters, for example the name of your identity provider." fields={fields} />
        </Form>
      ) : null}
      {tokens === null ? children : <DataTable caption="SCIM tokens" basePath="/setup/identity" columns={columns} rows={tokens} rowKey={row => row.id} page={PAGE}
        empty={<EmptyState title="No SCIM tokens yet" />} />}
      <ConfirmDialog open={pending !== null} title={pending ? DIALOG[pending.kind].title : ''}
        confirmLabel={pending ? DIALOG[pending.kind].confirm : ''} destructive busy={state.busy}
        target={pending ? tokenTarget(pending.row) : { label: '', name: '' }} onConfirm={onConfirm} onCancel={onCancel} />
    </>
  );
}

/**
 * The SCIM token list with generate, rotate and revoke. The setup checklist reuses it. With `tokens` null the list could
 * not be read: `children` says so in its place, and a token that is on screen stays there.
 */
export function ScimTokens({ tokens, canManage, children }: { tokens: readonly TokenRow[] | null; canManage: boolean; children?: ReactNode }): ReactElement {
  const router = useRouter();
  const [state, setState] = useState<TokenState>(INITIAL_TOKEN_STATE);
  const [pending, setPending] = useState<Pending>(null);
  const [fields, setFields] = useState<FieldErrors>({});

  // Leaving the page clears a shown token, so a page restored from the back-forward cache cannot show it again.
  useEffect(() => {
    // A create still unanswered stays busy, so a restored page cannot send a second one.
    const clear = () => setState(current => ({ ...tokenPanel(current, { type: 'acknowledged' }), busy: current.busy }));
    window.addEventListener('pagehide', clear);
    return () => window.removeEventListener('pagehide', clear);
  }, []);

  async function create(label: string, replaces?: string) {
    setState(current => tokenPanel(current, { type: 'start' }));
    const result = await createToken(label, replaces);
    setPending(null);
    if (result.kind === 'shown') {
      setState(current => tokenPanel(current, { type: 'created', token: result.token, scimBaseUrl: result.scimBaseUrl }));
      // No refresh while the token shows: a failed read would replace this panel and lose the token.
      return;
    } else {
      setState(current => tokenPanel(current, { type: 'failed', message: createMessage(result) ?? UNCONFIRMED }));
      if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    }
    // The list may now hold a token whose answer was lost.
    router.refresh();
  }

  async function revoke(row: TokenRow) {
    setState(current => tokenPanel(current, { type: 'start' }));
    const outcome = await revokeToken(row.id);
    setPending(null);
    setState(current => tokenPanel(current, { type: 'failed', message: revokeMessage(outcome) ?? '' }));
    if (outcome.kind === 'unauthenticated') return goToSignIn();
    router.refresh();
  }

  function onGenerate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (state.busy || state.shown) return;
    const label = String(new FormData(event.currentTarget).get('label') ?? '').trim();
    if (!label || [...label].length > 64) return setFields({ label: 'invalid' });
    setFields({});
    void create(label);
  }

  function onConfirm() {
    if (pending === null || state.busy) return;
    if (pending.kind === 'rotate') void create(pending.row.label, pending.row.id);
    else void revoke(pending.row);
  }

  return (
    <ScimTokensView tokens={tokens} canManage={canManage} state={state} pending={pending} fields={fields} onGenerate={onGenerate}
      onAsk={setPending} onConfirm={onConfirm} onCancel={() => setPending(null)}
      onAcknowledge={() => {
        setState(current => tokenPanel(current, { type: 'acknowledged' }));
        // The list now holds the new token; the refresh never carries the token itself.
        router.refresh();
      }}>{children}</ScimTokensView>
  );
}
