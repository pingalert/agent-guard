'use client';

import { useRouter } from 'next/navigation';
import { type ReactElement, useState } from 'react';
import { Button, ConfirmDialog, type ConfirmTarget, reasonProblem, type ReasonRule, Toast } from '../../design';
import { revokePrincipalSessions } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';

const UNRESOLVABLE = 'The sessions of this person cannot be looked up: sign-in has no identity provider configured, or the identity provider sent no external ID for them over SCIM. Nothing was listed or ended.';
const BAD_REASON = 'The reason was not accepted. Write it on one line, in 500 characters or fewer.';
const NO_PERMISSION = 'You do not have permission to end sessions. This needs session.manage.';
const GONE = 'This person is no longer in the directory. Reload the page.';
const SIGNED_OUT = 'Your session has ended. Sign in again.';
const NOT_CONFIRMED = 'The sessions may not all have ended. Try again: ending them again is safe.';
// Control, format and line or paragraph separator characters, which the API refuses in a reason.
const UNWRITABLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

export async function endAllSessions(id: string, reason: string): Promise<{ kind: 'ended'; count: number } | { kind: 'unresolvable' } | { kind: 'failed'; outcome: ApiOutcome<never> }> {
  const text = reason.trim();
  if (reasonProblem(text, 'required') !== null || UNWRITABLE.test(text)) return { kind: 'failed', outcome: { kind: 'field', fields: { reason: 'invalid' } } };
  const outcome = await mutate(revokePrincipalSessions, { id }, { reason: text });
  if (outcome.kind === 'ok') {
    const revoked = outcome.data?.revoked;
    return typeof revoked === 'number' && Number.isInteger(revoked) && revoked >= 0 ? { kind: 'ended', count: revoked } : { kind: 'failed', outcome: { kind: 'retry' } };
  }
  if (outcome.kind === 'conflict') return { kind: 'unresolvable' };
  return { kind: 'failed', outcome };
}

export type EndResult = Awaited<ReturnType<typeof endAllSessions>>;

export function endMessage(result: EndResult): string {
  if (result.kind === 'ended') return result.count === 1 ? 'Ended 1 session.' : `Ended ${result.count} sessions.`;
  if (result.kind === 'unresolvable') return UNRESOLVABLE;
  if (result.outcome.kind === 'field') return BAD_REASON;
  if (result.outcome.kind === 'forbidden') return NO_PERMISSION;
  if (result.outcome.kind === 'not_found') return GONE;
  if (result.outcome.kind === 'unauthenticated') return SIGNED_OUT;
  return NOT_CONFIRMED;
}

export function endDialog(name: string, id: string): { title: string; confirmLabel: string; target: ConfirmTarget; reason: ReasonRule } {
  return { title: 'End all sessions?', confirmLabel: 'End all sessions', target: { label: 'Sessions of', name, id }, reason: 'required' };
}

export function SessionsUnresolvable(): ReactElement {
  return <p className="ag-home-muted">{UNRESOLVABLE}</p>;
}

export function EndSessions({ id, name, active = true }: { id: string; name: string; active?: boolean }): ReactElement {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<EndResult | null>(null);

  async function onConfirm(reason?: string) {
    if (busy || reason === undefined) return;
    setBusy(true);
    const result = await endAllSessions(id, reason);
    setBusy(false);
    setOpen(false);
    setResult(result);
    if (result.kind === 'ended') router.refresh();
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') goToSignIn();
  }

  return (
    <>
      {active ? <Button variant="danger" onClick={() => setOpen(true)}>End all sessions</Button> : null}
      <ConfirmDialog open={open} {...endDialog(name, id)} destructive busy={busy} onConfirm={reason => void onConfirm(reason)} onCancel={() => setOpen(false)} />
      {result ? <Toast tone={result.kind === 'ended' ? 'success' : 'error'} title={endMessage(result)} /> : null}
    </>
  );
}
