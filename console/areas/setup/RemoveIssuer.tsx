'use client';

import { type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog } from '../../design';
import type { TrustedIssuerView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { ChangeNotice } from './IssuerFields';
import {
  type ChangeResult, ISSUERS_PATH, REMOVE_REFUSED_TEXT, REMOVE_TEXT, REMOVE_TITLE, type Waiting, issuerHref, newSince, removeChange, requestChange, signedOut, stampOf, unanswered,
} from './issuers';

type Registration = Pick<TrustedIssuerView, 'id' | 'name' | 'revision'>;

/** `issuer` is null while it cannot be read; `blocked` then says so. */
export type RemoveIssuerProps = { name: string; issuer: Registration | null; waiting: Waiting | null; blocked: string | null };

/**
 * Asks for the issuer to be removed, naming the revision on screen when the dialog opened. The page always renders it, so
 * the answer stays on screen through the refresh, even when a read fails.
 */
export function RemoveIssuer({ name, issuer, waiting, blocked }: RemoveIssuerProps): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [asked, setAsked] = useState<Registration | null>(null);
  const [seen, setSeen] = useState(stampOf(issuer));
  const [before, setBefore] = useState<Waiting | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ChangeResult | null>(null);

  if (issuer !== null && stampOf(issuer) !== seen) {
    // What failed was about the registration as it was, so another try would be another request.
    setSeen(stampOf(issuer));
    if (result?.kind !== 'sent') setResult(null);
  }
  // The answer was lost and the request was not: say so instead of asking for another try. The key stays, so one is harmless.
  const found = result !== null && unanswered(result) ? newSince(before, waiting) : null;
  if (found !== null) setResult({ kind: 'found', id: found });

  async function onConfirm() {
    if (busy || asked === null) return;
    // Another registration than the one the person was asked about, perhaps under the same revision number.
    if (stampOf(asked) !== stampOf(issuer)) {
      setAsked(null);
      return setResult({ kind: 'stale' });
    }
    const change = removeChange(asked.name, asked.revision);
    setBefore(waiting);
    setBusy(true);
    const answer = await requestChange(change, keys.keep(change));
    setBusy(false);
    setAsked(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind === 'sent') router.refresh();
  }

  function onReload() {
    setResult(null);
    router.refresh();
  }

  const notice = result ? <ChangeNotice result={result} staleText={REMOVE_REFUSED_TEXT} retryHref={issuerHref(name) ?? ISSUERS_PATH} /> : null;
  if (result?.kind === 'sent') return <div className="ag-issuer-group">{notice}</div>;
  if (blocked !== null) return <div className="ag-issuer-group"><p>{blocked}</p>{notice}</div>;
  return (
    <div className="ag-issuer-group">
      <p>{REMOVE_TEXT}</p>
      <Button variant="danger" disabled={busy || issuer === null} onClick={() => { setResult(null); setAsked(issuer); }}>Request removal</Button>
      <ConfirmDialog open={asked !== null} title={REMOVE_TITLE} confirmLabel="Request removal" destructive busy={busy} target={{ label: 'Trusted issuer', name }}
        onConfirm={() => void onConfirm()} onCancel={() => setAsked(null)} />
      {notice}
      {result?.kind === 'stale' ? <Button onClick={onReload}>Reload</Button> : null}
    </div>
  );
}
