'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ConfirmDialog, CopyableId, Form, Toast } from '../../design';
import type { DataPlaneView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import {
  CERTIFICATE_TEXT, DATA_PLANES_PATH, GUIDE_TEXT, ID_HINT, NAME_HINT, type PlaneInput, REGISTERED_TEXT, REGISTER_TEXT, REGISTER_TITLE, type RegisterResult, TAKEN_TEXT,
  planeProblems, registerPlane,
} from './dataplanes';
import { FailedNotice, TextEntry } from './IssuerFields';
import { CREDENTIAL_PROBLEM, type Problems, signedOut, unanswered } from './issuers';

/** What became of a registration. A registered data plane still needs its certificate, so that step is part of the answer. */
export function RegisterNotice({ tenantId, result }: { tenantId: string; result: RegisterResult }): ReactElement {
  switch (result.kind) {
    case 'registered': return <Toast tone="success" title={REGISTERED_TEXT}>
      <p>{CERTIFICATE_TEXT}</p>
      <p>Organisation <CopyableId value={tenantId} label="organisation ID" /></p>
      <p>Data plane <CopyableId value={result.id} label="data plane ID" /></p>
      <p>{GUIDE_TEXT}</p>
    </Toast>;
    case 'taken': return <Toast tone="error" title={TAKEN_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} retryHref={DATA_PLANES_PATH} />;
  }
}

/**
 * Registers a data plane. A registered one leaves an empty form, and the certificate step beside it stays through the
 * refresh. `rows` is the data planes on screen: one that was sent without an answer and is now among them was registered.
 */
export function RegisterDataPlane({ tenantId, rows }: { tenantId: string; rows: readonly DataPlaneView[] | null }): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [round, setRound] = useState(0);
  const [problems, setProblems] = useState<Problems>({});
  const [pending, setPending] = useState<PlaneInput | null>(null);
  const [busy, setBusy] = useState(false);
  const [tried, setTried] = useState<PlaneInput | null>(null);
  const [result, setResult] = useState<RegisterResult | null>(null);

  function settle(id: string) {
    setResult({ kind: 'registered', id });
    setKeys({ keep: keyKeeper() });
    setRound(current => current + 1);
  }
  if (result !== null && unanswered(result) && tried !== null
    && rows?.some(row => row.dataplane_id === tried.dataplane_id && row.display_name === tried.display_name && row.state === 'active')) settle(tried.dataplane_id);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const { elements } = event.currentTarget;
    const values = new FormData(event.currentTarget);
    const text = (name: string) => { const value = values.get(name); return typeof value === 'string' ? value.trim() : ''; };
    const input = { dataplane_id: text('dataplane_id'), display_name: text('display_name') };
    const found = planeProblems(input);
    // A token or a key leaves its field here and is in no state, so nothing can show or send it.
    for (const name of Object.keys(found)) {
      const field = elements.namedItem(name) as HTMLInputElement | null;
      if (field && found[name] === CREDENTIAL_PROBLEM) field.value = '';
    }
    setResult(null);
    setProblems(found);
    if (Object.keys(found).length === 0) setPending(input);
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setTried(pending);
    setBusy(true);
    const answer = await registerPlane(pending, keys.keep(pending));
    setBusy(false);
    setPending(null);
    if (answer.kind === 'registered') {
      settle(answer.id);
      return router.refresh();
    }
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
  }

  return (
    <div className="ag-issuer-group">
      <p>{REGISTER_TEXT}</p>
      <Form key={round} label="Register a data plane" submitLabel="Register data plane" busy={busy} fields={problems} onSubmit={onSubmit}>
        <TextEntry label="ID" name="dataplane_id" hint={ID_HINT} problems={problems} />
        <TextEntry label="Name" name="display_name" hint={NAME_HINT} problems={problems} />
      </Form>
      {pending ? <ConfirmDialog open title={REGISTER_TITLE} confirmLabel="Register data plane" busy={busy}
        target={{ label: 'Data plane', name: pending.display_name, id: pending.dataplane_id }} onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
      {result ? <RegisterNotice tenantId={tenantId} result={result} /> : null}
    </div>
  );
}
