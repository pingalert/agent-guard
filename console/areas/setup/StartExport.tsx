'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ConfirmDialog, Form, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { FailedNotice, TextEntry } from './EventFields';
import { ADDRESS_PROBLEM_TEXT, EXPORTS_PATH, type Problems, clearField, signedOut, takeAddress, unanswered, valueOf } from './events';
import {
  EXPORT_ADDRESS_HINT, EXPORT_LIMIT_TEXT, type ExportInput, HOST_NOT_ALLOWED_TEXT, INACTIVE_TEXT, INDEX_HINT, INDEX_PROBLEM, INDEX_SECRET_PROBLEM, OFF_TEXT, STARTED_TEXT,
  START_TITLE, type StartResult, WINDOW_HINT, WINDOW_PROBLEM_TEXT, exportWindow, indexProblem, startExport,
} from './exports';
import { SECRET_NAME_TEXT, type SecretNameProblem, readSecretName, secretNameHint } from './secret-name';
import { SecretNameField } from './SecretNameField';

export function StartNotice({ result }: { result: StartResult }): ReactElement {
  switch (result.kind) {
    case 'started': return <Toast tone="success" title={STARTED_TEXT} />;
    case 'not_allowed': return <Toast tone="error" title={HOST_NOT_ALLOWED_TEXT} />;
    case 'limit': return <Toast tone="error" title={EXPORT_LIMIT_TEXT} />;
    case 'inactive': return <Toast tone="error" title={INACTIVE_TEXT} />;
    case 'off': return <Toast tone="error" title={OFF_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} retryHref={EXPORTS_PATH} />;
  }
}

type Secrets = Readonly<Record<'hec_token_secret' | 'signing_secret', SecretNameProblem | null>>;
const NONE: Secrets = { hec_token_secret: null, signing_secret: null };

/** Starts an export to Splunk. A started one leaves an empty form, and the notice beside it stays through the refresh. */
export function StartExport({ tenantId, initial }: { tenantId: string; initial: { from: string; to: string } }): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [round, setRound] = useState(0);
  const [problems, setProblems] = useState<Problems>({});
  const [secrets, setSecrets] = useState(NONE);
  const [pending, setPending] = useState<ExportInput | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<StartResult | null>(null);
  // The window the form opened with. A refresh brings a later one, which would turn a retry into a second export.
  const [opened, setOpened] = useState(initial);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const address = takeAddress(form, 'endpoint', 'splunk');
    const index = valueOf(form, 'index');
    const wrongIndex = indexProblem(index);
    if (wrongIndex === 'credential') clearField(form, 'index');
    const token = readSecretName(form, 'hec_token_secret');
    const signing = readSecretName(form, 'signing_secret');
    const span = exportWindow(valueOf(form, 'from'), valueOf(form, 'to'), Date.now());
    setResult(null);
    setSecrets({ hec_token_secret: token.ok ? null : token.problem, signing_secret: signing.ok ? null : signing.problem });
    setProblems({
      ...(address.ok ? {} : { endpoint: ADDRESS_PROBLEM_TEXT[address.problem] }),
      ...(wrongIndex === null ? {} : { index: wrongIndex === 'credential' ? INDEX_SECRET_PROBLEM : INDEX_PROBLEM }),
      ...(token.ok ? {} : { hec_token_secret: SECRET_NAME_TEXT[token.problem] }),
      ...(signing.ok ? {} : { signing_secret: SECRET_NAME_TEXT[signing.problem] }),
      ...(span.ok ? {} : { [span.field]: WINDOW_PROBLEM_TEXT[span.problem] }),
    });
    if (!address.ok || wrongIndex !== null || !token.ok || !signing.ok || !span.ok) return;
    setPending({ kind: 'splunk_hec', endpoint: address.value, index, hec_token_secret: token.value, signing_secret: signing.value, from: span.from, to: span.to });
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setBusy(true);
    const answer = await startExport(pending, keys.keep(pending));
    setBusy(false);
    setPending(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind !== 'started') return;
    setRound(current => current + 1);
    setOpened(initial);
    router.refresh();
  }

  return (
    <div className="ag-event-group">
      <Form key={round} label="Start an export" submitLabel="Start export" busy={busy} fields={problems} onSubmit={onSubmit}>
        <TextEntry label="Splunk address" name="endpoint" hint={EXPORT_ADDRESS_HINT} problems={problems} />
        <TextEntry label="Index" name="index" hint={INDEX_HINT} problems={problems} />
        <SecretNameField label="HEC token name" name="hec_token_secret" hint={secretNameHint('siem-export', tenantId)} problem={secrets.hec_token_secret} />
        <SecretNameField label="Signing secret name" name="signing_secret" hint={secretNameHint('siem-export', tenantId)} problem={secrets.signing_secret} />
        <TextEntry label="From (UTC)" name="from" kind="time" hint={WINDOW_HINT} problems={problems} defaultValue={opened.from.slice(0, 19)} />
        <TextEntry label="To (UTC)" name="to" kind="time" problems={problems} defaultValue={opened.to.slice(0, 19)} />
      </Form>
      {pending ? <ConfirmDialog open title={START_TITLE} confirmLabel="Start export" busy={busy}
        target={{ label: 'Send to', name: `${pending.endpoint}, events from ${pending.from} to ${pending.to}` }}
        onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
      {result ? <StartNotice result={result} /> : null}
    </div>
  );
}
