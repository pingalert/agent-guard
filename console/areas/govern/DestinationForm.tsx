'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, type FieldErrors, Form, SelectField, TextField, Toast } from '../../design';
import type { DestinationView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import {
  DESTINATION_FILTERS, type DestinationInput, KIND_TEXT, type SaveResult, VISIBILITIES, VISIBILITY_TEXT, destinationProblems, destinationText,
  registerDestination,
} from './context';

export function DestinationNotice({ result, onReload }: { result: SaveResult<DestinationView>; onReload: () => void }): ReactElement {
  return <>
    <Toast tone={result.kind === 'saved' ? 'success' : 'error'} title={destinationText(result)} />
    {result.kind === 'changed' ? <Button onClick={onReload}>Reload</Button> : null}
  </>;
}

export function DestinationForm(): ReactElement {
  const router = useRouter();
  const [keep] = useState(() => keyKeeper());
  const [fields, setFields] = useState<FieldErrors>({});
  const [pending, setPending] = useState<DestinationInput | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SaveResult<DestinationView> | null>(null);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setResult(null);
    const form = new FormData(event.currentTarget);
    const text = (name: string) => { const value = form.get(name); return typeof value === 'string' ? value.trim() : ''; };
    const body = { kind: text('kind'), id: text('id'), visibility: text('visibility') };
    const problems = destinationProblems(body);
    setFields(Object.fromEntries(problems.map(problem => [problem, 'invalid'])));
    if (problems.length === 0) setPending(body);
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setBusy(true);
    const answer = await registerDestination(pending, keep(pending));
    setBusy(false);
    setPending(null);
    setResult(answer);
    if (answer.kind === 'saved') router.refresh();
    if (answer.kind === 'failed' && answer.outcome.kind === 'unauthenticated') goToSignIn();
  }

  return <>
    <Form label="Register a destination" submitLabel="Save destination" fields={fields} busy={busy} onSubmit={onSubmit}>
      <SelectField label="Kind" name="kind" fields={fields} options={DESTINATION_FILTERS.kind.map(value => ({ value, label: KIND_TEXT[value] }))} />
      <TextField label="Model or tool ID" name="id" fields={fields} hint="Saving an ID that is already registered replaces its visibility. Never paste a key or token here." />
      <SelectField label="Visibility" name="visibility" fields={fields} defaultValue="private" options={VISIBILITIES.map(value => ({ value, label: VISIBILITY_TEXT[value] }))} />
    </Form>
    {pending ? <ConfirmDialog open title="Save this destination?" confirmLabel="Save destination" busy={busy}
      target={{ label: KIND_TEXT[pending.kind] ?? 'Destination', name: pending.id }} onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
    {result ? <DestinationNotice result={result} onReload={() => router.refresh()} /> : null}
  </>;
}
