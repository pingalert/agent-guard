'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ConfirmDialog, type FieldErrors, Form, SelectField, TextField, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import {
  type ApproveResult, type CloneResult, NO_PEOPLE_TEXT, STATEMENT_HINT, approveListing, approveProblems, approveText, cloneListing, cloneProblems, cloneText,
} from './marketplace';

export type ListingTarget = { id: string; name: string };

export function CloneNotice({ result }: { result: CloneResult }): ReactElement {
  return <Toast tone={result.kind === 'cloned' ? 'success' : 'error'} title={cloneText(result)}>
    {result.kind === 'cloned' ? <a href={result.href}>Open the new agent</a> : null}
  </Toast>;
}

export function ApproveNotice({ result }: { result: ApproveResult }): ReactElement {
  return <Toast tone={result.kind === 'approved' ? 'success' : 'error'} title={approveText(result)} />;
}

export function ApproveListing({ listing }: { listing: ListingTarget }): ReactElement {
  const router = useRouter();
  const [keep] = useState(() => keyKeeper());
  const [fields, setFields] = useState<FieldErrors>({});
  const [pending, setPending] = useState<{ signature: string | null; keyId: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ApproveResult | null>(null);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setResult(null);
    const form = new FormData(event.currentTarget);
    const text = (name: string) => { const value = form.get(name); return typeof value === 'string' ? value.trim() : ''; };
    const signature = text('signature');
    const keyId = text('signing_key_id');
    const problems = approveProblems(signature, keyId);
    setFields(Object.fromEntries(problems.map(problem => [problem, 'invalid'])));
    if (problems.length === 0) setPending({ signature: signature || null, keyId: keyId || null });
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setBusy(true);
    const answer = await approveListing(listing.id, pending.signature, pending.keyId, keep({ id: listing.id, ...pending }));
    setBusy(false);
    setPending(null);
    setResult(answer);
    if (answer.kind === 'approved') router.refresh();
    if (answer.kind === 'failed' && answer.outcome.kind === 'unauthenticated') goToSignIn();
  }

  return <>
    <Form label="Approve this listing" submitLabel="Approve listing" fields={fields} busy={busy} onSubmit={onSubmit}>
      <p className="ag-field-hint">{STATEMENT_HINT}</p>
      <TextField label="Cosign signature" name="signature" multiline fields={fields} hint="Standard base64, as cosign sign-blob prints it." />
      <TextField label="Signing key ID" name="signing_key_id" fields={fields} hint="The ID of a key your operators trust." />
    </Form>
    {pending ? <ConfirmDialog open title="Approve this listing?" confirmLabel="Approve listing" busy={busy}
      target={{ label: 'Listing', name: listing.name, id: listing.id }} onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
    {result ? <ApproveNotice result={result} /> : null}
  </>;
}

export function CloneListing({ listing, people, me }: { listing: ListingTarget; people: readonly { value: string; label: string }[]; me: string }): ReactElement {
  const [keep] = useState(() => keyKeeper());
  const [fields, setFields] = useState<FieldErrors>({});
  const [pending, setPending] = useState<{ name: string; sponsorId: string; sponsor: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CloneResult | null>(null);
  if (!people.length) return <p className="ag-field-hint">{NO_PEOPLE_TEXT}</p>;

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setResult(null);
    const form = new FormData(event.currentTarget);
    const text = (name: string) => { const value = form.get(name); return typeof value === 'string' ? value.trim() : ''; };
    const name = text('name');
    const sponsorId = text('sponsor');
    const sponsor = people.find(option => option.value === sponsorId);
    const problems = cloneProblems(name, sponsor ? sponsorId : '');
    setFields(Object.fromEntries(problems.map(problem => [problem, 'invalid'])));
    if (problems.length === 0 && sponsor) setPending({ name, sponsorId, sponsor: sponsor.label });
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setBusy(true);
    const answer = await cloneListing(listing.id, pending.name, pending.sponsorId, keep({ id: listing.id, name: pending.name, sponsorId: pending.sponsorId }));
    setBusy(false);
    setPending(null);
    setResult(answer);
    if (answer.kind === 'failed' && answer.outcome.kind === 'unauthenticated') goToSignIn();
  }

  return <>
    <Form label="Clone into a new agent" submitLabel="Clone listing" fields={fields} busy={busy} onSubmit={onSubmit}>
      <TextField label="New agent name" name="name" fields={fields} defaultValue={listing.name} />
      <SelectField label="Sponsor" name="sponsor" options={people} fields={fields} defaultValue={people.some(option => option.value === me) ? me : undefined} />
    </Form>
    {pending ? <ConfirmDialog open title="Clone this listing?" confirmLabel="Clone listing" busy={busy}
      target={{ label: 'Listing', name: `${listing.name} into ${pending.name}, sponsored by ${pending.sponsor}`, id: listing.id }}
      onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
    {result ? <CloneNotice result={result} /> : null}
  </>;
}
