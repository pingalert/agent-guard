'use client';

import { useRouter } from 'next/navigation';
import { type FormEvent, type ReactElement, useState } from 'react';
import { Button } from '../../design/components/Button';
import { ConfirmDialog, type ConfirmTarget } from '../../design/components/ConfirmDialog';
import { CopyableId } from '../../design/components/CopyableId';
import { type Column, DataTable, type PageState } from '../../design/components/DataTable';
import { EmptyState } from '../../design/components/EmptyState';
import { type FieldErrors, Form, SelectField } from '../../design/components/Form';
import { Timestamp } from '../../design/components/Timestamp';
import { Toast } from '../../design/components/Toast';
import { createRoleBinding, revokeRoleBinding } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';

const ALREADY_BOUND = 'This person or group is already bound to that owner group.';
const NOT_ACCEPTED = 'The person, group or owner group was not accepted. It may have been removed in your identity provider. Reload and try again.';
const NOT_CONFIRMED = 'The binding may not have been saved. Reload to check the list before you try again.';
const REVOKED = 'Binding revoked.';
const ALREADY_REVOKED = 'This binding was already revoked.';
const NOT_REVOKED = 'The binding could not be revoked. Try again in a moment.';
const NO_PERMISSION = 'You do not have permission to change bindings. This needs entitlement.manage.';
const SIGNED_OUT = 'Your session has ended. Sign in again.';
const NO_GROUPS = 'Owner groups come from your identity provider through SCIM. Once a group arrives, you can add bindings here.';
const CHOOSE = { value: '', label: 'Choose…' };
const SUBJECT = /^(principal|group):([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;

export async function createBinding(subject: { kind: 'principal' | 'group'; id: string }, ownerGroupId: string): Promise<ApiOutcome<unknown>> {
  const body = { subject: { kind: subject.kind, id: subject.id }, role: 'agent-owner', scope: { kind: 'agent_set', owner_group_id: ownerGroupId } };
  return mutate(createRoleBinding, {}, body, { retry: false });
}

export async function revokeBinding(id: string): Promise<ApiOutcome<null>> {
  return mutate(revokeRoleBinding, { id }, undefined);
}

export function parseSubject(value: string): { kind: 'principal' | 'group'; id: string } | null {
  const match = SUBJECT.exec(value);
  return match ? { kind: match[1] === 'group' ? 'group' : 'principal', id: match[2] } : null;
}

export function createMessage(outcome: ApiOutcome<unknown>): string | null {
  switch (outcome.kind) {
    case 'ok': return null;
    case 'conflict': return ALREADY_BOUND;
    case 'field': return NOT_ACCEPTED;
    case 'forbidden': return NO_PERMISSION;
    case 'unauthenticated': return SIGNED_OUT;
    case 'not_found': return NOT_CONFIRMED;
    case 'retry': return NOT_CONFIRMED;
  }
}

export function revokeMessage(outcome: ApiOutcome<unknown>): string | null {
  if (outcome.kind === 'ok') return null;
  if (outcome.kind === 'not_found') return ALREADY_REVOKED;
  if (outcome.kind === 'forbidden') return NO_PERMISSION;
  if (outcome.kind === 'unauthenticated') return SIGNED_OUT;
  return NOT_REVOKED;
}

export function revokeTarget(subject: string, ownerGroup: string, id: string): ConfirmTarget {
  return { label: 'Binding of', name: `${subject} to the agents of ${ownerGroup}`, id };
}

export function BindingForm({ subjects, groups }: { subjects: readonly { value: string; label: string }[]; groups: readonly { value: string; label: string }[] }): ReactElement {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [fields, setFields] = useState<FieldErrors>({});
  const [message, setMessage] = useState<string | null>(null);
  if (groups.length === 0) return <p className="ag-home-muted">{NO_GROUPS}</p>;

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setMessage(null);
    const data = new FormData(event.currentTarget);
    const subject = parseSubject(String(data.get('subject')));
    const owner = data.get('owner_group');
    const known = typeof owner === 'string' && groups.some(group => group.value === owner);
    setFields({ ...(subject ? {} : { subject: 'invalid' }), ...(known ? {} : { owner_group: 'invalid' }) });
    if (!subject || typeof owner !== 'string' || !known) return;
    setBusy(true);
    const outcome = await createBinding(subject, owner);
    setBusy(false);
    setMessage(createMessage(outcome));
    if (outcome.kind === 'ok') router.refresh();
    if (outcome.kind === 'unauthenticated') goToSignIn();
  }

  return (
    <Form label="Add a binding" submitLabel="Add binding" busy={busy} fields={fields} onSubmit={onSubmit}>
      <SelectField label="Person or group" name="subject" options={[CHOOSE, ...subjects]} fields={fields} />
      <SelectField label="Owner group" name="owner_group" options={[CHOOSE, ...groups]} fields={fields} />
      {message ? <p className="ag-field-error" role="alert">{message}</p> : null}
    </Form>
  );
}

export type ListedBinding = {
  id: string; subject: { kind: 'principal' | 'group'; id: string }; ownerGroupId: string; createdAt: string;
  names: { subject: string | null; ownerGroup: string | null };
};
const targetOf = (row: ListedBinding): ConfirmTarget => revokeTarget(row.names.subject ?? row.subject.id, row.names.ownerGroup ?? row.ownerGroupId, row.id);

/** The bindings, with one revoke dialog and one notice above the table: a notice inside a row would go when the refresh drops the row. */
export function BindingList({ rows, page, nextCursor, canManage }: {
  rows: readonly ListedBinding[]; page: PageState; nextCursor: string | null; canManage: boolean;
}): ReactElement {
  const router = useRouter();
  const [asking, setAsking] = useState<ListedBinding | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ title: string; done: boolean; binding: string } | null>(null);

  async function onConfirm() {
    if (busy || asking === null) return;
    setBusy(true);
    const outcome = await revokeBinding(asking.id);
    setBusy(false);
    setAsking(null);
    setNotice({ title: revokeMessage(outcome) ?? REVOKED, done: outcome.kind === 'ok', binding: targetOf(asking).name });
    if (outcome.kind === 'ok' || outcome.kind === 'not_found') router.refresh();
    if (outcome.kind === 'unauthenticated') goToSignIn();
  }

  const columns: Column<ListedBinding>[] = [
    { key: 'subject', header: 'Person or group', cell: row => (
      <>{row.names.subject ?? <CopyableId value={row.subject.id} />}{row.subject.kind === 'group' ? ' (group)' : null}</>
    ) },
    { key: 'owner', header: 'Owner group', cell: row => row.names.ownerGroup ?? <CopyableId value={row.ownerGroupId} /> },
    { key: 'created', header: 'Created', cell: row => <Timestamp value={row.createdAt} /> },
  ];
  if (canManage) {
    columns.push({ key: 'actions', header: 'Actions', cell: row => (
      <Button variant="danger" disabled={busy} onClick={() => { setNotice(null); setAsking(row); }}>Revoke</Button>
    ) });
  }
  return (
    <>
      {notice ? <Toast tone={notice.done ? 'success' : 'error'} title={notice.title}><p>{notice.binding}</p></Toast> : null}
      <DataTable caption="Agent-owner bindings" basePath="/setup/bindings" columns={columns} rows={rows} rowKey={row => row.id}
        page={page} nextCursor={nextCursor} empty={<EmptyState title="No bindings yet" />} />
      <ConfirmDialog open={asking !== null} title="Revoke this binding?" confirmLabel="Revoke binding" destructive busy={busy}
        target={asking ? targetOf(asking) : { label: '', name: '' }} onConfirm={() => void onConfirm()} onCancel={() => setAsking(null)} />
    </>
  );
}
