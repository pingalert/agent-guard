'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, type FieldErrors, Form, SelectField } from '../../design';
import { type AgentView, updateAgent } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { keyKeeper, mutate } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';

export type ResponsorResult = { kind: 'ok' } | { kind: 'conflict' } | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> };

export function responsorBody(agent: AgentView, sponsorId: string) {
  return {
    name: agent.name,
    attachment_mode: agent.attachment_mode,
    control_mode: agent.control_mode,
    observation_traces: agent.observation_traces,
    sponsor_principal_id: sponsorId,
    qualify_eligible: agent.qualify_eligible,
  };
}

export async function responsor(agent: AgentView, sponsorId: string, key: string): Promise<ResponsorResult> {
  const outcome = await mutate(updateAgent, { id: agent.id }, responsorBody(agent, sponsorId), {
    idempotencyKey: key,
    ifMatch: String(agent.version),
  });
  if (outcome.kind === 'ok') return { kind: 'ok' };
  if (outcome.kind === 'conflict') return { kind: 'conflict' };
  return { kind: 'failed', outcome };
}

export const RESPONSORED_TEXT = 'Re-sponsored. The agent is active again.';
export const CONFLICT_TEXT = 'The agent changed since you loaded it, or the person you chose cannot sponsor it, for example because they have left your organisation. Reload, check the agent and choose an active person.';
export const NO_PEOPLE_TEXT = 'There is no one to choose. People come from your identity provider.';

export function responsorText(result: ResponsorResult): string {
  if (result.kind === 'ok') return RESPONSORED_TEXT;
  if (result.kind === 'conflict') return CONFLICT_TEXT;
  switch (result.outcome.kind) {
    case 'forbidden': return 'You do not have permission to re-sponsor agents. This needs agent.sponsor.';
    case 'unauthenticated': return 'Your session has ended. Sign in again.';
    case 'not_found': return 'This agent no longer exists.';
    default: return 'The agent may not have been re-sponsored. Reload to check before you try again.';
  }
}

export function Responsor({ agent, people }: { agent: AgentView; people: readonly { value: string; label: string }[] }): ReactElement {
  const router = useRouter();
  const [keep] = useState(() => keyKeeper());
  const [fields, setFields] = useState<FieldErrors>({});
  const [chosen, setChosen] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ResponsorResult | null>(null);
  if (!people.length) return <p className="ag-home-muted">{NO_PEOPLE_TEXT}</p>;
  const person = people.find(option => option.value === chosen);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setResult(null);
    const value = new FormData(event.currentTarget).get('sponsor');
    if (typeof value !== 'string' || !people.some(option => option.value === value)) return setFields({ sponsor: 'invalid' });
    setFields({});
    setChosen(value);
  }

  async function onConfirm() {
    if (busy || !person) return;
    setBusy(true);
    const answer = await responsor(agent, chosen, keep(responsorBody(agent, chosen)));
    setBusy(false);
    setChosen('');
    setResult(answer);
    if (answer.kind === 'ok') router.refresh();
    if (answer.kind === 'failed' && answer.outcome.kind === 'unauthenticated') goToSignIn();
  }

  return (
    <>
      <Form label="Re-sponsor this agent" submitLabel="Re-sponsor" fields={fields} busy={busy} onSubmit={onSubmit}>
        <SelectField label="New sponsor" name="sponsor" options={people} fields={fields} />
      </Form>
      {person ? <ConfirmDialog open title="Re-sponsor this agent?" confirmLabel="Re-sponsor agent" busy={busy}
        target={{ label: 'Agent', name: `${agent.name} to ${person.label}`, id: agent.id }}
        onConfirm={onConfirm} onCancel={() => setChosen('')} /> : null}
      {result ? <p className="ag-field-error" role="alert">{responsorText(result)}</p> : null}
      {result?.kind === 'conflict' ? <Button onClick={() => router.refresh()}>Reload</Button> : null}
    </>
  );
}
