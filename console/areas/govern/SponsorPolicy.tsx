'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ConfirmDialog, type FieldErrors, Form, TextField, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { GRACE_HINT, type SponsorResult, graceHours, hoursText, saveSponsorPolicy, sponsorText } from './sponsor-policy';

export function SponsorPolicy({ current }: { current: number }): ReactElement {
  const router = useRouter();
  const [keep] = useState(() => keyKeeper());
  const [fields, setFields] = useState<FieldErrors>({});
  const [chosen, setChosen] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SponsorResult | null>(null);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setResult(null);
    const value = new FormData(event.currentTarget).get('grace_period_hours');
    const hours = typeof value === 'string' ? graceHours(value) : null;
    if (hours === null) return setFields({ grace_period_hours: 'invalid' });
    setFields({});
    setChosen(hours);
  }

  async function onConfirm() {
    if (busy || chosen === null) return;
    setBusy(true);
    const answer = await saveSponsorPolicy(chosen, keep({ grace_period_hours: chosen }));
    setBusy(false);
    setChosen(null);
    setResult(answer);
    if (answer.kind === 'saved') router.refresh();
    if (answer.kind === 'failed' && answer.outcome.kind === 'unauthenticated') goToSignIn();
  }

  return <>
    <Form label="Change the grace period" submitLabel="Save grace period" fields={fields} busy={busy} onSubmit={onSubmit}>
      <TextField label="Grace period (hours)" name="grace_period_hours" defaultValue={String(current)} hint={GRACE_HINT} fields={fields} />
    </Form>
    {chosen !== null ? <ConfirmDialog open title="Change the grace period?" confirmLabel="Save grace period" busy={busy}
      target={{ label: 'Grace period', name: hoursText(chosen) }} onConfirm={() => void onConfirm()} onCancel={() => setChosen(null)} /> : null}
    {result ? <Toast tone={result.kind === 'saved' ? 'success' : 'error'} title={sponsorText(result)} /> : null}
  </>;
}
