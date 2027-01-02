'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { Form, Toast } from '../../design';
import type { SubscriptionFormat } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { reasonText } from '../../lib/api/reasons';
import { goToSignIn } from '../../lib/session/return-path';
import { FailedNotice, TextEntry } from './EventFields';
import {
  ADDRESS_HINT, ADDRESS_PROBLEM_TEXT, AUDIT_TYPE, CREATED_TEXT, type CreateResult, LIMIT_TEXT, NEW_EVENTS_PATH, OPERATOR_TEXT, type Problems, SECRET_LABEL,
  TYPES_HINT, createSubscription, isSink, isStream, linesOf, signedOut, subscriptionHref, takeAddress, typesProblem, unanswered, valueOf,
} from './events';
import { SECRET_NAME_TEXT, type SecretNameProblem, readSecretName, secretNameHint } from './secret-name';
import { SecretNameField } from './SecretNameField';
import { FORMAT_TEXT } from './setup-labels';

const FORMATS: readonly SubscriptionFormat[] = ['cloudevents', 'ocsf', 'sentinel', 'secops'];

export function CreateNotice({ result }: { result: CreateResult }): ReactElement {
  switch (result.kind) {
    case 'created': return <Toast tone="success" title={CREATED_TEXT}>
      <p>{OPERATOR_TEXT}</p>
      <p><a href={subscriptionHref(result.id)}>Open the subscription</a></p>
    </Toast>;
    case 'not_allowed': return <Toast tone="error" title={reasonText('endpoint_not_allowed') ?? ''} />;
    case 'limit': return <Toast tone="error" title={LIMIT_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} retryHref={NEW_EVENTS_PATH} />;
  }
}

/** Creates a subscription. The format comes first: it decides the event types, the form of the address and what the secret is. */
export function NewSubscription({ tenantId, streams }: { tenantId: string; streams: boolean }): ReactElement {
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [format, setFormat] = useState<SubscriptionFormat>('cloudevents');
  const [problems, setProblems] = useState<Problems>({});
  const [secretProblem, setSecretProblem] = useState<SecretNameProblem | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CreateResult | null>(null);
  const stream = isStream(format);

  function onFormat(value: string) {
    const next = FORMATS.find(item => item === value);
    if (next === undefined) return;
    setFormat(next);
    setProblems({});
    setSecretProblem(null);
    setResult(null);
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const address = takeAddress(form, 'endpoint', isSink(format) ? 'origin' : 'public');
    const secret = readSecretName(form, 'secret_ref');
    const types = stream ? [AUDIT_TYPE] : linesOf(valueOf(form, 'event_types'));
    const wrongTypes = stream ? null : typesProblem(types);
    setResult(null);
    setSecretProblem(secret.ok ? null : secret.problem);
    setProblems({
      ...(wrongTypes === null ? {} : { event_types: wrongTypes }),
      ...(address.ok ? {} : { endpoint: ADDRESS_PROBLEM_TEXT[address.problem] }),
      ...(secret.ok ? {} : { secret_ref: SECRET_NAME_TEXT[secret.problem] }),
    });
    if (!address.ok || !secret.ok || wrongTypes !== null) return;
    const input = { event_types: types, endpoint: address.value, secret_ref: secret.value, format };
    setBusy(true);
    const answer = await createSubscription(input, keys.keep(input));
    setBusy(false);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
  }

  if (result?.kind === 'created') return <CreateNotice result={result} />;
  return (
    <div className="ag-event-group">
      <Form label="Create a subscription" submitLabel="Create subscription" busy={busy} fields={problems} onSubmit={onSubmit}>
        <div className="ag-field">
          <label className="ag-field-label" htmlFor="field-format">Format</label>
          <select className="ag-input" id="field-format" name="format" value={format} disabled={busy} onChange={event => onFormat(event.target.value)}>
            {FORMATS.filter(value => streams || !isStream(value)).map(value => <option key={value} value={value}>{FORMAT_TEXT[value]}</option>)}
          </select>
        </div>
        {stream
          ? <p>Sends every audit event recorded from now on, in order. Its one event type is <code className="ag-code">{AUDIT_TYPE}</code>.</p>
          : <TextEntry label="Event types" name="event_types" kind="lines" hint={TYPES_HINT} problems={problems} />}
        <TextEntry label="Address" name="endpoint" hint={ADDRESS_HINT[format]} problems={problems} />
        <SecretNameField label={SECRET_LABEL[format]} name="secret_ref" hint={secretNameHint('event-subscriptions', tenantId)} problem={secretProblem} />
      </Form>
      {result ? <CreateNotice result={result} /> : null}
    </div>
  );
}
