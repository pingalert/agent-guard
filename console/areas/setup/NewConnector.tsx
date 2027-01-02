'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { Form, Icon, Toast } from '../../design';
import type { ConnectorKind } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { FailedNotice, TextEntry } from './ConnectorFields';
import {
  ADDRESS_HINT, type AddResult, CHECK_LIST_TEXT, CREATED_TEXT, CREDENTIAL_TEXT, LIMIT_TEXT, LOCATION_HINT, MANAGE_CAPABILITY, NAME_HINT, NEW_CONNECTOR_PATH,
  OPERATOR_TEXT, PROJECT_HINT, type Problems, REGION_HINT, RETRY_TEXT, TURN_ON_HINT, addConnector, checkedOf, connectorHref, nameProblem, notAllowedText,
  readSettings, refusedProblems, signedOut, unanswered, valueOf, vendorAddress,
} from './connectors';
import { SECRET_NAME_TEXT, type SecretNameProblem, readSecretName, secretNameHint } from './secret-name';
import { SecretNameField } from './SecretNameField';
import { CONNECTOR_KIND_TEXT } from './setup-labels';

export function AddNotice({ result }: { result: AddResult }): ReactElement | null {
  switch (result.kind) {
    case 'added': return <Toast tone="success" title={CREATED_TEXT}>
      <p>{OPERATOR_TEXT}</p>
      <p>{result.on ? 'It is on.' : 'It is off: turn it on before you sync it.'} <a href={connectorHref(result.id)}>Open the connector</a></p>
    </Toast>;
    case 'not_allowed': return <Toast tone="error" title={notAllowedText(result.address)} />;
    case 'limit': return <Toast tone="error" title={LIMIT_TEXT} />;
    // The form shows a refused field beside it; a refusal with none of them is said here.
    case 'refused': return Object.keys(refusedProblems(result.fields)).length > 0 ? null : <FailedNotice outcome={{ kind: 'field', fields: {} }} capability={MANAGE_CAPABILITY} retryHref={NEW_CONNECTOR_PATH} />;
    case 'failed': return unanswered(result) ? <Toast tone="error" title={RETRY_TEXT}><p>{CHECK_LIST_TEXT}</p></Toast>
      : <FailedNotice outcome={result.outcome} capability={MANAGE_CAPABILITY} retryHref={NEW_CONNECTOR_PATH} />;
  }
}

/** What stays once the form changes: only that a request had no answer, since its connector may exist. */
const stillOpen = (result: AddResult | null): AddResult | null => (result !== null && unanswered(result) ? result : null);

/** Adds a connector. The kind comes first: it decides the settings. A vendor's address follows from them and is shown, never typed. */
export function NewConnector({ tenantId, kinds }: { tenantId: string; kinds: readonly [ConnectorKind, ...ConnectorKind[]] }): ReactElement {
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [kind, setKind] = useState<ConnectorKind>(kinds[0]);
  const [region, setRegion] = useState('');
  const [problems, setProblems] = useState<Problems>({});
  const [secretProblem, setSecretProblem] = useState<SecretNameProblem | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AddResult | null>(null);

  function onKind(value: string) {
    const next = kinds.find(item => item === value);
    if (next === undefined) return;
    setKind(next);
    setProblems({});
    setSecretProblem(null);
    setResult(stillOpen);
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const name = valueOf(form, 'name');
    const wrongName = nameProblem(name);
    const settings = readSettings(form, kind);
    const secret = readSecretName(form, 'auth_ref');
    const found: Problems = {
      ...(wrongName === null ? {} : { name: wrongName }), ...settings.problems, ...(secret.ok ? {} : { auth_ref: SECRET_NAME_TEXT[secret.problem] }),
    };
    setResult(stillOpen);
    setProblems(found);
    setSecretProblem(secret.ok ? null : secret.problem);
    if (!secret.ok || Object.keys(found).length > 0) return;
    const input = { kind, name, enabled: checkedOf(form, 'enabled'), config: settings.config, auth_ref: secret.value };
    setBusy(true);
    setResult(null);
    const answer = await addConnector(input, keys.keep(input));
    setBusy(false);
    setResult(answer);
    if (answer.kind === 'refused') setProblems(refusedProblems(answer.fields));
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
  }

  if (result?.kind === 'added') return <AddNotice result={result} />;
  const address = kind === 'http_inventory' ? null : vendorAddress(kind, region.trim());
  return <>
    <Form label="Add a connector" submitLabel="Add connector" busy={busy} fields={problems} onSubmit={onSubmit}>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="field-kind">Kind</label>
        <select className="ag-input" id="field-kind" name="kind" value={kind} disabled={busy}
          aria-invalid={problems.kind ? 'true' : undefined} aria-describedby={problems.kind ? 'field-kind-error' : undefined}
          onChange={event => onKind(event.target.value)}>
          {kinds.map(value => <option key={value} value={value}>{CONNECTOR_KIND_TEXT[value]}</option>)}
        </select>
        {problems.kind ? <p className="ag-field-error" id="field-kind-error" role="alert"><Icon name="alert" /> {problems.kind}</p> : null}
      </div>
      <TextEntry label="Name" name="name" hint={NAME_HINT} problems={problems} />
      {kind === 'http_inventory' ? <TextEntry label="Address" name="endpoint" hint={ADDRESS_HINT} problems={problems} /> : null}
      {kind === 'aws_agent_registry' ? <TextEntry label="Region" name="region" hint={REGION_HINT} problems={problems} value={region} onValue={setRegion} /> : null}
      {kind === 'google_agent_registry' ? <>
        <TextEntry label="Project" name="project" hint={PROJECT_HINT} problems={problems} />
        <TextEntry label="Location" name="location" hint={LOCATION_HINT} problems={problems} />
      </> : null}
      {kind === 'http_inventory' ? null : <p className="ag-field-hint">
        Address: {address === null ? 'follows from the region' : <code className="ag-code">{address}</code>}. Your operator must allow it.
      </p>}
      <SecretNameField label="Credential name" name="auth_ref" hint={`${secretNameHint('shadow-connectors', tenantId)} ${CREDENTIAL_TEXT[kind]}`}
        problem={secretProblem} fields={problems} />
      <div className="ag-field">
        <label><input type="checkbox" name="enabled" value="on" /> Turn on now</label>
        <span className="ag-field-hint">{TURN_ON_HINT}</span>
      </div>
    </Form>
    {result ? <AddNotice result={result} /> : null}
  </>;
}
