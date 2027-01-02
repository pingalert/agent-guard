'use client';

import { useRouter } from 'next/navigation';
import { type ReactElement, useState } from 'react';
import { Button, ConfirmDialog, Icon, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  CAPABILITIES_HINT, type CreateResult, ENVIRONMENTS, GRANT_CAPABILITY, GRANT_TITLE, type GrantProblem, type Grantee, NEW_DELEGATION_PATH,
  PROBLEM_TEXT, STARTS_HINT, capabilityList, createDelegation, delegationBody, delegationHref, grantProblems, grantText,
} from './delegations';

export type GrantState = {
  grantee: string; capabilities: string; environments: string[]; notBefore: string; expiresAt: string;
  problems: readonly GrantProblem[]; asking: boolean; busy: boolean; result: CreateResult | null;
};
export const INITIAL_GRANT: GrantState = {
  grantee: '', capabilities: '', environments: [], notBefore: '', expiresAt: '', problems: [], asking: false, busy: false, result: null,
};
export type NewDelegationProps = { grantor: string; grantees: readonly Grantee[] };
type Field = 'grantee' | 'capabilities' | 'notBefore' | 'expiresAt';

function Problem({ problem }: { problem: GrantProblem }): ReactElement {
  return <p className="ag-field-error"><Icon name="alert" /> {PROBLEM_TEXT[problem]}</p>;
}

/** A grant's answer as fixed copy, never the API's message. */
export function GrantNotice({ result }: { result: CreateResult }): ReactElement | null {
  if (result.kind === 'created') return null;
  const text = grantText(result);
  if (text !== null) return <Toast tone="error" title={text} />;
  return <OutcomeState outcome={result.outcome} capability={GRANT_CAPABILITY} retryHref={NEW_DELEGATION_PATH} />;
}

export function NewDelegationView({ grantees, state, onField, onToggle, onGrant, onConfirm, onCancel }: NewDelegationProps & {
  state: GrantState; onField: (field: Field, value: string) => void; onToggle: (environment: string) => void;
  onGrant: () => void; onConfirm: () => void; onCancel: () => void;
}): ReactElement {
  const has = (problem: GrantProblem) => state.problems.includes(problem);
  const name = grantees.find(grantee => grantee.id === state.grantee)?.name ?? state.grantee;
  return <>
    <section className="ag-form" aria-label="New delegation">
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="grant-grantee">Agent</label>
        <select className="ag-input" id="grant-grantee" name="grantee" value={state.grantee} aria-invalid={has('grantee') ? 'true' : undefined}
          onChange={event => onField('grantee', event.target.value)}>
          <option value="">Choose an agent</option>
          {grantees.map(grantee => <option key={grantee.id} value={grantee.id}>{grantee.name}</option>)}
        </select>
        {has('grantee') ? <Problem problem="grantee" /> : null}
      </div>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="grant-capabilities">Tools</label>
        <input className="ag-input" type="text" id="grant-capabilities" name="capabilities" autoComplete="off" value={state.capabilities}
          aria-invalid={has('capabilities') ? 'true' : undefined} onChange={event => onField('capabilities', event.target.value)} />
        <span className="ag-field-hint">{CAPABILITIES_HINT}</span>
        {has('capabilities') ? <Problem problem="capabilities" /> : null}
      </div>
      <div className="ag-field" role="group" aria-label="Environments">
        <span className="ag-field-label">Environments</span>
        {ENVIRONMENTS.map(environment => <label key={environment}>
          <input type="checkbox" name="environments" value={environment} checked={state.environments.includes(environment)}
            onChange={() => onToggle(environment)} /> {environment}
        </label>)}
        {has('environments') ? <Problem problem="environments" /> : null}
      </div>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="grant-starts">Starts (UTC, optional)</label>
        <input className="ag-input" type="datetime-local" id="grant-starts" name="not_before" value={state.notBefore}
          onChange={event => onField('notBefore', event.target.value)} />
        <span className="ag-field-hint">{STARTS_HINT}</span>
      </div>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="grant-expires">Expires (UTC)</label>
        <input className="ag-input" type="datetime-local" id="grant-expires" name="expires_at" value={state.expiresAt}
          aria-invalid={has('window') ? 'true' : undefined} onChange={event => onField('expiresAt', event.target.value)} />
        {has('window') ? <Problem problem="window" /> : null}
      </div>
      {state.result ? <GrantNotice result={state.result} /> : null}
      <div className="ag-form-actions"><Button variant="primary" disabled={state.busy} onClick={onGrant}>Grant</Button></div>
    </section>
    <ConfirmDialog open={state.asking} busy={state.busy} title={GRANT_TITLE} confirmLabel="Grant"
      target={{ label: 'Delegation to', name: `${name}: ${capabilityList(state.capabilities).join(', ')}` }} onConfirm={onConfirm} onCancel={onCancel} />
  </>;
}

/**
 * The grant form. One intended grant keeps its Idempotency-Key until its body changes, so a retry or a second click
 * lands on the same grant; the signed-in person is always the grantor.
 */
export function NewDelegation(props: NewDelegationProps): ReactElement {
  const router = useRouter();
  const [state, setState] = useState<GrantState>(INITIAL_GRANT);
  const [keys] = useState({ keep: keyKeeper() });
  const input = () => ({ grantee: state.grantee, capabilities: state.capabilities, environments: state.environments,
    notBefore: state.notBefore || undefined, expiresAt: state.expiresAt });
  function onGrant() {
    if (state.busy) return;
    const problems = grantProblems(input(), new Date());
    setState(current => (problems.length > 0 ? { ...current, problems } : { ...current, problems: [], asking: true, result: null }));
  }
  async function confirm() {
    const grantee = props.grantees.find(entry => entry.id === state.grantee);
    if (state.busy || !state.asking || grantee === undefined) return;
    const problems = grantProblems(input(), new Date());
    if (problems.length > 0) return setState(current => ({ ...current, problems, asking: false }));
    const body = delegationBody(input(), { principalId: props.grantor }, grantee);
    setState(current => ({ ...current, busy: true }));
    const result = await createDelegation(body, keys.keep(body));
    setState(current => ({ ...current, busy: false, asking: false, result }));
    if (result.kind === 'created') router.push(delegationHref(result.id));
  }
  return <NewDelegationView {...props} state={state}
    onField={(field, value) => setState(current => ({ ...current, [field]: value }))}
    onToggle={environment => setState(current => ({ ...current, environments: current.environments.includes(environment)
      ? current.environments.filter(entry => entry !== environment) : [...current.environments, environment] }))}
    onGrant={onGrant} onConfirm={() => void confirm()} onCancel={() => setState(current => (current.busy ? current : { ...current, asking: false }))} />;
}
