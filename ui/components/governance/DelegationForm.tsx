/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// grant a delegation (POST /v1/delegations {grantor_principal_id, grantee_principal_id,
// capabilities[], environments[], not_before, expires_at (at most 366 days), parent_delegation_id?,
// sponsor_principal_id}). A root grant's grantor must be the caller (403 otherwise); the grantee is
// usually an agent, and the sponsor should be that agent's registry sponsor (sponsor_status
// "orphan" otherwise).
import { useState, type FormEvent } from 'react';
import { fromUtcInput, govWrite, text, utcInputIn } from '../../lib/api/gov';
import { useDirectory } from '../../lib/directory-client';
import { useAccess, useActionGate } from '../access';
import { DELEGATION_GRANT } from '../../lib/access';
import { Button } from '../ui/Button';
import { Field, FormActions, FormGrid, TextField } from '../ui/Form';
import { CheckList, OutcomeAlert, PrincipalPicker, splitList, useAction } from './shared';

export const DELEGATION_ENVIRONMENTS = ['local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp'] as const;

export function CreateDelegation({ agents }: { agents: { id: string; name: string }[] }) {
  const gate = useActionGate(DELEGATION_GRANT);
  const me = useAccess()?.principalId ?? '';
  const action = useAction();
  const people = useDirectory();
  const [grantor, setGrantor] = useState(me);
  const [grantee, setGrantee] = useState(agents[0]?.id ?? '');
  const [otherGrantee, setOtherGrantee] = useState(false);
  const [capabilities, setCapabilities] = useState('tool.invoke');
  const [environments, setEnvironments] = useState<string[]>(['staging']);
  const [notBefore, setNotBefore] = useState(utcInputIn(0));
  const [expires, setExpires] = useState(utcInputIn(24 * 30));
  const [parent, setParent] = useState('');
  const [sponsor, setSponsor] = useState(me);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const body: Record<string, unknown> = {
      grantor_principal_id: grantor, grantee_principal_id: grantee, capabilities: splitList(capabilities), environments,
      not_before: fromUtcInput(notBefore), expires_at: fromUtcInput(expires), sponsor_principal_id: sponsor,
    };
    if (parent.trim()) body.parent_delegation_id = parent.trim();
    await action.run('Grant', () => govWrite('POST', '/v1/delegations', 'dg-create', body),
      (b) => <>Granted: delegation <code>{text(b.id)}</code> is <strong>{text(b.state)}</strong> at chain depth {text(b.chain_depth)}; sponsor {text(b.sponsor_status) || 'unchecked'}.</>);
  }

  return <form className="form-panel" aria-label="Grant a delegation" onSubmit={(e) => void submit(e)} data-testid="delegation-form">
    <FormGrid>
      <PrincipalPicker id="dg-grantor" label="Grantor" value={grantor} onChange={setGrantor} help="For a root grant this must be you." />
      <Field id="dg-grantee" label="Grantee" help="An agent (its registry id) or a person.">
        <div className="stack-tight">
          <select id="dg-grantee" className="control" value={otherGrantee ? '__other__' : grantee}
            onChange={(e) => { if (e.target.value === '__other__') { setOtherGrantee(true); setGrantee(''); } else { setOtherGrantee(false); setGrantee(e.target.value); } }}>
            <option value="">Choose a grantee</option>
            <optgroup label="Agents">{agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</optgroup>
            <optgroup label="People">{people.map((p) => <option key={p.principalId} value={p.principalId}>{p.name}{p.role ? ` (${p.role})` : ''}</option>)}</optgroup>
            <option value="__other__">Another id…</option>
          </select>
          {otherGrantee ? <input className="control mono" aria-label="Grantee id" placeholder="UUID" value={grantee} onChange={(e) => setGrantee(e.target.value.trim())} /> : null}
        </div>
      </Field>
      <PrincipalPicker id="dg-sponsor" label="Sponsor" value={sponsor} onChange={setSponsor} help="The agent's registry sponsor; anyone else makes the grant an orphan." />
    </FormGrid>
    <TextField id="dg-caps" label="Capabilities" required value={capabilities} onChange={(e) => setCapabilities(e.target.value)}
      help="Dotted names, separated by commas or spaces (at most 64), e.g. tool.invoke payments.refund." />
    <CheckList legend="Environments" name="dg-env" values={DELEGATION_ENVIRONMENTS} selected={environments} onChange={setEnvironments} help="At least one." />
    <FormGrid>
      <TextField id="dg-nb" label="Not before (UTC)" type="datetime-local" required value={notBefore} onChange={(e) => setNotBefore(e.target.value)} />
      <TextField id="dg-exp" label="Expires at (UTC)" type="datetime-local" required value={expires} onChange={(e) => setExpires(e.target.value)} help="At most 366 days after not-before." />
      <TextField id="dg-parent" label="Parent delegation (optional)" className="mono" value={parent} onChange={(e) => setParent(e.target.value)} help="Set to extend an existing chain." />
    </FormGrid>
    <FormActions>
      <Button type="submit" variant="primary" data-action="grant-delegation" disabled={action.busy || !grantor || !grantee || !sponsor || environments.length === 0}
        denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{action.busy ? 'Granting…' : 'Grant delegation'}</Button>
    </FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}
