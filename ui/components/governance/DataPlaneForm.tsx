/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// register a hybrid runtime (POST /v1/hybrid/dataplanes {dataplane_id
// ^[A-Za-z0-9._-]{1,128}$, display_name}); entitlement.manage, human principals only.
import { useState, type FormEvent } from 'react';
import { govWrite, text } from '../../lib/api/gov';
import { useGate } from '../access';
import { Button } from '../ui/Button';
import { FormActions, FormGrid, TextField } from '../ui/Form';
import { OutcomeAlert, useAction } from './shared';

const ENTITLEMENT = ['entitlement.manage'] as const;

export function RegisterDataPlane() {
  const gate = useGate(ENTITLEMENT);
  const action = useAction();
  const [id, setId] = useState('');
  const [name, setName] = useState('');
  async function submit(event: FormEvent) {
    event.preventDefault();
    await action.run('Register', () => govWrite('POST', '/v1/hybrid/dataplanes', 'dp-register', { dataplane_id: id.trim(), display_name: name.trim() }),
      (b) => <>Registered <code>{text(b.dataplane_id)}</code> ({text(b.state)}). It stays stale until it heartbeats over mTLS.</>);
  }
  return <form className="form-panel" aria-label="Register a hybrid runtime" onSubmit={(e) => void submit(e)}>
    <FormGrid>
      <TextField id="dp-id" label="Runtime id" required maxLength={128} pattern="[A-Za-z0-9._\-]{1,128}" value={id} onChange={(e) => setId(e.target.value)}
        placeholder="acme-eu-west-1" help="Letters, digits, dots, dashes and underscores." />
      <TextField id="dp-name" label="Display name" required value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme EU West" />
    </FormGrid>
    <FormActions><Button type="submit" variant="primary" data-action="register-dataplane" disabled={action.busy || !id.trim() || !name.trim()}
      denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{action.busy ? 'Registering…' : 'Register hybrid runtime'}</Button></FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}
