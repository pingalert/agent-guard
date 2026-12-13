/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// create a peer call (POST /v1/a2a/peer-calls {caller_agent_id, callee_agent_id,
// capability, environment, trust_tier, expires_at?}; the default lifetime is one hour and it must
// be under 24 hours).
import { useState, type FormEvent } from 'react';
import { fromUtcInput, govWrite, text } from '../../lib/api/gov';
import { RUN_ENVIRONMENTS } from '../../lib/api/agents';
import { TRUST_TIERS } from '../../lib/api/a2a';
import { useActionGate } from '../access';
import { A2A_GRANT } from '../../lib/access';
import { Button } from '../ui/Button';
import { FormActions, FormGrid, SelectField, TextField } from '../ui/Form';
import { OutcomeAlert, useAction } from './shared';

export function CreatePeerCall({ agents }: { agents: { id: string; name: string }[] }) {
  const gate = useActionGate(A2A_GRANT);
  const action = useAction();
  const [caller, setCaller] = useState(agents[0]?.id ?? '');
  const [callee, setCallee] = useState(agents[1]?.id ?? '');
  const [capability, setCapability] = useState('tool.invoke');
  const [environment, setEnvironment] = useState('staging');
  const [tier, setTier] = useState<string>('internal');
  const [expires, setExpires] = useState('');

  async function submit(event: FormEvent) {
    event.preventDefault();
    const body: Record<string, unknown> = { caller_agent_id: caller, callee_agent_id: callee, capability: capability.trim(), environment, trust_tier: tier };
    const at = fromUtcInput(expires);
    if (at) body.expires_at = at;
    await action.run('Create', () => govWrite('POST', '/v1/a2a/peer-calls', 'pc-create', body),
      (b) => <>Created: peer call <code>{text(b.id)}</code> is <strong>{text(b.state)}</strong> at chain depth {text(b.chain_depth)}, expires {text(b.expires_at)}.</>);
  }

  const agentOptions = agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>);
  return <form className="form-panel" aria-label="Create a peer call" onSubmit={(e) => void submit(e)} data-testid="peer-call-form">
    <FormGrid>
      <SelectField id="pc-caller" label="Calling agent" required value={caller} onChange={(e) => setCaller(e.target.value)}>
        <option value="">Choose an agent</option>{agentOptions}</SelectField>
      <SelectField id="pc-callee" label="Called agent" required value={callee} onChange={(e) => setCallee(e.target.value)}>
        <option value="">Choose an agent</option>{agentOptions}</SelectField>
      <TextField id="pc-cap" label="Capability" required value={capability} onChange={(e) => setCapability(e.target.value)} help="Must be inside the caller's delegation." />
      <SelectField id="pc-env" label="Environment" value={environment} onChange={(e) => setEnvironment(e.target.value)}>
        {RUN_ENVIRONMENTS.map((env) => <option key={env} value={env}>{env}</option>)}</SelectField>
      <SelectField id="pc-tier" label="Trust tier" value={tier} onChange={(e) => setTier(e.target.value)} help="Never wider than the caller's own.">
        {TRUST_TIERS.map((t) => <option key={t} value={t}>{t}</option>)}</SelectField>
      <TextField id="pc-exp" label="Expires at (UTC, optional)" type="datetime-local" value={expires} onChange={(e) => setExpires(e.target.value)} help="Default one hour; under 24 hours." />
    </FormGrid>
    <FormActions>
      <Button type="submit" variant="primary" data-action="create-peer-call" disabled={action.busy || !caller || !callee}
        denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{action.busy ? 'Creating…' : 'Create peer call'}</Button>
    </FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}
