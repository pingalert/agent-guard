/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// marketplace writes. Submit (POST /v1/marketplace/listings {agent_id, agent_version_id,
// sbom? base64 SPDX JSON}) creates a pending listing; the version list comes from GET
// /v1/agents/{id}/versions in the browser. Approve is shown disabled: POST /{id}/approve takes a
// Cosign signature over the listing statement, made with the publisher's key away from this page,
// and a listing without an SBOM can never be approved (: the reason says which applies;
// it used to say the verifier key is not configured, which the local stack now does). Clone (POST
// /{id}/clone {name, sponsor_principal_id}) copies an approved listing into a new agent.
import { useEffect, useState, type FormEvent } from 'react';
import { govGet, govWrite, itemsOf, text } from '../../lib/api/gov';
import { useAccess, useGate } from '../access';
import { Button } from '../ui/Button';
import { FormActions, FormGrid, SelectField, TextAreaField, TextField } from '../ui/Form';
import { OutcomeAlert, PrincipalPicker, useAction } from './shared';

const MANAGE = ['agent.manage'] as const;

export function SubmitListing({ agents }: { agents: { id: string; name: string }[] }) {
  const gate = useGate(MANAGE);
  const action = useAction();
  const [agentId, setAgentId] = useState(agents[0]?.id ?? '');
  const [versions, setVersions] = useState<{ id: string; ordinal: number }[]>([]);
  const [versionId, setVersionId] = useState('');
  const [sbom, setSbom] = useState('');

  useEffect(() => {
    let live = true;
    setVersions([]);
    setVersionId('');
    if (!agentId) return;
    void govGet(`/v1/agents/${agentId}/versions`).then((body) => {
      if (!live) return;
      const found = itemsOf(body).map((v) => ({ id: text(v.id), ordinal: Number(v.ordinal) || 0 })).filter((v) => v.id).sort((a, b) => b.ordinal - a.ordinal);
      setVersions(found);
      setVersionId(found[0]?.id ?? '');
    });
    return () => { live = false; };
  }, [agentId]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const body: Record<string, unknown> = { agent_id: agentId, agent_version_id: versionId };
    if (sbom.trim()) body.sbom = sbom.trim();
    await action.run('Submit', () => govWrite('POST', '/v1/marketplace/listings', 'mk-submit', body),
      (b) => <>Submitted: listing <a href={`/marketplace?id=${text(b.id)}`}><code>{text(b.id)}</code></a> is <strong>{text(b.state)}</strong>. Open it by id to see it; approval needs an SBOM and a signature over its statement.</>);
  }

  return <form className="form-panel" aria-label="Submit a listing" onSubmit={(e) => void submit(e)}>
    <FormGrid>
      <SelectField id="mk-agent" label="Agent" value={agentId} onChange={(e) => setAgentId(e.target.value)}>
        <option value="">Choose an agent</option>{agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
      </SelectField>
      <SelectField id="mk-version" label="Version" value={versionId} onChange={(e) => setVersionId(e.target.value)}
        help={agentId && versions.length === 0 ? 'No versions found for this agent.' : undefined}>
        {versions.map((v) => <option key={v.id} value={v.id}>Version {v.ordinal}</option>)}
      </SelectField>
    </FormGrid>
    <TextAreaField id="mk-sbom" label="SBOM (optional)" rows={3} className="mono" value={sbom} onChange={(e) => setSbom(e.target.value)}
      help="Base64 of an SPDX JSON document (Syft 1.52.0 format)." spellCheck={false} />
    <FormActions><Button type="submit" variant="primary" data-action="submit-listing" disabled={action.busy || !agentId || !versionId}
      denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{action.busy ? 'Submitting…' : 'Submit listing'}</Button></FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}

export function ApproveListing({ hasSbom }: { hasSbom: boolean }) {
  const reason = hasSbom
    ? 'Approval takes a signature over the listing statement, made with the publisher\u2019s key and sent to the approve route; this page has no signing step.'
    : 'A listing without an SBOM can never be approved. Submit the version again with an SBOM.';
  return <div className="button-row">
    <Button variant="primary" data-action="approve-listing" disabledReason={reason}>Approve</Button>
  </div>;
}

export function CloneListing({ listingId }: { listingId: string }) {
  const gate = useGate(MANAGE);
  const me = useAccess()?.principalId ?? '';
  const action = useAction();
  const [name, setName] = useState('');
  const [sponsor, setSponsor] = useState(me);
  async function submit(event: FormEvent) {
    event.preventDefault();
    await action.run('Clone', () => govWrite('POST', `/v1/marketplace/listings/${listingId}/clone`, 'mk-clone', { name: name.trim(), sponsor_principal_id: sponsor }),
      (b) => <>Clone <code>{text(b.id)}</code> is <strong>{text(b.state)}</strong>{b.agent_id ? <>; new agent <code>{text(b.agent_id)}</code></> : null}.</>);
  }
  return <form className="inline-form" aria-label="Clone this listing" onSubmit={(e) => void submit(e)}>
    <FormGrid>
      <TextField id="mk-clone-name" label="New agent name" required value={name} onChange={(e) => setName(e.target.value)} />
      <PrincipalPicker id="mk-clone-sponsor" label="Sponsor" value={sponsor} onChange={setSponsor} />
    </FormGrid>
    <FormActions><Button type="submit" variant="secondary" data-action="clone-listing" disabled={action.busy || !name.trim() || !sponsor}
      denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}>{action.busy ? 'Cloning…' : 'Clone listing'}</Button></FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}
