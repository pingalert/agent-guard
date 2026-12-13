/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// register an agent (POST /v1/agents) and add a version to it (POST /v1/agents/{id}/versions)
// from the Agent inventory page. Choices mirror the registry's closed vocabularies
// (internal/modules/governance/agent/model.go); the server validates again and decides the role (403).
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState, type FormEvent } from 'react';
import { apiFetch } from '../../lib/api/transport';
import { forbiddenCopy } from '../../lib/access';
import { useAccess, useGate } from '../access';
import { Button } from '../ui/Button';
import { SelectField, TextField } from '../ui/Form';
import { Alert } from '../ui/States';

const MANAGE = ['agent.manage'] as const;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** The registry's digest format: sha256: plus 64 lower-case hex. */
export const DIGEST = /^sha256:[0-9a-f]{64}$/;

type Outcome = { tone: 'ok' | 'error'; text: string } | null;

/** Registrable kinds. Origin and attachment mode share one vocabulary; the seeder sets both to the same value. */
export const KINDS = [
  { value: 'attached', label: 'Attached', meaning: 'The agent runs in your own process and reports to the platform; you start and end its runs.' },
  { value: 'hosted', label: 'Hosted', meaning: 'The platform runs the agent for you, so every run is mediated.' },
  { value: 'protocol', label: 'Protocol', meaning: 'The agent is reached through a protocol gateway (for example MCP), with partial coverage.' },
  { value: 'external', label: 'External', meaning: 'The agent lives outside the platform and is only recorded here, with the least coverage.' },
] as const;
export const CONTROL_MODES = [
  { value: 'enforce', label: 'Enforce', meaning: 'Policy decisions are applied: a denied action is stopped.' },
  { value: 'observe', label: 'Observe', meaning: 'Policy decisions are recorded but never stop the agent.' },
] as const;
export const TRACE_MODES = [
  { value: 'required', label: 'Required', meaning: 'A run without observation traces is treated as incomplete.' },
  { value: 'optional', label: 'Optional', meaning: 'Traces are collected when the agent sends them.' },
  { value: 'off', label: 'Off', meaning: 'No traces are collected.' },
] as const;

const newKey = (kind: string) => `ui-${kind}-${crypto.randomUUID()}`;

async function readBody(response: Response): Promise<Record<string, unknown>> {
  try {
    const body = (await response.json()) as unknown;
    return body && typeof body === 'object' && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/** A plain sentence for a refusal, from the status the registry answered with. */
export function refusalText(what: 'agent' | 'version', status: number, role: string): string {
  if (status === 401) return 'Your session has ended. Sign in again to continue.';
  if (status === 403) return forbiddenCopy(role);
  if (status === 400) return what === 'agent'
    ? 'The registry refused the request as invalid: check the name (1 to 256 characters), the choices and the sponsor.'
    : 'The registry refused the request as invalid: each digest must be sha256: followed by 64 lower-case hex characters.';
  if (status === 404) return 'This agent no longer exists. Reload the page.';
  if (status === 409) return what === 'agent'
    ? 'The registry took this request for a repeat of one it already handled. Reload the page to see whether the agent is there.'
    : 'This version conflicts with one that already exists. Reload the page and try again.';
  if (status === 412) return 'A discovered agent cannot be registered this way.';
  return `The registry could not complete this (${status}). Nothing was changed.`;
}

export type AgentBody = { name: string; origin: string; attachment_mode: string; control_mode: string; observation_traces: string; sponsor_principal_id: string };

export async function postAgent(body: AgentBody, role: string, fetcher: typeof apiFetch = apiFetch): Promise<Outcome & { id?: string }> {
  const name = body.name.trim();
  if (!name || [...name].length > 256) return { tone: 'error', text: 'The name must be 1 to 256 characters.' };
  if (!UUID.test(body.sponsor_principal_id)) return { tone: 'error', text: 'Choose the sponsor: a person or a principal id (UUID).' };
  try {
    const response = await fetcher('/v1/agents', { method: 'POST', body: JSON.stringify({ ...body, name }),
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': newKey('agent') } });
    const parsed = await readBody(response);
    if (response.status === 201 || response.status === 200) {
      const id = typeof parsed.id === 'string' && UUID.test(parsed.id) ? parsed.id : undefined;
      return { tone: 'ok', text: `Agent "${name}" registered. It has no version yet: add one on its row below.`, id };
    }
    return { tone: 'error', text: refusalText('agent', response.status, role) };
  } catch {
    return { tone: 'error', text: 'The agent registry is unavailable. Nothing was registered.' };
  }
}

export const DIGEST_FIELDS = [
  { key: 'artifact_digest', label: 'Artifact digest', required: true, help: 'The agent code or image.' },
  { key: 'config_digest', label: 'Config digest', required: true, help: 'The agent configuration.' },
  { key: 'model_digest', label: 'Model digest', required: false, help: 'The model it calls.' },
  { key: 'prompt_digest', label: 'Prompt digest', required: false, help: 'Its system prompt.' },
  { key: 'tool_digest', label: 'Tool digest', required: false, help: 'Its tool set.' },
  { key: 'policy_digest', label: 'Policy digest', required: false, help: 'The policy bundle it follows.' },
] as const;
export type DigestKey = (typeof DIGEST_FIELDS)[number]['key'];

/** Demo values only: sha256 of "<agent name>/<ordinal>/<kind>", computed in the browser (the seeder does the same). */
export async function demoDigests(name: string, ordinal: number): Promise<Record<DigestKey, string>> {
  const out = {} as Record<DigestKey, string>;
  for (const field of DIGEST_FIELDS) {
    const kind = field.key.replace('_digest', '');
    const bytes = new TextEncoder().encode(`${name}/${ordinal}/${kind}`);
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    out[field.key] = 'sha256:' + Array.from(hash, (b) => b.toString(16).padStart(2, '0')).join('');
  }
  return out;
}

/** The first problem with the digests, as a sentence, or null. Optional digests may be empty. */
export function digestProblem(values: Record<DigestKey, string>): string | null {
  for (const field of DIGEST_FIELDS) {
    const value = values[field.key].trim();
    if (!value && field.required) return `${field.label} is required.`;
    if (value && !DIGEST.test(value)) return `${field.label} must be sha256: followed by 64 lower-case hex characters.`;
  }
  return null;
}

export async function postVersion(agentId: string, values: Record<DigestKey, string>, role: string, fetcher: typeof apiFetch = apiFetch): Promise<Outcome & { ordinal?: number }> {
  const problem = digestProblem(values);
  if (problem) return { tone: 'error', text: problem };
  const body: Record<string, string> = {};
  for (const field of DIGEST_FIELDS) if (values[field.key].trim()) body[field.key] = values[field.key].trim();
  try {
    const response = await fetcher(`/v1/agents/${agentId}/versions`, { method: 'POST', body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': newKey('agent-version') } });
    const parsed = await readBody(response);
    if (response.status === 201 || response.status === 200) {
      const ordinal = typeof parsed.ordinal === 'number' && Number.isInteger(parsed.ordinal) ? parsed.ordinal : undefined;
      return { tone: 'ok', text: `Version ${ordinal ?? ''} added.`.replace('  ', ' '), ordinal };
    }
    return { tone: 'error', text: refusalText('version', response.status, role) };
  } catch {
    return { tone: 'error', text: 'The agent registry is unavailable. No version was added.' };
  }
}

/** What is next for an agent that has a version. */
export function NextSteps({ ordinal }: { ordinal?: number }) {
  return <p className="field-help" data-testid="version-next" data-version={ordinal}>
    Next: grant {ordinal ? `version ${ordinal}` : 'the version'} tools on <Link href="/agents/delegations">/agents/delegations</Link> and read its trust score on <Link href="/governance/risk-context">/governance/risk-context</Link>.
  </p>;
}

/** The register-an-agent panel above the inventory list. */
export function RegisterAgent() {
  const router = useRouter();
  const gate = useGate(MANAGE);
  const me = useAccess()?.principalId ?? '';
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [kind, setKind] = useState<string>('attached');
  const [control, setControl] = useState<string>('enforce');
  const [traces, setTraces] = useState<string>('required');
  const [sponsor, setSponsor] = useState(me);
  const [outcome, setOutcome] = useState<Outcome>(null);
  const meaning = (list: readonly { value: string; meaning: string }[], value: string) => list.find((item) => item.value === value)?.meaning;

  function preset(value: 'attached' | 'hosted') {
    setKind(value); setControl('enforce'); setTraces('required');
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const name = String(new FormData(form).get('name') ?? '');
    setBusy(true);
    const result = await postAgent({ name, origin: kind, attachment_mode: kind, control_mode: control, observation_traces: traces,
      sponsor_principal_id: (sponsor || me).trim().toLowerCase() }, gate.role);
    setBusy(false);
    setOutcome(result);
    if (result.tone === 'ok') { form.reset(); router.refresh(); }
  }

  return (
    <section className="agent-register" aria-label="Register an agent">
      <div className="button-row">
        <Button variant="primary" data-action="register-agent" aria-expanded={open} denied={!gate.allowed} disabledReason={gate.allowed ? undefined : gate.reason}
          onClick={() => setOpen((v) => !v)}>{open ? 'Close registration' : 'Register an agent'}</Button>
      </div>
      {open && gate.allowed ? (
        <form className="agent-run-form" aria-label="Register an agent" onSubmit={(event) => void submit(event)}>
          <p className="action-reason">Presets:{' '}
            <Button size="sm" data-action="preset-attached" onClick={() => preset('attached')}>Attached agent</Button>{' '}
            <Button size="sm" data-action="preset-hosted" onClick={() => preset('hosted')}>Hosted agent</Button>
          </p>
          <TextField id="reg-name" name="name" label="Name" required maxLength={256} help="Must be unique in this tenant." />
          <SelectField id="reg-kind" label="Origin and attachment mode" value={kind} onChange={(e) => setKind(e.target.value)} help={meaning(KINDS, kind)}>
            {KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
          </SelectField>
          <SelectField id="reg-control" label="Control mode" value={control} onChange={(e) => setControl(e.target.value)} help={meaning(CONTROL_MODES, control)}>
            {CONTROL_MODES.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
          </SelectField>
          <SelectField id="reg-traces" label="Observation traces" value={traces} onChange={(e) => setTraces(e.target.value)} help={meaning(TRACE_MODES, traces)}>
            {TRACE_MODES.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
          </SelectField>
          <TextField id="reg-sponsor" name="sponsor" label="Sponsor (principal id)" className="mono" value={sponsor || me} onChange={(e) => setSponsor(e.target.value)}
            required pattern="[0-9a-fA-F\-]{36}" help="The person accountable for this agent; you by default. Any principal id is accepted." />
          <Button type="submit" variant="primary" size="sm" data-action="submit-register-agent" disabled={busy}>{busy ? 'Registering…' : 'Register agent'}</Button>
        </form>
      ) : null}
      {outcome ? <Alert tone={outcome.tone === 'ok' ? 'success' : 'danger'} role="status" data-testid="register-outcome" data-tone={outcome.tone}>{outcome.text}</Alert> : null}
    </section>
  );
}

/** Add a version to one agent: on its row in the inventory. */
export function AddVersion({ agentId, name, latestOrdinal }: { agentId: string; name: string; latestOrdinal: number | null }) {
  const router = useRouter();
  const gate = useGate(MANAGE);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [added, setAdded] = useState<number | null>(null);
  const [outcome, setOutcome] = useState<Outcome>(null);
  const empty = { artifact_digest: '', config_digest: '', model_digest: '', prompt_digest: '', tool_digest: '', policy_digest: '' };
  const [values, setValues] = useState<Record<DigestKey, string>>(empty);
  const next = (latestOrdinal ?? 0) + 1;
  const newest = Math.max(latestOrdinal ?? 0, added ?? 0);
  const hasVersion = newest > 0;

  async function fill() {
    setValues(await demoDigests(name, next));
    setOutcome({ tone: 'ok', text: `Demo values filled from "${name}" and version ${next}: they are not digests of real artifacts.` });
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    const result = await postVersion(agentId, values, gate.role);
    setBusy(false);
    setOutcome(result);
    if (result.tone === 'ok') { setAdded(result.ordinal ?? next); setValues(empty); setOpen(false); router.refresh(); }
  }

  return (
    <div className="agent-version" data-agent-id={agentId}>
      <Button size="sm" data-action="add-version" data-agent-id={agentId} aria-expanded={open} denied={!gate.allowed}
        disabledReason={gate.allowed ? undefined : gate.reason} onClick={() => setOpen((v) => !v)}>{open ? 'Close version form' : 'Add a version'}</Button>
      {open && gate.allowed ? (
        <form className="agent-run-form" aria-label={`Add a version to ${name}`} onSubmit={(event) => void submit(event)}>
          <p className="action-reason">This adds version {next}. Paste digests (sha256: and 64 lower-case hex), or fill demo values.</p>
          <Button size="sm" data-action="fill-demo-digests" onClick={() => void fill()}>Fill demo digests</Button>
          {DIGEST_FIELDS.map((field) => (
            <TextField key={field.key} id={`ver-${field.key}-${agentId}`} label={`${field.label}${field.required ? '' : ' (optional)'}`} className="mono"
              value={values[field.key]} onChange={(e) => setValues((v) => ({ ...v, [field.key]: e.target.value }))}
              required={field.required} placeholder="sha256:…" help={field.help} />
          ))}
          <Button type="submit" variant="primary" size="sm" data-action="submit-add-version" disabled={busy}>{busy ? 'Adding…' : `Add version ${next}`}</Button>
        </form>
      ) : null}
      {outcome ? <Alert tone={outcome.tone === 'ok' ? 'success' : 'danger'} role="status" data-testid="version-outcome" data-tone={outcome.tone}>{outcome.text}</Alert> : null}
      {hasVersion ? <NextSteps ordinal={newest} /> : <p className="field-help">No version yet: add one.</p>}
    </div>
  );
}
