/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required
// (Playwright's own jsx transform, exercised by ui/e2e/inventory.spec.ts).
'use client';
// the inventory's Execute action. Execute opens a small form (purpose, environment) and
// posts POST /v1/agents/{id}/runs for the latest version (ids read by ui/lib/api/agents.ts
// readActionIds); it shows the run id or the server's refusal. Execute needs
// agent.manage; the server still authorizes it. An available action the UI does not know renders nothing.
// The run-start break-glass action left with the qualification gate it bypassed.
import { useState, type FormEvent } from 'react';
import { EXECUTE_DEFAULT_ENVIRONMENT, EXECUTE_DEFAULT_PURPOSE, RUN_ENVIRONMENTS, RUN_PURPOSE, type AgentActionIds, type InventoryAction } from '../../lib/api/agents';
import { apiFetch } from '../../lib/api/transport';
import { NoAccess, useGate } from '../access';
import { Button } from '../ui/Button';
import { SelectField, TextField } from '../ui/Form';
import { Alert } from '../ui/States';
import { forbiddenCopy } from '../../lib/access';

const MANAGE = ['agent.manage'] as const;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STATE = /^[A-Z][A-Z_]{0,63}$/;
// The control API's ErrorV1 messages are a fixed vocabulary; anything else is not shown.
const MESSAGE = /^[A-Za-z0-9 _.,:;'()/-]{1,200}$/;

type Outcome = { tone: 'ok' | 'error'; text: string } | null;

function newKey(kind: string): string {
  return `ui-${kind}-${crypto.randomUUID()}`;
}

async function readBody(response: Response): Promise<Record<string, unknown>> {
  try {
    const body = (await response.json()) as unknown;
    return body && typeof body === 'object' && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

function refusal(action: string, status: number, body: Record<string, unknown>, role: string): string {
  if (status === 401) return 'Your session has ended. Sign in again to continue.';
  if (status === 403) return forbiddenCopy(role);
  const message = typeof body.message === 'string' && MESSAGE.test(body.message) ? `: ${body.message}` : '';
  return `${action} refused (${status})${message}.`;
}

export async function postRun(agentId: string, versionId: string, purpose: string, environment: string, role: string,
  fetcher: typeof apiFetch = apiFetch): Promise<Outcome> {
  if (!RUN_PURPOSE.test(purpose)) return { tone: 'error', text: 'Purpose must be lowercase letters, digits, dots, dashes or underscores, starting with a letter.' };
  if (!(RUN_ENVIRONMENTS as readonly string[]).includes(environment)) return { tone: 'error', text: 'Choose an environment.' };
  try {
    const response = await fetcher(`/v1/agents/${agentId}/runs`, {
      method: 'POST', body: JSON.stringify({ agent_version_id: versionId, purpose, environment }),
      headers: { 'Content-Type': 'application/json', 'Idempotency-Key': newKey('run') },
    });
    const body = await readBody(response);
    if (response.status === 201 || response.status === 200) {
      const id = typeof body.id === 'string' && UUID.test(body.id) ? body.id : null;
      return id ? { tone: 'ok', text: `Run started: ${id} (${typeof body.state === 'string' && /^[a-z_]{1,32}$/.test(body.state) ? body.state : 'running'}).` }
        : { tone: 'error', text: 'The run answer could not be verified.' };
    }
    return { tone: 'error', text: refusal('Execute', response.status, body, role) };
  } catch {
    return { tone: 'error', text: 'The agent registry is unavailable. No run was started.' };
  }
}

export function AgentActions({ agentId, actions, ids }: { agentId: string; actions: readonly InventoryAction[]; ids?: AgentActionIds }) {
  const manage = useGate(MANAGE);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome>(null);
  const [formOpen, setFormOpen] = useState(false);
  const canExecute = actions.includes('execute');
  if (!canExecute) return null;

  // A button the viewer has no right to is not shown; the notice below says why.
  const showExecute = manage.allowed;
  const versionId = ids?.agent_version_id ?? null;
  const executeReason = !manage.allowed ? manage.reason : !ids ? 'Agent versions were not read.' : versionId ? undefined : ids.version_reason;

  async function execute(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!versionId || executeReason) return;
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setOutcome(await postRun(agentId, versionId, String(form.get('purpose') ?? '').trim(), String(form.get('environment') ?? ''), manage.role));
    setBusy(false);
  }

  // the reason a button is off is shown beside it
  // (no-access label for a missing capability), and every answer appears inline under the row.
  const unavailable = manage.allowed && executeReason ? `Execute: ${executeReason}` : '';
  const deniedReason = !manage.allowed ? manage.reason : null;
  return (
    <div className="agent-actions" data-agent-id={agentId}>
      {showExecute ? <div className="button-row">
        {showExecute ? (
          <Button size="sm" data-action="execute" data-agent-id={agentId} disabled={busy || executeReason !== undefined}
            denied={!manage.allowed} title={executeReason} aria-expanded={formOpen} onClick={() => setFormOpen((open) => !open)}>
            {formOpen ? 'Close run form' : 'Execute'}
          </Button>
        ) : null}
      </div> : null}
      {deniedReason ? <p className="action-reason"><NoAccess />{deniedReason}</p> : null}
      {unavailable ? <p className="action-reason" data-testid="action-unavailable">{unavailable}</p> : null}
      {formOpen && !executeReason ? (
        <form className="agent-run-form" aria-label="Start a run" onSubmit={(event) => void execute(event)}>
          <TextField id={`run-purpose-${agentId}`} name="purpose" label="Purpose" required defaultValue={EXECUTE_DEFAULT_PURPOSE} pattern="[a-z][a-z0-9_.\-]{0,63}" />
          <SelectField id={`run-env-${agentId}`} name="environment" label="Environment" defaultValue={EXECUTE_DEFAULT_ENVIRONMENT}>
            {RUN_ENVIRONMENTS.map((env) => <option key={env} value={env}>{env}</option>)}
          </SelectField>
          <Button type="submit" variant="primary" size="sm" data-action="start-run" disabled={busy}>{busy ? 'Starting…' : `Start run (version ${ids?.version_ordinal})`}</Button>
        </form>
      ) : null}
      {busy ? <p className="status-line" role="status">Working…</p> : null}
      {outcome ? <Alert tone={outcome.tone === 'ok' ? 'success' : 'danger'} role="status" className="agent-action-outcome" data-testid="action-outcome" data-tone={outcome.tone}>{outcome.text}</Alert> : null}
    </div>
  );
}
