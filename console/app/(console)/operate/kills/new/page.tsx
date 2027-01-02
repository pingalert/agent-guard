import type { ReactNode } from 'react';
import { EngageKill } from '../../../../../areas/operate/EngageKill';
import { type KillAgents, killableAgents, loadKillAgents, loadKillVersions } from '../../../../../areas/operate/kill-reads';
import {
  AGENTS_OFF_TEXT, ENGAGE_PATH, INTRO_TEXT, KILL_SCOPES, type KillScope, engageTarget, tenantLabel,
} from '../../../../../areas/operate/kills';
import { SCOPE_TEXT } from '../../../../../areas/operate/labels';
import { searchParamsOf } from '../../../../../areas/setup/roles';
import { ErrorState, Form, PermissionDenied, SelectField, TextField } from '../../../../../design';
import { gateFor } from '../../../../../lib/nav';
import { type ConsoleSession, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../lib/shell/reads';

const TARGET_HINT: Readonly<Record<string, string>> = {
  tool: 'The tool capability, such as tickets.read: lower-case words joined by dots.',
  purpose: 'The run purpose, such as support.triage: lower-case words joined by dots, at most 64 characters.',
};

/** One step of the address-driven form: it sends what was chosen so far, plus its own field, back to this page. */
function Step({ label, keep, children }: { label: string; keep: Record<string, string>; children: ReactNode }) {
  return <Form label={label} submitLabel="Continue" method="get">
    {Object.entries(keep).map(([name, value]) => <input key={name} type="hidden" name={name} value={value} />)}
    {children}
  </Form>;
}

function agentStep(roster: KillAgents, scope: KillScope, name: 'scope_id' | 'agent'): ReactNode {
  if (roster.kind === 'failed') return <OutcomeState outcome={roster.outcome} capability="agent.manage" retryHref={`${ENGAGE_PATH}?scope=${scope}`} />;
  const options = killableAgents(roster);
  if (options.length === 0) return <p>{AGENTS_OFF_TEXT}</p>;
  return <Step label="Choose the agent" keep={{ scope }}><SelectField label="Agent" name={name} options={options} /></Step>;
}

const BAD_ADDRESS = <ErrorState variant="bad_address" action={{ label: 'Start again', href: ENGAGE_PATH }} />;

type AgentCheck =
  | { kind: 'ok'; id: string; name: string }
  | { kind: 'unread'; id: string; node: ReactNode }
  | { kind: 'stop'; node: ReactNode };

/**
 * An agent named in the address, used only when it is one a kill can stop; nothing further is read otherwise. It is
 * refused only when the agents were read and it is missing or discovered: a failed read leaves it unchecked, with the
 * failure to show where a step needs the list.
 */
async function killableAgent(session: ConsoleSession, packs: readonly string[], id: string): Promise<AgentCheck> {
  const roster = await loadKillAgents(session, packs);
  if (roster.kind === 'off') return { kind: 'stop', node: <p>{AGENTS_OFF_TEXT}</p> };
  if (roster.kind === 'failed') {
    const node = <OutcomeState outcome={roster.outcome} capability="agent.manage" retryHref={ENGAGE_PATH} />;
    return { kind: 'unread', id, node };
  }
  const option = killableAgents(roster).find(entry => entry.value === id);
  return option ? { kind: 'ok', id: option.value, name: option.label } : { kind: 'stop', node: BAD_ADDRESS };
}

export default async function EngageKillPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'kills');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const target = engageTarget(searchParamsOf(await searchParams));
  if (target.invalid) return BAD_ADDRESS;
  const { scope, scopeId, agentId } = target;
  let body: ReactNode;
  if (scope === undefined) {
    body = <Step label="Choose what to kill" keep={{}}>
      <SelectField label="Scope" name="scope" options={KILL_SCOPES.map(value => ({ value, label: SCOPE_TEXT[value] }))} />
    </Step>;
  } else if (scope === 'tenant') {
    body = <EngageKill scope={scope} scopeId={session.tenantId} targetName={tenantLabel(session)} tenant={session} />;
  } else if (scopeId === undefined && (scope === 'tool' || scope === 'purpose')) {
    body = <Step label="Name the target" keep={{ scope }}>
      <TextField label={SCOPE_TEXT[scope]} name="scope_id" hint={TARGET_HINT[scope]} />
    </Step>;
  } else if (scopeId === undefined && agentId === undefined) {
    body = agentStep(await loadKillAgents(session, packs), scope, scope === 'agent' ? 'scope_id' : 'agent');
  } else if (scopeId === undefined && agentId !== undefined) {
    const agent = await killableAgent(session, packs, agentId);
    const versions = agent.kind === 'ok' ? await loadKillVersions(agent.id) : null;
    if (agent.kind !== 'ok') body = agent.node;
    else if (versions?.kind === 'failed') body = <OutcomeState outcome={versions.outcome} capability="agent.manage" retryHref={ENGAGE_PATH} />;
    else body = <Step label="Choose the version" keep={{ scope, agent: agent.id }}>
      <SelectField label="Version" name="scope_id" options={(versions?.versions ?? []).map(version => ({ value: version.id, label: `Version ${version.ordinal}` }))} />
    </Step>;
  } else if (scope === 'agent' || agentId !== undefined) {
    // An agent kill, or a version chosen through its agent: the agent must be killable and the version one of its own.
    const agent = await killableAgent(session, packs, agentId ?? scopeId!);
    if (agent.kind === 'unread' && scope === 'agent') {
      // The kill API needs no agent list, so an outage of the list must not block an agent kill: the ID names it.
      body = <EngageKill scope={scope} scopeId={agent.id} targetName={agent.id} tenant={session} />;
    } else if (agent.kind !== 'ok') body = agent.node;
    else if (scope === 'agent') body = <EngageKill scope={scope} scopeId={agent.id} targetName={agent.name} tenant={session} />;
    else {
      const versions = await loadKillVersions(agent.id);
      if (versions.kind === 'failed') body = <OutcomeState outcome={versions.outcome} capability="agent.manage" retryHref={ENGAGE_PATH} />;
      else if (!versions.versions.some(version => version.id === scopeId)) body = BAD_ADDRESS;
      else body = <EngageKill scope={scope} scopeId={scopeId!} targetName={`A version of ${agent.name}`} tenant={session} />;
    }
  } else {
    body = <EngageKill scope={scope} scopeId={scopeId!} targetName={scopeId!} tenant={session} />;
  }
  return <>
    <h1>Engage a kill</h1>
    <p>{INTRO_TEXT}</p>
    {body}
    {scope !== undefined ? <p><a href={ENGAGE_PATH}>Choose another target</a></p> : null}
  </>;
}
