import { ProposeRisk } from '../../../../../areas/govern/ProposeRisk';
import {
  KIND_TEXT, NO_VALUE_TEXT, PROPOSE_PATH, RISK_KINDS, RISK_PATH, type RiskSubjectInput, proposeTarget,
} from '../../../../../areas/govern/risk-proposals';
import { agentNames } from '../../../../../areas/operate/peer-calls';
import { searchParamsOf } from '../../../../../areas/setup/roles';
import { CopyableId, DetailPanel, ErrorState, Form, PermissionDenied, SelectField, TextField } from '../../../../../design';
import { agents, agentTrust, toolBlast } from '../../../../../lib/api/calls';
import type { ApiOutcome } from '../../../../../lib/api/errors';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../lib/shell/reads';

const BAD_ADDRESS = <ErrorState variant="bad_address" action={{ label: 'Start again', href: PROPOSE_PATH }} />;

/** The subject's current value and revision; a subject with no approved value yet is revision 0. */
async function current(target: RiskSubjectInput): Promise<{ kind: 'ok'; value: number | null; revision: number } | { kind: 'failed'; outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> }> {
  const outcome = target.kind === 'trust'
    ? await request(agentTrust, { agent_id: target.subject })
    : await request(toolBlast, { name: target.subject, version: Number(target.version) });
  if (outcome.kind === 'not_found') return { kind: 'ok', value: null, revision: 0 };
  if (outcome.kind !== 'ok') return { kind: 'failed', outcome };
  const data: Record<string, unknown> = outcome.data && typeof outcome.data === 'object' ? outcome.data : {};
  const value = target.kind === 'trust' ? data.trust_score : data.blast_radius;
  const revision = data.revision;
  if (typeof value !== 'number' || typeof revision !== 'number' || !Number.isInteger(revision) || revision < 1) return { kind: 'failed', outcome: { kind: 'retry' } };
  return { kind: 'ok', value, revision };
}

export default async function ProposeRiskPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'risk-proposals');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const target = proposeTarget(searchParamsOf(await searchParams));
  if (target === 'invalid') return BAD_ADDRESS;
  if (target === 'choose') {
    return <>
      <h1>Propose a risk change</h1>
      <p><a href={RISK_PATH}>All risk proposals</a></p>
      <Form label="Choose what to change" submitLabel="Continue" method="get">
        <SelectField label="Change" name="kind" options={RISK_KINDS.map(value => ({ value, label: KIND_TEXT[value] }))} />
        <TextField label="Agent ID or tool name" name="subject" hint="An agent ID for a trust score; a tool name such as crm.read for a blast radius." />
        <TextField label="Tool version" name="version" hint="For a blast radius only: the tool version, a whole number." />
      </Form>
    </>;
  }
  const [now, named] = await Promise.all([current(target), target.kind === 'trust' ? request(agents, {}) : null]);
  if (now.kind === 'failed') return <OutcomeState outcome={now.outcome} capability="agent.manage" retryHref={PROPOSE_PATH} />;
  const name = named?.kind === 'ok' ? agentNames(named.data?.items).get(target.subject) : undefined;
  const label = target.kind === 'trust' ? name ?? target.subject : `${target.subject} version ${target.version}`;
  return <>
    <h1>Propose a risk change</h1>
    <p><a href={RISK_PATH}>All risk proposals</a></p>
    <DetailPanel title={KIND_TEXT[target.kind]} subtitle={target.kind === 'trust' ? <>{name} <CopyableId value={target.subject} label="agent ID" /></> : label} fields={[
      { label: 'Current value', value: now.value === null ? NO_VALUE_TEXT : String(now.value) },
      { label: 'Current revision', value: String(now.revision) },
    ]} />
    <ProposeRisk kind={target.kind} subject={target.subject} {...(target.version !== undefined ? { version: target.version } : {})}
      baseRevision={now.revision} label={label} {...(name !== undefined ? { agentId: target.subject } : {})} />
  </>;
}
