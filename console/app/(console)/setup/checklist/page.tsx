import type { ReactNode } from 'react';
import { FinishSetup, ScimCounts, type StepAction, StepActions } from '../../../../areas/setup/ChecklistControls';
import {
  BOOTSTRAP_WRITES, NO_COUNT_TEXT, NO_GROUPS, NO_OPTIONAL_TEXT, NOBODY_WRITES, OPTIONAL_TEXT, STEP_ORDER, STEP_TITLES, type SetupView, type Step, type StepStatus,
  canWrite, checklistStamp, nextStep, parseSetup, setUpText,
} from '../../../../areas/setup/checklist';
import { scimCounts } from '../../../../areas/setup/checklist-actions';
import { EditionSummary } from '../../../../areas/setup/EditionSummary';
import { loadTokens } from '../../../../areas/setup/identity';
import { MappingEditor, MappingTable } from '../../../../areas/setup/MappingEditor';
import { parseRoleMappingPayload } from '../../../../areas/setup/roles';
import { ScimTokens } from '../../../../areas/setup/ScimTokens';
import { CopyableId, DetailPanel, ErrorState, Icon, type IconName, PermissionDenied, Timestamp, Toast } from '../../../../design';
import { connectorConfigs, edition, eventSubscriptions, principals, roleMapping, setup } from '../../../../lib/api/calls';
import type { ApiOutcome } from '../../../../lib/api/errors';
import { request } from '../../../../lib/api/request';
import { NAV_LABELS, gateFor } from '../../../../lib/nav';
import { type ConsoleSession, can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../lib/shell/reads';

const CAPABILITY = 'entitlement.manage';
const RETRY = '/setup/checklist';
const VALID_LICENCE = ['active', 'grace'];
const BADGE: Record<StepStatus, { label: string; token: string; icon: IconName }> = {
  pending: { label: 'Pending', token: 'ag-status-pending', icon: 'clock' },
  done: { label: 'Done', token: 'ag-status-allowed', icon: 'check' },
  skipped: { label: 'Skipped', token: 'ag-status-held', icon: 'pause' },
};

function Who({ id, session }: { id: string | null; session: ConsoleSession }) {
  if (id === null) return null;
  return id === session.principalId ? <> by you</> : <> by <CopyableId value={id} label="principal ID" /></>;
}

function StepState({ status, at, by, session }: SetupView['steps'][Step] & { session: ConsoleSession }) {
  const badge = BADGE[status];
  return <>
    <span className={`ag-badge ${badge.token}`}><Icon name={badge.icon} /><span className="ag-badge-label">{badge.label}</span></span>
    {at ? <> <Timestamp value={at} /></> : null}<Who id={by} session={session} />
  </>;
}

function StepPanel({ step, view, session, children, fields = [] }: {
  step: Step; view: SetupView; session: ConsoleSession; children?: ReactNode; fields?: { label: string; value: ReactNode }[];
}) {
  return <DetailPanel title={`${STEP_ORDER.indexOf(step) + 1}. ${STEP_TITLES[step]}`} fields={fields}
    subtitle={<StepState {...view.steps[step]} session={session} />}>{children}</DetailPanel>;
}

function mappingDocument(value: unknown) {
  return value === null ? null : parseRoleMappingPayload({ document: value, base_revision: 0 })?.document ?? null;
}

/** "3 set up", or that the number could not be read: a failed count never fails the checklist. */
function countText(outcome: ApiOutcome<{ items: unknown[]; next_cursor?: string | null }>): string {
  if (outcome.kind !== 'ok' || !Array.isArray(outcome.data?.items)) return NO_COUNT_TEXT;
  return setUpText(outcome.data.items.length, typeof outcome.data.next_cursor === 'string');
}

/** The optional connections this person can open, each with how many exist. */
async function optionalLinks(session: ConsoleSession): Promise<{ label: string; href: string; count: string }[]> {
  const packs = await enabledPacks();
  const open = (id: string) => gateFor(session, packs, id).kind === 'ok';
  const [connectors, events] = await Promise.all([
    open('connectors') ? request(connectorConfigs, {}, { query: { limit: '100' } }) : null,
    open('events') ? request(eventSubscriptions, {}) : null,
  ]);
  return [
    ...(connectors === null ? [] : [{ label: NAV_LABELS.connectors, href: '/setup/connectors', count: countText(connectors) }]),
    ...(events === null ? [] : [{ label: NAV_LABELS.events, href: '/setup/events', count: countText(events) }]),
  ];
}

export default async function SetupChecklistPage() {
  const session = await getSession();
  if (!session) return null;
  if (!can(session, CAPABILITY)) return <PermissionDenied capability={CAPABILITY} />;
  const outcome = await request(setup, {});
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={CAPABILITY} retryHref={RETRY} />;
  const view = parseSetup(outcome.data);
  if (view === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: RETRY }} />;
  const writable = canWrite(session, view);
  const next = nextStep(view);
  const pending = (step: Step) => view.open && view.steps[step].status === 'pending';
  const scimOpen = view.scim_enabled && pending('scim');
  const [tokens, counts, mapping, groups, licence, optional] = await Promise.all([
    scimOpen ? loadTokens() : null,
    scimOpen ? scimCounts() : null,
    pending('role_mapping') ? request(roleMapping, {}) : null,
    pending('role_mapping') ? request(principals, {}, { query: { kind: 'group', limit: '200' } }) : null,
    pending('licence') ? request(edition, {}) : null,
    pending('optional') ? optionalLinks(session) : null,
  ]);
  const actions = (step: Step, list: StepAction[]) => (writable && pending(step) ? <StepActions step={step} actions={list} /> : null);

  let mappingBody: ReactNode = null;
  if (mapping !== null) {
    if (mapping.kind !== 'ok') mappingBody = <OutcomeState outcome={mapping} capability={CAPABILITY} retryHref={RETRY} />;
    else {
      const document = mappingDocument(mapping.data?.document ?? null);
      const bootstrapGroup = typeof mapping.data?.bootstrap_admin_group === 'string' ? mapping.data.bootstrap_admin_group : null;
      const revision = typeof mapping.data?.revision === 'number' ? mapping.data.revision : null;
      const suggestions = groups?.kind === 'ok' && Array.isArray(groups.data?.items)
        ? groups.data.items.map(item => item?.display_name).filter((name): name is string => typeof name === 'string' && name !== '') : [];
      if (revision === null || (mapping.data.document !== null && document === null)) {
        mappingBody = <ErrorState variant="retry" action={{ label: 'Try again', href: RETRY }} />;
      } else if (writable) {
        mappingBody = <MappingEditor mode="setup" base={{ revision, document }} bootstrapGroup={bootstrapGroup} groupSuggestions={suggestions} />;
      } else {
        mappingBody = <MappingTable document={document} bootstrapGroup={bootstrapGroup} caption="Groups and their roles" />;
      }
    }
  }

  const licenceValid = licence?.kind === 'ok' && VALID_LICENCE.includes(String(licence.data?.status));
  const organisation = session.tenantName ? { id: session.tenantId, name: session.tenantName } : { id: session.tenantId };
  return <>
    <h1>Setup checklist</h1>
    {view.open ? <p>
      {next === 'finish' ? 'Every step is done or skipped. Finish setup to close it.' : `Next: ${STEP_TITLES[next ?? 'identity']}.`}
    </p> : <Toast tone="success" title="Setup is finished. Every role change now needs two people.">
      <p>Finished {view.finished_at ? <Timestamp value={view.finished_at} /> : null}<Who id={view.finished_by} session={session} />.</p>
    </Toast>}
    {view.open && !writable ? <p className="ag-home-muted">{view.bootstrap_group_configured ? BOOTSTRAP_WRITES : NOBODY_WRITES}</p> : null}

    <StepPanel step="identity" view={view} session={session} fields={[
      { label: 'Name', value: session.displayName || 'Not given by your identity provider' },
      { label: 'Sign-in name', value: session.userName ?? 'Not given by your identity provider' },
      { label: 'Groups', value: session.groups.length > 0 ? session.groups.join(', ') : 'None' },
    ]}>
      {session.groups.length === 0 ? <Toast tone="error" title={NO_GROUPS} /> : null}
      {actions('identity', [{ status: 'done', label: 'Mark done' }])}
    </StepPanel>

    <StepPanel step="scim" view={view} session={session}>
      {!view.scim_enabled ? <p>SCIM is off for this install, so this step does not apply.</p> : null}
      {scimOpen ? <p className="ag-home-muted">Generate a token for your identity provider&apos;s SCIM client. People and groups appear here as they arrive.</p> : null}
      {/* One element whatever the step's state and the read's answer, so a token on screen survives both. With no list and no token it is empty. */}
      {view.scim_enabled ? <ScimTokens tokens={tokens?.kind === 'ok' ? tokens.data : null} canManage={writable}>
        {tokens !== null && tokens.kind !== 'ok' ? <OutcomeState outcome={tokens} capability={CAPABILITY} retryHref={RETRY} /> : null}
      </ScimTokens> : null}
      {scimOpen ? <>
        <ScimCounts initial={counts} />
        {actions('scim', [{ status: 'done', label: 'Mark done' }])}
      </> : null}
      {view.open && view.scim_enabled && view.steps.scim.status === 'skipped'
        ? <p>To connect SCIM after all, generate a token on <a href="/setup/identity">{NAV_LABELS.identity}</a>.</p> : null}
      {writable && view.scim_enabled && view.steps.scim.status === 'skipped'
        ? <StepActions step="scim" actions={[{ status: 'done', label: 'Mark done' }]} /> : null}
    </StepPanel>

    <StepPanel step="role_mapping" view={view} session={session}>
      {pending('role_mapping') ? <>
        <p className="ag-home-muted">While setup is open you can save the first mapping alone. Saving it marks this step done.</p>
        {mappingBody}
      </> : null}
      {writable && !pending('role_mapping') ? <p>You can change the mapping on <a href="/setup/roles">Groups and roles</a>.</p> : null}
    </StepPanel>

    <StepPanel step="licence" view={view} session={session}>
      {licence === null ? null : licence.kind !== 'ok' ? <OutcomeState outcome={licence} capability={CAPABILITY} retryHref={RETRY} />
        : licence.data && typeof licence.data.status === 'string' ? <EditionSummary edition={licence.data} />
        : <ErrorState variant="retry" action={{ label: 'Try again', href: RETRY }} />}
      {view.open && !pending('licence') ? <p><a href="/setup/edition">See the edition and its features</a></p> : null}
      {actions('licence', [licenceValid ? { status: 'done', label: 'Mark done' } : { status: 'skipped', label: 'Continue with the open-source edition' }])}
    </StepPanel>

    <StepPanel step="optional" view={view} session={session}>
      {optional === null ? null : optional.length === 0 ? <p>{NO_OPTIONAL_TEXT}</p> : <>
        <p>{OPTIONAL_TEXT}</p>
        <ul>{optional.map(link => <li key={link.href}><a href={link.href}>{link.label}</a>: {link.count}</li>)}</ul>
      </>}
      {actions('optional', [{ status: 'done', label: 'Mark done' }, { status: 'skipped', label: 'Skip' }])}
    </StepPanel>

    {view.open ? <section className="ag-detail" aria-label="Finish setup">
      <h2 className="ag-detail-title">Finish setup</h2>
      <p>Finishing closes the one-person setup for good: from then on every role change needs two people.</p>
      {writable ? <FinishSetup organisation={organisation} stamp={checklistStamp(view)} /> : null}
    </section> : null}
  </>;
}
