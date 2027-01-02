import { Json } from '../../../../../../../areas/govern/payloads';
import { badgeOf } from '../../../../../../../areas/operate/labels';
import { nameFor, principalNames } from '../../../../../../../areas/setup/bindings';
import { CheckArguments } from '../../../../../../../areas/setup/CheckArguments';
import { type OpenRequest, RequestClassification } from '../../../../../../../areas/setup/RequestClassification';
import { textOf } from '../../../../../../../areas/setup/roles';
import {
  CLASSIFICATION_STATE, CLASSIFICATION_STATE_TEXT, CLASSIFICATION_TEXT, REVERSIBILITY_TEXT, RISK_TEXT,
} from '../../../../../../../areas/setup/setup-labels';
import { ToolAttributes } from '../../../../../../../areas/setup/ToolAttributes';
import {
  FLAGGED_TEXT, QUARANTINED_TEXT, READ_CAPABILITY, UNSET_TEXT, environmentsText, isToolName, modelText, openRequest, ordinalOf, readVersion, requestHref,
  serverHref, toolHref, versionHref,
} from '../../../../../../../areas/setup/tools';
import { CopyableId, DetailPanel, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../../../design';
import { type McpDefinitionView, changeRequests, toolVersion } from '../../../../../../../lib/api/calls';
import { mayMake } from '../../../../../../../areas/govern/makers';
import { request } from '../../../../../../../lib/api/request';
import { changeRequestsOn, gateFor } from '../../../../../../../lib/nav';
import { can, getSession } from '../../../../../../../lib/session/session';
import { OutcomeState } from '../../../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../../../lib/shell/reads';

const yesNo = (value: boolean): string => (value ? 'Yes' : 'No');

// The most pending requests one answer holds: a full answer may have left ours out.
const PENDING_LIMIT = 200;

/** The request of this kind that waits for a decision on this version; undefined when the page could not tell. */
async function openFor(kind: string, name: string, ordinal: number): Promise<OpenRequest> {
  const outcome = await request(changeRequests, {}, { query: { state: 'pending', kind } });
  if (outcome.kind !== 'ok' || !Array.isArray(outcome.data?.items)) return undefined;
  const found = openRequest(outcome.data.items, name, ordinal, new Date());
  return found === null && outcome.data.items.length >= PENDING_LIMIT ? undefined : found;
}

function PinnedDefinition({ pin }: { pin: McpDefinitionView }) {
  const { injection, quarantine } = pin;
  return (
    <DetailPanel title="Pinned definition" fields={[
      { label: 'MCP server', value: <a href={serverHref(pin.server)}>{pin.server}</a> },
      { label: 'Name on the server', value: pin.name },
      { label: 'Digest', value: <CopyableId value={pin.digest} label="digest" /> },
      { label: 'Injection check', value: injection.flagged ? <StatusBadge status="tainted" label="Flagged" /> : <StatusBadge status="allowed" label="Not flagged" /> },
      { label: 'Injection score', value: `${injection.score} of 100` },
      { label: 'Signals', value: injection.signals.length === 0 ? 'None' : <ul className="ag-inline-list">{injection.signals.map(signal => <li key={signal}><code className="ag-code">{signal}</code></li>)}</ul> },
      { label: 'Model check', value: modelText(injection.model) },
      ...(quarantine === null ? [] : [
        { label: 'Change found', value: <Timestamp value={quarantine.quarantined_at} /> },
        { label: 'Digest found', value: quarantine.observed_digest === null ? 'None: the server did not list the tool exactly once' : <CopyableId value={quarantine.observed_digest} label="digest" /> },
      ]),
    ]}>
      {quarantine === null ? null : <p>{QUARANTINED_TEXT}</p>}
      {injection.flagged ? <p>{FLAGGED_TEXT}</p> : null}
      <Json value={pin.definition} />
    </DetailPanel>
  );
}

export default async function ToolVersionPage({ params }: { params: Promise<{ name: string; ordinal: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'tools');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { name, ordinal: typed } = await params;
  const ordinal = ordinalOf(typed);
  if (!isToolName(name) || ordinal === null) return <ErrorState variant="not_found" />;
  const href = versionHref(name, ordinal);
  const approvalsOn = changeRequestsOn(packs);
  const outcome = await request(toolVersion, { name, ordinal });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={href} />;
  const version = readVersion(outcome.data);
  if (version === null) return <ErrorState variant="retry" action={{ label: 'Try again', href }} />;
  const waiting = version.classification === 'pending_classification';
  const attributes = version.output_attributes;
  const [names, openClass, openAttributes] = await Promise.all([
    can(session, 'directory.read') ? principalNames() : null,
    waiting && approvalsOn ? openFor('tool_classification', name, ordinal) : null,
    approvalsOn && mayMake(session, 'tool_attributes') ? openFor('tool_attributes', name, ordinal) : null,
  ]);
  const person = (id: string) => (id === session.principalId ? 'You' : (names && nameFor(names, id, 'user')) ?? <CopyableId value={id} label="principal ID" />);
  const pin = version.mcp_definition ?? null;
  return <>
    <h1>{version.name} version {version.ordinal}</h1>
    <p><a href={toolHref(name)}>All versions of {version.name}</a></p>
    <RefreshOnFocus />
    <DetailPanel title="Class" fields={[
      { label: 'State', value: <StatusBadge {...badgeOf(CLASSIFICATION_STATE, version.classification)} /> },
      { label: 'Base risk', value: textOf(RISK_TEXT, version.base_risk, version.base_risk) },
      { label: 'Reversibility', value: textOf(REVERSIBILITY_TEXT, version.reversibility, version.reversibility) },
      { label: 'Environments', value: environmentsText(version.environments) },
      { label: 'Added by', value: version.classified_by === null ? 'Not recorded' : person(version.classified_by) },
      { label: 'Added', value: <Timestamp value={version.created_at} /> },
      ...(version.approved_by === null ? [] : [{ label: 'Approved by', value: person(version.approved_by) }]),
      ...(version.classification_change_request_id === null ? []
        : [{ label: 'Approved in', value: <a href={requestHref(version.classification_change_request_id)}>View the change request</a> }]),
      { label: 'Description', value: version.description || 'None' },
    ]}>
      {waiting ? null : <p>{textOf(CLASSIFICATION_STATE_TEXT, version.classification, version.classification)}</p>}
      <RequestClassification version={{ name: version.name, ordinal: version.ordinal, base_risk: version.base_risk, reversibility: version.reversibility }}
        waiting={waiting} pinned={pin !== null} offered={mayMake(session, 'tool_classification')} approvalsOn={approvalsOn} open={openClass} />
    </DetailPanel>
    {pin === null ? null : <PinnedDefinition pin={pin} />}
    <DetailPanel title="Argument schema" fields={[]}><Json value={version.json_schema} /></DetailPanel>
    <DetailPanel title="Check arguments" fields={[]}><CheckArguments name={version.name} ordinal={version.ordinal} /></DetailPanel>
    <DetailPanel title="Attributes" fields={[
      { label: 'Output classification', value: textOf(CLASSIFICATION_TEXT, attributes.output_classification, attributes.output_classification) },
      { label: 'Reads private data', value: yesNo(attributes.reads_private_data) },
      { label: 'Takes in untrusted content', value: yesNo(attributes.ingests_untrusted_content) },
      { label: 'Sends data outside the organisation', value: yesNo(attributes.external_egress) },
      { label: 'Revision', value: attributes.revision },
      ...(attributes.approved_by === null ? [] : [{ label: 'Approved by', value: person(attributes.approved_by) }]),
      ...(attributes.change_request_id === null ? [] : [{ label: 'Approved in', value: <a href={requestHref(attributes.change_request_id)}>View the change request</a> }]),
      { label: 'Output schema', value: attributes.output_schema === null ? 'None' : <Json value={attributes.output_schema} /> },
    ]}>
      {attributes.state === 'unset' ? <p>{UNSET_TEXT}</p> : null}
      {mayMake(session, 'tool_attributes') && approvalsOn
        ? <ToolAttributes name={version.name} ordinal={version.ordinal} attributes={attributes} open={openAttributes} /> : null}
    </DetailPanel>
  </>;
}
