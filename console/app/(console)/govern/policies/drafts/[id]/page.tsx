import { changeRequestHref } from '../../../../../../areas/govern/change-requests';
import { DraftEditor } from '../../../../../../areas/govern/DraftEditor';
import { DRAFT_STATE } from '../../../../../../areas/govern/labels';
import {
  DIFF_UNAVAILABLE_TEXT, READ_CAPABILITY, changeClosed, draftActions, draftHref, isUuid, publishFailureText, readDiff, readDraft, testBadge,
  versionHref, versionText,
} from '../../../../../../areas/govern/policies';
import { DiffPanel, TestRunPanel } from '../../../../../../areas/govern/PolicyPanels';
import { badgeOf } from '../../../../../../areas/operate/labels';
import { CopyableId, type DetailField, DetailPanel, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../../design';
import { changeRequest, policyDraft, policyDraftDiff, policyTemplate } from '../../../../../../lib/api/calls';
import { request } from '../../../../../../lib/api/request';
import { changeRequestsOn, gateFor } from '../../../../../../lib/nav';
import { getSession } from '../../../../../../lib/session/session';
import { OutcomeState } from '../../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../../lib/shell/reads';

export default async function DraftPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'policies');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  if (!isUuid(id)) return <ErrorState variant="not_found" />;
  const outcome = await request(policyDraft, { id });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={draftHref(id)} />;
  const draft = readDraft(outcome.data);
  if (draft === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: draftHref(id) }} />;
  const template = await request(policyTemplate, { id: draft.template_id });
  const title = template.kind === 'ok' && typeof template.data?.title === 'string' ? template.data.title : draft.template_id;
  const diff = await request(policyDraftDiff, { id });
  const shownDiff = diff.kind === 'ok' ? readDiff(diff.data) : null;
  // Reopen shows only once the draft's change request can no longer publish it, so that request is read here.
  const change = draft.state === 'proposed' && draft.change_request_id !== null && changeRequestsOn(packs)
    ? await request(changeRequest, { id: draft.change_request_id }) : null;
  const closed = change !== null && change.kind === 'ok' && !!change.data && changeClosed(change.data, new Date());
  const fields: DetailField[] = [
    { label: 'State', value: <StatusBadge {...badgeOf(DRAFT_STATE, draft.state)} /> },
    { label: 'Template', value: <code className="ag-code">{draft.template_id}</code> },
    { label: 'Template digest', value: <CopyableId value={draft.template_digest} label="template digest" /> },
    { label: 'Content digest', value: <CopyableId value={draft.content_digest} label="content digest" /> },
    { label: 'Based on', value: versionText(draft.base_version) },
    { label: 'Tests', value: <StatusBadge {...testBadge(draft.test_run)} /> },
    { label: 'Updated by', value: draft.updated_by === session.principalId ? 'You' : <CopyableId value={draft.updated_by} label="principal ID" /> },
    { label: 'Updated', value: <Timestamp value={draft.updated_at} /> },
  ];
  if (draft.source_version > 0) fields.push({ label: 'Rolls back to', value: <a href={versionHref(draft.source_version)}>{versionText(draft.source_version)}</a> });
  if (draft.change_request_id !== null) fields.push({ label: 'Change request', value: <a href={changeRequestHref(draft.change_request_id)}>Open the change request</a> });
  if (draft.published_version !== null) fields.push({ label: 'Published as', value: <a href={versionHref(draft.published_version)}>{versionText(draft.published_version)}</a> });
  if (draft.publish_failure !== null) fields.push({ label: 'Not published', value: publishFailureText(draft.publish_failure) });
  if (draft.document !== null && typeof draft.document.title === 'string') fields.push({ label: 'Drafted from', value: draft.document.title });
  return <>
    <h1>Policy draft</h1>
    <RefreshOnFocus />
    <DetailPanel title={title} subtitle={<CopyableId value={draft.id} label="draft ID" />} fields={fields} />
    <DraftEditor draft={draft} title={title} actions={draftActions(session, draft, closed)} />
    <TestRunPanel run={draft.test_run} />
    {shownDiff ? <DiffPanel title="Changes from the policy in force" diff={shownDiff} /> : <p>{DIFF_UNAVAILABLE_TEXT}</p>}
  </>;
}
