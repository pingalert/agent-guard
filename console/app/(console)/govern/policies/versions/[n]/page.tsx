import { changeRequestHref } from '../../../../../../areas/govern/change-requests';
import { SIGNATURE_STATUS } from '../../../../../../areas/govern/labels';
import {
  DIFF_UNAVAILABLE_TEXT, PROPOSE_CAPABILITY, READ_CAPABILITY, UNREADABLE_TEXT, againstOf, draftHref, isVersionNumber, readDiff, readVersion,
  versionHref, versionText,
} from '../../../../../../areas/govern/policies';
import { DiffPanel, JsonBlock } from '../../../../../../areas/govern/PolicyPanels';
import { Rollback } from '../../../../../../areas/govern/Rollback';
import { badgeOf } from '../../../../../../areas/operate/labels';
import { searchParamsOf } from '../../../../../../areas/setup/roles';
import { CopyableId, type DetailField, DetailPanel, ErrorState, PermissionDenied, StatusBadge, Timestamp } from '../../../../../../design';
import { policyVersion, policyVersionDiff } from '../../../../../../lib/api/calls';
import { request } from '../../../../../../lib/api/request';
import { gateFor } from '../../../../../../lib/nav';
import { can, getSession } from '../../../../../../lib/session/session';
import { OutcomeState } from '../../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../../lib/shell/reads';

export default async function VersionPage({ params, searchParams }: {
  params: Promise<{ n: string }>; searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'policies');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { n } = await params;
  if (!isVersionNumber(n)) return <ErrorState variant="not_found" />;
  const number = Number(n);
  const against = againstOf(number, searchParamsOf(await searchParams));
  if (against === null) return <ErrorState variant="bad_address" action={{ label: 'Compare with the version before', href: versionHref(number) }} />;
  const outcome = await request(policyVersion, { n });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={READ_CAPABILITY} retryHref={versionHref(number)} />;
  const version = readVersion(outcome.data);
  if (version === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: versionHref(number) }} />;
  const diff = await request(policyVersionDiff, { a: String(against), b: n });
  const shownDiff = diff.kind === 'ok' ? readDiff(diff.data) : null;
  const who = (id: string) => (id === session.principalId ? 'You' : <CopyableId value={id} label="principal ID" />);
  const fields: DetailField[] = [
    { label: 'In force', value: version.current ? 'Yes' : 'No' },
    { label: 'Template', value: <code className="ag-code">{version.template_id}</code> },
    { label: 'Signature', value: version.signature_status === undefined ? 'Not checked' : <StatusBadge {...badgeOf(SIGNATURE_STATUS, version.signature_status)} /> },
    { label: 'Signing key', value: <CopyableId value={version.signing_key_id} label="signing key ID" /> },
    { label: 'Content digest', value: <CopyableId value={version.content_digest} label="content digest" /> },
    { label: 'Published', value: <Timestamp value={version.published_at} /> },
    { label: 'Proposed by', value: who(version.published_by) },
    { label: 'Approved by', value: who(version.approved_by) },
    { label: 'Change request', value: <a href={changeRequestHref(version.change_request_id)}>Open the change request</a> },
    { label: 'Draft', value: <a href={draftHref(version.draft_id)}>Open the draft</a> },
  ];
  if (version.source_version !== null) fields.push({ label: 'Rolls back to', value: <a href={versionHref(version.source_version)}>{versionText(version.source_version)}</a> });
  return <>
    <h1>{versionText(number)}</h1>
    <RefreshOnFocus />
    <DetailPanel title="Published version" fields={fields}
      actions={!version.current && can(session, PROPOSE_CAPABILITY) ? <Rollback version={number} /> : undefined}>
      {version.overlay_unreadable === true || version.overlay === undefined ? <p>{UNREADABLE_TEXT}</p> : <JsonBlock value={version.overlay} label="Settings" />}
    </DetailPanel>
    <form className="ag-form" method="get" action={versionHref(number)} aria-label="Compare versions">
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="policy-against">Compare with version</label>
        <input className="ag-input" type="number" id="policy-against" name="against" min={0} max={number - 1} defaultValue={against} />
        <span className="ag-field-hint">0 is the platform default.</span>
      </div>
      <div className="ag-form-actions"><button type="submit" className="ag-button">Compare</button></div>
    </form>
    {shownDiff ? <DiffPanel title={`Changes from ${versionText(against)}`} diff={shownDiff} /> : <p>{DIFF_UNAVAILABLE_TEXT}</p>}
  </>;
}
