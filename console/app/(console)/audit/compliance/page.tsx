import {
  COMPLIANCE_CAPABILITY, COMPLIANCE_PATH, COMPLIANCE_TITLE, downloadHref, downloadName, INTRO_TEXT, isReport, reportHref, reportPresets,
  reportRequest, reportSummary, SIGNED_EVIDENCE, utcText,
} from '../../../../areas/audit/compliance';
import { FilterForm } from '../../../../areas/audit/FilterForm';
import { VerifyReport } from '../../../../areas/audit/VerifyReport';
import { searchParamsOf } from '../../../../areas/setup/roles';
import { CopyableId, DetailPanel, ErrorState, PermissionDenied, StatusBadge } from '../../../../design';
import { type ComplianceReport, complianceReport } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { can, getSession } from '../../../../lib/session/session';
import { LicenceRequired } from '../../../../lib/shell/LicenceRequired';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { enabledPacks, readEdition } from '../../../../lib/shell/reads';

/** The report's summary: counts, the chain check and digests. The evidence rows stay in the downloads. */
function ReportPanels({ report }: { report: ComplianceReport }) {
  const s = reportSummary(report);
  return <>
    <DetailPanel title="Report" subtitle={`${utcText(report.window.from)} to ${utcText(report.window.to)}`} fields={[
      { label: 'Signature', value: <StatusBadge status={s.signature.badge.status} label={s.signature.badge.label} /> },
      { label: 'Signing key', value: s.signature.keyId === null ? 'None' : <CopyableId value={s.signature.keyId} label="signing key ID" /> },
      { label: 'Manifest digest', value: <CopyableId value={s.manifest} label="manifest digest" /> },
    ]}>
      <div className="ag-form-actions">
        <a className="ag-button ag-button-primary" href={downloadHref(report.window, 'json')} download={downloadName(report.window, 'json')}>Download JSON</a>
        <a className="ag-button" href={downloadHref(report.window, 'csv')} download={downloadName(report.window, 'csv')}>Download CSV</a>
      </div>
    </DetailPanel>
    <DetailPanel title="Policy decisions" fields={[{ label: 'Total', value: s.decisions.total },
      ...s.decisions.rows.map(row => ({ label: row.badge?.label ?? row.outcome, value: row.count }))]} />
    <DetailPanel title="Approvals and attestations" fields={[{ label: 'Approvals granted', value: s.approvals.granted },
      { label: 'Approvals refused', value: s.approvals.refused }, { label: 'Approvals expired', value: s.approvals.expired },
      { label: 'Attestation failures', value: s.attestationFailures }]} />
    <DetailPanel title="Kill switch events" fields={[{ label: 'Total', value: s.kills.total },
      ...s.kills.rows.map(row => ({ label: row.text ?? row.scope, value: row.count }))]} />
    <DetailPanel title="Audit chain" fields={[{ label: 'Result', value: <StatusBadge status={s.chain.badge.status} label={s.chain.badge.label} /> },
      ...(s.chain.reason !== null ? [{ label: 'Reason', value: <code className="ag-code">{s.chain.reason}</code> }] : [])]}>
      <p>{s.chain.text}</p>
    </DetailPanel>
    <DetailPanel title="Evidence index" fields={[{ label: 'Rows', value: s.evidence.rows },
      { label: 'Source digest', value: <CopyableId value={s.evidence.sourceDigest} label="source digest" /> }]} />
  </>;
}

export default async function CompliancePage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'compliance');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const canManageLicence = can(session, 'entitlement.manage');
  const { features } = await readEdition();
  if (!features.includes(SIGNED_EVIDENCE)) return <><h1>{COMPLIANCE_TITLE}</h1><LicenceRequired feature={SIGNED_EVIDENCE} canManage={canManageLicence} /></>;
  const now = new Date();
  const asked = reportRequest(searchParamsOf(await searchParams), now);
  if (asked.kind === 'invalid') {
    return <><h1>{COMPLIANCE_TITLE}</h1><ErrorState variant="bad_address" action={{ label: 'Choose a window', href: COMPLIANCE_PATH }} /></>;
  }
  let report: ComplianceReport | null = null;
  if (asked.kind === 'build') {
    const outcome = await request(complianceReport, {}, { query: { from: asked.window.from, to: asked.window.to } });
    if (outcome.kind !== 'ok') {
      return <><h1>{COMPLIANCE_TITLE}</h1><OutcomeState outcome={outcome} capability={COMPLIANCE_CAPABILITY} retryHref={reportHref(asked.window)} canManageLicence={canManageLicence} /></>;
    }
    if (!isReport(outcome.data)) return <><h1>{COMPLIANCE_TITLE}</h1><ErrorState variant="retry" action={{ label: 'Try again', href: reportHref(asked.window) }} /></>;
    report = outcome.data;
  }
  return <>
    <h1>{COMPLIANCE_TITLE}</h1>
    <p>{INTRO_TEXT}</p>
    <FilterForm basePath={COMPLIANCE_PATH} window={asked.window} presets={reportPresets(now)} fields={[]} values={{}} />
    {report !== null ? <ReportPanels report={report} /> : null}
    <VerifyReport canManageLicence={canManageLicence} />
  </>;
}
