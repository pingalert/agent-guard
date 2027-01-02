import { AclEditor } from '../../../../../../areas/govern/AclEditor';
import { allowedNames } from '../../../../../../areas/govern/allowed-names';
import { CLASSIFICATION_TEXT, CONTEXT_CAPABILITY, CONTEXT_PATH, INJECTION_TEXT, readAcl, sourceHref } from '../../../../../../areas/govern/context';
import { Named } from '../../../../../../areas/govern/names';
import { textOf } from '../../../../../../areas/setup/roles';
import { CopyableId, DetailPanel, ErrorState, PermissionDenied, Timestamp } from '../../../../../../design';
import { contextAcl } from '../../../../../../lib/api/calls';
import { request } from '../../../../../../lib/api/request';
import { gateFor } from '../../../../../../lib/nav';
import { getSession } from '../../../../../../lib/session/session';
import { OutcomeState } from '../../../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../../../lib/shell/reads';

const listText = (values: readonly string[]) => (values.length === 0 ? 'None' : values.join(', '));

export default async function SourceAclPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return null;
  const packs = await enabledPacks();
  const gate = gateFor(session, packs, 'context');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const { id } = await params;
  const outcome = await request(contextAcl, { source_id: id });
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability={CONTEXT_CAPABILITY} retryHref={sourceHref(id)} />;
  const acl = readAcl(outcome.data);
  if (acl === null) return <ErrorState variant="retry" action={{ label: 'Try again', href: sourceHref(id) }} />;
  const names = await allowedNames(session, packs);
  return <>
    <h1>Source access list</h1>
    <p><a href={CONTEXT_PATH}>All sources</a></p>
    <RefreshOnFocus />
    <DetailPanel title="Access list" subtitle={<CopyableId value={acl.source_id} label="source ID" />} fields={[
      { label: 'Principals allowed', value: <ul className="ag-inline-list">
        {acl.allow_principals.map(principal => <li key={principal}><Named id={principal} names={names} label="principal ID" /></li>)}
      </ul> },
      { label: 'Purposes allowed', value: listText(acl.allow_purposes) },
      { label: 'Highest classification', value: textOf(CLASSIFICATION_TEXT, acl.max_classification, acl.max_classification) },
      { label: 'Regions for personal data', value: listText(acl.allow_regions) },
      { label: 'Injection threshold', value: acl.injection_threshold },
      { label: 'On injection', value: textOf(INJECTION_TEXT, acl.on_injection, acl.on_injection) },
      { label: 'Version', value: acl.version },
      { label: 'Policy digest', value: <CopyableId value={acl.policy_digest} label="digest" /> },
      { label: 'Last changed', value: <Timestamp value={acl.updated_at} /> },
    ]} />
    <DetailPanel title="Edit this access list" fields={[]}>
      <AclEditor sourceId={acl.source_id} initial={acl} />
    </DetailPanel>
  </>;
}
