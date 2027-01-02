import { NewDraft } from '../../../../../areas/govern/NewDraft';
import { DRAFT_CAPABILITY, NEW_DRAFT_INTRO, NEW_DRAFT_PATH, readTemplates, readVersions } from '../../../../../areas/govern/policies';
import { ErrorState, PermissionDenied } from '../../../../../design';
import { currentPolicyVersion, policyTemplates, policyVersions } from '../../../../../lib/api/calls';
import { request } from '../../../../../lib/api/request';
import { gateFor } from '../../../../../lib/nav';
import { can, getSession } from '../../../../../lib/session/session';
import { OutcomeState } from '../../../../../lib/shell/OutcomeState';
import { enabledPacks } from '../../../../../lib/shell/reads';

export default async function NewDraftPage() {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'policies');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  if (!can(session, DRAFT_CAPABILITY)) return <PermissionDenied capability={DRAFT_CAPABILITY} />;
  const retry = <ErrorState variant="retry" action={{ label: 'Try again', href: NEW_DRAFT_PATH }} />;
  const templates = await request(policyTemplates, {});
  if (templates.kind !== 'ok') return <OutcomeState outcome={templates} capability={DRAFT_CAPABILITY} retryHref={NEW_DRAFT_PATH} />;
  const versions = await request(policyVersions, {});
  if (versions.kind !== 'ok') return <OutcomeState outcome={versions} capability={DRAFT_CAPABILITY} retryHref={NEW_DRAFT_PATH} />;
  const current = await request(currentPolicyVersion, {});
  if (current.kind !== 'ok') return <OutcomeState outcome={current} capability={DRAFT_CAPABILITY} retryHref={NEW_DRAFT_PATH} />;
  const listed = readTemplates(templates.data?.items);
  const published = readVersions(versions.data?.items);
  const inForce = current.data?.source === 'tenant' && current.data.version && Number.isInteger(current.data.version.version) ? current.data.version.version : null;
  if (listed === null || published === null || (current.data?.source !== 'tenant' && current.data?.source !== 'platform_default')) return retry;
  return <>
    <h1>New policy draft</h1>
    <p>{NEW_DRAFT_INTRO}</p>
    <NewDraft templates={listed} earlier={published.map(item => item.version).filter(version => version !== inForce)} current={inForce} />
  </>;
}
