import {
  GRACE_TEXT, NEVER_CHANGED_TEXT, READ_ONLY_TEXT, SOURCE_TEXT, SPONSOR_CAPABILITY, SPONSOR_POLICY_PATH, hoursText,
} from '../../../../areas/govern/sponsor-policy';
import { SponsorPolicy } from '../../../../areas/govern/SponsorPolicy';
import { textOf } from '../../../../areas/setup/roles';
import { DetailPanel, ErrorState, PermissionDenied, Timestamp } from '../../../../design';
import { sponsorPolicy } from '../../../../lib/api/calls';
import { request } from '../../../../lib/api/request';
import { gateFor } from '../../../../lib/nav';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';
import { RefreshOnFocus } from '../../../../lib/shell/RefreshOnFocus';
import { enabledPacks } from '../../../../lib/shell/reads';

export default async function SponsorPolicyPage() {
  const session = await getSession();
  if (!session) return null;
  const gate = gateFor(session, await enabledPacks(), 'sponsor-policy');
  if (gate.kind === 'not_found') return <ErrorState variant="not_found" />;
  if (gate.kind === 'forbidden') return <PermissionDenied capability={gate.capability} />;
  const outcome = await request(sponsorPolicy, {});
  if (outcome.kind !== 'ok') return <OutcomeState outcome={outcome} capability="agent.manage" retryHref={SPONSOR_POLICY_PATH} />;
  const policy = outcome.data;
  if (!Number.isInteger(policy?.grace_period_hours) || typeof policy.source !== 'string') {
    return <ErrorState variant="retry" action={{ label: 'Try again', href: SPONSOR_POLICY_PATH }} />;
  }
  return <>
    <h1>Sponsor policy</h1>
    <RefreshOnFocus />
    <DetailPanel title="Grace period" fields={[
      { label: 'Grace period', value: hoursText(policy.grace_period_hours) },
      { label: 'Source', value: textOf(SOURCE_TEXT, policy.source, policy.source) },
      { label: 'Version', value: policy.version ?? NEVER_CHANGED_TEXT },
      { label: 'Last changed', value: policy.updated_at ? <Timestamp value={policy.updated_at} /> : NEVER_CHANGED_TEXT },
    ]}>
      <p>{GRACE_TEXT}</p>
      {can(session, SPONSOR_CAPABILITY) ? <SponsorPolicy current={policy.grace_period_hours} /> : <p>{READ_ONLY_TEXT}</p>}
    </DetailPanel>
  </>;
}
