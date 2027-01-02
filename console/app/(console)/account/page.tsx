import { type EffectiveAction, loadEffective, loadSessions } from '../../../areas/account/account';
import { SessionList } from '../../../areas/account/SessionList';
import { CopyableId, DetailPanel } from '../../../design';
import type { ApiOutcome } from '../../../lib/api/errors';
import { getSession } from '../../../lib/session/session';
import { OutcomeState } from '../../../lib/shell/OutcomeState';

const SCOPE = { allow: 'Across the organisation', scoped: 'On agents you sponsor or are bound to' };

function Capabilities({ effective }: { effective: ApiOutcome<EffectiveAction[]> | null }) {
  if (effective === null) return <DetailPanel title="Capabilities" fields={[]}>
    <p>Your groups in the identity provider give you no role, so you hold no capabilities.</p>
  </DetailPanel>;
  if (effective.kind !== 'ok') return <DetailPanel title="Capabilities" fields={[]}>
    <OutcomeState outcome={effective} capability="" retryHref="/account" />
  </DetailPanel>;
  if (effective.data.length === 0) return <DetailPanel title="Capabilities" fields={[]}>
    <p>Your role holds no capabilities.</p>
  </DetailPanel>;
  return <DetailPanel title="Capabilities"
    fields={effective.data.map(({ action, decision }) => ({ label: action, value: SCOPE[decision] }))} />;
}

export default async function AccountPage() {
  const session = await getSession();
  if (!session) return null;
  const [sessions, effective] = await Promise.all([loadSessions(), session.role ? loadEffective() : null]);
  return <div className="ag-account">
    <h1>My account</h1>
    <DetailPanel title="Your details" fields={[
      { label: 'Name', value: session.displayName || 'Not given by your identity provider' },
      { label: 'Role', value: session.role || 'No role' },
      { label: 'Organisation', value: session.tenantName ?? <CopyableId value={session.tenantId} label="organisation ID" /> },
    ]} />
    <Capabilities effective={effective} />
    {sessions.kind === 'ok' ? <SessionList rows={sessions.data} /> : <DetailPanel title="Sessions" fields={[]}>
      <OutcomeState outcome={sessions} capability="" retryHref="/account" />
    </DetailPanel>}
  </div>;
}
