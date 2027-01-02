import { ScimTokens } from '../../../../areas/setup/ScimTokens';
import { type CheckName, type CheckStatus, loadProvider, loadTokens } from '../../../../areas/setup/identity';
import { CopyableId, DetailPanel, Icon, type IconName, PermissionDenied, Timestamp } from '../../../../design';
import { can, getSession } from '../../../../lib/session/session';
import { OutcomeState } from '../../../../lib/shell/OutcomeState';

const CAPABILITY = 'entitlement.manage';
const RETRY = '/setup/identity';
const PROTOCOL = { oidc: 'OpenID Connect', saml: 'SAML' } as const;
const CHECK_LABELS: Record<CheckName, string> = {
  issuer_discovery: 'Identity provider discovery',
  groups_claim: 'Groups claim',
  bootstrap_group: 'Bootstrap admin group',
  scim_sync: 'SCIM sync',
};
const STATUS: Record<CheckStatus, { label: string; token: string; icon: IconName }> = {
  ok: { label: 'Passing', token: 'ag-status-allowed', icon: 'check' },
  failing: { label: 'Failing', token: 'ag-status-denied', icon: 'alert' },
  unknown: { label: 'Not known yet', token: 'ag-status-pending', icon: 'clock' },
};

function CheckBadge({ status }: { status: CheckStatus }) {
  const meta = STATUS[status];
  return <span className={`ag-badge ${meta.token}`}><Icon name={meta.icon} /><span className="ag-badge-label">{meta.label}</span></span>;
}

const when = (value: string | null) => value ? <Timestamp value={value} /> : 'None recorded';

export default async function IdentityProviderPage() {
  const session = await getSession();
  if (!session) return null;
  if (!can(session, CAPABILITY)) return <PermissionDenied capability={CAPABILITY} />;

  const provider = await loadProvider();
  if (provider.kind !== 'ok') return <OutcomeState outcome={provider} capability={CAPABILITY} retryHref={RETRY} />;
  const view = provider.data;
  const tokens = view.scimEnabled ? await loadTokens() : null;

  return (
    <>
      <h1>Identity provider</h1>
      <p className="ag-home-muted">Read only. The identity provider is set in the install values; changing it is an install change.</p>
      <DetailPanel title="Sign-in" fields={[
        { label: 'Protocol', value: view.protocol ? PROTOCOL[view.protocol] : 'Not configured' },
        { label: 'Issuer', value: view.issuer ?? 'Not set' },
        { label: 'Client ID', value: view.clientId ? <CopyableId value={view.clientId} label="client ID" /> : 'Not set' },
        { label: 'Bootstrap admin group', value: view.bootstrapAdminGroup ?? 'Not set' },
        { label: 'Last sign-in', value: when(view.lastLoginAt) },
        { label: 'Last SCIM sync', value: when(view.lastScimAt) },
        { label: 'SCIM base URL', value: view.scimBaseUrl ? <CopyableId value={view.scimBaseUrl} label="SCIM base URL" /> : view.scimEnabled ? 'Not set' : 'SCIM is off' },
      ]} />
      <DetailPanel title="Health checks" fields={view.checks.map(({ check, status }) => ({ label: CHECK_LABELS[check], value: <CheckBadge status={status} /> }))} />
      <section aria-label="SCIM tokens">
        <h2>SCIM tokens</h2>
        {tokens === null
          ? <p>SCIM is off for this install, so there are no tokens to manage. People and groups arrive by SCIM once it is turned on in the install values.</p>
          : <>
            <p className="ag-home-muted">Your identity provider&apos;s SCIM client uses a token to send people and groups. A token is shown once, when it is generated.</p>
            {tokens.kind === 'ok'
              ? <ScimTokens tokens={tokens.data} canManage={can(session, CAPABILITY)} />
              : <OutcomeState outcome={tokens} capability={CAPABILITY} retryHref={RETRY} />}
          </>}
      </section>
    </>
  );
}
