import { EmptyState, ErrorState } from '../../design';
import { setupStatus } from '../../lib/api/calls';
import { request } from '../../lib/api/request';
import { signInUrl } from '../../lib/session/return-path';
import '../shell.css';

const LABELS = new Map([
  ['issuer_discovery', 'Identity provider discovery'], ['groups_claim', 'Groups claim'],
  ['bootstrap_group', 'Bootstrap admin group'], ['scim_sync', 'SCIM sync'],
]);

function SetupActions() {
  return <div className="ag-setup-actions">
    <a className="ag-button" href="/setup-incomplete">Check again</a>
    <a className="ag-button" href={signInUrl('/')}>Sign in</a>
  </div>;
}

export default async function SetupIncomplete() {
  const outcome = await request(setupStatus, {}, { passive: true });
  if (outcome.kind !== 'ok' || !outcome.data || !Array.isArray(outcome.data.checks)) return <main className="ag-main ag-setup">
    <ErrorState variant="retry" />
    <SetupActions />
  </main>;
  if (outcome.data.state === 'ok') return <main className="ag-main ag-setup">
    <EmptyState title="Setup is complete" action={{ label: 'Sign in', href: signInUrl('/') }} />
  </main>;
  return <main className="ag-main ag-setup">
    <h1>Setup is not complete</h1>
    {outcome.data.checks.filter(check => check.status === 'failing').map(({ check, remedy }) => {
      const label = LABELS.get(check);
      return label ? <section key={check}><h2>{label}</h2><p>{remedy}</p></section> : null;
    })}
    <p>A fix can take up to a minute to show.</p>
    <SetupActions />
  </main>;
}
