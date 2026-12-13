/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// Editions: what GET /v1/edition says, as a page body: edition and status, licensee, validity,
// the development-licence banner and the ten features as Enabled / Locked (enterprise).
import type { EditionResult } from '../../lib/api/edition';
import { editionBadge } from '../../lib/api/edition';
import { utc } from '../../lib/api/gov';
import { Badge } from '../ui/Badge';
import { Panel } from '../ui/PageHeader';
import { Alert, ErrorState } from '../ui/States';

const STATUS_COPY: Record<string, string> = {
  oss: 'Open-source edition. Enterprise features are locked.',
  active: 'The licence is valid.',
  grace: 'The licence has expired and is in its grace period. Renew it before the grace period ends.',
  expired: 'The licence has expired. Enterprise features are locked.',
  not_yet_valid: 'The licence is not valid yet.',
  invalid: 'The licence is invalid. Enterprise features are locked.',
};

const Row = ({ label, children }: { label: string; children: React.ReactNode }) => <div className="kv-row"><dt>{label}</dt><dd>{children}</dd></div>;

export function EditionPanel({ result }: { result: Exclude<EditionResult, { status: 'unauthorized' }> }) {
  if (result.status === 'not_available') return <Alert tone="neutral" data-testid="edition-not-available">Edition information is not available on this build.</Alert>;
  if (result.status === 'unavailable') return <ErrorState title="Connection interrupted" retryHref="/operator/edition" retryLabel="Retry connection"><p>The edition could not be read right now.</p></ErrorState>;
  const e = result.edition;
  const badge = editionBadge(e);
  const enterprise = e.edition === 'enterprise';
  return <div className="stack" data-testid="edition-page" data-edition={e.edition} data-status={e.status}>
    {enterprise && e.trust === 'development' ? <Alert tone="warning" data-testid="dev-licence-banner" title="Development licence">
      This workspace runs on a development licence. It is for evaluation and demos only, not for production use.</Alert> : null}
    <Panel title="Licence">
      <dl className="kv-list">
        <Row label="Edition"><Badge tone={badge.tone} data-testid="edition-status-badge">{badge.label}</Badge></Row>
        <Row label="Status"><span data-testid="edition-status">{e.status}</span> <span className="muted">{STATUS_COPY[e.status]}</span></Row>
        {e.status === 'invalid' && e.reason ? <Row label="Reason">{e.reason}</Row> : null}
        {enterprise ? <>
          <Row label="Licensee">{e.licensee || '—'}</Row>
          <Row label="Licence id"><code>{e.licenceId || '—'}</code></Row>
          <Row label="Trust">{e.trust ?? '—'}</Row>
          <Row label="Valid from">{e.notBefore ? utc(e.notBefore) : '—'}</Row>
          <Row label="Expires">{e.expiresAt ? utc(e.expiresAt) : '—'}</Row>
          <Row label="Grace until">{e.graceUntil ? utc(e.graceUntil) : '—'}</Row>
          <Row label="Tenant limit">{e.maxTenants === null ? '—' : e.maxTenants === 0 ? 'Unlimited' : e.maxTenants}</Row>
        </> : null}
      </dl>
    </Panel>
    <Panel title="Features" description="Enterprise features unlock with a licence; a locked feature answers 403 until then.">
      <ul className="check-list" data-testid="edition-features">
        {e.features.map((f) => <li key={f.id} data-feature={f.id} data-enabled={String(f.enabled)}>
          {f.enabled ? <Badge tone="success">Enabled</Badge> : <Badge tone="neutral">Locked (enterprise)</Badge>}
          <strong>{f.label}</strong> <span className="muted">{f.description}</span> <code className="small">{f.id}</code>
        </li>)}
      </ul>
    </Panel>
  </div>;
}
