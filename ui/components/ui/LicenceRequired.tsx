/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// Editions: the one panel every enterprise route's 403 enterprise_licence_required renders as.
import { Alert } from './States';
import { FEATURES } from '../../lib/api/edition';

export function LicenceRequired({ feature }: { feature: string }) {
  const known = FEATURES.find((f) => f.id === feature);
  return <Alert tone="info" data-testid="licence-required" title="Enterprise feature — licence required"
    actions={<a className="btn btn-secondary btn-sm" href="/operator/edition">View edition</a>}>
    {known ? <span>{known.label}. </span> : null}This needs an enterprise licence (feature: <code>{feature}</code>). This workspace is not licensed for it.
  </Alert>;
}
