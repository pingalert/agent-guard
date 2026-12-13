/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// Editions: the small header badge (OSS / Enterprise / Enterprise (grace) / Enterprise (development)), a link to the Edition page.
import { Badge } from '../ui/Badge';
import { editionBadge, type EditionView } from '../../lib/api/edition';

export function EditionBadge({ edition }: { edition: EditionView }) {
  const badge = editionBadge(edition);
  return <p className="rail-identity-meta">Edition <a href="/operator/edition" data-testid="edition-badge"><Badge tone={badge.tone}>{badge.label}</Badge></a></p>;
}
