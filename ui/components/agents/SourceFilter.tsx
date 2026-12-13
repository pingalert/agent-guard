/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// Cross-vendor inventory: filter the estate by source (all, AWS, Google, other connectors, own registry)
// through a plain ?source= link, so the filter works with no client script.
import type { InventoryRowV1 } from '../../lib/api/agents';

const SOURCES = ['all', 'aws', 'google', 'other', 'registry'] as const;
export type Source = (typeof SOURCES)[number];
const LABELS: Record<Source, string> = { all: 'All', aws: 'AWS', google: 'Google', other: 'Other connectors', registry: 'Registry' };

export function sourceParam(params: Record<string, string | string[] | undefined>): Source {
  const raw = Array.isArray(params.source) ? params.source[0] : params.source;
  return (SOURCES as readonly string[]).includes(raw ?? '') ? (raw as Source) : 'all';
}

export function sourceOf(row: InventoryRowV1): Exclude<Source, 'all'> {
  if (row.vendor) return row.vendor;
  return row.source_kind ? 'other' : 'registry';
}

export function filterBySource(rows: InventoryRowV1[], source: Source): InventoryRowV1[] {
  return source === 'all' ? rows : rows.filter((row) => sourceOf(row) === source);
}

export function SourceFilter({ rows, active }: { rows: InventoryRowV1[]; active: Source }) {
  const count = (s: Source) => (s === 'all' ? rows.length : rows.filter((r) => sourceOf(r) === s).length);
  return <nav className="source-filter" aria-label="Filter by source" data-testid="source-filter">
    <span className="muted">Source</span>
    {SOURCES.map((s) => <a key={s} href={s === 'all' ? '/agents/inventory' : `/agents/inventory?source=${s}`} aria-current={active === s ? 'true' : undefined} data-source={s}>
      {LABELS[s]} ({count(s)})</a>)}
  </nav>;
}
