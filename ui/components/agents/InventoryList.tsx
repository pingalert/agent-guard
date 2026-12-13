/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required
// (Playwright's own jsx transform, exercised by ui/e2e/inventory.spec.ts).
//
// Origin-honest agent estate list. Reuses, and never forks,
// ui/components/agents/CoverageBadge.tsx for the coverage
// percent / mode badge column.
import { CoverageBadge } from './CoverageBadge';
import { CopyAgentId } from './CopyAgentId';
import { AgentActions } from './AgentActions';
import { AddVersion } from './AgentRegister';
import type { InventoryRowV1 } from '../../lib/api/agents';
import { DataTable } from '../ui/DataTable';
import { EmptyState } from '../ui/States';
import { vendorForKind } from '../../lib/api/vendors';

const ORIGIN_LABELS: Record<InventoryRowV1['origin'], string> = {
  hosted: 'Hosted',
  attached: 'Attached',
  protocol: 'Protocol',
  external: 'External',
  discovered: 'Discovered',
  shadow: 'Shadow',
  unknown: 'Unknown',
};

const OBSERVE_ONLY_COPY: Record<string, string> = {
  discovered: 'Discovered, not registered. Observe only.',
  shadow: 'Shadow IT / unmanaged SaaS agent. Observe only.',
  unknown: 'Origin not recognized. Observe only.',
};

/**
 * Renders the agent estate inventory table. Discovered, shadow, and any
 * unrecognized-origin row are observe-only *structurally*: this component
 * renders solely from `row.available_actions`
 * (already fail-closed by ui/lib/api/agents.ts `toInventoryRow`) and never
 * re-derives actions itself. When a row carries no actions, no execute element is placed in the DOM at all -- a plain-text notice is
 * rendered in its place instead. This is a structural absence, not a
 * CSS-hidden control: there is no button element to reveal.
 */
export function InventoryList({ rows }: { rows: InventoryRowV1[] }) {
  // the shared DataTable (a card list at phone width); same columns, row attributes and cells.
  return (
    <DataTable label="Agent estate inventory" rows={rows} rowKey={(row) => row.agent_id || row.name}
      rowAttrs={(row) => ({ 'data-origin': row.origin, 'data-vendor': row.vendor ?? undefined })}
      empty={<EmptyState title="No agents yet">Register or attach an agent to see it here.</EmptyState>}
      columns={[
        { key: 'name', header: 'Name', cell: (row) => <span><span className="cell-primary">{row.name || row.agent_id || '—'}</span>
          {row.agent_id && row.available_actions.length > 0 ? <CopyAgentId id={row.agent_id} /> : null}
          {row.region || row.account ? <span className="cell-sub" data-testid="row-location">{[row.region && `Region ${row.region}`, row.account && `Account ${row.account}`].filter(Boolean).join(' · ')}</span> : null}</span> },
        { key: 'origin', header: 'Origin', cell: (row) => <span className={`origin-badge origin-badge--${row.origin}`} data-origin={row.origin}>{ORIGIN_LABELS[row.origin]}</span> },
        { key: 'source', header: 'Source', cell: (row) => {
          const v = vendorForKind(row.source_kind);
          if (v) return <span className="vendor-badge" data-vendor={v.vendor}>{v.label}</span>;
          return row.source_kind ? <span className="muted small">{row.source_kind}</span> : '—';
        } },
        { key: 'mode', header: 'Attachment mode', cell: (row) => row.attachment_mode || '—' },
        { key: 'coverage', header: 'Coverage', cell: (row) => <CoverageBadge agent={row.coverage_input} /> },
        { key: 'actions', header: 'Actions', testId: 'actions', cell: (row) => <>
          {/* Execute works (AgentActions); still rendered only for the row's actions. */}
          <AgentActions agentId={row.agent_id} actions={row.available_actions} ids={row.action_ids} />
          {/* add a version to a registered (mediated) agent. */}
          {row.available_actions.length > 0 && row.agent_id ? <AddVersion agentId={row.agent_id} name={row.name} latestOrdinal={row.action_ids?.version_ordinal ?? null} /> : null}
          {row.available_actions.length === 0 ? <span className="observe-only-copy">{OBSERVE_ONLY_COPY[row.origin]}</span> : null}
        </> },
      ]} />
  );
}
