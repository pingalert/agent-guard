/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
import { DataTable } from '../ui/DataTable';
import { EmptyState } from '../ui/States';
import type { A2ACoverageV1 } from '../../lib/api/a2a';

const STATUS_COPY: Record<A2ACoverageV1['status'], string> = {
  enforced: 'Every live peer call reaches an enforce-mode agent through the gateway.',
  partial: 'Some live peer calls reach observe-mode or unverified agents; only enforce-mode hops are counted.',
  observe_only: 'Live peer calls reach observe-mode agents only; the gateway still checks every hop.',
  none: 'No live peer calls.',
  unknown: 'Coverage unknown. The A2A coverage response could not be verified.',
};

const MODE_COPY: Record<A2ACoverageV1['mode_label'], string> = {
  enforce: 'Enforce', observe: 'Observe', mixed: 'Enforce + observe', none: 'None', unknown: 'Unknown',
};

/**
 * A2A observe/enforce coverage badge (DoD). Renders only the
 * verified model from toA2ACoverage; an unverifiable response shows
 * 'unknown' and no percent, never an inflated number.
 */
export function CoverageBadge({ coverage }: { coverage: A2ACoverageV1 }) {
  const percentText = coverage.enforce_percent === null ? '—' : `${coverage.enforce_percent}%`;
  // the summary (percent, mode, copy) above a table of live peer calls.
  return (
    <div className="a2a-coverage-badge" data-status={coverage.status} data-enforce={coverage.enforce} data-observe={coverage.observe}
      data-unknown={coverage.unknown}>
      <div className="panel a2a-coverage-summary">
        <span className="a2a-coverage-badge__percent">{percentText}</span>
        <span className="a2a-coverage-badge__mode badge badge-info" data-mode-label={coverage.mode_label}>{MODE_COPY[coverage.mode_label]}</span>
        <p className="a2a-coverage-badge__copy">{STATUS_COPY[coverage.status]}</p>
      </div>
      {coverage.status === 'unknown' ? null : (
        <DataTable label="Live peer calls" rows={coverage.items} rowKey={(hop) => hop.peer_call_id}
          rowClassName={() => 'a2a-coverage-row'} rowAttrs={(hop) => ({ 'data-row-mode': hop.mode, 'data-trust-tier': hop.trust_tier, 'data-a2a-row': 'true' })}
          empty={<EmptyState title="No live peer calls">No agent-to-agent call has been recorded yet.</EmptyState>}
          columns={[
            { key: 'capability', header: 'Capability', cell: (hop) => <code>{hop.capability}</code> },
            { key: 'environment', header: 'Environment', cell: (hop) => hop.environment },
            { key: 'tier', header: 'Trust tier', cell: (hop) => hop.trust_tier },
            { key: 'depth', header: 'Depth', cell: (hop) => `depth ${hop.chain_depth}` },
            { key: 'mode', header: 'Mode', cell: (hop) => <span className={`mode-badge mode-badge--${hop.mode}`}>{hop.mode}</span> },
            { key: 'coverage', header: 'Coverage', align: 'end', cell: (hop) => hop.coverage_percent === null ? '—' : `${hop.coverage_percent}%` },
          ]} />
      )}
    </div>
  );
}
