/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
import { mapCoverage } from '../../lib/coverage/mapping';
import type { AgentCoverageInput, CoverageBadgeV1 } from '../../lib/coverage/mapping';
import { ModeBadge } from './ModeBadge';

// Reviewed copy: these strings never use the forbidden claim-boundary wording;
// tests/coverage/badge-mapping.test.tsx renders every registry value and checks.
const STATUS_COPY: Record<CoverageBadgeV1['status'], string> = {
  covered: 'Registered agent coverage.',
  output_only: "Output-only observation. This platform does not operate or control the vendor's agent.",
  not_covered: 'Not covered. This agent was discovered, not registered, and is not mediated.',
  unknown: 'Coverage unknown. The registry did not report a recognized mode.',
};

/**
 * Per-agent coverage percentage and mode badge. Registered
 * agents only; never implies hosted control for SaaS vendors. Coverage
 * percent and status are derived from the registry's public fields via
 * `mapCoverage` and fail closed on unknown or missing values.
 */
export function CoverageBadge({ agent }: { agent: AgentCoverageInput }) {
  const badge = mapCoverage(agent);
  const percentText = badge.coverage_percent === null ? '—' : `${badge.coverage_percent}%`;

  return (
    <div
      className="coverage-badge"
      data-status={badge.status}
      data-attachment-mode={badge.attachment_mode || 'unknown'}
    >
      <span className="coverage-badge__percent">{percentText}</span>
      <ModeBadge mode_label={badge.mode_label} />
      <p className="coverage-badge__copy">{STATUS_COPY[badge.status]}</p>
    </div>
  );
}
