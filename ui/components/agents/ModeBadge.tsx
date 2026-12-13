/** @jsxImportSource react */
// The pragma above pins this file to React's own JSX runtime. Without it,
// Playwright's test transform (playwright/lib/transform) forces every .tsx
// file it compiles to use its own "playwright/jsx-runtime" (built for ARIA
// snapshot fixtures), which produces non-React element objects and breaks
// react-dom/server rendering in ui/e2e/coverage-badge.spec.ts.
import type { CoverageBadgeV1 } from '../../lib/coverage/mapping';

const LABELS: Record<CoverageBadgeV1['mode_label'], string> = {
  observe: 'Observe',
  enforce: 'Enforce',
  unknown: 'Unknown',
};

/** Renders the agent's control mode. */
export function ModeBadge({ mode_label }: { mode_label: CoverageBadgeV1['mode_label'] }) {
  return (
    <span className={`mode-badge mode-badge--${mode_label}`} data-mode-label={mode_label}>
      {LABELS[mode_label]}
    </span>
  );
}
