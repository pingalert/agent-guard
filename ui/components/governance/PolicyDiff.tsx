/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// a structured overlay diff (GET /v1/policy/versions/{a}/diff/{b}, GET /v1/policy/drafts/{id}/diff)
// as added, removed and changed lists, with the one-line summary. A mark and a word label every list, so
// colour is never the only signal.
import { isObj } from '../../lib/api/gov';
import type { DiffSection, PolicyDiff } from '../../lib/api/policy';
import { Alert } from '../ui/States';

const PROPERTY_LABEL: Readonly<Record<string, string>> = {
  capabilities: 'Allowed capabilities', deny_capabilities: 'Denied capabilities', deny_agent_capabilities: 'Denied per agent', pre_approvals: 'Pre-approvals',
};

/** A list item or scalar on one line: "capability: kb.search · max_risk: medium · principal_types: agent, user". */
export function describeItem(v: unknown): string {
  if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (Array.isArray(v)) return v.map(describeItem).join(', ');
  if (isObj(v)) return Object.entries(v).map(([k, x]) => `${k}: ${describeItem(x)}`).join(' · ');
  return '—';
}

function Section({ s }: { s: DiffSection }) {
  const keyText = (k: unknown) => (k === null || k === undefined ? '' : describeItem(k));
  return <div className="diff-section" data-property={s.property}>
    <h4>{PROPERTY_LABEL[s.property] ?? s.property}</h4>
    <ul className="diff-list">
      {s.added.map((a, i) => <li key={`a${i}`} className="diff-added"><span className="diff-mark">Added</span> <span className="mono">{describeItem(a)}</span></li>)}
      {s.removed.map((a, i) => <li key={`r${i}`} className="diff-removed"><span className="diff-mark">Removed</span> <span className="mono">{describeItem(a)}</span></li>)}
      {s.changed.map((c, i) => <li key={`c${i}`} className="diff-changed"><span className="diff-mark">Changed</span>{' '}
        {keyText(c.key) ? <span className="mono">{keyText(c.key)}</span> : null}
        <span className="cell-sub mono">from {describeItem(c.from)}</span><span className="cell-sub mono">to {describeItem(c.to)}</span></li>)}
    </ul>
  </div>;
}

export function DiffView({ diff, fromLabel, toLabel }: { diff: PolicyDiff; fromLabel: string; toLabel: string }) {
  return <div className="stack-tight" data-testid="policy-diff">
    <p className="rule-line"><strong>{fromLabel}</strong> to <strong>{toLabel}</strong>: {diff.summary || (diff.identical ? 'no changes' : '—')}</p>
    {diff.from.signature_status && diff.from.signature_status !== 'verified'
      ? <Alert tone="warning">{fromLabel} failed verification ({diff.from.signature_status}): its stored content or signature does not match what was published. Treat this comparison with care, and tell the approver.</Alert> : null}
    {diff.to.signature_status && diff.to.signature_status !== 'verified'
      ? <Alert tone="warning">{toLabel} failed verification ({diff.to.signature_status}).</Alert> : null}
    {diff.template_changed ? <Alert tone="info">The template changed between these two (its Rego code is not the same).</Alert> : null}
    {diff.identical && !diff.template_changed ? <p className="muted">No differences.</p> : null}
    {diff.sections.map((s) => <Section key={s.property} s={s} />)}
  </div>;
}
