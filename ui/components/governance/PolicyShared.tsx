/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// the small pieces the Policy Studio pages share: a shortened digest, the signature and draft
// state badges, and the overlay rendered as tables. No hooks, so server pages use them directly.
import { Badge, type BadgeTone } from '../ui/Badge';
import { DataTable } from '../ui/DataTable';
import { shortDigest, SIGNATURE_COPY, who, type Overlay } from '../../lib/api/policy';
import { ShortId } from './shared';

export function Digest({ value }: { value: string }) {
  return value ? <code className="hover-hint" title={value}>{shortDigest(value)}</code> : <span className="muted">—</span>;
}

/** verified is good; anything else is a warning with a plain sentence (an unknown value is neutral). */
export function SignatureStatus({ status }: { status: string }) {
  if (!status) return <span className="muted">Not checked in this list</span>;
  if (status === 'verified') return <span><Badge tone="success" data-state={status}>Verified</Badge> <span className="muted small">{SIGNATURE_COPY.verified}</span></span>;
  const known = status in SIGNATURE_COPY;
  return <span><Badge tone={known ? 'warning' : 'neutral'} data-state={status}>{status.replace(/_/g, ' ')}</Badge>{' '}
    <span className="muted small">{known ? SIGNATURE_COPY[status] : 'This signature status is not one this page knows.'}</span></span>;
}

const DRAFT_TONES: Readonly<Record<string, BadgeTone>> = { draft: 'info', proposed: 'warning', published: 'success' };

export function DraftState({ state }: { state: string }) {
  const label = state === 'draft' ? 'Draft' : state === 'proposed' ? 'Proposed' : state === 'published' ? 'Published' : state;
  return <Badge tone={DRAFT_TONES[state] ?? 'neutral'} data-state={state}>{label}</Badge>;
}

/** The overlay in words: allowed capabilities, explicit denies, capped pre-approvals. */
export function OverlayView({ overlay }: { overlay: Overlay }) {
  return <div className="stack" data-testid="overlay-view">
    <div>
      <h3>Allowed capabilities</h3>
      <p className="muted small">A tool call is allowed only when a rule here names its capability, the caller type, the environment and a risk no higher than the rule's. Everything else is denied.</p>
      <DataTable label="Allowed capabilities" rows={overlay.capabilities} rowKey={(r, i) => `${r.capability}-${i}`}
        empty={<p className="muted">No capability is allowed: every tool call is denied.</p>}
        columns={[
          { key: 'capability', header: 'Capability', cell: (r) => <code>{r.capability}</code> },
          { key: 'who', header: 'Who may call', cell: (r) => who(r.principal_types) },
          { key: 'risk', header: 'Highest risk', cell: (r) => r.max_risk || '—' },
          { key: 'env', header: 'Environments', cell: (r) => r.environments.length > 0 ? r.environments.join(', ') : <span className="muted">Every environment</span> },
        ]} />
    </div>
    <div>
      <h3>Explicit denies</h3>
      <p className="muted small">Denied for everyone, even when a rule above allows them.</p>
      {overlay.deny_capabilities.length === 0 && overlay.deny_agent_capabilities.length === 0 ? <p className="muted">No explicit denies.</p> : null}
      {overlay.deny_capabilities.length > 0 ? <ul className="plain-list" aria-label="Denied capabilities">
        {overlay.deny_capabilities.map((c) => <li key={c}><code>{c}</code> <span className="muted small">for every caller</span></li>)}</ul> : null}
      {overlay.deny_agent_capabilities.length > 0 ? <DataTable label="Denied per agent" rows={overlay.deny_agent_capabilities} rowKey={(r, i) => `${r.agent_id}-${r.capability}-${i}`}
        columns={[
          { key: 'agent', header: 'Agent', cell: (r) => <ShortId id={r.agent_id} /> },
          { key: 'capability', header: 'Denied capability', cell: (r) => <code>{r.capability}</code> },
        ]} /> : null}
    </div>
    <div>
      <h3>Pre-approvals</h3>
      <p className="muted small">Calls an agent may make without waiting for a person, up to a daily cap. They allow nothing by themselves: the capability must also be allowed above.</p>
      <DataTable label="Pre-approvals" rows={overlay.pre_approvals} rowKey={(r, i) => `${r.agent_id}-${r.capability}-${i}`}
        empty={<p className="muted">No pre-approvals.</p>}
        columns={[
          { key: 'agent', header: 'Agent', cell: (r) => <ShortId id={r.agent_id} /> },
          { key: 'capability', header: 'Capability', cell: (r) => <code>{r.capability}</code> },
          { key: 'cap', header: 'Calls per day', cell: (r) => <span className="mono">{r.max_per_day}</span> },
        ]} />
    </div>
  </div>;
}
