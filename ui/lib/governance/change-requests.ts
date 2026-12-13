// the maker-checker change-request kinds as the control API defines them
// (internal/modules/governance/sod: matrix.go role pairs, service.go validatePayload field
// specs). The UI uses this to build the exact payload for a kind and to say which roles may
// make and check it; the server re-checks both (403 conflicting_roles, 403 self_approval) and
// the OPA maker_checker policy re-checks every decision.

export type FieldKind = 'uuid' | 'text' | 'reason' | 'int' | 'bool' | 'time' | 'sha256' | 'select' | 'fixed';
export type PayloadField = { key: string; label: string; kind: FieldKind; options?: readonly string[]; help?: string; value?: string };
export type KindSpec = {
  kind: string;
  label: string;
  makers: readonly string[];
  checkers: readonly string[];
  /** Roles that may check only beyond the break-glass renewal cap (break_glass). */
  beyondCap: readonly string[];
  execution: string;
  fields: readonly PayloadField[];
  renewal?: boolean;
};

const KILL_SCOPES = ['agent_version', 'agent', 'tool', 'purpose', 'tenant'] as const;

export const CHANGE_KINDS: readonly KindSpec[] = [
  { kind: 'policy_change', label: 'Policy change (tool high-consequence flag)', makers: ['admin', 'operator'], checkers: ['change-approver'], beyondCap: [],
    execution: 'Executed on approval: the tool version\'s high-consequence flag is written (target tool_high_consequence). The second target, policy_overlay, publishes a signed policy version; it is proposed from the Policy Studio, which builds its payload.',
    fields: [
      { key: 'target', label: 'Target', kind: 'fixed', value: 'tool_high_consequence' },
      { key: 'tool_name', label: 'Tool name', kind: 'text', help: 'A registered dotted tool name, e.g. payments.refund.' },
      { key: 'tool_version', label: 'Tool version', kind: 'int' },
      { key: 'high_consequence', label: 'High consequence', kind: 'bool' },
    ] },
  { kind: 'break_glass', label: 'Break-glass grant', makers: ['operator'], checkers: ['change-approver'], beyondCap: ['security-lead'],
    execution: 'Recorded on approval; past the renewal cap only a security lead may approve.',
    renewal: true,
    fields: [
      { key: 'target_type', label: 'Target type', kind: 'select', options: ['agent', 'agent_version', 'tool'] },
      { key: 'target_id', label: 'Target id', kind: 'uuid' },
      { key: 'reason', label: 'Reason', kind: 'reason' },
      { key: 'expires_at', label: 'Expires at (UTC)', kind: 'time', help: 'At most 7 days from now.' },
    ] },
  { kind: 'entitlement_prod', label: 'Production entitlement', makers: ['admin'], checkers: ['change-approver'], beyondCap: [],
    execution: 'Recorded on approval (evidence only).',
    fields: [
      { key: 'pack', label: 'Pack', kind: 'text', help: 'A pack id, e.g. agp.marketplace.' },
      { key: 'enabled', label: 'Enabled', kind: 'bool' },
      { key: 'environment', label: 'Environment', kind: 'select', options: ['prod-saas', 'dedicated', 'hybrid-control'] },
    ] },
  { kind: 'kill_recovery', label: 'Kill recovery', makers: ['operator'], checkers: ['change-approver'], beyondCap: [],
    execution: 'Executed on approval by the demo worker: the kill is re-enabled (execution failed when it cannot be).',
    fields: [
      { key: 'kill_id', label: 'Kill id', kind: 'uuid' },
      { key: 'scope', label: 'Scope', kind: 'select', options: KILL_SCOPES },
      { key: 'scope_id', label: 'Scope id', kind: 'text' },
    ] },
  { kind: 'audit_admin', label: 'Audit administration', makers: ['admin'], checkers: ['change-approver'], beyondCap: [],
    execution: 'Recorded on approval (evidence only).',
    fields: [
      { key: 'action', label: 'Action', kind: 'select', options: ['retention_change', 'legal_hold_release', 'archive_export'] },
      { key: 'target', label: 'Target', kind: 'text', help: 'Lowercase letters, digits, dots, dashes or underscores.' },
    ] },
  { kind: 'tool_classification', label: 'Tool classification (risk class of a held tool version)', makers: ['admin', 'operator', 'agent-owner'], checkers: ['change-approver'], beyondCap: [],
    execution: 'Executed on approval: the held tool version\'s declared class is recorded as approved and the Tool Gateway stops reading it as high and irreversible. Filed only for a version that is held and declares exactly this class (412 classification_not_pending otherwise); the version\'s author never approves it (self_approval).',
    fields: [
      { key: 'tool_name', label: 'Tool name', kind: 'text', help: 'A registered dotted tool name, e.g. repo.read_file.' },
      { key: 'tool_version', label: 'Tool version', kind: 'int' },
      { key: 'base_risk', label: 'Base risk', kind: 'select', options: ['low', 'medium', 'high'] },
      { key: 'reversibility', label: 'Reversibility', kind: 'select', options: ['reversible', 'compensable', 'irreversible'] },
    ] },
];

export const CHANGE_STATES = ['pending', 'approved', 'rejected', 'expired'] as const;

export function kindSpec(kind: string): KindSpec | undefined {
  return CHANGE_KINDS.find((k) => k.kind === kind);
}

/** The heading of a request: a policy_change aimed at policy_overlay is a published or rolled-back version, not the tool flag. */
export function kindLabel(kind: string, payload?: unknown): string {
  if (kind === 'policy_change' && payload && typeof payload === 'object' && !Array.isArray(payload) && (payload as Record<string, unknown>).target === 'policy_overlay') {
    const action = (payload as Record<string, unknown>).action;
    return `Policy overlay change (${action === 'rollback' ? 'rollback' : action === 'publish' ? 'publish' : 'publish or rollback'})`;
  }
  return kindSpec(kind)?.label ?? '';
}

/** "Makers: admin, operator · Checkers: change-approver (beyond the cap: security-lead)". */
export function rolePairText(spec: KindSpec): string {
  const beyond = spec.beyondCap.length ? ` (beyond the renewal cap: ${spec.beyondCap.join(', ')})` : '';
  return `Makers: ${spec.makers.join(', ')} · Checkers: ${spec.checkers.join(', ')}${beyond}. The checker is never the maker.`;
}

/** Builds the kind's exact payload from form values; returns an error line instead when a value is malformed. */
export function buildPayload(spec: KindSpec, values: Readonly<Record<string, string>>, toUtc: (v: string) => string): { payload: Record<string, unknown> } | { error: string } {
  const payload: Record<string, unknown> = {};
  for (const field of spec.fields) {
    const raw = (field.kind === 'fixed' ? field.value ?? '' : values[field.key] ?? '').trim();
    switch (field.kind) {
      case 'int': {
        const n = Number(raw);
        if (!Number.isInteger(n) || n < 1) return { error: `${field.label} must be a whole number of at least 1.` };
        payload[field.key] = n;
        break;
      }
      case 'bool':
        if (raw !== 'true' && raw !== 'false') return { error: `Choose ${field.label.toLowerCase()}.` };
        payload[field.key] = raw === 'true';
        break;
      case 'time': {
        const at = toUtc(raw);
        if (!at) return { error: `${field.label} is required.` };
        payload[field.key] = at;
        break;
      }
      case 'uuid':
        if (!/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(raw)) return { error: `${field.label} must be an id (UUID).` };
        payload[field.key] = raw.toLowerCase();
        break;
      case 'sha256':
        if (!/^[0-9a-f]{64}$/.test(raw)) return { error: `${field.label} must be 64 lowercase hex characters.` };
        payload[field.key] = raw;
        break;
      default:
        if (!raw) return { error: `${field.label} is required.` };
        payload[field.key] = raw;
    }
  }
  return { payload };
}

/** One line of a payload shown in words: the label, the value, the full value on hover and an optional link. */
export type PayloadRow = { label: string; value: string; full?: string; href?: string };

const digest = (v: unknown): { value: string; full?: string } => {
  const s = typeof v === 'string' ? v : '';
  return s.length > 16 ? { value: `${s.slice(0, 12)}…`, full: s } : { value: s || '—' };
};
const word = (v: unknown): string => (typeof v === 'string' || typeof v === 'number' ? String(v) : '—');

/**
 * The second policy_change target, policy_overlay (a Policy Studio draft published or rolled back as a signed
 * version): its fields as rows, with the draft linked so the approver reaches the diff. Null for any other payload.
 * The digests are 64 hex without the sha256: prefix.
 */
export function policyOverlayRows(payload: unknown): PayloadRow[] | null {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
  const p = payload as Record<string, unknown>;
  if (p.target !== 'policy_overlay') return null;
  const draft = typeof p.draft_id === 'string' ? p.draft_id : '';
  const rows: PayloadRow[] = [
    { label: 'Target', value: 'policy_overlay' },
    { label: 'Action', value: p.action === 'rollback' ? 'rollback (republish an earlier version)' : p.action === 'publish' ? 'publish (a new version)' : word(p.action) },
    { label: 'Template', value: word(p.template_id) },
    { label: 'Template digest', ...digest(p.template_digest) },
    { label: 'Content digest', ...digest(p.content_digest) },
    { label: 'Based on version', value: p.base_version === 0 ? '0 (the platform default)' : word(p.base_version) },
  ];
  if (p.action === 'rollback' || (typeof p.source_version === 'number' && p.source_version > 0)) rows.push({ label: 'Source version', value: word(p.source_version) });
  rows.push({ label: 'Summary', value: word(p.summary) });
  if (draft) rows.push({ label: 'Draft and diff', value: 'Open the draft', href: `/governance/policy/draft?draft=${encodeURIComponent(draft)}`, full: draft });
  return rows;
}

/**
 * A tool_classification request in words: the tool version and the class its author declared, which is all the
 * approver sees (a change approver cannot read the tool registry). Null for any other payload.
 */
export function toolClassificationRows(payload: unknown): PayloadRow[] | null {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
  const p = payload as Record<string, unknown>;
  if (typeof p.tool_name !== 'string' || typeof p.tool_version !== 'number') return null;
  return [
    { label: 'Tool', value: p.tool_name },
    { label: 'Version', value: word(p.tool_version) },
    { label: 'Declared base risk', value: word(p.base_risk) },
    { label: 'Declared reversibility', value: word(p.reversibility) },
  ];
}
