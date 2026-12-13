/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// propose a change request (POST /v1/change-requests {kind, payload, renewal_of?}) and
// decide one (POST /v1/change-requests/{id}/approve|reject, empty body). The forms say whether the
// signed-in role is a maker or checker for the kind but do not block a mismatch: the server's
// answer (403 conflicting_roles, 403 self_approval, 412 break_glass_renewal_cap) is shown inline
// in words, so the separation-of-duties rules are visible in the demo.
import { createContext, Fragment, useContext, useState, type FormEvent, type ReactNode } from 'react';
import { fromUtcInput, govWrite, text, utc, utcInputIn, type Json } from '../../lib/api/gov';
import { buildPayload, CHANGE_KINDS, kindSpec, rolePairText, toolClassificationRows, type PayloadField } from '../../lib/governance/change-requests';
import { CHANGE_REQUEST_READ_CAPABILITIES } from '../../lib/access';
import { useAccess } from '../access';
import { Button } from '../ui/Button';
import { FormActions, FormGrid, SelectField, TextAreaField, TextField } from '../ui/Form';
import { Alert } from '../ui/States';
import { StateBadge } from '../ui/Badge';
import { OutcomeAlert, useAction, Who } from './shared';

// The decision's answer, kept so the detail panel shows the decided state without a reload.
const DecidedContext = createContext<{ decided: Json | null; setDecided: (b: Json) => void }>({ decided: null, setDecided: () => undefined });

export function DecisionProvider({ children }: { children: ReactNode }) {
  const [decided, setDecided] = useState<Json | null>(null);
  return <DecidedContext.Provider value={{ decided, setDecided }}>{children}</DecidedContext.Provider>;
}

/**
 * The state, checker and decision rows of the detail panel: the page's values, replaced by the decision's answer once one
 * is made. The answer applies only while the page still shows the request pending: once the refreshed page has the decided
 * row, that row is newer (its execution state may have moved on since the answer).
 */
export function DecidedRows({ cr }: { cr: Json }) {
  const { decided } = useContext(DecidedContext);
  const now: Json = decided && text(cr.state) === 'pending' ? { ...cr, ...decided } : cr;
  return <>
    <dt>State</dt><dd className="button-row"><StateBadge state={text(now.state) || 'unknown'} />
      <span className="muted small">execution</span><StateBadge state={text(now.execution_state) || 'unknown'} /></dd>
    <dt>Checker</dt><dd>{now.checker_principal_id ? <><Who id={now.checker_principal_id} /> <span className="muted">as {text(now.checker_role)}</span></> : <span className="muted">Not decided</span>}</dd>
    <dt>Decided</dt><dd className="mono">{utc(now.decided_at)}</dd>
  </>;
}


/** The detail panel's rows for a tool_classification request: the tool version and the class its author declared. Nothing for any other kind. */
export function ToolClassificationPayload({ kind, payload }: { kind: string; payload: unknown }) {
  const rows = kind === 'tool_classification' ? toolClassificationRows(payload) : null;
  if (!rows) return null;
  return <dl className="meta-list" aria-label="Tool classification" data-testid="tool-classification-payload">
    {rows.map((row) => <Fragment key={row.label}><dt>{row.label}</dt><dd className="mono">{row.value}</dd></Fragment>)}
  </dl>;
}

function useReader() {
  const access = useAccess();
  const role = access?.role ?? '';
  const allowed = access === null || CHANGE_REQUEST_READ_CAPABILITIES.some((c) => access.capabilities.includes(c));
  return { access, role, allowed };
}

function defaultValue(field: PayloadField): string {
  if (field.kind === 'time') return utcInputIn(72);
  if (field.kind === 'bool') return 'true';
  if (field.kind === 'select') return field.options?.[0] ?? '';
  if (field.kind === 'int') return '1';
  return '';
}

export function CreateChangeRequest() {
  const reader = useReader();
  const action = useAction();
  const [kind, setKind] = useState(CHANGE_KINDS[0].kind);
  const spec = kindSpec(kind) ?? CHANGE_KINDS[0];
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(spec.fields.map((f) => [f.key, defaultValue(f)])));
  const [renewalOf, setRenewalOf] = useState('');
  const [problem, setProblem] = useState<string | null>(null);
  const isMaker = spec.makers.includes(reader.role);
  // auditor, security-lead and change-approver are never makers of any kind (sod matrix).
  const neverMaker = reader.role === 'auditor' || reader.role === 'security-lead' || reader.role === 'change-approver';

  function pickKind(next: string) {
    const nextSpec = kindSpec(next) ?? CHANGE_KINDS[0];
    setKind(nextSpec.kind);
    setValues(Object.fromEntries(nextSpec.fields.map((f) => [f.key, defaultValue(f)])));
    setRenewalOf('');
    setProblem(null);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const built = buildPayload(spec, values, fromUtcInput);
    if ('error' in built) { setProblem(built.error); return; }
    setProblem(null);
    const body: Record<string, unknown> = { kind: spec.kind, payload: built.payload };
    if (spec.renewal && renewalOf.trim()) body.renewal_of = renewalOf.trim();
    await action.run('Propose', () => govWrite('POST', '/v1/change-requests', 'cr-create', body),
      (b) => <>Proposed: change request <a href={`/governance/change-requests?id=${text(b.id)}#detail`}><code>{text(b.id)}</code></a> is <strong>{text(b.state)}</strong> (execution {text(b.execution_state)}). A checker decides it next.</>);
  }

  return <form className="form-panel" aria-label="Propose a change request" onSubmit={(e) => void submit(e)} data-testid="change-request-form">
    <SelectField id="cr-new-kind" label="Kind" value={kind} onChange={(e) => pickKind(e.target.value)}>
      {CHANGE_KINDS.map((k) => <option key={k.kind} value={k.kind}>{k.kind} ({k.label})</option>)}
    </SelectField>
    <p className="rule-line"><strong>Role pair.</strong> {rolePairText(spec)}</p>
    {reader.role ? <Alert tone={isMaker ? 'info' : 'warning'} data-testid="maker-hint">
      {isMaker ? `Your role (${reader.role}) may propose this kind.`
        : `Your role (${reader.role}) is not a maker for this kind; the server will refuse it with conflicting_roles.`}
    </Alert> : null}
    <FormGrid>
      {spec.fields.map((field) => {
        const id = `cr-${spec.kind}-${field.key}`;
        const set = (v: string) => setValues((prev) => ({ ...prev, [field.key]: v }));
        const value = values[field.key] ?? '';
        if (field.kind === 'fixed') return <TextField key={id} id={id} label={field.label} value={field.value ?? ''} readOnly help="Fixed for this kind." />;
        if (field.kind === 'select') return <SelectField key={id} id={id} label={field.label} value={value} onChange={(e) => set(e.target.value)} help={field.help}>
          {(field.options ?? []).map((o) => <option key={o} value={o}>{o}</option>)}</SelectField>;
        if (field.kind === 'bool') return <SelectField key={id} id={id} label={field.label} value={value} onChange={(e) => set(e.target.value)}>
          <option value="true">true</option><option value="false">false</option></SelectField>;
        if (field.kind === 'reason') return <TextAreaField key={id} id={id} label={field.label} rows={2} maxLength={1024} required value={value} onChange={(e) => set(e.target.value)} help={field.help} />;
        if (field.kind === 'time') return <TextField key={id} id={id} label={field.label} type="datetime-local" required value={value} onChange={(e) => set(e.target.value)} help={field.help} />;
        if (field.kind === 'int') return <TextField key={id} id={id} label={field.label} type="number" min={1} step={1} required value={value} onChange={(e) => set(e.target.value)} help={field.help} />;
        return <TextField key={id} id={id} label={field.label} required value={value} onChange={(e) => set(e.target.value)} help={field.help}
          className={field.kind === 'uuid' || field.kind === 'sha256' ? 'mono' : undefined} autoComplete="off" />;
      })}
      {spec.renewal ? <TextField id={`cr-${spec.kind}-renewal`} label="Renewal of (optional)" value={renewalOf} onChange={(e) => setRenewalOf(e.target.value)}
        help="The earlier change request this one renews (the break-glass chain)." /> : null}
    </FormGrid>
    {problem ? <Alert tone="warning">{problem}</Alert> : null}
    <FormActions>
      <Button type="submit" variant="primary" data-action="propose" disabled={action.busy}
        denied={!reader.allowed || neverMaker} disabledReason={!reader.allowed ? `Your role (${reader.role}) cannot read or propose change requests.`
          : neverMaker ? `Your role (${reader.role}) checks change requests and never makes them.` : undefined}>
        {action.busy ? 'Proposing…' : 'Propose change'}
      </Button>
    </FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}

export function DecideChangeRequest({ id, kind, makerId }: { id: string; kind: string; makerId: string }) {
  const reader = useReader();
  const action = useAction();
  const { decided, setDecided } = useContext(DecidedContext);
  const spec = kindSpec(kind);
  const me = reader.access?.principalId ?? '';
  const isChecker = !!spec && (spec.checkers.includes(reader.role) || spec.beyondCap.includes(reader.role));
  const self = me !== '' && me.toLowerCase() === makerId.toLowerCase();
  const note = self ? 'You made this request: the server refuses your decision (self_approval).'
    : !reader.role ? null
      : isChecker ? (spec?.beyondCap.includes(reader.role) && !spec.checkers.includes(reader.role)
        ? `Your role (${reader.role}) checks this kind only beyond the break-glass renewal cap.`
        : spec?.kind === 'break_glass'
          ? `Your role (${reader.role}) is a valid checker until the break-glass renewal cap is reached; past it only a security lead may approve (break_glass_renewal_cap).`
          : `Your role (${reader.role}) is a valid checker for this kind.`)
        : `Your role (${reader.role}) is not a checker for this kind: the server refuses it (conflicting_roles).`;

  async function decide(decision: 'approve' | 'reject') {
    await action.run(decision === 'approve' ? 'Approve' : 'Reject', () => govWrite('POST', `/v1/change-requests/${id}/${decision}`, `cr-${decision}`, {}),
      (b) => { setDecided(b); return <>Decided: <strong>{text(b.state)}</strong>; execution {text(b.execution_state)}{b.evidence_ref ? <> · evidence <code>{text(b.evidence_ref)}</code></> : null}.</>; });
  }

  return <div className="stack-tight" data-testid="change-request-decision">
    {note ? <Alert tone={isChecker && !self ? 'info' : 'warning'} data-testid="checker-hint">{note}</Alert> : null}
    {decided ? null : <div className="button-row">
      <Button variant="primary" data-action="approve-change" disabled={action.busy} onClick={() => void decide('approve')}
        denied={!reader.allowed} disabledReason={reader.allowed ? undefined : `Your role (${reader.role}) cannot do this.`}>Approve</Button>
      <Button variant="danger" data-action="reject-change" disabled={action.busy || !reader.allowed} onClick={() => void decide('reject')}>Reject</Button>
    </div>}
    <OutcomeAlert outcome={action.outcome} />
  </div>;
}
