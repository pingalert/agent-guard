/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// the pieces every governance form shares. useAction runs one write, shows its answer
// inline (a success or danger Alert, the shared 403 copy and the reason codes in words through
// failureCopy) and refreshes the server-rendered lists after a success. PrincipalPicker names a
// seeded person or any other principal id. Gates come from the signed-in role's capabilities
// (useGate); the server still authorizes every call.
import { useState, type ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import { failureCopy, type GovWrite, type Json } from '../../lib/api/gov';
import { personLabel } from '../../lib/directory';
import { useDirectory } from '../../lib/directory-client';
import { useAccess, type Gate } from '../access';
import { allows, forbiddenCopy } from '../../lib/access';
import { Field } from '../ui/Form';
import { Alert } from '../ui/States';

export type Outcome = { tone: 'success' | 'danger' | 'warning'; text: ReactNode } | null;

/** One write at a time: busy flag, inline outcome, and a server refresh after a success. */
export function useAction() {
  const router = useRouter();
  const role = useAccess()?.role ?? '';
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome>(null);
  async function run(action: string, call: () => Promise<GovWrite>, onOk: (body: Json) => ReactNode, options: { refresh?: boolean } = {}): Promise<Json | null> {
    setBusy(true);
    setOutcome(null);
    const result = await call();
    setBusy(false);
    if (result.ok) {
      setOutcome({ tone: 'success', text: onOk(result.body) });
      if (options.refresh !== false) router.refresh();
      return result.body;
    }
    setOutcome({ tone: 'danger', text: failureCopy(action, result, role) });
    return null;
  }
  return { busy, outcome, setOutcome, run, role };
}

export function OutcomeAlert({ outcome, testId }: { outcome: Outcome; testId?: string }) {
  if (!outcome) return null;
  return <Alert tone={outcome.tone} role="status" data-testid={testId ?? 'action-outcome'} data-tone={outcome.tone}>{outcome.text}</Alert>;
}

/** Every one of the capabilities (useGate is any-of); the reason names the role. */
export function useGateAll(capabilities: readonly string[]): Gate {
  const access = useAccess();
  const role = access?.role ?? '';
  return { allowed: capabilities.every((capability) => allows(access, [capability])), role, reason: forbiddenCopy(role) };
}

const OTHER = '__other__';

/**
 * A select of the tenant's people (the directory) plus "Another principal id". notSelf marks the signed-in
 * person as not allowed here (auditors and checkers must be someone else); the server enforces it.
 */
export function PrincipalPicker({ id, label, value, onChange, help, notSelf = false, required = true }: {
  id: string; label: ReactNode; value: string; onChange: (value: string) => void; help?: ReactNode; notSelf?: boolean; required?: boolean;
}) {
  const me = useAccess()?.principalId ?? '';
  const people = useDirectory();
  const known = people.some((p) => p.principalId === value);
  const [other, setOther] = useState(value !== '' && !known);
  const selfPicked = notSelf && value !== '' && value.toLowerCase() === me.toLowerCase();
  return <Field id={id} label={label} help={help} error={selfPicked ? 'This must be a different person from you.' : undefined}>
    <div className="stack-tight">
      <select id={id} className="control" required={required && !other} value={other ? OTHER : value}
        onChange={(event) => {
          if (event.target.value === OTHER) { setOther(true); onChange(''); } else { setOther(false); onChange(event.target.value); }
        }}>
        <option value="">{required ? 'Choose a person' : 'None'}</option>
        {people.map((p) => <option key={p.principalId} value={p.principalId}>
          {p.name}{p.role ? ` (${p.role})` : ''}{p.principalId === me ? ' (you)' : ''}
        </option>)}
        <option value={OTHER}>Another principal id…</option>
      </select>
      {other ? <input className="control mono" aria-label={`${typeof label === 'string' ? label : 'Principal'} id`} placeholder="principal id (UUID)"
        value={value} required={required} onChange={(event) => onChange(event.target.value.trim())} /> : null}
    </div>
  </Field>;
}

/** A principal as a name (seeded people) with the full id on hover. */
export function Who({ id }: { id: unknown }) {
  const value = typeof id === 'string' ? id : '';
  if (!value) return <span className="muted">—</span>;
  return <span title={value}>{personLabel(value)}</span>;
}

/** An id shortened to its last eight characters, full value on hover. */
export function ShortId({ id }: { id: unknown }) {
  const value = typeof id === 'string' ? id : '';
  if (!value) return <span className="muted">—</span>;
  return <code title={value}>{value.length > 12 ? `…${value.slice(-8)}` : value}</code>;
}

/** A read-only JSON value. */
export function JsonBlock({ value, label }: { value: unknown; label: string }) {
  return <pre className="json-block" aria-label={label}>{JSON.stringify(value ?? null, null, 2)}</pre>;
}

/** Checkboxes for a closed list of values (environments). */
export function CheckList({ legend, name, values, selected, onChange, help }: {
  legend: string; name: string; values: readonly string[]; selected: readonly string[]; onChange: (next: string[]) => void; help?: ReactNode;
}) {
  return <fieldset className="field check-field">
    <legend className="field-label">{legend}</legend>
    <div className="check-row">
      {values.map((v) => <label key={v} className="choice">
        <input type="checkbox" name={name} value={v} checked={selected.includes(v)}
          onChange={(event) => onChange(event.target.checked ? [...selected, v] : selected.filter((s) => s !== v))} /> {v}
      </label>)}
    </div>
    {help ? <p className="field-help">{help}</p> : null}
  </fieldset>;
}

/** Splits "a, b c" into ["a", "b", "c"]. */
export function splitList(value: string): string[] {
  return value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}
