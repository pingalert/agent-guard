/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// The "Injection check" fieldset of a tool-injection draft: overlay.injection.enabled, threshold and
// outcome. The schema's other injection keys are not shown and are kept as they are on save.
import { INJECTION_OUTCOMES, type InjectionForm } from '../../lib/governance/policy-form';

export function InjectionFields({ value, onChange }: { value: InjectionForm; onChange: (v: InjectionForm) => void }) {
  return <fieldset className="plain-fieldset" data-testid="injection-fieldset">
    <legend>Injection check</legend>
    <p className="muted small">Deny, or hold for approval, a call that carries untrusted text (tool output, web or file text) whose injection score reaches the threshold.</p>
    <div className="form-grid">
      <label><input type="checkbox" checked={value.enabled} onChange={(e) => onChange({ ...value, enabled: e.target.checked })} /> Enabled</label>
      <label htmlFor="injection-threshold">Threshold (1 to 100)</label>
      <input id="injection-threshold" className="input" type="number" min={1} max={100} step={1} inputMode="numeric" value={value.threshold}
        onChange={(e) => onChange({ ...value, threshold: e.target.value })} />
      <label htmlFor="injection-outcome">Outcome</label>
      <select id="injection-outcome" className="input" value={value.outcome} onChange={(e) => onChange({ ...value, outcome: e.target.value })}>
        {INJECTION_OUTCOMES.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
      </select>
    </div>
  </fieldset>;
}
