/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// the overlay as forms, no JSON needed: rows for the allowed capabilities, the two deny lists
// and the pre-approvals, each with add and remove. The parent holds the state; the errors the API
// named by JSON pointer are shown beside the field they point at (placed is built by placePointers).
import { ENVIRONMENTS, MAX_RISKS, PRINCIPAL_TYPES } from '../../lib/api/policy';
import {
  emptyCap, emptyDenyAgent, emptyPre, fieldError, rowError, type CapRow, type DenyAgentRow, type OverlayForm, type PointerMap, type PreRow,
} from '../../lib/governance/policy-form';
import { Button } from '../ui/Button';
import { FormGrid, SelectField, TextField } from '../ui/Form';
import { CheckList } from './shared';

type Agent = { id: string; name: string };
type Props = { value: OverlayForm; onChange: (next: OverlayForm) => void; placed: PointerMap; agents: Agent[] };

const replaceAt = <T,>(rows: readonly T[], i: number, row: T): T[] => rows.map((r, j) => (j === i ? row : r));
const removeAt = <T,>(rows: readonly T[], i: number): T[] => rows.filter((_, j) => j !== i);

function RowHead({ title, onRemove, error }: { title: string; onRemove: () => void; error?: string }) {
  return <>
    <div className="layer-card-head"><h4>{title}</h4><Button size="sm" variant="ghost" onClick={onRemove}>Remove</Button></div>
    {error ? <p className="field-error" role="alert">{error}</p> : null}
  </>;
}

export function OverlayFields({ value, onChange, placed, agents }: Props) {
  const set = (patch: Partial<OverlayForm>) => onChange({ ...value, ...patch });
  const caps = value.capabilities;
  return <div className="stack" data-testid="overlay-form">
    <datalist id="policy-agent-ids">{agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}</datalist>

    <section className="stack-tight" aria-labelledby="ov-caps">
      <h3 id="ov-caps">Allowed capabilities</h3>
      <p className="muted small">One rule per capability. A capability with no rule is denied. High-risk calls are always denied.</p>
      {caps.length === 0 ? <p className="muted">No rules: every tool call is denied.</p> : null}
      {caps.map((c: CapRow, i) => {
        const update = (patch: Partial<CapRow>) => set({ capabilities: replaceAt(caps, i, { ...c, ...patch }) });
        return <div key={i} className="layer-card" data-row={`capabilities/${i}`}>
          <RowHead title={`Rule ${i + 1}`} onRemove={() => set({ capabilities: removeAt(caps, i) })} error={rowError(placed, 'capabilities', i)} />
          <FormGrid>
            <TextField id={`ov-cap-${i}`} label="Capability" className="mono" value={c.capability} onChange={(e) => update({ capability: e.target.value })}
              placeholder="e.g. kb.search" autoComplete="off" error={fieldError(placed, 'capabilities', i, 'capability')} />
            <SelectField id={`ov-risk-${i}`} label="Highest risk allowed" value={c.max_risk} onChange={(e) => update({ max_risk: e.target.value })}
              error={fieldError(placed, 'capabilities', i, 'max_risk')}>
              {MAX_RISKS.map((r) => <option key={r} value={r}>{r}</option>)}
              {c.max_risk && !MAX_RISKS.some((r) => r === c.max_risk) ? <option value={c.max_risk}>{c.max_risk}</option> : null}
            </SelectField>
          </FormGrid>
          <CheckList legend="Who may call" name={`ov-types-${i}`} values={PRINCIPAL_TYPES} selected={c.principal_types} onChange={(next) => update({ principal_types: next })}
            help="Agents, people (users) or services." />
          {fieldError(placed, 'capabilities', i, 'principal_types') ? <p className="field-error" role="alert">{fieldError(placed, 'capabilities', i, 'principal_types')}</p> : null}
          <CheckList legend="Environments" name={`ov-envs-${i}`} values={ENVIRONMENTS} selected={c.environments} onChange={(next) => update({ environments: next })}
            help="None selected means every environment." />
          {fieldError(placed, 'capabilities', i, 'environments') ? <p className="field-error" role="alert">{fieldError(placed, 'capabilities', i, 'environments')}</p> : null}
        </div>;
      })}
      <div><Button size="sm" data-action="add-capability" onClick={() => set({ capabilities: [...caps, emptyCap()] })}>Add a rule</Button></div>
    </section>

    <section className="stack-tight" aria-labelledby="ov-deny">
      <h3 id="ov-deny">Denied capabilities</h3>
      <p className="muted small">Denied for every caller, even when a rule above allows them.</p>
      {value.deny_capabilities.map((c, i) => <div key={i} className="field-row-inline" data-row={`deny_capabilities/${i}`}>
        <TextField id={`ov-deny-${i}`} label={`Denied capability ${i + 1}`} className="mono" value={c} autoComplete="off" placeholder="e.g. crm.export"
          onChange={(e) => set({ deny_capabilities: replaceAt(value.deny_capabilities, i, e.target.value) })}
          error={rowError(placed, 'deny_capabilities', i)} />
        <Button size="sm" variant="ghost" onClick={() => set({ deny_capabilities: removeAt(value.deny_capabilities, i) })}>Remove</Button>
      </div>)}
      <div><Button size="sm" data-action="add-deny" onClick={() => set({ deny_capabilities: [...value.deny_capabilities, ''] })}>Add a denied capability</Button></div>
    </section>

    <section className="stack-tight" aria-labelledby="ov-deny-agent">
      <h3 id="ov-deny-agent">Denied for one agent</h3>
      <p className="muted small">An agent that may never use a capability, whatever the rules say.</p>
      {value.deny_agent_capabilities.map((c: DenyAgentRow, i) => {
        const update = (patch: Partial<DenyAgentRow>) => set({ deny_agent_capabilities: replaceAt(value.deny_agent_capabilities, i, { ...c, ...patch }) });
        return <div key={i} className="layer-card" data-row={`deny_agent_capabilities/${i}`}>
          <RowHead title={`Agent deny ${i + 1}`} onRemove={() => set({ deny_agent_capabilities: removeAt(value.deny_agent_capabilities, i) })} error={rowError(placed, 'deny_agent_capabilities', i)} />
          <FormGrid>
            <TextField id={`ov-da-agent-${i}`} label="Agent id" className="mono" list="policy-agent-ids" value={c.agent_id} autoComplete="off" placeholder="lower-case UUID"
              onChange={(e) => update({ agent_id: e.target.value })} error={fieldError(placed, 'deny_agent_capabilities', i, 'agent_id')} />
            <TextField id={`ov-da-cap-${i}`} label="Capability" className="mono" value={c.capability} autoComplete="off"
              onChange={(e) => update({ capability: e.target.value })} error={fieldError(placed, 'deny_agent_capabilities', i, 'capability')} />
          </FormGrid>
        </div>;
      })}
      <div><Button size="sm" data-action="add-agent-deny" onClick={() => set({ deny_agent_capabilities: [...value.deny_agent_capabilities, emptyDenyAgent()] })}>Add an agent deny</Button></div>
    </section>

    <section className="stack-tight" aria-labelledby="ov-pre">
      <h3 id="ov-pre">Pre-approvals</h3>
      <p className="muted small">Calls an agent may make without a person approving each one, up to a daily cap. They allow nothing by themselves.</p>
      {value.pre_approvals.map((c: PreRow, i) => {
        const update = (patch: Partial<PreRow>) => set({ pre_approvals: replaceAt(value.pre_approvals, i, { ...c, ...patch }) });
        return <div key={i} className="layer-card" data-row={`pre_approvals/${i}`}>
          <RowHead title={`Pre-approval ${i + 1}`} onRemove={() => set({ pre_approvals: removeAt(value.pre_approvals, i) })} error={rowError(placed, 'pre_approvals', i)} />
          <FormGrid>
            <TextField id={`ov-pa-agent-${i}`} label="Agent id" className="mono" list="policy-agent-ids" value={c.agent_id} autoComplete="off" placeholder="lower-case UUID"
              onChange={(e) => update({ agent_id: e.target.value })} error={fieldError(placed, 'pre_approvals', i, 'agent_id')} />
            <TextField id={`ov-pa-cap-${i}`} label="Capability" className="mono" value={c.capability} autoComplete="off"
              onChange={(e) => update({ capability: e.target.value })} error={fieldError(placed, 'pre_approvals', i, 'capability')} />
            <TextField id={`ov-pa-max-${i}`} label="Calls per day" type="number" min={1} max={10000} step={1} value={c.max_per_day}
              onChange={(e) => update({ max_per_day: e.target.value })} error={fieldError(placed, 'pre_approvals', i, 'max_per_day')} help="1 to 10000." />
          </FormGrid>
        </div>;
      })}
      <div><Button size="sm" data-action="add-pre-approval" onClick={() => set({ pre_approvals: [...value.pre_approvals, emptyPre()] })}>Add a pre-approval</Button></div>
    </section>
  </div>;
}
