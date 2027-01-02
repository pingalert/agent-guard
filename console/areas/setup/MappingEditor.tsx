'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, ConfirmDialog, ErrorState, Toast } from '../../design';
import type { ApiOutcome } from '../../lib/api/errors';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  type EditorState, type MappingDocument, PROBLEM_TEXT, ROLES, type Role, type SaveMode, afterSave, diffSummary,
  documentOf, draftFrom, draftProblems, edited, mappingDiff, reloadOffered, saveMapping, statusText,
} from './roles';

export const BOOTSTRAP_NOTE = 'Always admin, set at install';
export const SETUP_ADMIN_NOTE = 'The bootstrap group is always admin. While setup is open, at least one group in this table must also be mapped to admin.';
const SUGGESTIONS_ID = 'ag-group-suggestions';

function BootstrapRow({ group }: { group: string }) {
  return <tr><td>{group}</td><td>admin</td><td className="ag-cell-wrap">{BOOTSTRAP_NOTE}</td></tr>;
}

/** A mapping as a read-only table: the bootstrap group first, locked, then each group and its role, then the order. */
export function MappingTable({ document, bootstrapGroup, caption }: {
  document: MappingDocument | null; bootstrapGroup: string | null; caption: string;
}) {
  const rows = Object.entries(document?.groups ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return <div className="ag-table-wrap">
    <table className="ag-table">
      <caption className="ag-table-caption">{caption}</caption>
      <thead><tr><th scope="col">Group</th><th scope="col">Role</th><th scope="col">Note</th></tr></thead>
      <tbody>
        {bootstrapGroup !== null ? <BootstrapRow group={bootstrapGroup} /> : null}
        {rows.map(([group, role]) => <tr key={group}><td>{group}</td><td>{role}</td><td /></tr>)}
      </tbody>
    </table>
    <p className="ag-field-hint">Order for people in several groups: {document?.precedence.length ? document.precedence.join(', ') : 'none'}</p>
  </div>;
}

/**
 * A save that failed. No link here: a page load would drop the draft. The person saves again with the button, or
 * reloads the latest mapping in place after a conflict.
 */
function SaveFailed({ outcome }: { outcome: Exclude<ApiOutcome<never>, { kind: 'ok' }> }) {
  if (outcome.kind === 'forbidden' || outcome.kind === 'unauthenticated') return <OutcomeState outcome={outcome} capability="entitlement.manage" retryHref="/setup/roles" />;
  return <ErrorState variant={outcome.kind === 'conflict' ? 'conflict' : outcome.kind === 'not_found' ? 'not_found' : 'retry'}
    requestId={outcome.kind === 'retry' ? outcome.requestId : undefined} />;
}

export type MappingEditorProps = {
  mode: SaveMode;
  base: { revision: number; document: MappingDocument | null };
  bootstrapGroup: string | null;
  groupSuggestions: string[];
};

/** The editor's markup for a given state; MappingEditor holds the state and the save. */
export function MappingEditorView({ mode, base, bootstrapGroup, groupSuggestions, state, confirming, onState, onSave, onConfirm, onCancel, onReload }:
  MappingEditorProps & {
    state: EditorState; confirming: boolean; onState: (next: EditorState) => void;
    onSave: () => void; onConfirm: () => void; onCancel: () => void; onReload: () => void;
  }) {
  const problems = draftProblems(state, bootstrapGroup, mode, base.revision + 1);
  const diff = mappingDiff(base.document, documentOf(state));
  const unchanged = base.document !== null && diff.added.length + diff.removed.length + diff.changed.length === 0 && !diff.precedenceChanged;
  const busy = state.status.kind === 'busy';
  // A proposal was filed from this draft: filing it again needs an edit first.
  const proposed = state.status.kind === 'proposed';
  const notice = statusText(state.status);
  const setRows = (rows: EditorState['rows']) => onState(edited(state, { rows }));
  const setRow = (index: number, row: EditorState['rows'][number]) =>
    setRows(state.rows.map((current, i) => (i === index ? row : current)));
  const setOrder = (precedence: Role[]) => onState(edited(state, { precedence }));
  const move = (index: number, delta: number) => {
    const next = [...state.precedence];
    [next[index], next[index + delta]] = [next[index + delta], next[index]];
    setOrder(next);
  };
  const unordered = ROLES.filter(role => !state.precedence.includes(role));
  const label = mode === 'setup' ? 'Save mapping' : 'Propose change';
  return <section className="ag-form" aria-label="Edit the role mapping">
    <datalist id={SUGGESTIONS_ID}>{groupSuggestions.map(group => <option key={group} value={group} />)}</datalist>
    <div className="ag-table-wrap">
      <table className="ag-table">
        <caption className="ag-table-caption">Groups and their roles</caption>
        <thead><tr><th scope="col">Group</th><th scope="col">Role</th><th scope="col">Action</th></tr></thead>
        <tbody>
          {bootstrapGroup !== null ? <BootstrapRow group={bootstrapGroup} /> : null}
          {state.rows.map((row, index) => <tr key={index}>
            <td><input className="ag-input" type="text" list={SUGGESTIONS_ID} aria-label={`Group ${index + 1}`} value={row.group}
              onChange={event => setRow(index, { ...row, group: event.target.value })} /></td>
            <td><select className="ag-select" aria-label={`Role for group ${index + 1}`} value={row.role}
              onChange={event => setRow(index, { ...row, role: event.target.value as Role })}>
              {ROLES.map(role => <option key={role} value={role}>{role}</option>)}
            </select></td>
            <td><Button onClick={() => setRows(state.rows.filter((_, i) => i !== index))}>Remove</Button></td>
          </tr>)}
        </tbody>
      </table>
    </div>
    {mode === 'setup' && bootstrapGroup !== null ? <p className="ag-field-hint">{SETUP_ADMIN_NOTE}</p> : null}
    <div className="ag-form-actions">
      <Button onClick={() => setRows([...state.rows, { group: '', role: 'operator' }])}>Add group</Button>
    </div>
    <div className="ag-field">
      <span className="ag-field-label">Order for people in several groups</span>
      <span className="ag-field-hint">A person whose groups map to several roles gets the first of them in this order. If a role of theirs is not in the order, they get no role.</span>
      <ol>
        {state.precedence.map((role, index) => <li key={role}>
          <span className="ag-order-role">{role}</span>{' '}
          <Button disabled={index === 0} onClick={() => move(index, -1)}>Move up</Button>{' '}
          <Button disabled={index === state.precedence.length - 1} onClick={() => move(index, 1)}>Move down</Button>{' '}
          <Button onClick={() => setOrder(state.precedence.filter(r => r !== role))}>Remove from order</Button>
        </li>)}
      </ol>
      {unordered.length > 0 ? <select className="ag-select" aria-label="Add a role to the order" value=""
        onChange={event => setOrder([...state.precedence, event.target.value as Role])}>
        <option value="">Add a role to the order</option>
        {unordered.map(role => <option key={role} value={role}>{role}</option>)}
      </select> : null}
    </div>
    {problems.length > 0 ? <ul className="ag-form-summary" role="alert">{problems.map(problem => <li key={problem}>{PROBLEM_TEXT[problem]}</li>)}</ul> : null}
    <p className="ag-field-hint">Changes: {diffSummary(diff)}</p>
    {state.status.kind === 'stale' ? <Toast tone="error" title={notice ?? ''} /> : null}
    {state.status.kind === 'refused' ? <Toast tone="error" title={notice ?? 'This change was refused.'} /> : null}
    {state.status.kind === 'saved' || state.status.kind === 'proposed' ? <Toast tone="success" title={notice ?? ''}>
      {state.status.kind === 'proposed' ? <a href={`/govern/change-requests/${encodeURIComponent(state.status.changeId)}`}>View the change request</a> : null}
    </Toast> : null}
    {state.status.kind === 'failed' ? <SaveFailed outcome={state.status.outcome} /> : null}
    <div className="ag-form-actions">
      {reloadOffered(state.status) ? <Button onClick={onReload}>Reload the latest mapping</Button> : null}
      <Button variant="primary" disabled={busy || unchanged || proposed || problems.length > 0} onClick={onSave}>{label}</Button>
    </div>
    {problems.length > 0 ? <p className="ag-field-hint">{label} is off until the problems above are fixed.</p>
      : unchanged ? <p className="ag-field-hint">Nothing to {mode === 'setup' ? 'save' : 'propose'} yet: this is the current mapping.</p> : null}
    <ConfirmDialog open={confirming} busy={busy} onConfirm={onConfirm} onCancel={onCancel}
      title={mode === 'setup' ? 'Save this role mapping?' : 'Propose this role mapping change?'}
      confirmLabel={label} target={{ label: 'Changes', name: diffSummary(diff) }} />
  </section>;
}

export function MappingEditor(props: MappingEditorProps) {
  const router = useRouter();
  const [state, setState] = useState(() => draftFrom(props.base.document));
  const [confirming, setConfirming] = useState(false);
  async function save() {
    setConfirming(false);
    const draft = documentOf(state);
    setState(current => ({ ...current, status: { kind: 'busy' } }));
    const result = await saveMapping(props.mode, draft, props.base.revision);
    setState(current => afterSave(current, result));
    if (result.kind === 'saved' || result.kind === 'proposed') router.refresh();
  }
  return <MappingEditorView {...props} state={state} confirming={confirming} onState={setState}
    onSave={() => setConfirming(true)} onConfirm={() => void save()} onCancel={() => setConfirming(false)}
    onReload={() => { setState(current => ({ ...current, status: { kind: 'editing' } })); router.refresh(); }} />;
}
