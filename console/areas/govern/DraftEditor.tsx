'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, FIELD_MESSAGE, Icon, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { DraftActions, FailureNotice } from './DraftActions';
import {
  CASES_HINT, CHANGED_TEXT, DIRTY_TEXT, DRAFT_CAPABILITY, type DraftAction, type DraftView, JSON_PROBLEM_TEXT, OVERLAY_HINT, POINTER_PROBLEM_TEXT,
  SAVED_TEXT, type SaveResult, draftHref, parseJsonField, saveDraft, studioText,
} from './policies';
import { JsonBlock } from './PolicyPanels';

export type EditorProblem = 'json' | string[];
export type EditorState = {
  overlay: string; cases: string; saved: { overlay: string; cases: string; revision: number };
  problems: { overlay?: EditorProblem; test_cases?: EditorProblem }; busy: boolean; result: SaveResult | null;
};
export type DraftEditorProps = { draft: DraftView; title: string; actions: readonly DraftAction[] };

/** The editor's text for a draft as the server holds it: its overlay and its cases as two-space JSON. */
export function initialEditor(draft: Pick<DraftView, 'overlay' | 'test_cases' | 'revision'>): EditorState {
  const overlay = JSON.stringify(draft.overlay, null, 2);
  const cases = JSON.stringify(draft.test_cases, null, 2);
  return { overlay, cases, saved: { overlay, cases, revision: draft.revision }, problems: {}, busy: false, result: null };
}

/** Whether the text differs from what the server last saved; tests and proposals act on the saved draft only. */
export const isDirty = (state: Pick<EditorState, 'overlay' | 'cases' | 'saved'>): boolean =>
  state.overlay !== state.saved.overlay || state.cases !== state.saved.cases;

function Problem({ id, problem }: { id: string; problem: EditorProblem | undefined }) {
  if (problem === undefined) return null;
  if (problem === 'json') return <p className="ag-field-error" id={id}><Icon name="alert" /> {JSON_PROBLEM_TEXT}</p>;
  if (problem.length === 0) return <p className="ag-field-error" id={id}><Icon name="alert" /> {FIELD_MESSAGE}</p>;
  return <div id={id}>
    <p className="ag-field-error"><Icon name="alert" /> {POINTER_PROBLEM_TEXT}</p>
    <ul className="ag-inline-list">{problem.map(pointer => <li key={pointer}><code className="ag-code">{pointer}</code></li>)}</ul>
  </div>;
}

function SaveNotice({ draftId, result }: { draftId: string; result: SaveResult | null }) {
  if (result === null) return null;
  switch (result.kind) {
    case 'saved': return <Toast tone="success" title={SAVED_TEXT} />;
    case 'changed': return <Toast tone="error" title={CHANGED_TEXT}><a href={draftHref(draftId)}>Reload</a></Toast>;
    case 'invalid': return null;
    case 'refused': return <Toast tone="error" title={studioText(result.reason) ?? FIELD_MESSAGE}>
      {result.reason === 'draft_not_editable' ? <a href={draftHref(draftId)}>Reload</a> : null}
    </Toast>;
    case 'failed': return <FailureNotice outcome={result.outcome} capability={DRAFT_CAPABILITY} retryHref={draftHref(draftId)} />;
  }
}

type EditorFieldsProps = Pick<DraftEditorProps, 'draft'> & {
  state: EditorState; onOverlay: (text: string) => void; onCases: (text: string) => void; onSave: () => Promise<void>;
};

function EditorFields({ draft, state, onOverlay, onCases, onSave }: EditorFieldsProps) {
  const field = (name: 'overlay' | 'test_cases') => ({
    'aria-invalid': state.problems[name] ? ('true' as const) : undefined,
    'aria-describedby': state.problems[name] ? `draft-${name}-problem` : undefined,
  });
  return <>
    <div className="ag-field">
      <label className="ag-field-label" htmlFor="draft-overlay">Settings</label>
      <textarea className="ag-input ag-textarea ag-code-input" id="draft-overlay" name="overlay" spellCheck={false} value={state.overlay}
        {...field('overlay')} onChange={event => onOverlay(event.target.value)} />
      <span className="ag-field-hint">{OVERLAY_HINT}</span>
      <Problem id="draft-overlay-problem" problem={state.problems.overlay} />
    </div>
    <div className="ag-field">
      <label className="ag-field-label" htmlFor="draft-test_cases">Test cases</label>
      <textarea className="ag-input ag-textarea ag-code-input" id="draft-test_cases" name="test_cases" spellCheck={false} value={state.cases}
        {...field('test_cases')} onChange={event => onCases(event.target.value)} />
      <span className="ag-field-hint">{CASES_HINT}</span>
      <Problem id="draft-test_cases-problem" problem={state.problems.test_cases} />
    </div>
    {isDirty(state) ? <p>{DIRTY_TEXT}</p> : null}
    <SaveNotice draftId={draft.id} result={state.result} />
    <div className="ag-form-actions"><Button variant="primary" disabled={state.busy} onClick={() => { void onSave(); }}>Save draft</Button></div>
  </>;
}

function DraftContent({ draft }: Pick<DraftEditorProps, 'draft'>) {
  return <>
    <h2 className="ag-detail-title">Settings</h2>
    <JsonBlock value={draft.overlay} label="Settings" />
    <h2 className="ag-detail-title">Test cases</h2>
    <JsonBlock value={draft.test_cases} label="Test cases" />
  </>;
}

export function DraftEditorView({ draft, title, actions, state, onOverlay, onCases, onSave }: DraftEditorProps & {
  state: EditorState; onOverlay: (text: string) => void; onCases: (text: string) => void; onSave: () => Promise<void>;
}) {
  const dirty = isDirty(state);
  const shown = actions.filter(action => action !== 'save' && !(dirty && (action === 'test' || action === 'propose')));
  const editable = actions.includes('save');
  // DraftActions holds the answer to its last write. It stays the last child of the same section in both modes, so a
  // proposal or a reopen that changes the mode keeps it mounted, and its notice stays through the refresh.
  return <section className={editable ? 'ag-form ag-form-wide' : 'ag-detail'} aria-label={editable ? 'Edit the draft' : 'Draft content'}>
    {editable ? <EditorFields draft={draft} state={state} onOverlay={onOverlay} onCases={onCases} onSave={onSave} /> : <DraftContent draft={draft} />}
    <DraftActions draftId={draft.id} title={title} actions={shown} />
  </section>;
}

/**
 * The draft's overlay and test cases as JSON text, checked on the server. Text that does not parse is refused before
 * any request. Save sends the revision the server last gave this editor; a 409 keeps the text and offers a reload.
 */
export function DraftEditor(props: DraftEditorProps) {
  const { draft } = props;
  const router = useRouter();
  const [state, setState] = useState<EditorState>(initialEditor(draft));
  const [seen, setSeen] = useState(draft.revision);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  // A test run or a reopen raises the server's revision and the page refreshes: a clean editor takes the new draft, a
  // dirty one keeps its text, so another person's save still answers 409 with a reload. An editor that already holds
  // the incoming revision made it with its own save, so it keeps its state and its saved notice.
  if (draft.revision !== seen) {
    setSeen(draft.revision);
    if (!isDirty(state) && state.saved.revision !== draft.revision) setState(initialEditor(draft));
  }
  async function onSave() {
    if (state.busy) return;
    const overlay = parseJsonField(state.overlay);
    const cases = parseJsonField(state.cases);
    if ('error' in overlay || 'error' in cases) {
      const problems = { ...('error' in overlay ? { overlay: 'json' as const } : {}), ...('error' in cases ? { test_cases: 'json' as const } : {}) };
      return setState(current => ({ ...current, problems, result: null }));
    }
    const revision = state.saved.revision;
    setState(current => ({ ...current, busy: true, problems: {}, result: null }));
    const result = await saveDraft({ id: draft.id, revision }, overlay.value, cases.value,
      keys.keep({ id: draft.id, revision, overlay: state.overlay, cases: state.cases }));
    setState(current => (result.kind === 'saved' ? { ...initialEditor(result.draft), result }
      : { ...current, busy: false, result, problems: result.kind === 'invalid' ? { [result.field]: result.pointers } : {} }));
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered save replays its key; any answer starts the next save with a fresh one.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
    if (result.kind === 'saved') router.refresh();
  }
  return <DraftEditorView {...props} state={state} onOverlay={overlay => setState(current => ({ ...current, overlay }))}
    onCases={cases => setState(current => ({ ...current, cases }))} onSave={onSave} />;
}
