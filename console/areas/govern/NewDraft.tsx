'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, FIELD_MESSAGE, Icon, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { FailureNotice } from './DraftActions';
import {
  type CreateResult, DOCUMENT_TITLE_MAX, DRAFT_CAPABILITY, type DraftSource, NEW_DRAFT_PATH, NEW_DRAFT_PROBLEM_TEXT, type NewDraftForm, type NewDraftProblem,
  SOURCE_TEXT, createDraft, draftHref, newDraftInput, studioText, versionText,
} from './policies';

type TemplateOption = { id: string; title: string; description: string };
export type NewDraftProps = { templates: readonly TemplateOption[]; earlier: readonly number[]; current: number | null };
export type NewDraftState = NewDraftForm & { problems: readonly NewDraftProblem[]; busy: boolean; result: CreateResult | null };

export function initialNewDraft(templates: readonly TemplateOption[]): NewDraftState {
  return { source: 'template', templateId: templates[0]?.id ?? '', version: '', title: '', text: '', problems: [], busy: false, result: null };
}

/** The sources this tenant can start from: the version in force only when there is one, an earlier version only when one exists. */
export function sourcesOf({ current, earlier }: Pick<NewDraftProps, 'current' | 'earlier'>): DraftSource['source'][] {
  return ['template', ...(current === null ? [] : ['current' as const]), ...(earlier.length === 0 ? [] : ['version' as const]), 'document'];
}

function Problem({ problem }: { problem: NewDraftProblem }) {
  return <p className="ag-field-error"><Icon name="alert" /> {NEW_DRAFT_PROBLEM_TEXT[problem]}</p>;
}

export function NewDraftView({ templates, earlier, current, state, onChange, onCreate }: NewDraftProps & {
  state: NewDraftState; onChange: (change: Partial<NewDraftForm>) => void; onCreate: () => Promise<void>;
}) {
  const has = (problem: NewDraftProblem) => state.problems.includes(problem);
  const chosen = templates.find(template => template.id === state.templateId);
  const result = state.result;
  return <section className="ag-form" aria-label="New policy draft">
    <div className="ag-field">
      <label className="ag-field-label" htmlFor="draft-source">Start from</label>
      <select className="ag-input" id="draft-source" name="source" value={state.source}
        onChange={event => onChange({ source: event.target.value as DraftSource['source'] })}>
        {sourcesOf({ current, earlier }).map(source => <option key={source} value={source}>
          {source === 'current' && current !== null ? `${SOURCE_TEXT.current} (${versionText(current)})` : SOURCE_TEXT[source]}
        </option>)}
      </select>
    </div>
    {state.source === 'template' ? <div className="ag-field">
      <label className="ag-field-label" htmlFor="draft-template">Template</label>
      <select className="ag-input" id="draft-template" name="template_id" value={state.templateId} onChange={event => onChange({ templateId: event.target.value })}>
        {templates.map(template => <option key={template.id} value={template.id}>{template.title}</option>)}
      </select>
      {chosen ? <span className="ag-field-hint">{chosen.description}</span> : null}
      {has('template') ? <Problem problem="template" /> : null}
    </div> : null}
    {state.source === 'version' ? <div className="ag-field">
      <label className="ag-field-label" htmlFor="draft-version">Version</label>
      <select className="ag-input" id="draft-version" name="version" value={state.version} onChange={event => onChange({ version: event.target.value })}>
        <option value="">Choose a version</option>
        {earlier.map(version => <option key={version} value={String(version)}>{versionText(version)}</option>)}
      </select>
      {has('version') ? <Problem problem="version" /> : null}
    </div> : null}
    {state.source === 'document' ? <>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="draft-title">Title</label>
        <input className="ag-input" type="text" id="draft-title" name="title" maxLength={DOCUMENT_TITLE_MAX} value={state.title}
          aria-invalid={has('title') ? 'true' : undefined} onChange={event => onChange({ title: event.target.value })} />
        {has('title') ? <Problem problem="title" /> : null}
      </div>
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="draft-text">Description</label>
        <textarea className="ag-input ag-textarea" id="draft-text" name="text" value={state.text}
          aria-invalid={has('text') ? 'true' : undefined} onChange={event => onChange({ text: event.target.value })} />
        <span className="ag-field-hint">Describe what agents may and may not do, in plain words. Review the draft it makes before you test it.</span>
        {has('text') ? <Problem problem="text" /> : null}
      </div>
    </> : null}
    {result?.kind === 'refused' ? <Toast tone="error" title={studioText(result.reason) ?? FIELD_MESSAGE} /> : null}
    {result?.kind === 'failed' ? <FailureNotice outcome={result.outcome} capability={DRAFT_CAPABILITY} retryHref={NEW_DRAFT_PATH} /> : null}
    <div className="ag-form-actions"><Button variant="primary" disabled={state.busy} onClick={() => { void onCreate(); }}>Create draft</Button></div>
  </section>;
}

/** The new-draft form. One intended draft keeps its Idempotency-Key until it is answered, then the person goes to the draft. */
export function NewDraft(props: NewDraftProps) {
  const router = useRouter();
  const [state, setState] = useState<NewDraftState>(initialNewDraft(props.templates));
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  async function onCreate() {
    if (state.busy) return;
    const read = newDraftInput(state, props.templates.map(template => template.id), props.earlier);
    if ('problems' in read) return setState(current => ({ ...current, problems: read.problems, result: null }));
    setState(current => ({ ...current, busy: true, problems: [], result: null }));
    const result = await createDraft(read.input, keys.keep(read.input));
    setState(current => ({ ...current, busy: false, result }));
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered create replays its key; any answer starts the next with a fresh one.
    if (!(result.kind === 'failed' && result.outcome.kind === 'retry')) setKeys({ keep: keyKeeper() });
    if (result.kind === 'created') router.push(draftHref(result.id));
  }
  return <NewDraftView {...props} state={state} onChange={change => setState(current => ({ ...current, ...change, problems: [] }))} onCreate={onCreate} />;
}
