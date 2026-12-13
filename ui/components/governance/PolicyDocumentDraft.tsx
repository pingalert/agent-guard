/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// policy drafting from prose. DraftFromDocument sends a pasted or uploaded document (plain text,
// at most 64 KiB) to POST /v1/policy/drafts/from-document and opens the new draft. The server drafts
// the draft's overlay and test cases with the configured model, or with its rule-template matcher
// when none is configured, and runs the tests on that overlay; nothing is proposed or published.
// DocumentRecord shows, on the draft, how it was drafted: the method and model, whether the overlay
// came from the document, the validation status and errors, the notes, the model's Rego sketch (not
// enforced), and the exact prompt and answer with their SHA-256 digests.
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  DOCUMENT_ERROR_COPY, draftHref, MAX_DOCUMENT_BYTES, P, policyCall, toDraft, type DraftDocument,
} from '../../lib/api/policy';
import { Badge } from '../ui/Badge';
import { Button } from '../ui/Button';
import { Field, FormActions, TextAreaField, TextField } from '../ui/Form';
import { Alert } from '../ui/States';
import { usePolicyAction, useWriteGate } from './PolicyActions';
import { Digest } from './PolicyShared';
import { OutcomeAlert, Who } from './shared';

const byteLength = (text: string): number => new TextEncoder().encode(text).length;

function kib(bytes: number): string {
  return `${(bytes / 1024).toFixed(bytes < 10 * 1024 ? 1 : 0)} KiB`;
}

export function DraftFromDocument() {
  const router = useRouter();
  const action = usePolicyAction();
  const gate = useWriteGate();
  const [title, setTitle] = useState('');
  const [text, setText] = useState('');
  const [sourceName, setSourceName] = useState('');
  const [fileProblem, setFileProblem] = useState('');
  const [fileKey, setFileKey] = useState(0);

  const size = byteLength(text);
  const tooLarge = size > MAX_DOCUMENT_BYTES;
  const titleProblem = title.length > 120 ? 'At most 120 characters.' : undefined;
  const ready = title.trim() !== '' && text.trim() !== '' && !tooLarge && !titleProblem;

  async function readFile(file: File | null) {
    setFileProblem('');
    if (!file) return;
    if (file.size > MAX_DOCUMENT_BYTES) {
      setFileProblem(`The file is ${kib(file.size)}; the limit is 64 KiB.`);
      setFileKey((k) => k + 1);
      return;
    }
    try {
      const content = await file.text();
      setText(content);
      setSourceName(file.name.slice(0, 200));
      if (title.trim() === '') setTitle(file.name.replace(/\.[^.]+$/, '').slice(0, 120));
    } catch {
      setFileProblem('The file could not be read as text.');
      setFileKey((k) => k + 1);
    }
  }

  async function submit() {
    if (!ready) return;
    const body: Record<string, string> = { title: title.trim(), text };
    if (sourceName) body.source_name = sourceName;
    const result = await action.run('Draft from document', () => policyCall('POST', P.fromDocument, 'draft-from-document', body),
      () => <>Draft created. Opening it.</>, { refresh: false });
    if (result.ok) {
      const draft = toDraft(result.body);
      if (draft) router.push(draftHref(draft.id));
    }
  }

  return <form aria-label="Draft from a document" className="form-panel" data-testid="draft-from-document"
    onSubmit={(e) => { e.preventDefault(); void submit(); }}>
    <p className="muted small">Paste a policy written in prose, or choose a text file. The server drafts the policy&apos;s overlay and test cases
      from it (with the configured model, or with its rule-template matcher when none is configured), runs the tests on that overlay and
      saves the result as a new draft. Nothing is proposed or published: you review the draft and propose it like any other.</p>
    <TextField id="doc-title" label="Title" value={title} maxLength={120} autoComplete="off" required
      onChange={(e) => setTitle(e.target.value)} error={titleProblem} help="1 to 120 characters." />
    <Field id={`doc-file-${fileKey}`} label="Upload a text file (optional)" error={fileProblem || undefined}
      help={sourceName ? <>Loaded <code>{sourceName}</code>. Editing the text below keeps this file name on the draft.</> : 'Plain text or Markdown, at most 64 KiB.'}>
      <input key={fileKey} id={`doc-file-${fileKey}`} type="file" accept=".txt,.md,.markdown,text/plain,text/markdown" className="control"
        onChange={(e) => void readFile(e.target.files?.[0] ?? null)} />
    </Field>
    <TextAreaField id="doc-text" label="Document" rows={12} value={text} onChange={(e) => setText(e.target.value)}
      error={tooLarge ? `The text is ${kib(size)}; the limit is 64 KiB.` : undefined}
      help={`${kib(size)} of 64 KiB. Without a model, "Never allow crm.export" and "Deny crm.export" become denies in the overlay; conditions ("Deny billing.refund when …") and approvals are listed for you to decide.`} />
    <FormActions>
      <Button type="submit" variant="primary" data-action="draft-from-document" disabled={action.busy || !ready} denied={gate.denied}
        disabledReason={gate.reason ?? (ready ? undefined : 'Give a title and a document of at most 64 KiB.')}>
        {action.busy ? 'Drafting…' : 'Draft from document'}</Button>
    </FormActions>
    <OutcomeAlert outcome={action.outcome} />
  </form>;
}

function errorText(code: string): string {
  return DOCUMENT_ERROR_COPY[code] ?? `Validation error ${code}.`;
}

/** The record of a draft from a document, read-only. */
/** baseVersion is the draft's base_version: the version in force when it was drafted (0: none). */
export function DocumentRecord({ document: doc, baseVersion }: { document: DraftDocument; baseVersion: number }) {
  const p = doc.provenance;
  const validated = doc.status === 'validated';
  const drafted = doc.overlay_from === 'document';
  return <div className="stack" data-testid="document-record" data-status={doc.status} data-method={p.method} data-overlay-from={doc.overlay_from}>
    <div className="button-row">
      <Badge tone={validated ? 'success' : doc.status === 'needs_review' ? 'warning' : 'neutral'} data-state={doc.status}>
        {validated ? 'Overlay validated' : doc.status === 'needs_review' ? 'Needs review' : doc.status}</Badge>
      <span className="small">
        <strong>{doc.title}</strong>{doc.source_name ? <> from <code>{doc.source_name}</code></> : null}
      </span>
    </div>
    {p.method === 'template'
      ? <Alert tone="info" data-testid="template-method">No model is configured for this installation, so the rule-template matcher added the
        capabilities of the document&apos;s unconditional &quot;never allow&quot; and &quot;deny&quot; sentences to the overlay&apos;s denied
        capabilities. Every other sentence it recognised is listed below for you to decide.</Alert>
      : null}
    {drafted
      ? <Alert tone="info" data-testid="overlay-drafted">The draft&apos;s overlay (below, as first saved) was drafted from this document; the notes say which
        entry comes from which sentence. The document&apos;s tests are the draft&apos;s test cases, and the server ran them on that overlay when it saved the draft.</Alert>
      : <Alert tone="warning" data-testid="overlay-base">The draft&apos;s overlay is not drafted from this document: the drafted one could not be used (see
        the errors), so the draft was saved with its base (the current version or the template default).</Alert>}
    {drafted && p.method === 'model' && baseVersion > 0
      ? <Alert tone="warning" data-testid="overlay-replaces-version">This overlay was drafted from the document alone and replaces version {baseVersion} entirely:
        any rule of that version the document does not restate is removed, so check the Changes panel for removed rules before proposing.</Alert>
      : null}
    <dl className="meta-list" data-testid="document-provenance">
      <dt>Method</dt><dd>{p.method === 'model' ? <>Model <code>{p.model_id ?? 'unknown'}</code> through the model gateway</> : p.method === 'template' ? 'Rule-template matcher' : p.method}</dd>
      <dt>Prompt version</dt><dd><code>{p.prompt_version || '—'}</code></dd>
      <dt>Prompt SHA-256</dt><dd><Digest value={p.prompt_sha256} /></dd>
      <dt>Answer SHA-256</dt><dd><Digest value={p.response_sha256} /></dd>
      <dt>Drafted by</dt><dd><Who id={p.created_by} /></dd>
    </dl>
    {doc.errors.length > 0 ? <div data-testid="document-errors">
      <h3>Validation errors</h3>
      <ul className="problem-list">{doc.errors.map((e, i) => <li key={`${e.code}-${e.pointer}-${i}`}>
        {errorText(e.code)}{e.pointer ? <> <code>{e.pointer}</code></> : null}</li>)}</ul>
    </div> : validated ? <p className="muted small">The drafted overlay validates against the template&apos;s schema, and the template&apos;s own
      tests and every test case pass against it on the server.</p> : null}
    {doc.notes ? <div><h3>Notes</h3><p className="small pre-wrap">{doc.notes}</p></div> : null}
    {doc.rego ? <details><summary>Model&apos;s Rego sketch (not enforced; for the reviewer)</summary>
      <pre className="json-block" aria-label="Model's Rego sketch, not enforced">{doc.rego}</pre></details> : null}
    {doc.prompt ? <details><summary>Prompt ({kib(byteLength(doc.prompt))})</summary><pre className="json-block" aria-label="Prompt">{doc.prompt}</pre></details> : null}
    {doc.answer ? <details><summary>Answer ({kib(byteLength(doc.answer))})</summary><pre className="json-block" aria-label="Answer">{doc.answer}</pre></details>
      : <p className="muted small">The answer was not stored (too long, or not plain text); its digest is above.</p>}
  </div>;
}
