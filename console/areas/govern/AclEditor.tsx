'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, type FieldErrors, Form, SelectField, TextField, Toast } from '../../design';
import type { AclView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import {
  ACL_LOST_TEXT, ACL_MOVED_TEXT, type AclInput, type AclProblem, type AclResult, CLASSIFICATIONS, CLASSIFICATION_TEXT, INJECTION_ACTIONS, INJECTION_TEXT, LIST_HINT, QUARANTINE_NOTE, REGIONS_HINT,
  SOURCE_ID_HINT, aclProblems, aclText, isLanded, isSourceId, listOf, saveAcl, sourceHref, thresholdOf,
} from './context';

const PROBLEM_FIELD: Readonly<Record<AclProblem, string>> = {
  principals: 'allow_principals', purposes: 'allow_purposes', classification: 'max_classification', regions: 'allow_regions',
  threshold: 'injection_threshold', action: 'on_injection',
};

/** The access list a submitted form asks for. */
export function aclInputOf(form: FormData): AclInput {
  const text = (name: string) => { const value = form.get(name); return typeof value === 'string' ? value : ''; };
  return {
    allow_principals: listOf(text('allow_principals')), allow_purposes: listOf(text('allow_purposes')), max_classification: text('max_classification'),
    allow_regions: listOf(text('allow_regions')), injection_threshold: thresholdOf(text('injection_threshold')), on_injection: text('on_injection'),
  };
}

/** The form's field errors for these problems, keyed by field name. */
export function aclFieldErrors(problems: readonly AclProblem[]): Record<string, string> {
  return Object.fromEntries(problems.map(problem => [PROBLEM_FIELD[problem], 'invalid']));
}

/** The answer to a save. A save whose answer never came says so for an add, which can be sent again as it is. */
export function AclNotice({ result, adding = false, onReload }: { result: AclResult; adding?: boolean; onReload: () => void }): ReactElement {
  const lost = result.kind === 'failed' && result.outcome.kind === 'retry';
  return <>
    <Toast tone={result.kind === 'saved' ? 'success' : 'error'} title={adding && lost ? ACL_LOST_TEXT : aclText(result)} />
    {result.kind === 'exists' ? <p><a href={sourceHref(result.sourceId)}>Open the access list</a></p> : null}
    {result.kind === 'changed' || (lost && !adding) ? <Button onClick={onReload}>Reload</Button> : null}
  </>;
}

type Pending = { sourceId: string; body: AclInput; version: number | null };

export function AclEditor({ sourceId, initial }: { sourceId: string | null; initial: AclView | null }): ReactElement {
  const router = useRouter();
  // The key of a write stays until that write is saved, so a save whose answer was lost is sent again as the same write.
  const [keys, setKeys] = useState(() => ({ keep: keyKeeper() }));
  const [fields, setFields] = useState<FieldErrors>({});
  // A submitted form waiting for its confirm, with the version it was filled at.
  const [pending, setPending] = useState<Pending | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AclResult | null>(null);
  const [saved, setSaved] = useState<AclView | null>(null);
  // The list the input was typed over. A refresh that brings another version leaves both alone.
  const [held, setHeld] = useState<{ acl: AclView | null } | null>(null);
  // A save that got no answer: a later refresh may show that it landed.
  const [lost, setLost] = useState<Pending | null>(null);
  // The page's list when Reload was pressed after such a save. The refresh brings a new one, and with it the answer.
  const [asked, setAsked] = useState<{ initial: AclView | null } | null>(null);

  // The newest version known here: the page's, or the one the last save returned while the refresh is on its way.
  const stored = initial !== null && saved !== null && saved.version > initial.version ? saved : initial;
  if (lost !== null && lost.version !== null && stored !== null && isLanded(stored, lost.body, lost.version)) settle(stored);
  else if (asked !== null && asked.initial !== initial) {
    // It did not land, so "Reload to check" has been done.
    setAsked(null);
    if (result?.kind === 'failed') setResult(null);
  }
  const base = held === null ? stored : held.acl;
  const moved = base !== null && stored !== null && base.version !== stored.version;

  function settle(acl: AclView) {
    setResult({ kind: 'saved', data: acl });
    setSaved(acl);
    setHeld(null);
    setLost(null);
    setAsked(null);
    setKeys({ keep: keyKeeper() });
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setResult(null);
    setAsked(null);
    setHeld({ acl: base });
    const form = new FormData(event.currentTarget);
    const typed = form.get('source_id');
    const id = sourceId ?? (typeof typed === 'string' ? typed.trim() : '');
    const body = aclInputOf(form);
    const errors = aclFieldErrors(aclProblems(body));
    if (!isSourceId(id)) errors.source_id = 'invalid';
    setFields(errors);
    if (Object.keys(errors).length === 0) setPending({ sourceId: id, body, version: base?.version ?? null });
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setBusy(true);
    const answer = await saveAcl(pending.sourceId, pending.body, pending.version, keys.keep(pending));
    setBusy(false);
    setPending(null);
    if (answer.kind === 'saved') {
      settle(answer.data);
      router.refresh();
      return;
    }
    setResult(answer);
    setLost(answer.kind === 'failed' && answer.outcome.kind === 'retry' ? pending : null);
    if (answer.kind === 'failed' && answer.outcome.kind === 'unauthenticated') goToSignIn();
  }

  // Gives the input up for the latest version; after a lost save it only reads again and keeps the input.
  function onReload() {
    if (moved || result?.kind === 'changed') {
      setResult(null);
      setHeld(null);
      setLost(null);
      setFields({});
    } else {
      setAsked({ initial });
    }
    router.refresh();
  }

  // One notice at a time: a list that moved on replaces an answer about an older version, and a saved notice goes once
  // a version after that save is stored.
  const passed = result?.kind === 'saved' && stored !== null && stored.version !== result.data.version;
  const shown = passed || (moved && result?.kind !== 'changed') ? null : result;

  return <>
    <div onInput={() => {
      if (held === null) setHeld({ acl: base });
      // What is typed now is not what the lost save sent, so a refresh that shows it landed must not empty the form.
      if (lost !== null) setLost(null);
    }}>
      <Form key={base?.version ?? `new ${saved?.source_id ?? ''}`} label={sourceId === null ? 'Add an access list' : 'Edit this access list'} submitLabel="Save access list" fields={fields} busy={busy} onSubmit={onSubmit}>
        {sourceId === null ? <TextField label="Source ID" name="source_id" fields={fields} hint={SOURCE_ID_HINT} /> : null}
        <TextField label="Principals allowed" name="allow_principals" multiline hint={LIST_HINT} fields={fields} defaultValue={base?.allow_principals.join('\n')} />
        <TextField label="Purposes allowed" name="allow_purposes" multiline hint={LIST_HINT} fields={fields} defaultValue={base?.allow_purposes.join('\n')} />
        <SelectField label="Highest classification" name="max_classification" fields={fields} defaultValue={base?.max_classification ?? 'internal'}
          options={CLASSIFICATIONS.map(value => ({ value, label: CLASSIFICATION_TEXT[value] }))} />
        <TextField label="Regions for personal data" name="allow_regions" multiline hint={REGIONS_HINT} fields={fields} defaultValue={base?.allow_regions.join('\n')} />
        <TextField label="Injection threshold" name="injection_threshold" hint="A score from 1 to 100; 70 unless you change it." fields={fields} defaultValue={String(base?.injection_threshold ?? 70)} />
        <SelectField label="When a chunk reaches the threshold" name="on_injection" fields={fields} defaultValue={base?.on_injection ?? 'deny'}
          options={INJECTION_ACTIONS.map(value => ({ value, label: INJECTION_TEXT[value] }))} />
        <p className="ag-field-hint">{QUARANTINE_NOTE}</p>
      </Form>
    </div>
    {pending ? <ConfirmDialog open title={pending.version === null ? 'Save this access list?' : 'Replace this access list?'} confirmLabel="Save access list" busy={busy}
      target={{ label: 'Source', name: pending.sourceId }} onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
    {moved && shown === null && result?.kind !== 'changed' ? <><Toast tone="error" title={ACL_MOVED_TEXT} /><Button onClick={onReload}>Reload</Button></> : null}
    {shown ? <AclNotice result={shown} adding={sourceId === null} onReload={onReload} /> : null}
  </>;
}
