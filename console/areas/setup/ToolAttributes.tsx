'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, Form, Toast } from '../../design';
import type { ToolAttributesView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { type OpenRequest, SendNotice } from './RequestClassification';
import { textOf } from './roles';
import { CLASSIFICATION_TEXT } from './setup-labels';
import { ChoiceEntry, TextEntry, TickEntry } from './ToolFields';
import {
  ATTRIBUTES_CHANGED_TEXT, ATTRIBUTES_MOVED_TEXT, ATTRIBUTES_TITLE, type AttributesInput, OPEN_ATTRIBUTES_TEXT, OUTPUT_CLASSIFICATIONS, OUTPUT_SCHEMA_HINT,
  type Problems, type SendResult, UNCHECKED_TEXT, attributesBody, attributesInput, attributesProblems, requestAttributes, requestHref, signedOut, unanswered,
  versionHref,
} from './tools';

const TICKS = [
  { value: 'reads_private_data', label: 'Reads private data', key: 'readsPrivate' },
  { value: 'ingests_untrusted_content', label: 'Takes in untrusted content', key: 'ingestsUntrusted' },
  { value: 'external_egress', label: 'Sends data outside the organisation', key: 'egress' },
] as const;

export type ToolAttributesProps = { name: string; ordinal: number; attributes: ToolAttributesView; open: OpenRequest };

/**
 * The attributes a person sends for approval. A request names the revision the form was opened with, never the one a
 * refresh brought since. A refresh to another revision starts an untouched form again, and leaves a changed one as it is
 * with a Reload button. The page always renders it, so the answer to a request stays on screen through the refresh.
 */
export function ToolAttributes({ name, ordinal, attributes, open }: ToolAttributesProps): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [base, setBase] = useState({ revision: attributes.revision, text: JSON.stringify(attributesInput(attributes)) });
  const [seen, setSeen] = useState(attributes.revision);
  const [input, setInput] = useState<AttributesInput>(attributesInput(attributes));
  const [problems, setProblems] = useState<Problems>({});
  const [pending, setPending] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SendResult | null>(null);
  // What was sent for approval is no longer unsaved input.
  const dirty = JSON.stringify(input) !== base.text && result?.kind !== 'sent';
  const change = (next: Partial<AttributesInput>) => { setInput(current => ({ ...current, ...next })); if (result?.kind === 'sent') setResult(null); };

  function start() {
    const fresh = attributesInput(attributes);
    setBase({ revision: attributes.revision, text: JSON.stringify(fresh) });
    setInput(fresh);
    setProblems({});
    setResult(null);
  }
  if (attributes.revision !== seen) {
    setSeen(attributes.revision);
    if (!dirty && pending === null) start();
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const found = attributesProblems(input);
    setResult(null);
    setProblems(found);
    if (Object.keys(found).length === 0) setPending(attributesBody(name, ordinal, base.revision, input));
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setBusy(true);
    const answer = await requestAttributes(pending, keys.keep(pending));
    setBusy(false);
    setPending(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind === 'sent') router.refresh();
  }

  function onReload() {
    start();
    router.refresh();
  }

  const moved = attributes.revision !== base.revision;
  return (
    <div className="ag-tool-form">
      {typeof open === 'string' && result?.kind !== 'sent' ? <p>{OPEN_ATTRIBUTES_TEXT} <a href={requestHref(open)}>View the change request</a></p> : null}
      {open === undefined ? <p className="ag-home-muted">{UNCHECKED_TEXT}</p> : null}
      <Form label="Change the attributes" submitLabel="Send for approval" busy={busy} fields={problems} onSubmit={onSubmit}>
        <ChoiceEntry label="Output classification" name="output_classification" problems={problems} value={input.classification}
          onValue={classification => change({ classification })} options={OUTPUT_CLASSIFICATIONS.map(value => ({ value, label: textOf(CLASSIFICATION_TEXT, value, value) }))} />
        <TickEntry label="What a call does" name="attributes" problems={{}} options={TICKS} chosen={TICKS.filter(tick => input[tick.key]).map(tick => tick.value)}
          onToggle={value => { const tick = TICKS.find(item => item.value === value); if (tick) change({ [tick.key]: !input[tick.key] }); }} />
        <TextEntry label="Output schema" name="output_schema" hint={OUTPUT_SCHEMA_HINT} problems={problems} multiline code value={input.schema}
          onValue={schema => change({ schema })} />
      </Form>
      {pending !== null ? <ConfirmDialog open title={ATTRIBUTES_TITLE} confirmLabel="Send for approval" busy={busy}
        target={{ label: 'Attributes of', name: `${name} version ${ordinal}` }} onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
      {result ? <SendNotice result={result} staleText={ATTRIBUTES_CHANGED_TEXT} retryHref={versionHref(name, ordinal)} /> : null}
      {moved && result?.kind !== 'stale' ? <Toast tone="info" title={ATTRIBUTES_MOVED_TEXT} /> : null}
      {moved || result?.kind === 'stale' ? <Button onClick={onReload}>Reload</Button> : null}
    </div>
  );
}
