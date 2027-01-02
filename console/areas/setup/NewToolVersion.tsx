'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { ConfirmDialog, Form, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { reasonText } from '../../lib/api/reasons';
import { goToSignIn } from '../../lib/session/return-path';
import { textOf } from './roles';
import { REVERSIBILITY_TEXT, RISK_TEXT } from './setup-labels';
import { ChoiceEntry, FailedNotice, TextEntry, TickEntry } from './ToolFields';
import {
  ADD_REFUSED_TEXT, ADD_TITLE, type AddResult, BASE_RISKS, CLASS_HINT, GONE_TEXT, PIN_HINT, type Problems, REGISTER_CAPABILITY, REVERSIBILITIES,
  SCHEMA_HINT, TOOL_ENVIRONMENTS, TOOL_ENVIRONMENT_TEXT, UNPINNED_TEXT, type VersionInput, addVersion, newVersionHref, requestHref, signedOut, unanswered, versionBody,
  versionHref, versionProblems, waitingText,
} from './tools';

export function AddNotice({ tool, result }: { tool: string; result: AddResult }): ReactElement {
  switch (result.kind) {
    case 'added': return <Toast tone="success" title={`Version ${result.ordinal} added.`}>
      <p>{result.waiting ? waitingText(result.pinned) : 'Its class needs no approval.'}</p>
      <p><a href={versionHref(tool, result.ordinal)}>{result.waiting ? `Open version ${result.ordinal} to request approval` : `Open version ${result.ordinal}`}</a></p>
    </Toast>;
    case 'waiting': return <Toast tone="error" title={reasonText('classification_pending') ?? ''}>
      {result.requestId === null ? null : <a href={requestHref(result.requestId)}>View the change request</a>}
    </Toast>;
    case 'refused': return <Toast tone="error" title={ADD_REFUSED_TEXT} />;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={REGISTER_CAPABILITY} retryHref={newVersionHref(tool)} />;
  }
}

/** Adds a version. On a tool with an MCP server it starts with the server's own definition, which the gateway needs to call the tool there. */
export function NewToolVersion({ tool, server }: { tool: string; server: string | null }): ReactElement {
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [input, setInput] = useState<VersionInput>({
    source: server === null ? 'schema' : 'definition', schema: '', definition: '', description: '', baseRisk: 'high', reversibility: 'irreversible', environments: [],
  });
  const [problems, setProblems] = useState<Problems>({});
  const [pending, setPending] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<AddResult | null>(null);
  const change = (next: Partial<VersionInput>) => setInput(current => ({ ...current, ...next }));

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const found = versionProblems(input);
    setResult(null);
    setProblems(found);
    if (Object.keys(found).length === 0) setPending(versionBody(input));
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setBusy(true);
    const answer = await addVersion(tool, pending, keys.keep(pending));
    setBusy(false);
    setPending(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
  }

  if (result?.kind === 'added') return <AddNotice tool={tool} result={result} />;
  const pinned = input.source === 'definition';
  const toggled = (value: string) => (input.environments.includes(value) ? input.environments.filter(item => item !== value) : [...input.environments, value]);
  return (
    <div className="ag-tool-form">
      <Form label="Add a version" submitLabel="Add version" busy={busy} fields={problems} onSubmit={onSubmit}>
        {server === null ? null : <TickEntry label="Definition" name="source" problems={{}} options={[{ value: 'definition', label: "Paste the tool's definition from the server" }]}
          chosen={[input.source]} onToggle={() => { setProblems({}); change({ source: pinned ? 'schema' : 'definition' }); }} />}
        {server !== null && !pinned ? <p>{UNPINNED_TEXT}</p> : null}
        {pinned
          ? <TextEntry label={`Definition from ${server ?? ''}`} name="mcp_definition" hint={PIN_HINT} problems={problems} multiline code value={input.definition}
            onValue={definition => change({ definition })} />
          : <>
            <TextEntry label="Argument schema" name="json_schema" hint={SCHEMA_HINT} problems={problems} multiline code value={input.schema}
              onValue={schema => change({ schema })} />
            <TextEntry label="Description" name="description" hint="Optional, at most 1,024 characters. Leave it empty to use the description of the tool."
              problems={problems} multiline value={input.description} onValue={description => change({ description })} />
          </>}
        <ChoiceEntry label="Base risk" name="base_risk" problems={problems} value={input.baseRisk} onValue={baseRisk => change({ baseRisk })}
          options={BASE_RISKS.map(value => ({ value, label: textOf(RISK_TEXT, value, value) }))} />
        <ChoiceEntry label="Reversibility" name="reversibility" hint={CLASS_HINT} problems={problems} value={input.reversibility}
          onValue={reversibility => change({ reversibility })} options={REVERSIBILITIES.map(value => ({ value, label: textOf(REVERSIBILITY_TEXT, value, value) }))} />
        <TickEntry label="Environments" name="environments" problems={problems} chosen={input.environments} onToggle={value => change({ environments: toggled(value) })}
          options={TOOL_ENVIRONMENTS.map(value => ({ value, label: TOOL_ENVIRONMENT_TEXT[value] }))} />
      </Form>
      {pending !== null ? <ConfirmDialog open title={ADD_TITLE} confirmLabel="Add version" busy={busy} target={{ label: 'New version of', name: tool }}
        onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
      {result ? <AddNotice tool={tool} result={result} /> : null}
    </div>
  );
}
