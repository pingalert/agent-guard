'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { ConfirmDialog, Form, SelectField, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { FailedNotice, TextEntry } from './ToolFields';
import {
  NAME_HINT, NAME_TAKEN_TEXT, NEW_TOOL_PATH, NO_SERVER_TEXT, type Problems, REGISTERED_TEXT, REGISTER_CAPABILITY, REGISTER_TITLE, type RegisterResult,
  type ToolInput, newVersionHref, registerTool, signedOut, toolHref, toolProblems, unanswered,
} from './tools';

export function RegisterNotice({ result }: { result: RegisterResult }): ReactElement {
  switch (result.kind) {
    case 'registered': return <Toast tone="success" title={REGISTERED_TEXT}>
      <p><a href={newVersionHref(result.name)}>Add its first version</a></p>
      <p><a href={toolHref(result.name)}>Open {result.name}</a></p>
    </Toast>;
    case 'taken': return <Toast tone="error" title={NAME_TAKEN_TEXT} />;
    case 'no_server': return <Toast tone="error" title={NO_SERVER_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={REGISTER_CAPABILITY} retryHref={NEW_TOOL_PATH} />;
  }
}

/** Registers a tool. `servers` is null when the MCP servers could not be read: the tool can be given one later. */
export function NewTool({ servers }: { servers: readonly string[] | null }): ReactElement {
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [problems, setProblems] = useState<Problems>({});
  const [pending, setPending] = useState<ToolInput | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<RegisterResult | null>(null);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const form = new FormData(event.currentTarget);
    const text = (name: string) => { const value = form.get(name); return typeof value === 'string' ? value.trim() : ''; };
    const input = { name: text('name'), description: text('description'), server: text('mcp_server_ref') };
    const found = toolProblems(input);
    setResult(null);
    setProblems(found);
    if (Object.keys(found).length === 0) setPending(input);
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setBusy(true);
    const answer = await registerTool(pending, keys.keep(pending));
    setBusy(false);
    setPending(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
  }

  if (result?.kind === 'registered') return <RegisterNotice result={result} />;
  return <>
    <Form label="Register a tool" submitLabel="Register tool" busy={busy} fields={problems} onSubmit={onSubmit}>
      <TextEntry label="Name" name="name" hint={NAME_HINT} problems={problems} />
      <TextEntry label="Description" name="description" multiline problems={problems}
        hint="Optional, at most 1,024 characters. An agent reads the description of a version, which starts from this one." />
      {servers === null
        ? <p className="ag-field-hint">The MCP servers could not be read. You can register the tool now and choose its server later.</p>
        : <SelectField label="MCP server" name="mcp_server_ref" fields={problems}
          options={[{ value: '', label: 'None' }, ...servers.map(name => ({ value: name, label: name }))]} />}
    </Form>
    {pending ? <ConfirmDialog open title={REGISTER_TITLE} confirmLabel="Register tool" busy={busy} target={{ label: 'Tool', name: pending.name }}
      onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
    {result ? <RegisterNotice result={result} /> : null}
  </>;
}
