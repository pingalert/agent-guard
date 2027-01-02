'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, Form, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { ChoiceEntry, FailedNotice } from './ToolFields';
import {
  BINDING_HINT, BOUND_TEXT, type BindingResult, type BoundTool, GONE_TEXT, REGISTER_CAPABILITY, SAME_TEXT, TOOL_CHANGED_TEXT, TOOL_MOVED_TEXT,
  saveBinding, signedOut, toolHref, unanswered,
} from './tools';

export function BindingNotice({ name, result }: { name: string; result: BindingResult }): ReactElement {
  switch (result.kind) {
    case 'saved': return <Toast tone="success" title={BOUND_TEXT} />;
    case 'same': return <Toast tone="info" title={SAME_TEXT} />;
    case 'changed': return <Toast tone="error" title={TOOL_CHANGED_TEXT} />;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={REGISTER_CAPABILITY} retryHref={toolHref(name)} />;
  }
}

/**
 * The tool's MCP server. A save names the version the choice was made on, never the one a refresh brought since. A
 * refresh to a newer version starts an untouched form again, and leaves a changed one as it is with a Reload button.
 */
export function ToolBinding({ tool, servers }: { tool: BoundTool; servers: readonly string[] }): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [opened, setOpened] = useState(tool);
  const [seen, setSeen] = useState(tool.version);
  const [value, setValue] = useState(tool.server ?? '');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<BindingResult | null>(null);
  const dirty = value !== (opened.server ?? '');

  function start(from: BoundTool) {
    setOpened(from);
    setValue(from.server ?? '');
    setResult(null);
  }
  if (tool.version !== seen) {
    setSeen(tool.version);
    if (!dirty && tool.version !== opened.version) start(tool);
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (!dirty) return setResult({ kind: 'same' });
    const server = value === '' ? null : value;
    setBusy(true);
    setResult(null);
    const answer = await saveBinding(opened, server, keys.keep({ ...opened, server }));
    setBusy(false);
    if (answer.kind === 'saved') start(answer.tool);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind === 'saved') router.refresh();
  }

  function onReload() {
    start(tool.version > opened.version ? tool : opened);
    router.refresh();
  }

  const names = tool.server === null || servers.includes(tool.server) ? servers : [tool.server, ...servers];
  const moved = dirty && tool.version > opened.version;
  return <>
    <Form label="Change the MCP server" submitLabel="Save" busy={busy} onSubmit={onSubmit}>
      <ChoiceEntry label="MCP server" name="mcp_server_ref" hint={BINDING_HINT} problems={{}} value={value} onValue={setValue}
        options={[{ value: '', label: 'None' }, ...names.map(name => ({ value: name, label: name }))]} />
    </Form>
    {result ? <BindingNotice name={tool.name} result={result} /> : null}
    {moved && result?.kind !== 'changed' ? <Toast tone="info" title={TOOL_MOVED_TEXT} /> : null}
    {moved || result?.kind === 'changed' ? <Button onClick={onReload}>Reload</Button> : null}
  </>;
}
