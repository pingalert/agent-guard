'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ConfirmDialog, Form, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import {
  DECLARED_HINT, MCP_CAPABILITY, REFERENCE_HINT, REGISTER_SERVER_TITLE, SERVER_NAME_HINT, SERVER_REGISTERED_TEXT, SERVER_TAKEN_TEXT, type ServerInput,
  type ServerResult, linesOf, registerServer, serverProblems, takeReference,
} from './mcp-servers';
import { FailedNotice, TextEntry } from './ToolFields';
import { MCP_SERVERS_PATH, type Problems, serverHref, signedOut, unanswered } from './tools';

export function ServerNotice({ result }: { result: ServerResult }): ReactElement {
  switch (result.kind) {
    case 'registered': return <Toast tone="success" title={SERVER_REGISTERED_TEXT}><a href={serverHref(result.name)}>Open {result.name}</a></Toast>;
    case 'taken': return <Toast tone="error" title={SERVER_TAKEN_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={MCP_CAPABILITY} retryHref={MCP_SERVERS_PATH} />;
  }
}

/** Registers an MCP server. A registered one leaves an empty form, and the notice beside it stays through the refresh. */
export function NewMcpServer(): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [round, setRound] = useState(0);
  const [problems, setProblems] = useState<Problems>({});
  const [pending, setPending] = useState<ServerInput | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ServerResult | null>(null);

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const reference = takeReference(event.currentTarget);
    const form = new FormData(event.currentTarget);
    const text = (name: string) => { const value = form.get(name); return typeof value === 'string' ? value : ''; };
    const input = { name: text('name').trim(), endpoint_ref: reference, declared_tools: linesOf(text('declared_tools')) };
    const found = serverProblems(input);
    setResult(null);
    setProblems(found);
    if (reference !== null && Object.keys(found).length === 0) setPending({ ...input, endpoint_ref: reference });
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    setBusy(true);
    const answer = await registerServer(pending, keys.keep(pending));
    setBusy(false);
    setPending(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind !== 'registered') return;
    setRound(current => current + 1);
    router.refresh();
  }

  return <>
    <Form key={round} label="Register an MCP server" submitLabel="Register server" busy={busy} fields={problems} onSubmit={onSubmit}>
      <TextEntry label="Name" name="name" hint={SERVER_NAME_HINT} problems={problems} />
      <TextEntry label="Address reference" name="endpoint_ref" hint={REFERENCE_HINT} problems={problems} />
      <TextEntry label="Tools it serves" name="declared_tools" multiline hint={DECLARED_HINT} problems={problems} />
    </Form>
    {pending ? <ConfirmDialog open title={REGISTER_SERVER_TITLE} confirmLabel="Register server" busy={busy} target={{ label: 'MCP server', name: pending.name }}
      onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
    {result ? <ServerNotice result={result} /> : null}
  </>;
}
