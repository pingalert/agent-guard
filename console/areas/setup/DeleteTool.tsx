'use client';

import { type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { FailedNotice } from './ToolFields';
import {
  DELETED_TEXT, DELETE_CHANGED_TEXT, DELETE_TEXT, DELETE_TITLE, type DeleteResult, GONE_TEXT, REGISTER_CAPABILITY, TOOLS_PATH, removeTool, signedOut,
  toolHref, unanswered,
} from './tools';

export function DeleteNotice({ name, result }: { name: string; result: DeleteResult }): ReactElement {
  switch (result.kind) {
    case 'deleted': return <Toast tone="success" title={DELETED_TEXT}><a href={TOOLS_PATH}>All tools</a></Toast>;
    case 'changed': return <Toast tone="error" title={DELETE_CHANGED_TEXT} />;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={REGISTER_CAPABILITY} retryHref={toolHref(name)} />;
  }
}

/** Deletes the tool at the version on screen when the dialog opened. The page is not refreshed after it: it would only say Not found. */
export function DeleteTool({ name, version }: { name: string; version: number }): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [asked, setAsked] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<DeleteResult | null>(null);

  async function onConfirm() {
    if (busy || asked === null) return;
    setBusy(true);
    const answer = await removeTool(name, asked, keys.keep({ name, version: asked }));
    setBusy(false);
    setAsked(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
  }

  function onReload() {
    setResult(null);
    router.refresh();
  }

  if (result?.kind === 'deleted') return <DeleteNotice name={name} result={result} />;
  return <>
    <p>{DELETE_TEXT}</p>
    <Button variant="danger" disabled={busy} onClick={() => { setResult(null); setAsked(version); }}>Delete tool</Button>
    <ConfirmDialog open={asked !== null} title={DELETE_TITLE} confirmLabel="Delete tool" destructive busy={busy} target={{ label: 'Tool', name }}
      onConfirm={() => void onConfirm()} onCancel={() => setAsked(null)} />
    {result ? <DeleteNotice name={name} result={result} /> : null}
    {result?.kind === 'changed' ? <Button onClick={onReload}>Reload</Button> : null}
  </>;
}
