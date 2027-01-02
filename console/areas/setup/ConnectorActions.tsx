'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, DetailPanel, Form, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { FailedNotice, TextEntry } from './ConnectorFields';
import {
  CONNECTORS_PATH, type ChangeResult, type ConnectorChange, DELETED_TEXT, DELETE_TITLE, DISCOVERED_PATH, type DeleteResult, GONE_TEXT, MANAGE_CAPABILITY,
  NAME_HINT, NAME_MOVED_TEXT, NO_ANSWER_TEXT, type Problems, READ_CAPABILITY, RENAMED_TEXT, SAME_NAME_TEXT, SYNC_OFF_TEXT, SYNC_TEXT, type SyncResult,
  TURNED_OFF_TEXT, TURNED_ON_TEXT, TURN_ON_HINT, changeConnector, connectorHref, nameProblem, quarantinedText, removeConnector, signedOut, syncNow, syncedText,
  unanswered, valueOf,
} from './connectors';
import { textOf } from './roles';
import { QUARANTINE_REASON_TEXT } from './setup-labels';

export type ConnectorFacts = { id: string; kind: string; name: string; enabled: boolean; deleted: boolean; updatedAt: string };

export function SyncNotice({ id, result }: { id: string; result: SyncResult }): ReactElement {
  switch (result.kind) {
    case 'synced': return <Toast tone="success" title={syncedText(result.counts)}>
      {result.counts.quarantined > 0 ? <>
        <p>{quarantinedText(result.counts.quarantined)}</p>
        <ul>{result.counts.reasons.map(([reason, count]) => <li key={reason}>{textOf(QUARANTINE_REASON_TEXT, reason, reason)}: {count}</li>)}</ul>
      </> : null}
      <p><a href={DISCOVERED_PATH}>See the discovered agents</a></p>
    </Toast>;
    case 'refused': return <Toast tone="error" title={result.text} />;
    case 'no_answer': return <Toast tone="error" title={NO_ANSWER_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={READ_CAPABILITY} retryHref={connectorHref(id)} />;
  }
}

/** Syncs the connector while it is on. The API keeps no result, so this holds the last one until the person leaves the page. */
export function SyncConnector({ connector }: { connector: ConnectorFacts }): ReactElement | null {
  const { id, kind, enabled, deleted } = connector;
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SyncResult | null>(null);

  async function onSync() {
    if (busy) return;
    setBusy(true);
    setResult(null);
    const answer = await syncNow(id, kind, keys.keep({ id }));
    setBusy(false);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (answer.kind !== 'no_answer') setKeys({ keep: keyKeeper() });
  }

  if (deleted && result === null) return null;
  return (
    <DetailPanel title="Sync" fields={[]}>
      {deleted ? null : <p>{enabled ? SYNC_TEXT : SYNC_OFF_TEXT}</p>}
      {enabled && !deleted ? <Button variant="primary" disabled={busy} onClick={() => void onSync()}>{busy ? 'Syncing…' : 'Sync now'}</Button> : null}
      {result ? <SyncNotice id={id} result={result} /> : null}
    </DetailPanel>
  );
}

export function ChangeNotice({ id, result }: { id: string; result: ChangeResult }): ReactElement {
  switch (result.kind) {
    case 'renamed': return <Toast tone="success" title={RENAMED_TEXT} />;
    case 'turned_on': return <Toast tone="success" title={TURNED_ON_TEXT} />;
    case 'turned_off': return <Toast tone="success" title={TURNED_OFF_TEXT} />;
    case 'same': return <Toast tone="info" title={SAME_NAME_TEXT} />;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={MANAGE_CAPABILITY} retryHref={connectorHref(id)} />;
  }
}

/**
 * Renames the connector and turns it on or off, one field a request. The API keeps the last write, so a name that someone
 * else changed under an edit is said here, and the edit stays until the person reloads or saves it. A change whose answer
 * was lost reads as done once a refresh shows it.
 */
export function ConnectorSettings({ connector }: { connector: ConnectorFacts }): ReactElement | null {
  const { id, name, enabled, deleted, updatedAt } = connector;
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [opened, setOpened] = useState({ name, updatedAt });
  const [value, setValue] = useState(name);
  const [problems, setProblems] = useState<Problems>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ChangeResult | null>(null);
  const [sent, setSent] = useState<ConnectorChange | null>(null);
  const dirty = value.trim() !== opened.name;
  const newer = name !== opened.name && Date.parse(updatedAt) > Date.parse(opened.updatedAt);

  function start(from: { name: string; updatedAt: string }) {
    setOpened(from);
    setValue(from.name);
    setProblems({});
  }
  if (newer && (!dirty || value.trim() === name)) start({ name, updatedAt });
  const open = result !== null && unanswered(result);
  // A deleted connector is off as well, so that does not show that turning it off went through.
  if (open && sent !== null && ('name' in sent ? name === sent.name : !deleted && enabled === sent.enabled)) {
    setResult({ kind: 'name' in sent ? 'renamed' : sent.enabled ? 'turned_on' : 'turned_off' });
    setKeys({ keep: keyKeeper() });
  }

  async function send(change: ConnectorChange) {
    setBusy(true);
    setResult(null);
    setSent(change);
    const answer = await changeConnector(id, change, keys.keep(change));
    setBusy(false);
    setResult(answer.result);
    if (answer.saved !== null && 'name' in change) start({ name: answer.saved.name, updatedAt: answer.saved.updated_at });
    if (signedOut(answer.result)) return goToSignIn();
    // The same change made again later is a new request, never a replay: someone may have undone it in between.
    if (!unanswered(answer.result)) setKeys({ keep: keyKeeper() });
    if (answer.result.kind !== 'failed') router.refresh();
  }

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const next = valueOf(event.currentTarget, 'name');
    const problem = nameProblem(next);
    setProblems(problem === null ? {} : { name: problem });
    if (problem !== null) return setResult(null);
    if (next === opened.name) return setResult({ kind: 'same' });
    void send({ name: next });
  }

  function onReload() {
    start({ name, updatedAt });
    setResult(null);
    router.refresh();
  }

  // Nothing can be tried again on a deleted connector.
  if (deleted) return result && !open ? <ChangeNotice id={id} result={result} /> : null;
  return (
    <DetailPanel title="Settings" fields={[]}>
      <Form label="Rename the connector" submitLabel="Save name" busy={busy} fields={problems} onSubmit={onSubmit}>
        <TextEntry label="Name" name="name" hint={NAME_HINT} problems={problems} value={value} onValue={setValue} />
      </Form>
      {newer && dirty ? <Toast tone="info" title={NAME_MOVED_TEXT}><Button onClick={onReload}>Reload</Button></Toast> : null}
      <p>{enabled ? 'This connector is on.' : 'This connector is off.'} {TURN_ON_HINT}</p>
      <Button disabled={busy} onClick={() => void send({ enabled: !enabled })}>{enabled ? 'Turn off' : 'Turn on'}</Button>
      {result ? <ChangeNotice id={id} result={result} /> : null}
    </DetailPanel>
  );
}

export function DeleteNotice({ id, result }: { id: string; result: DeleteResult }): ReactElement {
  switch (result.kind) {
    case 'deleted': return <Toast tone="success" title={DELETED_TEXT}><a href={CONNECTORS_PATH}>All connectors</a></Toast>;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={MANAGE_CAPABILITY} retryHref={connectorHref(id)} />;
  }
}

/** Deletes the connector. The page renders it whatever the state, so its notice stays once the refresh shows the deleted record. */
export function DeleteConnector({ connector }: { connector: ConnectorFacts }): ReactElement | null {
  const { id, name, deleted } = connector;
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<DeleteResult | null>(null);

  async function onConfirm() {
    if (busy || !asking) return;
    setBusy(true);
    const answer = await removeConnector(id, keys.keep({ id }));
    setBusy(false);
    setAsking(false);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind !== 'failed') router.refresh();
  }

  // The answer may be lost and the connector still deleted: the refreshed page shows it.
  const shown: DeleteResult | null = deleted && result !== null && unanswered(result) ? { kind: 'deleted' } : result;
  const notice = shown ? <DeleteNotice id={id} result={shown} /> : null;
  if (deleted || result?.kind === 'deleted') return notice;
  return (
    <DetailPanel title="Delete this connector" fields={[]}>
      <p>The agents it found are kept. To stop syncing for a while, turn it off instead.</p>
      <Button variant="danger" disabled={busy} onClick={() => { setResult(null); setAsking(true); }}>Delete connector</Button>
      <ConfirmDialog open={asking} title={DELETE_TITLE} confirmLabel="Delete connector" destructive busy={busy} target={{ label: 'Connector', name, id }}
        onConfirm={() => void onConfirm()} onCancel={() => setAsking(false)} />
      {notice}
    </DetailPanel>
  );
}
