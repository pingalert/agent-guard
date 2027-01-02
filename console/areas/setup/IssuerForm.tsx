'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Button, ConfirmDialog, Form, Toast } from '../../design';
import type { TrustedIssuerView } from '../../lib/api/calls';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { ChangeNotice, ChoiceEntry, TextEntry } from './IssuerFields';
import {
  ADD_REFUSED_TEXT, ADD_TITLE, AUDIENCE_HINT, type AgentOption, CHANGE_REFUSED_TEXT, CHANGE_TITLE, type ChangeResult, GITHUB_TEXT, ISSUER_HINT, type IssuerChange,
  type IssuerInput, KEYS_HINT, LIFETIME_HINT, MAX_SUBJECTS, MOVED_TEXT, NAME_HINT, NEW_ISSUER_PATH, POWER_TEXT, type Problems, SUBJECTS_HINT, type SubjectRow, type Waiting,
  inputOf, issuerHref, issuerProblems, looseGitHub, newSince, ownAudience, putChange, requestChange, sameInput, signedOut, stampOf, unanswered, withRow, withoutCredentials,
} from './issuers';

/**
 * `name` is null for a new issuer. `issuer` is the registration as last read: null for a new one, and while it cannot be
 * read. `blocked` says why there is no form now; what was entered and any answer are kept meanwhile.
 */
export type IssuerFormProps = {
  tenantId: string; name: string | null; issuer: TrustedIssuerView | null; taken: readonly string[]; agents: readonly AgentOption[]; waiting: Waiting | null; blocked: string | null;
};

/**
 * Asks for a new issuer, or for a change to one. The request names the revision the form was opened on, never the one a
 * refresh brought since. A refresh to another registration starts an untouched form again, and leaves a changed one as it
 * is with a Reload button. The page always renders it, even when a read fails, so nothing here is lost to a refresh.
 */
export function IssuerForm({ tenantId, name, issuer, taken, agents, waiting, blocked }: IssuerFormProps): ReactElement {
  const router = useRouter();
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  const [opened, setOpened] = useState(issuer);
  const [seen, setSeen] = useState(stampOf(issuer));
  const [input, setInput] = useState<IssuerInput>(inputOf(issuer));
  const [problems, setProblems] = useState<Problems>({});
  const [pending, setPending] = useState<IssuerChange | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ChangeResult | null>(null);
  const [before, setBefore] = useState<Waiting | null>(null);
  const dirty = !sameInput(input, inputOf(opened));
  const change = (next: Partial<IssuerInput>) => setInput(current => ({ ...current, ...next }));
  const changeRow = (key: number, next: Partial<SubjectRow>) =>
    setInput(current => ({ ...current, rows: current.rows.map(row => (row.key === key ? { ...row, ...next } : row)) }));

  /** A row that goes takes its problems with it: the next row can get its key. */
  function removeRow(key: number) {
    const gone = [`subject-${key}`, `agent-${key}`];
    change({ rows: input.rows.filter(row => row.key !== key) });
    setProblems(current => Object.fromEntries(Object.entries(current).filter(([field]) => !gone.includes(field))));
  }

  function start() {
    setOpened(issuer);
    setInput(inputOf(issuer));
    setProblems({});
    setResult(null);
  }
  if (issuer !== null && stampOf(issuer) !== seen) {
    setSeen(stampOf(issuer));
    if (!dirty && result?.kind !== 'sent') start();
  }
  // The answer was lost and the request was not: say so instead of asking for another try. The key stays, so one is harmless.
  const found = result !== null && unanswered(result) ? newSince(before, waiting) : null;
  if (found !== null) setResult({ kind: 'found', id: found });

  function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    setProblems({});
    if (opened !== null && !dirty) return setResult({ kind: 'same' });
    const wrong = issuerProblems(input, { tenantId, taken: name === null ? taken : null, agents });
    setResult(null);
    setProblems(wrong);
    setInput(withoutCredentials(input, name === null));
    if (Object.keys(wrong).length === 0) setPending(putChange(input, opened === null ? 0 : opened.revision));
  }

  async function onConfirm() {
    if (busy || pending === null) return;
    // Registered again since: the revision could be the same number, so the API could take this for the registration on screen.
    if (issuer?.id !== opened?.id) {
      setPending(null);
      return setResult({ kind: 'stale' });
    }
    setBefore(waiting);
    setBusy(true);
    const answer = await requestChange(pending, keys.keep(pending));
    setBusy(false);
    setPending(null);
    setResult(answer);
    if (signedOut(answer)) return goToSignIn();
    if (!unanswered(answer)) setKeys({ keep: keyKeeper() });
    if (answer.kind === 'sent') router.refresh();
  }

  function onReload() {
    setResult(null);
    if (issuer !== null) start();
    router.refresh();
  }

  const retryHref = (name === null ? null : issuerHref(name)) ?? NEW_ISSUER_PATH;
  const notice = result ? <ChangeNotice result={result} staleText={name === null ? ADD_REFUSED_TEXT : CHANGE_REFUSED_TEXT} retryHref={retryHref} /> : null;
  if (result?.kind === 'sent') return <div className="ag-issuer-group">{notice}</div>;
  if (blocked !== null) return <div className="ag-issuer-group"><p>{blocked}</p>{notice}</div>;
  const moved = issuer !== null && stampOf(issuer) !== stampOf(opened);
  const options = [{ value: '', label: 'Choose an agent' }, ...agents.map(agent => ({ value: agent.id, label: agent.name }))];
  return (
    <div className="ag-issuer-group">
      <Form label={name === null ? 'Add a trusted issuer' : 'Change this issuer'} submitLabel="Send for approval" busy={busy} fields={problems} onSubmit={onSubmit}>
        {name === null ? <TextEntry label="Name" name="name" hint={NAME_HINT} problems={problems} value={input.name} onValue={value => change({ name: value })} /> : null}
        <TextEntry label="Issuer" name="issuer" hint={ISSUER_HINT} problems={problems} value={input.issuer} onValue={value => change({ issuer: value })} />
        <TextEntry label="Audience" name="audience" hint={AUDIENCE_HINT} problems={problems} value={input.audience} onValue={audience => change({ audience })} />
        <div><Button onClick={() => change({ audience: ownAudience(tenantId) })}>{"Use this organisation's audience"}</Button></div>
        <TextEntry label="Key set address" name="jwks_uri" hint={KEYS_HINT} problems={problems} value={input.keys} onValue={value => change({ keys: value })} />
        <TextEntry label="Longest token lifetime, in seconds" name="max_lifetime_seconds" hint={LIFETIME_HINT} problems={problems} value={input.lifetime}
          onValue={lifetime => change({ lifetime })} />
        <div className="ag-field" role="group" aria-label="Token subjects and their agents" aria-describedby="field-subjects-hint">
          <span className="ag-field-label">Token subjects and their agents</span>
          <span className="ag-field-hint" id="field-subjects-hint">{SUBJECTS_HINT}</span>
          {input.rows.map((row, index) => <div className="ag-issuer-row" key={row.key}>
            <TextEntry label={`Subject ${index + 1}`} name={`subject-${row.key}`} problems={problems} value={row.subject} onValue={subject => changeRow(row.key, { subject })} />
            <ChoiceEntry label={`Agent ${index + 1}`} name={`agent-${row.key}`} problems={problems} value={row.agent} onValue={agent => changeRow(row.key, { agent })}
              options={options.some(option => option.value === row.agent) ? options : [...options, { value: row.agent, label: `Deleted agent ${row.agent}` }]} />
            {input.rows.length > 1
              ? <Button onClick={() => removeRow(row.key)}>{`Remove subject ${index + 1}`}</Button> : null}
          </div>)}
        </div>
        {input.rows.length < MAX_SUBJECTS ? <div><Button onClick={() => change({ rows: withRow(input.rows) })}>Add a subject</Button></div> : null}
        {looseGitHub(input) ? <Toast tone="info" title={GITHUB_TEXT} /> : null}
        <p>{POWER_TEXT}</p>
      </Form>
      {pending ? <ConfirmDialog open title={name === null ? ADD_TITLE : CHANGE_TITLE} confirmLabel="Send for approval" busy={busy}
        target={{ label: 'Trusted issuer', name: pending.payload.name }} onConfirm={() => void onConfirm()} onCancel={() => setPending(null)} /> : null}
      {notice}
      {moved && result?.kind !== 'stale' ? <Toast tone="info" title={MOVED_TEXT} /> : null}
      {moved || result?.kind === 'stale' ? <Button onClick={onReload}>Reload</Button> : null}
    </div>
  );
}
