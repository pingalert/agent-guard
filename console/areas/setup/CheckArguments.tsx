'use client';

import { type FormEvent, type ReactElement, useState } from 'react';
import { Form, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { FailedNotice, TextEntry } from './ToolFields';
import {
  ACCEPTED_TEXT, CHECK_HINT, CHECK_RETRY_TEXT, type CheckResult, GONE_TEXT, JSON_PROBLEM_TEXT, type Problems, READ_CAPABILITY, REFUSED_TEXT, argumentsProblem, checkArguments,
  signedOut, versionHref,
} from './tools';

export function CheckNotice({ name, ordinal, result }: { name: string; ordinal: number; result: CheckResult }): ReactElement {
  switch (result.kind) {
    case 'accepted': return <Toast tone="success" title={ACCEPTED_TEXT} />;
    case 'refused': return <Toast tone="error" title={REFUSED_TEXT} />;
    case 'gone': return <Toast tone="error" title={GONE_TEXT} />;
    case 'failed': return <FailedNotice outcome={result.outcome} capability={READ_CAPABILITY} retryHref={versionHref(name, ordinal)} retryText={CHECK_RETRY_TEXT} />;
  }
}

/** Checks the arguments of a call against the version's schema. They live in this form only: the API stores nothing, and neither does the console. */
export function CheckArguments({ name, ordinal }: { name: string; ordinal: number }): ReactElement {
  const [keep] = useState(() => keyKeeper());
  const [text, setText] = useState('');
  const [problems, setProblems] = useState<Problems>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CheckResult | null>(null);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const problem = argumentsProblem(text);
    setResult(null);
    setProblems(problem === null ? {} : { args: JSON_PROBLEM_TEXT[problem] });
    if (problem !== null) return;
    setBusy(true);
    const answer = await checkArguments(name, ordinal, text, keep(text));
    setBusy(false);
    setResult(answer);
    if (signedOut(answer)) goToSignIn();
  }

  return (
    <div className="ag-tool-form">
      <Form label="Check arguments" submitLabel="Check" busy={busy} fields={problems} onSubmit={onSubmit}>
        <TextEntry label="Arguments" name="args" hint={CHECK_HINT} problems={problems} multiline code value={text}
          onValue={value => { setText(value); setResult(null); }} />
      </Form>
      {result ? <CheckNotice name={name} ordinal={ordinal} result={result} /> : null}
    </div>
  );
}
