'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { Button, ConfirmDialog, CopyableId, Icon, Toast } from '../../design';
import { keyKeeper } from '../../lib/api/mutate';
import { goToSignIn } from '../../lib/session/return-path';
import { OutcomeState } from '../../lib/shell/OutcomeState';
import {
  ENGAGE_CONFLICT_TEXT, ENGAGE_PATH, ENGAGE_REFUSED_TEXT, ENGAGE_RETRY_TEXT, ENGAGED_TEXT, EXPIRY_CHOICES, EXPIRY_TEXT, type EngageBody, type EngageProblem,
  type EngageResult, type ExpiryChoice, KILL_CAPABILITY, type KillScope, PROBLEM_TEXT, TARGET_NOT_FOUND_TEXT, TENANT_WARNING, type Tenant,
  engageBody, engageKill, engageProblems, killHref, tenantLabel,
} from './kills';
import { SCOPE_TEXT } from './labels';

export type EngageState = {
  expiry: ExpiryChoice; confirmText: string; problems: readonly EngageProblem[]; asking: boolean; busy: boolean;
  held: { intent: string; body: EngageBody } | null; result: EngageResult | null;
};
export const INITIAL_ENGAGE: EngageState = { expiry: 'none', confirmText: '', problems: [], asking: false, busy: false, held: null, result: null };
export type EngageKillProps = { scope: KillScope; scopeId: string; targetName: string; tenant: Tenant };

/**
 * No answer came back, so the kill may already be engaged. The held body and key replay on the next Engage kill, so
 * this notice offers no link that would leave the form and drop them.
 */
function EngageRetryNotice({ requestId }: { requestId?: string }) {
  return <Toast tone="error" title={ENGAGE_RETRY_TEXT}>
    {requestId ? <p className="ag-state-id">Request ID <CopyableId value={requestId} label="request ID" /></p> : null}
  </Toast>;
}

/** An engage's answer as fixed copy, never the API's message. */
export function EngageNotice({ result }: { result: EngageResult }) {
  if (result.kind === 'engaged') return <Toast tone="success" title={ENGAGED_TEXT} />;
  switch (result.outcome.kind) {
    case 'unauthenticated': return null;
    case 'field': return <Toast tone="error" title={ENGAGE_REFUSED_TEXT} />;
    case 'not_found': return <Toast tone="error" title={TARGET_NOT_FOUND_TEXT} />;
    case 'conflict': return <Toast tone="error" title={ENGAGE_CONFLICT_TEXT} />;
    case 'retry': return <EngageRetryNotice requestId={result.outcome.requestId} />;
    default: return <OutcomeState outcome={result.outcome} capability={KILL_CAPABILITY} retryHref={ENGAGE_PATH} />;
  }
}

function Problem({ problem }: { problem: string }) {
  return <p className="ag-field-error"><Icon name="alert" /> {problem}</p>;
}

export function EngageKillView({ scope, targetName, tenant, state, onExpiry, onConfirmText, onEngage, onConfirm, onCancel }: EngageKillProps & {
  state: EngageState; onExpiry: (choice: ExpiryChoice) => void; onConfirmText: (text: string) => void; onEngage: () => void;
  onConfirm: (reason: string | undefined) => Promise<void>; onCancel: () => void;
}) {
  const has = (problem: EngageProblem) => state.problems.includes(problem);
  return <>
    <section className="ag-form" aria-label="Engage a kill">
      <dl className="ag-detail-fields">
        <div className="ag-detail-field"><dt>Scope</dt><dd>{SCOPE_TEXT[scope]}</dd></div>
        <div className="ag-detail-field"><dt>Target</dt><dd>{targetName}</dd></div>
      </dl>
      {has('scope') ? <Problem problem={PROBLEM_TEXT.scope} /> : null}
      {has('target') ? <Problem problem={PROBLEM_TEXT.target} /> : null}
      {scope === 'tenant' ? <div className="ag-field">
        <p>{TENANT_WARNING}</p>
        <label className="ag-field-label" htmlFor="engage-confirm">Type <strong>{tenantLabel(tenant)}</strong> to confirm</label>
        <input className="ag-input" type="text" id="engage-confirm" name="confirm" autoComplete="off" value={state.confirmText}
          aria-invalid={has('confirm') ? 'true' : undefined} onChange={event => onConfirmText(event.target.value)} />
        {has('confirm') ? <Problem problem={PROBLEM_TEXT.confirm} /> : null}
      </div> : null}
      <div className="ag-field">
        <label className="ag-field-label" htmlFor="engage-expiry">Expires</label>
        <select className="ag-input" id="engage-expiry" name="expiry" value={state.expiry}
          onChange={event => onExpiry(event.target.value as ExpiryChoice)}>
          {EXPIRY_CHOICES.map(choice => <option key={choice} value={choice}>{EXPIRY_TEXT[choice]}</option>)}
        </select>
      </div>
      {has('reason') ? <Problem problem={PROBLEM_TEXT.reason} /> : null}
      {state.result ? <EngageNotice result={state.result} /> : null}
      <div className="ag-form-actions"><Button variant="danger" disabled={state.busy} onClick={onEngage}>Engage kill</Button></div>
    </section>
    <ConfirmDialog open={state.asking} busy={state.busy} destructive reason="required" title="Engage this kill?" confirmLabel="Engage kill"
      target={{ label: SCOPE_TEXT[scope], name: targetName }} onConfirm={reason => { void onConfirm(reason); }} onCancel={onCancel} />
  </>;
}

/**
 * The engage form for one chosen target. One intended kill (target, reason and expiry) keeps its body, expiry
 * instant included, and its Idempotency-Key until the API answers, so a retry or a second click lands on the same kill.
 */
export function EngageKill(props: EngageKillProps) {
  const { scope, scopeId, tenant } = props;
  const router = useRouter();
  const [state, setState] = useState<EngageState>(INITIAL_ENGAGE);
  const [keys, setKeys] = useState({ keep: keyKeeper() });
  function onEngage() {
    if (state.busy) return;
    const problems = engageProblems({ scope, scopeId, confirmText: state.confirmText }, tenant);
    setState(current => (problems.length > 0 ? { ...current, problems } : { ...current, problems: [], asking: true, result: null }));
  }
  function onCancel() {
    setState(current => (current.busy ? current : { ...current, asking: false }));
  }
  async function confirm(reason: string | undefined) {
    if (state.busy || !state.asking) return;
    const text = reason ?? '';
    const problems = engageProblems({ scope, scopeId, reason: text, confirmText: state.confirmText }, tenant);
    if (problems.length > 0) return setState(current => ({ ...current, problems, asking: false }));
    const intent = JSON.stringify({ scope, scopeId, reason: text, expiry: state.expiry });
    const body = state.held?.intent === intent ? state.held.body : engageBody(scope, scopeId, text, state.expiry, new Date(), tenant);
    setState(current => ({ ...current, busy: true, held: { intent, body } }));
    const result = await engageKill(body, keys.keep(body));
    const unanswered = result.kind === 'failed' && result.outcome.kind === 'retry';
    setState(current => ({ ...current, busy: false, asking: false, result, held: unanswered ? current.held : null }));
    if (result.kind === 'failed' && result.outcome.kind === 'unauthenticated') return goToSignIn();
    // Only an unanswered engage replays its key and body; any answer starts the next engage afresh.
    if (!unanswered) setKeys({ keep: keyKeeper() });
    if (result.kind === 'engaged') router.push(killHref(result.id));
  }
  return <EngageKillView {...props} state={state}
    onExpiry={choice => setState(current => ({ ...current, expiry: choice }))}
    onConfirmText={text => setState(current => ({ ...current, confirmText: text }))}
    onEngage={onEngage} onConfirm={confirm} onCancel={onCancel} />;
}
