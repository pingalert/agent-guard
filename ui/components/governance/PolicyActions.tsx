/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// the Policy Studio's writes. usePolicyAction runs one at a time, shows the answer inline (the
// refusal reason in a plain sentence, see REASON_COPY) and keeps the JSON pointers of an invalid
// overlay for the draft form. RollbackButton files a rollback change request; NewDraftButton starts a
// draft and opens it.
import { useState, type ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import { toDraft, changeRequestHref, draftCreateBody, draftHref, P, policyCall, policyFailure, type PolicyResult, type PolicyTemplate } from '../../lib/api/policy';
import { useActionGate } from '../access';
import { POLICY_DRAFT, POLICY_PROPOSE } from '../../lib/access';
import { Button } from '../ui/Button';
import { OutcomeAlert, type Outcome } from './shared';

export function usePolicyAction() {
  const router = useRouter();
  const role = useActionGate(POLICY_DRAFT).role;
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<Outcome>(null);
  const [pointers, setPointers] = useState<string[]>([]);
  const [reason, setReason] = useState('');
  async function run(action: string, call: () => Promise<PolicyResult>, onOk: (body: unknown) => ReactNode, options: { refresh?: boolean; mayHaveFiled?: boolean } = {}): Promise<PolicyResult> {
    setBusy(true);
    setOutcome(null);
    setPointers([]);
    setReason('');
    const result = await call();
    setBusy(false);
    if (result.ok) {
      setOutcome({ tone: 'success', text: onOk(result.body) });
      if (options.refresh !== false) router.refresh();
    } else {
      setOutcome({ tone: 'danger', text: policyFailure(action, result, role, options.mayHaveFiled) });
      setPointers(result.pointers);
      setReason(result.reason);
    }
    return result;
  }
  return { busy, outcome, pointers, reason, run, setOutcome };
}

/** Draft writes need policy.draft; the reason names the action and the role. */
export function useWriteGate() {
  const gate = useActionGate(POLICY_DRAFT);
  return { denied: !gate.allowed, reason: gate.allowed ? undefined : gate.reason };
}

/** Proposing (and rolling back, which proposes) needs policy.propose: an agent-owner may edit a draft (policy.draft) but the server refuses its proposal. */
export function useProposeGate() {
  const gate = useActionGate(POLICY_PROPOSE);
  return { denied: !gate.allowed, reason: gate.allowed ? undefined : gate.reason };
}

export function NewDraftButton({ source, templateId, label }: { source: 'current' | 'template'; templateId?: string; label?: string }) {
  const router = useRouter();
  const action = usePolicyAction();
  const gate = useWriteGate();
  async function start() {
    const body = source === 'current' ? { source: 'current' } : { source: 'template', template_id: templateId };
    const result = await action.run('New draft', () => policyCall('POST', P.drafts, 'draft-create', body), () => <>Draft created. Opening it.</>, { refresh: false });
    if (result.ok) {
      const draft = toDraft(result.body);
      if (draft) router.push(draftHref(draft.id));
    }
  }
  return <div className="stack-tight">
    <div className="button-row">
      <Button variant="primary" data-action="new-draft" disabled={action.busy || (source === 'template' && !templateId)} denied={gate.denied} disabledReason={gate.reason} onClick={() => void start()}>
        {action.busy ? 'Creating…' : label ?? (source === 'current' ? 'New draft from the current version' : 'New draft from the template')}
      </Button>
    </div>
    <OutcomeAlert outcome={action.outcome} />
  </div>;
}

/** "New draft from template…": pick a template; the draft starts from the current overlay when the current version uses that template. */
export function NewDraftFromTemplate({ templates, currentTemplateId }: { templates: PolicyTemplate[]; currentTemplateId: string | null }) {
  const router = useRouter();
  const action = usePolicyAction();
  const gate = useWriteGate();
  const [choice, setChoice] = useState('');
  async function start() {
    if (!choice) return;
    const result = await action.run('New draft', () => policyCall('POST', P.drafts, 'draft-create', draftCreateBody(choice, currentTemplateId)), () => <>Draft created. Opening it.</>, { refresh: false });
    if (result.ok) {
      const draft = toDraft(result.body);
      if (draft) router.push(draftHref(draft.id));
    }
  }
  if (templates.length === 0) return null;
  return <div className="stack-tight" data-testid="new-draft-from-template">
    <div className="button-row">
      <label htmlFor="new-draft-template" className="small">New draft from template…</label>
      <select id="new-draft-template" className="input" value={choice} onChange={(e) => setChoice(e.target.value)}>
        <option value="">Choose a template</option>
        {templates.map((t) => <option key={t.id} value={t.id}>{t.title} ({t.id}){t.id === currentTemplateId ? ' - current overlay' : ''}</option>)}
      </select>
      <Button variant="primary" data-action="new-draft-from-template" disabled={action.busy || !choice} denied={gate.denied} disabledReason={gate.reason} onClick={() => void start()}>
        {action.busy ? 'Creating…' : 'Create draft'}</Button>
    </div>
    <OutcomeAlert outcome={action.outcome} />
  </div>;
}

export function RollbackButton({ version }: { version: number }) {
  const action = usePolicyAction();
  const gate = useProposeGate();
  const [asking, setAsking] = useState(false);
  async function file() {
    const result = await action.run('Roll back', () => policyCall('POST', `/v1/policy/versions/${version}/rollback`, 'rollback'), (body) => {
      const draft = toDraft(body);
      return <>Rollback to version {version} proposed{draft?.change_request_id ? <> as <a href={changeRequestHref(draft.change_request_id)}>a change request</a></> : null}.
        A second person, a change approver, must approve it before it is published{draft ? <>; its <a href={draftHref(draft.id)}>draft</a> shows the diff</> : null}.</>;
    }, { mayHaveFiled: true });
    if (result.ok) setAsking(false);
  }
  if (!asking) {
    return <div className="stack-tight">
      <Button size="sm" data-action="rollback" denied={gate.denied} disabledReason={gate.reason} onClick={() => setAsking(true)}>Roll back to this version</Button>
      <OutcomeAlert outcome={action.outcome} />
    </div>;
  }
  return <div className="stack-tight" role="group" aria-label={`Roll back to version ${version}`}>
    <p className="small">This files a change request to publish version {version}&apos;s content again as a new version. It changes nothing until a second person, a change approver, approves it.</p>
    <div className="button-row">
      <Button size="sm" variant="primary" data-action="rollback-confirm" disabled={action.busy} onClick={() => void file()}>{action.busy ? 'Filing…' : 'File rollback request'}</Button>
      <Button size="sm" variant="ghost" disabled={action.busy} onClick={() => setAsking(false)}>Cancel</Button>
    </div>
    <OutcomeAlert outcome={action.outcome} />
  </div>;
}
