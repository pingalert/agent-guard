/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
'use client';
// the draft page. The server page reads the draft, its diff and (for a proposed draft) the
// change request; this component holds the form state. Save sends the whole overlay and all test
// cases with the draft's revision (PUT /v1/policy/drafts/{id}); the tests run on the server; the
// diff and the propose refusals come from the server too. The form body is keyed by the draft's
// revision, so after a save, a test run or a reload it starts again from what the server holds, while
// the action's answer (kept one level up) stays on screen.
import { useState, type ReactNode } from 'react';
import { useRouter } from 'next/navigation';
import { utc } from '../../lib/api/gov';
import {
  changeRequestHref, P, POLICY_PATH, policyCall, publishFailureCopy, toDraft, versionHref, type Draft, type PolicyDiff,
} from '../../lib/api/policy';
import {
  caseToForm, formToCase, formToOverlay, injectionIntoExtra, injectionProblem, injectionToForm, overlayToForm, placePointers, INJECTION_TEMPLATE, type CaseForm, type InjectionForm, type OverlayForm,
} from '../../lib/governance/policy-form';
import { Button } from '../ui/Button';
import { Panel } from '../ui/PageHeader';
import { Alert } from '../ui/States';
import { DiffView } from './PolicyDiff';
import { ReplayRecordedRun, TestCaseFields } from './PolicyTestCases';
import type { Run } from '../../lib/api/runs';
import { OverlayFields } from './PolicyOverlayForm';
import { InjectionFields } from './PolicyInjectionForm';
import { DraftState } from './PolicyShared';
import { TestResults } from './PolicyTestResults';
import { usePolicyAction, useProposeGate, useWriteGate } from './PolicyActions';
import { DocumentRecord, DraftFromDocument } from './PolicyDocumentDraft';
import { OutcomeAlert } from './shared';

type Agent = { id: string; name: string };
type Action = ReturnType<typeof usePolicyAction>;

export type ChangeRequestInfo = { state: string; execution_state: string } | null;

export function DraftEditor({ draft, agents, runs, diff, changeRequest }: { draft: Draft; agents: Agent[]; runs: Run[] | null; diff: PolicyDiff | null; changeRequest: ChangeRequestInfo }) {
  const action = usePolicyAction();
  return <EditorBody key={draft.revision} draft={draft} agents={agents} runs={runs} diff={diff} changeRequest={changeRequest} action={action} />;
}

/** Reopen is possible once the change request is rejected or expired, or approved and its publish failed (report 5.9). */
function reopenable(cr: ChangeRequestInfo): boolean {
  if (!cr) return true;
  return cr.state === 'rejected' || cr.state === 'expired' || (cr.state === 'approved' && cr.execution_state === 'failed');
}

function StateLine({ draft, changeRequest }: { draft: Draft; changeRequest: ChangeRequestInfo }) {
  return <div className="stack-tight" data-testid="draft-state" data-state={draft.state}>
    <div className="button-row">
      <DraftState state={draft.state} />
      <span className="muted small">Revision {draft.revision} · last changed {utc(draft.updated_at)} · {draft.base_version > 0 ? `started from version ${draft.base_version}` : 'started from the template'}
        {draft.source_version > 0 ? ` · republishes version ${draft.source_version} (a rollback)` : ''}</span>
    </div>
    {draft.state === 'draft' && draft.publish_failure ? <Alert tone="warning" data-testid="publish-failure">{publishFailureCopy(draft.publish_failure)}</Alert> : null}
    {draft.state === 'proposed' ? <Alert tone="info" data-testid="proposed-line">
      Proposed for approval{draft.change_request_id ? <> in <a href={changeRequestHref(draft.change_request_id)}>a change request</a></> : null}
      {changeRequest ? <> (now {changeRequest.state}, execution {changeRequest.execution_state})</> : null}. A second person, a change approver, must approve it before it is published.
      The draft is read-only until then.</Alert> : null}
    {draft.state === 'published' ? <Alert tone="success" data-testid="published-line">
      Published{draft.published_version !== null ? <> as <a href={versionHref(draft.published_version)}>version {draft.published_version}</a></> : null}. This draft is read-only; start a new draft to change the policy again.</Alert> : null}
  </div>;
}

function EditorBody({ draft, agents, runs, diff, changeRequest, action }: { draft: Draft; agents: Agent[]; runs: Run[] | null; diff: PolicyDiff | null; changeRequest: ChangeRequestInfo; action: Action }) {
  const router = useRouter();
  const gate = useWriteGate();
  const proposeGate = useProposeGate();
  const initialOverlay = overlayToForm(draft.overlay);
  const initialCases = draft.test_cases.map(caseToForm);
  const [overlay, setOverlay] = useState<OverlayForm>(initialOverlay);
  const initialInjection = injectionToForm(draft.overlay.extra);
  const [injection, setInjection] = useState<InjectionForm>(initialInjection);
  const [cases, setCases] = useState<CaseForm[]>(initialCases);
  const [local, setLocal] = useState<string[]>([]);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const hasInjection = draft.template_id === INJECTION_TEMPLATE;
  const injectionChanged = hasInjection && JSON.stringify(injection) !== JSON.stringify(initialInjection);
  const editable = draft.state === 'draft';
  const dirty = JSON.stringify([overlay, cases, injection]) !== JSON.stringify([initialOverlay, initialCases, initialInjection]);
  const counts = { capabilities: overlay.capabilities.length, deny_capabilities: overlay.deny_capabilities.length, deny_agent_capabilities: overlay.deny_agent_capabilities.length,
    pre_approvals: overlay.pre_approvals.length, test_cases: cases.length };
  const { placed, unplaced } = placePointers(action.pointers, counts);
  const saveFirst = dirty ? 'Save your changes first: this works on the saved draft.' : undefined;

  async function save() {
    const built = cases.map(formToCase);
    const problems = built.flatMap((b, i) => ('error' in b ? [`Test case ${i + 1}: ${b.error}`] : []));
    const injectionIssue = injectionChanged ? injectionProblem(injection) : null;
    if (injectionIssue) problems.push(injectionIssue);
    setLocal(problems);
    if (problems.length > 0) return;
    const body = { revision: draft.revision, overlay: formToOverlay(overlay, injectionChanged ? injectionIntoExtra(draft.overlay.extra, injection) : draft.overlay.extra), test_cases: built.map((b) => ('value' in b ? b.value : {})) };
    await action.run('Save', () => policyCall('PUT', P.draft(draft.id), 'draft-save', body), (b) => <>Saved{toDraft(b) ? <> (revision {toDraft(b)?.revision})</> : null}. The earlier test run no longer describes this draft: run the tests again.</>);
  }

  async function runTests() {
    await action.run('Run tests', () => policyCall('POST', `${P.draft(draft.id)}/test`, 'draft-test'), (b) => {
      const run = toDraft(b)?.test_run;
      return run ? <>{run.passed ? 'The tests passed.' : `The tests did not pass: ${run.template_failed} template test(s) and ${run.cases_failed} case(s) failed.`}</> : <>The tests ran.</>;
    });
  }

  async function replayRun(runId: string) {
    await action.run('Replay a recorded run', () => policyCall('POST', P.draftTestRuns(draft.id), 'draft-testrun', { source: 'run', run_id: runId }), (b) => {
      const replay = toDraft(b)?.test_run?.replay;
      return replay ? <>Replayed {replay.totals.decisions} decision{replay.totals.decisions === 1 ? '' : 's'}: {replay.totals.same} the same, {replay.totals.different} different, {replay.totals.not_evaluated} not evaluated. The comparison is under Test cases.</>
        : <>The run was replayed.</>;
    });
  }

  async function propose() {
    await action.run('Propose', () => policyCall('POST', `${P.draft(draft.id)}/propose`, 'draft-propose'), (b) => {
      const d = toDraft(b);
      return <>Proposed{d?.change_request_id ? <> as <a href={changeRequestHref(d.change_request_id)}>a change request</a></> : null}. A second person, a change approver, must approve it before it is published.</>;
    }, { mayHaveFiled: true });
  }

  async function reopen() {
    await action.run('Reopen', () => policyCall('POST', `${P.draft(draft.id)}/reopen`, 'draft-reopen'), () => <>Reopened. You can edit the draft again.</>);
  }

  async function remove() {
    const result = await action.run('Delete', () => policyCall('DELETE', P.draft(draft.id), 'draft-delete'), () => <>Draft deleted.</>, { refresh: false });
    if (result.ok) router.push(POLICY_PATH);
    else setConfirmDelete(false);
  }

  const proposeNote = draft.state !== 'draft' ? null
    : draft.can_propose ? null
      : !draft.test_run ? 'To propose, run the tests and get a passing result.'
        : !draft.test_run.current ? 'To propose, run the tests again: the draft changed after the last run.'
          : !draft.test_run.passed ? 'To propose, fix the failing tests and run them again.' : 'This draft cannot be proposed yet.';

  let proposeButton: ReactNode = null;
  if (editable && draft.can_propose) {
    proposeButton = <Button variant="primary" data-action="propose" disabled={action.busy} denied={proposeGate.denied} disabledReason={proposeGate.reason ?? saveFirst} onClick={() => void propose()}>
      {action.busy ? 'Working…' : 'Propose for approval'}</Button>;
  }

  return <div className="stack" data-testid="draft-editor" data-revision={draft.revision}>
    <StateLine draft={draft} changeRequest={changeRequest} />

    {action.reason === 'revision_conflict' ? <Alert tone="warning" data-testid="revision-conflict" actions={<Button size="sm" onClick={() => router.refresh()}>Reload the latest draft</Button>}>
      Someone else changed this draft. Reloading shows their version and drops your unsaved edits.</Alert> : null}

    {draft.document ? <Panel title="Drafted from a document" description="How this draft was drafted from prose, for review. This record never changes." data-testid="document-panel">
      <DocumentRecord document={draft.document} baseVersion={draft.base_version} />
    </Panel> : null}

    <Panel title="Overlay" description={editable ? 'The settings the template turns into a policy. Save sends the whole overlay and all test cases together.' : 'Read-only: this draft is no longer editable.'}>
      <fieldset className="plain-fieldset" disabled={!editable || gate.denied}>
        <legend className="sr-only">Overlay</legend>
        <OverlayFields value={overlay} onChange={setOverlay} placed={placed} agents={agents} />
        {hasInjection ? <InjectionFields value={injection} onChange={setInjection} /> : null}
      </fieldset>
    </Panel>

    <Panel title="Test cases" description="Your own checks of what this policy must decide. They run on the server together with the template's tests.">
      <fieldset className="plain-fieldset" disabled={!editable || gate.denied}>
        <legend className="sr-only">Test cases</legend>
        <TestCaseFields value={cases} onChange={setCases} placed={placed} />
      </fieldset>
      <ReplayRecordedRun runs={runs} testRun={draft.test_run} onReplay={(runId) => void replayRun(runId)} busy={action.busy} denied={gate.denied}
        disabledReason={gate.reason ?? (editable ? saveFirst : 'Read-only: this draft is no longer editable.')} />
    </Panel>

    {local.length > 0 ? <Alert tone="warning" data-testid="local-problems"><ul className="problem-list">{local.map((p) => <li key={p}>{p}</li>)}</ul></Alert> : null}
    {unplaced.length > 0 ? <Alert tone="warning" data-testid="unplaced-pointers" title="The server also refused these parts">
      <ul className="problem-list">{unplaced.map((p) => <li key={p}><code>{p}</code></li>)}</ul></Alert> : null}

    <Panel title="Actions">
      <div className="stack-tight">
        <div className="button-row">
          {editable ? <Button variant="primary" data-action="save" disabled={action.busy || !dirty} denied={gate.denied} disabledReason={gate.reason ?? (dirty ? undefined : 'No unsaved changes.')} onClick={() => void save()}>
            {action.busy ? 'Working…' : 'Save'}</Button> : null}
          {editable ? <Button data-action="run-tests" disabled={action.busy} denied={gate.denied} disabledReason={gate.reason ?? saveFirst} onClick={() => void runTests()}>Run tests</Button> : null}
          {proposeButton}
          {draft.state === 'proposed' && reopenable(changeRequest) ? <Button data-action="reopen" disabled={action.busy} denied={gate.denied} disabledReason={gate.reason} onClick={() => void reopen()}>Reopen for editing</Button> : null}
          {draft.state === 'proposed' && !reopenable(changeRequest) ? <span className="muted small">Reopen is possible once the change request is rejected, expired or failed to publish.</span> : null}
          {draft.state === 'draft' && !confirmDelete ? <Button variant="danger" data-action="delete" disabled={action.busy} denied={gate.denied} disabledReason={gate.reason} onClick={() => setConfirmDelete(true)}>Delete draft</Button> : null}
        </div>
        {dirty && editable ? <p className="muted small" data-testid="dirty-note">You have unsaved changes.</p> : null}
        {proposeNote ? <p className="muted small" data-testid="propose-note">{proposeNote}</p> : null}
        {confirmDelete ? <div className="button-row" role="group" aria-label="Confirm delete">
          <span className="small">Delete this draft and its test cases? This cannot be undone.</span>
          <Button size="sm" variant="danger" data-action="delete-confirm" disabled={action.busy} onClick={() => void remove()}>Delete</Button>
          <Button size="sm" variant="ghost" onClick={() => setConfirmDelete(false)}>Cancel</Button>
        </div> : null}
        <OutcomeAlert outcome={action.outcome} />
      </div>
    </Panel>

    <Panel title="Test results" description="From the last run on the server.">
      <TestResults run={draft.test_run} />
    </Panel>

    <Panel title="Changes" description="This draft against the version in force now (or the platform default).">
      {diff ? <DiffView diff={diff} fromLabel={diff.from.version > 0 ? `Version ${diff.from.version}` : 'Platform default'} toLabel="This draft" />
        : <p className="muted">The diff could not be read right now.</p>}
    </Panel>

    <Panel title="Draft from a document" description="Start another draft from a policy written in prose. This draft is left as it is.">
      <details><summary>Draft from document</summary><DraftFromDocument /></details>
    </Panel>
  </div>;
}
