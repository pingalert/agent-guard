import { redirect } from 'next/navigation';
import { authMode } from '../../../../lib/api/transport';
import { govRead, isObj, param, readAgents, text, UUID, type SearchParams } from '../../../../lib/api/gov';
import { draftHref, P, POLICY_PATH, toCurrent, toDiff, toDraft, toDrafts, toTemplates } from '../../../../lib/api/policy';
import { parsedBody, runsPath, toRunPage } from '../../../../lib/api/runs';
import { getSessionIdentity } from '../../../../lib/session';
import { PageHeader, Panel } from '../../../../components/ui/PageHeader';
import { Alert, EmptyState } from '../../../../components/ui/States';
import { guardPrimary, ReadProblem } from '../../../../components/governance/ReadState';
import { DraftEditor, type ChangeRequestInfo } from '../../../../components/governance/PolicyDraftEditor';
import { NewDraftButton } from '../../../../components/governance/PolicyActions';
import { DraftFromDocument } from '../../../../components/governance/PolicyDocumentDraft';

// one policy draft (pack agp.policy). ?draft=<id> opens it; without it the most recently changed
// editable draft opens, or "New draft" is offered. The overlay and test cases are edited through
// forms; the tests run on the server; the diff against the version in force is read from the server;
// proposing files a change request that a second person (a change approver) approves.: a draft can also be
// started from a document (prose drafted into Rego and test cases); its record shows in the editor.
export const dynamic = 'force-dynamic';

export default async function PolicyDraft({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const params = await searchParams;
  const id = param(params, 'draft', UUID);

  if (!id) {
    const [draftsRead, currentRead, templatesRead] = await Promise.all([govRead(P.drafts), govRead(P.current), govRead(P.templates)]);
    guardPrimary(draftsRead);
    const open = draftsRead.status === 'ok' ? toDrafts(draftsRead.body).find((d) => d.state === 'draft') : undefined;
    if (open) redirect(draftHref(open.id));
    const current = currentRead.status === 'ok' ? toCurrent(currentRead.body) : null;
    const templates = templatesRead.status === 'ok' ? toTemplates(templatesRead.body) : [];
    return <main className="content">
      <PageHeader eyebrow="Governance / policy" title="Policy draft" subtitle="Edit the policy as a draft, test it on the server, then propose it for a second person's approval." />
      <Panel title="No draft in progress">
        <ReadProblem result={draftsRead} what="Drafts" retryHref={`${POLICY_PATH}/draft`} />
        {draftsRead.status === 'ok' ? <EmptyState title="No editable draft">Start a draft {current?.version ? 'from the version in force now' : 'from the template (nothing is published yet)'}. Existing drafts are listed on the <a href={POLICY_PATH}>Policy page</a>.</EmptyState> : null}
        <NewDraftButton source={current?.version ? 'current' : 'template'} templateId={templates[0]?.id} label="New draft" />
      </Panel>
      <Panel title="Draft from a document" description="Start a draft from a policy written in prose: pasted, or uploaded as a text file of at most 64 KiB.">
        <DraftFromDocument />
      </Panel>
    </main>;
  }

  const [draftRead, diffRead, { agents }, identity, runsRead] = await Promise.all([
    govRead(P.draft(id), { item: true }), govRead(P.draftDiff(id), { item: true }), readAgents(), getSessionIdentity(), govRead(runsPath({})),
  ]);
  guardPrimary(draftRead);
  const draft = draftRead.status === 'ok' ? toDraft(draftRead.body) : null;
  const diff = diffRead.status === 'ok' ? toDiff(diffRead.body) : null;
  // the newest agent runs, to replay one against the draft (null: not readable here).
  const runs = parsedBody(runsRead, toRunPage)?.items ?? null;

  let changeRequest: ChangeRequestInfo = null;
  if (draft?.state === 'proposed' && draft.change_request_id) {
    const crRead = await govRead(`/v1/change-requests/${encodeURIComponent(draft.change_request_id)}`, { item: true });
    if (crRead.status === 'ok' && isObj(crRead.body)) changeRequest = { state: text(crRead.body.state) || 'unknown', execution_state: text(crRead.body.execution_state) || 'unknown' };
  }

  return <main className="content">
    <PageHeader eyebrow="Governance / policy" title="Policy draft"
      subtitle="Edit the overlay and the test cases, run the tests on the server, check the diff, then propose. Nothing is enforced until a second person approves and the new version is published."
      actions={<a className="btn btn-secondary" href={POLICY_PATH}>Back to policy</a>} />
    <ReadProblem result={draftRead} what="The draft" retryHref={draftHref(id)} role={identity?.role} />
    {draftRead.status === 'ok' && !draft ? <Alert tone="warning">The draft answer was not in the expected shape.</Alert> : null}
    {draft ? <DraftEditor draft={draft} agents={agents.map((a) => ({ id: a.id, name: a.name }))} runs={runs} diff={diff} changeRequest={changeRequest} /> : null}
  </main>;
}
