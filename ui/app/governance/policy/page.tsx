import { redirect } from 'next/navigation';
import { authMode } from '../../../lib/api/transport';
import { govRead, param, type SearchParams } from '../../../lib/api/gov';
import { P, POLICY_PATH, toCurrent, toDiff, toDrafts, toSigningKeys, toTemplates, toVersion, toVersions, versionHref, type Draft, type PolicyDiff, type PolicyVersion } from '../../../lib/api/policy';
import { getSessionIdentity } from '../../../lib/session';
import { PageHeader, Panel } from '../../../components/ui/PageHeader';
import { Alert, EmptyState } from '../../../components/ui/States';
import { DataTable } from '../../../components/ui/DataTable';
import { guardPrimary, ReadProblem } from '../../../components/governance/ReadState';
import { VersionDetail } from '../../../components/governance/PolicyVersionPanel';
import { DiffView } from '../../../components/governance/PolicyDiff';
import { DraftList, TemplateList, VersionHistory } from '../../../components/governance/PolicyLists';
import { NewDraftButton, NewDraftFromTemplate } from '../../../components/governance/PolicyActions';

// the Policy Studio overview (pack agp.policy; audit.read or agent.manage to read, agent.manage to
// write). It shows the policy version the Tool Gateway enforces now (or the platform default), the
// published history with a diff against the version before each, the read-only templates and the
// tenant's drafts. ?version=<n> opens one version and its diff. Every change goes through a draft,
// a server test run and a change request a second person approves (/governance/policy/draft).
export const dynamic = 'force-dynamic';

export default async function PolicyStudio({ searchParams }: { searchParams: SearchParams }) {
  if (authMode() === 'none') redirect('/login');
  const params = await searchParams;
  const selected = Number(param(params, 'version', /^[1-9][0-9]{0,8}$/)) || null;

  const [currentRead, versionsRead, templatesRead, draftsRead, selectedRead, diffRead, identity, keysRead] = await Promise.all([
    govRead(P.current), govRead(P.versions), govRead(P.templates), govRead(P.drafts),
    selected ? govRead(P.version(selected), { item: true }) : Promise.resolve(null),
    selected ? govRead(P.versionDiff(selected - 1, selected), { item: true }) : Promise.resolve(null),
    getSessionIdentity(),
    govRead('/v1/governance/verdicts/public-key', { item: true }),
  ]);
  guardPrimary(currentRead);
  const current = currentRead.status === 'ok' ? toCurrent(currentRead.body) : null;
  const versions: PolicyVersion[] = versionsRead.status === 'ok' ? toVersions(versionsRead.body) : [];
  const templates = templatesRead.status === 'ok' ? toTemplates(templatesRead.body) : [];
  const drafts: Draft[] = draftsRead.status === 'ok' ? toDrafts(draftsRead.body) : [];
  const chosen = selectedRead?.status === 'ok' ? toVersion(selectedRead.body) : null;
  const diff: PolicyDiff | null = diffRead?.status === 'ok' ? toDiff(diffRead.body) : null;
  const signingKeys = keysRead.status === 'ok' ? toSigningKeys(keysRead.body) : [];
  const role = identity?.role;
  const enforced = current?.version ?? null;

  return <main className="content">
    <PageHeader eyebrow="Governance / policy" title="Policy"
      subtitle="The policy the Tool Gateway enforces for this tenant. Change it by editing a draft, running the tests on the server and proposing it: a second person, a change approver, must approve before a new signed version is published."
      actions={<a className="btn btn-secondary" href="/governance/policy/decisions">Policy decisions</a>} />
    <div className="stack">
      <Panel title="Enforced now" description="The newest published version is the one the gateway uses." data-testid="policy-current">
        <ReadProblem result={currentRead} what="The current policy" retryHref={POLICY_PATH} role={role} />
        {currentRead.status === 'ok' && !current ? <Alert tone="warning">The current policy answer was not in the expected shape.</Alert> : null}
        {current && !enforced ? <Alert tone="info" data-testid="policy-default">
          <strong>Platform default.</strong> This tenant has published no policy of its own, so the platform&apos;s built-in policy applies. Start a draft from a template to define one.</Alert> : null}
        {enforced ? <VersionDetail version={enforced} /> : null}
      </Panel>

      {selected ? <Panel title={`Version ${selected}`} id="selected" description={`What version ${selected} contains and what changed from ${selected > 1 ? `version ${selected - 1}` : 'the platform default'}.`}
        data-testid="policy-selected">
        <ReadProblem result={selectedRead!} what={`Version ${selected}`} retryHref={versionHref(selected)} role={role} />
        {chosen ? <VersionDetail version={chosen} /> : null}
        {diffRead ? <ReadProblem result={diffRead} what="The diff" retryHref={versionHref(selected)} role={role} /> : null}
        {diff ? <div><h3>Changes</h3><DiffView diff={diff} fromLabel={selected > 1 ? `Version ${selected - 1}` : 'Platform default'} toLabel={`Version ${selected}`} /></div> : null}
        <p><a href={POLICY_PATH}>Close</a></p>
      </Panel> : null}

      <Panel title="History" description="Published versions, newest first. A rollback files a change request that a second person must approve; nothing changes until then.">
        <ReadProblem result={versionsRead} what="The version history" retryHref={POLICY_PATH} role={role} />
        {versionsRead.status === 'ok' ? <VersionHistory versions={versions} selected={selected} /> : null}
      </Panel>

      <Panel title="Drafts" description="Changes in progress. A draft is edited, tested and proposed on its own page."
        actions={<NewDraftButton source={enforced ? 'current' : 'template'} templateId={templates[0]?.id} />}>
        <ReadProblem result={draftsRead} what="Drafts" retryHref={POLICY_PATH} role={role} />
        <NewDraftFromTemplate templates={templates} currentTemplateId={current?.version?.template_id || null} />
        {draftsRead.status === 'ok' ? <DraftList drafts={drafts} /> : null}
      </Panel>

      <Panel title="Signing keys" description="The keys that sign each policy decision's verdict. A retired key still verifies older decisions." data-testid="policy-signing-keys">
        <ReadProblem result={keysRead} what="The signing keys" retryHref={POLICY_PATH} role={role} />
        {keysRead.status === 'ok' ? <DataTable label="Verdict signing keys" rows={signingKeys} rowKey={(k) => k.key_id}
          empty={<EmptyState title="No signing keys">No verdict key is listed for this tenant.</EmptyState>}
          columns={[
            { key: 'id', header: 'Key id', cell: (k) => <code>{k.key_id}</code> },
            { key: 'status', header: 'Status', cell: (k) => k.status || '—' },
            { key: 'after', header: 'Not after', cell: (k) => k.not_after ? <span className="mono">{k.not_after}</span> : <span className="muted">no expiry</span> },
          ]} /> : null}
      </Panel>

      <Panel title="Templates" description="The policy code the platform ships. Read-only: a tenant changes the overlay, never the Rego.">
        <ReadProblem result={templatesRead} what="Templates" retryHref={POLICY_PATH} role={role} />
        {templatesRead.status === 'ok' ? <TemplateList templates={templates} /> : null}
      </Panel>
    </div>
  </main>;
}
