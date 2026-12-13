/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// the history, the drafts and the templates on /governance/policy. Server-safe (the rollback
// button is the one client piece).
import { utc } from '../../lib/api/gov';
import { draftHref, publishFailureCopy, versionHref, type Draft, type PolicyTemplate, type PolicyVersion } from '../../lib/api/policy';
import { Badge } from '../ui/Badge';
import { DataTable } from '../ui/DataTable';
import { EmptyState } from '../ui/States';
import { RollbackButton } from './PolicyActions';
import { Digest, DraftState } from './PolicyShared';
import { Who } from './shared';

export function VersionHistory({ versions, selected }: { versions: PolicyVersion[]; selected: number | null }) {
  return <DataTable label="Policy versions" testId="policy-versions" rows={versions} rowKey={(v) => String(v.version)}
    rowAttrs={(v) => ({ 'data-version': String(v.version), 'data-selected': v.version === selected ? 'true' : undefined })}
    empty={<EmptyState title="No versions yet">Nothing has been published for this tenant, so the platform default policy is enforced.</EmptyState>}
    columns={[
      { key: 'version', header: 'Version', cell: (v) => <span><a href={versionHref(v.version)}><strong>{v.version}</strong></a>
        {v.current ? <span className="cell-sub"><Badge tone="success">Enforced now</Badge></span> : null}
        {v.source_version !== null ? <span className="cell-sub">rollback of version {v.source_version}</span> : null}</span> },
      { key: 'when', header: 'Published', cell: (v) => <span className="mono">{utc(v.published_at)}</span> },
      { key: 'by', header: 'Proposed / approved by', cell: (v) => <span><Who id={v.published_by} /><span className="cell-sub">approved by <Who id={v.approved_by} /></span></span> },
      { key: 'digest', header: 'Content digest', cell: (v) => <Digest value={v.content_digest} /> },
      { key: 'actions', header: 'Actions', cell: (v) => <div className="stack-tight"><a className="btn btn-secondary btn-sm" href={versionHref(v.version)}>View and diff</a>
        {v.current ? null : <RollbackButton version={v.version} />}</div> },
    ]} />;
}

export function DraftList({ drafts }: { drafts: Draft[] }) {
  return <DataTable label="Policy drafts" testId="policy-drafts" rows={drafts} rowKey={(d) => d.id} rowAttrs={(d) => ({ 'data-state': d.state })}
    empty={<EmptyState title="No drafts">Start one from the current version, or from the template when nothing is published.</EmptyState>}
    columns={[
      { key: 'draft', header: 'Draft', cell: (d) => <span><a href={draftHref(d.id)}>Open draft</a>
        <span className="cell-sub">{d.base_version > 0 ? `from version ${d.base_version}` : 'from the template'}{d.source_version > 0 ? ` · rollback of version ${d.source_version}` : ''}</span></span> },
      { key: 'state', header: 'State', cell: (d) => <span><DraftState state={d.state} />{d.state === 'draft' && d.publish_failure ? <> <Badge tone="warning" data-testid="publish-failure">Publish refused</Badge></> : null}{d.published_version !== null ? <span className="cell-sub">version {d.published_version}</span> : null}{d.state === 'draft' && d.publish_failure ? <span className="cell-sub">{publishFailureCopy(d.publish_failure)}</span> : null}</span> },
      { key: 'changed', header: 'Last changed', cell: (d) => <span className="mono">{utc(d.updated_at)}<span className="cell-sub">by <Who id={d.updated_by} /></span></span> },
      { key: 'tests', header: 'Tests', cell: (d) => !d.test_run ? <span className="muted">Not run</span>
        : <span>{d.test_run.passed ? <Badge tone="success">Passed</Badge> : <Badge tone="danger">Failed</Badge>}{d.test_run.current ? null : <span className="cell-sub">stale: changed since</span>}</span> },
    ]} />;
}

export function TemplateList({ templates }: { templates: PolicyTemplate[] }) {
  if (templates.length === 0) return <EmptyState title="No templates">This installation ships no policy template.</EmptyState>;
  return <div className="stack" data-testid="policy-templates">
    {templates.map((t) => <div key={t.id} className="stack-tight" data-template={t.id}>
      <h3>{t.title} <code>{t.id}</code></h3>
      <p>{t.description}</p>
      <p className="muted small">Template version {t.version} · digest <Digest value={t.digest} />. Templates are the platform&apos;s code and are read-only here; a tenant changes the overlay, not the Rego.</p>
      <details><summary>Rego source</summary><pre className="json-block" aria-label={`Rego source of ${t.id}`}>{t.source}</pre></details>
      <details><summary>Rego tests (run on the server over every draft)</summary><pre className="json-block" aria-label={`Rego tests of ${t.id}`}>{t.tests}</pre></details>
    </div>)}
  </div>;
}
