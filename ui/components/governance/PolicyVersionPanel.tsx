/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required.
// one published version in full (who, when, digests, signature, overlay). Server-safe.
import { utc } from '../../lib/api/gov';
import { changeRequestHref, draftHref, type PolicyVersion } from '../../lib/api/policy';
import { Badge } from '../ui/Badge';
import { Digest, OverlayView, SignatureStatus } from './PolicyShared';
import { ShortId, Who } from './shared';

export function VersionDetail({ version }: { version: PolicyVersion }) {
  return <div className="stack" data-testid="policy-version">
    <dl className="meta-list">
      <dt>Version</dt><dd><strong>{version.version}</strong> {version.current ? <Badge tone="success">Enforced now</Badge> : null}
        {version.source_version !== null ? <span className="muted"> · republished from version {version.source_version} (a rollback)</span> : null}</dd>
      <dt>Template</dt><dd><code>{version.template_id}</code> <Digest value={version.template_digest} /></dd>
      <dt>Published</dt><dd className="mono">{utc(version.published_at)}</dd>
      <dt>Proposed by</dt><dd><Who id={version.published_by} /></dd>
      <dt>Approved by</dt><dd><Who id={version.approved_by} /></dd>
      <dt>Overlay digest</dt><dd><Digest value={version.overlay_digest} /></dd>
      <dt>Content digest</dt><dd><Digest value={version.content_digest} /></dd>
      <dt>Signature</dt><dd><SignatureStatus status={version.signature_status} />{version.signing_key_id ? <span className="cell-sub">key <ShortId id={version.signing_key_id} /></span> : null}</dd>
      <dt>Records</dt><dd>{version.change_request_id ? <a href={changeRequestHref(version.change_request_id)}>Change request</a> : null}
        {version.draft_id ? <> · <a href={draftHref(version.draft_id)}>Draft</a></> : null}</dd>
    </dl>
    {version.overlay ? <OverlayView overlay={version.overlay} /> : null}
  </div>;
}
