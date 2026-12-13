/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own
// jsx transform, exercised by ui/e2e/approval-inbox.spec.ts).
//
// args view for one HITL ApprovalRequest. The public approval API
// never returns argument content (internal/modules/governance/hitl ApprovalRequest): args_ref
// names the stored invocation and args_sha256 is the SHA-256 of the canonical arguments the
// one-shot capability binds, together with tenant, requester, capability, tool version,
// resource and environment. This view shows exactly that bound call.
//
// Redaction is structural: toCallBinding copies an explicit allowlist of fields into a new
// object, each checked against its documented shape. Argument, envelope or credential data a
// server may add later is never read, so it cannot reach props, the DOM or logs; an allowlisted
// field with any other shape (a key with a query string, a non-hex digest, an extra resource
// key) makes the item unverifiable (null) rather than being displayed. Nothing here logs.

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const CAPABILITY = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$/;
const RESOURCE_TYPE = /^[a-z][a-z0-9_.-]{0,63}$/;
const SHA256 = /^[0-9a-f]{64}$/;
export const ENVIRONMENTS = ['local', 'ci', 'staging', 'prod-saas', 'dedicated', 'hybrid-control', 'hybrid-dp'] as const;

/** The exact call an approval authorizes; never argument values. */
export interface CallBinding {
  approvalId: string;
  tenantId: string;
  agentRunId: string;
  capability: string;
  toolVersion: number;
  resourceType: string;
  resourceId: string;
  environment: string;
  requesterPrincipalId: string;
  argsRef: string;
  argsSha256: string;
}

const isID = (value: unknown): value is string => typeof value === 'string' && UUID.test(value);

/** The only args_ref the server writes: the tenant-prefixed key of this approval's invocation. */
export function expectedArgsRef(tenantId: string, approvalId: string): string {
  return `tenants/${tenantId}/hitl/approvals/${approvalId}/invocation.json`;
}

/** Allowlist mapping of one wire ApprovalRequest to its bound call; anything unverifiable is null. */
export function toCallBinding(raw: unknown): CallBinding | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (r.kind !== 'tool_invoke') return null;
  if (!isID(r.id) || !isID(r.tenant_id) || !isID(r.agent_run_id) || !isID(r.requester_principal_id)) return null;
  if (typeof r.capability !== 'string' || !CAPABILITY.test(r.capability)) return null;
  if (typeof r.tool_version !== 'number' || !Number.isInteger(r.tool_version) || r.tool_version < 1) return null;
  if (typeof r.environment !== 'string' || !(ENVIRONMENTS as readonly string[]).includes(r.environment)) return null;
  const resource = r.resource;
  if (!resource || typeof resource !== 'object' || Array.isArray(resource)) return null;
  const keys = Object.keys(resource);
  const { type, id } = resource as { type?: unknown; id?: unknown };
  if (keys.length !== 2 || typeof type !== 'string' || !RESOURCE_TYPE.test(type) || !isID(id)) return null;
  if (r.args_ref !== expectedArgsRef(r.tenant_id, r.id)) return null;
  if (typeof r.args_sha256 !== 'string' || !SHA256.test(r.args_sha256)) return null;
  return {
    approvalId: r.id, tenantId: r.tenant_id, agentRunId: r.agent_run_id, capability: r.capability, toolVersion: r.tool_version,
    resourceType: type, resourceId: id, environment: r.environment, requesterPrincipalId: r.requester_principal_id,
    argsRef: r.args_ref as string, argsSha256: r.args_sha256,
  };
}

export function ArgsDisplay({ binding }: { binding: CallBinding }) {
  return (
    <section className="args-binding" data-testid="args-binding" aria-label="Bound call">
      <dl>
        <dt>Tool</dt>
        <dd><code data-field="capability">{binding.capability}</code> v<span data-field="tool-version">{binding.toolVersion}</span></dd>
        <dt>Resource</dt>
        <dd><code data-field="resource-type">{binding.resourceType}</code> <code data-field="resource-id">{binding.resourceId}</code></dd>
        <dt>Environment</dt>
        <dd data-field="environment">{binding.environment}</dd>
        <dt>Requested by</dt>
        <dd><code data-field="requester">{binding.requesterPrincipalId}</code> for run <code data-field="agent-run">{binding.agentRunId}</code></dd>
        <dt>Arguments digest (SHA-256)</dt>
        <dd><code data-field="args-sha256">{binding.argsSha256}</code></dd>
        <dt>Stored invocation</dt>
        <dd><code data-field="args-ref">{binding.argsRef}</code></dd>
      </dl>
      <p className="args-withheld" data-testid="args-withheld">
        Argument values are withheld by the server. Approving lets exactly this call run once: the same tool version,
        resource, environment and arguments with this digest. Any other call is refused.
      </p>
    </section>
  );
}
