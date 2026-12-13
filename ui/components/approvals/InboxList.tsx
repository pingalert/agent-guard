/** @jsxImportSource react */
// See ui/components/agents/ModeBadge.tsx for why this pragma is required (Playwright's own
// jsx transform, exercised by ui/e2e/approval-inbox.spec.ts).
//
// approval review inbox (approvals/inbox). It reads the public
// GET /v1/approvals?state=pending of and, per pending request, shows the
// bound call (ArgsDisplay), the reported risk breakdown (RiskBreakdown) and the existing
// Approve/Deny control (ApproveDeny, consumed unchanged). HITL is not maker-checker: each
// row authorizes exactly one refused tool call. composes, when the page loaded
// them, the server-redacted argument values (ArgsValues, under ArgsDisplay) of each request.
//
// ui/lib/api/approvals.ts (not rewritten here) maps only the inbox model, so
// this module issues the same public GET and maps each raw item three ways: toApprovalRequest
// (existing strict mapper), toCallBinding (allowlist) and toRiskView. One unverifiable item
// makes the whole list null, the same fail-closed rule as the existing client.
import { toApprovalRequest, type ApprovalRequestV1, type ApprovalsTransport } from '../../lib/api/approvals';
import { serverTransport } from '../../lib/api/transport';
import { ApproveDeny, TokenResume } from './ApproveDeny';
import { ArgsDisplay, toCallBinding, type CallBinding } from './ArgsDisplay';
import { RiskBreakdown, toRiskView, type RiskView } from './RiskBreakdown';
import { ArgsValues } from './ArgsValues';
import { StateBadge } from '../ui/Badge';
import { EmptyState } from '../ui/States';
import type { ArgumentsResult } from '../../lib/api/approval-arguments';

export interface InboxItem { approval: ApprovalRequestV1; binding: CallBinding; risk: RiskView; args?: ArgumentsResult }

export type InboxResult =
  | { status: 'ok'; items: InboxItem[] }
  | { status: 'unauthorized' }
  | { status: 'forbidden' }
  | { status: 'not_entitled' }
  | { status: 'unavailable' };

/** Maps a GET /v1/approvals body; one unverifiable item makes the list null. */
export function toInboxItems(raw: unknown): InboxItem[] | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || !Array.isArray((raw as { items?: unknown }).items)) return null;
  const items: InboxItem[] = [];
  for (const item of (raw as { items: unknown[] }).items) {
    const approval = toApprovalRequest(item);
    const binding = toCallBinding(item);
    const risk = toRiskView(item);
    if (!approval || !binding || !risk) return null;
    if (binding.approvalId !== approval.id || binding.capability !== approval.capability || binding.toolVersion !== approval.tool_version ||
      binding.environment !== approval.environment || binding.requesterPrincipalId !== approval.requester_principal_id ||
      binding.agentRunId !== approval.agent_run_id) return null;
    items.push({ approval, binding, risk });
  }
  return items;
}

/** GET /v1/approvals?state=pending, read-only. */
export async function listInbox(transport: ApprovalsTransport): Promise<InboxResult> {
  try {
    const response = await fetch(`${transport.base}/v1/approvals?state=pending`, { method: 'GET', cache: 'no-store', headers: { ...(transport.headers ?? {}) } });
    if (response.status === 401) return { status: 'unauthorized' };
    if (response.status === 403) return { status: 'forbidden' };
    if (response.status === 404) return { status: 'not_entitled' };
    if (!response.ok) return { status: 'unavailable' };
    const items = toInboxItems((await response.json()) as unknown);
    return items ? { status: 'ok', items } : { status: 'unavailable' };
  } catch {
    return { status: 'unavailable' };
  }
}

/** Server-side load for /approvals/inbox through the server transport (as fetchApprovals). */
export async function fetchInbox(): Promise<InboxResult> {
  const transport = await serverTransport('admin');
  if (transport.status !== 'ok') return transport;
  return listInbox({ base: transport.base, headers: transport.headers });
}

/** Pending requests with their bound call, risk breakdown and decision control. */
export function InboxList({ items, transport }: { items: InboxItem[]; transport?: ApprovalsTransport }) {
  const pending = items.filter((item) => item.approval.state === 'pending');
  if (pending.length === 0) {
    return <EmptyState title="Nothing to review" className="approvals-empty" data-testid="inbox-empty">No tool calls are waiting for approval.</EmptyState>;
  }
  return (
    <ul className="approvals-list inbox-list" data-testid="inbox-list">
      {pending.map(({ approval, binding, risk, args }) => (
        <li key={approval.id} className="approval-row inbox-row" data-approval-id={approval.id}>
          <div className="panel-header">
            <h2 className="approval-capability"><code>{approval.capability}</code> in {approval.environment}</h2>
            <span className="button-row"><StateBadge state={approval.state} /><TokenResume approval={approval} /></span>
          </div>
          <p className="approval-meta">Expires {approval.expires_at}</p>
          <ArgsDisplay binding={binding} />
          {args && <ArgsValues result={args} binding={binding} />}
          <RiskBreakdown risk={risk} />
          <ApproveDeny approval={approval} transport={transport} />
        </li>
      ))}
    </ul>
  );
}
