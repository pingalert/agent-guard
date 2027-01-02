// what the signed-in role may do, for gating navigation and actions. The capabilities
// come from GET /auth/session (the role's tenant-wide grants of the RBAC matrix, rbac.matrix.v2,
// cmd/control-api sessionCapabilities). Gating is a courtesy:
// every control-API handler still authorizes, and a 403 is always shown with forbiddenCopy.

// principalId (when the session reports one) lets governance forms say "not you" for
// auditors, grantees and checkers; the server still enforces every such rule.
export type Access = { role: string; capabilities: readonly string[]; principalId?: string };

// the UI names the actions of rbac.matrix.v2 verbatim (internal/shared/rbac/testdata/matrix.yaml) and invents none.
// The session's kill alias is not an action of the matrix, so no screen gates on it.
export const AGENT_MANAGE = 'agent.manage';
export const APPROVAL_DECIDE = 'approval.decide';
export const APPROVAL_DENY = 'approval.deny';
export const DELEGATION_GRANT = 'delegation.grant';
export const DELEGATION_REVOKE = 'delegation.revoke';
export const A2A_GRANT = 'a2a.grant';
export const TOOL_REGISTER = 'tool.register';
export const MCP_REGISTER = 'mcp.register';
export const RISKCONTEXT_APPROVE = 'riskcontext.approve';
export const RISKCONTEXT_REJECT = 'riskcontext.reject';
export const POLICY_DRAFT = 'policy.draft';
export const POLICY_PROPOSE = 'policy.propose';
export const KILL_ENGAGE = 'kill.engage';
export const CHANGE_REQUEST_DECIDE = 'change_request.decide';

/** Every action of rbac.matrix.v2, in matrix order (tests/shell/rbac-v2-labels.test.tsx pins it to the matrix fixture). */
export const RBAC_ACTIONS: readonly string[] = ['agent.manage', 'agent.sponsor', 'audit.read', 'entitlement.manage', 'directory.read',
  'tool.register', 'tool.classify', 'mcp.register', 'delegation.grant', 'delegation.revoke', 'approval.decide', 'approval.deny',
  'riskcontext.approve', 'riskcontext.reject', 'policy.draft', 'policy.propose', 'kill.engage', 'kill.recover.make', 'a2a.grant',
  'marketplace.approve', 'break_glass.approve_beyond_cap', 'change_request.decide', 'session.manage'];

/**
 * The actions a role may hold only on the agents it sponsors or that a role binding covers (the matrix's `scoped`
 * section). GET /auth/session lists tenant-wide grants only, so a role that holds agent.manage and does not list one of
 * these holds it scoped. The server decides per agent; the UI only decides whether to show the control.
 */
export const SCOPED_ACTIONS: readonly string[] = [DELEGATION_REVOKE, APPROVAL_DENY, RISKCONTEXT_REJECT];

/** What a role needs, any of, to be offered a control for action: the action itself, and for a scoped action also agent.manage. */
export function actionGate(action: string): readonly string[] {
  return SCOPED_ACTIONS.includes(action) ? [action, AGENT_MANAGE] : [action];
}

/** The scoped actions access holds only on covered agents: none for a role that lists them tenant-wide or lacks agent.manage. */
export function scopedActionsOf(access: Access | null): string[] {
  if (access === null || !access.capabilities.includes(AGENT_MANAGE)) return [];
  return SCOPED_ACTIONS.filter((action) => !access.capabilities.includes(action));
}

/**
 * The local preview signs every request as admin (ui/lib/api/transport.ts), so it holds the
 * admin's tenant-wide actions of rbac.matrix.v2, sorted. The UI gates on those actions only;
 * the server's retired data-plane capabilities are never named here.
 */
export const LOCAL_ADMIN_CAPABILITIES: readonly string[] = ['a2a.grant', 'agent.manage', 'agent.sponsor', 'approval.decide', 'approval.deny',
  'audit.read', 'delegation.grant', 'delegation.revoke', 'directory.read', 'entitlement.manage', 'kill.engage', 'marketplace.approve',
  'mcp.register', 'policy.draft', 'policy.propose', 'riskcontext.approve', 'riskcontext.reject', 'session.manage', 'tool.classify',
  'tool.register'];

/**
 * Who may read maker-checker change requests: the governance capabilities of the sod read roles
 * (admin, operator, agent-owner, auditor, security-lead, change-approver). Reviewer holds none of them.
 */
export const CHANGE_REQUEST_READ_CAPABILITIES: readonly string[] = ['agent.manage', 'audit.read', 'break_glass.approve_beyond_cap', CHANGE_REQUEST_DECIDE];

/**
 * True when access holds any of anyOf. No requirement is always allowed, and unknown access
 * (null: no readable session) is not gated here, because the server answers for it.
 */
export function allows(access: Access | null, anyOf: readonly string[] | undefined): boolean {
  if (!anyOf || anyOf.length === 0 || access === null) return true;
  return anyOf.some((capability) => access.capabilities.includes(capability));
}

/** The reason on a control the role lacks, naming the matrix action the server checks. */
export function needsActionCopy(role: string | null | undefined, action: string): string {
  const scoped = SCOPED_ACTIONS.includes(action) ? ' (some roles hold it only on the agents they sponsor or that a role binding covers)' : '';
  return `${forbiddenCopy(role)} It needs ${action}${scoped}.`;
}

/** The one copy for a 403 and for a control the role lacks: "Your role (<role>) cannot do this." */
export function forbiddenCopy(role?: string | null): string {
  return role ? `Your role (${role}) cannot do this.` : 'Your role cannot do this.';
}
