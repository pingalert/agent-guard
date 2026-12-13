import { describe, expect, it, vi } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import type { ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined, push: () => undefined }) }));

import * as accessModule from '../../lib/access';
import {
  A2A_GRANT, actionGate, AGENT_MANAGE, allows, APPROVAL_DECIDE, APPROVAL_DENY, DELEGATION_GRANT, DELEGATION_REVOKE, KILL_ENGAGE, LOCAL_ADMIN_CAPABILITIES,
  MCP_REGISTER, POLICY_DRAFT, POLICY_PROPOSE, RBAC_ACTIONS, RISKCONTEXT_APPROVE, RISKCONTEXT_REJECT, SCOPED_ACTIONS, scopedActionsOf, TOOL_REGISTER,
} from '../../lib/access';
import { NAV_ROUTES } from '../../lib/nav';
import type { ApprovalRequestV1 } from '../../lib/api/approvals';
import { AccessProvider } from '../../components/access';
import { AccessSummary } from '../../components/AccessSummary';
import { ApproveDeny } from '../../components/approvals/ApproveDeny';
import { CreateDelegation } from '../../components/governance/DelegationForm';
import { RowAction } from '../../components/governance/RowAction';
import { RollbackButton } from '../../components/governance/PolicyActions';
import { RiskProposals } from '../../components/governance/RiskContextActions';
import { KillConsole } from '../../components/operator/KillConsole';
import { readMatrix, sessionOf } from './rbac-matrix';

// the UI's gates and labels follow the actions of rbac.matrix.v2, proved against the matrix fixture for all eight roles.
const UI = path.resolve(__dirname, '../..');
const matrix = readMatrix();
const ROLES = Object.keys(matrix.roles);
const GATE_ACTIONS = [AGENT_MANAGE, APPROVAL_DECIDE, APPROVAL_DENY, DELEGATION_GRANT, DELEGATION_REVOKE, A2A_GRANT, TOOL_REGISTER, MCP_REGISTER,
  RISKCONTEXT_APPROVE, RISKCONTEXT_REJECT, POLICY_DRAFT, POLICY_PROPOSE, KILL_ENGAGE];
const ME = '018f6b2a-7c3e-7a11-9b4d-00000000d0a5';
const OTHER = '018f6b2a-7c3e-7a11-9b4d-00000000d0a9';
const APPROVAL = {
  id: '018f6b2a-7c3e-7a11-9b4d-00000000a001', agent_run_id: '018f6b2a-7c3e-7a11-9b4d-00000000a002', capability: 'payments.refund', tool_version: 1,
  environment: 'staging', state: 'pending', requester_principal_id: OTHER, decider_principal_id: null, created_at: '2026-12-01T10:00:00Z',
  expires_at: '2026-12-02T10:00:00Z', decided_at: null, token_state: 'none', resume_state: 'none',
} as unknown as ApprovalRequestV1;
const PROPOSAL = { id: '018f6b2a-7c3e-7a11-9b4d-00000000b001', kind: 'trust', subject: '018f6b2a-7c3e-7a11-9b4d-00000000c001', value: 50, base_revision: 1,
  state: 'pending', proposed_by: OTHER, created_at: '2026-12-01T10:00:00Z', expires_at: '2026-12-08T10:00:00Z' };

const asRole = (role: string, ui: ReactElement) => renderToStaticMarkup(<AccessProvider access={{ ...sessionOf(role), principalId: ME }}>{ui}</AccessProvider>);
const tagOf = (html: string, pattern: string) => html.match(new RegExp(`<button[^>]*${pattern}[^>]*>`))?.[0] ?? '';
const isDisabled = (tag: string) => /\sdisabled(=""|\s|>)/.test(tag);
const isDenied = (tag: string) => tag.includes('data-denied="true"');

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) return sources(full);
    return /\.tsx?$/.test(name) ? [full] : [];
  });
}

describe('the matrix fixture', () => {
  it('the matrix fixture reads: eight roles and the 22 actions of rbac.matrix.v2', () => {
    expect(ROLES).toEqual(['admin', 'operator', 'reviewer', 'adjudicator', 'agent-owner', 'auditor', 'security-lead', 'change-approver']);
    expect(matrix.actions).toHaveLength(22);
    expect(matrix.scoped).toEqual({ 'agent-owner': ['delegation.revoke', 'approval.deny', 'riskcontext.reject'] });
  });
});

describe('the UI names the actions of rbac.matrix.v2 and no others', () => {
  it('the action list, the scoped list and the local admin are the matrix', () => {
    expect([...RBAC_ACTIONS]).toEqual(matrix.actions);
    expect([...SCOPED_ACTIONS].sort()).toEqual([...new Set(Object.values(matrix.scoped).flat())].sort());
    expect([...LOCAL_ADMIN_CAPABILITIES]).toEqual([...matrix.roles.admin].sort());
    const named = Object.values(accessModule as Record<string, unknown>).filter((value): value is string => typeof value === 'string' && value.includes('.'));
    expect(named.length).toBeGreaterThanOrEqual(14);
    expect(named.filter((name) => !matrix.actions.includes(name))).toEqual([]);
  });

  it('scopedActionsOf finds, for every role, exactly the actions the matrix gives it only on covered agents', () => {
    for (const role of ROLES) expect([...scopedActionsOf(sessionOf(role))].sort(), role).toEqual([...(matrix.scoped[role] ?? [])].sort());
    expect(scopedActionsOf(null)).toEqual([]);
  });

  it('no source under app, components or lib gates on the session-only kill alias', () => {
    const files = ['app', 'components', 'lib'].flatMap((dir) => sources(path.join(UI, dir)));
    expect(files.length).toBeGreaterThan(50);
    expect(files.filter((file) => readFileSync(file, 'utf8').includes('kill.manage')).map((file) => path.relative(UI, file))).toEqual([]);
  });
});

describe('a role is offered a control exactly when the matrix gives it the action', () => {
  it('for every role and every gated action, tenant-wide or on covered agents', () => {
    expect(ROLES).toHaveLength(8);
    for (const role of ROLES) for (const action of GATE_ACTIONS) {
      const expected = matrix.roles[role].includes(action) || (matrix.scoped[role] ?? []).includes(action);
      expect(allows(sessionOf(role), actionGate(action)), `${role} ${action}`).toBe(expected);
    }
  });

  it('the kill switch route opens for the roles that hold kill.engage', () => {
    const route = NAV_ROUTES.find((r) => r.href === '/operator/kill');
    expect(route?.capabilities).toEqual([KILL_ENGAGE]);
    for (const role of ROLES) expect(allows(sessionOf(role), route?.capabilities), role).toBe(matrix.roles[role].includes('kill.engage'));
  });
});

describe('the controls and their reasons', () => {
  it('an agent owner may deny a held call but not approve it, and the reason names the action', () => {
    const operator = asRole('operator', <ApproveDeny approval={APPROVAL} />);
    for (const decision of ['approve', 'deny', 'co-approve']) expect(isDisabled(tagOf(operator, `data-decision="${decision}"`)), `operator ${decision}`).toBe(false);
    const owner = asRole('agent-owner', <ApproveDeny approval={APPROVAL} />);
    expect(isDisabled(tagOf(owner, 'data-decision="approve"'))).toBe(true);
    expect(isDisabled(tagOf(owner, 'data-decision="co-approve"'))).toBe(true);
    expect(isDisabled(tagOf(owner, 'data-decision="deny"'))).toBe(false);
    expect(isDenied(tagOf(owner, 'data-decision="deny"'))).toBe(false);
    expect(owner).toContain('Your role (agent-owner) cannot do this. It needs approval.decide.');
    const auditor = asRole('auditor', <ApproveDeny approval={APPROVAL} />);
    for (const decision of ['approve', 'deny', 'co-approve']) expect(isDisabled(tagOf(auditor, `data-decision="${decision}"`)), `auditor ${decision}`).toBe(true);
    expect(auditor).toContain('approval.deny');
  });

  it('granting a delegation needs delegation.grant: an operator may, an agent owner may not', () => {
    const form = <CreateDelegation agents={[{ id: '018f6b2a-7c3e-7a11-9b4d-00000000c001', name: 'Refund agent' }]} />;
    expect(isDisabled(tagOf(asRole('operator', form), 'data-action="grant-delegation"'))).toBe(false);
    const owner = asRole('agent-owner', form);
    expect(isDisabled(tagOf(owner, 'data-action="grant-delegation"'))).toBe(true);
    expect(owner).toContain('It needs delegation.grant.');
  });

  it('a row action named by an action is offered by the matrix: a scoped revoke reaches the agent owner, not the auditor', () => {
    const revoke = (action: string) => <RowAction label="Revoke" busyLabel="Revoking…" path="/v1/delegations/x/revoke" keyKind="dg-revoke" action={action} done="Revoked" />;
    expect(isDisabled(tagOf(asRole('operator', revoke(DELEGATION_REVOKE)), 'data-action="dg-revoke"'))).toBe(false);
    expect(isDisabled(tagOf(asRole('agent-owner', revoke(DELEGATION_REVOKE)), 'data-action="dg-revoke"'))).toBe(false);
    const auditor = asRole('auditor', revoke(DELEGATION_REVOKE));
    expect(isDisabled(tagOf(auditor, 'data-action="dg-revoke"'))).toBe(true);
    expect(auditor).toContain('some roles hold it only on the agents they sponsor or that a role binding covers');
    expect(isDisabled(tagOf(asRole('agent-owner', revoke(A2A_GRANT)), 'data-action="dg-revoke"'))).toBe(false);
    expect(isDisabled(tagOf(asRole('agent-owner', revoke(APPROVAL_DECIDE)), 'data-action="dg-revoke"'))).toBe(true);
  });

  it('proposing a policy change needs policy.propose, not a role name', () => {
    const rollback = <RollbackButton version={3} />;
    expect(isDisabled(tagOf(asRole('operator', rollback), 'data-action="rollback"'))).toBe(false);
    expect(isDisabled(tagOf(asRole('admin', rollback), 'data-action="rollback"'))).toBe(false);
    const owner = asRole('agent-owner', rollback);
    expect(isDisabled(tagOf(owner, 'data-action="rollback"'))).toBe(true);
    expect(owner).toContain('It needs policy.propose.');
  });

  it('risk-context proposals: an agent owner may reject but not approve; an operator may do both', () => {
    const proposals = <RiskProposals agents={[{ id: PROPOSAL.subject, name: 'Refund agent' }]} tools={[]} prefill={{ agentId: '', trustRevision: 0, toolName: '', toolVersion: '', blastRevision: 0 }}
      pending={[PROPOSAL]} pendingMore={false} decided={[]} listProblem={null} />;
    const button = (html: string, label: string) => html.match(new RegExp(`<button[^>]*>${label}</button>`))?.[0] ?? '';
    const operator = asRole('operator', proposals);
    expect(isDisabled(button(operator, 'Approve'))).toBe(false);
    expect(isDisabled(button(operator, 'Reject'))).toBe(false);
    const owner = asRole('agent-owner', proposals);
    expect(isDisabled(button(owner, 'Approve'))).toBe(true);
    expect(isDisabled(button(owner, 'Reject'))).toBe(false);
    expect(owner).toContain('It needs riskcontext.approve.');
  });

  it('the kill console is offered to the roles that hold kill.engage', () => {
    expect(isDisabled(tagOf(asRole('operator', <KillConsole />), 'data-action="lookup-kill"'))).toBe(false);
    const owner = asRole('agent-owner', <KillConsole />);
    expect(isDisabled(tagOf(owner, 'data-action="lookup-kill"'))).toBe(true);
    expect(owner).toContain('It needs kill.engage.');
  });
});

describe('the rail lists a role’s access', () => {
  const list = (html: string, id: string) => [...(html.match(new RegExp(`<ul data-testid="${id}">(.*?)</ul>`))?.[1] ?? '').matchAll(/<code>([^<]*)<\/code>/g)].map((m) => m[1]);

  it('names tenant-wide actions verbatim and the scoped ones apart, and shows nothing the matrix does not name', () => {
    const owner = renderToStaticMarkup(<AccessSummary access={{ role: 'agent-owner', capabilities: [...sessionOf('agent-owner').capabilities, 'kill.manage', '<img src=x onerror=alert(1)>'] }} />);
    expect(list(owner, 'access-tenant-wide')).toEqual(['agent.manage', 'directory.read', 'tool.register', 'mcp.register', 'policy.draft', 'a2a.grant', 'marketplace.approve']);
    expect(list(owner, 'access-scoped')).toEqual(['delegation.revoke', 'approval.deny', 'riskcontext.reject']);
    expect(owner).toContain('Only on agents you sponsor or that a role binding covers');
    expect(owner).not.toContain('kill.manage');
    expect(owner).not.toContain('onerror');
  });

  it('lists no scoped section for a role that holds the actions tenant-wide, and nothing without a role', () => {
    const operator = renderToStaticMarkup(<AccessSummary access={sessionOf('operator')} />);
    expect(operator).toContain('<code>approval.deny</code>');
    expect(operator).not.toContain('access-scoped');
    expect(renderToStaticMarkup(<AccessSummary access={sessionOf('reviewer')} />)).toContain('None');
    expect(renderToStaticMarkup(<AccessSummary access={null} />)).toBe('');
    expect(renderToStaticMarkup(<AccessSummary access={{ role: '', capabilities: [] }} />)).toBe('');
  });

  it('the shell and the two row-action pages are wired to the new gates (source-text check: the pages are async server components)', () => {
    const read = (file: string) => readFileSync(path.join(UI, file), 'utf8');
    expect(read('components/AppShell.tsx')).toContain('<AccessSummary access={access} />');
    expect(read('app/agents/delegations/page.tsx')).toContain('action={DELEGATION_REVOKE}');
    expect(read('app/agents/peer-calls/page.tsx')).toContain('action={A2A_GRANT}');
  });
});
