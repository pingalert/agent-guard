import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { MAKER_ROLES, mayCheck, mayMake } from '../../areas/govern/makers';

type CheckView = Parameters<typeof mayCheck>[1];
const NOW = new Date('2026-12-31T12:00:00Z');
const KINDS = ['policy_change', 'break_glass', 'entitlement_prod', 'kill_recovery', 'audit_admin', 'tool_classification', 'trusted_issuer',
  'tool_attributes', 'sod_matrix', 'role_mapping'];

function who(capabilities: string[], role = 'change-approver', principalId = 'checker') {
  return { principalId, tenantId: 't', displayName: 'Person', role, bootstrapAdmin: false, groups: [], idleExpiresAt: '', absoluteExpiresAt: '', capabilities };
}
function view(overrides: Partial<CheckView> = {}): CheckView {
  return { kind: 'role_mapping', state: 'pending', expires_at: '2026-12-31T13:00:00Z', maker_principal_id: 'maker', approver_principal_ids: [],
    approvals_required: 1, ...overrides };
}
const CHECKER = who(['change_request.decide']);
const LEAD = who(['break_glass.approve_beyond_cap'], 'security-lead', 'lead');
const ADMIN = who(['agent.manage', 'audit.read', 'entitlement.manage', 'policy.propose', 'kill.manage'], 'admin', 'admin-1');

test('mayCheck hides from the maker from a recorded approver and from an admin and shows a security lead break-glass only', () => {
  for (const kind of KINDS) expect(mayCheck(CHECKER, view({ kind }), NOW), kind).toBe(true);
  expect(mayCheck(who(['change_request.decide'], 'change-approver', 'maker'), view(), NOW)).toBe(false);
  expect(mayCheck(CHECKER, view({ approver_principal_ids: ['other', 'checker'], approvals_required: 2 }), NOW)).toBe(false);
  expect(mayCheck(CHECKER, view({ approver_principal_ids: ['other'], approvals_required: 2 }), NOW)).toBe(true);
  expect(mayCheck(CHECKER, view({ approver_principal_ids: ['checker'], approvals_required: 1 }), NOW), 'one checker needed').toBe(true);
  for (const kind of KINDS) expect(mayCheck(ADMIN, view({ kind }), NOW), kind).toBe(false);
  expect(mayCheck(LEAD, view({ kind: 'break_glass' }), NOW)).toBe(true);
  for (const kind of KINDS.filter(kind => kind !== 'break_glass')) expect(mayCheck(LEAD, view({ kind }), NOW), kind).toBe(false);
  expect(mayCheck(LEAD, view({ kind: 'break_glass', maker_principal_id: 'lead' }), NOW)).toBe(false);
  for (const state of ['approved', 'rejected', 'expired', 'Pending']) expect(mayCheck(CHECKER, view({ state }), NOW), state).toBe(false);
  for (const expires_at of ['2026-12-31T12:00:00Z', '2026-12-31T11:59:59Z', 'soon', '']) {
    expect(mayCheck(CHECKER, view({ expires_at }), NOW), expires_at).toBe(false);
  }
  expect(mayCheck(CHECKER, view({ expires_at: '2026-12-31T12:00:01Z' }), NOW)).toBe(true);
});

test('mayMake follows kill.recover.make policy.propose and the break-glass maker roles', () => {
  expect(MAKER_ROLES).toEqual({ break_glass: ['operator'] });
  const operator = who(['kill.recover.make', 'policy.propose', 'agent.manage'], 'operator', 'op');
  expect(KINDS.filter(kind => mayMake(operator, kind))).toEqual(['policy_change', 'break_glass', 'kill_recovery']);
  expect(KINDS.filter(kind => mayMake(ADMIN, kind))).toEqual(['policy_change', 'trusted_issuer']);
  expect(KINDS.filter(kind => mayMake(who(['kill.recover.make'], 'agent-owner'), kind))).toEqual(['kill_recovery']);
  expect(KINDS.filter(kind => mayMake(who(['kill.manage', 'kill.engage', 'policy.draft'], 'operator'), kind))).toEqual(['break_glass']);
  expect(KINDS.filter(kind => mayMake(who(['change_request.decide', 'break_glass.approve_beyond_cap'], 'security-lead'), kind))).toEqual([]);
  for (const kind of ['constructor', '__proto__', '', 'BREAK_GLASS']) expect(mayMake(operator, kind), kind).toBe(false);
  const source = readFileSync(new URL('../../areas/govern/makers.ts', import.meta.url), 'utf8');
  expect(source.match(/^import .*$/gm)).toEqual(["import type { ConsoleSession } from '../../lib/session/session';"]);
});

test('mayMake follows tool.classify for tool changes and entitlement.manage for issuers', () => {
  const made = (capabilities: string[]) => KINDS.filter(kind => mayMake(who(capabilities, 'any'), kind));
  expect(made(['tool.classify'])).toEqual(['tool_classification', 'tool_attributes']);
  expect(made(['entitlement.manage'])).toEqual(['trusted_issuer']);
  const roles: [string, string[], string[]][] = [
    ['admin', ['agent.manage', 'tool.register', 'tool.classify', 'entitlement.manage', 'policy.propose'], ['policy_change', 'tool_classification', 'trusted_issuer', 'tool_attributes']],
    ['operator', ['agent.manage', 'tool.register', 'tool.classify', 'policy.propose', 'kill.recover.make'],
      ['policy_change', 'break_glass', 'kill_recovery', 'tool_classification', 'tool_attributes']],
    ['agent-owner', ['agent.manage', 'tool.register', 'mcp.register', 'policy.draft'], []],
    ['auditor', ['audit.read', 'directory.read'], []], ['change-approver', ['change_request.decide'], []],
    ['security-lead', ['break_glass.approve_beyond_cap', 'session.manage'], []], ['reviewer', [], []], ['adjudicator', [], []],
  ];
  for (const [role, capabilities, kinds] of roles) expect(KINDS.filter(kind => mayMake(who(capabilities, role), kind)), role).toEqual(kinds);
});
