import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { allows, CHANGE_REQUEST_READ_CAPABILITIES, LOCAL_ADMIN_CAPABILITIES, RBAC_ACTIONS } from '../../lib/access';
import { readMatrix, sessionOf } from './rbac-matrix';
import { NAV_ROUTES } from '../../lib/nav';

// the UI gates on governance capabilities only. The server still advertises the data-plane
// capabilities to some roles; the UI names none of them, so no screen is opened or marked by one.

const UI = path.resolve(__dirname, '../..');
const DATA_PLANE_CAPABILITIES = ['dataset.read', 'dataset.write', 'review.submit', 'adjudication.publish'];
const GOVERNANCE_CAPABILITIES: readonly string[] = RBAC_ACTIONS;

// What GET /auth/session advertises per role: the tenant-wide grants of the reviewed matrix
// (internal/shared/rbac/testdata/matrix.yaml, read by ./rbac-matrix, so this table cannot drift), without the
// session-only kill alias that no screen reads. reviewer and adjudicator hold nothing.
const SESSION_CAPABILITIES: Readonly<Record<string, readonly string[]>> = Object.fromEntries(
  Object.keys(readMatrix().roles).map((role) => [role, sessionOf(role).capabilities]));

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) return sources(full);
    return /\.tsx?$/.test(name) ? [full] : [];
  });
}

describe('governance capabilities only', () => {
  it('no source under app, components or lib names a data-plane capability', () => {
    const files = ['app', 'components', 'lib'].flatMap((dir) => sources(path.join(UI, dir)));
    expect(files.length).toBeGreaterThan(50);
    const found = files.flatMap((file) => {
      const text = readFileSync(file, 'utf8');
      return DATA_PLANE_CAPABILITIES.filter((capability) => text.includes(capability)).map((capability) => `${path.relative(UI, file)}: ${capability}`);
    });
    expect(found).toEqual([]);
  });

  it('every capability the nav, the local admin and the change-request reader name is a governance capability', () => {
    const named = [...NAV_ROUTES.flatMap((route) => route.capabilities), ...LOCAL_ADMIN_CAPABILITIES, ...CHANGE_REQUEST_READ_CAPABILITIES];
    expect(named.filter((capability) => !GOVERNANCE_CAPABILITIES.includes(capability))).toEqual([]);
    expect([...LOCAL_ADMIN_CAPABILITIES]).toEqual([...readMatrix().roles.admin].sort());
  });

  it('the change-request route opens for the five governance roles and stays marked for reviewer', () => {
    const route = NAV_ROUTES.find((r) => r.href === '/governance/change-requests');
    expect(route?.capabilities).toEqual(CHANGE_REQUEST_READ_CAPABILITIES);
    const opens = (role: string) => allows({ role, capabilities: SESSION_CAPABILITIES[role] }, route?.capabilities);
    for (const role of ['admin', 'operator', 'agent-owner', 'auditor', 'security-lead']) expect(opens(role), role).toBe(true);
    expect(opens('reviewer')).toBe(false);
  });

  it('a change approver sees the change requests and the policy studio, and nothing that changes agents', () => {
    const access = { role: 'change-approver', capabilities: SESSION_CAPABILITIES['change-approver'] };
    const expected = ['/governance/change-requests', '/governance/policy', '/governance/policy/draft'];
    const gated = NAV_ROUTES.filter((route) => route.capabilities.length > 0);
    expect(gated.filter((route) => allows(access, route.capabilities)).map((route) => route.href)).toEqual(expected);
    expect(NAV_ROUTES.filter((route) => route.capabilities.includes('change_request.decide')).map((route) => route.href)).toEqual(expected);
    for (const route of gated.filter((route) => route.capabilities.every((capability) => ['agent.manage', 'audit.read', 'entitlement.manage'].includes(capability)))) {
      expect(allows(access, route.capabilities), route.href).toBe(false);
    }
  });
});
