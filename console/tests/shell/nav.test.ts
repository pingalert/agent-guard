import { expect, test } from 'vitest';
import { activeEntry, changeRequestsOn, gateFor, navFor, railFor } from '../../lib/nav';
import { activeHref } from '../../lib/shell/ShellFrame';

const ALL = ['agp.core', 'agp.identity', 'agp.policy', 'agp.tools', 'agp.a2a', 'agp.marketplace', 'exec.temporal', 'audit-trail', 'agp.context', 'agp.shadow', 'agp.hybrid'];
const ADMIN = ['agent.manage', 'agent.sponsor', 'audit.read', 'entitlement.manage', 'directory.read', 'tool.register',
  'tool.classify', 'mcp.register', 'delegation.grant', 'delegation.revoke', 'approval.decide', 'approval.deny',
  'riskcontext.approve', 'riskcontext.reject', 'policy.draft', 'policy.propose', 'kill.engage', 'kill.manage',
  'a2a.grant', 'marketplace.approve', 'session.manage'];

const OPERATOR = ADMIN.filter(cap => !['agent.sponsor', 'audit.read', 'entitlement.manage', 'session.manage'].includes(cap));
const OWNER = ['agent.manage', 'directory.read', 'tool.register', 'mcp.register', 'policy.draft', 'a2a.grant', 'marketplace.approve'];
const AUDITOR = ['audit.read', 'directory.read'];
const CHECKER = ['change_request.decide'];
const LEAD = ['break_glass.approve_beyond_cap'];
const FEATURES = ['evidence.signed_packs', 'hybrid.data_planes'];

function who(capabilities: string[]) {
  return { principalId: 'p', tenantId: 't', displayName: 'Person', role: 'admin', bootstrapAdmin: false, groups: [],
    idleExpiresAt: '', absoluteExpiresAt: '', capabilities };
}

function nav(capabilities: string[], packs = ALL, features: readonly string[] = FEATURES) {
  return navFor(who(capabilities), packs, features);
}

function ids(capabilities: string[], packs = ALL, features: readonly string[] = FEATURES) {
  return nav(capabilities, packs, features).map(area => [area.id, ...area.children.map(child => child.id)]);
}

const operate = (caps: string[], packs = ALL) => ids(caps, packs).find(([id]) => id === 'operate')?.slice(1) ?? [];
const without = (off: string) => ALL.filter(pack => pack !== off);
const audit = (caps: string[], packs = ALL, features: readonly string[] = FEATURES) =>
  ids(caps, packs, features).find(([id]) => id === 'audit')?.slice(1) ?? [];
const govern = (caps: string[], packs = ALL) => ids(caps, packs).find(([id]) => id === 'govern')?.slice(1) ?? [];
const GOVERN = ['policies', 'change-requests', 'risk-proposals', 'delegations', 'sponsor-policy', 'context', 'marketplace'];
const setup = (caps: string[], packs = ALL, features: readonly string[] = FEATURES) =>
  ids(caps, packs, features).find(([id]) => id === 'setup')?.slice(1) ?? [];
const NEW_SETUP = ['tools', 'connectors', 'issuers', 'events', 'dataplanes'];

test('operate entries follow packs and capabilities', () => {
  for (const caps of [ADMIN, OPERATOR]) expect(operate(caps)).toEqual(['approvals', 'agents', 'runs', 'kills', 'peer-calls']);
  for (const caps of [OWNER, ['agent.manage']]) expect(operate(caps)).toEqual(['approvals', 'agents', 'runs', 'peer-calls']);
  expect(operate(AUDITOR)).toEqual(['runs']);
  expect(ids(CHECKER).flat()).not.toContain('operate');
  expect(operate(['approval.decide'])).toEqual([]);
  expect(operate(ADMIN, without('exec.temporal'))).toEqual(['agents', 'runs', 'kills', 'peer-calls']);
  expect(operate(ADMIN, without('agp.a2a'))).toEqual(['approvals', 'agents', 'runs', 'kills']);
  expect(operate(ADMIN, without('agp.core'))).toEqual(['approvals', 'kills', 'peer-calls']);
});

test('gateFor checks packs before capabilities', () => {
  expect(gateFor(who(AUDITOR), without('exec.temporal'), 'approvals')).toEqual({ kind: 'not_found' });
  expect(gateFor(who(AUDITOR), ALL, 'approvals')).toEqual({ kind: 'forbidden', capability: 'agent.manage' });
  expect(gateFor(who(ADMIN), without('agp.a2a'), 'peer-calls')).toEqual({ kind: 'not_found' });
  expect(gateFor(who(ADMIN), ALL, 'peer-calls')).toEqual({ kind: 'ok' });
  expect(gateFor(who(OWNER), without('agp.identity'), 'approvals')).toEqual({ kind: 'not_found' });
  expect(gateFor(who(AUDITOR), ALL, 'runs')).toEqual({ kind: 'ok' });
  expect(gateFor(who(AUDITOR), [], 'runs')).toEqual({ kind: 'not_found' });
  expect(gateFor(who(ADMIN), ALL, 'nowhere')).toEqual({ kind: 'not_found' });
});

test('gateFor names kill.manage for an auditor', () => {
  expect(gateFor(who(AUDITOR), [], 'kills')).toEqual({ kind: 'forbidden', capability: 'kill.manage' });
  expect(gateFor(who(OWNER), ALL, 'kills')).toEqual({ kind: 'forbidden', capability: 'kill.manage' });
  expect(gateFor(who(AUDITOR), ALL, 'agents')).toEqual({ kind: 'forbidden', capability: 'agent.manage' });
  expect(gateFor(who(CHECKER), ALL, 'runs')).toEqual({ kind: 'forbidden', capability: 'agent.manage' });
  expect(gateFor(who(OPERATOR), [], 'kills')).toEqual({ kind: 'ok' });
});

test('audit entries follow packs capabilities and the licence', () => {
  for (const caps of [ADMIN, AUDITOR]) expect(audit(caps)).toEqual(['trail', 'decisions', 'compliance', 'keys']);
  for (const caps of [OPERATOR, OWNER, ['agent.manage']]) expect(audit(caps)).toEqual(['decisions', 'keys']);
  expect(ids(CHECKER).flat()).not.toContain('audit');
  expect(audit(ADMIN, without('audit-trail'))).toEqual(['decisions', 'compliance', 'keys']);
  expect(audit(ADMIN, without('agp.policy'))).toEqual(['trail']);
  expect(audit(ADMIN, ALL, [])).toEqual(['trail', 'decisions', 'keys']);
  expect(audit(AUDITOR, ALL, ['siem.sinks'])).toEqual(['trail', 'decisions', 'keys']);
  expect(navFor(who(ADMIN), ALL).flatMap(area => area.children.map(child => child.id))).not.toContain('compliance');
  expect(gateFor(who(AUDITOR), ALL, 'compliance')).toEqual({ kind: 'ok' });
  const labels = railFor(nav(AUDITOR)).find(area => area.label === 'Audit')?.children;
  expect(labels).toEqual([{ label: 'Audit trail', href: '/audit/trail' }, { label: 'Policy decisions', href: '/audit/decisions' },
    { label: 'Compliance report', href: '/audit/compliance' }, { label: 'Verdict keys', href: '/audit/keys' }]);
});
test('gateFor names audit.read for an operator at the trail', () => {
  expect(gateFor(who(OPERATOR), ALL, 'trail')).toEqual({ kind: 'forbidden', capability: 'audit.read' });
  expect(gateFor(who(OPERATOR), ALL, 'compliance')).toEqual({ kind: 'forbidden', capability: 'audit.read' });
  expect(gateFor(who(CHECKER), ALL, 'decisions')).toEqual({ kind: 'forbidden', capability: 'audit.read' });
  expect(gateFor(who(CHECKER), ALL, 'keys')).toEqual({ kind: 'forbidden', capability: 'audit.read' });
  expect(gateFor(who(OPERATOR), without('audit-trail'), 'trail')).toEqual({ kind: 'not_found' });
  expect(gateFor(who(OWNER), without('agp.policy'), 'decisions')).toEqual({ kind: 'not_found' });
  for (const id of ['decisions', 'keys']) expect(gateFor(who(OWNER), ALL, id)).toEqual({ kind: 'ok' });
});

test('govern entries follow packs and capabilities', () => {
  for (const caps of [ADMIN, OPERATOR, OWNER, ['agent.manage']]) expect(govern(caps)).toEqual(GOVERN);
  for (const caps of [AUDITOR, CHECKER]) expect(govern(caps)).toEqual(['policies', 'change-requests']);
  expect(govern(LEAD)).toEqual(['change-requests']);
  expect(govern(['policy.draft', 'riskcontext.approve', 'delegation.grant', 'marketplace.approve', 'agent.sponsor'])).toEqual([]);
  const off: [string, string[]][] = [['agp.policy', ['policies']], ['agp.identity', ['change-requests', 'risk-proposals', 'delegations']],
    ['exec.temporal', ['change-requests']], ['agp.core', ['sponsor-policy']], ['agp.context', ['context']], ['agp.marketplace', ['marketplace']]];
  for (const [pack, gone] of off) expect(govern(ADMIN, without(pack)), pack).toEqual(GOVERN.filter(id => !gone.includes(id)));
  expect(govern(CHECKER, without('agp.policy'))).toEqual(['change-requests']);
  const labels = railFor(nav(ADMIN)).find(area => area.label === 'Govern')?.children;
  expect(labels).toEqual([{ label: 'Policies', href: '/govern/policies' }, { label: 'Change requests', href: '/govern/change-requests' },
    { label: 'Risk proposals', href: '/govern/risk-proposals' }, { label: 'Delegations', href: '/govern/delegations' },
    { label: 'Sponsor policy', href: '/govern/sponsor-policy' }, { label: 'Context access', href: '/govern/context' },
    { label: 'Marketplace', href: '/govern/marketplace' }]);
});
test('gateFor names agent.manage for a change-approver on delegations', () => {
  expect(gateFor(who(CHECKER), ALL, 'delegations')).toEqual({ kind: 'forbidden', capability: 'agent.manage' });
  for (const id of ['risk-proposals', 'delegations', 'sponsor-policy', 'context', 'marketplace']) {
    expect(gateFor(who(AUDITOR), ALL, id), id).toEqual({ kind: 'forbidden', capability: 'agent.manage' });
  }
  expect(gateFor(who(LEAD), ALL, 'policies')).toEqual({ kind: 'forbidden', capability: 'agent.manage' });
  for (const caps of [AUDITOR, CHECKER, OWNER]) expect(gateFor(who(caps), ALL, 'policies')).toEqual({ kind: 'ok' });
  expect(gateFor(who(LEAD), ALL, 'change-requests')).toEqual({ kind: 'ok' });
});
test('gateFor gives not found with agp.context off', () => {
  for (const caps of [ADMIN, AUDITOR, CHECKER]) expect(gateFor(who(caps), without('agp.context'), 'context')).toEqual({ kind: 'not_found' });
  expect(gateFor(who(ADMIN), ALL, 'context')).toEqual({ kind: 'ok' });
  expect(gateFor(who(OWNER), without('agp.core'), 'sponsor-policy')).toEqual({ kind: 'not_found' });
  expect(gateFor(who(OWNER), ALL, 'sponsor-policy')).toEqual({ kind: 'ok' });
});
test('activeEntry marks Change requests on a change-request detail page', () => {
  const items = nav(ADMIN);
  expect(activeEntry('/govern/change-requests/c-1', items)).toBe('/govern/change-requests');
  expect(activeEntry('/govern/change-requests', items)).toBe('/govern/change-requests');
  expect(activeEntry('/govern/context/sources/s-1/acl', items)).toBe('/govern/context');
  expect(activeEntry('/govern/sponsor-policy', items)).toBe('/govern/sponsor-policy');
  for (const path of ['/govern/change-requests-old', '/govern', '/', '/governance', '/audit/keysmith']) expect(activeEntry(path, items), path).toBeNull();
  expect(activeEntry('/govern/delegations/d-1', nav(CHECKER))).toBeNull();
  expect(activeHref(railFor(items), '/govern/context/sources/s-1')).toBe('/govern/context');
  expect(activeHref(railFor(nav(CHECKER)), '/govern/delegations/d-1')).toBe('/govern');
});
test('Set up entries follow capability pack and licence for each persona role', () => {
  // The roles as the platform's role matrix grants them, so far as Set up reads them.
  const roles: [string, string[], string[]][] = [
    ['admin', ADMIN, ['checklist', 'identity', 'people', 'roles', 'bindings', ...NEW_SETUP, 'edition']],
    ['operator', OPERATOR, ['people', 'tools', 'connectors']],
    ['agent-owner', OWNER, ['people', 'tools', 'connectors']],
    ['auditor', AUDITOR, ['people', 'bindings', 'events']],
    ['security-lead', LEAD, []], ['change-approver', CHECKER, []], ['reviewer', [], []], ['adjudicator', [], []],
  ];
  for (const [role, caps, entries] of roles) expect(setup(caps), role).toEqual(entries);
  expect(setup(['agent.manage'])).toEqual(['tools', 'connectors']);
  expect(setup(['tool.register', 'mcp.register', 'tool.classify'])).toEqual([]);
  const off: [string, string][] = [['agp.tools', 'tools'], ['agp.shadow', 'connectors'], ['agp.identity', 'issuers'], ['agp.core', 'events'], ['agp.hybrid', 'dataplanes']];
  for (const [pack, gone] of off) {
    expect(setup(ADMIN, without(pack)).filter(id => NEW_SETUP.includes(id)), pack).toEqual(NEW_SETUP.filter(id => id !== gone));
  }
  expect(setup(ADMIN, ALL, ['siem.sinks', 'inventory.cross_vendor'])).not.toContain('dataplanes');
  expect(setup(ADMIN, ALL, ['hybrid.data_planes'])).toContain('dataplanes');
  const children = railFor(nav(ADMIN)).find(area => area.label === 'Set up')?.children;
  expect(children?.slice(5)).toEqual([{ label: 'Tools', href: '/setup/tools' }, { label: 'Connectors', href: '/setup/connectors' },
    { label: 'Trusted issuers', href: '/setup/trusted-issuers' }, { label: 'Event subscriptions', href: '/setup/events' },
    { label: 'Data planes', href: '/setup/data-planes' }, { label: 'Edition and licence', href: '/setup/edition' }]);
});

test('gateFor names what a Set up deep link needs', () => {
  for (const id of ['issuers', 'events', 'dataplanes']) {
    for (const caps of [OPERATOR, OWNER, CHECKER]) expect(gateFor(who(caps), ALL, id), id).toEqual({ kind: 'forbidden', capability: 'entitlement.manage' });
  }
  for (const id of ['tools', 'connectors']) expect(gateFor(who(AUDITOR), ALL, id), id).toEqual({ kind: 'forbidden', capability: 'agent.manage' });
  expect(gateFor(who(AUDITOR), ALL, 'events')).toEqual({ kind: 'ok' });
  for (const id of ['issuers', 'dataplanes']) expect(gateFor(who(AUDITOR), ALL, id), id).toEqual({ kind: 'forbidden', capability: 'entitlement.manage' });
  for (const id of NEW_SETUP) expect(gateFor(who(ADMIN), ALL, id), id).toEqual({ kind: 'ok' });
  expect(gateFor(who(ADMIN), without('agp.hybrid'), 'dataplanes')).toEqual({ kind: 'not_found' });
  const items = nav(ADMIN);
  expect(activeEntry('/setup/tools/mcp-servers/crm.connector', items)).toBe('/setup/tools');
  expect(activeEntry('/setup/events/exports', items)).toBe('/setup/events');
  expect(activeEntry('/setup/trusted-issuers/github-ci', items)).toBe('/setup/trusted-issuers');
});

test('navFor hides an area with no permitted child', () => {
  expect(ids(['audit.read', 'directory.read'])).toEqual([['home'], ['operate', 'runs'], ['govern', 'policies', 'change-requests'], ['audit', 'trail', 'decisions', 'compliance', 'keys'], ['setup', 'people', 'bindings', 'events']]);
  expect(ids(['change_request.decide'])).toEqual([['home'], ['govern', 'policies', 'change-requests']]);
  expect(ids([])).toEqual([['home']]);
  expect(ids(['agent', 'APPROVAL.DECIDE'])).toEqual([['home']]);
});

test('navFor hides an entry whose pack is off', () => {
  const withoutPolicy = ids(ADMIN, ALL.filter(pack => pack !== 'agp.policy')).flat();
  for (const id of ['policies', 'decisions', 'compliance', 'keys']) expect(withoutPolicy).not.toContain(id);
  expect(ids(ADMIN, [])).toEqual([['home'], ['operate', 'kills'], ['setup', 'checklist', 'identity', 'people', 'roles', 'bindings', 'edition']]);
});

test('the change requests entry needs agp.identity and exec.temporal', () => {
  const noTemporal = ALL.filter(pack => pack !== 'exec.temporal');
  expect(ids(ADMIN, noTemporal)).toEqual([
    ['home'], ['operate', 'agents', 'runs', 'kills', 'peer-calls'],
    ['govern', 'policies', 'risk-proposals', 'delegations', 'sponsor-policy', 'context', 'marketplace'],
    ['audit', 'trail', 'decisions', 'compliance', 'keys'],
    ['setup', 'checklist', 'identity', 'people', 'roles', 'bindings', ...NEW_SETUP, 'edition'],
  ]);
  expect(ids(['audit.read', 'directory.read'], noTemporal)).toEqual([
    ['home'], ['operate', 'runs'], ['govern', 'policies'], ['audit', 'trail', 'decisions', 'compliance', 'keys'], ['setup', 'people', 'bindings', 'events'],
  ]);
  expect(ids(['change_request.decide'], ['agp.identity', 'exec.temporal'])).toEqual([['home'], ['govern', 'change-requests']]);
  expect(ids(['change_request.decide'], ['exec.temporal'])).toEqual([['home']]);
  expect(changeRequestsOn(['agp.identity', 'exec.temporal'])).toBe(true);
  expect(changeRequestsOn(['exec.temporal', 'agp.core', 'agp.identity'])).toBe(true);
  expect(changeRequestsOn(['agp.identity'])).toBe(false);
  expect(changeRequestsOn(['exec.temporal'])).toBe(false);
  expect(changeRequestsOn([])).toBe(false);
});

test('the change requests entry shows to everyone the API lets read them', () => {
  for (const caps of [ADMIN, ['audit.read'], ['agent.manage'], ['change_request.decide'], ['break_glass.approve_beyond_cap']]) {
    expect(ids(caps).find(([id]) => id === 'govern')).toContain('change-requests');
  }
  expect(ids(['approval.decide']).flat()).not.toContain('change-requests');
  expect(ids(ADMIN, ALL.filter(pack => pack !== 'agp.identity')).flat()).not.toContain('change-requests');
  expect(activeHref(railFor(nav(ADMIN)), '/govern/change-requests/c-1')).toBe('/govern/change-requests');
});

test('the bindings entry shows to everyone the API lets read them', () => {
  for (const caps of [ADMIN, ['audit.read', 'directory.read']]) {
    expect(ids(caps).find(([id]) => id === 'setup')).toContain('bindings');
  }
  expect(ids(['directory.read']).flat()).not.toContain('bindings');
  expect(activeHref(railFor(nav(['audit.read', 'directory.read'])), '/setup/bindings')).toBe('/setup/bindings');
});

test('navFor shows identity to an admin only', () => {
  expect(setup(ADMIN)).toEqual(['checklist', 'identity', 'people', 'roles', 'bindings', ...NEW_SETUP, 'edition']);
  const children = railFor(nav(ADMIN)).find(area => area.label === 'Set up')?.children;
  expect(children).toContainEqual({ href: '/setup/identity', label: 'Identity provider' });
  expect(children).toContainEqual({ href: '/setup/bindings', label: 'Agent-owner bindings' });
  expect(setup(['audit.read', 'directory.read'])).toEqual(['people', 'bindings', 'events']);
  expect(setup(['agent.manage', 'directory.read', 'tool.register'])).toEqual(['people', 'tools', 'connectors']);
});

test('navFor keeps the area order child order and hrefs', () => {
  const expected = [['home'], ['operate', 'approvals', 'agents', 'runs', 'kills', 'peer-calls'],
    ['govern', ...GOVERN], ['audit', 'trail', 'decisions', 'compliance', 'keys'],
    ['setup', 'checklist', 'identity', 'people', 'roles', 'bindings', ...NEW_SETUP, 'edition']];
  const slug: Readonly<Record<string, string>> = { issuers: 'trusted-issuers', dataplanes: 'data-planes' };
  expect(ids(ADMIN)).toEqual(expected);
  const items = nav(ADMIN);
  expect(items.map(area => [area.href, ...area.children.map(child => child.href)])).toEqual(
    expected.map(([area, ...children]) => [area === 'home' ? '/' : `/${area}`, ...children.map(id => `/${area}/${slug[id] ?? id}`)]));
  const rail = railFor(items);
  expect(rail[0]).toStrictEqual({ label: 'Home', href: '/' });
  expect(rail.flatMap(area => [area.label, ...(area.children ?? []).map(child => child.label)])).toEqual([
    'Home', 'Operate', 'Approvals', 'Agents', 'Runs', 'Kill switch', 'Peer calls', 'Govern', 'Policies', 'Change requests', 'Risk proposals',
    'Delegations', 'Sponsor policy', 'Context access', 'Marketplace', 'Audit', 'Audit trail', 'Policy decisions', 'Compliance report', 'Verdict keys', 'Set up', 'Setup checklist',
    'Identity provider', 'People', 'Groups and roles', 'Agent-owner bindings', 'Tools', 'Connectors', 'Trusted issuers', 'Event subscriptions', 'Data planes',
    'Edition and licence']);
});

test('activeHref picks the longest matching entry', () => {
  const rail = railFor(nav(['agent.manage']));
  expect(activeHref(rail, '/operate/approvals/42')).toBe('/operate/approvals');
  expect(activeHref(rail, '/')).toBe('/');
  expect(activeHref(rail, '/operate/kills')).toBe('/operate');
  expect(activeHref(rail, '/operate-x')).toBe('');
});
