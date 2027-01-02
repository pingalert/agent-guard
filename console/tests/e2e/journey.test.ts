import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { expect, test } from 'vitest';
import {
  APPROVED_GROUP, APPROVER, AUDITOR, AUDIT_PACK, AUDIT_RAIL, BINDINGS_NOTE, BOOTSTRAP_GROUP, CONTEXT_ADMIN, COPILOT_NAME, COPY,
  CO_APPROVER, CR_CHECKER, DATA_PLANE_FEATURE, DECISION_STAGE, DENIED_CAPABILITY, DENIER, DENY_REASON, DISCOVERED_AGENT, DRAFT_ONLY,
  GLASS_LASTS, GOVERN_RAIL, GRANTOR, HELD, HELD_REQUESTER, HOOK_SECRET, HOOK_TYPE, IDLE_WARNING_OFFSET_MS, ISSUER_LIFETIMES, JOURNEY_DENY,
  JOURNEY_DESTINATION, JOURNEY_GRACE_HOURS, JOURNEY_GRACE_TEXT, JOURNEY_GRANT, JOURNEY_PEER, JOURNEY_PURPOSE, JOURNEY_TOKEN,
  JOURNEY_TRUST, KILLER, KILL_EXPIRY_LABEL, KILL_REASON, LEAD, OIDC_CLIENT_ID, OIDC_ISSUER, OIDC_ISSUER_DEFAULT, OPERATE_RAIL,
  PAST_EXPIRY_OFFSET_MS, PEER_CALLS, PEER_REVOKER, PERSONAS, PHONE_WIDTH, POLICY_MAKER, POLL_WAIT_MS, RECOVERY_KILL_REASON, RECOVERY_MAKER,
  RECOVERY_PURPOSE, REENABLE_NOTE, REGISTRY, REJECTED_GROUP, REPORT_FEATURE, REVIEW_BOT, RISK_CHECKER, RISK_MAKER, SCIM_GROUP,
  SCIM_GROUP_SCHEMA, SCIM_PERSON, SCIM_URL, SCIM_URL_DEFAULT, SCIM_USER_SCHEMA, SCREENS, SECOND_ADMIN, SECOND_PERSON_LINE,
  SECOND_PERSON_SPECS, SEED_CONNECTOR, SEED_HOOK, SEED_ISSUER, SEED_KILLS, SEED_OVERLAY, SEED_PIN, SEED_PLANES, SEED_RECOVERY, SEED_SERVER,
  SETUP_ADMIN, SETUP_GROUP, SETUP_RAIL, SKIP_LINE, SPONSOR, STALE_GROUP, TEMPLATE_TITLE, THEMES, TOKEN_LIMIT, TOOL_ACTION, TOOL_ARGUMENTS,
  TOOL_ENVIRONMENT, TOOL_MAKER, TOOL_OWNER, TOOL_SCHEMA, TRAIL_DENIED, GAP_BLOCKS, GAP_SELECTOR, USED_UP, WIDTHS, WIRE_CO_APPROVERS, countIn,
  denialCount, endedCount, endedText, envOr, firstOtherSession, forwardBy, freshStack, grantExpiry, homeCardText, homeCount, homeKill, journeyOverlay, killPanel,
  minGap, missingStepsText, nextTrust, pastedValue, readsSettled, runRecords, scimGroup, scimHeaders, scimUser, shotName, tamperedReport, tokensToLimit,
  usedUp, versionName, versionNumber, waitProblems, widthsOf,
} from '../../e2e/journey';
import { STAGE_TEXT } from '../../areas/audit/labels';
import { GRANT_EXPIRY_TEXT, breakGlassProblems } from '../../areas/govern/break-glass';
import { EXECUTION_STATE } from '../../areas/govern/labels';
import { aclProblems, destinationProblems, isSourceId } from '../../areas/govern/context';
import { PEER_CALL_EXPIRY_TEXT, grantProblems } from '../../areas/govern/delegations';
import { MAKER_ROLES, mayCheck, mayMake } from '../../areas/govern/makers';
import { cloneProblems } from '../../areas/govern/marketplace';
import { versionText } from '../../areas/govern/policies';
import { riskProblems } from '../../areas/govern/risk-proposals';
import { graceHours, hoursText } from '../../areas/govern/sponsor-policy';
import { decisionBody } from '../../areas/operate/approvals';
import { EXPIRY_TEXT, engageProblems } from '../../areas/operate/kills';
import { SCOPE_TEXT } from '../../areas/operate/labels';
import { TRUST_TIER_TEXT } from '../../areas/operate/peer-calls';
import * as connectors from '../../areas/setup/connectors';
import { planeProblems } from '../../areas/setup/dataplanes';
import { addressProblem, replayedText, typesProblem } from '../../areas/setup/events';
import { inputOf, issuerProblems } from '../../areas/setup/issuers';
import { secretNameProblem } from '../../areas/setup/secret-name';
import { CONNECTOR_KIND_TEXT } from '../../areas/setup/setup-labels';
import { TOOL_ENVIRONMENT_TEXT, argumentsProblem, attributesProblems, toolProblems, versionProblems } from '../../areas/setup/tools';
import { STEP_TITLES, type Step, finishMessage } from '../../areas/setup/checklist';
import { endMessage } from '../../areas/setup/EndSessions';
import { type MappingDocument, mappingProblems } from '../../areas/setup/roles';
import { LIMIT } from '../../areas/setup/ScimTokens';
import { REASON_MAX } from '../../design';
import { navFor, railFor } from '../../lib/nav';
import { WARN_BEFORE_MS, idlePhase } from '../../lib/session/IdleWarning';
import { LIVE_POLL_MS } from '../../lib/session/live';
import type { ConsoleSession } from '../../lib/session/session';

const ROOT = path.resolve(__dirname, '../../..');
const read = (file: string) => readFileSync(path.join(ROOT, file), 'utf8');
const count = (text: string, part: string) => text.split(part).length - 1;
const JOURNEY_SPECS = ['first-run', 'roles', 'kill', 'approvals', 'operate', 'account', 'idle', 'screens', 'shell', 'change-requests',
  'policies', 'govern', 'audit', 'setup'];
const SCIM_DIR = 'internal/shared/identity/scim';

type Story = {
  users: { key: string; name: string }[];
  agents: { key: string; name: string; origin: string; sponsor: string; versions: number }[];
  agent_runs: { key: string; agent: string; attached?: boolean; end?: string }[];
  approvals: { key: string; capability: string; state: string; requester: string; run: string; co_approvers?: string[] }[];
  change_requests: { kind: string; state: string; maker: string; payload: Record<string, unknown> }[];
  kills: { reason: string; scope_id: string; reenable?: boolean }[];
  risk_context: { kind: string; agent?: string; state: string; value: number }[];
  peer_calls: { caller: string; callee: string; capability: string; revoke?: boolean }[];
  marketplace: { agent: string; approver?: string }[];
  event_subscriptions: { endpoint: string; format: string; deliveries: { state: string }[] }[];
  connectors: { name: string; enabled: boolean }[];
  dataplanes: { display_name: string; retire?: boolean }[];
  mcp_servers: { name: string; endpoint_ref: string; declared_tools: string[] }[];
  tools: { name: string; mcp_server_ref?: string; mcp_definition?: { name: string; title: string } }[];
  policy_studio: { template: string; overlay: { capabilities: unknown[]; deny_capabilities: string[] } };
};
const story = () => JSON.parse(read('deploy/local/demo/seed/story.json')) as Story;

/** The tenant-wide role grants of the reviewed matrix: the lines between `roles:` and `scoped:`. */
function roles(): Record<string, string[]> {
  const lines = read('internal/shared/rbac/testdata/matrix.yaml').split('\n');
  const found: Record<string, string[]> = {};
  for (const line of lines.slice(lines.indexOf('roles:') + 1, lines.indexOf('scoped:'))) {
    const match = /^ {2}([a-z-]+): \[(.*)\]$/.exec(line);
    if (match) found[match[1]] = match[2].split(',').map(entry => entry.trim()).filter(entry => entry !== '');
  }
  return found;
}

/** The capabilities a session of the role carries: kill.manage is the session twin of kill.engage. */
function sessionCaps(role: string): string[] {
  const held = roles()[role] ?? [];
  return held.includes('kill.engage') ? [...held, 'kill.manage'] : held;
}

/** A console session of the persona, with its name as the principal ID. */
function session(name: string): ConsoleSession {
  const group = PERSONAS[name as keyof typeof PERSONAS].group;
  return {
    principalId: name, tenantId: 't', displayName: name, role: group, bootstrapAdmin: false, groups: [group],
    idleExpiresAt: '', absoluteExpiresAt: '', capabilities: sessionCaps(group),
  };
}

test('scim bodies are what the control API reads', () => {
  expect(scimUser(SCIM_PERSON)).toEqual({
    schemas: [SCIM_USER_SCHEMA], externalId: PERSONAS['Olivia Park'].subject, userName: 'olivia.park@acme.example', active: true,
  });
  const parser = read(`${SCIM_DIR}/parser.go`);
  for (const schema of [SCIM_USER_SCHEMA, SCIM_GROUP_SCHEMA]) expect(parser).toContain(`"${schema}"`);
  const group = scimGroup('operator', '01900000-0000-7000-8000-000000000001');
  expect(group.displayName).toBe('operator');
  expect(group.externalId).toBeTruthy();
  expect(group.members).toEqual([{ value: '01900000-0000-7000-8000-000000000001', type: 'User' }]);
});

test('scim requests carry the token as a bearer', () => {
  expect(scimHeaders('t0k')).toEqual({
    Authorization: 'Bearer t0k', 'Content-Type': 'application/scim+json', Accept: 'application/scim+json',
  });
  expect(read(`${SCIM_DIR}/handler.go`)).toContain('const prefix = "bearer "');
});

test('stack addresses match the local compose file', () => {
  const compose = read('deploy/local/docker-compose.yml');
  expect(compose).toContain('"127.0.0.1:18080:8080"');
  expect(compose).toContain(`CONTROL_API_OIDC_CLIENT_ID: ${OIDC_CLIENT_ID}`);
  expect(compose).toContain('http://oidc.localhost:18090/local');
  const url = new URL(SCIM_URL_DEFAULT);
  expect(url.port).toBe('18080');
  expect(url.pathname).toBe('/scim/v2');
  const handler = read(`${SCIM_DIR}/handler.go`);
  expect(handler).toContain('"POST /scim/v2/Users"');
  expect(handler).toContain('"POST /scim/v2/Groups"');
});

test('journey personas match the local identity provider', () => {
  const forms = read('deploy/local/oidc-mock/login.html').match(/<form\b[\s\S]*?<\/form>/g) ?? [];
  for (const [name, { subject, group }] of Object.entries(PERSONAS)) {
    const form = forms.find(block => block.includes(`<span class="name">${name}</span>`)) ?? '';
    expect(form, name).toContain(`value="${subject}"`);
    expect(form, name).toContain(`&quot;groups&quot;:[&quot;${group}&quot;]`);
  }
});

test('journey mappings pass the console rules', () => {
  const seed = JSON.parse(read('deploy/local/role-map.json')) as MappingDocument;
  const withSetup: MappingDocument = {
    groups: { ...seed.groups, [SETUP_GROUP.group]: SETUP_GROUP.role }, precedence: seed.precedence,
  };
  expect(mappingProblems(withSetup, BOOTSTRAP_GROUP)).toEqual([]);
  expect(SETUP_GROUP.role).toBe('admin');
  for (const row of [STALE_GROUP, REJECTED_GROUP, APPROVED_GROUP]) {
    expect(Object.keys(seed.groups), row.group).not.toContain(row.group);
    expect(row.group).not.toBe(BOOTSTRAP_GROUP);
    const next = { groups: { ...withSetup.groups, [row.group]: row.role }, precedence: withSetup.precedence };
    expect(mappingProblems(next, BOOTSTRAP_GROUP), row.group).toEqual([]);
  }
  // The seed names no admin group, so a second admin's draft made from it cannot be saved without the setup row.
  const stale = { groups: { ...seed.groups, [STALE_GROUP.group]: STALE_GROUP.role }, precedence: seed.precedence };
  expect(mappingProblems(stale, BOOTSTRAP_GROUP)).toEqual(['no_admin']);
  expect(seed.groups[SCIM_GROUP]).toBe('operator');
  expect(read('deploy/local/docker-compose.yml')).toContain(`CONTROL_API_BOOTSTRAP_ADMIN_GROUP: ${BOOTSTRAP_GROUP}`);
});

test('clock helper lands the offset from the server time', () => {
  const server = new Date(200_000).toISOString();
  expect(forwardBy(1_000, server, -90_000)).toBe(109_000);
  let behind: unknown;
  try {
    behind = forwardBy(300_000, server, -90_000);
  } catch {
    behind = 'threw';
  }
  expect(behind).toBe('threw');
});

test('idle offsets sit inside the warning window and past expiry', () => {
  expect(-IDLE_WARNING_OFFSET_MS).toBeGreaterThan(0);
  expect(-IDLE_WARNING_OFFSET_MS).toBeLessThan(WARN_BEFORE_MS);
  expect(PAST_EXPIRY_OFFSET_MS).toBeGreaterThan(0);
  const idle = '2027-01-01T10:30:00Z';
  const absolute = '2027-01-01T22:00:00Z';
  expect(idlePhase(Date.parse(idle) + IDLE_WARNING_OFFSET_MS, idle, absolute)).toBe('idle');
  expect(idlePhase(Date.parse(idle) + PAST_EXPIRY_OFFSET_MS, idle, absolute)).toBe('expired');
});

test('the session to end is the first one that is not this one', () => {
  expect(firstOtherSession([true, false, false])).toBe(1);
  expect(firstOtherSession([false, true])).toBe(0);
  expect(firstOtherSession([true])).toBe(-1);
});

test('panel gap is measured between stacked panels', () => {
  expect(minGap([{ y: 0, height: 100 }, { y: 100, height: 50 }])).toBe(0);
  expect(minGap([{ y: 116, height: 10 }, { y: 0, height: 100 }])).toBe(16);
  expect(minGap([{ y: 0, height: 100 }])).toBeNull();
  expect(minGap([{ y: 46, height: 4 }, { y: 0, height: 10 }, { y: 30, height: 10 }])).toBe(6);
});

test('panel gaps are measured between the stacked panels tables and empty states of the main column', () => {
  expect(GAP_SELECTOR).toBe('main.ag-main > :is(.ag-detail, .ag-table-wrap, .ag-empty, .ag-state)');
  const css = read('console/design/components.css');
  for (const block of GAP_BLOCKS) expect(css, block).toMatch(new RegExp(`(^|[ ,])\\.${block}[ ,{]`, 'm'));
  expect(read('console/e2e/browser.ts')).toContain('page.locator(GAP_SELECTOR).all()');
  // A panel, a table frame and an empty state stacked in that order, each 16 below the one before it.
  expect(minGap([{ y: 0, height: 100 }, { y: 116, height: 200 }, { y: 332, height: 80 }])).toBe(16);
  expect(minGap([{ y: 0, height: 100 }, { y: 116, height: 200 }, { y: 316, height: 80 }]), 'a table touching the block below').toBe(0);
});

test('token limit matches the console copy', () => {
  expect(LIMIT).toContain(`already has ${TOKEN_LIMIT} live tokens`);
  expect(tokensToLimit(2)).toBe(8);
  expect(tokensToLimit(12)).toBe(0);
});

test('dynamic copy matches the console messages', () => {
  const steps: Step[] = ['identity', 'scim', 'role_mapping', 'optional'];
  expect(missingStepsText(steps.map(step => STEP_TITLES[step]))).toBe(finishMessage({ kind: 'missing', steps }));
  for (const n of [1, 3]) expect(endedText(n)).toBe(endMessage({ kind: 'ended', count: n }));
});

test('the count of ended sessions is read from the answer', () => {
  for (const n of [1, 3, 12]) expect(endedCount(endMessage({ kind: 'ended', count: n })), String(n)).toBe(n);
  for (const text of [endMessage({ kind: 'ended', count: 0 }), 'Ended 3 sessions', 'Ended 3 sessions. Reload.', endMessage({ kind: 'unresolvable' }), '']) {
    expect(endedCount(text), text).toBeNull();
  }
  // Sessions run out on their own between the count and the answer, so the answer may be smaller and never larger.
  const people = testText('screens', 'people as an admin and as an auditor');
  expect(people).toContain("expect(endedCount((await ended.textContent()) ?? '') ?? Infinity).toBeLessThanOrEqual(n);");
  expect(people).not.toContain('endedText(n)');
});

test('screenshot names are unique per screen theme and width', () => {
  expect(shotName('people-admin', 'dark', 1024)).toBe('people-admin-dark-1024.png');
  expect(SCREENS).toHaveLength(257);
  expect(new Set(SCREENS.map(screen => screen.name)).size).toBe(257);
  const files = SCREENS.flatMap(screen => THEMES.flatMap(theme => widthsOf(screen.name).map(width => shotName(screen.name, theme, width))));
  expect(new Set(files).size).toBe(1180);
});

test('screens of Set up are pictured at a phone width as well', () => {
  expect(PHONE_WIDTH).toBeLessThan(Math.min(...WIDTHS));
  expect(widthsOf('people-admin')).toEqual([...WIDTHS]);
  for (const screen of SCREENS.filter(entry => entry.spec === 'setup')) expect(widthsOf(screen.name), screen.name).toEqual([...WIDTHS, PHONE_WIDTH]);
  for (const name of ['person-auditor', 'kill-recovery-waiting', 'context-acl-exists', 'checklist-optional', 'bindings-revoked'] as const) expect(widthsOf(name), name).toContain(PHONE_WIDTH);
  const browser = read('console/e2e/browser.ts');
  expect(count(browser, 'for (const width of widthsOf(name))')).toBe(1);
  expect(count(browser, 'if (width !== PHONE_WIDTH) await expectNoOverflow(')).toBe(1);
});

test('every copy string the journeys assert is in the console source', () => {
  for (const [key, { text, file }] of Object.entries(COPY)) expect(read(file).includes(text), key).toBe(true);
});

test('every planned screenshot is taken by its spec', () => {
  for (const { name, spec } of SCREENS) expect(count(read(`console/e2e/${spec}.spec.ts`), `'${name}'`), name).toBe(1);
});

test('the idle journey installs the page clock', () => {
  const idle = read('console/e2e/idle.spec.ts');
  expect(count(idle, 'await page.clock.install();')).toBe(1);
  expect(count(idle, 'page.clock.fastForward(')).toBeGreaterThanOrEqual(3);
});

test('every journey spec skips without the local identity provider', () => {
  for (const spec of JOURNEY_SPECS) expect(count(read(`console/e2e/${spec}.spec.ts`), SKIP_LINE), spec).toBe(1);
});

test('journey files carry no internal identifiers', () => {
  const files = readdirSync(path.join(ROOT, 'console/e2e'), { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile()).map(entry => path.join(entry.parentPath, entry.name));
  expect(files.length).toBeGreaterThan(JOURNEY_SPECS.length);
  for (const file of files) {
    const text = readFileSync(file, 'utf8');
    expect(text, path.basename(file)).not.toMatch(/\b(AH-\d+|AR-\d+|F-\d{3,}|KF-\d+|R\d{3,})\b/);
    expect(text, path.basename(file)).not.toMatch(/\/Users\//);
  }
});

test('environment defaults fall back to the stack addresses', () => {
  expect(envOr(undefined, 'a')).toBe('a');
  expect(envOr('', 'a')).toBe('a');
  expect(envOr('b', 'a')).toBe('b');
  expect(read('deploy/local/docker-compose.yml')).toContain(OIDC_ISSUER_DEFAULT);
  expect(OIDC_ISSUER).toBe(envOr(process.env.CONSOLE_E2E_OIDC_ISSUER, OIDC_ISSUER_DEFAULT));
  expect(SCIM_URL).toBe(envOr(process.env.CONSOLE_E2E_SCIM_URL, SCIM_URL_DEFAULT));
});

test('clock helper refuses a time it cannot read', () => {
  let result: unknown;
  try {
    result = forwardBy(0, 'not a time', 0);
  } catch {
    result = 'threw';
  }
  expect(result).toBe('threw');
});

test('the passive read sends the passive header', () => {
  expect(count(read('console/e2e/browser.ts'), `'X-AG-Passive': '1'`)).toBe(1);
  expect(read('console/lib/api/request.ts')).toContain(`headers['X-AG-Passive'] = '1'`);
});

test('every persona holds the role of its group', () => {
  const [first, ...others] = Object.entries(PERSONAS);
  expect(first[0]).toBe('Avery Stone');
  expect(first[1].group).toBe(BOOTSTRAP_GROUP);
  const seed = JSON.parse(read('deploy/local/role-map.json')) as MappingDocument;
  // The seed names no admin group: a persona in the bootstrap group is an admin through it, as the first one is.
  for (const [name, { group }] of others) expect(group === BOOTSTRAP_GROUP || seed.groups[group] === group, name).toBe(true);
});

test('operate seed facts match the demo story', () => {
  const seed = story();
  const agent = (key: string) => seed.agents.find(entry => entry.key === key);
  expect(agent('code_review_bot')?.name).toBe(REVIEW_BOT.name);
  expect(agent('code_review_bot')?.versions).toBe(REVIEW_BOT.versions);
  expect(agent('support_copilot')?.name).toBe(COPILOT_NAME);
  expect(seed.agents.filter(entry => entry.origin === 'discovered').map(entry => entry.name)).toEqual([DISCOVERED_AGENT]);
  const trust = seed.risk_context.filter(entry => entry.kind === 'trust' && entry.agent === 'code_review_bot' && entry.state === 'approved');
  expect(trust[trust.length - 1]?.value).toBe(REVIEW_BOT.trust);
  expect(seed.agent_runs.filter(run => run.agent === 'code_review_bot')).toHaveLength(REVIEW_BOT.runs);
  expect(seed.kills.filter(kill => kill.reenable === true).map(kill => kill.reason)).toEqual([SEED_KILLS.reenabled]);
  expect(seed.kills.filter(kill => kill.reenable !== true).map(kill => kill.reason)).toEqual([SEED_KILLS.engaged]);
  expect(seed.peer_calls.filter(call => call.revoke === true).map(call => call.capability)).toEqual([PEER_CALLS.revoked]);
  expect(seed.peer_calls.filter(call => call.revoke !== true).map(call => call.capability)).toEqual([PEER_CALLS.active]);
  for (const call of seed.peer_calls) expect([call.caller, call.callee], call.capability).toEqual(['code_review_bot', 'support_copilot']);
});

test('held calls and their deciders follow the approval rules', () => {
  const seed = story();
  const name = (key: string) => seed.users.find(user => user.key === key)?.name;
  const pending = (capability: string) => seed.approvals.filter(entry => entry.capability === capability && entry.state === 'pending');
  for (const capability of Object.values(HELD)) {
    const found = pending(capability);
    expect(found, capability).toHaveLength(1);
    expect(name(found[0]?.requester ?? ''), capability).toBe(HELD_REQUESTER);
    const run = seed.agent_runs.find(entry => entry.key === found[0]?.run);
    expect(run?.attached, capability).toBe(true);
    expect(run?.end, capability).toBeUndefined();
    const owner = seed.agents.find(entry => entry.key === run?.agent);
    expect(name(owner?.sponsor ?? ''), capability).toBe(HELD_REQUESTER);
  }
  const wire = pending(HELD.wire)[0];
  const comment = pending(HELD.comment)[0];
  expect((wire?.co_approvers ?? []).map(name)).toEqual([...WIRE_CO_APPROVERS]);
  expect(WIRE_CO_APPROVERS).toContain(APPROVER);
  expect(comment?.co_approvers).toBeUndefined();
  expect(seed.change_requests.some(entry => entry.kind === 'policy_change' && entry.state === 'approved'
    && entry.payload.tool_name === HELD.comment && entry.payload.high_consequence === true)).toBe(true);
  const deciders: string[] = [DENIER, CO_APPROVER, APPROVER];
  for (const decider of deciders) expect(decider).not.toBe(HELD_REQUESTER);
  expect(APPROVER).not.toBe(CO_APPROVER);
  for (const decider of [DENIER, CO_APPROVER, APPROVER] as const) expect(sessionCaps(PERSONAS[decider].group), decider).toContain('approval.decide');
  expect(sessionCaps(PERSONAS[DENIER].group)).toContain('approval.deny');
});

test('journey roles hold the capabilities their steps need', () => {
  expect(read('cmd/control-api/mount_shared.go')).toContain('const killManageCapability = "kill.manage"');
  expect(read('internal/shared/kill/http.go')).toContain('rbac.Allowed(role, rbac.KillEngage)');
  expect(sessionCaps(PERSONAS[KILLER].group)).toContain('kill.manage');
  expect(sessionCaps(PERSONAS[PEER_REVOKER].group)).toContain('a2a.grant');
  const auditor = sessionCaps(PERSONAS['Jordan Vale'].group);
  expect(auditor).toContain('audit.read');
  expect(auditor).not.toContain('agent.manage');
  expect(auditor).not.toContain('kill.manage');
  const owner = sessionCaps(PERSONAS['Taylor Reed'].group);
  expect(owner).toContain('agent.manage');
  expect(owner).not.toContain('kill.manage');
  expect(owner).not.toContain('audit.read');
});

test('operate rails follow the console navigation', () => {
  const entitlements = JSON.parse(read('deploy/helm/platform/files/demo-entitlements.json')) as Record<string, string>;
  const packs = Object.keys(entitlements).filter(key => entitlements[key] === 'enabled');
  for (const [name, rail] of Object.entries(OPERATE_RAIL)) {
    const group = PERSONAS[name as keyof typeof PERSONAS].group;
    const session: ConsoleSession = {
      principalId: 'p', tenantId: 't', displayName: name, role: group, bootstrapAdmin: false, groups: [group],
      idleExpiresAt: '', absoluteExpiresAt: '', capabilities: sessionCaps(group),
    };
    const operate = railFor(navFor(session, packs)).find(item => item.label === COPY.operateNav.text);
    expect((operate?.children ?? []).map(child => child.label), name).toEqual([...rail]);
  }
});

test('home kill count reads the home card', () => {
  expect(homeCount(3)).toBe('View all (3)');
  expect(countIn('View all (3)')).toBe(3);
  expect(countIn('  View all (4)\n')).toBe(4);
  expect(countIn(homeCount(12))).toBe(12);
  expect(countIn('View all (200+)')).toBeNull();
  expect(countIn('Nothing waiting')).toBeNull();
  expect(homeCardText(0)).toBe(COPY.nothingWaiting.text);
  expect(homeCardText(2)).toBe('View all (2)');
  expect(read('console/areas/home/HomeLive.tsx')).toContain('View all (');
  expect(homeKill(SCOPE_TEXT.agent, 'x')).toBe('Agent: x');
  expect(read('console/areas/home/attention.ts')).toContain('return `${scope}: ${');
  expect(read('console/e2e/kill.spec.ts'), 'Home names the killed agent').toContain('homeKill(COPY.agentScope.text, COPILOT_NAME)');
  expect(killPanel(SCOPE_TEXT.agent)).toBe('Agent kill');
  expect(read('console/areas/operate/KillsLive.tsx')).toContain('`${scopeText(view.scope)} kill`');
});

test('kill journey inputs pass the console rules', () => {
  expect(EXPIRY_TEXT['1h']).toBe(KILL_EXPIRY_LABEL);
  expect(engageProblems({ scope: 'agent', scopeId: '01900000-0000-7000-8000-000000000001', reason: KILL_REASON, confirmText: '' },
    { tenantId: 't', tenantName: 'Acme Research' })).toEqual([]);
  for (const text of [REENABLE_NOTE, DENY_REASON]) {
    const length = [...text.trim()].length;
    expect(length >= 1 && length <= REASON_MAX, text).toBe(true);
    expect(text).not.toMatch(/[\u0000-\u001f\u007f]/);
  }
  expect(decisionBody('deny', DENY_REASON)).toEqual({ reason: DENY_REASON });
});

test('the second person waits one poll without reloading', () => {
  expect(LIVE_POLL_MS).toBeLessThan(POLL_WAIT_MS);
  expect(POLL_WAIT_MS).toBeLessThanOrEqual(3 * LIVE_POLL_MS);
  expect(Object.keys(SECOND_PERSON_SPECS)).toEqual(['kill', 'approvals', 'change-requests']);
  for (const [spec, watcher] of Object.entries(SECOND_PERSON_SPECS)) {
    expect(waitProblems(read(`console/e2e/${spec}.spec.ts`), watcher), spec).toEqual([]);
  }
  const ok = `const W = await openAs(b, 'x', '/');\n${SECOND_PERSON_LINE}\nawait expect(card(W.page)).toBeVisible({ timeout: POLL_WAIT_MS });`;
  const before = (text: string) => ok.replace(SECOND_PERSON_LINE, () => text + SECOND_PERSON_LINE);
  expect(waitProblems(ok, 'W')).toEqual([]);
  expect(waitProblems(before("await W.page.goto('/');\n"), 'W')).toEqual(['reloaded']);
  expect(waitProblems(before('await W.page.reload();\n'), 'W')).toEqual(['reloaded']);
  expect(waitProblems(ok.replace('{ timeout: POLL_WAIT_MS }', ''), 'W')).toEqual(['timeout']);
  expect(waitProblems(ok.replace(`${SECOND_PERSON_LINE}\n`, ''), 'W')).toEqual(['line']);
  expect(waitProblems(`${ok}\n${SECOND_PERSON_LINE}`, 'W'), 'two marker lines').toEqual(['line']);
  expect(waitProblems(ok.replace('card(W.page)', 'card(page)'), 'W'), 'the maker is watched').toEqual(['watcher']);
  const late = ok.replace('{ timeout: POLL_WAIT_MS }', '') + '\nawait expect(card(W.page)).toBeVisible({ timeout: POLL_WAIT_MS });';
  expect(waitProblems(late, 'W'), 'only a later wait has the timeout').toEqual(['timeout']);
});

test('journey specs pick their own rows and sessions', () => {
  const rolesSpec = read('console/e2e/roles.spec.ts');
  expect(count(rolesSpec, 'a[href="${href}"]')).toBe(1);
  expect(count(rolesSpec, "hasText: 'Role mapping'")).toBe(0);
  expect(count(read('console/e2e/account.spec.ts'), 'expect(other).toBeGreaterThanOrEqual(0);')).toBe(1);
  const screens = read('console/e2e/screens.spec.ts');
  expect(count(screens, "await expect(people.locator('tbody tr')).not.toHaveCount(0);")).toBe(1);
  expect(count(screens, "if (await groups.count() > 0) await expect(groups.locator('tbody tr')).not.toHaveCount(0);")).toBe(1);
  expect(count(screens, `${BINDINGS_NOTE}\ntest('agent-owner bindings'`)).toBe(1);
});

test('govern and audit rails follow the console navigation', () => {
  const entitlements = JSON.parse(read('deploy/helm/platform/files/demo-entitlements.json')) as Record<string, string>;
  const packs = [...Object.keys(entitlements).filter(key => entitlements[key] === 'enabled'), AUDIT_PACK];
  const features = [REPORT_FEATURE];
  expect(read('deploy/local/docker-compose.yml')).toContain('CONTROL_API_AUDIT_TRAIL: enabled');
  const nav = read('console/lib/nav.ts');
  expect(nav).toContain(`pack: '${AUDIT_PACK}'`);
  expect(nav).toContain(`feature: '${REPORT_FEATURE}'`);
  const area = (name: string, label: string) => railFor(navFor(session(name), packs, features)).find(item => item.label === label);
  for (const [name, rail] of Object.entries(GOVERN_RAIL)) {
    expect((area(name, COPY.governNav.text)?.children ?? []).map(child => child.label), name).toEqual([...rail]);
  }
  for (const [name, rail] of Object.entries(AUDIT_RAIL)) {
    const audit = area(name, COPY.auditNav.text);
    if (rail.length === 0) expect(audit, name).toBeUndefined();
    else expect((audit?.children ?? []).map(child => child.label), name).toEqual([...rail]);
  }
});

test('change request deciders follow the maker checker rules', () => {
  const now = new Date();
  const view = (kind: string) => ({
    kind, state: 'pending', expires_at: '2999-01-01T00:00:00Z', maker_principal_id: RECOVERY_MAKER, approver_principal_ids: [], approvals_required: 1,
  });
  for (const kind of ['kill_recovery', 'break_glass']) expect(mayCheck(session(CR_CHECKER), view(kind), now), kind).toBe(true);
  expect(mayCheck(session(LEAD), view('break_glass'), now)).toBe(true);
  expect(mayCheck(session(LEAD), view('kill_recovery'), now)).toBe(false);
  for (const kind of ['kill_recovery', 'break_glass']) {
    expect(mayCheck(session(POLICY_MAKER), view(kind), now), kind).toBe(false);
    expect(mayCheck(session(RECOVERY_MAKER), view(kind), now), kind).toBe(false);
  }
  expect(mayMake(session(RECOVERY_MAKER), 'break_glass')).toBe(true);
  expect(MAKER_ROLES.break_glass as readonly string[]).toContain(PERSONAS[RECOVERY_MAKER].group);
  const maker = sessionCaps(PERSONAS[RECOVERY_MAKER].group);
  expect(maker).toContain('kill.manage');
  expect(maker).toContain('kill.recover.make');
});

test('govern roles hold the capabilities their steps need', () => {
  const caps = (person: keyof typeof PERSONAS) => sessionCaps(PERSONAS[person].group);
  for (const capability of ['policy.draft', 'policy.propose']) expect(caps(POLICY_MAKER), capability).toContain(capability);
  expect(caps(DRAFT_ONLY)).toContain('policy.draft');
  expect(caps(DRAFT_ONLY)).not.toContain('policy.propose');
  expect(caps(RISK_MAKER)).toContain('agent.manage');
  expect(caps(RISK_MAKER)).not.toContain('riskcontext.approve');
  expect(caps(RISK_CHECKER)).toContain('riskcontext.approve');
  expect(RISK_MAKER).not.toBe(RISK_CHECKER);
  for (const capability of ['delegation.grant', 'a2a.grant', 'agent.manage']) expect(caps(GRANTOR), capability).toContain(capability);
  expect(caps(CONTEXT_ADMIN)).toContain('agent.manage');
  for (const capability of ['audit.read', 'directory.read']) expect(caps(AUDITOR), capability).toContain(capability);
  expect(SPONSOR).toBe(HELD_REQUESTER);
});

test('govern seed facts match the demo story', () => {
  const seed = story();
  const recovery = seed.change_requests.filter(entry => entry.kind === 'kill_recovery' && entry.state === 'pending');
  expect(recovery).toHaveLength(1);
  expect(recovery[0]?.payload.scope).toBe(SEED_RECOVERY.scope);
  expect(recovery[0]?.payload.scope_id).toBe(SEED_RECOVERY.target);
  expect(seed.kills.some(kill => kill.scope_id === RECOVERY_PURPOSE)).toBe(false);
  expect(seed.change_requests.some(entry => entry.kind === 'break_glass')).toBe(false);
  const approved = seed.marketplace.filter(entry => entry.approver !== undefined);
  expect(approved).toHaveLength(1);
  expect(seed.agents.find(agent => agent.key === approved[0]?.agent)?.name).toBe(REVIEW_BOT.name);
  expect(seed.policy_studio.template).toBe('tool-access');
  expect(read('internal/shared/contracts/policytemplates/files/tool-access/template.json')).toContain(`"title": "${TEMPLATE_TITLE}"`);
  expect(SEED_OVERLAY).toEqual(seed.policy_studio.overlay);
});

test('govern journey inputs pass the console rules', () => {
  const U = '01900000-0000-7000-8000-000000000001';
  const overlay = JSON.parse(journeyOverlay()) as { capabilities: unknown; deny_capabilities: unknown };
  expect(overlay.capabilities).toEqual(story().policy_studio.overlay.capabilities);
  expect(overlay.deny_capabilities).toEqual(['crm.export', JOURNEY_DENY]);
  expect(engageProblems({ scope: 'purpose', scopeId: RECOVERY_PURPOSE, reason: RECOVERY_KILL_REASON, confirmText: '' },
    { tenantId: 't', tenantName: 'Acme Research' })).toEqual([]);
  expect(GRANT_EXPIRY_TEXT['4h']).toBe(GLASS_LASTS);
  expect(breakGlassProblems({ targetType: 'agent', targetId: U, reason: runRecords(1).glassReason, expiry: '4h' })).toEqual([]);
  expect(riskProblems({ kind: 'trust', subject: U, value: String(JOURNEY_TRUST) })).toEqual([]);
  expect(JOURNEY_TRUST).not.toBe(REVIEW_BOT.trust);
  expect(grantExpiry(Date.UTC(2026, 0, 1, 10, 30), 7)).toBe('2026-01-08T10:30');
  expect(grantProblems({
    grantee: U, capabilities: JOURNEY_GRANT.tools, environments: [JOURNEY_GRANT.environment], expiresAt: grantExpiry(Date.now(), JOURNEY_GRANT.days),
  }, new Date())).toEqual([]);
  expect(TRUST_TIER_TEXT.internal).toBe(JOURNEY_PEER.tier);
  expect(PEER_CALL_EXPIRY_TEXT['1h']).toBe(JOURNEY_PEER.expiry);
  expect(aclProblems({
    allow_principals: [U], allow_purposes: ['journey.other', JOURNEY_PURPOSE], max_classification: 'internal', allow_regions: [], injection_threshold: 70, on_injection: 'deny',
  })).toEqual([]);
  expect(destinationProblems({ kind: 'model', id: JOURNEY_DESTINATION, visibility: 'private' })).toEqual([]);
  expect(graceHours(String(JOURNEY_GRACE_HOURS))).toBe(JOURNEY_GRACE_HOURS);
  expect(hoursText(JOURNEY_GRACE_HOURS)).toBe(JOURNEY_GRACE_TEXT);
  expect(versionName(3)).toBe(versionText(3));
  expect(versionNumber('Version 3')).toBe(3);
  expect(versionNumber('Platform default')).toBeNull();
});

test('audit journey inputs match the stack', () => {
  expect(read('deploy/local/demo/toolcall.py')).toContain(`"denied": ("${DENIED_CAPABILITY}",`);
  // The action of every authorisation decision, not the gateway's other tool events.
  expect(read('internal/exec/toolgw/execute.go')).toMatch(new RegExp(`actionInvoke\\s+=\\s+"${TOOL_ACTION.replaceAll('.', '\\.')}"`));
  expect(read('internal/shared/audit/decisionlog/model.go')).toMatch(new RegExp(`OutcomeDenied\\s+=\\s+"${TRAIL_DENIED}"`));
  expect(STAGE_TEXT.policy).toBe(DECISION_STAGE);
  expect(read('internal/shared/policy/evaluator.go')).toContain('"risk_high":');
  expect(JSON.parse(tamperedReport('{"decisions":{"total":3},"x":1}'))).toEqual({ decisions: { total: 4 }, x: 1 });
  let empty: unknown;
  try {
    empty = tamperedReport('{}');
  } catch {
    empty = 'threw';
  }
  expect(empty).toBe('threw');
  expect(count(read('console/e2e/audit.spec.ts'), 'tamperedReport(')).toBe(1);
  expect(denialCount('1 denial')).toBe(1);
  expect(denialCount(' 7 denials ')).toBe(7);
  expect(denialCount('denials')).toBeNull();
  expect(denialCount('12 denials today')).toBeNull();
  expect(denialCount('about 12 denials')).toBeNull();
  expect(read('console/areas/home/attention.ts')).toContain("count === 1 ? '1 denial' : `${count} denials`");
});

test('the advisor journey opens the draft from its notice', () => {
  // The notice and the refreshed record each link to the draft, so a page-wide click would be ambiguous.
  const click = 'link(converted, COPY.openDraft.text).click()';
  const spec = read('console/e2e/policies.spec.ts');
  expect(count(spec, click)).toBe(1);
  expect(count(spec, 'link(page, COPY.openDraft.text)')).toBe(0);
  const added = spec.split('button(adding, COPY.addConfirm.text).click()');
  expect(added).toHaveLength(2);
  const shot = added[1].split("capture(page, 'advisor-converted'");
  expect(shot).toHaveLength(2);
  const refreshed = shot[0].split('dt:text-is("Policy draft")');
  expect(refreshed).toHaveLength(2);
  expect(refreshed[1]).toContain('await expect(converted).toBeVisible();');
  expect(shot[1]).toContain(click);
});

test('the trust journey never proposes the score in force', () => {
  expect(nextTrust(REVIEW_BOT.trust)).toBe(JOURNEY_TRUST);
  expect(nextTrust(JOURNEY_TRUST)).toBe(REVIEW_BOT.trust);
  expect(riskProblems({ kind: 'trust', subject: '01900000-0000-7000-8000-000000000001', value: String(REVIEW_BOT.trust) })).toEqual([]);
  expect(read('console/e2e/govern.spec.ts')).toContain('nextTrust(Number(await current.textContent()))');
});

/** The text of one test of a spec, from its title to the end of the test. */
function testText(spec: string, title: string): string {
  const parts = read(`console/e2e/${spec}.spec.ts`).split(`test('${title}`);
  expect(parts, title).toHaveLength(2);
  return parts[1].split('\n});')[0];
}

/** The text of one helper of browser.ts. */
function helperText(name: string): string {
  const parts = read('console/e2e/browser.ts').split(`export async function ${name}(`);
  expect(parts, name).toHaveLength(2);
  return parts[1].split('\n}\n')[0];
}

test('set up rails follow the console navigation', () => {
  const entitlements = JSON.parse(read('deploy/helm/platform/files/demo-entitlements.json')) as Record<string, string>;
  const packs = Object.keys(entitlements).filter(key => entitlements[key] === 'enabled');
  expect(read('console/lib/nav.ts')).toContain(`feature: '${DATA_PLANE_FEATURE}'`);
  for (const [name, rail] of Object.entries(SETUP_RAIL)) {
    const area = railFor(navFor(session(name), packs, [DATA_PLANE_FEATURE])).find(item => item.label === COPY.setUp.text);
    expect((area?.children ?? []).map(child => child.label), name).toEqual([...rail]);
  }
  expect(testText('roles', 'an auditor sees People, Agent-owner bindings')).toContain("toEqual([...SETUP_RAIL['Jordan Vale']])");
});

test('every record a run creates is named after the run and passes the console rules', () => {
  const [first, second] = [runRecords(Date.UTC(2027, 0, 1)), runRecords(Date.UTC(2027, 0, 1) + 1)];
  const values = (record: object): string[] => Object.values(record).flatMap(value => (typeof value === 'string' ? [value] : values(value as object)));
  for (const value of values(first)) expect(values(second), value).not.toContain(value);
  const { clone, connector, hook, issuer, ownerTool, plane, source, tokens, tool } = first;
  const agent = '01900000-0000-7000-8000-000000000001';
  expect(isSourceId(source)).toBe(true);
  expect(cloneProblems(clone, agent)).toEqual([]);
  for (const name of [tool, ownerTool]) expect(toolProblems({ name, description: '', server: '' }), name).toEqual({});
  expect(planeProblems({ dataplane_id: plane.id, display_name: plane.name })).toEqual({});
  expect(addressProblem(hook, 'public')).toBeNull();
  expect(connectors.nameProblem(connector)).toBeNull();
  for (const lifetime of Object.values(ISSUER_LIFETIMES)) {
    const input = { name: issuer.name, issuer: issuer.issuer, audience: 'tool-gw:t', keys: issuer.keys, lifetime, rows: [{ key: 0, subject: issuer.subject, agent }] };
    expect(issuerProblems(input, { tenantId: 't', taken: [SEED_ISSUER], agents: [{ id: agent, name: REVIEW_BOT.name }] }), lifetime).toEqual({});
  }
  expect(inputOf(null).lifetime).toBe(ISSUER_LIFETIMES.added);
  expect(new Set(Object.values(ISSUER_LIFETIMES)).size).toBe(3);
  for (const label of Object.values(tokens)) expect(JOURNEY_TOKEN.test(label), label).toBe(true);
  // Only the journeys' own tokens may be revoked to make room.
  for (const label of ['journey-idp', 'okta', 'rate-limit-1', 'screens']) expect(JOURNEY_TOKEN.test(label), label).toBe(false);
  expect(read('deploy/local/docker-compose.yml')).toContain(`${new URL(hook).host}:443`);
});

test('what the set up journeys type passes the console rules', () => {
  const version = { source: 'schema' as const, schema: TOOL_SCHEMA, definition: '', description: '', baseRisk: 'low', reversibility: 'reversible', environments: ['local'] };
  expect(versionProblems(version)).toEqual({});
  expect(TOOL_ENVIRONMENT_TEXT.local).toBe(TOOL_ENVIRONMENT);
  expect(argumentsProblem(TOOL_ARGUMENTS)).toBeNull();
  const schema = JSON.parse(TOOL_SCHEMA) as { required: string[] };
  expect(Object.keys(JSON.parse(TOOL_ARGUMENTS) as object)).toEqual(schema.required);
  expect(attributesProblems({ classification: 'confidential', readsPrivate: true, ingestsUntrusted: false, egress: false, schema: '' })).toEqual({});
  expect(typesProblem([HOOK_TYPE])).toBeNull();
  // The names are names, and the pasted value is what the console must clear.
  for (const name of [HOOK_SECRET, REGISTRY.credential]) expect(secretNameProblem(name), name).toBeNull();
  expect(secretNameProblem(pastedValue())).toBe('credential');
  for (const file of ['journey.ts', 'setup.spec.ts']) expect(read(`console/e2e/${file}`), file).not.toContain(pastedValue());
  expect(CONNECTOR_KIND_TEXT.google_agent_registry).toBe(REGISTRY.kind);
  const form = { elements: { namedItem: (name: string) => ({ value: { project: REGISTRY.project, location: REGISTRY.location }[name] }) } };
  expect(connectors.readSettings(form, 'google_agent_registry').problems).toEqual({});
  expect(replayedText(1)).toBe('Queued 1 delivery.');
  expect(connectors.syncedText({ observed: 3, created: 3, existing: 0, quarantined: 1, reasons: [] })).toContain(': 3 new, ');
  expect(connectors.syncedText({ observed: 3, created: 0, existing: 3, quarantined: 1, reasons: [] })).toContain(': 0 new, ');
});

test('set up seed facts match the demo story', () => {
  const seed = story();
  expect(seed.event_subscriptions.map(entry => [entry.endpoint, entry.format])).toEqual([[SEED_HOOK, 'cloudevents']]);
  expect(seed.event_subscriptions[0]?.deliveries.map(entry => entry.state)).toEqual(['delivered', 'pending', 'dead']);
  expect(seed.connectors.map(entry => entry.name)).toEqual([SEED_CONNECTOR]);
  expect(seed.dataplanes.filter(entry => entry.retire === true).map(entry => entry.display_name)).toEqual([SEED_PLANES.retired]);
  expect(seed.dataplanes.filter(entry => entry.retire !== true).map(entry => entry.display_name)).toEqual([SEED_PLANES.active]);
  const server = seed.mcp_servers.find(entry => entry.name === SEED_SERVER.name);
  expect(server?.endpoint_ref).toBe(SEED_SERVER.reference);
  expect(server?.declared_tools).toContain(SEED_PIN.tool);
  const pinned = seed.tools.filter(entry => entry.mcp_definition !== undefined);
  expect(pinned.map(entry => [entry.name, entry.mcp_definition?.name, entry.mcp_definition?.title])).toEqual([[SEED_PIN.tool, SEED_PIN.name, SEED_PIN.title]]);
  const waiting = seed.change_requests.filter(entry => entry.kind === 'tool_classification' && entry.state === 'pending');
  expect(waiting.map(entry => entry.payload.tool_name)).toEqual([SEED_PIN.tool]);
  expect(seed.change_requests.filter(entry => entry.kind === 'trusted_issuer').map(entry => entry.payload.name)).toEqual([SEED_ISSUER]);
  // The Google registry answers from recorded pages here, so the journey's sync finds agents with no network.
  expect(read('deploy/local/docker-compose.yml')).toContain('CONTROL_API_SHADOW_VENDOR_FEEDS: recorded');
  const feed = JSON.parse(read('ee/inventory/googleregistry/recorded/agents-1.json')) as { agents: { name: string; displayName?: string }[] };
  expect(feed.agents.map(entry => entry.displayName)).toContain(REGISTRY.agent);
  expect(feed.agents[0]?.name).toContain(`projects/${REGISTRY.project}/locations/${REGISTRY.location}/`);
});

test('set up makers and approvers follow the maker checker rules', () => {
  const caps = (person: keyof typeof PERSONAS) => sessionCaps(PERSONAS[person].group);
  for (const capability of ['tool.register', 'tool.classify']) expect(caps(TOOL_MAKER), capability).toContain(capability);
  expect(caps(TOOL_OWNER)).toContain('tool.register');
  expect(caps(TOOL_OWNER)).not.toContain('tool.classify');
  for (const admin of [SETUP_ADMIN, SECOND_ADMIN] as const) expect(caps(admin), admin).toContain('entitlement.manage');
  expect(SETUP_ADMIN).not.toBe(SECOND_ADMIN);
  expect(caps(TOOL_MAKER)).not.toContain('entitlement.manage');
  for (const kind of ['tool_classification', 'tool_attributes'] as const) {
    expect(mayMake(session(TOOL_MAKER), kind), kind).toBe(true);
    expect(mayMake(session(TOOL_OWNER), kind), kind).toBe(false);
  }
  expect(mayMake(session(SETUP_ADMIN), 'trusted_issuer')).toBe(true);
  for (const kind of ['tool_classification', 'tool_attributes', 'trusted_issuer']) {
    const view = { kind, state: 'pending', expires_at: '2999-01-01T00:00:00Z', maker_principal_id: 'x', approver_principal_ids: [], approvals_required: 1 };
    expect(mayCheck(session(CR_CHECKER), view, new Date()), kind).toBe(true);
    for (const maker of [TOOL_MAKER, SETUP_ADMIN] as const) expect(mayCheck(session(maker), view, new Date()), `${kind} ${maker}`).toBe(false);
  }
});

test('a story record that is used up skips its journey and says why', () => {
  const uses = { held: 'approvals', peerCall: 'operate', suggestion: 'policies', pinned: 'setup' } as const satisfies Record<keyof typeof USED_UP, string>;
  for (const [key, spec] of Object.entries(uses)) {
    expect(count(read(`console/e2e/${spec}.spec.ts`), `skipUsedUp('${key}', `), key).toBe(1);
    expect(USED_UP[key as keyof typeof USED_UP], key).toMatch(/^[A-Z].*\. A fresh stack has .* again\.$/);
  }
  // No journey skips in any other way, so none can hide a broken page on a fresh stack.
  for (const spec of JOURNEY_SPECS) expect(count(read(`console/e2e/${spec}.spec.ts`), 'test.skip('), spec).toBe(1);
  expect(count(read('console/e2e/browser.ts'), 'test.skip(usedUp(key, gone), USED_UP[key]);')).toBe(1);
});

test('on a fresh stack a used up story record fails its journey', () => {
  expect(['', '0', 'true', '1'].map(value => freshStack(value))).toEqual([false, false, false, true]);
  expect(usedUp('held', false, true)).toBe(false);
  expect(usedUp('held', false, false)).toBe(false);
  expect(usedUp('held', true, false)).toBe(true);
  let said = 'nothing was thrown';
  try {
    usedUp('held', true, true);
  } catch (error) {
    said = String(error);
  }
  expect(said).toContain(USED_UP.held);
  expect(said).toContain('CONSOLE_E2E_FRESH=1');
  expect(read('console/e2e/journey.ts')).toContain('process.env.CONSOLE_E2E_FRESH');
});

test('a refresh is over once every read it began has ended and a failed end counts', () => {
  const event = (type: 'request' | 'requestfinished' | 'requestfailed', id: string, rsc = true) => ({ type, id, rsc });
  expect(readsSettled([])).toBe(false);
  expect(readsSettled([event('request', 'a')])).toBe(false);
  expect(readsSettled([event('request', 'a'), event('requestfinished', 'a')])).toBe(true);
  // The console closes the stream once it has the data, so the read ends as failed.
  expect(readsSettled([event('request', 'a'), event('requestfailed', 'a')]), 'ended as failed').toBe(true);
  expect(readsSettled([event('request', 'a'), event('request', 'b'), event('requestfailed', 'a')]), 'one still open').toBe(false);
  expect(readsSettled([event('requestfinished', 'before')]), 'begun before the press').toBe(false);
  expect(readsSettled([event('request', 'poll', false), event('requestfinished', 'poll', false)]), 'another request').toBe(false);
  expect(readsSettled([event('request', 'a'), event('request', 'poll', false), event('requestfailed', 'a')]), 'another request open').toBe(true);
  const refresh = helperText('refreshHere');
  const steps = ["page.on('request', begun)", "page.on('requestfinished', finished)", "page.on('requestfailed', failed)", '.click()', 'expect.poll(() => readsSettled(events)', 'page.off(', 'waitForTimeout(500)']
    .map(step => refresh.indexOf(step));
  expect(steps.every(index => index >= 0), String(steps)).toBe(true);
  expect([...steps].sort((a, b) => a - b)).toEqual(steps);
  expect(refresh).not.toContain('.finished()');
});

test('an approval counts once its change is applied', () => {
  expect(EXECUTION_STATE.executed.label).toBe(COPY.applied.text);
  const approve = helperText('approveHere');
  const at = ['COPY.approvedState.text', 'page.reload()', "field(page, kind, 'Result')).toHaveText(COPY.applied.text", 'timeout: RECOVERY_WAIT_MS'].map(step => approve.indexOf(step));
  expect(at.every(index => index >= 0), String(at)).toBe(true);
  expect([...at].sort((a, b) => a - b)).toEqual(at);
  // Only kinds whose approval is carried out read Applied: a break-glass grant reads Recorded.
  for (const spec of JOURNEY_SPECS) {
    for (const [, kind] of read(`console/e2e/${spec}.spec.ts`).matchAll(/approveHere\(.*?, (.*?)\);/g)) {
      expect(['COPY.classKind.text', 'COPY.attributesKind.text', 'COPY.issuerKind.text'], spec).toContain(kind);
    }
  }
});

test('the set up journeys check what they say', () => {
  const events = testText('setup', 'an event subscription is created');
  // A failed comparison prints both sides, so the typed value is compared as a boolean.
  expect(events).toContain("expect(await secret.inputValue() === '', 'the secret field is cleared').toBe(true);");
  expect(events).not.toContain('expect(secret)');
  const replay = testText('setup', 'a failed delivery is replayed');
  const [first, each] = ['await expect(rows.first()).toBeVisible();', 'of await rows.all()'].map(step => replay.indexOf(step));
  expect(first, 'the rows are there').toBeGreaterThan(-1);
  expect(each, 'before they are read').toBeGreaterThan(first);
  expect(replay).toContain('await expect(replay).toBeVisible();');
  expect(replay).toContain('freshStack() ? queued : queued.or(notice(page, COPY.replayNone.text))');
  expect(testText('setup', 'a connector finds agents once')).toContain("notice(page, COPY.syncFinished.text)).toContainText(': 3 new, '");
  expect(testText('setup', 'MCP servers show')).toContain('page.getByText(COPY.heldPin.text)');
});

test('every page is pictured with its own list of refusals', () => {
  const recovery = testText('change-requests', 'a kill is re-enabled by two people');
  for (const [name, shot] of [['again', 'kill-recovery-waiting'], ['own', 'change-request-own-recovery']]) {
    expect(recovery, name).toContain(`const ${name}Refused = watchRefused(${name});`);
    expect(recovery, name).toContain(`capture(${name}, '${shot}', { refused: ${name}Refused });`);
  }
  expect(count(read('console/e2e/browser.ts'), 'const refused = watchRefused(page);')).toBe(1);
});

test('the set up journeys count no rows and leave the seeded request waiting', () => {
  const spec = read('console/e2e/setup.spec.ts');
  // An earlier run on the same stack leaves records behind, so only the absence of a name is ever counted.
  expect(spec).not.toMatch(/toHaveCount\((?!0\))/);
  const pinned = testText('setup', 'a change approver reads the whole pinned definition');
  expect(pinned).toContain("skipUsedUp('pinned', ");
  expect(pinned).not.toMatch(/approveHere|COPY\.(?:approve|reject|cancel)\.text\)\.click/);
  // The one press opens the request.
  expect(count(pinned, '.click(')).toBe(1);
  expect(count(testText('setup', 'MCP servers show'), '.fill(')).toBe(0);
});

test('a second change is sent before the first edit so the API refuses the stale one', () => {
  const steps = testText('setup', 'a trusted issuer is added');
  const at = ['typed.fill(ISSUER_LIFETIMES.stale)', 'openAs(browser, SECOND_ADMIN', "'change-request-issuer-change'", 'button(mine, COPY.sendForApproval.text)',
    'alert(page, COPY.issuerRefused.text)', 'toHaveValue(ISSUER_LIFETIMES.stale)', 'COPY.reloadForm.text'].map(step => steps.indexOf(step));
  expect(at.every(index => index >= 0), String(at)).toBe(true);
  expect([...at].sort((a, b) => a - b)).toEqual(at);
});

test('an access list is refused a second add before it is opened and edited', () => {
  const steps = testText('govern', 'a context access list is added');
  const at = ['COPY.aclSaved.text', 'COPY.aclExists.text', 'COPY.openAcl.text', 'toHaveValue(JOURNEY_PURPOSE)', 'refreshHere(page)', 'COPY.replaceAclTitle.text']
    .map(step => steps.indexOf(step));
  expect(at.every(index => index >= 0), String(at)).toBe(true);
  expect([...at].sort((a, b) => a - b)).toEqual(at);
});
