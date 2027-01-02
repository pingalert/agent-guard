import type { Persona } from './sign-in';

// The data and pure helpers of the browser journeys on the local stack. Nothing here touches a browser, so the
// unit tests check it against the stack files and the console's source.

/** The environment's value when it is set and not empty, else the stack's own address. */
export function envOr(value: string | undefined, fallback: string): string {
  return value ? value : fallback;
}

export const SCIM_URL_DEFAULT = 'http://127.0.0.1:18080/scim/v2';
export const SCIM_URL = envOr(process.env.CONSOLE_E2E_SCIM_URL, SCIM_URL_DEFAULT);
export const OIDC_ISSUER_DEFAULT = 'http://oidc.localhost:18090/local';
export const OIDC_ISSUER = envOr(process.env.CONSOLE_E2E_OIDC_ISSUER, OIDC_ISSUER_DEFAULT);
export const OIDC_CLIENT_ID = 'agent-guard';
export const BOOTSTRAP_GROUP = 'admin';
export const SKIP_LINE = "test.skip(process.env.CONSOLE_E2E_LOCAL_IDP !== '1', 'Requires the local stack and its test identity provider');";

export const PERSONAS = {
  'Avery Stone': { subject: '018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e', group: 'admin' },
  'Priya Nair': { subject: '018f6b2a-7c3e-7a11-9b4d-00000000d0a7', group: 'admin' },
  'Olivia Park': { subject: '018f6b2a-7c3e-7a11-9b4d-00000000d0a2', group: 'operator' },
  'Jordan Vale': { subject: '018f6b2a-7c3e-7a11-9b4d-00000000d0a6', group: 'auditor' },
  'Morgan Ellis': { subject: '018f6b2a-7c3e-7a11-9b4d-00000000d0aa', group: 'change-approver' },
  'Taylor Reed': { subject: '018f6b2a-7c3e-7a11-9b4d-00000000d0a5', group: 'agent-owner' },
  'Sam Okafor': { subject: '018f6b2a-7c3e-7a11-9b4d-00000000d0a4', group: 'security-lead' },
} as const satisfies Partial<Record<Persona, { subject: string; group: string }>>;

export const SCIM_PERSON = { persona: 'Olivia Park', subject: PERSONAS['Olivia Park'].subject, userName: 'olivia.park@acme.example' } as const;
export const SCIM_GROUP = 'operator';
export const SCIM_USER_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:User';
export const SCIM_GROUP_SCHEMA = 'urn:ietf:params:scim:schemas:core:2.0:Group';

export function scimUser(person: { subject: string; userName: string }) {
  return { schemas: [SCIM_USER_SCHEMA], externalId: person.subject, userName: person.userName, active: true };
}

export function scimGroup(name: string, userId: string) {
  return { schemas: [SCIM_GROUP_SCHEMA], externalId: 'journey-group-' + name, displayName: name, members: [{ value: userId, type: 'User' }] };
}

export function scimHeaders(token: string): Record<string, string> {
  return { Authorization: 'Bearer ' + token, 'Content-Type': 'application/scim+json', Accept: 'application/scim+json' };
}

export const SETUP_GROUP = { group: 'platform-admins', role: 'admin' } as const;
export const STALE_GROUP = { group: 'priya-draft', role: 'reviewer' } as const;
export const REJECTED_GROUP = { group: 'ops-reviewers', role: 'reviewer' } as const;
export const APPROVED_GROUP = { group: 'ops-auditors', role: 'auditor' } as const;

// Offsets from the server's idle expiry that the idle journey moves the browser clock to.
export const IDLE_WARNING_OFFSET_MS = -90_000;
export const PAST_EXPIRY_OFFSET_MS = 30_000;

/** How far to move the browser clock so that it reads the server time plus the offset. */
export function forwardBy(browserNow: number, serverTime: string, offsetMs: number): number {
  const target = Date.parse(serverTime) + offsetMs;
  if (!Number.isFinite(target) || target <= browserNow) throw new Error('the target time is not ahead of the browser clock');
  return target - browserNow;
}

/** The index of the first row that is not this browser's session, or -1. */
export function firstOtherSession(current: readonly boolean[]): number {
  return current.indexOf(false);
}

/** The blocks of the main column the panel gap is measured between: detail panels, table frames, empty and error states. */
export const GAP_BLOCKS = ['ag-detail', 'ag-table-wrap', 'ag-empty', 'ag-state'] as const;
/** The main column's own blocks only: a table inside a panel, or an empty state inside a table frame, is not a stacked block. */
export const GAP_SELECTOR = `main.ag-main > :is(${GAP_BLOCKS.map(block => `.${block}`).join(', ')})`;

/** The smallest vertical gap between stacked boxes, or null when there are fewer than two. */
export function minGap(boxes: readonly { y: number; height: number }[]): number | null {
  const sorted = [...boxes].sort((a, b) => a.y - b.y);
  const gaps: number[] = [];
  for (let index = 1; index < sorted.length; index += 1) {
    const prev = sorted[index - 1];
    const next = sorted[index];
    gaps.push(next.y - (prev.y + prev.height));
  }
  return gaps.length > 0 ? Math.min(...gaps) : null;
}

export const TOKEN_LIMIT = 10;
export function tokensToLimit(live: number): number { return Math.max(0, TOKEN_LIMIT - live); }

export function missingStepsText(titles: readonly string[]): string {
  return 'Setup cannot be finished yet. Not done: ' + titles.join(', ') + '.';
}

export function endedText(count: number): string {
  return count === 1 ? 'Ended 1 session.' : `Ended ${count} sessions.`;
}

/** The answer after ending sessions, when it ended at least one. */
export const ENDED = /^Ended ([1-9]\d*) sessions?\.$/;

/** How many sessions the answer says were ended, or null when it does not say so. */
export function endedCount(text: string): number | null {
  const match = ENDED.exec(text);
  return match ? Number(match[1]) : null;
}

// What the seeded demo story holds, as the Operate journeys find it.
export const REVIEW_BOT = { name: 'Code Review Bot', versions: 2, trust: 86, runs: 5 } as const;
export const COPILOT_NAME = 'Support Copilot';
export const DISCOVERED_AGENT = 'Shared-Inbox Summarizer (found in Slack)';
export const HELD = { refund: 'payments.refund.execute', wire: 'payments.wire.execute', comment: 'repo.post_review_comment' } as const;
export const HELD_REQUESTER = 'Taylor Reed';
export const WIRE_CO_APPROVERS = ['Avery Stone', 'Olivia Park'] as const;
export const SEED_KILLS = { engaged: 'Billing agent is double-posting credits; stop all billing.agent calls until the fix ships.', reenabled: 'Incident drill: stop support-agent calls while the refund tool is reviewed.' } as const;
export const PEER_CALLS = { active: 'repo.read_file', revoked: 'repo.post_review_comment' } as const;

// Who does what in the Operate journeys.
export const KILLER = 'Olivia Park';
export const DENIER = 'Olivia Park';
export const CO_APPROVER = 'Olivia Park';
export const APPROVER = 'Avery Stone';
export const PEER_REVOKER = 'Avery Stone';

// What the journeys type: plain words, never a secret.
export const KILL_REASON = 'Journey check: stop Support Copilot';
export const REENABLE_NOTE = 'Journey check complete';
export const DENY_REASON = 'Journey check: duplicate refund';
export const KILL_EXPIRY_LABEL = '1 hour';

export const OPERATE_RAIL = { 'Taylor Reed': ['Approvals', 'Agents', 'Runs', 'Peer calls'], 'Jordan Vale': ['Runs'] } as const satisfies Partial<Record<Persona, readonly string[]>>;

// Live screens poll every 10 s: a wait longer than one poll shows a change on a page nobody reloads.
export const POLL_WAIT_MS = 25_000;
export const SECOND_PERSON_LINE = "// The second person's page is not reloaded: the change arrives with its next poll.";

// Govern and Audit, as each person sees them in the rail.
export const GOVERN_RAIL = { 'Jordan Vale': ['Policies', 'Change requests'], 'Morgan Ellis': ['Policies', 'Change requests'], 'Sam Okafor': ['Change requests'], 'Taylor Reed': ['Policies', 'Change requests', 'Risk proposals', 'Delegations', 'Sponsor policy', 'Context access', 'Marketplace'] } as const satisfies Partial<Record<Persona, readonly string[]>>;
export const AUDIT_RAIL = { 'Jordan Vale': ['Audit trail', 'Policy decisions', 'Compliance report', 'Verdict keys'], 'Olivia Park': ['Policy decisions', 'Verdict keys'], 'Morgan Ellis': [] } as const satisfies Partial<Record<Persona, readonly string[]>>;
// Set up, with the data planes the local licence turns on.
export const SETUP_RAIL = {
  'Avery Stone': ['Setup checklist', 'Identity provider', 'People', 'Groups and roles', 'Agent-owner bindings', 'Tools', 'Connectors', 'Trusted issuers',
    'Event subscriptions', 'Data planes', 'Edition and licence'],
  'Olivia Park': ['People', 'Tools', 'Connectors'],
  'Taylor Reed': ['People', 'Tools', 'Connectors'],
  'Jordan Vale': ['People', 'Agent-owner bindings', 'Event subscriptions'],
  'Morgan Ellis': [],
} as const satisfies Partial<Record<Persona, readonly string[]>>;
export const DATA_PLANE_FEATURE = 'hybrid.data_planes';
// The audit trail is turned on at install, and the compliance report needs the licence's signed evidence.
export const AUDIT_PACK = 'audit-trail';
export const REPORT_FEATURE = 'evidence.signed_packs';

// Who does what in the Govern and Audit journeys.
export const RECOVERY_MAKER = 'Olivia Park';
export const CR_CHECKER = 'Morgan Ellis';
export const LEAD = 'Sam Okafor';
export const POLICY_MAKER = 'Avery Stone';
export const DRAFT_ONLY = 'Taylor Reed';
export const RISK_MAKER = 'Taylor Reed';
export const RISK_CHECKER = 'Olivia Park';
export const GRANTOR = 'Avery Stone';
export const CONTEXT_ADMIN = 'Olivia Park';
export const AUDITOR = 'Jordan Vale';
export const SPONSOR = 'Taylor Reed';

// Who does what in the Set up journeys.
export const TOOL_MAKER = 'Olivia Park';
export const TOOL_OWNER = 'Taylor Reed';
export const SETUP_ADMIN = 'Avery Stone';
export const SECOND_ADMIN = 'Priya Nair';

// What the seeded demo story holds, as the Govern journeys find it.
export const SEED_RECOVERY = { scope: 'purpose', target: 'billing.agent' } as const;
export const TEMPLATE_TITLE = 'Tool access';
export const SEED_OVERLAY = {
  capabilities: [
    { capability: 'kb.search', principal_types: ['agent', 'user'], max_risk: 'medium' },
    { capability: 'repo.read_file', principal_types: ['agent', 'user'], max_risk: 'medium' },
    { capability: 'billing.lookup', principal_types: ['agent', 'user'], max_risk: 'medium' },
    { capability: 'coding.exec', principal_types: ['agent', 'user'], max_risk: 'medium' },
    { capability: 'coding.shell', principal_types: ['agent', 'user'], max_risk: 'medium' },
  ],
  deny_capabilities: ['crm.export'],
} as const;
export const JOURNEY_DENY = 'crm.contacts.search';

/** The seed's policy settings with one more denied tool: a harmless change to publish and roll back. */
export function journeyOverlay(): string {
  return JSON.stringify({ ...SEED_OVERLAY, deny_capabilities: [...SEED_OVERLAY.deny_capabilities, JOURNEY_DENY] }, null, 2);
}

// What the Govern journeys type and choose: plain words, never a secret.
export const RECOVERY_PURPOSE = 'journey.recovery';
export const RECOVERY_KILL_REASON = 'Journey check: stop journey.recovery calls';
export const GLASS_LASTS = '4 hours';
export const JOURNEY_TRUST = 88;
export const JOURNEY_GRANT = { tools: 'repo.read_file', environment: 'staging', days: 7 } as const;
export const JOURNEY_PEER = { tier: 'Internal', expiry: '1 hour' } as const;
export const JOURNEY_PURPOSE = 'support.agent';
export const JOURNEY_DESTINATION = 'journey-model-1';
export const JOURNEY_GRACE_HOURS = 48;
export const JOURNEY_GRACE_TEXT = '48 hours';

/** The trust score to propose: the journey's own, or the seed's again when an earlier run left the journey's in force. */
export function nextTrust(current: number): number {
  return current === JOURNEY_TRUST ? REVIEW_BOT.trust : JOURNEY_TRUST;
}

/** A short text of lower-case letters and digits that no earlier run used: names on the stack can be taken for good. */
export function runStamp(now: number): string {
  return now.toString(36);
}

/** What one run of the journeys creates, each named after the run, so a second run on the same stack meets nothing of the first. */
export function runRecords(now: number) {
  const stamp = runStamp(now);
  const issuer = `https://issuer.example.com/journey-${stamp}`;
  return {
    clone: `Journey Review Bot ${stamp}`,
    glassReason: `Journey check: short support fix ${stamp}`,
    source: `01900000-0000-7000-8000-${now.toString(16).padStart(12, '0')}`,
    tool: `demo.journey_${stamp}`,
    ownerTool: `demo.owner_${stamp}`,
    hook: `https://hooks.example.com/journey-${stamp}`,
    connector: `Journey agents ${stamp}`,
    issuer: { name: `journey-${stamp}`, issuer, keys: `${issuer}/keys`, subject: `journey-agent-${stamp}` },
    plane: { id: `journey-${stamp}`, name: `Journey cluster ${stamp}` },
    tokens: { rotate: `screens-b-${stamp}`, revoke: `screens-c-${stamp}`, limit: `limit-${stamp}` },
  };
}

/** The label of a SCIM token a run of the journeys made, this one or an earlier one. */
export const JOURNEY_TOKEN = /^(?:screens-[bc]|limit)-/;

// What the Set up journeys type and choose. A secret is only ever given by the name of an entry in the operator's store.
export const TOOL_SCHEMA = '{"type":"object","properties":{"path":{"type":"string"}},"required":["path"],"additionalProperties":false}';
export const TOOL_ARGUMENTS = '{"path":"README.md"}';
export const TOOL_ENVIRONMENT = 'Local';
export const HOOK_TYPE = 'agp.approval.requested';
export const HOOK_SECRET = 'journey-hook';
export const REGISTRY = { kind: 'Google agent registry', project: 'acme-demo', location: 'us-central1', credential: 'journey-registry', agent: 'Claims triage assistant' } as const;
export const ISSUER_LIFETIMES = { added: '900', changed: '600', stale: '1200' } as const;

/** A made-up value that looks like a pasted secret: it opens nothing, and the console must clear it unsent. */
export function pastedValue(): string {
  return '0a'.repeat(12);
}

// What the seeded story holds for Set up.
export const SEED_HOOK = 'https://hooks.example.com/agent-guard';
export const SEED_SERVER = { name: 'crm.connector', reference: 'vault:mcp-crm-connector' } as const;
export const SEED_PIN = { tool: 'crm.contacts.search', name: 'search_contacts', title: 'Search contacts' } as const;
export const SEED_CONNECTOR = 'AWS agent registry';
export const SEED_ISSUER = 'github-ci';
export const SEED_PLANES = { active: 'Acme EU West (on-prem cluster)', retired: 'Acme US East (retired pilot cluster)' } as const;

// Story records that a journey uses up. A run that finds none left skips with this reason; a fresh stack has them again.
export const USED_UP = {
  held: 'The held calls of the story are decided. A fresh stack has them again.',
  peerCall: 'No peer call is active. A fresh stack has one again.',
  suggestion: 'No open suggestion can go into a draft. A fresh stack has some again.',
  pinned: 'The seeded request for the pinned definition is no longer waiting. A fresh stack has it again.',
} as const;

/** Whether this is the first pass on a fresh stack, where no journey has used anything up yet. */
export function freshStack(value = process.env.CONSOLE_E2E_FRESH): boolean {
  return value === '1';
}

/** Whether a story record is used up. On a fresh stack it cannot be: there its absence is a failure, never a skip. */
export function usedUp(key: keyof typeof USED_UP, gone: boolean, fresh = freshStack()): boolean {
  if (gone && fresh) throw new Error(`CONSOLE_E2E_FRESH=1 says that nothing is used up yet, but: ${USED_UP[key]}`);
  return gone;
}

/** One network event of a page; `rsc` is whether its request reads the page again. */
export type ReadEvent = { type: 'request' | 'requestfinished' | 'requestfailed'; id: unknown; rsc: boolean };

/** Whether at least one read of the page began and every one has ended. The console closes a read once it has its data, so most end as failed. */
export function readsSettled(events: readonly ReadEvent[]): boolean {
  const open = new Set<unknown>();
  const reads = events.filter(event => event.rsc);
  for (const event of reads) {
    if (event.type === 'request') open.add(event.id);
    else open.delete(event.id);
  }
  return reads.some(event => event.type === 'request') && open.size === 0;
}

// What the Audit journeys look for: the stack's denied call and how the trail records it.
export const DENIED_CAPABILITY = 'crm.export';
export const TOOL_ACTION = 'agp.tool.invoke';
export const TRAIL_DENIED = 'denied';
export const DECISION_STAGE = 'Policy';

// The worker applies an approved change; Govern pages do not poll, so a reload shows it.
export const RECOVERY_WAIT_MS = 90_000;
// Each spec with a second-person wait, and the variable its second person's page is opened as.
export const SECOND_PERSON_SPECS = { kill: 'B', approvals: 'A', 'change-requests': 'M' } as const;

/** What breaks a second-person wait in a spec: no single marker line, a page not opened first, a reload before it, a next statement that watches another page or has no poll timeout. */
export function waitProblems(text: string, watcher: string): string[] {
  const parts = text.split(SECOND_PERSON_LINE);
  if (parts.length !== 2) return ['line'];
  const [first, second] = parts;
  const problems: string[] = [];
  const opened = `const ${watcher} = await openAs(`;
  const at = first.indexOf(opened);
  if (at < 0) problems.push('opened');
  const reloaded = [`${watcher}.page.reload(`, `${watcher}.page.goto(`];
  const since = first.slice(Math.max(at, 0));
  if (reloaded.some(call => since.includes(call))) problems.push('reloaded');
  const end = second.indexOf(';');
  const next = end < 0 ? second : second.slice(0, end + 1);
  if (!next.includes(`(${watcher}.page`)) problems.push('watcher');
  if (!next.includes('timeout: POLL_WAIT_MS')) problems.push('timeout');
  return problems;
}

export const BINDINGS_NOTE = '// Fresh install only: the seeded stack provisions no SCIM groups, so the controller leaves this test out there.';

const DAY_MS = 86_400_000;

/** The UTC time `days` from now, as a datetime-local input takes it. */
export function grantExpiry(now: number, days: number): string {
  return new Date(now + days * DAY_MS).toISOString().slice(0, 16);
}

/** A downloaded report changed after export: one more decision counted, every other field kept. */
export function tamperedReport(text: string): string {
  const report = JSON.parse(text) as Record<string, unknown>;
  const decisions = report.decisions as { total?: unknown } | null | undefined;
  if (decisions === null || typeof decisions !== 'object' || typeof decisions.total !== 'number') throw new Error('the report has no decision total');
  decisions.total += 1;
  return JSON.stringify(report);
}

/** The count of a Home denials line, or null when it is not one. */
export function denialCount(text: string): number | null {
  const match = /^(\d+) denials?$/.exec(text.trim());
  return match ? Number(match[1]) : null;
}

/** The name a published policy version is shown by. */
export function versionName(n: number): string {
  return `Version ${n}`;
}

/** The number of a version name, or null when the text is not one. */
export function versionNumber(text: string): number | null {
  const match = /^Version (\d+)$/.exec(text.trim());
  return match ? Number(match[1]) : null;
}

/** The Home card's link text for a count of items. */
export function homeCount(count: number): string {
  return `View all (${count})`;
}

/** The count a Home card's link shows, or null when it shows none or more than it can count. */
export function countIn(text: string): number | null {
  const match = /^View all \((\d+)\)$/.exec(text.trim());
  return match ? Number(match[1]) : null;
}

/** What a Home card shows for a count: a quiet line at zero, else its link. */
export function homeCardText(count: number): string {
  return count === 0 ? 'Nothing waiting' : homeCount(count);
}

/** One active kill on the Home card. */
export function homeKill(scope: string, id: string): string {
  return `${scope}: ${id}`;
}

/** The title of a kill's detail panel. */
export function killPanel(scope: string): string {
  return `${scope} kill`;
}

export const WIDTHS = [1440, 1024] as const;
export const THEMES = ['light', 'dark'] as const;
/** Pictures at a phone's width too, for the screens of Set up and the approver's review. The console has no phone layout yet, so nothing is asserted there. */
export const PHONE_WIDTH = 390;
export type Width = typeof WIDTHS[number] | typeof PHONE_WIDTH;
export type Theme = typeof THEMES[number];

export const SCREENS = [
  { name: 'checklist-fresh', spec: 'first-run' },
  { name: 'checklist-finish-dialog', spec: 'first-run' },
  { name: 'checklist-missing-steps', spec: 'first-run' },
  { name: 'checklist-scim-token', spec: 'first-run' },
  { name: 'roles-setup-mode', spec: 'first-run' },
  { name: 'roles-stale-save', spec: 'first-run' },
  { name: 'checklist-optional', spec: 'first-run', phone: true },
  { name: 'checklist-ready', spec: 'first-run' },
  { name: 'checklist-finished', spec: 'first-run' },
  { name: 'roles-after-finish', spec: 'first-run' },
  { name: 'roles-proposed', spec: 'roles' },
  { name: 'change-request-maker', spec: 'roles' },
  { name: 'change-requests-list', spec: 'roles' },
  { name: 'change-requests-filtered', spec: 'roles' },
  { name: 'change-requests-bad-address', spec: 'roles' },
  { name: 'change-request-reject-dialog', spec: 'roles' },
  { name: 'roles-pending', spec: 'roles' },
  { name: 'change-request-approve-dialog', spec: 'roles' },
  { name: 'change-request-approved', spec: 'roles' },
  { name: 'roles-history', spec: 'roles' },
  { name: 'rail-auditor', spec: 'roles' },
  { name: 'rail-change-approver', spec: 'roles' },
  { name: 'account-sessions', spec: 'account' },
  { name: 'account-end-dialog', spec: 'account' },
  { name: 'account-everywhere-dialog', spec: 'account' },
  { name: 'account-everywhere-failed', spec: 'account' },
  { name: 'idle-warning', spec: 'idle' },
  { name: 'identity-operator', spec: 'screens' },
  { name: 'identity-new-token', spec: 'screens' },
  { name: 'identity-tokens', spec: 'screens' },
  { name: 'identity-rotate-dialog', spec: 'screens' },
  { name: 'identity-token-limit', spec: 'screens' },
  { name: 'people-admin', spec: 'screens' },
  { name: 'people-groups-admin', spec: 'screens' },
  { name: 'person-admin', spec: 'screens' },
  { name: 'person-ended-sessions', spec: 'screens' },
  { name: 'people-auditor', spec: 'screens' },
  { name: 'people-groups-auditor', spec: 'screens' },
  { name: 'person-auditor', spec: 'screens', phone: true },
  { name: 'bindings-admin', spec: 'screens' },
  { name: 'bindings-revoke-dialog', spec: 'screens' },
  { name: 'bindings-revoked', spec: 'screens', phone: true },
  { name: 'bindings-auditor', spec: 'screens' },
  { name: 'edition-development', spec: 'screens' },
  { name: 'kill-engage-form', spec: 'kill' },
  { name: 'kill-engage-dialog', spec: 'kill' },
  { name: 'kill-engaged', spec: 'kill' },
  { name: 'kill-home-active', spec: 'kill' },
  { name: 'kill-auditor-denied', spec: 'kill' },
  { name: 'kill-reenable-dialog', spec: 'kill' },
  { name: 'kill-reenabled', spec: 'kill' },
  { name: 'approvals-requester', spec: 'approvals' },
  { name: 'approval-own-request', spec: 'approvals' },
  { name: 'approval-deny-dialog', spec: 'approvals' },
  { name: 'approval-denied', spec: 'approvals' },
  { name: 'approval-needs-co-approval', spec: 'approvals' },
  { name: 'approval-co-approved', spec: 'approvals' },
  { name: 'approval-approve-dialog', spec: 'approvals' },
  { name: 'approval-result', spec: 'approvals' },
  { name: 'rail-agent-owner', spec: 'operate' },
  { name: 'kills-agent-owner-denied', spec: 'operate' },
  { name: 'rail-operate-auditor', spec: 'operate' },
  { name: 'agent-auditor-denied', spec: 'operate' },
  { name: 'agent-detail-owner', spec: 'operate' },
  { name: 'run-detail-owner', spec: 'operate' },
  { name: 'run-auditor', spec: 'operate' },
  { name: 'peer-call-revoke-dialog', spec: 'operate' },
  { name: 'peer-call-revoked', spec: 'operate' },
  { name: 'approvals-waiting', spec: 'screens' },
  { name: 'approvals-approved', spec: 'screens' },
  { name: 'approvals-denied', spec: 'screens' },
  { name: 'approvals-bad-address', spec: 'screens' },
  { name: 'approval-co-approver', spec: 'screens' },
  { name: 'approval-decided', spec: 'screens' },
  { name: 'agents-registered', spec: 'screens' },
  { name: 'agents-discovered', spec: 'screens' },
  { name: 'agent-detail-admin', spec: 'screens' },
  { name: 'agent-discovered', spec: 'screens' },
  { name: 'runs-list', spec: 'screens' },
  { name: 'runs-running', spec: 'screens' },
  { name: 'runs-bad-address', spec: 'screens' },
  { name: 'run-end-dialog', spec: 'screens' },
  { name: 'run-timeline-approvals', spec: 'screens' },
  { name: 'run-bad-page', spec: 'screens' },
  { name: 'kills-list', spec: 'screens' },
  { name: 'kills-bad-address', spec: 'screens' },
  { name: 'kill-scope-step', spec: 'screens' },
  { name: 'kill-agent-step', spec: 'screens' },
  { name: 'kill-tenant-unconfirmed', spec: 'screens' },
  { name: 'kill-detail-engaged', spec: 'screens' },
  { name: 'kill-ack-dialog', spec: 'screens' },
  { name: 'kill-detail-reenabled', spec: 'screens' },
  { name: 'peer-calls', spec: 'screens' },
  { name: 'peer-calls-revoked', spec: 'screens' },
  { name: 'peer-call-detail-revoked', spec: 'screens' },
  { name: 'kill-propose-recovery', spec: 'change-requests' },
  { name: 'kill-propose-dialog', spec: 'change-requests' },
  { name: 'kill-recovery-proposed', spec: 'change-requests' },
  { name: 'kill-recovery-waiting', spec: 'change-requests', phone: true },
  { name: 'change-request-own-recovery', spec: 'change-requests' },
  { name: 'home-change-requests', spec: 'change-requests' },
  { name: 'change-request-recovery-approved', spec: 'change-requests' },
  { name: 'kill-recovered', spec: 'change-requests' },
  { name: 'break-glass-request', spec: 'change-requests' },
  { name: 'break-glass-request-dialog', spec: 'change-requests' },
  { name: 'change-request-lead', spec: 'change-requests' },
  { name: 'change-request-admin', spec: 'change-requests' },
  { name: 'change-request-glass-approved', spec: 'change-requests' },
  { name: 'break-glass-active', spec: 'change-requests' },
  { name: 'advisor-suggestion', spec: 'policies' },
  { name: 'advisor-add-dialog', spec: 'policies' },
  { name: 'advisor-converted', spec: 'policies' },
  { name: 'policy-new-draft', spec: 'policies' },
  { name: 'policy-draft-saved', spec: 'policies' },
  { name: 'policy-draft-tested', spec: 'policies' },
  { name: 'policy-propose-dialog', spec: 'policies' },
  { name: 'policy-proposed', spec: 'policies' },
  { name: 'change-request-policy', spec: 'policies' },
  { name: 'policy-version-current', spec: 'policies' },
  { name: 'policy-rollback-dialog', spec: 'policies' },
  { name: 'policy-rollback-proposed', spec: 'policies' },
  { name: 'change-request-rollback', spec: 'policies' },
  { name: 'policy-draft-agent-owner', spec: 'policies' },
  { name: 'risk-propose-form', spec: 'govern' },
  { name: 'risk-propose-dialog', spec: 'govern' },
  { name: 'risk-proposed', spec: 'govern' },
  { name: 'risk-approve-dialog', spec: 'govern' },
  { name: 'risk-approved', spec: 'govern' },
  { name: 'delegation-new', spec: 'govern' },
  { name: 'delegation-grant-dialog', spec: 'govern' },
  { name: 'delegation-detail', spec: 'govern' },
  { name: 'peer-call-create-dialog', spec: 'govern' },
  { name: 'peer-call-created', spec: 'govern' },
  { name: 'context-acl-form', spec: 'govern' },
  { name: 'context-acl-dialog', spec: 'govern' },
  { name: 'context-acl-saved', spec: 'govern' },
  { name: 'context-acl-exists', spec: 'govern', phone: true },
  { name: 'context-acl-kept', spec: 'govern', phone: true },
  { name: 'context-acl-replace-dialog', spec: 'govern', phone: true },
  { name: 'context-acl-replaced', spec: 'govern', phone: true },
  { name: 'context-destination-saved', spec: 'govern' },
  { name: 'marketplace-catalogue', spec: 'govern' },
  { name: 'listing-clone-dialog', spec: 'govern' },
  { name: 'listing-cloned', spec: 'govern' },
  { name: 'sponsor-grace-dialog', spec: 'govern' },
  { name: 'sponsor-grace-saved', spec: 'govern' },
  { name: 'trail-filtered', spec: 'audit' },
  { name: 'trail-person', spec: 'audit' },
  { name: 'decision-detail', spec: 'audit' },
  { name: 'decision-verified', spec: 'audit' },
  { name: 'decision-replayed', spec: 'audit' },
  { name: 'trail-agent', spec: 'audit' },
  { name: 'compliance-report', spec: 'audit' },
  { name: 'compliance-verified', spec: 'audit' },
  { name: 'compliance-mismatch', spec: 'audit' },
  { name: 'rail-audit-operator', spec: 'audit' },
  { name: 'trail-operator-denied', spec: 'audit' },
  { name: 'rail-audit-change-approver', spec: 'audit' },
  { name: 'home-denials', spec: 'audit' },
  { name: 'decisions-agent-denied', spec: 'audit' },
  { name: 'rail-govern-auditor', spec: 'roles' },
  { name: 'rail-govern-change-approver', spec: 'roles' },
  { name: 'policies-change-approver', spec: 'roles' },
  { name: 'rail-govern-security-lead', spec: 'roles' },
  { name: 'rail-govern-agent-owner', spec: 'roles' },
  { name: 'change-requests-govern', spec: 'screens' },
  { name: 'change-request-kill-recovery', spec: 'screens' },
  { name: 'change-request-decided', spec: 'screens' },
  { name: 'policies-drafts', spec: 'screens' },
  { name: 'policies-versions', spec: 'screens' },
  { name: 'policy-version-seed', spec: 'screens' },
  { name: 'advisor-list', spec: 'screens' },
  { name: 'risk-proposals-list', spec: 'screens' },
  { name: 'risk-propose-choose', spec: 'screens' },
  { name: 'delegations-list', spec: 'screens' },
  { name: 'delegation-detail-admin', spec: 'screens' },
  { name: 'break-glass-grants', spec: 'screens' },
  { name: 'break-glass-request-form', spec: 'screens' },
  { name: 'context-sources', spec: 'screens' },
  { name: 'context-source-detail', spec: 'screens' },
  { name: 'context-destinations', spec: 'screens' },
  { name: 'marketplace-waiting', spec: 'screens' },
  { name: 'listing-detail', spec: 'screens' },
  { name: 'sponsor-policy', spec: 'screens' },
  { name: 'trail-all', spec: 'screens' },
  { name: 'trail-agent-choose', spec: 'screens' },
  { name: 'decisions-list', spec: 'screens' },
  { name: 'compliance-form', spec: 'screens' },
  { name: 'keys', spec: 'screens' },
  { name: 'tools-list', spec: 'setup', phone: true },
  { name: 'tool-new', spec: 'setup', phone: true },
  { name: 'tool-register-dialog', spec: 'setup', phone: true },
  { name: 'tool-registered', spec: 'setup', phone: true },
  { name: 'tool-version-new', spec: 'setup', phone: true },
  { name: 'tool-version-dialog', spec: 'setup', phone: true },
  { name: 'tool-version-added', spec: 'setup', phone: true },
  { name: 'tool-version-waiting', spec: 'setup', phone: true },
  { name: 'tool-class-dialog', spec: 'setup', phone: true },
  { name: 'tool-class-sent', spec: 'setup', phone: true },
  { name: 'change-request-tool-class', spec: 'setup', phone: true },
  { name: 'tool-version-approved', spec: 'setup', phone: true },
  { name: 'tool-attributes-dialog', spec: 'setup', phone: true },
  { name: 'tool-attributes-sent', spec: 'setup', phone: true },
  { name: 'change-request-tool-attributes', spec: 'setup', phone: true },
  { name: 'change-request-attributes-again', spec: 'setup', phone: true },
  { name: 'tool-detail', spec: 'setup', phone: true },
  { name: 'tool-delete-dialog', spec: 'setup', phone: true },
  { name: 'tool-deleted', spec: 'setup', phone: true },
  { name: 'tool-version-agent-owner', spec: 'setup', phone: true },
  { name: 'change-request-pinned-definition', spec: 'setup', phone: true },
  { name: 'mcp-servers-list', spec: 'setup', phone: true },
  { name: 'mcp-server-detail', spec: 'setup', phone: true },
  { name: 'tool-version-pinned', spec: 'setup', phone: true },
  { name: 'events-list', spec: 'setup', phone: true },
  { name: 'event-new', spec: 'setup', phone: true },
  { name: 'event-secret-refused', spec: 'setup', phone: true },
  { name: 'event-created', spec: 'setup', phone: true },
  { name: 'event-detail', spec: 'setup', phone: true },
  { name: 'event-delete-dialog', spec: 'setup', phone: true },
  { name: 'event-deleted', spec: 'setup', phone: true },
  { name: 'event-failed-filter', spec: 'setup', phone: true },
  { name: 'event-replay-dialog', spec: 'setup', phone: true },
  { name: 'event-replayed', spec: 'setup', phone: true },
  { name: 'events-auditor', spec: 'setup', phone: true },
  { name: 'event-auditor', spec: 'setup', phone: true },
  { name: 'exports-off', spec: 'setup', phone: true },
  { name: 'connectors-list', spec: 'setup', phone: true },
  { name: 'connector-new', spec: 'setup', phone: true },
  { name: 'connector-added', spec: 'setup', phone: true },
  { name: 'connector-detail', spec: 'setup', phone: true },
  { name: 'connector-synced', spec: 'setup', phone: true },
  { name: 'connector-operator', spec: 'setup', phone: true },
  { name: 'connector-off', spec: 'setup', phone: true },
  { name: 'connector-delete-dialog', spec: 'setup', phone: true },
  { name: 'connector-deleted', spec: 'setup', phone: true },
  { name: 'issuers-list', spec: 'setup', phone: true },
  { name: 'issuer-new', spec: 'setup', phone: true },
  { name: 'issuer-dialog', spec: 'setup', phone: true },
  { name: 'issuer-sent', spec: 'setup', phone: true },
  { name: 'change-request-issuer-new', spec: 'setup', phone: true },
  { name: 'issuer-detail', spec: 'setup', phone: true },
  { name: 'issuer-change-sent', spec: 'setup', phone: true },
  { name: 'change-request-issuer-change', spec: 'setup', phone: true },
  { name: 'issuer-stale-refused', spec: 'setup', phone: true },
  { name: 'issuer-remove-dialog', spec: 'setup', phone: true },
  { name: 'issuer-removal-sent', spec: 'setup', phone: true },
  { name: 'change-request-issuer-removal', spec: 'setup', phone: true },
  { name: 'data-planes-list', spec: 'setup', phone: true },
  { name: 'data-plane-register-dialog', spec: 'setup', phone: true },
  { name: 'data-plane-registered', spec: 'setup', phone: true },
  { name: 'data-plane-retire-dialog', spec: 'setup', phone: true },
  { name: 'data-plane-retired', spec: 'setup', phone: true },
  { name: 'rail-setup-admin', spec: 'setup', phone: true },
  { name: 'rail-setup-operator', spec: 'setup', phone: true },
  { name: 'events-operator-denied', spec: 'setup', phone: true },
  { name: 'issuers-operator-denied', spec: 'setup', phone: true },
  { name: 'data-planes-operator-denied', spec: 'setup', phone: true },
] as const;
export type ScreenName = typeof SCREENS[number]['name'];

/** The widths a screen is pictured at: the desktop ones, and a phone's for the screens marked so. */
export function widthsOf(name: ScreenName): readonly Width[] {
  return SCREENS.some(screen => screen.name === name && 'phone' in screen) ? [...WIDTHS, PHONE_WIDTH] : WIDTHS;
}

export function shotName(screen: ScreenName, theme: Theme, width: Width): string {
  return `${screen}-${theme}-${width}.png`;
}

const CONSOLE = 'console/';
const APP = `${CONSOLE}app/(console)/`;
const CHECKLIST_PAGE = `${APP}setup/checklist/page.tsx`;
const CONTROLS = `${CONSOLE}areas/setup/ChecklistControls.tsx`;
const TOKENS = `${CONSOLE}areas/setup/ScimTokens.tsx`;
const EDITOR = `${CONSOLE}areas/setup/MappingEditor.tsx`;
const ROLES = `${CONSOLE}areas/setup/roles.ts`;
const ROLES_PAGE = `${APP}setup/roles/page.tsx`;
const DECISION = `${CONSOLE}areas/govern/ChangeRequestDecision.tsx`;
const SESSIONS = `${CONSOLE}areas/account/SessionList.tsx`;
const IDLE = `${CONSOLE}lib/session/IdleWarning.tsx`;
const PERSON_PAGE = `${APP}setup/people/[id]/page.tsx`;
const END_SESSIONS = `${CONSOLE}areas/setup/EndSessions.tsx`;
const IDENTITY_PAGE = `${APP}setup/identity/page.tsx`;
const BINDING_FORM = `${CONSOLE}areas/setup/BindingForm.tsx`;
const NAV = `${CONSOLE}lib/nav.ts`;
const OPERATE_APP = `${APP}operate/`;
const OPERATE = `${CONSOLE}areas/operate/`;
const KILLS = `${OPERATE}kills.ts`;
const KILLS_LIVE = `${OPERATE}KillsLive.tsx`;
const RECOVERY = `${OPERATE}KillRecovery.tsx`;
const LABELS = `${OPERATE}labels.ts`;
const ENGAGE_PAGE = `${OPERATE_APP}kills/new/page.tsx`;
const APPROVALS_LIVE = `${OPERATE}ApprovalsLive.tsx`;
const APPROVALS = `${OPERATE}approvals.ts`;
const APPROVAL_DECISION = `${OPERATE}ApprovalDecision.tsx`;
const CONFIRM = `${CONSOLE}design/components/ConfirmDialog.tsx`;
const AGENTS_PAGE = `${OPERATE_APP}agents/page.tsx`;
const AGENT_PAGE = `${OPERATE_APP}agents/[id]/page.tsx`;
const RUN_PAGE = `${OPERATE_APP}runs/[id]/page.tsx`;
const RUN_LIVE = `${OPERATE}RunLive.tsx`;
const RUNS = `${OPERATE}runs.ts`;
const PEER_CALLS_PAGE = `${OPERATE_APP}peer-calls/page.tsx`;
const GOVERN = `${CONSOLE}areas/govern/`;
const GOVERN_APP = `${APP}govern/`;
const AUDIT = `${CONSOLE}areas/audit/`;
const AUDIT_APP = `${APP}audit/`;
const SETUP = `${CONSOLE}areas/setup/`;
const SETUP_APP = `${APP}setup/`;
const TOOLS = `${SETUP}tools.ts`;
const TOOL_PAGE = `${SETUP_APP}tools/[name]/page.tsx`;
const VERSION_PAGE = `${SETUP_APP}tools/[name]/versions/[ordinal]/page.tsx`;
const VERSION_FORM = `${SETUP}NewToolVersion.tsx`;
const ATTRIBUTES_FORM = `${SETUP}ToolAttributes.tsx`;
const SERVERS_PAGE = `${SETUP_APP}tools/mcp-servers/page.tsx`;
const SERVER_PAGE = `${SETUP_APP}tools/mcp-servers/[name]/page.tsx`;
const EVENTS = `${SETUP}events.ts`;
const EVENTS_PAGE = `${SETUP_APP}events/page.tsx`;
const EVENT_PAGE = `${SETUP_APP}events/[id]/page.tsx`;
const EVENT_FORM = `${SETUP}NewSubscription.tsx`;
const DELIVERIES = `${SETUP}Deliveries.tsx`;
const CONNECTORS = `${SETUP}connectors.ts`;
const CONNECTORS_PAGE = `${SETUP_APP}connectors/page.tsx`;
const CONNECTOR_FORM = `${SETUP}NewConnector.tsx`;
const CONNECTOR_ACTIONS = `${SETUP}ConnectorActions.tsx`;
const ISSUERS = `${SETUP}issuers.ts`;
const ISSUERS_PAGE = `${SETUP_APP}trusted-issuers/page.tsx`;
const ISSUER_PAGE = `${SETUP_APP}trusted-issuers/[name]/page.tsx`;
const ISSUER_FORM = `${SETUP}IssuerForm.tsx`;
const PLANES = `${SETUP}dataplanes.ts`;
const PLANES_PAGE = `${SETUP_APP}data-planes/page.tsx`;
const PLANE_FORM = `${SETUP}RegisterDataPlane.tsx`;
const PLANE_TABLE = `${SETUP}DataPlaneTable.tsx`;
const SETUP_LABELS = `${SETUP}setup-labels.ts`;
const REVIEW = `${CONSOLE}areas/govern/ReviewPanel.tsx`;
const ATTENTION = `${CONSOLE}areas/home/attention.ts`;

/** Every user-visible string the journeys assert or locate by, with the file that holds it. */
export const COPY = {
  loginHeading: { text: 'Sign in to the local demo', file: 'deploy/local/oidc-mock/login.html' },
  homeHeading: { text: 'Needs your attention', file: `${CONSOLE}areas/home/HomeLive.tsx` },
  checklistHeading: { text: 'Setup checklist', file: CHECKLIST_PAGE },
  readyText: { text: 'Every step is done or skipped. Finish setup to close it.', file: CHECKLIST_PAGE },
  finishedToast: { text: 'Setup is finished. Every role change now needs two people.', file: CHECKLIST_PAGE },
  finishTitle: { text: 'Finish setup? Every later role change will need two people: one to propose it and one to approve it.', file: CONTROLS },
  usersArrived: { text: 'Users arrived', file: CONTROLS },
  groupsArrived: { text: 'Groups arrived', file: CONTROLS },
  tokenShown: { text: 'Token generated. Copy it now: it is shown only once.', file: TOKENS },
  tokenPanel: { text: 'New SCIM token', file: TOKENS },
  tokenSaved: { text: 'I have saved the token', file: TOKENS },
  generateToken: { text: 'Generate token', file: TOKENS },
  rotateTitle: { text: 'Rotate this token?', file: TOKENS },
  revokeTitle: { text: 'Revoke this token?', file: TOKENS },
  revokeToken: { text: 'Revoke token', file: TOKENS },
  tokenLimit: { text: 'This organisation already has 10 live tokens, the most it can have. Revoke one you no longer use, then try again.', file: TOKENS },
  editor: { text: 'Edit the role mapping', file: EDITOR },
  addGroup: { text: 'Add group', file: EDITOR },
  saveMapping: { text: 'Save mapping', file: EDITOR },
  proposeChange: { text: 'Propose change', file: EDITOR },
  saveTitle: { text: 'Save this role mapping?', file: EDITOR },
  proposeTitle: { text: 'Propose this role mapping change?', file: EDITOR },
  reloadMapping: { text: 'Reload the latest mapping', file: EDITOR },
  viewChange: { text: 'View the change request', file: EDITOR },
  staleText: { text: 'Someone else changed the role mapping since you loaded it. Your changes are still here: reload the latest mapping, check the differences, then save again.', file: ROLES },
  proposedText: { text: 'Change proposed. A change-approver must approve it before it takes effect.', file: ROLES },
  seededSource: { text: 'Seeded at install', file: ROLES },
  setupSource: { text: 'Saved during setup', file: ROLES },
  approvedSource: { text: 'Approved change request', file: ROLES },
  rolesHeading: { text: 'Groups and roles', file: ROLES_PAGE },
  setupModeNote: { text: 'While setup is open you can save the mapping alone.', file: ROLES_PAGE },
  noPending: { text: 'No change is waiting for approval.', file: ROLES_PAGE },
  historyCaption: { text: 'Mapping revisions', file: ROLES_PAGE },
  changeHeading: { text: 'Role mapping', file: `${CONSOLE}areas/govern/change-requests.ts` },
  ownRequest: { text: 'You requested this change. Someone else must approve it.', file: `${CONSOLE}areas/govern/change-requests.ts` },
  approveTitle: { text: 'Approve this change request?', file: DECISION },
  rejectTitle: { text: 'Reject this change request?', file: DECISION },
  changesHeading: { text: 'Change requests', file: `${APP}govern/change-requests/page.tsx` },
  badAddress: { text: 'This list address is not valid', file: `${CONSOLE}design/components/ErrorState.tsx` },
  accountHeading: { text: 'My account', file: `${APP}account/page.tsx` },
  activeSessions: { text: 'Active sessions', file: SESSIONS },
  thisSession: { text: 'This session', file: SESSIONS },
  endTitle: { text: 'End this session?', file: SESSIONS },
  endSession: { text: 'End session', file: SESSIONS },
  everywhereTitle: { text: 'Sign out everywhere?', file: SESSIONS },
  everywhere: { text: 'Sign out everywhere', file: SESSIONS },
  everywhereFailed: { text: 'Sign out everywhere failed. Try again.', file: SESSIONS },
  idleText: { text: 'You will be signed out soon because you have been inactive.', file: IDLE },
  stay: { text: 'Stay signed in', file: IDLE },
  mappingBasis: { text: 'Given by the role mapping to one of their groups', file: `${CONSOLE}areas/setup/people.ts` },
  groupsAndRole: { text: 'Groups and role', file: PERSON_PAGE },
  mappedRole: { text: 'Mapped role', file: PERSON_PAGE },
  noSessions: { text: 'No active sessions', file: PERSON_PAGE },
  personSessions: { text: 'Sessions of this person', file: PERSON_PAGE },
  endAllTitle: { text: 'End all sessions?', file: END_SESSIONS },
  endAll: { text: 'End all sessions', file: END_SESSIONS },
  identityHeading: { text: 'Identity provider', file: IDENTITY_PAGE },
  lastSignIn: { text: 'Last sign-in', file: IDENTITY_PAGE },
  lastScim: { text: 'Last SCIM sync', file: IDENTITY_PAGE },
  noneRecorded: { text: 'None recorded', file: IDENTITY_PAGE },
  passing: { text: 'Passing', file: IDENTITY_PAGE },
  denied: { text: 'You do not have permission', file: `${CONSOLE}design/components/PermissionDenied.tsx` },
  bindingsHeading: { text: 'Agent-owner bindings', file: `${APP}setup/bindings/page.tsx` },
  addBinding: { text: 'Add binding', file: BINDING_FORM },
  revokeBindingTitle: { text: 'Revoke this binding?', file: BINDING_FORM },
  editionHeading: { text: 'Edition and licence', file: `${APP}setup/edition/page.tsx` },
  developmentKey: { text: 'Development key', file: `${CONSOLE}areas/setup/EditionSummary.tsx` },
  setUp: { text: 'Set up', file: NAV },
  people: { text: 'People', file: NAV },
  noGroups: { text: 'No groups yet', file: `${APP}setup/people/page.tsx` },
  changeRequestsNav: { text: 'Change requests', file: NAV },
  operateNav: { text: 'Operate', file: NAV },
  approvalsNav: { text: 'Approvals', file: NAV },
  agentsNav: { text: 'Agents', file: NAV },
  runsNav: { text: 'Runs', file: NAV },
  killsNav: { text: 'Kill switch', file: NAV },
  peerCallsNav: { text: 'Peer calls', file: NAV },
  detailsPanel: { text: 'Your details', file: `${APP}account/page.tsx` },
  nothingWaiting: { text: 'Nothing waiting', file: `${CONSOLE}areas/home/HomeLive.tsx` },
  activeKills: { text: 'Active kills', file: `${CONSOLE}areas/home/attention.ts` },
  killsHeading: { text: 'Kill switch', file: `${OPERATE_APP}kills/page.tsx` },
  engageLink: { text: 'Engage a kill', file: `${OPERATE_APP}kills/page.tsx` },
  engageHeading: { text: 'Engage a kill', file: ENGAGE_PAGE },
  scopeStep: { text: 'Choose what to kill', file: ENGAGE_PAGE },
  agentStep: { text: 'Choose the agent', file: ENGAGE_PAGE },
  continueStep: { text: 'Continue', file: ENGAGE_PAGE },
  killIntro: { text: 'A kill denies matching agent calls at every enforcement point within seconds, until it is re-enabled or expires.', file: KILLS },
  tenantWarning: { text: 'This stops every agent call in your organisation until the kill is re-enabled or expires.', file: KILLS },
  confirmProblem: { text: 'Type the organisation name exactly as shown.', file: KILLS },
  killAcknowledged: { text: 'Kill acknowledged. Re-enable it once the incident is resolved.', file: KILLS },
  killReenabled: { text: 'Kill re-enabled. Calls in its scope are allowed again.', file: KILLS },
  engageTitle: { text: 'Engage this kill?', file: `${OPERATE}EngageKill.tsx` },
  engageKill: { text: 'Engage kill', file: `${OPERATE}EngageKill.tsx` },
  ackTitle: { text: 'Acknowledge this kill?', file: RECOVERY },
  acknowledge: { text: 'Acknowledge', file: RECOVERY },
  reenableTitle: { text: 'Re-enable this kill?', file: RECOVERY },
  reenable: { text: 'Re-enable', file: RECOVERY },
  killsCaption: { text: 'Kills', file: KILLS_LIVE },
  you: { text: 'You', file: KILLS_LIVE },
  notYet: { text: 'Not yet', file: KILLS_LIVE },
  never: { text: 'Never', file: KILLS_LIVE },
  engaged: { text: 'Engaged', file: LABELS },
  acknowledged: { text: 'Acknowledged', file: LABELS },
  reenabledBadge: { text: 'Re-enabled', file: LABELS },
  waiting: { text: 'Waiting', file: LABELS },
  approvedBadge: { text: 'Approved', file: LABELS },
  deniedBadge: { text: 'Denied', file: LABELS },
  running: { text: 'Running', file: LABELS },
  activePeer: { text: 'Active', file: LABELS },
  revokedPeer: { text: 'Revoked', file: LABELS },
  agentScope: { text: 'Agent', file: LABELS },
  purposeScope: { text: 'Purpose', file: LABELS },
  approvalsHeading: { text: 'Approvals', file: `${OPERATE_APP}approvals/page.tsx` },
  showWaiting: { text: 'Show waiting requests', file: `${OPERATE_APP}approvals/page.tsx` },
  heldHeading: { text: 'Held call', file: `${OPERATE_APP}approvals/[id]/page.tsx` },
  resultPanel: { text: 'Result', file: `${OPERATE_APP}approvals/[id]/page.tsx` },
  heldCaption: { text: 'Held calls', file: APPROVALS_LIVE },
  yourRequest: { text: 'Your request', file: APPROVALS_LIVE },
  decisionPanel: { text: 'Decision', file: APPROVALS_LIVE },
  ownHeld: { text: 'This is your request. Someone else must decide it.', file: APPROVALS },
  needsCoApproval: { text: 'This call is high-consequence: another approver must co-approve it before anyone approves it.', file: APPROVALS },
  coApprovedNote: { text: 'You co-approved this call. Someone else must approve it.', file: APPROVALS },
  deniedToast: { text: 'Denied. The call will not run.', file: APPROVALS },
  coApprovedToast: { text: 'Co-approved. Another approver can now approve it.', file: APPROVALS },
  approvedToast: { text: 'Approved. The call runs once at the gateway.', file: APPROVALS },
  willNotRun: { text: 'Will not run', file: APPROVALS },
  approveHeldTitle: { text: 'Approve this held call?', file: APPROVAL_DECISION },
  denyTitle: { text: 'Deny this held call?', file: APPROVAL_DECISION },
  coApproveTitle: { text: 'Co-approve this held call?', file: APPROVAL_DECISION },
  approve: { text: 'Approve', file: APPROVAL_DECISION },
  deny: { text: 'Deny', file: APPROVAL_DECISION },
  coApprove: { text: 'Co-approve', file: APPROVAL_DECISION },
  reasonOptional: { text: 'Reason (optional)', file: CONFIRM },
  cancel: { text: 'Cancel', file: CONFIRM },
  agentsHeading: { text: 'Agents', file: AGENTS_PAGE },
  registeredCaption: { text: 'Registered agents', file: AGENTS_PAGE },
  discoveredCaption: { text: 'Discovered agents', file: AGENTS_PAGE },
  discoveredTab: { text: 'Discovered', file: AGENTS_PAGE },
  discoveredText: { text: 'Discovered agents were found by a registry connector. The platform does not mediate their calls, so a kill or an approval cannot stop them. They are shown here read-only.', file: `${OPERATE}agents.ts` },
  versionsCaption: { text: 'Versions', file: AGENT_PAGE },
  trustPanel: { text: 'Trust score', file: AGENT_PAGE },
  taintedCaption: { text: 'Tainted runs', file: AGENT_PAGE },
  noTainted: { text: 'No taint-lost runs', file: AGENT_PAGE },
  recentCaption: { text: 'Recent runs', file: AGENT_PAGE },
  killAgent: { text: 'Kill this agent', file: AGENT_PAGE },
  activeKillsCaption: { text: 'Active kills', file: AGENT_PAGE },
  noActiveKills: { text: 'No active kills on this agent', file: AGENT_PAGE },
  runsHeading: { text: 'Runs', file: `${OPERATE_APP}runs/page.tsx` },
  runHeading: { text: 'Run', file: RUN_PAGE },
  treeCaption: { text: 'Run tree', file: RUN_PAGE },
  thisRun: { text: '(this run)', file: RUN_PAGE },
  timelineCaption: { text: 'Timeline', file: RUN_LIVE },
  totalsPanel: { text: 'Totals', file: RUN_LIVE },
  approvalLink: { text: 'Approval', file: RUN_LIVE },
  approvalRequested: { text: 'Approval requested', file: RUNS },
  runStarted: { text: 'Run started', file: RUNS },
  endAs: { text: 'End as', file: `${OPERATE}RunActions.tsx` },
  peerCallsHeading: { text: 'Peer calls', file: PEER_CALLS_PAGE },
  coveragePanel: { text: 'Coverage', file: PEER_CALLS_PAGE },
  revokePeerTitle: { text: 'Revoke this peer call?', file: `${OPERATE}peer-calls.ts` },
  revoke: { text: 'Revoke', file: `${OPERATE}RevokePeerCall.tsx` },
  governNav: { text: 'Govern', file: NAV },
  auditNav: { text: 'Audit', file: NAV },
  changeRequestsCard: { text: 'Change requests awaiting you', file: ATTENTION },
  denialsCard: { text: 'Recent denials on agents you sponsor', file: ATTENTION },
  killRecoveryKind: { text: 'Kill recovery', file: `${GOVERN}change-requests.ts` },
  breakGlassKind: { text: 'Break-glass grant', file: `${GOVERN}change-requests.ts` },
  policyChangeKind: { text: 'Policy change', file: `${GOVERN}change-requests.ts` },
  leadNote: { text: 'As a security lead you approve break-glass grants only beyond the renewal cap.', file: `${GOVERN}change-requests.ts` },
  crApproved: { text: 'Approved. The details show whether the change has been applied.', file: `${GOVERN}change-requests.ts` },
  whatChanges: { text: 'What changes', file: `${GOVERN_APP}change-requests/[id]/page.tsx` },
  waitingState: { text: 'Waiting', file: `${GOVERN}labels.ts` },
  approvedState: { text: 'Approved', file: `${GOVERN}labels.ts` },
  applied: { text: 'Applied', file: `${GOVERN}labels.ts` },
  activeState: { text: 'Active', file: `${GOVERN}labels.ts` },
  signatureVerified: { text: 'Signature verified', file: `${GOVERN}labels.ts` },
  proposeRecovery: { text: 'Propose re-enable by two people', file: `${GOVERN}ProposeKillRecovery.tsx` },
  proposeRecoveryTitle: { text: 'Propose re-enabling this kill?', file: `${GOVERN}ProposeKillRecovery.tsx` },
  propose: { text: 'Propose', file: `${GOVERN}ProposeKillRecovery.tsx` },
  recoveryProposed: { text: 'Re-enable proposed. The kill is re-enabled once a change approver approves the request.', file: `${GOVERN}ProposeKillRecovery.tsx` },
  requestGlass: { text: 'Request break-glass', file: `${GOVERN}break-glass.ts` },
  requestGlassHeading: { text: 'Request break-glass access', file: `${GOVERN}break-glass.ts` },
  requestGlassTitle: { text: 'Request this break-glass grant?', file: `${GOVERN}break-glass.ts` },
  activeGrants: { text: 'Active grants', file: `${GOVERN}break-glass.ts` },
  request: { text: 'Request', file: `${GOVERN}RequestBreakGlass.tsx` },
  breakGlassTab: { text: 'Break-glass grants', file: `${GOVERN}delegations.ts` },
  delegationsHeading: { text: 'Delegations', file: `${GOVERN}delegations.ts` },
  newDelegation: { text: 'New delegation', file: `${GOVERN}delegations.ts` },
  grantTitle: { text: 'Grant this delegation?', file: `${GOVERN}delegations.ts` },
  peerCallSection: { text: 'Create a peer call', file: `${GOVERN}delegations.ts` },
  peerCallTitle: { text: 'Create this peer call?', file: `${GOVERN}delegations.ts` },
  delegationHeading: { text: 'Delegation', file: `${GOVERN}delegations.ts` },
  grant: { text: 'Grant', file: `${GOVERN}NewDelegation.tsx` },
  createPeerCall: { text: 'Create peer call', file: `${GOVERN}CreatePeerCall.tsx` },
  policiesHeading: { text: 'Policies', file: `${GOVERN_APP}policies/page.tsx` },
  newDraft: { text: 'New draft', file: `${GOVERN_APP}policies/page.tsx` },
  draftsTab: { text: 'Drafts', file: `${GOVERN_APP}policies/page.tsx` },
  versionsTab: { text: 'Versions', file: `${GOVERN_APP}policies/page.tsx` },
  advisorTab: { text: 'Advisor', file: `${GOVERN_APP}policies/page.tsx` },
  publishedCaption: { text: 'Published versions', file: `${GOVERN_APP}policies/page.tsx` },
  inForce: { text: 'In force', file: `${GOVERN_APP}policies/page.tsx` },
  newDraftHeading: { text: 'New policy draft', file: `${GOVERN}NewDraft.tsx` },
  createDraft: { text: 'Create draft', file: `${GOVERN}NewDraft.tsx` },
  startTemplate: { text: 'A template', file: `${GOVERN}policies.ts` },
  draftSaved: { text: 'Draft saved. Test it again before you propose it.', file: `${GOVERN}policies.ts` },
  testsPassed: { text: 'All tests passed.', file: `${GOVERN}policies.ts` },
  passed: { text: 'Passed', file: `${GOVERN}policies.ts` },
  policyProposed: { text: 'Change request filed. Someone else must approve it before the policy is published.', file: `${GOVERN}policies.ts` },
  rollbackProposed: { text: 'Change request filed. Once someone else approves it, this version is published again as a new version.', file: `${GOVERN}policies.ts` },
  draftHeading: { text: 'Policy draft', file: `${GOVERN_APP}policies/drafts/[id]/page.tsx` },
  saveDraft: { text: 'Save draft', file: `${GOVERN}DraftEditor.tsx` },
  testDraft: { text: 'Test', file: `${GOVERN}DraftActions.tsx` },
  proposeDraftTitle: { text: 'Propose this draft?', file: `${GOVERN}DraftActions.tsx` },
  publishedPanel: { text: 'Published version', file: `${GOVERN_APP}policies/versions/[n]/page.tsx` },
  openChange: { text: 'Open the change request', file: `${GOVERN_APP}policies/versions/[n]/page.tsx` },
  rollback: { text: 'Roll back to this version', file: `${GOVERN}Rollback.tsx` },
  proposeRollback: { text: 'Propose rollback', file: `${GOVERN}Rollback.tsx` },
  advisorHeading: { text: 'Policy advisor', file: `${GOVERN_APP}policies/advisor/page.tsx` },
  suggestionsCaption: { text: 'Suggestions', file: `${GOVERN_APP}policies/advisor/page.tsx` },
  alwaysApproved: { text: 'Always approved', file: `${GOVERN}advisor.ts` },
  advisorConverted: { text: 'Added to a policy draft. Test the draft and propose it to publish the change.', file: `${GOVERN}advisor.ts` },
  addToDraft: { text: 'Add to policy draft', file: `${GOVERN}AdvisorActions.tsx` },
  addTitle: { text: 'Add this suggestion to the policy draft?', file: `${GOVERN}AdvisorActions.tsx` },
  addConfirm: { text: 'Add to draft', file: `${GOVERN}AdvisorActions.tsx` },
  openDraft: { text: 'Open the draft', file: `${GOVERN}AdvisorActions.tsx` },
  riskHeading: { text: 'Risk proposals', file: `${GOVERN_APP}risk-proposals/page.tsx` },
  proposeChangeLink: { text: 'Propose a change', file: `${GOVERN_APP}risk-proposals/page.tsx` },
  proposeRiskHeading: { text: 'Propose a risk change', file: `${GOVERN_APP}risk-proposals/new/page.tsx` },
  chooseChange: { text: 'Choose what to change', file: `${GOVERN_APP}risk-proposals/new/page.tsx` },
  riskProposed: { text: 'Proposed. Another person must approve it before it takes effect.', file: `${GOVERN}risk-proposals.ts` },
  riskApproved: { text: 'Approved. The new value is in effect.', file: `${GOVERN}risk-proposals.ts` },
  approveProposalTitle: { text: 'Approve this proposal?', file: `${GOVERN}RiskDecision.tsx` },
  contextHeading: { text: 'Context access', file: `${GOVERN_APP}context/page.tsx` },
  sourcesTab: { text: 'Sources', file: `${GOVERN_APP}context/page.tsx` },
  destinationsTab: { text: 'Destinations', file: `${GOVERN_APP}context/page.tsx` },
  aclCaption: { text: 'Source access lists', file: `${GOVERN_APP}context/page.tsx` },
  sourceHeading: { text: 'Source access list', file: `${GOVERN_APP}context/sources/[id]/page.tsx` },
  addAcl: { text: 'Add an access list', file: `${GOVERN}AclEditor.tsx` },
  saveAcl: { text: 'Save access list', file: `${GOVERN}AclEditor.tsx` },
  saveAclTitle: { text: 'Save this access list?', file: `${GOVERN}AclEditor.tsx` },
  registerDestination: { text: 'Register a destination', file: `${GOVERN}DestinationForm.tsx` },
  saveDestination: { text: 'Save destination', file: `${GOVERN}DestinationForm.tsx` },
  saveDestinationTitle: { text: 'Save this destination?', file: `${GOVERN}DestinationForm.tsx` },
  aclSaved: { text: 'Saved. Retrievals from this source now follow this access list.', file: `${GOVERN}context.ts` },
  destinationSaved: { text: 'Saved. Flow decisions now treat this destination as registered.', file: `${GOVERN}context.ts` },
  marketplaceHeading: { text: 'Marketplace', file: `${GOVERN_APP}marketplace/page.tsx` },
  catalogue: { text: 'Catalogue', file: `${GOVERN_APP}marketplace/page.tsx` },
  waitingTab: { text: 'Waiting for approval', file: `${GOVERN_APP}marketplace/page.tsx` },
  waitingCaption: { text: 'Listings waiting for approval', file: `${GOVERN_APP}marketplace/page.tsx` },
  listingHeading: { text: 'Marketplace listing', file: `${GOVERN_APP}marketplace/[id]/page.tsx` },
  signedStatement: { text: 'Signed statement', file: `${GOVERN_APP}marketplace/[id]/page.tsx` },
  cloneForm: { text: 'Clone into a new agent', file: `${GOVERN}ListingActions.tsx` },
  cloneListing: { text: 'Clone listing', file: `${GOVERN}ListingActions.tsx` },
  cloneTitle: { text: 'Clone this listing?', file: `${GOVERN}ListingActions.tsx` },
  openNewAgent: { text: 'Open the new agent', file: `${GOVERN}ListingActions.tsx` },
  listingCloned: { text: 'Cloned. The new agent pins the listed version.', file: `${GOVERN}marketplace.ts` },
  sponsorHeading: { text: 'Sponsor policy', file: `${GOVERN_APP}sponsor-policy/page.tsx` },
  gracePanel: { text: 'Grace period', file: `${GOVERN_APP}sponsor-policy/page.tsx` },
  changeGrace: { text: 'Change the grace period', file: `${GOVERN}SponsorPolicy.tsx` },
  graceTitle: { text: 'Change the grace period?', file: `${GOVERN}SponsorPolicy.tsx` },
  saveGrace: { text: 'Save grace period', file: `${GOVERN}SponsorPolicy.tsx` },
  graceSaved: { text: 'Saved. Agents suspended from now on get this grace period.', file: `${GOVERN}sponsor-policy.ts` },
  trailHeading: { text: 'Audit trail', file: `${AUDIT_APP}trail/page.tsx` },
  eventsCaption: { text: 'Audit events', file: `${AUDIT_APP}trail/page.tsx` },
  agentEventsCaption: { text: 'Agent events', file: `${AUDIT_APP}trail/page.tsx` },
  agentTrailPanel: { text: 'Agent evidence trail', file: `${AUDIT_APP}trail/page.tsx` },
  filters: { text: 'Filters', file: `${AUDIT}FilterForm.tsx` },
  apply: { text: 'Apply', file: `${AUDIT}FilterForm.tsx` },
  lastHour: { text: 'Last hour', file: `${AUDIT}query.ts` },
  last24: { text: 'Last 24 hours', file: `${AUDIT}query.ts` },
  decisionsHeading: { text: 'Policy decisions', file: `${AUDIT}decisions.ts` },
  summaryPanel: { text: 'Summary', file: `${AUDIT}decisions.ts` },
  topReasons: { text: 'Top reasons', file: `${AUDIT}decisions.ts` },
  decisionHeading: { text: 'Policy decision', file: `${AUDIT_APP}decisions/[id]/page.tsx` },
  decisionRegion: { text: 'Decision', file: `${AUDIT_APP}decisions/[id]/page.tsx` },
  agentTrailLink: { text: 'Agent evidence trail', file: `${AUDIT}decision.ts` },
  signaturePanel: { text: 'Signature', file: `${AUDIT}VerifySignature.tsx` },
  verifySignature: { text: 'Verify signature', file: `${AUDIT}VerifySignature.tsx` },
  replay: { text: 'Replay', file: `${AUDIT}ReplayDecision.tsx` },
  replayResult: { text: 'Replay result', file: `${AUDIT}ReplayDecision.tsx` },
  same: { text: 'Same', file: `${AUDIT}ReplayDecision.tsx` },
  auditDenied: { text: 'Denied', file: `${AUDIT}labels.ts` },
  verified: { text: 'Verified', file: `${AUDIT}labels.ts` },
  notVerified: { text: 'Not verified', file: `${AUDIT}labels.ts` },
  reportVerified: { text: 'The report and its signature are valid.', file: `${AUDIT}labels.ts` },
  reportMismatch: { text: 'The report has changed since it was exported: its contents do not match its manifest.', file: `${AUDIT}labels.ts` },
  complianceHeading: { text: 'Compliance report', file: `${AUDIT}compliance.ts` },
  last30: { text: 'Last 30 days', file: `${AUDIT}compliance.ts` },
  signed: { text: 'Signed', file: `${AUDIT}compliance.ts` },
  chainIntact: { text: 'Chain intact', file: `${AUDIT}compliance.ts` },
  verifyPanel: { text: 'Verify a downloaded report', file: `${AUDIT}compliance.ts` },
  reportPanel: { text: 'Report', file: `${AUDIT_APP}compliance/page.tsx` },
  auditChain: { text: 'Audit chain', file: `${AUDIT_APP}compliance/page.tsx` },
  downloadJson: { text: 'Download JSON', file: `${AUDIT_APP}compliance/page.tsx` },
  reportFile: { text: 'Report file (JSON)', file: `${AUDIT}VerifyReport.tsx` },
  verify: { text: 'Verify', file: `${AUDIT}VerifyReport.tsx` },
  keysHeading: { text: 'Verdict keys', file: `${AUDIT}keys.ts` },
  currentKey: { text: 'Current key', file: `${AUDIT_APP}keys/page.tsx` },
  keyring: { text: 'Keyring', file: `${AUDIT_APP}keys/page.tsx` },
  partialNote: { text: 'You can see who this is.', file: `${SETUP}people.ts` },
  detailsRegion: { text: 'Details', file: PERSON_PAGE },
  bindingRevoked: { text: 'Binding revoked.', file: BINDING_FORM },
  revokeBinding: { text: 'Revoke binding', file: BINDING_FORM },
  connectorsNav: { text: 'Connectors', file: NAV },
  eventsNav: { text: 'Event subscriptions', file: NAV },
  peerRevoked: { text: 'Revoked. The next call between these agents is refused.', file: `${OPERATE}peer-calls.ts` },
  recoveryWaiting: { text: 'Re-enable is waiting for approval.', file: `${GOVERN}ProposeKillRecovery.tsx` },
  aclExists: { text: 'This source already has an access list.', file: `${CONSOLE}lib/api/reasons.ts` },
  openAcl: { text: 'Open the access list', file: `${GOVERN}AclEditor.tsx` },
  editAcl: { text: 'Edit this access list', file: `${GOVERN}AclEditor.tsx` },
  replaceAclTitle: { text: 'Replace this access list?', file: `${GOVERN}AclEditor.tsx` },
  openSuggestion: { text: 'Open', file: `${GOVERN}labels.ts` },
  refresh: { text: 'Refresh', file: `${CONSOLE}lib/shell/RefreshOnFocus.tsx` },
  sendForApproval: { text: 'Send for approval', file: ISSUER_FORM },
  nowAndProposed: { text: 'Now and proposed', file: REVIEW },
  storedRevision: { text: 'Stored revision', file: REVIEW },
  pinnedPanel: { text: 'MCP definition this version pins', file: REVIEW },
  classPanel: { text: 'Class of this version', file: REVIEW },
  attributesTable: { text: 'Tool attributes', file: REVIEW },
  issuerTable: { text: 'Trusted issuer', file: REVIEW },
  classKind: { text: 'Tool classification', file: `${GOVERN}change-requests.ts` },
  attributesKind: { text: 'Tool attributes', file: `${GOVERN}change-requests.ts` },
  issuerKind: { text: 'Trusted issuer', file: `${GOVERN}change-requests.ts` },
  toolsHeading: { text: 'Tools', file: `${SETUP_APP}tools/page.tsx` },
  newTool: { text: 'New tool', file: `${SETUP_APP}tools/page.tsx` },
  registerToolForm: { text: 'Register a tool', file: `${SETUP}NewTool.tsx` },
  registerTool: { text: 'Register tool', file: `${SETUP}NewTool.tsx` },
  registerToolTitle: { text: 'Register this tool? Its name and description can never be changed.', file: TOOLS },
  toolRegistered: { text: 'Tool registered. It can be called once it has a version.', file: TOOLS },
  firstVersion: { text: 'Add its first version', file: `${SETUP}NewTool.tsx` },
  newVersionHeading: { text: 'New version', file: `${SETUP_APP}tools/[name]/versions/new/page.tsx` },
  addVersionForm: { text: 'Add a version', file: VERSION_FORM },
  addVersion: { text: 'Add version', file: VERSION_FORM },
  addVersionTitle: { text: 'Add this version? It cannot be changed or removed.', file: TOOLS },
  versionsNewest: { text: 'Versions, newest first', file: TOOL_PAGE },
  deleteToolPanel: { text: 'Delete this tool', file: TOOL_PAGE },
  deleteTool: { text: 'Delete tool', file: `${SETUP}DeleteTool.tsx` },
  deleteToolTitle: { text: 'Delete this tool? Its name can never be used again.', file: TOOLS },
  toolDeleted: { text: 'Tool deleted. Its name can never be used again.', file: TOOLS },
  classRegion: { text: 'Class', file: VERSION_PAGE },
  attributesRegion: { text: 'Attributes', file: VERSION_PAGE },
  pinnedRegion: { text: 'Pinned definition', file: VERSION_PAGE },
  checkRegion: { text: 'Check arguments', file: VERSION_PAGE },
  argumentsAccepted: { text: 'Accepted: these arguments match the schema of this version.', file: TOOLS },
  classWaiting: { text: 'Waiting for approval', file: SETUP_LABELS },
  classApproved: { text: 'Approved', file: SETUP_LABELS },
  heldClass: { text: 'The gateway treats this version as high risk and irreversible until a second person approves its class.', file: SETUP_LABELS },
  heldPin: { text: 'The gateway refuses every call of this version until a second person approves it.', file: SETUP_LABELS },
  requestApproval: { text: 'Request approval', file: `${SETUP}RequestClassification.tsx` },
  requestApprovalTitle: { text: 'Request approval of this class? A request cannot be withdrawn.', file: TOOLS },
  classSent: { text: 'Sent for approval. A change approver decides it.', file: TOOLS },
  askOperator: { text: 'Ask an operator or an administrator to request approval.', file: TOOLS },
  attributesForm: { text: 'Change the attributes', file: ATTRIBUTES_FORM },
  attributesTitle: { text: 'Send these attributes for approval? A request cannot be withdrawn.', file: TOOLS },
  whatACallDoes: { text: 'What a call does', file: ATTRIBUTES_FORM },
  attributesUnset: { text: 'No attributes have been approved for this version, so the gateway assumes the worst case shown here.', file: TOOLS },
  serversHeading: { text: 'MCP servers', file: SERVERS_PAGE },
  registerServer: { text: 'Register an MCP server', file: SERVERS_PAGE },
  forOperator: { text: 'For your operator', file: SERVER_PAGE },
  eventsHeading: { text: 'Event subscriptions', file: EVENTS_PAGE },
  newSubscription: { text: 'New subscription', file: EVENTS_PAGE },
  newEventHeading: { text: 'New event subscription', file: `${SETUP_APP}events/new/page.tsx` },
  eventForm: { text: 'Create a subscription', file: EVENT_FORM },
  createSubscription: { text: 'Create subscription', file: EVENT_FORM },
  openSubscription: { text: 'Open the subscription', file: EVENT_FORM },
  subscriptionCreated: { text: 'Subscription created. It covers events from now on.', file: EVENTS },
  signingSecret: { text: 'Signing secret name', file: EVENTS },
  secretRefused: { text: 'That looks like a secret value, so it was cleared and not sent.', file: `${SETUP}secret-name.ts` },
  eventHeading: { text: 'Event subscription', file: EVENT_PAGE },
  deliveries: { text: 'Deliveries, newest first', file: DELIVERIES },
  replayFrom: { text: 'Replay from here', file: DELIVERIES },
  replayTitle: { text: 'Replay from here? Sends this delivery and every later settled one again, up to 500. Those already delivered are sent again too.', file: EVENTS },
  replayNone: { text: 'Nothing was queued: each of these deliveries already has a replay waiting.', file: EVENTS },
  failedDelivery: { text: 'Failed', file: SETUP_LABELS },
  deletedState: { text: 'Deleted', file: SETUP_LABELS },
  deleteSubscription: { text: 'Delete subscription', file: `${SETUP}DeleteSubscription.tsx` },
  deleteSubscriptionTitle: { text: 'Delete this subscription? Nothing more is sent to its address, and it cannot be restored.', file: EVENTS },
  subscriptionDeleted: { text: 'Subscription deleted. Nothing more is sent to its address.', file: EVENTS },
  exportsHeading: { text: 'SIEM exports', file: `${SETUP_APP}events/exports/page.tsx` },
  exportsOff: { text: 'SIEM exports are turned off', file: `${SETUP}exports.ts` },
  connectorsHeading: { text: 'Connectors', file: CONNECTORS_PAGE },
  newConnector: { text: 'New connector', file: CONNECTORS_PAGE },
  connectorForm: { text: 'Add a connector', file: CONNECTOR_FORM },
  addConnector: { text: 'Add connector', file: CONNECTOR_FORM },
  turnOnNow: { text: 'Turn on now', file: CONNECTOR_FORM },
  openConnector: { text: 'Open the connector', file: CONNECTOR_FORM },
  connectorAdded: { text: 'Connector added.', file: CONNECTORS },
  syncNow: { text: 'Sync now', file: CONNECTOR_ACTIONS },
  syncFinished: { text: 'Sync finished.', file: CONNECTORS },
  settingsRegion: { text: 'Settings', file: CONNECTOR_ACTIONS },
  turnOff: { text: 'Turn off', file: CONNECTOR_ACTIONS },
  connectorOff: { text: 'Connector turned off. It is not synced until someone turns it on again.', file: CONNECTORS },
  connectorOn: { text: 'On', file: CONNECTORS },
  deleteConnector: { text: 'Delete connector', file: CONNECTOR_ACTIONS },
  deleteConnectorTitle: { text: 'Delete this connector? It is never synced again and cannot be restored. The agents it found are kept.', file: CONNECTORS },
  connectorDeleted: { text: 'Connector deleted. The agents it found are kept.', file: CONNECTORS },
  issuersHeading: { text: 'Trusted issuers', file: ISSUERS_PAGE },
  newIssuer: { text: 'New trusted issuer', file: ISSUERS_PAGE },
  issuerForm: { text: 'Add a trusted issuer', file: ISSUER_FORM },
  ownAudience: { text: "Use this organisation's audience", file: ISSUER_FORM },
  addIssuerTitle: { text: 'Send this issuer for approval? A request cannot be withdrawn.', file: ISSUERS },
  changeIssuerTitle: { text: 'Send this change for approval? It replaces the whole registration, and a request cannot be withdrawn.', file: ISSUERS },
  removeIssuerTitle: { text: 'Ask for this issuer to be removed? A request cannot be withdrawn.', file: ISSUERS },
  issuerSent: { text: 'Sent for approval. Nothing changes until a change approver approves it.', file: ISSUERS },
  issuerRefused: { text: 'Nothing was sent, and the API does not say why.', file: ISSUERS },
  changeIssuer: { text: 'Change this issuer', file: ISSUER_PAGE },
  requestRemoval: { text: 'Request removal', file: `${SETUP}RemoveIssuer.tsx` },
  reloadForm: { text: 'Reload', file: ISSUER_FORM },
  planesHeading: { text: 'Data planes', file: PLANES_PAGE },
  policyAndKeys: { text: 'Policy and keys', file: PLANES_PAGE },
  planeForm: { text: 'Register a data plane', file: PLANE_FORM },
  registerPlane: { text: 'Register data plane', file: PLANE_FORM },
  registerPlaneTitle: { text: 'Register this data plane? Its ID and name cannot be changed, and its ID can never be used again.', file: PLANES },
  planeRegistered: { text: 'Data plane registered. It needs a certificate before it can connect.', file: PLANES },
  retire: { text: 'Retire', file: PLANE_TABLE },
  retireTitle: { text: 'Retire this data plane? Its heartbeats and its requests for work are refused from then on. A retired ID cannot come back.', file: PLANES },
  planeRetired: { text: 'Data plane retired. Its heartbeats and its requests for work are refused.', file: PLANES },
  planeActive: { text: 'Active', file: SETUP_LABELS },
  retiredState: { text: 'Retired', file: SETUP_LABELS },
} as const;
