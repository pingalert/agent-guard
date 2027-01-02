import { type TrustedIssuerView, createChangeRequest } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';

export const ISSUERS_PATH = '/setup/trusted-issuers';
export const NEW_ISSUER_PATH = '/setup/trusted-issuers/new';
export const MANAGE_CAPABILITY = 'entitlement.manage';
export const WAITING_PATH = '/govern/change-requests?state=pending&kind=trusted_issuer';
export const MAX_ISSUERS = 10;
export const MAX_SUBJECTS = 32;

export const INTRO_TEXT = 'A trusted issuer is an identity provider of yours. Its tokens let the agents you name call tools without a platform certificate.';
export const GATEWAY_TEXT = 'The gateway picks up a change within about 30 seconds of it being applied, and only if your operator has turned trusted issuers on there. The console cannot tell whether they have.';
export const TWO_PEOPLE_TEXT = 'An issuer is added, changed or removed only after a change approver approves the request.';
export const APPROVALS_OFF_TEXT = 'Approvals are turned off here, so issuers cannot be added, changed or removed: they need the packs agp.identity and exec.temporal. Ask your operator to turn them on.';
export const FULL_TEXT = 'Your organisation has 10 trusted issuers, the most it can have. Remove one to make room for another.';
export const AGENTS_UNREAD_TEXT = 'The agents could not be read, so there is nobody to map a subject to. Reload the page to try again.';
export const NO_AGENTS_TEXT = 'There are no agents yet. Add an agent first.';
export const IDS_TEXT = 'The agents could not be read, so their IDs are shown.';
export const NO_AGENT_TEXT = 'No agent has this ID now, so the gateway refuses this subject.';
export const WAITING_TEXT = 'A change to this issuer is already waiting for approval. Once it is applied, another change based on what is shown here can no longer apply.';
export const UNCHECKED_TEXT = 'The console could not check whether a change is already waiting.';
export const UNREAD_TEXT = 'This issuer could not be read, so it cannot be changed or removed right now.';
export const FOUND_TEXT = 'This may not have gone through, but a new request about this issuer is now waiting for approval. Open it to check that it is yours before you send another.';

export const POWER_TEXT = 'Once this is approved, anyone who holds a token of this issuer with one of these subjects can call tools as the agent beside it, without a platform certificate.';
export const NAME_HINT = 'Up to 63 lower-case letters, digits and hyphens, such as github-ci. It cannot be changed later.';
export const ISSUER_HINT = 'The https address in the iss claim of its tokens, exactly as it stands there.';
export const AUDIENCE_HINT = "The one audience its tokens carry. Where you choose the audience, as with GitHub Actions, use this organisation's own. Otherwise enter the one your identity provider sets, such as an Entra application ID.";
export const KEYS_HINT = 'The https address of its public signing keys (JWKS), on a public host. The gateway reaches port 443 only, unless your operator has opened another.';
export const LIFETIME_HINT = '60 to 7,200 seconds. The gateway refuses a token that lives longer. Keep it short: a stolen token can be used until it expires, unless your operator has set the gateway to take each token only once.';
export const SUBJECTS_HINT = 'The sub claim of a token, exactly as the issuer writes it, and the agent it stands for. Up to 32.';
export const GITHUB_TEXT = 'GitHub signs tokens for every GitHub customer. A subject that does not start with repo:<owner>/<repository>: can match a workflow that is not yours.';

export const ADD_TITLE = 'Send this issuer for approval? A request cannot be withdrawn.';
export const CHANGE_TITLE = 'Send this change for approval? It replaces the whole registration, and a request cannot be withdrawn.';
export const REMOVE_TITLE = 'Ask for this issuer to be removed? A request cannot be withdrawn.';
export const REMOVE_TEXT = 'Once the removal is approved and applied, the gateway stops taking its tokens within about 30 seconds. Until then nothing changes.';
export const SENT_TEXT = 'Sent for approval. Nothing changes until a change approver approves it.';
export const SAME_TEXT = 'Nothing to send: these are already the values.';
export const ADD_REFUSED_TEXT = 'Nothing was sent, and the API does not say why. The name may have been registered since you opened this page, the issuer and audience may already be registered, here or by another organisation, an agent may have been deleted, or your organisation may already have 10 issuers. Reload to check against the latest. What you entered stays.';
export const CHANGE_REFUSED_TEXT = 'Nothing was sent, and the API does not say why. Someone may have changed or removed this issuer since you opened this form, its issuer and audience may already be registered, here or by another organisation, or an agent may have been deleted. Reload to see it as it is now; your changes here will be lost.';
export const MOVED_TEXT = 'Someone else changed this issuer while you were editing. Reload to see it as it is now; your changes here will be lost.';
export const REMOVE_REFUSED_TEXT = 'Nothing was sent: someone changed or removed this issuer since you opened this page. Reload to see it as it is now.';
export const MAKER_REFUSED_TEXT = 'The approval rules of your organisation do not let your role request this change.';
export const NOT_ACCEPTED_TEXT = 'The API did not accept these values. Check them and try again.';
export const RETRY_TEXT = 'No answer came back, so this may or may not have gone through. Try again before you leave this page: the same request then counts only once.';
export const RATE_TEXT = 'Too many requests at once. Wait a moment, then try again.';

export const NAME_PROBLEM = 'Use 1 to 63 lower-case letters, digits and hyphens, starting with a letter or digit.';
export const RESERVED_PROBLEM = 'Choose another name: the console uses the word new for this page.';
export const TAKEN_PROBLEM = 'An issuer with this name is already registered. Open it to change it, or choose another name.';
export const AUDIENCE_PROBLEM = 'Use 1 to 256 characters with no spaces or accented letters.';
export const LIFETIME_PROBLEM = 'Enter a whole number of seconds from 60 to 7200.';
export const SUBJECT_PROBLEM = 'Enter the subject, up to 256 characters, with no hidden characters and no space at either end.';
export const REPEATED_PROBLEM = 'This subject is already in the list. Each subject stands for one agent.';
export const AGENT_PROBLEM = 'Choose an agent. One that was deleted cannot be kept.';
export const CREDENTIAL_PROBLEM = 'That looks like a token or a key, so it was cleared and not sent.';

const NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;
// What the API refuses as an audience or a subject: a token or a key pasted in its place.
const CREDENTIAL = /-----BEGIN|bearer\s|ghp_|gho_|github_pat_|sk[_-]live|AKIA[0-9A-Z]{8}|xox[baprs]-|eyJ[A-Za-z0-9_-]{10,}\./i;
// The same shapes for a field the API does not check. The three that also end or start ordinary words count only where a word starts: helpdesk-live is a name.
const PASTED = /-----BEGIN|bearer\s|ghp_|gho_|github_pat_|xox[baprs]-|(?:^|[^a-z0-9])(?:sk[_-]live|AKIA[0-9A-Z]{8}|eyJ[A-Za-z0-9_-]{10,}\.)/i;
const HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}]/u;
const GITHUB = 'https://token.actions.githubusercontent.com';

type Fields = Record<string, unknown>;
const record = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);
const filled = (value: unknown): value is string => typeof value === 'string' && value !== '';
const time = (value: unknown): value is string => typeof value === 'string' && Number.isFinite(Date.parse(value));
const whole = (value: unknown): value is number => typeof value === 'number' && Number.isInteger(value) && value >= 1;
const bytes = (text: string): number => new TextEncoder().encode(text).length;

/** Whether a value looks like a token or a key that was pasted into a field the API would take it in. */
export const looksPasted = (value: string): boolean => PASTED.test(value);

/** Whether the API takes this as an issuer's name. A page checks it before any read. */
export const isIssuerName = (value: string): boolean => NAME.test(value);
/** The page of an issuer, or null for one named new: that address is the form for another issuer. */
export const issuerHref = (name: string): string | null => (name === 'new' ? null : `${ISSUERS_PATH}/${encodeURIComponent(name)}`);
// Not change-requests.ts: it reaches a server action, and these forms run in the browser.
export const requestHref = (id: string): string => `/govern/change-requests/${encodeURIComponent(id)}`;
export const ownAudience = (tenantId: string): string => `tool-gw:${tenantId}`;

// Reads.

export function readIssuer(item: unknown): TrustedIssuerView | null {
  if (!record(item) || ![item.id, item.name, item.issuer, item.audience, item.jwks_uri, item.agent_claim, item.change_request_id].every(filled)
    || !whole(item.max_lifetime_seconds) || !whole(item.revision) || !record(item.subjects) || !Object.values(item.subjects).every(filled)
    || !time(item.created_at) || !time(item.updated_at)) return null;
  return item as TrustedIssuerView;
}

/** A list's items, each read whole. One item that does not read makes the list null, never a shorter list. */
export function readAll<T>(items: unknown, read: (item: unknown) => T | null): T[] | null {
  if (!Array.isArray(items)) return null;
  const rows = items.map(read);
  return rows.some(row => row === null) ? null : rows as T[];
}

export type AgentOption = { id: string; name: string };

const readAgent = (item: unknown): AgentOption | null => (record(item) && filled(item.id) && filled(item.name) ? { id: item.id, name: item.name } : null);

/** The agents a subject can stand for, or null when the list does not read. Two with one name also show their IDs. */
export function agentOptions(items: unknown): AgentOption[] | null {
  const agents = readAll(items, readAgent);
  return agents === null ? null : agents.map(({ id, name }) => ({ id, name: agents.filter(other => other.name === name).length > 1 ? `${name} (${id})` : name }));
}

/** An agent's name, or its ID when the console knows none. */
export const agentName = (agents: readonly AgentOption[] | null, id: string): string => agents?.find(agent => agent.id === id)?.name ?? id;

/** Why no subject can be given an agent, or null when it can. */
export const agentsBlock = (agents: readonly AgentOption[] | null): string | null => (agents === null ? AGENTS_UNREAD_TEXT : agents.length === 0 ? NO_AGENTS_TEXT : null);

// The API gives the oldest 200 requests and no way to ask for more.
const MOST_REQUESTS = 200;

/** The unexpired requests about one issuer among the pending ones. `whole` is false when there may be more than the API gave. */
export type Waiting = { ids: readonly string[]; whole: boolean };

/** Reads them, or null when the list does not read. */
export function readWaiting(items: unknown, name: string, now: Date): Waiting | null {
  if (!Array.isArray(items)) return null;
  const about = items.filter(item => record(item) && filled(item.id) && item.state === 'pending' && Date.parse(String(item.expires_at)) > now.getTime()
    && record(item.payload) && item.payload.name === name);
  return { ids: about.map(item => item.id), whole: items.length < MOST_REQUESTS };
}

/** A request that is there now and was not when a change was sent, or null. Nothing counts as new when either list did not read. */
export const newSince = (before: Waiting | null, now: Waiting | null): string | null =>
  (before?.whole && now ? now.ids.find(id => !before.ids.includes(id)) ?? null : null);

// The form.

export type SubjectRow = { key: number; subject: string; agent: string };
export type IssuerInput = { name: string; issuer: string; audience: string; keys: string; lifetime: string; rows: SubjectRow[] };
export type Problems = Readonly<Record<string, string>>;

export function inputOf(issuer: TrustedIssuerView | null): IssuerInput {
  if (issuer === null) return { name: '', issuer: '', audience: '', keys: '', lifetime: '900', rows: [{ key: 0, subject: '', agent: '' }] };
  return { name: issuer.name, issuer: issuer.issuer, audience: issuer.audience, keys: issuer.jwks_uri, lifetime: String(issuer.max_lifetime_seconds),
    rows: Object.entries(issuer.subjects).map(([subject, agent], key) => ({ key, subject, agent })) };
}

/** Whether two inputs hold the same values. A row's key only tells rows apart on screen. */
export function sameInput(a: IssuerInput, b: IssuerInput): boolean {
  const values = (input: IssuerInput) => JSON.stringify({ ...input, rows: input.rows.map(row => [row.subject, row.agent]) });
  return values(a) === values(b);
}

export function withRow(rows: readonly SubjectRow[]): SubjectRow[] {
  return [...rows, { key: Math.max(-1, ...rows.map(row => row.key)) + 1, subject: '', agent: '' }];
}

/** Which registration a form was opened on. A name that was removed and registered again starts at revision 1 again, so the ID counts too. */
export const stampOf = (issuer: Pick<TrustedIssuerView, 'id' | 'revision'> | null): string => (issuer === null ? '' : `${issuer.id}:${issuer.revision}`);

type AddressProblem = 'empty' | 'https' | 'characters' | 'too_long' | 'host' | 'private';
const ADDRESS_PROBLEM_TEXT: Readonly<Record<AddressProblem, string>> = {
  empty: 'Enter the address.',
  https: 'The address must start with https://.',
  characters: 'The address cannot have a space, a ?, a #, an @, a backslash, a stray % or an accented letter.',
  too_long: 'This address is longer than the API accepts.',
  host: 'The host or the port is not valid.',
  private: 'Use the name of a public host. The gateway never fetches keys from an IP address or from localhost.',
};

function addressProblem(value: string, most: number, fetched: boolean): AddressProblem | null {
  if (value === '') return 'empty';
  if (!value.startsWith('https://')) return 'https';
  if (/[^!-~]|[?#@\\]|%(?![0-9a-f]{2})/i.test(value)) return 'characters';
  if (value.length > most) return 'too_long';
  if (!/^https:\/\/[^/]/.test(value) || !URL.canParse(value)) return 'host';
  const host = new URL(value).hostname;
  return fetched && /^\[|^[\d.]+$|^(?:.+\.)?localhost\.?$/.test(host) ? 'private' : null;
}

/** Whether a subject of GitHub's shared issuer could belong to another GitHub customer. */
export function looseGitHub(input: IssuerInput): boolean {
  const issuer = input.issuer.trim();
  return (issuer === GITHUB || issuer.startsWith(`${GITHUB}/`)) && input.rows.some(row => row.subject !== '' && !/^repo:[^/:]+\/[^/:]+:/.test(row.subject));
}

/** What the form checks a new or changed issuer against. `taken` is the registered names for a new issuer, or null for a change. */
export type IssuerContext = { tenantId: string; taken: readonly string[] | null; agents: readonly AgentOption[] };

function nameProblem(name: string, taken: readonly string[]): string | null {
  if (!NAME.test(name)) return NAME_PROBLEM;
  if (name === 'new') return RESERVED_PROBLEM;
  return taken.includes(name) ? TAKEN_PROBLEM : null;
}

function audienceProblem(audience: string, tenantId: string): string | null {
  if (!/^[!-~]{1,256}$/.test(audience)) return AUDIENCE_PROBLEM;
  return audience.startsWith('tool-gw:') && audience !== ownAudience(tenantId) ? `An audience that starts with tool-gw: must be this organisation's own, ${ownAudience(tenantId)}.` : null;
}

function subjectProblem(subject: string, rows: readonly SubjectRow[]): string | null {
  if (subject === '' || bytes(subject) > 256 || HIDDEN.test(subject) || subject !== subject.trim()) return SUBJECT_PROBLEM;
  return rows.filter(row => row.subject === subject).length > 1 ? REPEATED_PROBLEM : null;
}

const lifetimeProblem = (lifetime: string): string | null =>
  (!/^[1-9]\d{1,3}$/.test(lifetime) || Number(lifetime) < 60 || Number(lifetime) > 7200 ? LIFETIME_PROBLEM : null);

/** Why the API would refuse these values, by field. A field that holds a token or a key says so first. */
export function issuerProblems(input: IssuerInput, context: IssuerContext): Problems {
  const issuer = addressProblem(input.issuer.trim(), 512, false);
  const keys = addressProblem(input.keys.trim(), 2048, true);
  type Check = [field: string, credential: boolean, problem: string | null];
  const texts: Check[] = [
    // A change has no field for the name.
    ...(context.taken === null ? [] : [['name', looksPasted(input.name), nameProblem(input.name.trim(), context.taken)] satisfies Check]),
    ['issuer', looksPasted(input.issuer), issuer && ADDRESS_PROBLEM_TEXT[issuer]],
    ['audience', CREDENTIAL.test(input.audience), audienceProblem(input.audience.trim(), context.tenantId)],
    ['jwks_uri', looksPasted(input.keys), keys && ADDRESS_PROBLEM_TEXT[keys]],
    ['max_lifetime_seconds', CREDENTIAL.test(input.lifetime), lifetimeProblem(input.lifetime.trim())],
    ...input.rows.map((row): Check => [`subject-${row.key}`, CREDENTIAL.test(row.subject), subjectProblem(row.subject, input.rows)]),
  ];
  const found: Record<string, string> = {};
  for (const [field, credential, problem] of texts) {
    if (credential) found[field] = CREDENTIAL_PROBLEM;
    else if (problem !== null) found[field] = problem;
  }
  for (const row of input.rows) if (!context.agents.some(agent => agent.id === row.agent)) found[`agent-${row.key}`] = AGENT_PROBLEM;
  return found;
}

/** The input without any value that issuerProblems takes for a token or a key. A change keeps its name: nobody typed it. */
export function withoutCredentials(input: IssuerInput, added: boolean): IssuerInput {
  const own = (value: string): string => (looksPasted(value) ? '' : value);
  const safe = (value: string): string => (CREDENTIAL.test(value) ? '' : value);
  return { name: added ? own(input.name) : input.name, issuer: own(input.issuer), audience: safe(input.audience), keys: own(input.keys), lifetime: safe(input.lifetime),
    rows: input.rows.map(row => ({ ...row, subject: safe(row.subject) })) };
}

// Changes. Each is a request that a change approver decides; nothing here writes an issuer.

export type IssuerChange = { kind: 'trusted_issuer'; payload: Record<string, unknown> & { name: string; base_revision: number } };

/** Adds an issuer (base revision 0: the name must not be registered) or replaces the one at `baseRevision`. */
export function putChange(input: IssuerInput, baseRevision: number): IssuerChange {
  return { kind: 'trusted_issuer', payload: {
    action: 'put', name: input.name.trim(), issuer: input.issuer.trim(), audience: input.audience.trim(), jwks_uri: input.keys.trim(), agent_claim: 'sub',
    max_lifetime_seconds: Number(input.lifetime), subjects: Object.fromEntries(input.rows.map(row => [row.subject, row.agent])), base_revision: baseRevision,
  } };
}

export const removeChange = (name: string, baseRevision: number): IssuerChange => ({ kind: 'trusted_issuer', payload: { action: 'remove', name, base_revision: baseRevision } });

export type Failed = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
export type ChangeResult = { kind: 'sent'; id: string } | { kind: 'found'; id: string } | { kind: 'same' } | { kind: 'stale' } | { kind: 'maker_refused' } | { kind: 'off' } | { kind: 'failed'; outcome: Failed };

/** Whether no answer came back: only then does the next try repeat its key. */
export const unanswered = (result: { kind: string; outcome?: Failed }): boolean => result.kind === 'failed' && result.outcome?.kind === 'retry';
export const signedOut = (result: { kind: string; outcome?: Failed }): boolean => result.kind === 'failed' && result.outcome?.kind === 'unauthenticated';

/** Files one request, sent once: a second click after no answer sends the same key, which the API answers with the first request. */
export async function requestChange(change: IssuerChange, key: string): Promise<ChangeResult> {
  const outcome = await mutate(createChangeRequest, {}, change, { retry: false, idempotencyKey: key });
  if (outcome.kind === 'ok') return filled(outcome.data?.id) ? { kind: 'sent', id: outcome.data.id } : { kind: 'failed', outcome: { kind: 'retry' } };
  if (outcome.kind === 'conflict' && outcome.reason === 'trusted_issuer_not_applicable') return { kind: 'stale' };
  if (outcome.kind === 'forbidden' && outcome.reason === 'conflicting_roles') return { kind: 'maker_refused' };
  if (outcome.kind === 'not_found') return { kind: 'off' };
  return { kind: 'failed', outcome };
}
