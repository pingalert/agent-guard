import { type CloneView, type ListingView, marketplaceApprove, marketplaceClone } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import type { ConsoleSession } from '../../lib/session/session';

export const MARKETPLACE_PATH = '/govern/marketplace';
export const LISTING_VIEWS = { view: ['pending'] } as const;
export const READ_CAPABILITY = 'agent.manage';
export const APPROVE_CAPABILITY = 'marketplace.approve';
export const STATEMENT_LIMIT = 65536;

export const KIND_TEXT: Readonly<Record<string, string>> = { agent: 'Agent', composite: 'Composite' };
export const CONTROL_TEXT: Readonly<Record<string, string>> = { observe: 'Observe', enforce: 'Enforce' };
export const NO_SBOM_TEXT = 'No SBOM. This listing can never be approved.';
export const NOT_SIGNED_TEXT = 'Not signed yet';
export const NOT_APPROVED_TEXT = 'Not yet';
export const STATEMENT_CUT_TEXT = 'The signed statement is longer than 64 KiB, so only its start is shown.';
export const STATEMENT_HINT = 'Sign these exact bytes with cosign sign-blob, then paste the signature and the key ID below. Leave both empty only to see why an unsigned listing cannot be approved.';
export const APPROVED_TEXT = 'Approved. The listing is now in the catalogue.';
export const APPROVE_REFUSED_TEXT = 'The listing was not approved. It may be unsigned or have no SBOM, the key may not be trusted, the signature may not match the signed statement, or it may no longer be waiting. Check the signature and key ID, reload, and try again.';
export const CLONE_REFUSED_TEXT = 'This listing cannot be cloned. Only an approved listing can be, and never a discovered agent.';
export const CLONED_TEXT = 'Cloned. The new agent pins the listed version.';
export const NO_PEOPLE_TEXT = 'There is no one to choose as sponsor. People come from your identity provider.';
export const EMPTY_CATALOGUE_TEXT = 'No approved listings yet';
export const EMPTY_PENDING_TEXT = 'No listings waiting for approval';

const SIGNATURE = /^[A-Za-z0-9+/]+={0,2}$/;
const KEY_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export type Failed = Exclude<ApiOutcome<never>, { kind: 'ok' }>;
export type ApproveResult = { kind: 'approved' } | { kind: 'refused' } | { kind: 'invalid' } | { kind: 'failed'; outcome: Failed };
export type CloneResult = { kind: 'cloned'; agentId: string; href: string } | { kind: 'refused' } | { kind: 'invalid' } | { kind: 'failed'; outcome: Failed };

const holds = (session: ConsoleSession, capability: string): boolean => session.capabilities.includes(capability);

export function listingHref(id: string): string {
  return `${MARKETPLACE_PATH}/${encodeURIComponent(id)}`;
}

export function agentHref(id: string): string {
  return `/operate/agents/${encodeURIComponent(id)}`;
}

export function canApprove(session: ConsoleSession, listing: Pick<ListingView, 'state'>): boolean {
  return holds(session, APPROVE_CAPABILITY) && listing.state === 'pending';
}

export function canClone(session: ConsoleSession, listing: Pick<ListingView, 'state'>): boolean {
  return holds(session, READ_CAPABILITY) && listing.state === 'approved';
}

/** The signed statement as shown: cut at 64 KiB, with a flag for the note. */
export function statementOf(text: string): { text: string; cut: boolean } {
  return text.length > STATEMENT_LIMIT ? { text: text.slice(0, STATEMENT_LIMIT), cut: true } : { text, cut: false };
}

/** Both the signature and the key ID, or neither, as the API requires; a given value must have the API's shape. */
export function approveProblems(signature: string, keyId: string): ('signature' | 'signing_key_id')[] {
  const problems: ('signature' | 'signing_key_id')[] = [];
  if (signature === '' && keyId === '') return problems;
  if (signature === '' || signature.length > 1024 || signature.length % 4 !== 0 || !SIGNATURE.test(signature)) problems.push('signature');
  if (!KEY_ID.test(keyId)) problems.push('signing_key_id');
  return problems;
}

export async function approveListing(id: string, signature: string | null, keyId: string | null, key: string): Promise<ApproveResult> {
  if (approveProblems(signature ?? '', keyId ?? '').length > 0) return { kind: 'invalid' };
  const body = signature === null || keyId === null ? {} : { signature, signing_key_id: keyId };
  const outcome = await mutate(marketplaceApprove, { id }, body, { idempotencyKey: key });
  if (outcome.kind === 'ok') return { kind: 'approved' };
  if (outcome.kind === 'conflict') return { kind: 'refused' };
  return { kind: 'failed', outcome };
}

export function cloneProblems(name: string, sponsorId: string): ('name' | 'sponsor')[] {
  const problems: ('name' | 'sponsor')[] = [];
  const length = [...name.trim()].length;
  if (length < 1 || length > 256) problems.push('name');
  if (!UUID_V7.test(sponsorId)) problems.push('sponsor');
  return problems;
}

/** Clones an approved listing into a new agent and links to it. */
export async function cloneListing(id: string, name: string, sponsorId: string, key: string): Promise<CloneResult> {
  if (cloneProblems(name, sponsorId).length > 0) return { kind: 'invalid' };
  const outcome = await mutate(marketplaceClone, { id }, { name: name.trim(), sponsor_principal_id: sponsorId }, { idempotencyKey: key });
  if (outcome.kind === 'ok') return readClone(outcome.data);
  if (outcome.kind === 'conflict') return { kind: 'refused' };
  return { kind: 'failed', outcome };
}

function readClone(data: CloneView | null): CloneResult {
  if (typeof data?.agent_id !== 'string' || data.agent_id === '') return { kind: 'failed', outcome: { kind: 'retry' } };
  return { kind: 'cloned', agentId: data.agent_id, href: agentHref(data.agent_id) };
}

function failedText(outcome: Failed, capability: string): string {
  switch (outcome.kind) {
    case 'forbidden': return `You do not have permission to do this. This needs ${capability}.`;
    case 'unauthenticated': return 'Your session has ended. Sign in again.';
    case 'not_found': return 'This listing no longer exists.';
    case 'field': return 'The server did not accept these values. Check them and try again.';
    default: return 'It may not have gone through. Reload to check before you try again.';
  }
}

export function approveText(result: ApproveResult): string {
  switch (result.kind) {
    case 'approved': return APPROVED_TEXT;
    case 'refused': return APPROVE_REFUSED_TEXT;
    case 'invalid': return 'Some values need attention.';
    case 'failed': return failedText(result.outcome, APPROVE_CAPABILITY);
  }
}

export function cloneText(result: CloneResult): string {
  switch (result.kind) {
    case 'cloned': return CLONED_TEXT;
    case 'refused': return CLONE_REFUSED_TEXT;
    case 'invalid': return 'Some values need attention.';
    case 'failed': return failedText(result.outcome, READ_CAPABILITY);
  }
}

const record = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

export function readListing(item: unknown): ListingView | null {
  if (!record(item) || ![item.id, item.agent_id, item.agent_version_id, item.artifact_digest, item.config_digest]
    .every(value => typeof value === 'string' && value !== '')) return null;
  if (item.state !== 'pending' && item.state !== 'approved') return null;
  if (typeof item.signed_statement !== 'string' || typeof item.created_at !== 'string' || !Array.isArray(item.components)) return null;
  return item as ListingView;
}

export function readListings(items: unknown): ListingView[] | null {
  if (!Array.isArray(items)) return null;
  const rows: ListingView[] = [];
  for (const item of items) {
    const row = readListing(item);
    if (row === null) return null;
    rows.push(row);
  }
  return rows;
}
