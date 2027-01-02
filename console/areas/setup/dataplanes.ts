import { type DataPlaneView, registerDataPlane, retireDataPlane } from '../../lib/api/calls';
import type { ApiOutcome } from '../../lib/api/errors';
import { mutate } from '../../lib/api/mutate';
import { CREDENTIAL_PROBLEM, type Failed, type Problems, looksPasted } from './issuers';

export const DATA_PLANES_PATH = '/setup/data-planes';
/** The licence feature every data plane route needs. */
export const DATA_PLANE_FEATURE = 'hybrid.data_planes';

export const DATA_PLANES_TEXT = 'A data plane is an installation your organisation runs in its own cluster. It reports here with a certificate, never with a password or a token.';
export const REPORTED_TEXT = 'The policy bundle and the kill snapshot are the digests a data plane sent with its last heartbeat. The console cannot tell which policy version a bundle holds.';
export const REGISTER_TEXT = 'Registering only records an ID and a name. Nothing is installed, and no secret is made.';
export const ID_HINT = 'Up to 128 letters, digits, full stops, underscores and hyphens, such as eu-west-1. It must be the ID the data plane is installed with.';
export const NAME_HINT = 'What people call it, up to 128 characters.';
export const ID_PROBLEM = 'Use 1 to 128 letters, digits, full stops, underscores and hyphens, but not . or .. alone.';
export const NAME_PROBLEM = 'Use 1 to 128 characters, with no tabs or line breaks.';
export const HIDDEN_PROBLEM = 'This name has a hidden character, such as a zero-width space, a joined emoji or a mark that changes the direction of the text. Type it again without one.';
export const REGISTER_TITLE = 'Register this data plane? Its ID and name cannot be changed, and its ID can never be used again.';
export const REGISTERED_TEXT = 'Data plane registered. It needs a certificate before it can connect.';
export const CERTIFICATE_TEXT = 'Ask your operator to issue its client certificate and to install the data plane with it. The certificate must name exactly this organisation and this data plane:';
export const GUIDE_TEXT = 'The operator guide has the steps in "Hybrid Split: Attach, Rotate, Disconnect", under "Attach cluster". Until the first heartbeat arrives, the table says None yet.';
export const TAKEN_TEXT = 'This ID is already registered. It may belong to a retired data plane, whose ID can never be used again. Choose another.';
export const RETIRE_TITLE = 'Retire this data plane? Its heartbeats and its requests for work are refused from then on. A retired ID cannot come back.';
export const RETIRED_TEXT = 'Data plane retired. Its heartbeats and its requests for work are refused.';
export const CERTIFICATE_LEFT_TEXT = 'Its certificate still works for reading policy bundles and kill snapshots. Ask your operator to revoke the certificate and uninstall the data plane.';
export const GONE_TEXT = 'The data plane was not found, so nothing was done.';

const ID = /^[A-Za-z0-9._-]{1,128}$/;
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
// The API takes these, but a name of them shows blank or reordered, and it can never be changed.
const HIDDEN = /[\p{Cf}\p{Zl}\p{Zp}]/u;

/** A data plane's ID as the API takes it. The cursor of a page is the last ID on the page before, so it follows the same rule. */
export const isPlaneId = (value: string): boolean => ID.test(value) && value !== '.' && value !== '..';

type Fields = Record<string, unknown>;
const record = (value: unknown): value is Fields => typeof value === 'object' && value !== null && !Array.isArray(value);
const filled = (value: unknown): value is string => typeof value === 'string' && value !== '';
const filledOrNull = (value: unknown): boolean => value === null || filled(value);

export function readPlane(item: unknown): DataPlaneView | null {
  if (!record(item) || !filled(item.dataplane_id) || !filled(item.display_name) || !filled(item.state) || typeof item.stale !== 'boolean'
    || !(item.last_heartbeat_at === null || (filled(item.last_heartbeat_at) && Number.isFinite(Date.parse(item.last_heartbeat_at))))
    || !filledOrNull(item.bundle_digest) || !filledOrNull(item.kill_snapshot_digest)) return null;
  return item as DataPlaneView;
}

/** The policy in force, as words: a version number, the platform's own policy, or that it could not be read. */
export function policyText(outcome: ApiOutcome<{ source: string; version: { version: number } | null }>): string {
  if (outcome.kind !== 'ok') return 'Could not be read';
  if (outcome.data?.source === 'platform_default') return "None: the platform's own policy applies";
  const version = outcome.data?.source === 'tenant' ? outcome.data.version?.version : undefined;
  return Number.isInteger(version) ? `Version ${version}` : 'Could not be read';
}

// Writes. Each takes the caller's key, so a second click after no answer lands on the first one's record.

export type PlaneInput = { dataplane_id: string; display_name: string };

function nameProblem(name: string): string | null {
  const length = [...name].length;
  if (length < 1 || length > 128 || CONTROL.test(name)) return NAME_PROBLEM;
  return HIDDEN.test(name) ? HIDDEN_PROBLEM : null;
}

/** Why these values cannot be registered, by field. The API stores a token or a key it is given for good, so a field that holds one says so first. */
export function planeProblems(input: PlaneInput): Problems {
  const id = looksPasted(input.dataplane_id) ? CREDENTIAL_PROBLEM : isPlaneId(input.dataplane_id) ? null : ID_PROBLEM;
  const name = looksPasted(input.display_name) ? CREDENTIAL_PROBLEM : nameProblem(input.display_name);
  return { ...(id === null ? {} : { dataplane_id: id }), ...(name === null ? {} : { display_name: name }) };
}

export type RegisterResult = { kind: 'registered'; id: string } | { kind: 'taken' } | { kind: 'failed'; outcome: Failed };

export async function registerPlane(input: PlaneInput, key: string): Promise<RegisterResult> {
  const outcome = await mutate(registerDataPlane, {}, input, { idempotencyKey: key });
  if (outcome.kind === 'ok') return readPlane(outcome.data) === null ? { kind: 'failed', outcome: { kind: 'retry' } } : { kind: 'registered', id: input.dataplane_id };
  return outcome.kind === 'conflict' ? { kind: 'taken' } : { kind: 'failed', outcome };
}

export type RetireResult = { kind: 'retired' } | { kind: 'gone' } | { kind: 'failed'; outcome: Failed };

export async function retirePlane(id: string, key: string): Promise<RetireResult> {
  const outcome = await mutate(retireDataPlane, { id }, undefined, { idempotencyKey: key });
  if (outcome.kind === 'ok') return outcome.data?.state === 'retired' ? { kind: 'retired' } : { kind: 'failed', outcome: { kind: 'retry' } };
  return outcome.kind === 'not_found' ? { kind: 'gone' } : { kind: 'failed', outcome };
}
