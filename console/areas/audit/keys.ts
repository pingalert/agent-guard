import type { PublicKeyView } from '../../lib/api/calls';
import { type Badge, badgeOf } from '../operate/labels';

export const KEYS_PATH = '/audit/keys';
export const KEYS_TITLE = 'Verdict keys';
export const KEYS_CAPABILITY = 'audit.read';
export const SIGNING_UNAVAILABLE = 'verdict_signing_unavailable';
export const KEYS_INTRO = 'Policy decisions and compliance reports are signed with these keys. Give the public key to anyone who checks a signature outside the console.';
export const SIGNING_UNAVAILABLE_TITLE = 'Verdict signing is not set up';
export const SIGNING_UNAVAILABLE_TEXT = 'This installation has no verdict signing key, so policy decisions and compliance reports are not signed. An administrator sets one up in the platform configuration.';
export const NO_END_TEXT = 'No end date';

export const KEY_STATUS: Readonly<Record<string, Badge>> = {
  active: { status: 'allowed', label: 'Active' },
  retired: { status: 'pending', label: 'Retired' },
};

export const ALGORITHM_TEXT: Readonly<Record<string, string>> = { ed25519: 'Ed25519' };

export type KeyRow = { keyId: string; publicKey: string; status: Badge; notAfter: string | null; scope: 'This organisation' | 'Platform'; current: boolean };

/** The keyring, in the API's order (the current key first): a key with no tenant is the platform's. */
export function keyRows(v: PublicKeyView): KeyRow[] {
  return v.keys.map(key => ({
    keyId: key.key_id, publicKey: key.public_key, status: badgeOf(KEY_STATUS, key.status), notAfter: key.not_after,
    scope: key.tenant_id === null ? 'Platform' : 'This organisation', current: key.key_id === v.key_id,
  }));
}

/** Whether a read is a public key with a keyring the page can show. */
export function isKeyView(value: unknown): value is PublicKeyView {
  if (typeof value !== 'object' || value === null) return false;
  const view = value as Record<string, unknown>;
  return typeof view.algorithm === 'string' && typeof view.key_id === 'string' && typeof view.public_key === 'string' && Array.isArray(view.keys)
    && view.keys.every(key => typeof key === 'object' && key !== null && typeof key.key_id === 'string' && typeof key.public_key === 'string'
      && typeof key.status === 'string' && (key.tenant_id === null || typeof key.tenant_id === 'string') && (key.not_after === null || typeof key.not_after === 'string'));
}
