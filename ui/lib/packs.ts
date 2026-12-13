// the tenant's enabled pack ids for navigation, from GET /api/v1/packs (the
// route keeps its /api/v1/packs path, cmd/control-api/mount.go). Only ids are trusted: labels and hrefs
// in the body are ignored, and the UI owns every route (ui/lib/nav.ts). The call goes through
// the server transport, so the local preview identity or the session cookie decides the tenant.
import { serverTransport } from './api/transport';

const PACK_ID = /^[a-z][a-z0-9.-]{0,63}$/;

/** Sorted, de-duplicated ids of items with enabled === true and a well-formed pack_id; anything malformed is []. */
export function parsePacks(value: unknown): string[] {
  if (!value || typeof value !== 'object' || Array.isArray(value) || !('packs' in value) || !Array.isArray(value.packs)) return [];
  const ids = new Set<string>();
  for (const item of value.packs as unknown[]) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const { pack_id: id, enabled } = item as { pack_id?: unknown; enabled?: unknown };
    if (enabled === true && typeof id === 'string' && PACK_ID.test(id)) ids.add(id);
  }
  return [...ids].sort();
}

export type PacksResult = { status: 'ok'; packs: string[] } | { status: 'unauthorized' } | { status: 'unavailable' };

export async function getPacks(): Promise<PacksResult> {
  const transport = await serverTransport('admin');
  if (transport.status !== 'ok') return transport;
  try {
    const response = await fetch(`${transport.base}/api/v1/packs`, { cache: 'no-store', headers: transport.headers });
    if (response.status === 401) return { status: 'unauthorized' };
    if (!response.ok) return { status: 'unavailable' };
    return { status: 'ok', packs: parsePacks(await response.json()) };
  } catch {
    return { status: 'unavailable' };
  }
}
