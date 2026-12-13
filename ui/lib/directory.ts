// The people a governance form can name (auditor, grantor, grantee, sponsor).: the control API
// serves the tenant's principal directory (GET /v1/principals); useDirectory (lib/directory-client.ts)
// loads it and the pickers offer those people. DEMO_PEOPLE is the demo story's seeded people
// (deploy/local/demo/seed/story.json, users[]): it labels ids before the directory has loaded, supplies
// each known person's role (the directory carries none), and is the list when the directory cannot be read.
// Every picker also accepts any other principal id. The server validates every id it is given.

export type DirectoryPerson = { principalId: string; name: string; role: string };

export const DEMO_PEOPLE: readonly DirectoryPerson[] = [
  { principalId: '018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e', name: 'Avery Stone', role: 'admin' },
  { principalId: '018f6b2a-7c3e-7a11-9b4d-00000000d0a7', name: 'Priya Nair', role: 'admin' },
  { principalId: '018f6b2a-7c3e-7a11-9b4d-00000000d0a2', name: 'Olivia Park', role: 'operator' },
  { principalId: '018f6b2a-7c3e-7a11-9b4d-00000000d0a4', name: 'Sam Okafor', role: 'security-lead' },
  { principalId: '018f6b2a-7c3e-7a11-9b4d-00000000d0a6', name: 'Jordan Vale', role: 'auditor' },
  { principalId: '018f6b2a-7c3e-7a11-9b4d-00000000d0aa', name: 'Morgan Ellis', role: 'change-approver' },
  { principalId: '018f6b2a-7c3e-7a11-9b4d-00000000d0a5', name: 'Taylor Reed', role: 'agent-owner' },
];

/** "Avery Stone" for a known principal id, otherwise the short id. */
export function personLabel(principalId: string): string {
  const person = (loaded ?? []).find((p) => p.principalId === principalId.toLowerCase()) ?? DEMO_PEOPLE.find((p) => p.principalId === principalId.toLowerCase());
  if (person) return person.name;
  // Service principals (e.g. "system:hybrid-retention") are shown as they are.
  if (/^[a-z]+:[a-z0-9._-]{1,64}$/.test(principalId)) return principalId;
  return principalId.length > 12 ? `…${principalId.slice(-8)}` : principalId || '—';
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** A GET /v1/principals item as a person: the role of a known seeded person, otherwise none. Null for a malformed item. */
export function personFromDirectory(raw: unknown): DirectoryPerson | null {
  if (!raw || typeof raw !== 'object') return null;
  const { principal_id: id, user_name: userName, display_name: displayName } = raw as Record<string, unknown>;
  if (typeof id !== 'string' || !UUID.test(id)) return null;
  const name = [displayName, userName].find((v): v is string => typeof v === 'string' && v.trim() !== '' && v.length <= 256 && !/[\p{Cc}\p{Cf}]/u.test(v));
  const known = DEMO_PEOPLE.find((p) => p.principalId === id);
  return { principalId: id, name: name?.trim() ?? known?.name ?? `…${id.slice(-8)}`, role: known?.role ?? '' };
}

let loaded: readonly DirectoryPerson[] | null = null;

/** The tenant's people once the directory has loaded, otherwise null. */
export function loadedDirectory(): readonly DirectoryPerson[] | null { return loaded; }

/** Test hook: forget the loaded directory. */
export function resetDirectory(): void { loaded = null; }

/**
 * Reads the directory (at most five pages of 200) with a same-origin fetcher. A failed read, or an
 * empty or malformed answer, keeps the seeded list: the pickers never go empty because the read failed.
 */
export async function loadDirectory(fetcher: (path: string) => Promise<Response>): Promise<readonly DirectoryPerson[]> {
  const people: DirectoryPerson[] = [];
  let cursor = '';
  try {
    for (let page = 0; page < 5; page++) {
      const response = await fetcher(`/v1/principals?limit=200${cursor ? `&cursor=${cursor}` : ''}`);
      if (!response.ok) return loaded ?? DEMO_PEOPLE;
      const body = (await response.json()) as { items?: unknown; next_cursor?: unknown };
      if (!Array.isArray(body.items)) return loaded ?? DEMO_PEOPLE;
      for (const item of body.items) {
        const person = personFromDirectory(item);
        if (person) people.push(person);
      }
      if (typeof body.next_cursor !== 'string' || !UUID.test(body.next_cursor)) break;
      cursor = body.next_cursor;
    }
  } catch {
    return loaded ?? DEMO_PEOPLE;
  }
  if (people.length === 0) return loaded ?? DEMO_PEOPLE;
  loaded = people;
  return people;
}
