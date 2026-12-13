import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';

// the marketplace page lists the pending listings (GET /v1/marketplace/listings?state=pending)
// instead of asking for their ids.
vi.mock('next/headers', () => ({ cookies: async () => ({ get: () => undefined }) }));
vi.mock('next/navigation', () => ({ redirect: () => { throw new Error('redirect'); }, usePathname: () => '/marketplace', useRouter: () => ({ refresh: () => undefined }) }));

import Marketplace from '../../app/marketplace/page';

const ORIGIN = 'http://cp.test:18080';
const PENDING = '018f6b2a-7c3e-7a11-9b4d-0000000000e1';
const APPROVED = '018f6b2a-7c3e-7a11-9b4d-0000000000e2';
const AGENT = '018f6b2a-7c3e-7a11-9b4d-0000000000a1';
const VERSION = '018f6b2a-7c3e-7a11-9b4d-0000000000b1';

const listing = (id: string, state: string) => ({ id, kind: 'agent', agent_id: AGENT, agent_version_id: VERSION, origin: 'hosted', control_mode: 'enforce',
  state, sbom_digest: null, components: [], created_at: '2026-10-15T10:00:00Z', approved_at: state === 'approved' ? '2026-10-15T11:00:00Z' : null });

beforeEach(() => {
  vi.stubEnv('APP_MODE', 'local');
  vi.stubEnv('APP_MOCK_AUTH', 'enabled');
  vi.stubEnv('CONTROL_API_ORIGIN', ORIGIN);
  vi.stubEnv('APP_LOCAL_TENANT_ID', '018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d');
  vi.stubEnv('APP_LOCAL_PRINCIPAL_ID', '018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e');
});
afterEach(() => { vi.unstubAllEnvs(); vi.unstubAllGlobals(); });

describe('marketplace pending listings', () => {
  it('reads and shows the pending list apart from the approved catalog', async () => {
    const asked: string[] = [];
    vi.stubGlobal('fetch', async (url: string) => {
      asked.push(url.replace(ORIGIN, ''));
      const body = url.endsWith('?state=pending') ? { items: [listing(PENDING, 'pending')] }
        : url.endsWith('/v1/marketplace/listings') ? { items: [listing(APPROVED, 'approved')] } : { items: [] };
      return new Response(JSON.stringify(body), { status: 200 });
    });
    const html = renderToStaticMarkup(await Marketplace({ searchParams: Promise.resolve({}) }));
    expect(asked).toContain('/v1/marketplace/listings');
    expect(asked).toContain('/v1/marketplace/listings?state=pending');
    const pending = html.slice(html.indexOf('Pending listings'));
    expect(pending).toContain(`/marketplace?id=${PENDING}`);
    expect(html.slice(0, html.indexOf('Pending listings'))).not.toContain(`id=${PENDING}`);
    expect(html).toContain(`/marketplace?id=${APPROVED}`);
  });

  it('says nothing is waiting when the pending list is empty', async () => {
    vi.stubGlobal('fetch', async () => new Response(JSON.stringify({ items: [] }), { status: 200 }));
    expect(renderToStaticMarkup(await Marketplace({ searchParams: Promise.resolve({}) }))).toContain('Nothing is waiting for approval.');
  });
});
