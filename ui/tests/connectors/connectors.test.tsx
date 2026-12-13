import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';

vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: () => undefined }), notFound: () => { throw new Error('NEXT_NOT_FOUND'); }, redirect: (to: string) => { throw new Error(`REDIRECT ${to}`); } }));

import {
  buildCreateBody, connectorFailure, createConnector, deleteConnector, parseConnectors, setConnectorEnabled, syncConnector, LICENCE_COPY,
  type CreateForm,
} from '../../lib/api/connectors';
import { ConnectorsPanel, SyncResultView } from '../../components/agents/ConnectorsPanel';
import Connectors from '../../app/agents/connectors/page';
import { NAV_ROUTES } from '../../lib/nav';

const base: CreateForm = { kind: 'http_inventory', name: 'n', authRef: 'cred-1', enabled: true, endpoint: 'https://feed.example.com/x', region: '', project: '', location: '' };

beforeEach(() => {
  vi.stubEnv('APP_MODE', 'local'); vi.stubEnv('APP_MOCK_AUTH', 'enabled');
  vi.stubEnv('APP_LOCAL_TENANT_ID', 't'); vi.stubEnv('APP_LOCAL_PRINCIPAL_ID', 'p');
});
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

describe('request bodies per kind', () => {
  it('http_inventory sends only the endpoint', () => {
    expect(buildCreateBody(base)).toEqual({ ok: true, body: { kind: 'http_inventory', name: 'n', enabled: true, config: { endpoint: 'https://feed.example.com/x' }, auth_ref: 'cred-1' } });
  });
  it('aws derives the endpoint from the region', () => {
    expect(buildCreateBody({ ...base, kind: 'aws_agent_registry', region: 'us-east-1' })).toEqual({ ok: true,
      body: { kind: 'aws_agent_registry', name: 'n', enabled: true, config: { endpoint: 'https://agent-registry-control.us-east-1.api.aws', region: 'us-east-1' }, auth_ref: 'cred-1' } });
  });
  it('google sends project and location with the fixed endpoint', () => {
    expect(buildCreateBody({ ...base, kind: 'google_agent_registry', project: 'acme-demo', location: 'us-central1' })).toEqual({ ok: true,
      body: { kind: 'google_agent_registry', name: 'n', enabled: true, config: { endpoint: 'https://agentregistry.googleapis.com', project: 'acme-demo', location: 'us-central1' }, auth_ref: 'cred-1' } });
  });
  it('rejects bad input before any request', () => {
    expect(buildCreateBody({ ...base, kind: 'aws_agent_registry', region: 'nowhere' }).ok).toBe(false);
    expect(buildCreateBody({ ...base, kind: 'google_agent_registry', project: 'AB', location: 'x' }).ok).toBe(false);
    expect(buildCreateBody({ ...base, authRef: 'Bad Ref' }).ok).toBe(false);
    expect(buildCreateBody({ ...base, endpoint: 'http://x' }).ok).toBe(false);
  });
});

describe('writes', () => {
  function stub(status: number, body: unknown) {
    const fetchMock = vi.fn(async () => new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }));
    vi.stubGlobal('fetch', fetchMock);
    return fetchMock;
  }
  const call = (m: ReturnType<typeof vi.fn>) => { const [url, init] = m.mock.calls[0] as unknown as [string, RequestInit]; return { url, init, headers: init.headers as Record<string, string> }; };

  it('create posts JSON with an idempotency key', async () => {
    const m = stub(201, { id: 'x' });
    expect((await createConnector({ kind: 'http_inventory' })).ok).toBe(true);
    const { url, init, headers } = call(m);
    expect(url).toBe('/v1/shadow/connector-configs');
    expect(init.method).toBe('POST');
    expect(headers['Idempotency-Key']).toMatch(/^ui-connector-create-/);
    expect(headers['Content-Type']).toBe('application/json');
    expect(init.body).toBe('{"kind":"http_inventory"}');
  });
  it('patch sends only enabled; sync and delete send no body', async () => {
    let m = stub(200, {});
    await setConnectorEnabled('a/b', false);
    expect(call(m).url).toBe('/v1/shadow/connector-configs/a%2Fb');
    expect(call(m).init.method).toBe('PATCH');
    expect(call(m).init.body).toBe('{"enabled":false}');
    m = stub(200, {});
    await syncConnector('id1');
    expect(call(m).url).toBe('/v1/shadow/connectors/id1/sync');
    expect(call(m).init.body).toBeUndefined();
    expect(call(m).headers['Idempotency-Key']).toMatch(/^ui-connector-sync-/);
    m = stub(204, null);
    expect((await deleteConnector('id1')).ok).toBe(true);
    expect(call(m).init.method).toBe('DELETE');
    expect(call(m).init.body).toBeUndefined();
  });
  it('sends the CSRF token from the cookie in the browser', async () => {
    vi.stubGlobal('document', { cookie: 'ag_csrf=tok_123' });
    const m = stub(200, {});
    await syncConnector('id1');
    expect(new Headers(call(m).init.headers).get('X-CSRF-Token')).toBe('tok_123');
  });
  it('maps errors', async () => {
    stub(403, { code: 'PERMISSION_DENIED', reason_code: 'enterprise_licence_required', details: ['feature:cross_vendor_inventory'] });
    const r = await createConnector({});
    expect(r).toMatchObject({ ok: false, status: 403, licence: { feature: 'cross_vendor_inventory' } });
    const fail = (status: number, kind: string) => connectorFailure('Create', { ok: false, status, code: '', message: '' }, kind, 'admin');
    expect(fail(400, 'aws_agent_registry')).toBe(LICENCE_COPY);
    expect(fail(400, 'google_agent_registry')).toBe('Cross-vendor inventory needs an enterprise licence.');
    expect(fail(400, 'http_inventory')).toContain('invalid');
    expect(fail(412, 'http_inventory')).toContain('credential');
    expect(fail(429, 'http_inventory')).toContain('limit');
    expect(fail(0, 'http_inventory')).toContain('did not answer');
    stub(500, 'x');
    expect(await createConnector({})).toMatchObject({ ok: false, status: 500 });
  });
});

const ROW = { id: 'c1', kind: 'aws_agent_registry', name: 'AWS prod', enabled: true, config: { endpoint: 'https://agent-registry-control.us-east-1.api.aws', region: 'us-east-1' }, auth_ref: 'tenants/t/shadow-connectors/aws', updated_at: '2026-12-07T10:00:00Z' };

describe('rendering', () => {
  it('lists connectors with vendor badge', () => {
    const html = renderToStaticMarkup(<ConnectorsPanel rows={parseConnectors({ items: [ROW, { ...ROW, id: 'c2', kind: 'http_inventory', name: 'Feed', enabled: false, config: { endpoint: 'https://f.example.com' } }] })} />);
    expect(html).toContain('AWS prod');
    expect(html).toContain('data-vendor="aws"');
    expect(html).toContain('Sync now');
    expect(html).toContain('Disabled');
    expect(html).toContain('Google Agent Registry');
  });
  it('shows the empty state', () => {
    expect(renderToStaticMarkup(<ConnectorsPanel rows={[]} />)).toContain('No discovery connectors configured');
  });
  it('sync result links to the vendor inventory', () => {
    const html = renderToStaticMarkup(<SyncResultView kind="google_agent_registry" result={{ connectorId: 'c', kind: 'google_agent_registry', sourceFeed: 'f', transport: 'recorded', observed: 3, created: 2, existing: 1, quarantined: 0, quarantineReasons: {} }} />);
    expect(html).toContain('Observed 3');
    expect(html).toContain('href="/agents/inventory?source=google"');
  });
  it('page renders the list, and the error and licence states', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => Response.json({ items: [ROW], next_cursor: null })));
    expect(renderToStaticMarkup(await Connectors())).toContain('AWS prod');
    vi.stubGlobal('fetch', vi.fn(async () => Response.json({ items: [], next_cursor: null })));
    expect(renderToStaticMarkup(await Connectors())).toContain('No discovery connectors configured');
    vi.stubGlobal('fetch', vi.fn(async () => new Response('x', { status: 500 })));
    expect(renderToStaticMarkup(await Connectors())).toContain('Connection interrupted');
    vi.stubGlobal('fetch', vi.fn(async () => Response.json({ code: 'PERMISSION_DENIED', reason_code: 'enterprise_licence_required', details: ['feature:cross_vendor_inventory'] }, { status: 403 })));
    expect(renderToStaticMarkup(await Connectors())).toContain('licence-required');
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 404 })));
    await expect(Connectors()).rejects.toThrow('NEXT_NOT_FOUND');
  });
  it('is in the nav registry', () => {
    expect(NAV_ROUTES.find((r) => r.href === '/agents/connectors')?.label).toBe('Discovery connectors');
  });
});
