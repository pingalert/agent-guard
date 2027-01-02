import { renderToStaticMarkup as render } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import MarketplacePage from '../../app/(console)/govern/marketplace/page';
import ListingPage from '../../app/(console)/govern/marketplace/[id]/page';
import { ApproveNotice, CloneNotice } from '../../areas/govern/ListingActions';
import {
  APPROVE_REFUSED_TEXT, CLONED_TEXT, CLONE_REFUSED_TEXT, NO_SBOM_TEXT, NOT_APPROVED_TEXT, STATEMENT_CUT_TEXT, approveListing, approveProblems,
  canApprove, canClone, cloneListing, cloneProblems,
} from '../../areas/govern/marketplace';
import type { ListingView } from '../../lib/api/calls';

vi.mock('next/headers', () => ({ cookies: async () => new Map(), headers: async () => new Headers() }));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: vi.fn() }) }));
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

const at = '2026-12-31T10:00:00Z';
const future = '2099-01-01T00:00:00Z';
const uuid = (n: number) => `01999999-0000-7000-8000-${String(n).padStart(12, '0')}`;
const ID = uuid(7001);
const AGENT = uuid(3001);
const NEW_AGENT = uuid(3002);
const ME = uuid(1);
const SIG = 'MEUCIQDx';
const digest = (c: string) => `sha256:${c.repeat(64)}`;
function listing(overrides: Partial<ListingView> = {}): ListingView {
  return { id: ID, tenant_id: 't', kind: 'agent', agent_id: AGENT, agent_version_id: uuid(3101), artifact_digest: digest('a'), config_digest: digest('b'),
    origin: 'hosted', attachment_mode: 'hosted', control_mode: 'enforce', observation_traces: 'optional', sbom_digest: digest('c'), signature: null,
    signing_key_id: null, components: [], state: 'pending', signed_statement: '{"artifact_digest":"sha256:aaa"}', created_at: at, approved_at: null, ...overrides };
}
const APPROVED = { state: 'approved', signature: SIG, signing_key_id: 'release-key', approved_at: at } as const;
const clone = { id: uuid(8001), tenant_id: 't', listing_id: ID, agent_id: NEW_AGENT, agent_version_id: uuid(8101), artifact_digest: digest('a'),
  config_digest: digest('b'), state: 'completed', created_at: at, completed_at: at };
const error = { code: 'X', message: 'internal detail text', request_id: '', details: [] };
type Call = { method: string; path: string; key: string | null; body: unknown };
function api(opts: { capabilities?: string[]; packs?: string[]; post?: [number, unknown]; items?: unknown; get?: unknown; readStatus?: number } = {}) {
  vi.stubEnv('CONSOLE_CONTROL_API_ORIGIN', 'http://control-api:8080');
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const calls: Call[] = [];
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const { pathname, search, searchParams } = new URL(url, 'http://console.local');
    const method = init.method ?? 'GET';
    calls.push({ method, path: pathname + search, key: new Headers(init.headers).get('Idempotency-Key'), body: init.body });
    if (pathname === '/auth/session') return Response.json({ principal_id: ME, tenant_id: 't', role: 'operator', display_name: 'Olivia Park',
      capabilities: opts.capabilities ?? ['agent.manage', 'directory.read', 'marketplace.approve'], idle_expires_at: future, absolute_expires_at: future });
    if (pathname === '/api/v1/packs') return Response.json({ packs: (opts.packs ?? ['agp.core', 'agp.marketplace']).map(pack_id => ({ pack_id, enabled: true })) });
    if (method === 'POST') {
      const [status, body] = opts.post ?? [200, listing(APPROVED)];
      return Response.json(body, { status });
    }
    if (pathname === '/v1/agents') return Response.json({ items: [{ id: AGENT, name: 'Support Copilot' }] });
    if (pathname === '/v1/principals') {
      return Response.json({ items: searchParams.has('kind') ? [] : [{ principal_id: ME, display_name: 'Olivia Park' }, { principal_id: uuid(2), display_name: 'Avery Stone' }], next_cursor: null });
    }
    if (opts.readStatus) return Response.json(error, { status: opts.readStatus });
    if (pathname === '/v1/marketplace/listings') return Response.json({ items: opts.items ?? [listing(APPROVED)] });
    return Response.json(opts.get ?? listing());
  });
  return calls;
}
const paths = (calls: Call[]) => calls.map(call => call.path).filter(path => path.startsWith('/v1/')).sort();
const posts = (calls: Call[]) => calls.filter(call => call.method === 'POST');
const list = async (query: Record<string, string | string[]> = {}) => render(await MarketplacePage({ searchParams: Promise.resolve(query) }));
const detail = async (id = ID) => render(await ListingPage({ params: Promise.resolve({ id }) }));
const who = (capabilities: string[]) => ({ principalId: ME, tenantId: 't', displayName: 'Person', role: 'operator', bootstrapAdmin: false, groups: [],
  idleExpiresAt: '', absoluteExpiresAt: '', capabilities });

test('approve needs both signature and key id or neither', async () => {
  expect(approveProblems('', '')).toEqual([]);
  expect(approveProblems(SIG, '')).toEqual(['signing_key_id']);
  expect(approveProblems('', 'release-key')).toEqual(['signature']);
  expect(approveProblems(SIG, 'release-key')).toEqual([]);
  for (const signature of ['not base64!', 'abc', 'A'.repeat(1028)]) expect(approveProblems(signature, 'release-key'), signature.slice(0, 12)).toEqual(['signature']);
  for (const keyId of ['Release', '-key', 'k'.repeat(65)]) expect(approveProblems(SIG, keyId), keyId).toEqual(['signing_key_id']);
  const none = api();
  expect(await approveListing(ID, SIG, null, 'k-1')).toEqual({ kind: 'invalid' });
  expect(await approveListing(ID, null, 'release-key', 'k-1')).toEqual({ kind: 'invalid' });
  expect(paths(none)).toEqual([]);
  const both = api();
  expect(await approveListing(ID, SIG, 'release-key', 'k-2')).toEqual({ kind: 'approved' });
  expect(posts(both)).toEqual([{ method: 'POST', path: `/v1/marketplace/listings/${ID}/approve`, key: 'k-2',
    body: JSON.stringify({ signature: SIG, signing_key_id: 'release-key' }) }]);
  const neither = api({ post: [412, error] });
  const refused = await approveListing(ID, null, null, 'k-3');
  expect(refused).toEqual({ kind: 'refused' });
  expect(posts(neither).map(call => call.body)).toEqual(['{}']);
  const notice = render(<ApproveNotice result={refused} />);
  expect(notice).toContain(APPROVE_REFUSED_TEXT);
  expect(notice).not.toContain('internal detail text');
  api({ post: [403, error] });
  expect(render(<ApproveNotice result={await approveListing(ID, SIG, 'release-key', 'k-4')} />)).toContain('This needs marketplace.approve.');
});

test('clone links to the new agent', async () => {
  const calls = api({ post: [201, clone] });
  const result = await cloneListing(ID, '  Support copy ', ME, 'k-1');
  expect(result).toEqual({ kind: 'cloned', agentId: NEW_AGENT, href: `/operate/agents/${NEW_AGENT}` });
  expect(posts(calls)).toEqual([{ method: 'POST', path: `/v1/marketplace/listings/${ID}/clone`, key: 'k-1',
    body: JSON.stringify({ name: 'Support copy', sponsor_principal_id: ME }) }]);
  const notice = render(<CloneNotice result={result} />);
  expect(notice).toContain(CLONED_TEXT);
  expect(notice).toContain(`<a href="/operate/agents/${NEW_AGENT}">Open the new agent</a>`);
  expect(cloneProblems('x'.repeat(256), ME)).toEqual([]);
  const none = api();
  for (const [name, sponsor] of [['', ME], ['   ', ME], ['x'.repeat(257), ME], ['Copy', 'someone'], ['Copy', '']]) {
    expect(await cloneListing(ID, name, sponsor, 'k-2'), `${name.length} ${sponsor}`).toEqual({ kind: 'invalid' });
  }
  expect(paths(none)).toEqual([]);
  api({ post: [412, error] });
  const refused = await cloneListing(ID, 'Copy', ME, 'k-3');
  expect(refused).toEqual({ kind: 'refused' });
  const refusal = render(<CloneNotice result={refused} />);
  expect(refusal).toContain(CLONE_REFUSED_TEXT);
  expect(refusal).not.toContain('/operate/agents/');
  api({ post: [201, { id: uuid(8002) }] });
  expect(await cloneListing(ID, 'Copy', ME, 'k-4')).toEqual({ kind: 'failed', outcome: { kind: 'retry' } });
});

test('approve is hidden without marketplace.approve', async () => {
  expect(canApprove(who(['agent.manage', 'marketplace.approve']), { state: 'pending' })).toBe(true);
  expect(canApprove(who(['agent.manage']), { state: 'pending' })).toBe(false);
  expect(canApprove(who(['agent.manage', 'marketplace.approve']), { state: 'approved' })).toBe(false);
  expect(canClone(who(['agent.manage']), { state: 'approved' })).toBe(true);
  expect(canClone(who(['agent.manage']), { state: 'pending' })).toBe(false);
  expect(canClone(who(['marketplace.approve']), { state: 'approved' })).toBe(false);
  api({ capabilities: ['agent.manage', 'directory.read'] });
  const plain = await detail();
  expect(plain).toContain('<h2 class="ag-detail-title">Support Copilot</h2>');
  expect(plain).not.toContain('Approve listing');
  expect(plain).not.toContain('Clone listing');
  api();
  const approver = await detail();
  expect(approver).toContain('>Approve listing</button>');
  expect(approver).toContain('Cosign signature');
  expect(approver).not.toContain('Clone listing');
  const calls = api({ get: listing(APPROVED) });
  const approved = await detail();
  expect(approved).not.toContain('Approve listing');
  expect(approved).toContain('>Clone listing</button>');
  expect(approved).toContain('<option value="' + ME + '" selected="">Olivia Park</option>');
  expect(approved).toContain('<dt>Signing key</dt><dd>release-key</dd>');
  expect(paths(calls)).toEqual(['/v1/agents', `/v1/marketplace/listings/${ID}`, '/v1/principals?limit=200', '/v1/principals?limit=200&kind=group']);
  api({ get: listing({ sbom_digest: null }) });
  expect(await detail()).toContain(NO_SBOM_TEXT);
});

test('a long signed statement is cut at 64 KiB with a note', async () => {
  api();
  const short = await detail();
  expect(short).toContain('<pre class="ag-pre">{&quot;artifact_digest&quot;:&quot;sha256:aaa&quot;}</pre>');
  expect(short).not.toContain(STATEMENT_CUT_TEXT);
  api({ get: listing({ signed_statement: 'x'.repeat(65537) }) });
  const long = await detail();
  expect(long).toContain(`<pre class="ag-pre">${'x'.repeat(65536)}</pre>`);
  expect(long).toContain(STATEMENT_CUT_TEXT);
});

test('marketplace lists the catalogue or the pending listings and follows its pack', async () => {
  const catalogue = api();
  const html = await list();
  expect(paths(catalogue)).toEqual(['/v1/agents', '/v1/marketplace/listings']);
  expect(html).toContain(`<a href="/govern/marketplace/${ID}">Support Copilot</a>`);
  expect(html).toContain('aria-current="page">Catalogue</a>');
  const waiting = api({ items: [listing()] });
  const pending = await list({ view: 'pending' });
  expect(paths(waiting)).toEqual(['/v1/agents', '/v1/marketplace/listings?state=pending']);
  expect(pending).toContain('aria-current="page">Waiting for approval</a>');
  expect(pending).toContain('>Waiting for approval</span>');
  expect(pending).toContain(`<td>${NOT_APPROVED_TEXT}</td>`);
  const refusedQueries: Record<string, string | string[]>[] = [{ view: 'approved' }, { cursor: ID }, { view: ['pending', 'pending'] }];
  for (const query of refusedQueries) {
    const refused = api();
    expect(await list(query), JSON.stringify(query)).toContain('This list address is not valid');
    expect(paths(refused)).toEqual([]);
  }
  api({ items: [listing(), { id: ID }] });
  expect(await list()).toContain('Something went wrong');
  for (const page of [list, detail]) {
    const off = api({ packs: ['agp.core'] });
    expect(await page()).toContain('Not found');
    expect(paths(off)).toEqual([]);
    const auditor = api({ capabilities: ['audit.read', 'directory.read'] });
    expect(await page()).toContain('<code class="ag-code">agent.manage</code>');
    expect(paths(auditor)).toEqual([]);
  }
});
