import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { NAV_ROUTES, NAV_SECTIONS, navGroups, navSections, productRoutes, visibleRoutes, type NavRoute } from '../lib/nav';
import { NavRegistry } from '../components/NavRegistry';
import { getPacks, parsePacks } from '../lib/packs';
import Home from '../app/page';
import Login from '../app/login/page';

beforeEach(() => { vi.stubEnv('APP_MODE', 'local'); vi.stubEnv('APP_MOCK_AUTH', 'enabled'); });
afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });

describe('NavRegistry', () => {
  it.each([
    { mode: undefined, mock: 'enabled' },
    { mode: 'local', mock: undefined },
    { mode: 'prod-saas', mock: 'enabled' },
  ])('production or missing UI preview switch denies enabled mock packs ($mode/$mock)', async ({ mode, mock }) => {
    vi.stubEnv('APP_MODE', mode);
    vi.stubEnv('APP_MOCK_AUTH', mock);
    const fetchMock = vi.fn(async () => Response.json({ packs: [{ pack_id: 'agp.core', label: 'Agent inventory', href: '/agents/inventory', enabled: true }] }));
    vi.stubGlobal('fetch', fetchMock);
    expect(await getPacks()).toEqual({ status: 'unauthorized' });
    expect(fetchMock).not.toHaveBeenCalled();
    await expect(Home()).rejects.toMatchObject({ digest: expect.stringContaining('/login') });
    expect(renderToStaticMarkup(<Login />)).not.toContain('Continue to local preview');
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it('excludes disabled and unknown pack routes even when supplied by an API', () => {
    const packs = parsePacks({ packs: [
      { pack_id: 'agp.core', label: 'Agent inventory', href: '/agents/inventory', enabled: false },
      { pack_id: 'mystery', label: 'Unknown', href: '/unknown', enabled: true },
    ] });
    const html = renderToStaticMarkup(<NavRegistry packs={packs} />);
    expect(html).not.toContain('/agents/inventory');
    expect(html).not.toContain('/unknown');
    expect(html).toContain('No product packs enabled');
  });

  it('renders only the known enabled agent inventory link', () => {
    const packs = parsePacks({ packs: [{ pack_id: 'agp.core', label: 'Untrusted label', href: 'https://evil.example', enabled: true }] });
    const html = renderToStaticMarkup(<NavRegistry packs={packs} />);
    expect(html).toContain('href="/agents/inventory"');
    expect(html).not.toContain('evil.example');
  });

  it('maps unauthorized API to login-required instead of treating it as an empty tenant', async () => {
    vi.stubGlobal('fetch', async () => ({ status: 401, ok: false }));
    expect(await getPacks()).toEqual({ status: 'unauthorized' });
  });

  it('maps retryable API outage to unavailable instead of denying entitlement', async () => {
    vi.stubGlobal('fetch', async () => ({ status: 503, ok: false }));
    expect(await getPacks()).toEqual({ status: 'unavailable' });
  });

  it('redirects the shell to login on a 401 without rendering a workspace', async () => {
    vi.stubGlobal('fetch', async () => ({ status: 401, ok: false }));
    await expect(Home()).rejects.toMatchObject({ digest: expect.stringContaining('/login') });
  });

  it('renders a retry link and no pack navigation on a 503', async () => {
    vi.stubGlobal('fetch', async () => ({ status: 503, ok: false }));
    const html = renderToStaticMarkup(await Home());
    expect(html).toContain('Connection interrupted');
    expect(html).toContain('href="/"');
    expect(html).toContain('Retry connection');
    expect(html).not.toContain('href="/agents/inventory"');
  });
});

// Pack-alias and API-input hardening only; the flat per-pack headings and counts moved to the grouped nav.
describe('pack-driven navigation', () => {
    const hrefs = (routes: readonly NavRoute[]) => routes.map((r) => r.href);

  it('NavIgnoresApiLabelsAndHrefs', () => {
    const packs = parsePacks({ packs: [
      { pack_id: 'agp.identity', label: '<script>alert(1)</script>', href: 'javascript:alert(1)', enabled: true },
      { pack_id: 'agp.identity', label: 'dup', href: '/x', enabled: true },
      { pack_id: 'agp.core', label: 'Evil', href: 'https://evil.example/agents', enabled: true },
      { pack_id: 'agp.a2a', enabled: 'true' },
      { pack_id: 'audit-trail', enabled: 1 },
      { pack_id: 'agp.tools' },
      { pack_id: 'AGP.CORE', enabled: true },
      { pack_id: '../etc', enabled: true },
      { pack_id: 'dep core', enabled: true },
      { pack_id: '9pack', enabled: true },
      { pack_id: 'a'.repeat(65), enabled: true },
      { pack_id: 7, enabled: true },
      null, 'agp.a2a', ['agp.graph'],
      { pack_id: 'a'.repeat(64), enabled: true },
    ] });
    expect(packs).toEqual(['a'.repeat(64), 'agp.core', 'agp.identity']);
    for (const malformed of [null, [], 'x', { packs: 'agp.core' }, { packs: { 0: { pack_id: 'agp.core', enabled: true } } }, [{ pack_id: 'agp.core', enabled: true }]]) {
      expect(parsePacks(malformed)).toEqual([]);
    }
    const html = renderToStaticMarkup(<NavRegistry packs={packs} />);
    expect(html).not.toContain('evil.example');
    expect(html).not.toContain('javascript:');
    expect(html).not.toContain('script');
    expect(html).toContain('href="/agents/delegations"');
    expect(html).toContain('Delegations');
    expect(html).toContain('href="/agents/inventory"');
    expect(html).toContain('Agent inventory');
  });

  it('NavDataPlanePacksOpenNothing', () => {
    // the data plane left this product: its pack ids, including the old local preview alias, open no route
    for (const packs of [['datasets'], ['dep.core'], ['dep.core', 'dep.studio', 'dep.eval', 'dep.benchmarks', 'dep.campaigns', 'dep.promotion']]) {
      expect(hrefs(productRoutes(packs))).toEqual([]);
      const html = renderToStaticMarkup(<NavRegistry packs={packs} />);
      expect(html).not.toContain('href="/datasets"');
      expect(html).toContain('No product packs enabled');
    }
    expect(hrefs(NAV_ROUTES).filter((href) => /^\/(datasets|eval|queues|review|campaigns|models|onboarding|partners)/.test(href))).toEqual([]);
    expect(NAV_ROUTES.some((r) => r.pack.startsWith('dep.'))).toBe(false);
    expect(NAV_SECTIONS).toEqual(['Agents', 'Governance', 'Operations']);
  });
});

// Replaces the flat pack-heading checks: the same four rules, stated for the grouped rail.
describe('grouped navigation', () => {
  const appDir = path.resolve(__dirname, '../app');
  function pageRoutes(dir: string, prefix = ''): string[] {
    return readdirSync(dir).flatMap((name) => {
      const full = path.join(dir, name);
      if (statSync(full).isDirectory()) return pageRoutes(full, `${prefix}/${name}`);
      return name === 'page.tsx' ? [prefix || '/'] : [];
    });
  }
  const hrefs = (routes: readonly NavRoute[]) => routes.map((r) => r.href);
  const ALL = [...new Set(NAV_ROUTES.flatMap((r) => r.requires))];

  it('NavListsEveryPageRoute', () => {
    const pages = pageRoutes(appDir).filter((r) => r !== '/' && r !== '/login').sort();
    expect(pages.length).toBeGreaterThanOrEqual(14);
    // every app page is registered (a dynamic page is registered as hidden), and nothing else is
    expect(hrefs(NAV_ROUTES).slice().sort()).toEqual(pages);
    expect(new Set(hrefs(NAV_ROUTES)).size).toBe(NAV_ROUTES.length);
    // with every pack enabled every non-hidden page is listed, once, in the rail and on the home page
    const listed = NAV_ROUTES.filter((r) => !r.hidden);
    expect(hrefs(visibleRoutes(ALL)).sort()).toEqual(hrefs(listed).sort());
    const html = renderToStaticMarkup(<NavRegistry packs={ALL} />);
    for (const route of listed) expect(html).toContain(`href="${route.href}"`);
    for (const route of NAV_ROUTES.filter((r) => r.hidden)) expect(html).not.toContain(`href="${route.href}"`);
  });

  it('NavGroupsByPackAllOf', () => {
    // a route is listed only when every pack it requires is enabled
    for (const route of NAV_ROUTES.filter((r) => !r.hidden && r.requires.length > 0)) {
      expect(hrefs(visibleRoutes(route.requires))).toContain(route.href);
      if (route.requires.length > 1) for (const missing of route.requires) {
        expect(hrefs(visibleRoutes(route.requires.filter((id) => id !== missing)))).not.toContain(route.href);
      }
    }
    expect(hrefs(productRoutes(['agp.identity']))).toEqual(['/agents/delegations', '/governance/risk-context']);
    expect(hrefs(productRoutes(['exec.temporal']))).toEqual([]);
    expect(hrefs(productRoutes(['agp.identity', 'exec.temporal']))).toEqual(['/agents/delegations', '/approvals', '/approvals/inbox', '/governance/change-requests', '/governance/risk-context']);
    // sections follow NAV_SECTIONS order, hold only their own routes and leave empty sections out
    const sections = navSections(ALL);
    expect(sections.map((s) => s.group)).toEqual(NAV_SECTIONS.filter((g) => NAV_ROUTES.some((r) => !r.hidden && r.group === g)));
    for (const section of sections) expect(section.routes.every((r) => r.group === section.group)).toBe(true);
    expect(navSections(['agp.graph']).map((s) => s.group)).toEqual(['Agents', 'Operations']);
    // by pack: table order, the shared fabric last
    expect(navGroups(ALL).at(-1)!.pack).toBe('shared');
    expect(navGroups(['agp.graph']).map((g) => g.pack)).toEqual(['agp.graph', 'shared']);
    const html = renderToStaticMarkup(<NavRegistry packs={['agp.graph']} />);
    expect(html).toContain('>Agents</p>');
    expect(html).toContain('>Operations</p>');
    for (const gone of ['Data', 'Review', 'Evaluation', 'Campaigns']) expect(html).not.toContain(`>${gone}</p>`);
    expect(html.indexOf('>Agents</p>')).toBeLessThan(html.indexOf('>Operations</p>'));
  });

  it('NavSharedFabricAlwaysListed', () => {
    const shared = NAV_ROUTES.filter((r) => r.pack === 'shared');
    expect(hrefs(shared).sort()).toEqual(['/operator/edition', '/operator/kill', '/status']);
    expect(shared.every((r) => r.requires.length === 0)).toBe(true);
    for (const packs of [[], ['mystery'], ['dep.eval']]) {
      expect(hrefs(visibleRoutes(packs)).sort()).toEqual(['/operator/edition', '/operator/kill', '/status']);
      expect(productRoutes(packs)).toEqual([]);
      const html = renderToStaticMarkup(<NavRegistry packs={packs} />);
      expect(html).toContain('No product packs enabled. The shared fabric remains available.');
      expect(html).toContain('href="/operator/kill"');
      expect(html).toContain('Kill switch');
      expect(html).toContain('href="/status"');
      expect(html).toContain('aria-label="Product packs"');
    }
    expect(navGroups([])).toEqual([{ pack: 'shared', routes: shared }]);
  });

  it('HomeNoticeCountsProductRoutesNotPackIds', async () => {
    // Enabled ids that open no product route (approvals also need exec.temporal) still show the empty notice.
    for (const packs of [['agp.core-unknown'], ['dep.eval'], ['exec.temporal', 'mystery']]) {
      vi.stubGlobal('fetch', async () => Response.json({ packs: packs.map((pack_id) => ({ pack_id, enabled: true })) }));
      const html = renderToStaticMarkup(await Home());
      expect(html).toContain('No packs enabled');
      expect(html).not.toContain('Available workspaces');
    }
    vi.stubGlobal('fetch', async () => Response.json({ packs: [{ pack_id: 'agp.identity', enabled: true }, { pack_id: 'exec.temporal', enabled: true }] }));
    const html = renderToStaticMarkup(await Home());
    expect(html).toContain('Available workspaces');
    expect(html).not.toContain('No packs enabled');
  });

  it('HybridRuntimesLabelAndHomeCards', async () => {
    // the hybrid page reads "Hybrid runtimes", no label says data plane, and every home card says what it is for.
    expect(NAV_ROUTES.find((route) => route.href === '/agents/data-planes')?.label).toBe('Hybrid runtimes');
    expect(NAV_ROUTES.filter((route) => /data plane/i.test(route.label)).map((route) => route.label)).toEqual([]);
    const packs = [...new Set(NAV_ROUTES.flatMap((route) => route.requires))];
    vi.stubGlobal('fetch', async () => Response.json({ packs: packs.map((pack_id) => ({ pack_id, enabled: true })) }));
    const html = renderToStaticMarkup(await Home());
    const cards = [...html.matchAll(/<li class="workspace-card"[^>]*>([\s\S]*?)<\/li>/g)].map((m) => m[1]);
    expect(cards.length).toBe(visibleRoutes(packs).length);
    for (const card of cards) {
      const purpose = /<p>([^<]*)<\/p>/.exec(card)?.[1] ?? '';
      expect(purpose.trim(), card).not.toBe('');
      expect(card).not.toMatch(/data plane/i);
    }
    expect(html).toContain('Hybrid runtimes: register, watch heartbeats, retire.');
  });
});
