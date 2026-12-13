import { test, expect } from '@playwright/test';

// path contract, against the playwright.config.ts web servers: the production UI
// build in the local preview (APP_MODE=local, APP_MOCK_AUTH=enabled, CONTROL_API_ORIGIN set and a
// local mock identity in APP_LOCAL_*) in front of a local mock-auth control API with every pack off.
// The forward injects that identity with role admin, so /v1/agents answers the control API's
// pack-off 404; without the identity the control API answers 401.

const CONTROL_API = 'http://127.0.0.1:18080';
const TENANT = '01900000-0000-7000-8000-0000000000a1';
const PRINCIPAL = '01900000-0000-7000-8000-0000000000b1';

test('PathContractV1ReachesControlApi', async ({ request }) => {
  // Control: the control API itself answers an anonymous request 401.
  expect((await request.get(`${CONTROL_API}/v1/agents`)).status()).toBe(401);
  // Through the UI origin the request is forwarded with the local preview identity: agp.core is off, so 404.
  const response = await request.get('/v1/agents');
  expect(response.status()).toBe(404);
  const body = await response.json();
  expect(body.code).toBe('ERROR_CODE_V1_NOT_FOUND');
  expect(body.message).toBe('not found');
  expect(body.request_id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  // The control API's own JSON-only CSP, not the UI's nonce policy.
  expect(response.headers()['content-security-policy']).toContain("default-src 'none'");
  expect(response.headers()['content-security-policy']).not.toContain('nonce-');
  expect(response.headers()['content-type']).toContain('application/json');
});

test('PathContractClientIdentityHeadersStripped', async ({ request }) => {
  const identity = { 'X-Ent-Local-Tenant': TENANT, 'X-Ent-Local-Principal': PRINCIPAL, 'X-Ent-Local-Role': 'admin' };
  // Control: sent straight to the control API, a bearer credential is never combined with a mock identity: 401.
  const direct = await request.get(`${CONTROL_API}/v1/agents`, { headers: { ...identity, Authorization: 'Bearer not-a-token' } });
  expect(direct.status()).toBe(401);
  // Through the UI origin Authorization is stripped and the client's identity replaced by the configured one: the pack-off 404.
  const variants: Record<string, string>[] = [{ Authorization: 'Bearer not-a-token' }, { ...identity, Authorization: 'Bearer not-a-token' },
    { 'X-Ent-Local-Tenant': 'not-a-tenant', 'X-Ent-Local-Principal': 'x', 'X-Ent-Local-Role': 'not-a-role' }];
  for (const headers of variants) {
    const forwarded = await request.get('/v1/agents', { headers });
    expect(forwarded.status()).toBe(404);
    expect((await forwarded.json()).code).toBe('ERROR_CODE_V1_NOT_FOUND');
  }
});

test('PathContractLocalAuthStub', async ({ request }) => {
  const callback = await request.get('/auth/callback', { maxRedirects: 0 });
  expect(callback.status()).toBe(307);
  expect(new URL(callback.headers()['location']).pathname).toBe('/');
  expect(callback.headers()['set-cookie']).toBeUndefined();
  expect(callback.headers()['content-security-policy']).toContain('nonce-');
  // /auth/login is not forwarded in local mode: the UI answers its own not-found page.
  const login = await request.get('/auth/login', { maxRedirects: 0 });
  expect(login.status()).toBe(404);
  expect(login.headers()['content-type']).toContain('text/html');
});

test('PathContractShellNavSharedFabric', async ({ page }) => {
  await page.goto('/login');
  await page.getByRole('link', { name: /Continue to local preview/ }).click();
  await expect(page.getByRole('heading', { name: /Build with clear boundaries/ })).toBeVisible();
  const nav = page.getByRole('navigation', { name: 'Product packs' });
  await expect(nav.getByText('No product packs enabled. The shared fabric remains available.')).toBeVisible();
  await expect(nav.getByText('Operations', { exact: true })).toBeVisible();
  await expect(nav.getByRole('link', { name: /Kill switch/ })).toHaveAttribute('href', '/operator/kill');
  await expect(nav.getByRole('link', { name: /Status/ })).toHaveAttribute('href', '/status');
  await expect(nav.getByRole('link')).toHaveCount(2);
  await expect(page.getByText('No packs enabled', { exact: true })).toBeVisible();
});
