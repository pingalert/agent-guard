import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import { signOut, UserMenu } from '../../lib/shell/UserMenu';

afterEach(() => { vi.unstubAllGlobals(); });

test('user menu offers my account and sign out', () => {
  const html = renderToStaticMarkup(<UserMenu displayName="Sam" />);
  expect(html).toContain('href="/account">My account');
  expect(html).toContain('Sign out');
});

test('sign out posts logout with the CSRF token', async () => {
  const assign = vi.fn();
  vi.stubGlobal('window', { location: { assign } });
  vi.stubGlobal('document', { cookie: 'ag_csrf=c1' });
  const fetch = vi.fn().mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(new Response(null, { status: 503 })).mockResolvedValueOnce(new Response(null, { status: 401 }));
  vi.stubGlobal('fetch', fetch);
  expect(await signOut()).toBe('signed-out');
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(fetch).toHaveBeenCalledWith('/auth/logout', expect.objectContaining({ method: 'POST', headers: expect.objectContaining({ 'X-CSRF-Token': 'c1' }) }));
  expect(assign).toHaveBeenCalledWith('/');
  assign.mockClear();
  expect(await signOut()).toBe('failed');
  expect(assign).not.toHaveBeenCalled();
  expect(await signOut()).toBe('signed-out');
  expect(assign).toHaveBeenCalledWith('/');
});
