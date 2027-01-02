import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { expect, test, vi } from 'vitest';
import { IdleNotice, type IdlePhase, IdleWarning, confirmExpired, idlePhase } from '../../lib/session/IdleWarning';

vi.mock('../../lib/session/actions', () => ({ pollSession: vi.fn(), staySignedIn: vi.fn() }));

const now = Date.parse('2026-12-01T10:00:00Z');
const idle = '2026-12-01T10:02:00Z';
const absolute = '2026-12-01T22:00:00Z';
const notice = (phase: IdlePhase) => renderToStaticMarkup(createElement(IdleNotice, { phase }));

test('expired asks the server before signing out', async () => {
  const times = { idleExpiresAt: idle, absoluteExpiresAt: absolute };
  expect(await confirmExpired(async () => null)).toBe('sign-in');
  expect(await confirmExpired(async () => times)).toBe('refresh');
  expect(await confirmExpired(async () => { throw new Error('unavailable'); })).toBe('wait');
});

test('IdleWarning shows at T-120s', () => {
  expect(idlePhase(now, idle, absolute)).toBe('idle');
  expect(idlePhase(now - 1, idle, absolute)).toBe('quiet');
  expect(idlePhase(now, idle, 'invalid')).toBe('quiet');
  const html = notice('idle');
  expect(html).toContain('<div class="ag-toast ag-toast-info" role="status">');
  expect(html).toContain('You will be signed out soon because you have been inactive.');
  expect(html).toContain('>Stay signed in</button>');
  expect(html).not.toContain('style=');
});

test('the idle notice is a status notice above the page', () => {
  const warning = notice('idle');
  const ending = notice('ending');
  for (const html of [warning, ending]) {
    expect(html).toContain('<div class="ag-idle-notice"><div class="ag-toast ag-toast-info" role="status">');
    expect(html).not.toContain('aria-live');
    expect(html).not.toContain('role="alert"');
  }
  expect(warning).toContain('<p class="ag-toast-title">You will be signed out soon because you have been inactive.</p>');
  expect(warning).toContain('<button type="button" class="ag-button">Stay signed in</button>');
  expect(ending).toContain('<p class="ag-toast-title">Your session ends soon. Sign in again to keep working.</p>');
  expect(ending).not.toContain('<button');
});

test('absolute expiry offers no extension', () => {
  const end = '2026-12-01T10:01:40Z';
  expect(idlePhase(now, '2026-12-01T10:01:00Z', end)).toBe('ending');
  expect(idlePhase(now, end, end)).toBe('ending');
  const html = notice('ending');
  expect(html).not.toContain('<button');
  expect(html).not.toContain('Stay signed in');
  expect(html).toContain('Your session ends soon. Sign in again to keep working.');
});

test('expiry is reached at the idle or the absolute time', () => {
  expect(idlePhase(Date.parse(idle), idle, absolute)).toBe('expired');
  expect(idlePhase(now, '2026-12-01T10:30:00Z', '2026-12-01T10:00:00Z')).toBe('expired');
  expect(notice('quiet')).toBe('');
  expect(notice('expired')).toBe('');
});

test('IdleWarning renders nothing on the server', () => {
  const start = Date.now();
  expect(renderToStaticMarkup(createElement(IdleWarning, {
    idleExpiresAt: new Date(start + 60_000).toISOString(),
    absoluteExpiresAt: new Date(start + 12 * 3600_000).toISOString(),
  }))).toBe('');
});
