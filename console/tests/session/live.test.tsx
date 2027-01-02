import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, expect, test, vi } from 'vitest';
import { HomeLive } from '../../areas/home/HomeLive';
import { useLiveData } from '../../lib/session/live';
import { RefreshOnFocus } from '../../lib/shell/RefreshOnFocus';

const hooks = vi.hoisted(() => ({
  slots: [] as unknown[], index: 0, refresh: vi.fn(),
  effects: [] as (() => () => void)[],
  polls: [] as { fn: () => Promise<boolean>; opts?: { intervalMs?: number } }[],
}));
vi.mock('react', async importOriginal => {
  const actual = await importOriginal<typeof import('react')>();
  const useState = (initial: unknown) => {
    const { slots } = hooks;
    const slot = hooks.index++;
    if (!(slot in slots)) slots[slot] = initial;
    return [slots[slot], (next: unknown) => { slots[slot] = typeof next === 'function' ? next(slots[slot]) : next; }];
  };
  return { ...actual, useState, useEffect: (effect: () => () => void) => { hooks.effects.push(effect); } };
});
vi.mock('../../lib/session/poll', () => ({
  usePoll: (fn: () => Promise<boolean>, opts?: { intervalMs?: number }) => { hooks.polls.push({ fn, opts }); },
}));
vi.mock('next/navigation', () => ({ useRouter: () => ({ refresh: hooks.refresh }) }));
vi.mock('../../areas/home/actions', () => ({ refreshHome: vi.fn(async () => []) }));
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  hooks.slots = [];
  hooks.effects = [];
  hooks.refresh.mockClear();
});

test('useLiveData stops polling when inactive and signs in on null', async () => {
  const assign = vi.fn();
  vi.stubGlobal('window', { location: { pathname: '/operate/kills', search: '?x=1', assign } });
  const read = vi.fn<() => Promise<string | null>>().mockResolvedValue('b');
  function render(initial = 'a', opts?: { active?: boolean }) {
    hooks.index = 0;
    hooks.polls = [];
    return useLiveData(initial, read, opts);
  }
  expect(render('a', { active: false })).toBe('a');
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(read).not.toHaveBeenCalled();
  expect(hooks.polls[0].opts).toEqual({ intervalMs: 10_000 });
  expect(render()).toBe('a');
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(render()).toBe('b');
  read.mockRejectedValueOnce(new Error());
  expect(await hooks.polls[0].fn()).toBe(false);
  expect(render()).toBe('b');
  read.mockResolvedValueOnce(null);
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(assign).toHaveBeenCalledWith('/auth/login?return=%2Foperate%2Fkills%3Fx%3D1');
  expect(render('c')).toBe('c');
});

test('RefreshOnFocus refreshes at most once per interval', () => {
  vi.useFakeTimers();
  // Mounted well after the epoch, so the interval is counted from the mount, not from time zero.
  const mount = 100_000;
  vi.setSystemTime(mount);
  vi.stubGlobal('window', new EventTarget());
  const element = RefreshOnFocus({ minIntervalMs: 10_000 });
  const cleanup = hooks.effects[0]();
  function focus(time: number, count: number) {
    vi.setSystemTime(mount + time);
    window.dispatchEvent(new Event('focus'));
    expect(hooks.refresh).toHaveBeenCalledTimes(count);
  }
  focus(5000, 0);
  focus(10000, 1);
  focus(15000, 1);
  focus(20000, 2);
  (element.props as { onClick: () => void }).onClick();
  expect(hooks.refresh).toHaveBeenCalledTimes(3);
  cleanup();
  focus(60000, 3);
  expect(renderToStaticMarkup(<RefreshOnFocus />)).toContain('<button type="button" class="ag-button">Refresh</button>');
});

test('useLiveData takes a new server initial, then a later poll updates it', async () => {
  const read = vi.fn<() => Promise<string | null>>().mockResolvedValue('b');
  function render(initial: string) {
    hooks.index = 0;
    hooks.polls = [];
    return useLiveData(initial, read);
  }
  expect(render('a')).toBe('a');
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(render('a')).toBe('b');
  expect(render('c'), 'a new initial from the server replaces what a poll showed').toBe('c');
  expect(render('c')).toBe('c');
  read.mockResolvedValueOnce('d');
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(render('c'), 'and a later poll updates it').toBe('d');
});

test('HomeLive polls Home through the live hook', async () => {
  const { refreshHome } = await import('../../areas/home/actions');
  hooks.index = 0;
  hooks.polls = [];
  const html = renderToStaticMarkup(HomeLive({ initial: [] }));
  expect(html).toContain('Nothing needs your attention');
  expect(hooks.polls).toHaveLength(1);
  expect(hooks.polls[0].opts).toEqual({ intervalMs: 10_000 });
  expect(await hooks.polls[0].fn()).toBe(true);
  expect(refreshHome).toHaveBeenCalledTimes(1);
});
